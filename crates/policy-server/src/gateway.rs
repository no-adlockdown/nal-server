use super::*;
use common_proto::agent_gateway_server::AgentGateway;
use tokio_stream::{wrappers::WatchStream, StreamExt};
use tonic::{Request, Response, Status, Streaming};
// Only fixed method names and aggregate outcome data leave this process.
struct Sample(&'static str, std::time::Instant, bool);
impl Drop for Sample {
    fn drop(&mut self) {
        eprintln!(
            "NAL_RPC method={} success={} elapsed_us={}",
            self.0,
            self.2,
            self.1.elapsed().as_micros()
        );
    }
}

fn health(raw: &str) -> Option<[i64; 7]> {
    if raw.len() > 128 {
        return None;
    }
    let fields: [i64; 7] = raw
        .split(',')
        .map(str::parse)
        .collect::<Result<Vec<_>, _>>()
        .ok()?
        .try_into()
        .ok()?;
    (fields[..3].iter().all(|n| *n >= 0) && fields.iter().all(|v| v.unsigned_abs() < 253402300800))
        .then_some(fields)
}

// Keep slow durable writes from filling the blocking pool. The job owns its
// permit until the database call returns, even if its RPC is cancelled.
async fn run_ingest(
    slots: Arc<tokio::sync::Semaphore>,
    job: impl FnOnce() -> Result<EventAck> + Send + 'static,
) -> std::result::Result<EventAck, Status> {
    let permit = slots.acquire_owned().await.map_err(internal)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        job()
    })
    .await
    .map_err(internal)?
    .map_err(|err| {
        if err.is::<rusqlite::Error>() {
            internal(err)
        } else {
            Status::failed_precondition("event batch or sequence rejected")
        }
    })
}

type Rpc<T> = std::result::Result<Response<T>, Status>;
fn internal(e: impl std::fmt::Display) -> Status {
    eprintln!("database or server error: {e}");
    Status::internal("server error")
}
impl App {
    fn available(c: &Connection, host: &str) -> rusqlite::Result<u64> {
        c.query_row("SELECT coalesce((SELECT max(j.version) FROM publish_job j JOIN bundle_targets t USING(version)
            WHERE t.host=h.id AND j.envelope IS NOT NULL AND h.capabilities_v2<>0),
            CASE WHEN h.min_domain=1 THEN (SELECT coalesce(max(version),0) FROM policies) ELSE h.version END)
            FROM hosts h WHERE h.id=?",[host],|r|r.get(0))
    }
    fn host<T>(&self, r: &Request<T>) -> std::result::Result<String, Status> {
        let certs = r
            .peer_certs()
            .ok_or_else(|| Status::unauthenticated("client certificate required"))?;
        let cert = certs
            .first()
            .ok_or_else(|| Status::unauthenticated("client certificate required"))?;
        self.read()
            .map_err(internal)?
            .query_row(
                "SELECT id FROM hosts WHERE fingerprint=?",
                [sha256(cert.as_ref())],
                |r| r.get(0),
            )
            .optional()
            .map_err(internal)?
            .ok_or_else(|| Status::unauthenticated("unknown host"))
    }
}
#[tonic::async_trait]
impl AgentGateway for App {
    async fn enroll(&self, r: Request<EnrollRequest>) -> Rpc<EnrollResponse> {
        let r = r.into_inner();
        if r.hostname.is_empty() {
            return Err(Status::invalid_argument("hostname required"));
        }
        let mut c = self.conn().map_err(internal)?;
        let tx = c.transaction().map_err(internal)?;
        if tx
            .execute(
                "DELETE FROM bootstrap_tokens WHERE hash=? AND expires>?",
                params![sha256(r.token.as_bytes()), now()],
            )
            .map_err(internal)?
            != 1
        {
            return Err(Status::permission_denied("invalid token"));
        }
        let id = hex::encode(keys::random().map_err(internal)?);
        let cert = self
            .keys
            .issue(&id, &r.csr)
            .map_err(|_| Status::invalid_argument("invalid CSR"))?;
        let der = cert.to_der().map_err(internal)?;
        tx.execute(
            "INSERT INTO hosts(id, hostname, computer_sid, computer_guid, fingerprint, status, seen)
             VALUES(?, ?, ?, ?, ?, ?, ?)",
            params![
                id, r.hostname, r.computer_sid, r.computer_guid, sha256(&der),
                serde_json::to_string(&r.capabilities).map_err(internal)?, now()
            ]
        ).map_err(internal)?;
        let first_bundle = Self::latest(&tx).map_err(internal)?.map(|(_, e)| e);
        tx.commit().map_err(internal)?;
        Ok(Response::new(EnrollResponse {
            result: Some(enroll_response::Result::Credentials(Credentials {
                host_id: id,
                certificate: cert.to_pem().map_err(internal)?,
                first_bundle,
            })),
        }))
    }
    async fn get_bundle(&self, r: Request<GetBundleRequest>) -> Rpc<GetBundleResponse> {
        let host = self.host(&r)?;
        let c = self.read().map_err(internal)?;
        let domain: u32 = c
            .query_row("SELECT min_domain FROM hosts WHERE id=?", [host], |row| {
                row.get(0)
            })
            .map_err(internal)?;
        if domain > 1 {
            return Err(Status::failed_precondition("host transitioned to v2"));
        }
        let latest = Self::latest(&c).map_err(internal)?;
        let v = r.into_inner().current_version;
        if v > latest.as_ref().map(|p| p.0).unwrap_or(0) {
            return Err(Status::failed_precondition("server version behind agent"));
        }
        Ok(Response::new(GetBundleResponse {
            result: Some(match latest {
                Some((n, e)) if n > v => get_bundle_response::Result::Bundle(e),
                _ => get_bundle_response::Result::NotModified(true),
            }),
        }))
    }
    async fn heartbeat(&self, r: Request<HeartbeatRequest>) -> Rpc<HeartbeatResponse> {
        let mut sample = Sample("heartbeat", std::time::Instant::now(), false);
        let metrics = r
            .metadata()
            .get("nal-health-v1")
            .and_then(|x| x.to_str().ok())
            .and_then(health);
        let host = self.host(&r)?;
        let mut r = r.into_inner();
        if r.nonce.is_empty() || r.nonce.len() > 256 {
            return Err(Status::invalid_argument("invalid nonce"));
        }
        let t = now();
        let count = r.receipts.len() + r.grant_receipts.len();
        let mut db = self.conn().map_err(internal)?;
        charge_rate(&db, &host, t, count)?;
        if count > 64 {
            return Err(Status::resource_exhausted("too many receipts"));
        }
        if r.receipts.iter().any(|v| {
            !common_policy::validate_receipt_phase(&v.phase)
                || v.error.len() > 1024
                || v.observed.len() > 16384
                || v.raw_sha256.len() > 32
                || v.version > i64::MAX as u64
        }) || r
            .grant_receipts
            .iter()
            .any(|v| !common_policy::validate_grant_receipt(v) || v.seq > i64::MAX as u64)
        {
            return Err(Status::invalid_argument("invalid receipt"));
        }
        let receipts = std::mem::take(&mut r.receipts);
        let grant_receipts = std::mem::take(&mut r.grant_receipts);
        if r.encoded_len() > 65536 {
            return Err(Status::invalid_argument("oversized heartbeat status"));
        }
        let c = db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(internal)?;
        let (revocations, ids) = self.revocations(&c).map_err(internal)?;
        let tok = common_crypto::sign_time_token(
            &self.keys.time.0,
            &self.keys.time.1,
            &TimeToken {
                host_id: host.clone(),
                server_time: t,
                expires_at: t + 300,
                nonce: r.nonce.clone(),
            },
        );
        common_crypto::verify_time_token(
            &tok,
            &common_crypto::Trust {
                roots: &[self.keys.root],
                revoked_key_ids: &ids,
                trusted_unix_seconds: t,
            },
            &host,
            &r.nonce,
        )
        .map_err(internal)?;
        let mut status = serde_json::to_value(&r).map_err(internal)?;
        if let Some(metrics) = metrics {
            status["telemetry_v1"] = serde_json::json!(metrics);
        }
        c.execute(
            "UPDATE hosts SET version=?,status=?,seen=?,capabilities_v2=? WHERE id=?",
            params![
                r.current_version,
                serde_json::to_string(&status).map_err(internal)?,
                t,
                r.capabilities_v2,
                host
            ],
        )
        .map_err(internal)?;
        for receipt in &receipts {
            let version = if receipt.phase == "recovery" {
                receipt
                    .version
                    .checked_sub(1)
                    .ok_or_else(|| Status::invalid_argument("invalid recovery version"))?
            } else {
                receipt.version
            };
            let raw=c.query_row("SELECT j.envelope FROM publish_job j JOIN bundle_targets t USING(version) WHERE t.host=? AND j.version=? AND j.envelope IS NOT NULL",params![host,version],|row|row.get::<_,Vec<u8>>(0)).optional().map_err(internal)?.ok_or_else(||Status::failed_precondition("unassigned bundle"))?;
            if receipt.phase == "recovery" {
                let manifest: bool = c
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM recovery_manifests WHERE version=?)",
                        [version],
                        |r| r.get(0),
                    )
                    .map_err(internal)?;
                if !manifest || receipt.raw_sha256 != sha256(&raw) {
                    return Err(Status::failed_precondition("unassigned recovery kit"));
                }
            }
            if matches!(
                receipt.phase.as_str(),
                "GrantInstalled" | "GrantConsumed" | "GrantFailed"
            ) {
                let report: serde_json::Value = serde_json::from_slice(&receipt.observed)
                    .map_err(|_| Status::invalid_argument("invalid grant receipt"))?;
                let id = report["grant_id"]
                    .as_str()
                    .ok_or_else(|| Status::invalid_argument("missing grant_id"))?;
                let grant_raw:Vec<u8>=c.query_row("SELECT envelope FROM signed_grant WHERE id=? AND host=? AND envelope IS NOT NULL",params![id,host],|r|r.get(0)).optional().map_err(internal)?.ok_or_else(||Status::failed_precondition("unknown grant"))?;
                let envelope = SignedEnvelope::decode(&grant_raw[..]).map_err(internal)?;
                let grant = m2::Grant::decode(&envelope.payload[..]).map_err(internal)?;
                if grant.policy_digest != sha256(&raw) || receipt.raw_sha256 != sha256(&grant_raw) {
                    return Err(Status::failed_precondition("grant receipt digest mismatch"));
                }
                if apply_grant_phase(&c, &host, id, &receipt.phase, &receipt.error, false)? {
                    audit_grant_receipt(&c, &host, id, &receipt.phase, &receipt.error, None)?;
                }
            }
            if receipt.phase == "acl-status" {
                let v: serde_json::Value = serde_json::from_slice(&receipt.observed)
                    .map_err(|_| Status::invalid_argument("invalid ACL status"))?;
                let id = v["rule_id"]
                    .as_str()
                    .ok_or_else(|| Status::invalid_argument("missing rule_id"))?;
                let revision = v["revision"]
                    .as_u64()
                    .ok_or_else(|| Status::invalid_argument("missing revision"))?;
                if !v["counts"].is_object() {
                    return Err(Status::invalid_argument("missing counts"));
                }
                let counts = &v["counts"];
                for key in [
                    "new_handle_io_denied",
                    "existing_open_handles",
                    "protected_children_excluded",
                    "other_rights_preserved",
                    "conflict_unrecovered",
                ] {
                    if counts[key].as_u64().is_none() {
                        return Err(Status::invalid_argument("incomplete ACL counts"));
                    }
                }
                let grant = c
                    .query_row(
                        "SELECT rule,state FROM acl_grants WHERE id=? AND host=?",
                        params![id, host],
                        |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?)),
                    )
                    .optional()
                    .map_err(internal)?;
                let (input, prior) =
                    grant.ok_or_else(|| Status::failed_precondition("unknown host ACL rule"))?;
                let rule = m2::AclRule::decode(&input[..]).map_err(internal)?;
                if revision != rule.revision {
                    return Err(Status::failed_precondition("ACL revision mismatch"));
                }
                let envelope = SignedEnvelope::decode(&raw[..]).map_err(internal)?;
                let bundle = m2::BundleV2::decode(&envelope.payload[..]).map_err(internal)?;
                if !bundle.acl.contains(&rule) {
                    let removed:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM jobs WHERE kind='revoke' AND input=? AND version=?)",params![input,version],|r|r.get(0)).map_err(internal)?;
                    if !removed {
                        // An agent rotates saved ACL observations and labels them
                        // with its current version, including older withdrawals.
                        // Ignore an exact known replay. It must never become evidence
                        // for the current policy or advance a revocation job.
                        let replay = receipt.version == r.current_version
                            && bundle.version == version
                            && rule.host == host
                            && matches!(prior.as_str(), "Revoking" | "Revoked" | "Partial")
                            && v["revoking"] == true
                            && receipt.error.is_empty()
                            && receipt.raw_sha256.is_empty()
                            && c.query_row(
                                "SELECT EXISTS(
                                   SELECT 1 FROM acl_status s
                                   JOIN bundle_targets t ON t.host=s.host
                                   JOIN publish_job p ON p.version=t.version
                                   JOIN jobs j ON j.version=p.version
                                   WHERE s.host=? AND s.rule_id=? AND s.revision=?
                                     AND CAST(s.observation AS BLOB)=?
                                     AND j.kind='revoke' AND j.input=? AND j.version<?
                                     AND p.state='Signed' AND p.envelope IS NOT NULL)",
                                params![host, id, revision, receipt.observed, input, version],
                                |row| row.get::<_, bool>(0),
                            )
                            .map_err(internal)?;
                        if replay {
                            continue;
                        }
                        return Err(Status::failed_precondition("rule not assigned to bundle"));
                    }
                }
                c.execute(
                    "INSERT OR REPLACE INTO acl_status VALUES(?,?,?,?,?,?)",
                    params![
                        host,
                        id,
                        revision,
                        counts.to_string(),
                        v["conflict_cursor"].as_str(),
                        v.to_string()
                    ],
                )
                .map_err(internal)?;
                if prior == "Revoking" && v["revoking"] == true && receipt.error.is_empty() {
                    let state = if counts["conflict_unrecovered"] != 0
                        || counts["protected_children_excluded"] != 0
                    {
                        "Partial"
                    } else if v["complete"] == true
                        && v["io_observation"]
                            .as_str()
                            .is_some_and(|s| s != "not_measured")
                    {
                        "Revoked"
                    } else {
                        "AwaitingVerification"
                    };
                    let changed = c
                        .execute(
                            "UPDATE jobs SET state=? WHERE kind='revoke' AND input=? AND version=?",
                            params![state, input, receipt.version],
                        )
                        .map_err(internal)?;
                    if changed == 1 && state != "AwaitingVerification" {
                        c.execute(
                            "UPDATE acl_grants SET state=? WHERE id=? AND host=?",
                            params![state, id, host],
                        )
                        .map_err(internal)?;
                    }
                }
            }
            let policy_phase = matches!(
                receipt.phase.as_str(),
                "Prepared" | "Applying" | "Applied" | "Partial" | "Failed"
            );
            if policy_phase {
                if receipt.raw_sha256 != sha256(&raw) {
                    return Err(Status::failed_precondition("receipt digest mismatch"));
                }
                let modes = if receipt.phase == "Applied"
                    && receipt.error.is_empty()
                    && r.current_version == receipt.version
                {
                    let envelope = SignedEnvelope::decode(&raw[..]).map_err(internal)?;
                    let bundle = m2::BundleV2::decode(&envelope.payload[..]).map_err(internal)?;
                    Some(serde_json::to_string(&bundle.collection_modes).map_err(internal)?)
                } else {
                    None
                };
                c.execute(
                    "UPDATE hosts SET min_domain=2, observed_modes=? WHERE id=?",
                    params![modes, host],
                )
                .map_err(internal)?;
                c.execute("DELETE FROM apply_receipt WHERE host=? AND version=? AND layer IN('Prepared','Applying','Applied','Partial','Failed')",params![host,receipt.version]).map_err(internal)?;
            }
            c.execute("INSERT OR REPLACE INTO apply_receipt(host,version,layer,observed,state) VALUES(?,?,?,?,?)",
              params![host, receipt.version, receipt.phase, receipt.encode_to_vec(), if receipt.error.is_empty(){&receipt.phase}else{&receipt.error}]
            ).map_err(internal)?;
            if policy_phase {
                let state:String=c.query_row("SELECT CASE WHEN sum(CASE WHEN r.state='Failed' OR (r.layer IS NOT NULL AND r.layer<>r.state) THEN 1 ELSE 0 END)>0 THEN 'Failed' WHEN sum(CASE WHEN r.state='Partial' THEN 1 ELSE 0 END)>0 THEN 'Partial' WHEN count(*)=sum(CASE WHEN r.state='Applied' THEN 1 ELSE 0 END) THEN 'Applied' ELSE 'Delivered' END FROM bundle_targets t LEFT JOIN apply_receipt r ON t.host=r.host AND t.version=r.version AND r.layer IN('Prepared','Applying','Applied','Partial','Failed') WHERE t.version=?",[receipt.version],|r|r.get(0)).map_err(internal)?;
                c.execute(
                    "UPDATE jobs SET state=? WHERE version=? AND kind<>'revoke'",
                    params![state, receipt.version],
                )
                .map_err(internal)?;
                let ring: String = c
                    .query_row("SELECT ring FROM hosts WHERE id=?", [&host], |r| r.get(0))
                    .map_err(internal)?;
                if c.execute(
                    "INSERT OR IGNORE INTO audited_phase VALUES(?,?,?)",
                    params![host, version, receipt.phase],
                )
                .map_err(internal)?
                    == 1
                {
                    crate::console::audit(&c,serde_json::json!({"ring":ring,"host":host,"version":receipt.version,"observed":receipt.phase,"error":receipt.error,"digest":hex::encode(&receipt.raw_sha256),"at":t})).map_err(|_|Status::internal("audit error"))?;
                }
            }
        }
        c.execute("DELETE FROM apply_receipt WHERE rowid IN (SELECT rowid FROM apply_receipt WHERE host=? ORDER BY rowid DESC LIMIT -1 OFFSET 1024)",[&host]).map_err(internal)?;
        let acked_grant_receipt_seq = accept_grants(&c, &host, &grant_receipts)?;
        let ack_hash = c
            .query_row("SELECT ack FROM hosts WHERE id=?", [&host], |r| r.get(0))
            .map_err(internal)?;
        let expected_version = Self::available(&c, &host).map_err(internal)?;
        c.commit().map_err(internal)?;
        sample.2 = true;
        Ok(Response::new(HeartbeatResponse {
            time_token: Some(tok),
            expected_version,
            ack_hash,
            revocations,
            acked_grant_receipt_seq,
        }))
    }
    async fn report_events(&self, r: Request<Streaming<EventBatch>>) -> Rpc<EventAck> {
        let mut sample = Sample("events", std::time::Instant::now(), false);
        let host = self.host(&r)?;
        let mut s = r.into_inner();
        let mut ack = None;
        while let Some(batch) = s.message().await? {
            let app = self.clone();
            let id = host.clone();
            ack =
                Some(run_ingest(self.ingest_slots.clone(), move || app.ingest(&id, batch)).await?);
        }
        let ack = ack.ok_or_else(|| Status::invalid_argument("empty stream"))?;
        sample.2 = true;
        Ok(Response::new(ack))
    }
    type WatchStream = std::pin::Pin<
        Box<dyn tokio_stream::Stream<Item = std::result::Result<Notification, Status>> + Send>,
    >;
    async fn watch(&self, r: Request<WatchRequest>) -> Rpc<Self::WatchStream> {
        let host = self.host(&r)?;
        let mut last = r.into_inner().current_version;
        let app = self.clone();
        let s = WatchStream::new(self.changes.subscribe()).filter_map(move |_| {
            let next = app.read().and_then(|c| Ok(Self::available(&c, &host)?));
            match next {
                Ok(version) if version > last => {
                    last = version;
                    Some(Ok(Notification {
                        result: Some(notification::Result::BundleAvailable(version)),
                    }))
                }
                Ok(_) => None,
                Err(e) => Some(Err(internal(e))),
            }
        });
        Ok(Response::new(Box::pin(s)))
    }
    async fn request_approval(&self, r: Request<ApprovalRequest>) -> Rpc<ApprovalTicket> {
        let host = self.host(&r)?;
        let r = r.into_inner();
        let legacy = r.action == 0
            && r.evidence.is_none()
            && r.acl_request.is_none()
            && r.args.is_empty()
            && r.argv_digest.is_empty()
            && r.revision == 0
            && r.client_nonce.is_empty()
            && r.session_correlation.is_empty()
            && r.requested_duration_seconds == 0;
        if legacy {
            if r.request_id.is_empty() || r.file_sha256.len() != 32 {
                return Err(Status::invalid_argument("invalid legacy request"));
            }
        } else {
            common_policy::validate_approval_request(&r).map_err(Status::invalid_argument)?;
            if r.acl_request.as_ref().is_some_and(|a| a.host != host) {
                return Err(Status::permission_denied("ACL host mismatch"));
            }
        }
        let raw = serde_json::to_string(&r).map_err(internal)?;
        let mut db = self.conn().map_err(internal)?;
        let tx = db.transaction().map_err(internal)?;
        let inserted=tx.execute("INSERT INTO approvals(id,host,state,request,revision) VALUES(?,?,'pending',?,?) ON CONFLICT(id) DO NOTHING",params![r.request_id,host,raw,r.revision]).map_err(internal)?;
        if inserted == 0 {
            let identical: bool = tx
                .query_row(
                    "SELECT host=? AND request=? FROM approvals WHERE id=?",
                    params![host, raw, r.request_id],
                    |row| row.get(0),
                )
                .map_err(internal)?;
            if !identical {
                return Err(Status::already_exists("request ID conflict"));
            }
        } else if !legacy {
            let path = r
                .evidence
                .as_ref()
                .map(|e| e.final_path.clone())
                .or_else(|| {
                    r.acl_request
                        .as_ref()
                        .map(|a| a.relative_components.join("\\"))
                })
                .unwrap_or_default();
            let t = now();
            tx.execute(
                "INSERT INTO approval_facts VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                params![
                    r.request_id,
                    r.revision,
                    r.action,
                    path,
                    serde_json::to_string(&r.args).map_err(internal)?,
                    r.argv_digest,
                    r.template_id,
                    r.evidence
                        .as_ref()
                        .map(Message::encode_to_vec)
                        .unwrap_or_default(),
                    serde_json::to_string(&r.acl_request).map_err(internal)?,
                    t,
                    t + 86400
                ],
            )
            .map_err(internal)?;
        }
        if inserted == 1 {
            if let Some(e) = &r.evidence {
                tx.execute("INSERT INTO discovery VALUES(?,?,?,?) ON CONFLICT(host,full_hash,kind) DO UPDATE SET last_seen=excluded.last_seen",params![host,e.full_sha256,e.kind,now()]).map_err(internal)?;
            }
        }
        tx.commit().map_err(internal)?;
        Ok(Response::new(ApprovalTicket {
            ticket_id: r.request_id,
        }))
    }
    async fn get_decision(&self, r: Request<GetDecisionRequest>) -> Rpc<GetDecisionResponse> {
        let host = self.host(&r)?;
        let q = r.into_inner();
        let mut c = self.conn().map_err(internal)?;
        let tx = c.transaction().map_err(internal)?;
        // The agent ignores a repeated revision. A timed-out pending request
        // projects one stable terminal revision without fabricating a decision.
        let sql = format!(
            "SELECT a.revision,a.review_state,g.envelope,a.note,j.error,a.review_state<>a.state
             FROM {APPROVAL_ROWS} a
             LEFT JOIN signed_grant g ON g.approval_id=a.id
             LEFT JOIN jobs j ON j.approval_id=a.id WHERE a.host=?2 AND a.id=?3"
        );
        let mut decision = tx
            .query_row(&sql, params![now(), host, q.request_id], |row| {
                let expired: bool = row.get(5)?;
                Ok(GetDecisionResponse {
                    revision: row.get::<_, u64>(0)? + u64::from(expired),
                    state: row.get(1)?,
                    raw_result: if expired {
                        Vec::new()
                    } else {
                        row.get::<_, Option<Vec<u8>>>(2)?.unwrap_or_default()
                    },
                    decision_note: row.get(3)?,
                    error_code: row.get::<_, Option<String>>(4)?.unwrap_or_default(),
                })
            })
            .optional()
            .map_err(internal)?
            .ok_or_else(|| Status::not_found("request"))?;
        if q.known_revision > decision.revision {
            return Err(Status::failed_precondition("revision ahead"));
        }
        if !decision.raw_result.is_empty() {
            let env = SignedEnvelope::decode(&decision.raw_result[..]).map_err(internal)?;
            let grant = m2::Grant::decode(&env.payload[..]).map_err(internal)?;
            if grant.exp <= now() {
                decision.raw_result.clear();
                if decision.state == "approved_grant" {
                    tx.execute(
                        "UPDATE approvals SET state='expired',revision=revision+1 WHERE id=?",
                        [&q.request_id],
                    )
                    .map_err(internal)?;
                    tx.execute("UPDATE jobs SET state='Expired' WHERE id=? AND state IN ('Signed','Delivered')",[&grant.grant_id]).map_err(internal)?;
                    decision.revision += 1;
                    decision.state = "expired".into();
                }
            } else {
                tx.execute(
                    "UPDATE jobs SET state='Delivered' WHERE id=? AND state='Signed'",
                    [&grant.grant_id],
                )
                .map_err(internal)?;
            }
        }
        tx.commit().map_err(internal)?;
        Ok(Response::new(decision))
    }
    async fn get_bundle_v2(&self, r: Request<GetBundleV2Request>) -> Rpc<GetBundleV2Response> {
        let host = self.host(&r)?;
        let q = r.into_inner();
        let found=self.read().map_err(internal)?.query_row("SELECT j.version,j.envelope FROM publish_job j JOIN bundle_targets t USING(version) JOIN hosts h ON h.id=t.host WHERE t.host=? AND t.generation=? AND h.capabilities_v2<>0 AND j.envelope IS NOT NULL ORDER BY j.version DESC LIMIT 1",params![host,q.generation],|row|Ok((row.get::<_,u64>(0)?,row.get::<_,Vec<u8>>(1)?))).optional().map_err(internal)?;
        let result = match found {
            Some((version, bytes)) if version > q.current_version => {
                let e = SignedEnvelope::decode(&bytes[..]).map_err(internal)?;
                let b = m2::BundleV2::decode(&e.payload[..]).map_err(internal)?;
                let bits: u64 = self
                    .read()
                    .map_err(internal)?
                    .query_row(
                        "SELECT capabilities_v2 FROM hosts WHERE id=?",
                        [&host],
                        |r| r.get(0),
                    )
                    .map_err(internal)?;
                if !(b.issued..b.expires).contains(&now())
                    || b.required_features
                        .iter()
                        .any(|i| !(1..=7).contains(i) || bits & (1 << (i - 1)) == 0)
                {
                    return Err(Status::failed_precondition("capability or time mismatch"));
                }
                get_bundle_v2_response::Result::RawEnvelope(bytes)
            }
            _ => get_bundle_v2_response::Result::NotModified(true),
        };
        Ok(Response::new(GetBundleV2Response {
            revocations: self
                .revocations(&*self.read().map_err(internal)?)
                .map_err(internal)?
                .0,
            result: Some(result),
        }))
    }
    async fn renew_cert(&self, r: Request<RenewRequest>) -> Rpc<RenewResponse> {
        let id = self.host(&r)?;
        let old = r.peer_certs().unwrap();
        let cert = self
            .keys
            .issue(&id, &r.into_inner().csr)
            .map_err(|_| Status::invalid_argument("invalid CSR"))?;
        if self
            .conn()
            .map_err(internal)?
            .execute(
                "UPDATE hosts SET fingerprint=? WHERE id=? AND fingerprint=?",
                params![
                    sha256(&cert.to_der().map_err(internal)?),
                    id,
                    sha256(old[0].as_ref())
                ],
            )
            .map_err(internal)?
            != 1
        {
            return Err(Status::aborted("already renewed"));
        }
        Ok(Response::new(RenewResponse {
            certificate: cert.to_pem().map_err(internal)?,
        }))
    }
    async fn upload_sample(&self, r: Request<Streaming<SampleChunk>>) -> Rpc<SampleAck> {
        self.host(&r)?;
        Err(Status::unimplemented("sample storage unavailable"))
    }
}

fn charge_rate(c: &Connection, host: &str, t: i64, count: usize) -> Result<(), Status> {
    let window = t / 60;
    let changed = c
        .execute(
            "INSERT INTO heartbeat_rate VALUES(?1,?2,1,?3)
     ON CONFLICT(host) DO UPDATE SET window=?2,
     requests=CASE WHEN window=?2 THEN requests+1 ELSE 1 END,
     receipts=CASE WHEN window=?2 THEN receipts+?3 ELSE ?3 END
     WHERE window<>?2 OR (requests<60 AND receipts+?3<=256)",
            params![host, window, count.min(65)],
        )
        .map_err(internal)?;
    if changed == 0 {
        return Err(Status::resource_exhausted("heartbeat rate limit"));
    }
    Ok(())
}

fn apply_grant_phase(
    c: &Connection,
    host: &str,
    id: &str,
    phase: &str,
    error: &str,
    multi_use: bool,
) -> Result<bool, Status> {
    let prior: String = c
        .query_row(
            "SELECT j.state FROM jobs j JOIN signed_grant g ON g.id=j.id WHERE j.id=? AND g.host=?",
            params![id, host],
            |row| row.get(0),
        )
        .optional()
        .map_err(internal)?
        .ok_or_else(|| Status::failed_precondition("unknown grant job"))?;
    if prior == phase {
        return Ok(false);
    }
    let valid = match (prior.as_str(), phase) {
        ("Signed" | "Delivered" | "Expired", "GrantInstalled")
        | ("GrantInstalled", "GrantConsumed" | "GrantFailed")
        | ("GrantConsumed", "GrantFailed") => true,
        ("GrantFailed", "GrantConsumed") => multi_use,
        _ => false,
    };
    if !valid {
        return Err(Status::failed_precondition("invalid grant transition"));
    }
    c.execute(
        "UPDATE jobs SET state=?,error=? WHERE id=?",
        params![phase, error, id],
    )
    .map_err(internal)?;
    Ok(true)
}

fn audit_grant_receipt(
    c: &Connection,
    host: &str,
    id: &str,
    phase: &str,
    error: &str,
    event: Option<&m2::GrantReceiptEvent>,
) -> Result<(), Status> {
    let ring: String = c
        .query_row("SELECT ring FROM hosts WHERE id=?", [host], |row| {
            row.get(0)
        })
        .map_err(internal)?;
    crate::console::audit(
        c,
        serde_json::json!({
            "ring":ring, "host":host, "job":id, "state":phase,
            "receipt":event,"error":error,"at":now()
        }),
    )
    .map_err(|_| Status::internal("audit error"))
}

fn accept_grants(
    c: &Connection,
    host: &str,
    events: &[m2::GrantReceiptEvent],
) -> Result<u64, Status> {
    let mut ack: u64 = c
        .query_row("SELECT grant_ack FROM hosts WHERE id=?", [host], |r| {
            r.get(0)
        })
        .map_err(internal)?;
    for e in events {
        let bytes = e.encode_to_vec();
        if e.seq <= ack && e.seq > ack.saturating_sub(4096) {
            let exact=c.query_row(
                "SELECT EXISTS(SELECT 1 FROM grant_receipts WHERE host=? AND seq=? AND event=?)",
                params![host,e.seq,bytes],|row|row.get::<_,bool>(0)
            ).map_err(internal)?;
            if !exact {
                return Err(Status::failed_precondition("conflicting or stale sequence"));
            }
            continue;
        }
        if e.seq > ack + 1 {
            return Err(Status::failed_precondition(
                "missing grant receipt sequence",
            ));
        }
        let raw:Vec<u8>=c.query_row("SELECT envelope FROM signed_grant WHERE id=? AND approval_id=? AND host=? AND envelope IS NOT NULL",params![e.grant_id,e.request_id,host],|r|r.get(0)).optional().map_err(internal)?.ok_or_else(||Status::failed_precondition("unassigned grant"))?;
        let envelope = SignedEnvelope::decode(&raw[..]).map_err(internal)?;
        let grant = m2::Grant::decode(&envelope.payload[..]).map_err(internal)?;
        if envelope.r#type != PayloadType::Grant as i32
            || grant.host != host
            || grant.grant_id != e.grant_id
            || grant.request_id != e.request_id
            || sha256(&raw).as_slice() != e.grant_envelope_sha256
        {
            return Err(Status::failed_precondition("grant digest mismatch"));
        }
        if e.seq <= ack {
            // v0.2.2 compacted repeated phases without auditing their full events.
            // Its historical host/grant/phase ACK remains a no-op. Prefer the exact
            // sequence when it exists, including when the replay changes the phase.
            let archived:Option<String>=c.query_row(
                "SELECT CASE WHEN json_extract(CAST(event AS TEXT),'$.receipt.seq')=?3
                             THEN json_extract(CAST(event AS TEXT),'$.receipt') END
                   FROM admin_audit_log
                  WHERE CASE WHEN json_valid(CAST(event AS TEXT)) THEN json_extract(CAST(event AS TEXT),'$.job') END=?1
                    AND json_extract(CAST(event AS TEXT),'$.host')=?2
                    AND (json_extract(CAST(event AS TEXT),'$.receipt.seq')=?3 OR json_extract(CAST(event AS TEXT),'$.state')=?4)
                  ORDER BY json_extract(CAST(event AS TEXT),'$.receipt.seq')=?3 DESC LIMIT 1",
                params![e.grant_id,host,e.seq,e.phase],|r|r.get(0)
            ).optional().map_err(internal)?.ok_or_else(||Status::failed_precondition("unknown historical grant phase"))?;
            if let Some(raw) = archived {
                let recorded: m2::GrantReceiptEvent =
                    serde_json::from_str(&raw).map_err(internal)?;
                if &recorded != e {
                    return Err(Status::failed_precondition(
                        "conflicting historical grant receipt",
                    ));
                }
            }
            continue;
        }
        // Bound durable audit growth by the number of events this signed grant can produce.
        let phase_limit = if e.phase == common_policy::GRANT_INSTALLED {
            1
        } else {
            grant.max_uses
        };
        let previous:u64=c.query_row(
            "SELECT count(*) FROM admin_audit_log
             WHERE CASE WHEN json_valid(CAST(event AS TEXT)) THEN json_extract(CAST(event AS TEXT),'$.job') END=?1
               AND json_extract(CAST(event AS TEXT),'$.receipt.phase')=?2",
            params![e.grant_id,e.phase],|row|row.get(0)
        ).map_err(internal)?;
        if previous >= u64::from(phase_limit) {
            return Err(Status::failed_precondition(
                "grant receipt exceeds signed use limit",
            ));
        }
        apply_grant_phase(c, host, &e.grant_id, &e.phase, &e.error, grant.max_uses > 1)?;
        audit_grant_receipt(c, host, &e.grant_id, &e.phase, &e.error, Some(e))?;
        c.execute(
            "INSERT INTO grant_receipts VALUES(?,?,?)",
            params![host, e.seq, bytes],
        )
        .map_err(internal)?;
        ack = e.seq;
    }
    if !events.is_empty() {
        c.execute(
            "UPDATE hosts SET grant_ack=? WHERE id=?",
            params![ack, host],
        )
        .map_err(internal)?;
        c.execute(
            "DELETE FROM grant_receipts WHERE host=? AND seq<=?",
            params![host, ack.saturating_sub(4096)],
        )
        .map_err(internal)?;
    }
    Ok(ack)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn cancelled_stream_retains_slot_until_blocking_write_finishes() -> Result<()> {
        let slots = Arc::new(tokio::sync::Semaphore::new(1));
        let (started, wait) = tokio::sync::oneshot::channel();
        let (resume, blocked) = std::sync::mpsc::channel();
        let call = tokio::spawn(run_ingest(slots.clone(), move || {
            let _ = started.send(());
            blocked.recv_timeout(std::time::Duration::from_secs(5))?;
            Ok(EventAck::default())
        }));
        wait.await?;
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        assert!(slots.try_acquire().is_err());
        resume.send(())?;
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            run_ingest(slots.clone(), || Ok(EventAck::default())),
        )
        .await??;
        assert_eq!(slots.available_permits(), 1);
        Ok(())
    }

    #[test]
    fn heartbeat_quotas_reset_per_host_and_minute() -> anyhow::Result<()> {
        let c = Connection::open_in_memory()?;
        for sql in [
            include_str!("../migrations/001.sql"),
            include_str!("../migrations/002_m2.sql"),
            include_str!("../migrations/003_security.sql"),
        ] {
            c.execute_batch(sql)?;
        }
        c.execute("INSERT INTO hosts(id,hostname,fingerprint,status,seen) VALUES('a','a',x'01','{}',0),('b','b',x'02','{}',0)",[])?;
        for _ in 0..4 {
            charge_rate(&c, "a", 120, 64)?;
        }
        assert!(charge_rate(&c, "a", 179, 1).is_err());
        for _ in 0..60 {
            charge_rate(&c, "b", 179, 0)?;
        }
        assert!(charge_rate(&c, "b", 179, 0).is_err());
        charge_rate(&c, "a", 180, 64)?;
        charge_rate(&c, "b", 180, 0)?;
        Ok(())
    }
}
