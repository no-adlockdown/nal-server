use anyhow::{ensure, Result};
use common_proto::{agent_gateway_client::AgentGatewayClient, *};
use openssl::{
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::X509Req,
};
use policy_server::{keys, now};
use serde_json::{json, Value};
use std::{
    fs,
    net::TcpListener,
    path::Path,
    process::{Child, Command},
    time::Duration,
};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};
const PASSWORD: &str = "test-only-admin-token-32-characters";
struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn start(dir: &Path, grpc: &str, admin: &str) -> Result<Server> {
    Ok(Server(
        Command::new(env!("CARGO_BIN_EXE_policy-server"))
            .arg("serve")
            .env("NAL_DB", dir.join("db"))
            .env("NAL_KEYS", dir.join("keys"))
            .env("NAL_AD_FIXTURE", dir.join("directory.json"))
            .env("NAL_ADMIN_TOKEN", PASSWORD)
            .env("NAL_GRPC_ADDR", grpc)
            .env("NAL_ADMIN_ADDR", admin)
            .env(
                "NAL_ADMIN_ORIGIN",
                format!("https://localhost:{}", admin.rsplit_once(':').unwrap().1),
            )
            .spawn()?,
    ))
}
fn rest(dir: &Path, addr: &str, method: &str, path: &str, payload: Option<&str>) -> Result<Value> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "--silent",
        "--show-error",
        "--fail",
        "--max-time",
        "3",
        "--noproxy",
        "*",
        "--cacert",
    ])
    .arg(dir.join("keys/ca.pem"))
    .args([
        "-X",
        method,
        "-H",
        &format!("authorization: Bearer {PASSWORD}"),
        "-H",
        "content-type: application/json",
    ]);
    if let Some(data) = payload {
        cmd.args(["--data-binary", data]);
    }
    let res = cmd.arg(format!("https://{addr}/{path}")).output()?;
    ensure!(
        res.status.success(),
        "{}",
        String::from_utf8_lossy(&res.stderr)
    );
    Ok(serde_json::from_slice(&res.stdout)?)
}
async fn ready(dir: &Path, addr: &str) -> Result<()> {
    for _ in 0..100 {
        if rest(dir, addr, "GET", "hosts", None).is_ok() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    anyhow::bail!("server startup failed")
}
async fn connect(
    addr: &str,
    ca: &[u8],
    id: Option<Identity>,
) -> Result<AgentGatewayClient<Channel>> {
    let mut tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca))
        .domain_name("localhost");
    if let Some(id) = id {
        tls = tls.identity(id)
    }
    Ok(AgentGatewayClient::new(
        Channel::from_shared(format!("https://{addr}"))?
            .tls_config(tls)?
            .connect()
            .await?,
    ))
}
#[tokio::test]
async fn enroll_publish_chain_restart() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    keys::init(&dir.join("keys"), &dir.join("offline"), "localhost")?;
    // Use localhost for the admin TLS hostname. Reserve both port numbers until allocated.
    let l1 = TcpListener::bind("127.0.0.1:0")?;
    let l2 = TcpListener::bind("127.0.0.1:0")?;
    let grpc = l1.local_addr()?.to_string();
    let admin = l2.local_addr()?.to_string();
    let url = format!("localhost:{}", l2.local_addr()?.port());
    drop((l1, l2));
    fs::write(
        dir.join("directory.json"),
        r#"[{"dn":"OU=Lab,DC=test","classes":["organizationalUnit"],"account":null,"sid":null}]"#,
    )?;
    let server = start(dir, &grpc, &admin)?;
    ready(dir, &url).await?;
    let denied = Command::new("curl")
        .args(["--silent", "--noproxy", "*", "--cacert"])
        .arg(dir.join("keys/ca.pem"))
        .args(["-o", "/dev/null", "-w", "%{http_code}"])
        .arg(format!("https://{url}/hosts"))
        .output()?;
    assert_eq!(denied.stdout, b"401");
    assert_eq!(rest(dir, &url, "POST", "ad/sync", None)?["count"], 1);
    assert_eq!(
        rest(dir, &url, "GET", "ad/principals", None)?[0]["dn"],
        "OU=Lab,DC=test"
    );
    let ca = fs::read(dir.join("keys/ca.pem"))?;
    let mut guest = connect(&grpc, &ca, None).await?;
    assert_eq!(
        guest
            .get_bundle(GetBundleRequest::default())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unauthenticated
    );
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut req = X509Req::builder()?;
    req.set_pubkey(&key)?;
    req.sign(&key, MessageDigest::sha256())?;
    let token = rest(dir, &url, "POST", "tokens", None)?["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let enrollment = EnrollRequest {
        token,
        hostname: "win-test".into(),
        csr: req.build().to_der()?,
        ..Default::default()
    };
    let mut invalid = enrollment.clone();
    invalid.csr.clear();
    assert!(guest.enroll(invalid).await.is_err());
    let Some(enroll_response::Result::Credentials(creds)) =
        guest.enroll(enrollment.clone()).await?.into_inner().result
    else {
        panic!("missing credentials")
    };
    assert!(guest.enroll(enrollment).await.is_err());
    let mut agent = connect(
        &grpc,
        &ca,
        Some(Identity::from_pem(
            creds.certificate.clone(),
            key.private_key_to_pem_pkcs8()?,
        )),
    )
    .await?;
    let mut request = ApprovalRequest {
        request_id: "42afe8c4-39c0-41d6-b08e-925c21645167".into(),
        user_sid: "S-1-5-21-1-2-3-1000".into(),
        file_sha256: vec![42; 32],
        template_id: "elev.app".into(),
        reason: "업무".into(),
        action: 3,
        evidence: Some(m2::Evidence {
            full_sha256: vec![42; 32],
            final_path: r"C:\Apps\work.exe".into(),
            volume_file_id: Some(m2::ObjectId {
                volume: 1,
                file_id: vec![8; 16],
            }),
            ..Default::default()
        }),
        session_correlation: vec![1],
        client_nonce: vec![2],
        args: vec!["한 글".into()],
        revision: 3,
        ..Default::default()
    };
    request.argv_digest = common_policy::compute_argv_digest(&request.args).to_vec();
    let mut changed = request.clone();
    changed.args = vec![];
    assert_eq!(
        agent.request_approval(changed).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        agent
            .request_approval(request.clone())
            .await?
            .into_inner()
            .ticket_id,
        "42afe8c4-39c0-41d6-b08e-925c21645167"
    );
    assert_eq!(
        agent
            .request_approval(request.clone())
            .await?
            .into_inner()
            .ticket_id,
        "42afe8c4-39c0-41d6-b08e-925c21645167"
    );
    request.reason = "changed".into();
    assert_eq!(
        agent.request_approval(request).await.unwrap_err().code(),
        tonic::Code::AlreadyExists
    );
    let decision = agent
        .get_decision(GetDecisionRequest {
            request_id: "42afe8c4-39c0-41d6-b08e-925c21645167".into(),
            known_revision: 0,
        })
        .await?
        .into_inner();
    assert_eq!((decision.revision, decision.state.as_str()), (3, "pending"));
    assert!(decision.raw_result.is_empty());
    assert!(matches!(
        agent
            .get_bundle_v2(GetBundleV2Request::default())
            .await?
            .into_inner()
            .result,
        Some(get_bundle_v2_response::Result::NotModified(true))
    ));
    let origin = format!("https://{url}");
    let curl = |path: &str, headers: &[String], body: Option<&str>| -> Result<(String, u16)> {
        let mut cmd = Command::new("curl");
        cmd.args(["--silent", "--show-error", "--noproxy", "*", "--cacert"])
            .arg(dir.join("keys/ca.pem"))
            .args(["--cookie"])
            .arg(dir.join("cookie"))
            .arg("--cookie-jar")
            .arg(dir.join("cookie"))
            .args([
                "-w",
                "\n%{http_code}",
                "-H",
                "content-type: application/json",
                "-H",
                "Sec-Fetch-Site: same-origin",
            ]);
        for h in headers {
            cmd.args(["-H", h]);
        }
        if let Some(data) = body {
            cmd.args(["--data", data]);
        }
        let response = cmd.arg(format!("{origin}/{path}")).output()?;
        ensure!(response.status.success(), "curl failed");
        let text = String::from_utf8(response.stdout)?;
        let (body, status) = text.rsplit_once('\n').unwrap();
        Ok((body.into(), status.parse()?))
    };
    let (html, status) = curl("", &[], None)?;
    assert_eq!(status, 200);
    assert!(html.contains("관리 콘솔"));
    assert_eq!(curl("api/v2/hosts", &[], None)?.1, 401);
    let payload = json!({"token":PASSWORD}).to_string();
    assert_eq!(
        curl(
            "api/v2/auth/login",
            &["Origin: https://foreign.example".into()],
            Some(&payload)
        )?
        .1,
        403
    );
    let (body, status) = curl(
        "api/v2/auth/login",
        &[format!("Origin: {origin}")],
        Some(&payload),
    )?;
    assert_eq!(status, 200);
    let csrf = serde_json::from_str::<Value>(&body)?["csrf"]
        .as_str()
        .unwrap()
        .to_owned();
    let (body, status) = curl("api/v2/approvals", &[], None)?;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body)?["items"][0]["args"][0],
        "한 글"
    );
    // A pending request created before upgrade must also reach a polling
    // agent as a new, stable terminal revision without an issued grant.
    let archived = "00000000-0000-4000-8000-000000000007";
    {
        let mut c = Connection::open(dir.join("db"))?;
        let tx = c.transaction()?;
        tx.execute(
            "INSERT INTO approvals(id,host,state,request,revision)
             SELECT ?1,host,state,json_set(request,'$.request_id',?1),revision FROM approvals WHERE id=?2",
            [archived, "42afe8c4-39c0-41d6-b08e-925c21645167"],
        )?;
        tx.execute(
            "INSERT INTO approval_facts SELECT ?1,rev,action,target_path,args_json,argv_digest,
             template_id,evidence,scope,unixepoch()-86400,unixepoch() FROM approval_facts WHERE approval_id=?2",
            [archived, "42afe8c4-39c0-41d6-b08e-925c21645167"],
        )?;
        tx.commit()?;
    }
    for known_revision in [3, 4] {
        let reply = agent
            .get_decision(GetDecisionRequest {
                request_id: archived.into(),
                known_revision,
            })
            .await?
            .into_inner();
        assert_eq!((reply.revision, reply.state.as_str()), (4, "expired"));
        assert!(reply.raw_result.is_empty() && reply.decision_note.is_empty());
    }
    let (body, status) = curl("api/v2/approvals?expired=true", &[], None)?;
    assert_eq!(status, 200);
    let archived_rows = serde_json::from_str::<Value>(&body)?["items"].clone();
    assert_eq!(archived_rows.as_array().unwrap().len(), 1);
    assert_eq!(archived_rows[0]["id"], archived);
    assert_eq!(archived_rows[0]["request_expired"], true);
    // Background deadline checks must not keep the admin session alive.
    {
        let c = Connection::open(dir.join("db"))?;
        let idle = now() + 120;
        c.execute("UPDATE admin_session SET idle_exp=?", [idle])?;
        let passive = ["X-NAL-Passive: 1".to_string()];
        assert_eq!(curl("api/v2/summary", &passive, None)?.1, 200);
        assert_eq!(
            c.query_row("SELECT idle_exp FROM admin_session", [], |r| r
                .get::<_, i64>(0))?,
            idle
        );
    }
    assert_eq!(
        curl("api/v2/ad/sync", &[format!("Origin: {origin}")], Some("{}"))?.1,
        403
    );
    let headers = [format!("Origin: {origin}"), format!("X-NAL-CSRF: {csrf}")];
    assert_eq!(curl("api/v2/ad/sync", &headers, Some("{}"))?.1, 200);
    assert_eq!(
        curl(
            "api/v2/approvals/42afe8c4-39c0-41d6-b08e-925c21645167/preview",
            &headers,
            Some(r#"{"action":"grant"}"#)
        )?
        .1,
        403
    );
    assert_eq!(curl("api/v2/auth/logout", &headers, Some("{}"))?.1, 204);
    assert_eq!(
        curl("api/v2/summary", &["X-NAL-Passive: 1".into()], None)?.1,
        401
    );
    assert_eq!(curl("api/v2/me", &[], None)?.1, 401);
    let policy = json!(Policy::default()).to_string();
    assert_eq!(
        rest(dir, &url, "POST", "policies/validate", Some(&policy))?["published"],
        false
    );
    for v in 1..=2 {
        assert_eq!(
            rest(dir, &url, "POST", "policies", Some(&policy))?["version"],
            v
        );
    }
    let Some(get_bundle_response::Result::Bundle(env)) = agent
        .get_bundle(GetBundleRequest::default())
        .await?
        .into_inner()
        .result
    else {
        panic!("missing bundle")
    };
    let root = ed25519_dalek::VerifyingKey::from_bytes(
        &fs::read(dir.join("keys/root.pub"))?.try_into().unwrap(),
    )?;
    let trust = common_crypto::Trust {
        roots: &[root],
        trusted_unix_seconds: now(),
        revoked_key_ids: &[],
    };
    assert_eq!(
        common_crypto::verify_bundle(&env, &trust, "default", 1)?.version,
        2
    );
    assert!(common_crypto::verify_bundle(&env, &trust, "default", 2).is_err());
    let mut corrupt = env;
    corrupt.payload.push(0);
    assert!(common_crypto::verify_bundle(&corrupt, &trust, "default", 0).is_err());
    assert!(agent
        .get_bundle(GetBundleRequest { current_version: 3 })
        .await
        .is_err());
    let mut batch = EventBatch {
        first_seq: 1,
        events: vec![Event {
            sequence: 1,
            path: "app.exe".into(),
            ..Default::default()
        }],
        prev_hash: vec![0; 32],
        ..Default::default()
    };
    batch.batch_hash = common_crypto::batch_digest(&batch).to_vec();
    for _ in 0..2 {
        assert_eq!(
            agent
                .report_events(tokio_stream::iter([batch.clone()]))
                .await?
                .into_inner()
                .last_seq,
            1
        )
    }
    let mut bad = batch.clone();
    bad.events[0].path = "tampered".into();
    assert!(agent
        .report_events(tokio_stream::iter([bad]))
        .await
        .is_err());
    let mut next = batch.clone();
    next.first_seq = 2;
    next.events[0].sequence = 2;
    next.batch_hash = common_crypto::batch_digest(&next).to_vec();
    assert!(agent
        .report_events(tokio_stream::iter([next.clone()]))
        .await
        .is_err());
    next.prev_hash = batch.batch_hash.clone();
    next.batch_hash = common_crypto::batch_digest(&next).to_vec();
    let ack = agent
        .report_events(tokio_stream::iter([next]))
        .await?
        .into_inner();
    let nonce = vec![1, 2, 3];
    let mut beat = tonic::Request::new(HeartbeatRequest {
        current_version: 2,
        nonce: nonce.clone(),
        ..Default::default()
    });
    beat.metadata_mut()
        .insert("nal-health-v1", "7,12,10,1,-2,3,4".parse()?);
    let hb = agent.heartbeat(beat).await?.into_inner();
    assert_eq!(hb.ack_hash, ack.ack_hash);
    let fresh_trust = common_crypto::Trust {
        trusted_unix_seconds: now(),
        ..trust
    };
    common_crypto::verify_time_token(
        &hb.time_token.unwrap(),
        &fresh_trust,
        &creds.host_id,
        &nonce,
    )?;
    assert_eq!(
        rest(dir, &url, "GET", "hosts", None)?[0]["status"]["telemetry_v1"][4],
        -2
    );
    drop(server);
    let _second = start(dir, &grpc, &admin)?;
    ready(dir, &url).await?;
    let mut restarted = connect(
        &grpc,
        &ca,
        Some(Identity::from_pem(
            creds.certificate.clone(),
            key.private_key_to_pem_pkcs8()?,
        )),
    )
    .await?;
    let replay = restarted
        .report_events(tokio_stream::iter([batch.clone()]))
        .await?
        .into_inner();
    assert_eq!(replay.last_seq, 1);
    assert_eq!(replay.ack_hash, batch.batch_hash);
    assert_eq!(
        rest(dir, &url, "GET", "events", None)?
            .as_array()
            .unwrap()
            .len(),
        2
    );
    // A newly polled channel can return 65 events before an anchor exists.
    let mut initial = EventBatch {
        first_seq: 3,
        prev_hash: ack.ack_hash,
        events: (3..=67)
            .map(|sequence| Event {
                sequence,
                provider: "Microsoft-Windows-AppLocker".into(),
                event_id: 8006,
                timestamp: now(),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    initial.batch_hash = common_crypto::batch_digest(&initial).to_vec();
    for _ in 0..2 {
        let result = restarted
            .report_events(tokio_stream::iter([initial.clone()]))
            .await?
            .into_inner();
        assert_eq!(result.last_seq, 67);
        assert_eq!(result.ack_hash, initial.batch_hash);
    }
    assert_eq!(
        rest(dir, &url, "GET", "events", None)?
            .as_array()
            .unwrap()
            .len(),
        67
    );
    assert_eq!(rest(dir, &url, "GET", "hosts", None)?[0]["version"], 2);
    assert_eq!(
        rest(dir, &url, "POST", "policies", Some(&policy))?["version"],
        3
    );
    // Unknown outer fields disappear on protobuf re-encoding. Keep them in both fixtures.
    use prost::Message;
    use rusqlite::{params, Connection};
    let keys = keys::Keys::load(&dir.join("keys"))?;
    let bundle = m2::BundleV2 {
        schema_major: 2,
        group_id: "default".into(),
        host_ids: vec![creds.host_id.clone()],
        version: 4,
        target_generation: 1,
        issued: now(),
        expires: now() + 1200,
        recovery_manifest_digest: vec![0; 32],
        required_features: vec![1],
        ..Default::default()
    };
    let mut bundle_bytes =
        common_crypto::sign_bundle_v2(&keys.v2.0, &keys.v2.1, &bundle).encode_to_vec();
    bundle_bytes.extend_from_slice(&[0xa0, 0x06, 1]);
    let request_id = "42afe8c4-39c0-41d6-b08e-925c21645167";
    let c = Connection::open(dir.join("db"))?;
    let request: ApprovalRequest = serde_json::from_str(&c.query_row(
        "SELECT request FROM approvals WHERE id=?",
        [request_id],
        |r| r.get::<_, String>(0),
    )?)?;
    let e = request.evidence.as_ref().unwrap();
    let digest = openssl::sha::sha256(&bundle_bytes);
    let grant = m2::Grant {
        grant_id: "5d104365-c135-4ee5-b45a-54c586e03c57".into(),
        request_id: request_id.into(),
        host: creds.host_id.clone(),
        user_sid: request.user_sid.clone(),
        full_sha256: e.full_sha256.clone(),
        argv_digest: request.argv_digest.clone(),
        template_id: request.template_id.clone(),
        policy_digest: digest.to_vec(),
        nbf: now(),
        exp: now() + 300,
        max_uses: 1,
        action: 3,
        flow: 2,
        require_staging: true,
        target_path: e.final_path.clone(),
        target_volume_file_id: e.volume_file_id.clone(),
        ..Default::default()
    };
    let mut grant_bytes =
        common_crypto::sign_grant(&keys.grant.0, &keys.grant.1, &grant).encode_to_vec();
    grant_bytes.extend_from_slice(&[0xa0, 0x06, 1]);
    c.execute(
        "INSERT INTO publish_job VALUES(4,NULL,?,?,'Signed',?)",
        params![
            openssl::sha::sha256(&bundle.encode_to_vec()),
            bundle.encode_to_vec(),
            bundle_bytes
        ],
    )?;
    c.execute("INSERT INTO bundle_targets VALUES(?,1,4)", [&creds.host_id])?;
    c.execute(
        "INSERT INTO decision VALUES(?,?,?,4,'{}',?,?)",
        params![
            request_id,
            request.user_sid,
            "S-1-5-21-1-2-3-1002",
            digest,
            now()
        ],
    )?;
    c.execute(
        "INSERT INTO signed_grant VALUES(?,?,?,?,?,'approved_grant')",
        params![
            grant.grant_id,
            request_id,
            creds.host_id,
            grant.encode_to_vec(),
            grant_bytes
        ],
    )?;
    c.execute(
        "UPDATE approvals SET state='approved_grant',revision=4 WHERE id=?",
        [request_id],
    )?;
    c.execute(
        "INSERT INTO jobs(id,kind,input,state,approval_id) VALUES(?,'grant',?,'Signed',?)",
        params![grant.grant_id, grant.encode_to_vec(), request_id],
    )?;
    let active = agent
        .heartbeat(HeartbeatRequest {
            current_version: 3,
            capabilities_v2: 127,
            nonce: vec![3],
            ..Default::default()
        })
        .await?
        .into_inner();
    assert_eq!(active.expected_version, 4);
    let response = agent
        .get_bundle_v2(GetBundleV2Request {
            current_version: 3,
            generation: 1,
        })
        .await?
        .into_inner();
    assert_eq!(
        response.result,
        Some(get_bundle_v2_response::Result::RawEnvelope(bundle_bytes))
    );
    let decision = agent
        .get_decision(GetDecisionRequest {
            request_id: request_id.into(),
            known_revision: 3,
        })
        .await?
        .into_inner();
    assert_eq!(decision.raw_result, grant_bytes);
    agent
        .heartbeat(HeartbeatRequest {
            current_version: 4,
            capabilities_v2: 127,
            nonce: vec![5],
            receipts: vec![internal::v2::Receipt {
                version: 4,
                raw_sha256: digest.to_vec(),
                phase: "Applied".into(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await?;
    assert_eq!(
        agent
            .get_bundle(GetBundleRequest::default())
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    let heartbeat = |receipts, grant_receipts| HeartbeatRequest {
        nonce: vec![7],
        current_version: 4,
        capabilities_v2: 127,
        receipts,
        grant_receipts,
        ..Default::default()
    };
    let receipt = |phase: &str, version| internal::v2::Receipt {
        phase: phase.into(),
        version,
        raw_sha256: digest.to_vec(),
        ..Default::default()
    };
    for (batch, code) in [
        (vec![receipt("unknown", 4)], tonic::Code::InvalidArgument),
        (
            vec![receipt("Prepared", 7)],
            tonic::Code::FailedPrecondition,
        ),
        (
            vec![receipt("recovery", 5)],
            tonic::Code::FailedPrecondition,
        ),
        (
            vec![internal::v2::Receipt {
                observed: vec![0; 16385],
                ..receipt("Applied", 4)
            }],
            tonic::Code::InvalidArgument,
        ),
        (
            vec![internal::v2::Receipt {
                error: "x".repeat(1025),
                ..receipt("Failed", 4)
            }],
            tonic::Code::InvalidArgument,
        ),
        (
            vec![receipt("Prepared", 4); 65],
            tonic::Code::ResourceExhausted,
        ),
    ] {
        assert_eq!(
            agent
                .heartbeat(heartbeat(batch, vec![]))
                .await
                .unwrap_err()
                .code(),
            code
        );
    }
    let installed = m2::GrantReceiptEvent {
        seq: 1,
        grant_id: grant.grant_id.clone(),
        request_id: request_id.into(),
        grant_envelope_sha256: openssl::sha::sha256(&grant_bytes).to_vec(),
        phase: "GrantInstalled".into(),
        occurred_at_unix: now() as u64,
        ..Default::default()
    };
    let consumed = m2::GrantReceiptEvent {
        seq: 2,
        phase: "GrantConsumed".into(),
        ..installed.clone()
    };
    for batch in [
        vec![consumed.clone()],
        vec![m2::GrantReceiptEvent {
            seq: 1,
            ..consumed.clone()
        }],
        vec![m2::GrantReceiptEvent {
            request_id: grant.grant_id.clone(),
            ..installed.clone()
        }],
        vec![
            installed.clone(),
            m2::GrantReceiptEvent {
                grant_envelope_sha256: vec![8; 32],
                ..consumed.clone()
            },
        ],
    ] {
        assert!(agent.heartbeat(heartbeat(vec![], batch)).await.is_err());
        assert_eq!(
            c.query_row("SELECT count(*) FROM grant_receipts", [], |r| r
                .get::<_, u64>(0))?,
            0
        );
    }
    // A single-use launch can fail after the durable debit. Concurrent retries
    // of the entire batch must return the same ACK and ledger entries.
    let failure = m2::GrantReceiptEvent {
        seq: 3,
        phase: "GrantFailed".into(),
        error: "launch failed".into(),
        ..installed.clone()
    };
    let req = heartbeat(vec![], vec![installed.clone(), consumed.clone(), failure]);
    let mut second = agent.clone();
    let (first, duplicate) = tokio::join!(agent.heartbeat(req.clone()), second.heartbeat(req));
    for response in [first?, duplicate?] {
        assert_eq!(response.into_inner().acked_grant_receipt_seq, 3);
    }
    assert_eq!(
        c.query_row("SELECT count(*) FROM grant_receipts", [], |r| r
            .get::<_, u64>(0))?,
        3
    );
    for invalid in [
        m2::GrantReceiptEvent {
            seq: 2,
            ..installed.clone()
        },
        m2::GrantReceiptEvent {
            seq: 4,
            ..installed.clone()
        },
        m2::GrantReceiptEvent { seq: 4, ..consumed },
    ] {
        assert_eq!(
            agent
                .heartbeat(heartbeat(vec![], vec![invalid]))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::FailedPrecondition
        );
    }

    let request2 = "d0b01340-af80-4d83-80c1-d88dd9be8637";
    let grant2 = m2::Grant {
        grant_id: "0587b448-ca70-4504-b805-a86911dd87de".into(),
        request_id: request2.into(),
        max_uses: 4,
        ..grant.clone()
    };
    let raw2 = common_crypto::sign_grant(&keys.grant.0, &keys.grant.1, &grant2).encode_to_vec();
    c.execute(
        "INSERT INTO approvals(id,host,state,request) VALUES(?,?,'approved_grant','{}')",
        params![request2, creds.host_id],
    )?;
    c.execute(
        "INSERT INTO decision VALUES(?,'requester','operator',1,'{}',?,?)",
        params![request2, digest, now()],
    )?;
    c.execute(
        "INSERT INTO signed_grant VALUES(?,?,?,?,?,'approved_grant')",
        params![
            grant2.grant_id,
            request2,
            creds.host_id,
            grant2.encode_to_vec(),
            raw2
        ],
    )?;
    c.execute(
        "INSERT INTO jobs(id,kind,input,state,approval_id) VALUES(?,'grant',?,'Delivered',?)",
        params![grant2.grant_id, grant2.encode_to_vec(), request2],
    )?;
    let start = m2::GrantReceiptEvent {
        seq: 4,
        grant_id: grant2.grant_id.clone(),
        request_id: request2.into(),
        grant_envelope_sha256: openssl::sha::sha256(&raw2).to_vec(),
        phase: "GrantInstalled".into(),
        occurred_at_unix: now() as u64,
        ..Default::default()
    };
    // Installation was already acknowledged when the broker attempted the launch.
    assert_eq!(
        agent
            .heartbeat(heartbeat(vec![], vec![start.clone()]))
            .await?
            .into_inner()
            .acked_grant_receipt_seq,
        4
    );
    let debit = m2::GrantReceiptEvent {
        seq: 5,
        phase: "GrantConsumed".into(),
        ..start.clone()
    };
    let failure = m2::GrantReceiptEvent {
        seq: 6,
        phase: "GrantFailed".into(),
        error: "execution failed".into(),
        ..start.clone()
    };
    assert!(agent
        .heartbeat(heartbeat(vec![], vec![failure.clone()]))
        .await
        .is_err());
    for _ in 0..2 {
        let ack = agent
            .heartbeat(heartbeat(vec![], vec![debit.clone(), failure.clone()]))
            .await?
            .into_inner()
            .acked_grant_receipt_seq;
        assert_eq!(ack, 6);
    }
    assert_eq!(
        c.query_row(
            "SELECT error FROM jobs WHERE id=?",
            [&grant2.grant_id],
            |r| r.get::<_, String>(0)
        )?,
        "execution failed"
    );
    assert!(agent
        .heartbeat(heartbeat(
            vec![],
            vec![m2::GrantReceiptEvent {
                seq: 7,
                ..start.clone()
            }]
        ))
        .await
        .is_err());
    let mut expected = vec![start.clone(), debit.clone(), failure];
    let launches: Vec<_> = (7..=9)
        .map(|seq| m2::GrantReceiptEvent {
            seq,
            pid: Some(1000 + seq as u32),
            occurred_at_unix: debit.occurred_at_unix + seq,
            ..debit.clone()
        })
        .collect();
    for _ in 0..2 {
        assert_eq!(
            agent
                .heartbeat(heartbeat(vec![], launches.clone()))
                .await?
                .into_inner()
                .acked_grant_receipt_seq,
            9
        );
    }
    expected.extend(launches);
    for invalid in [
        m2::GrantReceiptEvent { seq: 10, ..start },
        m2::GrantReceiptEvent { seq: 10, ..debit },
    ] {
        assert!(agent
            .heartbeat(heartbeat(vec![], vec![invalid]))
            .await
            .is_err());
    }
    // The permanent hash chain retains each sequence, timestamp and PID exactly once.
    let mut audit=c.prepare("SELECT json_extract(CAST(event AS TEXT),'$.receipt') FROM admin_audit_log
        WHERE json_extract(CAST(event AS TEXT),'$.job')=? AND json_type(CAST(event AS TEXT),'$.receipt')='object' ORDER BY seq")?;
    let records = audit
        .query_map([&grant2.grant_id], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let recorded = records
        .iter()
        .map(|v| serde_json::from_str::<m2::GrantReceiptEvent>(v))
        .collect::<serde_json::Result<Vec<_>>>()?;
    assert_eq!(recorded, expected);
    // Model the retention boundary without issuing thousands of signed jobs.
    c.execute(
        "UPDATE hosts SET grant_ack=5000 WHERE id=?",
        [&creds.host_id],
    )?;
    c.execute("DELETE FROM grant_receipts WHERE host=?", [&creds.host_id])?;
    assert_eq!(
        agent
            .heartbeat(heartbeat(vec![], vec![expected[5].clone()]))
            .await?
            .into_inner()
            .acked_grant_receipt_seq,
        5000
    );
    let conflict = m2::GrantReceiptEvent {
        pid: Some(42),
        ..expected[5].clone()
    };
    assert_eq!(
        agent
            .heartbeat(heartbeat(vec![], vec![conflict]))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );

    let rule = m2::AclRule {
        rule_id: "72d5daa5-3707-44b0-912b-ffef75f411f8".into(),
        host: creds.host_id.clone(),
        revision: 1,
        ..Default::default()
    };
    let manifest = common_crypto::sign_recovery_manifest(
        &keys.recovery.0,
        &keys.recovery.1,
        &m2::RecoveryManifest {
            normal_bundle_version: 6,
            recovery_bundle_version: 7,
            host_ids: vec![creds.host_id.clone()],
            ..Default::default()
        },
    )
    .encode_to_vec();
    let next = m2::BundleV2 {
        recovery_manifest_digest: openssl::sha::sha256(&manifest).to_vec(),
        version: 6,
        acl: vec![rule.clone()],
        ..bundle.clone()
    };
    let envelope = common_crypto::sign_bundle_v2(&keys.v2.0, &keys.v2.1, &next).encode_to_vec();
    c.execute(
        "INSERT INTO publish_job VALUES(6,NULL,?,?, 'Signed',?)",
        params![
            openssl::sha::sha256(&next.encode_to_vec()),
            next.encode_to_vec(),
            envelope
        ],
    )?;
    c.execute("INSERT INTO hosts(id,hostname,fingerprint,status,seen) VALUES('other','other',x'01','{}',0)",[])?;
    c.execute("INSERT INTO bundle_targets VALUES('other',1,6)", [])?;
    let applied = internal::v2::Receipt {
        raw_sha256: openssl::sha::sha256(&envelope).to_vec(),
        ..receipt("Applied", 6)
    };
    assert!(agent
        .heartbeat(heartbeat(vec![applied], vec![]))
        .await
        .is_err());
    c.execute("INSERT INTO bundle_targets VALUES(?,1,6)", [&creds.host_id])?;
    c.execute(
        "INSERT INTO acl_grants VALUES(?,?,?,'Published')",
        params![rule.rule_id, creds.host_id, rule.encode_to_vec()],
    )?;
    c.execute("INSERT INTO recovery_manifests VALUES(6,?)", [&manifest])?;
    agent
        .heartbeat(heartbeat(
            vec![internal::v2::Receipt {
                raw_sha256: openssl::sha::sha256(&envelope).to_vec(),
                ..receipt("recovery", 7)
            }],
            vec![],
        ))
        .await?;
    let counts = json!({"new_handle_io_denied":0,"existing_open_handles":0,"protected_children_excluded":0,"other_rights_preserved":0,"conflict_unrecovered":0});
    let acl = internal::v2::Receipt {
        observed: serde_json::to_vec(
            &json!({"rule_id":rule.rule_id,"revision":1,"counts":counts}),
        )?,
        ..receipt("acl-status", 6)
    };
    agent
        .heartbeat(heartbeat(vec![acl.clone()], vec![]))
        .await?;
    assert!(agent
        .heartbeat(heartbeat(
            vec![internal::v2::Receipt { version: 4, ..acl }],
            vec![]
        ))
        .await
        .is_err());
    c.execute("WITH RECURSIVE n(v) AS (VALUES(1) UNION ALL SELECT v+1 FROM n WHERE v<1030) INSERT INTO apply_receipt SELECT ?,v,'legacy',x'00','legacy' FROM n",[&creds.host_id])?;
    agent
        .heartbeat(heartbeat(vec![receipt("Applied", 4)], vec![]))
        .await?;
    assert_eq!(
        c.query_row(
            "SELECT count(*) FROM apply_receipt WHERE host=?",
            [&creds.host_id],
            |r| r.get::<_, usize>(0)
        )?,
        1024
    );
    assert_eq!(
        c.query_row(
            "SELECT count(*) FROM apply_receipt WHERE host=? AND layer='Applied'",
            [&creds.host_id],
            |r| r.get::<_, usize>(0)
        )?,
        1
    );
    let set = m2::RevocationSet {
        epoch: 2,
        revoked_key_ids: vec!["retired".into()],
        issued_at_unix: now() as u64 - 1,
        expires_at_unix: now() as u64 + 300,
    };
    let template = dir.join("revocation.json");
    let signed = dir.join("revocation.pb");
    fs::write(&template, serde_json::to_vec(&set)?)?;
    keys::sign_revocations(&dir.join("offline"), &template, &signed)?;
    let raw = fs::read(&signed)?;
    let app = policy_server::App::open(&dir.join("db"), &dir.join("keys"))?;
    app.register_revocations(&raw)?;
    app.register_revocations(&raw)?;
    let expected = Some(m2::SignedRevocationSet::decode(&raw[..])?);
    assert_eq!(
        agent
            .heartbeat(heartbeat(vec![], vec![]))
            .await?
            .into_inner()
            .revocations,
        expected
    );
    assert_eq!(
        agent
            .get_bundle_v2(GetBundleV2Request {
                current_version: 4,
                generation: 1
            })
            .await?
            .into_inner()
            .revocations,
        expected
    );
    let root = ed25519_dalek::SigningKey::from_bytes(
        &fs::read(dir.join("offline/root.key"))?.try_into().unwrap(),
    );
    for bad in [
        m2::RevocationSet {
            epoch: 1,
            ..set.clone()
        },
        m2::RevocationSet {
            revoked_key_ids: vec![],
            ..set.clone()
        },
        m2::RevocationSet {
            epoch: 3,
            issued_at_unix: 1,
            expires_at_unix: 2,
            ..set.clone()
        },
    ] {
        assert!(app
            .register_revocations(&common_crypto::sign_revocation_set(&root, &bad)?.encode_to_vec())
            .is_err());
    }
    // The agent keeps reporting withdrawn rules with the latest policy version.
    // Only a previously stored observation can be ignored on the later heartbeat.
    let mut current_digest = Vec::new();
    for version in [8, 10] {
        let removed = m2::BundleV2 {
            version,
            acl: vec![],
            ..bundle.clone()
        };
        let raw = common_crypto::sign_bundle_v2(&keys.v2.0, &keys.v2.1, &removed).encode_to_vec();
        current_digest = openssl::sha::sha256(&raw).to_vec();
        c.execute(
            "INSERT INTO publish_job VALUES(?,NULL,?,?,'Signed',?)",
            params![
                version,
                openssl::sha::sha256(&removed.encode_to_vec()),
                removed.encode_to_vec(),
                raw
            ],
        )?;
        c.execute(
            "INSERT INTO bundle_targets VALUES(?,1,?)",
            params![creds.host_id, version],
        )?;
    }
    c.execute(
        "UPDATE acl_grants SET state='Revoking' WHERE id=?",
        [&rule.rule_id],
    )?;
    c.execute(
        "INSERT INTO jobs(id,kind,input,state,version) VALUES('withdraw','revoke',?,'Queued',8)",
        [rule.encode_to_vec()],
    )?;
    let withdrawn = internal::v2::Receipt {
        observed: serde_json::to_vec(
            &json!({"rule_id": rule.rule_id, "revision": 1, "counts": counts, "revoking": true}),
        )?,
        raw_sha256: vec![],
        ..receipt("acl-status", 8)
    };
    let later = internal::v2::Receipt {
        version: 10,
        ..withdrawn.clone()
    };
    let beat = |r: internal::v2::Receipt| HeartbeatRequest {
        current_version: 10,
        ..heartbeat(vec![r], vec![])
    };
    // A matching past job alone is insufficient.
    assert_eq!(
        agent
            .heartbeat(beat(later.clone()))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::FailedPrecondition
    );
    agent
        .heartbeat(HeartbeatRequest {
            current_version: 8,
            ..heartbeat(vec![withdrawn], vec![])
        })
        .await?;
    let applied_now = internal::v2::Receipt {
        raw_sha256: current_digest,
        ..receipt("Applied", 10)
    };
    agent
        .heartbeat(HeartbeatRequest {
            current_version: 10,
            ..heartbeat(vec![later.clone(), applied_now], vec![])
        })
        .await?;
    let job_state: String =
        c.query_row("SELECT state FROM jobs WHERE id='withdraw'", [], |row| {
            row.get(0)
        })?;
    assert_eq!(job_state, "AwaitingVerification");
    assert_eq!(
        c.query_row(
            "SELECT count(*) FROM apply_receipt WHERE host=? AND version=10 AND layer='acl-status'",
            [&creds.host_id],
            |r| r.get::<_, usize>(0)
        )?,
        0
    );
    let mut with_error = later.clone();
    with_error.error = "fresh observation failed".into();
    assert_eq!(
        agent.heartbeat(beat(with_error)).await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
    let mut changed: Value = serde_json::from_slice(&later.observed)?;
    changed["complete"] = json!(true);
    let mut altered = later.clone();
    altered.observed = serde_json::to_vec(&changed)?;
    assert_eq!(
        agent.heartbeat(beat(altered)).await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
    c.execute(
        "DELETE FROM bundle_targets WHERE host=? AND version=8",
        [&creds.host_id],
    )?;
    assert_eq!(
        agent.heartbeat(beat(later)).await.unwrap_err().code(),
        tonic::Code::FailedPrecondition
    );
    let time_key = KeyCert::decode(&keys.time.1.certificate[..])?.key_id;
    let revoked = m2::RevocationSet {
        epoch: 3,
        revoked_key_ids: vec![time_key],
        ..set
    };
    let valid = common_crypto::sign_revocation_set(&root, &revoked)?;
    let mut bad = valid.clone();
    bad.signature[0] ^= 1;
    assert!(app.register_revocations(&bad.encode_to_vec()).is_err());
    app.register_revocations(&valid.encode_to_vec())?;
    assert!(agent.heartbeat(heartbeat(vec![], vec![])).await.is_err());
    Ok(())
}

#[tokio::test]
async fn t17_ldaps_password_bind_certificate_and_role_revocation() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let keydir = dir.join("keys");
    keys::init(&keydir, &dir.join("offline"), "localhost")?;
    let ldap_port = dir.join("ldap.port");
    let _directory = Server(
        Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/directory.py"
            ))
            .arg(&keydir)
            .arg(&ldap_port)
            .spawn()?,
    );
    let mut port = String::new();
    for _ in 0..100 {
        if let Ok(s) = fs::read_to_string(&ldap_port) {
            if !s.is_empty() {
                port = s;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    ensure!(!port.is_empty(), "LDAPS fixture did not start");
    let file = dir.join("directory.json");
    let mut principals = json!([
        {"dn":"CN=alice","classes":["user"],"sid":"S-1-5-21-1-2-3-1000","primary_group":513},
        {"dn":"CN=domain users","classes":["group"],"sid":"S-1-5-21-1-2-3-513","group_type":-2147483646i64,"member_of":["CN=audit"]},
        {"dn":"CN=audit","classes":["group"],"sid":"S-1-5-21-1-2-3-2000","group_type":-2147483646i64}
    ]);
    fs::write(&file, serde_json::to_vec(&principals)?)?;
    let l1 = TcpListener::bind("127.0.0.1:0")?;
    let l2 = TcpListener::bind("127.0.0.1:0")?;
    let grpc = l1.local_addr()?;
    let admin = l2.local_addr()?;
    let url = format!("localhost:{}", admin.port());
    drop((l1, l2));
    let launch = |host: &str| -> Result<Server> {
        Ok(Server(
            Command::new(env!("CARGO_BIN_EXE_policy-server"))
                .arg("serve")
                .env("NAL_KEYS", &keydir)
                .env("NAL_DB", dir.join("db"))
                .env("NAL_ADMIN_TOKEN", PASSWORD)
                .env("NAL_ADMIN_ADDR", admin.to_string())
                .env("NAL_GRPC_ADDR", grpc.to_string())
                .env("NAL_ADMIN_ORIGIN", format!("https://{url}"))
                .env("NAL_AD_FIXTURE", &file)
                .env("NAL_AUDITOR_GROUP_SID", "S-1-5-21-1-2-3-2000")
                .env("NAL_LDAP_URL", format!("ldaps://{host}:{port}"))
                .env("NAL_LDAP_BIND_DN", "CN=sync")
                .env("NAL_LDAP_BASE_DN", "DC=test")
                .env("NAL_LDAP_PASSWORD", "service")
                .env("SSL_CERT_FILE", keydir.join("ca.pem"))
                .spawn()?,
        ))
    };
    let request = |path: &str, body: Option<Value>, csrf: &str| -> Result<(u16, Value)> {
        let mut cmd = Command::new("curl");
        cmd.args([
            "--silent",
            "--show-error",
            "--max-time",
            "10",
            "--noproxy",
            "*",
            "--cacert",
        ])
        .arg(keydir.join("ca.pem"))
        .arg("-b")
        .arg(dir.join("cookie"))
        .arg("-c")
        .arg(dir.join("cookie"))
        .args([
            "-H",
            &format!("Origin: https://{url}"),
            "-H",
            &format!("X-NAL-CSRF: {csrf}"),
            "-H",
            "content-type: application/json",
            "-H",
            "Sec-Fetch-Site: same-origin",
            "-w",
            "\n%{http_code}",
        ]);
        if let Some(b) = body {
            cmd.args(["--data", &b.to_string()]);
        }
        let out = cmd.arg(format!("https://{url}/api/v2/{path}")).output()?;
        ensure!(out.status.success(), "curl failed");
        let text = String::from_utf8(out.stdout)?;
        let (data, status) = text.rsplit_once('\n').unwrap();
        Ok((status.parse()?, serde_json::from_str(data)?))
    };
    let login = |account: &str, password: &str| {
        request(
            "auth/login",
            Some(json!({"account":account,"password":password})),
            "",
        )
    };
    let wrong = launch("127.0.0.1")?;
    ready(dir, &url).await?;
    assert_eq!(login("alice", "user-password")?.0, 401);
    drop(wrong);
    let _server = launch("localhost")?;
    ready(dir, &url).await?;
    for (account, password) in [
        ("alice", ""),
        ("alice", "bad"),
        ("locked", "user-password"),
        ("disabled", "user-password"),
        ("alice*)(x=y", "user-password"),
    ] {
        assert_eq!(login(account, password)?.0, 401);
    }
    let (status, session) = login("alice", "user-password")?;
    assert_eq!(status, 200);
    assert_eq!(session["role"], "Auditor");
    let csrf = session["csrf"].as_str().unwrap();
    assert_eq!(request("me", None, csrf)?.0, 200);
    assert_eq!(
        request(
            "policies/publish",
            Some(json!({"preview_digest":"none"})),
            csrf
        )?
        .0,
        403
    );
    assert_eq!(
        request(
            "approvals/r1/decision",
            Some(json!({"decision":"grant","preview_digest":"none","reason":"r"})),
            csrf
        )?
        .0,
        403
    );
    principals[1]["member_of"] = json!([]);
    fs::write(&file, serde_json::to_vec(&principals)?)?;
    rest(dir, &url, "POST", "ad/sync", None)?;
    assert_eq!(request("me", None, csrf)?.0, 401);
    Ok(())
}

#[tokio::test]
#[ignore = "isolated backup and failback drill; requires Python 3.11+"]
async fn recovery_drill() -> Result<()> {
    use std::time::Instant;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let keys = dir.join("keys");
    keys::init(&keys, &dir.join("offline"), "localhost")?;
    fs::write(dir.join("directory.json"), "[]")?;
    let a = TcpListener::bind("127.0.0.1:0")?;
    let b = TcpListener::bind("127.0.0.1:0")?;
    let grpc = a.local_addr()?.to_string();
    let admin = b.local_addr()?.to_string();
    let url = format!("localhost:{}", b.local_addr()?.port());
    drop((a, b));
    let mut server = start(dir, &grpc, &admin)?;
    ready(dir, &url).await?;
    let ca = fs::read(keys.join("ca.pem"))?;
    let mut guest = connect(&grpc, &ca, None).await?;
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut req = X509Req::builder()?;
    req.set_pubkey(&key)?;
    req.sign(&key, MessageDigest::sha256())?;
    let token = rest(dir, &url, "POST", "tokens", None)?["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let Some(enroll_response::Result::Credentials(creds)) = guest
        .enroll(EnrollRequest {
            token,
            hostname: "demo".into(),
            csr: req.build().to_der()?,
            ..Default::default()
        })
        .await?
        .into_inner()
        .result
    else {
        anyhow::bail!("enrollment")
    };
    let mut prev = vec![0; 32];
    let stale = rest(dir, &url, "POST", "tokens", None)?["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let snapshot = |args: &[&str]| -> Result<String> {
        let result = Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../deploy/snapshot.py"
            ))
            .args(args)
            .current_dir(dir)
            .output()?;
        ensure!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        Ok(String::from_utf8(result.stdout)?.trim().to_string())
    };
    for seq in 1..=2 {
        let mut client = connect(
            &grpc,
            &ca,
            Some(Identity::from_pem(
                creds.certificate.clone(),
                key.private_key_to_pem_pkcs8()?,
            )),
        )
        .await?;
        let mut batch = EventBatch {
            first_seq: seq,
            prev_hash: prev,
            events: vec![Event {
                sequence: seq,
                timestamp: now(),
                ..Default::default()
            }],
            ..Default::default()
        };
        batch.batch_hash = common_crypto::batch_digest(&batch).to_vec();
        prev = client
            .report_events(tokio_stream::iter([batch.clone()]))
            .await?
            .into_inner()
            .ack_hash;
        assert_eq!(
            rest(
                dir,
                &url,
                "POST",
                "policies",
                Some(&json!(Policy::default()).to_string())
            )?["version"],
            seq
        );
        // Keep an authentic older snapshot. Only the role and signed revocation
        // state change between this checkpoint and the snapshot we restore.
        use prost::Message;
        let db_path = dir.join("db");
        let old = format!("prior-{seq}");
        let mut db = rusqlite::Connection::open(&db_path)?;
        let tx = db.transaction()?;
        tx.execute(
            "INSERT INTO role_binding VALUES('demo','Auditor','default')",
            [],
        )?;
        tx.execute("INSERT INTO admin_session VALUES(randomblob(32),'demo',randomblob(32),?1,?1,'demo','Auditor','[]')",[now()+3600])?;
        let prev_hash:Vec<u8>=tx.query_row("SELECT coalesce((SELECT hash FROM admin_audit_log ORDER BY seq DESC LIMIT 1),zeroblob(32))",[],|r|r.get(0))?;
        let event =
            serde_json::to_vec(&json!({"ring":"default","version":seq,"observed":"Applied"}))?;
        let head = openssl::sha::sha256(&[prev_hash.as_slice(), event.as_slice()].concat());
        tx.execute(
            "INSERT INTO admin_audit_log(event,prev_hash,hash) VALUES(?,?,?)",
            rusqlite::params![event, prev_hash, head],
        )?;
        let receipt = format!("synthetic-{seq}").into_bytes();
        tx.execute(
            "INSERT INTO apply_receipt VALUES(?,?,'Applied',?,'Applied')",
            rusqlite::params![creds.host_id, seq, receipt],
        )?;
        tx.commit()?;
        let prior = snapshot(&["backup", "db", &old])?;
        let (prior_sha, prior_floor) = prior.split_once(' ').unwrap();
        db.execute("DELETE FROM role_binding WHERE group_sid='demo'", [])?;
        drop(db);
        let root = ed25519_dalek::SigningKey::from_bytes(
            &fs::read(dir.join("offline/root.key"))?.try_into().unwrap(),
        );
        let signed = common_crypto::sign_revocation_set(
            &root,
            &m2::RevocationSet {
                epoch: seq,
                revoked_key_ids: (1..=seq).map(|v| v.to_string()).collect(),
                issued_at_unix: now() as u64 - 1,
                expires_at_unix: now() as u64 + 3600,
            },
        )?
        .encode_to_vec();
        policy_server::App::open(&db_path, &keys)?.register_revocations(&signed)?;
        let copy = format!("copy-{seq}");
        let began = Instant::now();
        let saved = snapshot(&["backup", "db", &copy])?;
        let (sha, _) = saved.split_once(' ').unwrap();
        drop(server);
        let down = Instant::now();
        let floor = snapshot(&["checkpoint", "db"])?;
        fs::rename(dir.join("db"), dir.join(format!("old-{seq}")))?;
        for suffix in ["-wal", "-shm"] {
            let path = dir.join(format!("db{suffix}"));
            if path.exists() {
                fs::rename(path, dir.join(format!("old-{seq}{suffix}")))?;
            }
        }
        assert!(snapshot(&["restore", &copy, "db", "bad", &floor]).is_err());
        assert!(snapshot(&["restore", &copy, "db", sha, "stale"]).is_err());
        assert_ne!(prior_floor, floor);
        let err = snapshot(&["restore", &old, "db", prior_sha, &floor]).unwrap_err();
        assert!(err.to_string().contains("external checkpoint mismatch"));
        assert!(!db_path.exists());
        snapshot(&["restore", &copy, "db", sha, &floor])?;
        assert!(snapshot(&["restore", &copy, "db", sha, &floor]).is_err());
        server = start(dir, &grpc, &admin)?;
        ready(dir, &url).await?;
        let mut resumed = connect(
            &grpc,
            &ca,
            Some(Identity::from_pem(
                creds.certificate.clone(),
                key.private_key_to_pem_pkcs8()?,
            )),
        )
        .await?;
        assert_eq!(
            resumed
                .report_events(tokio_stream::iter([batch]))
                .await?
                .into_inner()
                .ack_hash,
            prev
        );
        assert_eq!(
            rest(dir, &url, "GET", "events", None)?
                .as_array()
                .unwrap()
                .len(),
            seq as usize
        );
        assert!(matches!(
            resumed
                .get_bundle(GetBundleRequest {
                    current_version: seq
                })
                .await?
                .into_inner()
                .result,
            Some(get_bundle_response::Result::NotModified(true))
        ));
        let db = rusqlite::Connection::open(dir.join("db"))?;
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM bootstrap_tokens WHERE hash=?",
                [openssl::sha::sha256(stale.as_bytes())],
                |r| r.get::<_, usize>(0)
            )?,
            0
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM role_binding", [], |r| r
                .get::<_, usize>(0))?,
            0
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM admin_session", [], |r| r
                .get::<_, usize>(0))?,
            0
        );
        assert_eq!(
            db.query_row("SELECT raw FROM revocations WHERE epoch=?", [seq], |r| r
                .get::<_, Vec<u8>>(0))?,
            signed
        );
        assert_eq!(
            db.query_row("SELECT hash FROM admin_audit_log WHERE seq=?", [seq], |r| r
                .get::<_, Vec<u8>>(0))?,
            head
        );
        assert_eq!(
            db.query_row(
                "SELECT observed FROM apply_receipt WHERE version=?",
                [seq],
                |r| r.get::<_, Vec<u8>>(0)
            )?,
            receipt
        );
        drop(db);
        println!(
            "transition={seq} snapshot_age_ms={} reconnect_ms={}",
            down.duration_since(began).as_millis(),
            down.elapsed().as_millis()
        );
    }
    Ok(())
}

/// Scheduler latency is included. Missing ACKs, duplicates and invisible events fail the run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "1000 loopback mTLS clients, 120 seconds, requires file descriptor limit > 2048"]
async fn transport_load() -> Result<()> {
    use std::time::Instant;
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    keys::init(&dir.join("keys"), &dir.join("offline"), "localhost")?;
    fs::write(dir.join("directory.json"), "[]")?;
    let a = TcpListener::bind("127.0.0.1:0")?;
    let b = TcpListener::bind("127.0.0.1:0")?;
    let grpc = a.local_addr()?.to_string();
    let admin = b.local_addr()?.to_string();
    let url = format!("localhost:{}", b.local_addr()?.port());
    drop((a, b));
    let _server = start(dir, &grpc, &admin)?;
    ready(dir, &url).await?;
    let ca = fs::read(dir.join("keys/ca.pem"))?;
    let mut guest = connect(&grpc, &ca, None).await?;
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let tokens = policy_server::App::open(&dir.join("db"), &dir.join("keys"))?;
    let mut clients = Vec::new();
    let mut ids = std::collections::HashMap::new();
    for n in 0..1000 {
        let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
        let mut req = X509Req::builder()?;
        req.set_pubkey(&key)?;
        req.sign(&key, MessageDigest::sha256())?;
        let Some(enroll_response::Result::Credentials(creds)) = guest
            .enroll(EnrollRequest {
                token: tokens.token()?,
                hostname: format!("demo-{n}"),
                csr: req.build().to_der()?,
                ..Default::default()
            })
            .await?
            .into_inner()
            .result
        else {
            anyhow::bail!("enrollment")
        };
        ids.insert(creds.host_id, n as u64);
        clients.push(
            connect(
                &grpc,
                &ca,
                Some(Identity::from_pem(
                    creds.certificate,
                    key.private_key_to_pem_pkcs8()?,
                )),
            )
            .await?,
        );
    }
    drop(tokens);
    let query = |path: &str, login: bool| -> Result<Value> {
        let mut cmd = Command::new("curl");
        cmd.args([
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "5",
            "--noproxy",
            "*",
            "--cacert",
        ])
        .arg(dir.join("keys/ca.pem"))
        .arg("-b")
        .arg(dir.join("session"))
        .arg("-c")
        .arg(dir.join("session"));
        if login {
            cmd.args([
                "-H",
                &format!("Origin: https://{url}"),
                "-H",
                "Sec-Fetch-Site: same-origin",
                "-H",
                "content-type: application/json",
                "--data",
                &json!({"token":PASSWORD}).to_string(),
            ]);
        }
        let response = cmd.arg(format!("https://{url}/api/v2/{path}")).output()?;
        ensure!(
            response.status.success(),
            "console request failed (curl {:?})",
            response.status.code()
        );
        Ok(serde_json::from_slice(&response.stdout)?)
    };
    query("auth/login", true)?;
    let seconds: u64 = std::env::var("NAL_TEST_SECONDS")
        .unwrap_or_else(|_| "120".into())
        .parse()?;
    ensure!((10..=3600).contains(&seconds) && seconds % 10 == 0);
    let rate: u64 = std::env::var("NAL_TEST_EPS")
        .unwrap_or_else(|_| "100".into())
        .parse()?;
    ensure!(matches!(rate, 100 | 110));
    let total = seconds * rate;
    let offset = move |index: u64| Duration::from_nanos(index * 1_000_000_000 / rate);
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    };
    let accepted = Arc::new(AtomicU64::new(0));
    let start = Instant::now() + Duration::from_millis(100);
    let mut tasks = tokio::task::JoinSet::new();
    for (i, mut client) in clients.into_iter().enumerate() {
        let accepted = accepted.clone();
        tasks.spawn(async move {
            let mut previous = vec![0; 32];
            let mut delays = vec![];
            for index in (i as u64..total).step_by(1000) {
                let seq = index / 1000 + 1;
                let due = start + offset(index);
                tokio::time::sleep_until(due.into()).await;
                let mut batch = EventBatch {
                    first_seq: seq,
                    prev_hash: previous,
                    events: vec![Event {
                        sequence: seq,
                        timestamp: now(),
                        path: "setup.msi".into(),
                        event_id: 8006,
                        provider: "Microsoft-Windows-AppLocker".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                };
                batch.batch_hash = common_crypto::batch_digest(&batch).to_vec();
                previous = batch.batch_hash.clone();
                let ack = tokio::time::timeout(
                    Duration::from_secs(30),
                    client.report_events(tokio_stream::iter([batch])),
                )
                .await??
                .into_inner();
                ensure!(
                    ack.last_seq == seq && ack.ack_hash == previous,
                    "wrong acknowledgement"
                );
                delays.push(due.elapsed().as_micros());
                accepted.fetch_add(1, Ordering::Relaxed);
            }
            Ok::<_, anyhow::Error>(delays)
        });
    }
    let mut seen = std::collections::HashSet::new();
    let mut visible = vec![];
    let mut polls = 0;
    let mut peak_pending = 0;
    let mut continuations = 0;
    let limit: u64 = std::env::var("NAL_TEST_PAGE_SIZE")
        .unwrap_or_else(|_| "100".into())
        .parse()?;
    ensure!((25..=100).contains(&limit));
    let filter = format!("events?limit={limit}&target=setup&outcome=audit");
    while seen.len() < total as usize && start.elapsed() < Duration::from_secs(seconds + 10) {
        tokio::time::sleep(Duration::from_millis(400)).await;
        // In this isolated DB all rows match the same filter and are append-only.
        // Follow older pages to the previous poll's overlap before reading the head again.
        let mut path = filter.clone();
        let mut cursor = i64::MAX;
        loop {
            let page = query(&path, false)?;
            let mut overlap = false;
            polls += 1;
            let scheduled =
                ((start.elapsed().as_nanos() * u128::from(rate) / 1_000_000_000) as u64 + 1)
                    .min(total);
            peak_pending =
                peak_pending.max(scheduled.saturating_sub(accepted.load(Ordering::Relaxed)));
            for item in page["items"].as_array().unwrap() {
                let host = ids[item["host"].as_str().unwrap()];
                let seq = item["event"]["sequence"].as_u64().unwrap();
                if seen.insert((host, seq)) {
                    let index = (seq - 1) * 1000 + host;
                    ensure!(
                        index < total && item["event"]["received_at"].is_i64(),
                        "unexpected event"
                    );
                    let due = start + offset(index);
                    visible.push(due.elapsed().as_micros());
                } else {
                    overlap = true;
                }
            }
            if overlap || start.elapsed() >= Duration::from_secs(seconds + 10) {
                break;
            }
            let Some(next) = page["next_cursor"].as_i64() else {
                break;
            };
            ensure!(next > 0 && next < cursor, "invalid event cursor");
            cursor = next;
            continuations += 1;
            path = format!("{filter}&cursor={cursor}");
        }
    }
    let mut acked = vec![];
    while let Some(result) = tasks.join_next().await {
        acked.extend(result??);
    }
    let elapsed = start.elapsed().as_secs_f64();
    println!(
        "input_eps={rate} continuations={continuations} peak_sampled_pending_ack={peak_pending} final_pending_ack={}",
        total - accepted.load(Ordering::Relaxed)
    );
    visible.sort_unstable();
    acked.sort_unstable();
    let stored = rusqlite::Connection::open(dir.join("db"))?.query_row(
        "SELECT count(*) FROM audit_events",
        [],
        |r| r.get::<_, u64>(0),
    )?;
    println!("planned={total} stored={stored} acked={} visible={} polls={polls} elapsed={elapsed:.3} eps={:.3}",acked.len(),visible.len(),total as f64/elapsed);
    assert_eq!(stored, total);
    assert_eq!(acked.len(), total as usize);
    assert_eq!(visible.len(), total as usize);
    let p95 = total as usize * 95 / 100 - 1;
    println!(
        "scheduled_to_ack_us={} scheduled_to_filtered_read_us={} max_read_us={}",
        acked[p95],
        visible[p95],
        visible.last().unwrap()
    );
    assert!(visible[p95] <= 60_000_000);
    if rate == 110 {
        assert!(total as f64 / elapsed >= 100.0);
    }
    Ok(())
}
