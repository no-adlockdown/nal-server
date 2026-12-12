use super::*;
use crate::console::*;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use common_proto::m2::BundleV2;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct Inventory {
    #[serde(default)]
    verified_sid_publishers: Vec<m2::RuleV2>,
    #[serde(default)]
    managed_roots: Vec<m2::ManagedRoot>,
    #[serde(default)]
    strict_root_ids: Vec<String>,
    group: String,
    build_profile: String,
    elevated_sid: String,
    base_inventory_ids: Vec<String>,
    protected_dirs: Vec<String>,
    trusted_paths: Vec<String>,
    writable_or_staging_dirs: Vec<String>,
}
fn inventory() -> std::result::Result<BTreeMap<String, Inventory>, Error> {
    let p = std::env::var("NAL_HOST_INVENTORY")
        .map_err(|_| fail(StatusCode::CONFLICT, "HostInventoryRequired"))?;
    serde_json::from_slice(&std::fs::read(p).map_err(db)?).map_err(db)
}
pub(crate) fn floor(c: &Connection) -> rusqlite::Result<u64> {
    c.query_row("SELECT max(coalesce((SELECT max(version) FROM policies),0),coalesce((SELECT max(version)+1 FROM publish_job),0))",[],|r|r.get(0))
}
#[derive(Deserialize)]
pub(crate) struct Draft {
    bundle: BundleV2,
    #[serde(default)]
    recovery_manifest_hex: String,
}
fn compile(b: &mut BundleV2) -> std::result::Result<Value, Error> {
    let hosts = inventory()?;
    if b.host_ids.is_empty() {
        return Err(invalid());
    }
    let mut artifacts = Vec::new();
    let mut diff = Vec::new();
    for id in &b.host_ids {
        let h = hosts
            .get(id)
            .filter(|h| h.group == b.group_id)
            .ok_or_else(denied)?;
        if b.roots
            .iter()
            .filter(|r| r.host == *id)
            .any(|r| !h.managed_roots.contains(r))
        {
            return Err(fail(
                StatusCode::UNPROCESSABLE_ENTITY,
                "UnverifiedManagedRoot",
            ));
        }
        if b.acl
            .iter()
            .filter(|a| a.host == *id && a.coverage == "strict")
            .any(|a| !h.strict_root_ids.contains(&a.root_id))
        {
            return Err(fail(
                StatusCode::UNPROCESSABLE_ENTITY,
                "BlockedUnmanagedAclWriter",
            ));
        }
        let profile = policy_compiler::CompileProfile {
            build_profile: &h.build_profile,
            elevated_sid: &h.elevated_sid,
            base_inventory_ids: &h.base_inventory_ids,
            verified_sid_publishers: &h.verified_sid_publishers,
            protected_dirs: &h.protected_dirs,
            trusted_paths: &h.trusted_paths,
            writable_or_staging_dirs: &h.writable_or_staging_dirs,
        };
        let preview = policy_compiler::preview_v2(b, &profile)
            .map_err(|e| fail(StatusCode::UNPROCESSABLE_ENTITY, &e))?;
        for p in preview.projections {
            diff.push(json!({"host":id,"rule":p.rule.id,"wdac":p.wdac,"applocker":p.applocker_action,"sids":p.applocker_sids,"broker":p.broker_execution}))
        }
        for art in preview.artifacts {
            if !artifacts.contains(&art) {
                artifacts.push(art)
            }
        }
    }
    b.artifacts = artifacts;
    Ok(json!(diff))
}
fn policy_diff(
    c: &Connection,
    b: &BundleV2,
    projections: Value,
) -> std::result::Result<Value, Error> {
    let mut hosts = Vec::new();
    for host in &b.host_ids {
        let input:Option<Vec<u8>>=c.query_row("SELECT j.immutable_input FROM publish_job j JOIN bundle_targets t USING(version) WHERE t.host=? AND j.envelope IS NOT NULL ORDER BY j.version DESC LIMIT 1",[host],|r|r.get(0)).optional().map_err(db)?;
        let before = input
            .as_deref()
            .map(BundleV2::decode)
            .transpose()
            .map_err(db)?
            .unwrap_or_default();
        let removed: Vec<_> = before
            .rules
            .iter()
            .filter(|r| !b.rules.contains(r))
            .collect();
        let added: Vec<_> = b
            .rules
            .iter()
            .filter(|r| !before.rules.contains(r))
            .collect();
        let acl_before: Vec<_> = before
            .acl
            .iter()
            .filter(|a| a.host == *host && !b.acl.contains(a))
            .collect();
        let acl_after: Vec<_> = b
            .acl
            .iter()
            .filter(|a| a.host == *host && !before.acl.contains(a))
            .collect();
        hosts.push(json!({"host":host,"from":before.version,"to":b.version,
            "removed_or_replaced":removed,"added_or_replaced":added,"acl_removed":acl_before,"acl_added":acl_after,
            "collection_modes":{"before":before.collection_modes,"after":b.collection_modes},
            "retained_admin_sids":{"before":before.retained_admin_sids,"after":b.retained_admin_sids},
            "enforce_local_admins":{"before":before.enforce_local_admins,"after":b.enforce_local_admins}}));
    }
    Ok(json!({"hosts":hosts,"projections":projections}))
}
pub(crate) async fn preview_policy(
    State(w): State<Web>,
    Extension(actor): Extension<Actor>,
    Json(mut draft): Json<Draft>,
) -> Api {
    if !permits(&actor, "publish") {
        return Err(denied());
    }
    if !actor.rings.contains(&draft.bundle.group_id) {
        return Err(denied());
    }
    for host in &draft.bundle.host_ids {
        if require_host(&*w.app.read().map_err(db)?, &actor, host)? != draft.bundle.group_id {
            return Err(denied());
        }
    }
    let last = floor(&*w.app.read().map_err(db)?).map_err(db)?;
    if last >= i64::MAX as u64 - 1 {
        return Err(invalid());
    }
    draft.bundle.version = last + 1;
    let manifest = hex::decode(draft.recovery_manifest_hex).map_err(|_| invalid())?;
    draft.bundle.recovery_manifest_digest = if manifest.is_empty() {
        vec![0; 32]
    } else {
        sha256(&manifest).to_vec()
    };
    let projections = compile(&mut draft.bundle)?;
    let diff = policy_diff(&*w.app.read().map_err(db)?, &draft.bundle, projections)?;
    let input = draft.bundle.encode_to_vec();
    let digest = hex::encode(sha256(
        &serde_json::to_vec(&json!([
            actor.sid,
            hex::encode(sha256(&input)),
            hex::encode(sha256(&manifest))
        ]))
        .map_err(db)?,
    ));
    let c = w.app.conn().map_err(db)?;
    c.execute("DELETE FROM policy_preview WHERE expires<=?", [now()])
        .map_err(db)?;
    c.execute(
        "INSERT OR REPLACE INTO policy_preview VALUES(?,?,?,?,?,?)",
        params![
            digest,
            actor.sid,
            input,
            manifest,
            now() + 900,
            draft.bundle.group_id
        ],
    )
    .map_err(db)?;
    Ok(Json(
        json!({"preview_digest":digest,"revision":last,"layer_diff":diff,"bundle":draft.bundle}),
    )
    .into_response())
}
#[derive(Deserialize)]
pub(crate) struct Publish {
    preview_digest: String,
}
pub(crate) async fn publish_policy(
    State(w): State<Web>,
    Extension(actor): Extension<Actor>,
    h: HeaderMap,
    Json(p): Json<Publish>,
) -> Api {
    publication(w, actor, h, p, None)
}
pub(crate) async fn enforce(
    State(w): State<Web>,
    Extension(actor): Extension<Actor>,
    Path(ring): Path<String>,
    h: HeaderMap,
    Json(p): Json<Publish>,
) -> Api {
    publication(w, actor, h, p, Some(ring))
}
fn publication(w: Web, actor: Actor, h: HeaderMap, p: Publish, ring: Option<String>) -> Api {
    if !permits(&actor, "publish") {
        return Err(denied());
    }
    let (key, expected) = cas(&h)?;
    let body =
        sha256(&serde_json::to_vec(&json!(["publish", ring, p.preview_digest])).map_err(db)?);
    let (input, manifest, owner) = {
        let c = w.app.read().map_err(db)?;
        if let Some(r) = replay(&c, &actor, key, &body)? {
            return Ok(r);
        }
        c.query_row(
            "SELECT input,manifest,actor FROM policy_preview WHERE digest=? AND expires>?",
            params![p.preview_digest, now()],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .optional()
        .map_err(db)?
        .ok_or_else(|| fail(StatusCode::CONFLICT, "PreviewRequired"))?
    };
    if actor.sid == owner {
        return Err(denied());
    }
    let mut b = BundleV2::decode(input.as_slice()).map_err(db)?;
    if ring.as_ref().is_some_and(|r| {
        *r != b.group_id || !b.collection_modes.iter().any(|m| m.mode == "Enforce")
    }) {
        return Err(invalid());
    }
    if !actor.rings.contains(&b.group_id) {
        return Err(denied());
    }
    for host in &b.host_ids {
        if require_host(&*w.app.read().map_err(db)?, &actor, host)? != b.group_id {
            return Err(denied());
        }
    }
    compile(&mut b)?;
    if b.encode_to_vec() != input {
        return Err(fail(StatusCode::CONFLICT, "InventoryChanged"));
    }
    let ids = w
        .app
        .revocations(&*w.app.read().map_err(db)?)
        .map_err(db)?
        .1;
    let trust = common_crypto::Trust {
        roots: &[w.app.keys.root],
        revoked_key_ids: &ids,
        trusted_unix_seconds: now(),
    };
    let mut objects = BTreeMap::new();
    if manifest.is_empty() {
        if b.collection_modes.iter().any(|m| m.mode == "Enforce") || b.enforce_local_admins {
            return Err(fail(
                StatusCode::CONFLICT,
                "VerifiedRecoveryManifestRequired",
            ));
        }
    } else {
        let dir = std::env::var("NAL_ARTIFACTS")
            .map_err(|_| fail(StatusCode::CONFLICT, "RecoveryFilesRequired"))?;
        for host in &b.host_ids {
            let verified = common_crypto::verify_recovery_manifest(&manifest, &trust, &b, host)
                .map_err(|_| fail(StatusCode::CONFLICT, "VerifiedRecoveryManifestRequired"))?;
            for binding in &verified.payload.cip_bindings {
                for hash in [
                    &binding.normal_cip_sha256,
                    &binding.recovery_cip_sha256,
                    &binding.normal_xml_sha256,
                    &binding.recovery_xml_sha256,
                ] {
                    if !objects.contains_key(hash) {
                        let bytes = crate::artifacts::read_object(std::path::Path::new(&dir), hash)
                            .map_err(|_| fail(StatusCode::CONFLICT, "RecoveryFilesRequired"))?;
                        objects.insert(hash.clone(), bytes);
                    }
                }
            }
        }
        objects.insert(b.recovery_manifest_digest.clone(), manifest.clone());
    }
    let wire_len = SignedEnvelope {
        magic: "NALENV1".into(),
        r#type: PayloadType::BundleV2 as i32,
        payload: input.clone(),
        key_cert: w.app.keys.v2.1.encode_to_vec(),
        signature: vec![0; 64],
    }
    .encoded_len();
    if wire_len > common_proto::MAX_ENVELOPE_BYTES {
        return Err(invalid());
    }
    let id = hex::encode(keys::random().map_err(db)?);
    let mut c = w.app.conn().map_err(db)?;
    let tx = c.transaction().map_err(db)?;
    if let Some(r) = replay(&tx, &actor, key, &body)? {
        return Ok(r);
    }
    if floor(&tx).map_err(db)? != expected || expected.checked_add(1) != Some(b.version) {
        return Err(fail(StatusCode::PRECONDITION_FAILED, "RevisionChanged"));
    }
    tx.execute(
        "INSERT INTO publish_job VALUES(?,NULL,?,?,'Queued',NULL)",
        params![b.version, sha256(&input), input],
    )
    .map_err(db)?;
    for host in &b.host_ids {
        if require_host(&tx, &actor, host)? != b.group_id {
            return Err(denied());
        }
        let bits = tx
            .query_row(
                "SELECT capabilities_v2 FROM hosts WHERE id=? AND seen>?",
                params![host, now() - 180],
                |r| r.get::<_, u64>(0),
            )
            .optional()
            .map_err(db)?
            .filter(|v| *v != 0)
            .ok_or_else(|| fail(StatusCode::CONFLICT, "HostCapabilitiesRequired"))?;
        let features = (1..=7)
            .filter(|i| bits & (1 << (i - 1)) != 0)
            .collect::<Vec<u32>>();
        if b.required_features.iter().any(|f| !features.contains(f))
            || b.schema_major != 2
            || b.target_generation == 0
            || !(b.issued..b.expires).contains(&now())
        {
            return Err(invalid());
        }
        tx.execute(
            "INSERT INTO bundle_targets VALUES(?,?,?)",
            params![host, b.target_generation, b.version],
        )
        .map_err(db)?;
    }
    for host in &b.host_ids {
        let prior = {
            let mut s = tx
                .prepare("SELECT id,rule,state FROM acl_grants WHERE host=?")
                .map_err(db)?;
            let rows = s
                .query_map([host], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(db)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(db)?;
            rows
        };
        for (rule_id, raw, state) in prior {
            let old = m2::AclRule::decode(&raw[..]).map_err(db)?;
            if b.acl.contains(&old) {
                if state == "RevocationRequested" {
                    return Err(fail(StatusCode::CONFLICT, "PendingRevocation"));
                }
                continue;
            }
            if state == "RevocationRequested" {
                tx.execute("UPDATE jobs SET state='Queued',version=? WHERE kind='revoke' AND input=? AND state='AwaitingPublication'",params![b.version,raw]).map_err(db)?;
                tx.execute(
                    "UPDATE acl_grants SET state='Revoking' WHERE id=?",
                    [rule_id],
                )
                .map_err(db)?;
            } else if state == "Published" {
                return Err(fail(StatusCode::CONFLICT, "AclRevocationDecisionRequired"));
            }
        }
        let pending = {
            let mut s=tx.prepare("SELECT j.id,j.kind,j.input,a.id,d.requester_sid,d.actor_sid FROM jobs j JOIN approvals a ON j.approval_id=a.id JOIN decision d ON a.id=d.approval_id WHERE j.state='AwaitingPublication' AND a.host=?").map_err(db)?;
            let rows = s
                .query_map([host], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                })
                .map_err(db)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(db)?;
            rows
        };
        for (job, kind, raw, approval, requester, approver) in pending {
            let included = match kind.as_str() {
                "promote" => b.rules.contains(&m2::RuleV2::decode(&raw[..]).map_err(db)?),
                "acl" => b.acl.contains(&m2::AclRule::decode(&raw[..]).map_err(db)?),
                _ => false,
            };
            if included {
                if kind == "promote" && b.host_ids.len() != 1 {
                    return Err(fail(StatusCode::CONFLICT, "HostScopedApproval"));
                }
                if actor.sid == requester
                    || owner == requester
                    || (kind == "acl" && actor.sid == approver)
                {
                    return Err(denied());
                }
                if kind == "acl" {
                    let rule = m2::AclRule::decode(&raw[..]).map_err(db)?;
                    tx.execute(
                        "INSERT INTO acl_grants VALUES(?,?,?,'Published')",
                        params![rule.rule_id, host, raw],
                    )
                    .map_err(db)?;
                }
                tx.execute(
                    "UPDATE jobs SET state='Queued',version=? WHERE id=?",
                    params![b.version, job],
                )
                .map_err(db)?;
                tx.execute(
                    "UPDATE approvals SET state='Queued',revision=revision+1 WHERE id=?",
                    [approval],
                )
                .map_err(db)?;
            }
        }
        for rule in b.acl.iter().filter(|a| a.host == *host) {
            let allowed:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM acl_grants WHERE id=? AND host=? AND rule=? AND state='Published')",params![rule.rule_id,host,rule.encode_to_vec()],|r|r.get(0)).map_err(db)?;
            if !allowed {
                return Err(fail(StatusCode::CONFLICT, "AclDecisionRequired"));
            }
        }
    }
    for (digest, bytes) in objects {
        tx.execute(
            "INSERT OR IGNORE INTO artifact_blob VALUES(?,?)",
            params![digest, bytes],
        )
        .map_err(db)?;
        tx.execute(
            "INSERT INTO artifact_version VALUES(?,?)",
            params![digest, b.version],
        )
        .map_err(db)?;
    }
    if !manifest.is_empty() {
        tx.execute(
            "INSERT INTO recovery_manifests VALUES(?,?)",
            params![b.version, manifest],
        )
        .map_err(db)?;
    }
    tx.execute(
        "INSERT INTO jobs VALUES(?,'publish',?,'Queued',NULL,NULL,?)",
        params![id, input, b.version],
    )
    .map_err(db)?;
    let result = json!({"job_id":id,"version":b.version,"state":"Queued"});
    tx.execute(
        "INSERT INTO operation VALUES(?,?,?,?)",
        params![actor.sid, key, body, result.to_string()],
    )
    .map_err(db)?;
    audit(
        &tx,
        json!({"ring":b.group_id,"actor":actor.sid,"preview_actor":owner,"version":b.version,"digest":p.preview_digest,"job":id,"at":now()}),
    )?;
    tx.commit().map_err(db)?;
    Ok((StatusCode::ACCEPTED, Json(result)).into_response())
}

pub(crate) fn sign_next(app: &App) -> Result<bool> {
    let row=app.read()?.query_row("SELECT version,immutable_input FROM publish_job WHERE state='Queued' AND envelope IS NULL ORDER BY version LIMIT 1",[],|r|Ok((r.get::<_,u64>(0)?,r.get::<_,Vec<u8>>(1)?))).optional()?;
    let Some((version, input)) = row else {
        return Ok(false);
    };
    let b = BundleV2::decode(&input[..])?;
    let env = common_crypto::sign_bundle_v2(&app.keys.v2.0, &app.keys.v2.1, &b);
    ensure!(env.payload == input, "bundle serialization changed");
    let raw = env.encode_to_vec();
    let mut c = app.conn()?;
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let trust = common_crypto::Trust {
        roots: &[app.keys.root],
        revoked_key_ids: &app.revocations(&tx)?.1,
        trusted_unix_seconds: now(),
    };
    let manifest: Option<Vec<u8>> = tx
        .query_row(
            "SELECT envelope FROM recovery_manifests WHERE version=?",
            [version],
            |r| r.get(0),
        )
        .optional()?;
    let valid = b.host_ids.iter().all(|id| {
        if let Some(raw_manifest) = &manifest {
            if common_crypto::verify_recovery_manifest(raw_manifest, &trust, &b, id).is_err() {
                return false;
            }
        }
        common_crypto::verify_bundle_v2(
            &raw,
            &trust,
            &common_crypto::BundleTarget {
                group: &b.group_id,
                host: id,
                generation: b.target_generation,
                features: &b.required_features,
            },
            &common_crypto::BundleFloor {
                highest_seen: 0,
                min_domain: 2,
                phase: common_crypto::Phase::Applied,
                digest: [0; 32],
            },
        )
        .is_ok()
    });
    let state = if valid { "Signed" } else { "Failed" };
    if tx.execute(
        "UPDATE publish_job SET state=?,envelope=? WHERE version=? AND state='Queued'",
        params![state, valid.then_some(&raw), version],
    )? == 1
    {
        tx.execute(
            "UPDATE jobs SET state=?,error=? WHERE version=?",
            params![
                state,
                (!valid).then_some("BundleVerificationFailed"),
                version
            ],
        )?;
        tx.execute("UPDATE approvals SET state=?, revision=revision+1 WHERE id IN(SELECT approval_id FROM jobs WHERE version=?)",params![if valid{"published"}else{"Failed"},version])?;
        audit(
            &tx,
            json!({"ring":b.group_id,"version":version,"state":state,"at":now()}),
        )
        .map_err(|_| anyhow::anyhow!("audit failure"))?;
    }
    tx.commit()?;
    if valid {
        app.changes.send_replace(version);
    }
    Ok(true)
}

pub(crate) async fn read_preview(
    State(w): State<Web>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<String>,
) -> Api {
    if !permits(&actor, "publish") {
        return Err(denied());
    }
    let (input, owner, ring): (Vec<u8>, String, String) = w
        .app
        .read()
        .map_err(db)?
        .query_row(
            "SELECT input,actor,ring FROM policy_preview WHERE digest=? AND expires>?",
            params![id, now()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(db)?
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "UnknownPreview"))?;
    if !actor.rings.contains(&ring) {
        return Err(denied());
    }
    let mut b = BundleV2::decode(&input[..]).map_err(db)?;
    let projections = compile(&mut b)?;
    let diff = policy_diff(&*w.app.read().map_err(db)?, &b, projections)?;
    if b.encode_to_vec() != input {
        return Err(fail(StatusCode::CONFLICT, "InventoryChanged"));
    }
    Ok(Json(json!({"preview_digest":id,"actor":owner,"layer_diff":diff,"revision":b.version-1,"bundle":b})).into_response())
}
pub(crate) async fn current_policy(
    State(w): State<Web>,
    Extension(actor): Extension<Actor>,
    Path(host): Path<String>,
) -> Api {
    let c = w.app.read().map_err(db)?;
    let ring = require_host(&c, &actor, &host)?;
    let row=c.query_row("SELECT j.immutable_input FROM bundle_targets t JOIN publish_job j USING(version) WHERE t.host=? AND j.envelope IS NOT NULL ORDER BY t.version DESC LIMIT 1",[&host],|r|r.get::<_,Vec<u8>>(0)).optional().map_err(db)?;
    let policy = row
        .map(|b| BundleV2::decode(&b[..]))
        .transpose()
        .map_err(db)?;
    let mut query=c.prepare("SELECT j.id,j.kind,j.input FROM jobs j LEFT JOIN approvals a ON a.id=j.approval_id WHERE j.state='AwaitingPublication' AND (a.host=?1 OR (j.kind='revoke' AND EXISTS(SELECT 1 FROM acl_grants g WHERE g.host=?1 AND g.rule=j.input))) ORDER BY j.rowid LIMIT 100").map_err(db)?;
    let rows = query
        .query_map([&host], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })
        .map_err(db)?;
    let mut changes = Vec::new();
    for row in rows {
        let (id, kind, input) = row.map_err(db)?;
        let change = if kind == "promote" {
            json!(m2::RuleV2::decode(&input[..]).map_err(db)?)
        } else {
            json!(m2::AclRule::decode(&input[..]).map_err(db)?)
        };
        changes.push(json!({"job":id,"kind":kind,"change":change}));
    }
    Ok(
        Json(json!({"ring":ring,"host":host,"bundle":policy,"pending_changes":changes}))
            .into_response(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    async fn body(r: axum::response::Response) -> Result<Value> {
        Ok(serde_json::from_slice(
            &to_bytes(r.into_body(), 2 * 1024 * 1024).await?,
        )?)
    }
    fn publisher(sid: &str) -> Actor {
        Actor {
            sid: sid.into(),
            role: "PolicyPublisher".into(),
            rings: vec!["default".into()],
        }
    }
    fn headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("if-match", "\"0\"".parse().unwrap());
        h.insert("idempotency-key", "publish-1".parse().unwrap());
        h
    }
    #[tokio::test]
    async fn publication_requires_independent_review_and_delivers_inline_raw_bytes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let keydir = dir.path().join("keys");
        keys::init(&keydir, &dir.path().join("offline"), "localhost")?;
        let path = dir.path().join("inventory");
        std::fs::write(
            &path,
            serde_json::to_vec(
                &json!({"h":{"group":"default","build_profile":"win11","elevated_sid":"S-1-5-21-1-2-3-1001","base_inventory_ids":[],"protected_dirs":[],"trusted_paths":[],"writable_or_staging_dirs":[]}}),
            )?,
        )?;
        std::env::set_var("NAL_HOST_INVENTORY", path);
        let app = App::open(&dir.path().join("db"), &keydir)?;
        app.conn()?.execute("INSERT INTO hosts(id,hostname,fingerprint,status,seen,capabilities_v2) VALUES('h','h',x'01','{}',?,127)",[now()])?;
        let web = Web::for_test(app.clone());
        let owner = publisher("S-1-5-21-1-2-3-1002");
        let reviewer = publisher("S-1-5-21-1-2-3-1003");
        let b = BundleV2 {
            schema_major: 2,
            group_id: "default".into(),
            host_ids: vec!["h".into()],
            target_generation: 1,
            issued: now(),
            expires: now() + 7200,
            collection_modes: ["WDAC", "Exe", "Msi", "Appx", "Script", "Dll"]
                .into_iter()
                .map(|c| m2::Mode {
                    collection: c.into(),
                    mode: "Audit".into(),
                })
                .collect(),
            ..Default::default()
        };
        let mut enforce_draft = b.clone();
        enforce_draft.collection_modes[0].mode = "Enforce".into();
        let pre = preview_policy(
            State(web.clone()),
            Extension(owner.clone()),
            Json(Draft {
                bundle: enforce_draft,
                recovery_manifest_hex: String::new(),
            }),
        )
        .await
        .unwrap();
        let id = body(pre).await?["preview_digest"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            publication(
                web.clone(),
                reviewer.clone(),
                headers(),
                Publish { preview_digest: id },
                None
            )
            .unwrap_err()
            .1
             .0["code"],
            "VerifiedRecoveryManifestRequired"
        );
        let pre = preview_policy(
            State(web.clone()),
            Extension(owner.clone()),
            Json(Draft {
                bundle: b,
                recovery_manifest_hex: String::new(),
            }),
        )
        .await
        .unwrap();
        let id = body(pre).await?["preview_digest"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            publication(
                web.clone(),
                owner,
                headers(),
                Publish {
                    preview_digest: id.clone()
                },
                None
            )
            .unwrap_err()
            .0,
            StatusCode::FORBIDDEN
        );
        let accepted = publication(
            web.clone(),
            reviewer.clone(),
            headers(),
            Publish {
                preview_digest: id.clone(),
            },
            None,
        )
        .unwrap();
        assert_eq!(accepted.status(), StatusCode::ACCEPTED);
        assert_eq!(body(accepted).await?["state"], "Queued");
        let restarted = App::open(&dir.path().join("db"), &keydir)?;
        assert!(sign_next(&restarted)?);
        assert!(!sign_next(&app)?);
        let (input, raw): (Vec<u8>, Vec<u8>) = app.read()?.query_row(
            "SELECT immutable_input,envelope FROM publish_job",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let envelope = SignedEnvelope::decode(&raw[..])?;
        assert_eq!(input, envelope.payload);
        let b = BundleV2::decode(&input[..])?;
        assert!(!b.artifacts.is_empty());
        for a in b.artifacts {
            let Some(m2::artifact::Source::InlineXml(xml)) = a.source else {
                panic!("inline XML required")
            };
            assert_eq!(a.sha256, sha256(&xml))
        }
        assert_eq!(
            publication(
                web,
                reviewer,
                headers(),
                Publish { preview_digest: id },
                None
            )
            .unwrap()
            .status(),
            StatusCode::ACCEPTED
        );
        assert_eq!(floor(&*app.read()?)?, 2);
        Ok(())
    }
}
