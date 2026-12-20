mod operations;
use super::*;
use axum::{
    extract::{Path as Route, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

pub(crate) type Error = (StatusCode, Json<Value>);
pub(crate) type Api = std::result::Result<Response, Error>;
pub(crate) fn fail(status: StatusCode, code: &str) -> Error {
    (status, Json(json!({"code":code})))
}
pub(crate) fn db(e: impl std::fmt::Display) -> Error {
    eprintln!("management storage: {e}");
    fail(StatusCode::INTERNAL_SERVER_ERROR, "StorageError")
}
pub(crate) fn denied() -> Error {
    fail(StatusCode::FORBIDDEN, "Forbidden")
}
pub(crate) fn invalid() -> Error {
    fail(StatusCode::UNPROCESSABLE_ENTITY, "InvalidInput")
}
fn unauthorized() -> Error {
    fail(StatusCode::UNAUTHORIZED, "AuthenticationRequired")
}
fn string<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    headers.get(key)?.to_str().ok()
}
#[derive(Clone)]
pub(crate) struct Web {
    pub(crate) app: App,
    token: [u8; 32],
    origin: String,
}
#[derive(Clone, Serialize)]
pub(crate) struct Actor {
    pub(crate) sid: String,
    pub(crate) role: String,
    pub(crate) rings: Vec<String>,
}
fn cookie(h: &HeaderMap) -> Option<[u8; 32]> {
    let value = string(h, "cookie")?
        .split(';')
        .find_map(|v| v.trim().strip_prefix("__Host-nal_session="))?;
    Some(sha256(value.as_bytes()))
}
fn same_origin(w: &Web, h: &HeaderMap) -> bool {
    string(h, "origin") == Some(w.origin.as_str())
        && string(h, "sec-fetch-site") == Some("same-origin")
}
pub(crate) fn permits(actor: &Actor, action: &str) -> bool {
    match action {
        "read" => true,
        "sync" => matches!(actor.role.as_str(), "Bootstrap" | "Admin"),
        "grant" | "reject" => matches!(actor.role.as_str(), "Admin" | "Approver"),
        "acl" => matches!(actor.role.as_str(), "Admin" | "AclAdmin"),
        "promote" => matches!(
            actor.role.as_str(),
            "Admin" | "Approver" | "PolicyPublisher"
        ),
        "publish" => matches!(actor.role.as_str(), "Admin" | "PolicyPublisher"),
        _ => false,
    }
}
async fn guard(State(w): State<Web>, mut req: Request, next: Next) -> Api {
    let hash = cookie(req.headers()).ok_or_else(unauthorized)?;
    let (sid,role,account,csrf,original_rings):(String,String,String,Vec<u8>,String)=w.app.read().map_err(db)?.query_row("SELECT sid,role,account,csrf_hash,rings FROM admin_session WHERE token_hash=? AND idle_exp>? AND exp>?",params![hash,now(),now()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional().map_err(db)?.ok_or_else(unauthorized)?;
    if req.method() != "GET"
        && !(same_origin(&w, req.headers())
            && string(req.headers(), "x-nal-csrf")
                .is_some_and(|s| openssl::memcmp::eq(&sha256(s.as_bytes()), &csrf)))
    {
        return Err(denied());
    }
    let rings = if role == "Bootstrap" {
        vec!["default".into()]
    } else {
        match tokio::time::timeout(
            Duration::from_secs(8),
            directory::identity(&w.app, &account, None),
        )
        .await
        {
            Ok(Ok((s, t, rings)))
                if s == sid
                    && t == role
                    && serde_json::to_string(&rings).ok().as_ref() == Some(&original_rings) =>
            {
                rings
            }
            _ => {
                w.app
                    .conn()
                    .map_err(db)?
                    .execute("DELETE FROM admin_session WHERE token_hash=?", [hash])
                    .map_err(db)?;
                return Err(unauthorized());
            }
        }
    };
    // Deadline refreshes are passive reads, like the revision stream. They
    // still go through all session and directory checks above.
    let passive = req.method() == "GET" && string(req.headers(), "x-nal-passive") == Some("1");
    if passive {
        // A directory lookup may outlast a session or race a logout.
        let active: bool = w
            .app
            .read()
            .map_err(db)?
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM admin_session
             WHERE token_hash=?1 AND idle_exp>?2 AND exp>?2)",
                params![hash, now()],
                |r| r.get(0),
            )
            .map_err(db)?;
        if !active {
            return Err(unauthorized());
        }
    } else if req.uri().path().rsplit('/').next() != Some("stream") {
        let touched = w
            .app
            .conn()
            .map_err(db)?
            .execute(
                "UPDATE admin_session SET idle_exp=? WHERE token_hash=? AND idle_exp>? AND exp>?",
                params![now() + 900, hash, now(), now()],
            )
            .map_err(db)?;
        if touched != 1 {
            return Err(unauthorized());
        }
    }
    req.extensions_mut().insert(Actor { sid, role, rings });
    Ok(next.run(req).await)
}
#[derive(Deserialize)]
struct Login {
    #[serde(default)]
    account: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    token: String,
}
async fn login(
    State(w): State<Web>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    h: HeaderMap,
    Json(mut form): Json<Login>,
) -> Api {
    if !same_origin(&w, &h) {
        return Err(denied());
    }
    let password = zeroize::Zeroizing::new(std::mem::take(&mut form.password));
    let token = zeroize::Zeroizing::new(std::mem::take(&mut form.token));
    let account = form.account.to_lowercase();
    {
        let mut c = w.app.conn().map_err(db)?;
        let tx = c.transaction().map_err(db)?;
        tx.execute("DELETE FROM login_attempt WHERE since<?", [now() - 60])
            .map_err(db)?;
        let mut limited = false;
        for (bucket, limit) in [
            (format!("ip/{}", peer.ip()), 50),
            (format!("account/{account}"), 10),
        ] {
            let attempts:u32=tx.query_row("INSERT INTO login_attempt VALUES(?,?,1) ON CONFLICT(account) DO UPDATE SET attempts=attempts+1 RETURNING attempts",params![bucket,now()],|r|r.get(0)).map_err(db)?;
            limited |= attempts > limit;
        }
        tx.commit().map_err(db)?;
        if limited {
            return Err(fail(StatusCode::TOO_MANY_REQUESTS, "RateLimited"));
        }
    }
    let (sid, role, rings) =
        if !token.is_empty() && openssl::memcmp::eq(&sha256(token.as_bytes()), &w.token) {
            (
                "local-bootstrap".into(),
                "Bootstrap".into(),
                vec!["default".into()],
            )
        } else {
            tokio::time::timeout(
                Duration::from_secs(8),
                directory::identity(&w.app, &account, Some(&password)),
            )
            .await
            .map_err(|_| unauthorized())?
            .map_err(|_| unauthorized())?
        };
    let session = hex::encode(keys::random().map_err(db)?);
    let csrf = hex::encode(keys::random().map_err(db)?);
    let mut c = w.app.conn().map_err(db)?;
    let tx = c.transaction().map_err(db)?;
    if let Some(old) = cookie(&h) {
        tx.execute("DELETE FROM admin_session WHERE token_hash=?", [old])
            .map_err(db)?;
    }
    tx.execute(
        "DELETE FROM admin_session WHERE idle_exp<=? OR exp<=?",
        params![now(), now()],
    )
    .map_err(db)?;
    tx.execute(
        "INSERT INTO admin_session VALUES(?,?,?,?,?,?,?,?)",
        params![
            sha256(session.as_bytes()),
            sid,
            sha256(csrf.as_bytes()),
            now() + 900,
            now() + 28800,
            account,
            role,
            serde_json::to_string(&rings).map_err(db)?
        ],
    )
    .map_err(db)?;
    tx.commit().map_err(db)?;
    Ok((
        [(
            "set-cookie",
            format!("__Host-nal_session={session}; Path=/; Secure; HttpOnly; SameSite=Strict"),
        )],
        Json(json!({ "sid":sid,"role":role,"rings":rings,"csrf":csrf })),
    )
        .into_response())
}
async fn logout(State(w): State<Web>, h: HeaderMap) -> Api {
    w.app
        .conn()
        .map_err(db)?
        .execute(
            "DELETE FROM admin_session WHERE token_hash=?",
            [cookie(&h).ok_or_else(unauthorized)?],
        )
        .map_err(db)?;
    Ok((
        [(
            "set-cookie",
            "__Host-nal_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0",
        )],
        StatusCode::NO_CONTENT,
    )
        .into_response())
}
async fn me(Extension(actor): Extension<Actor>) -> Json<Actor> {
    Json(actor)
}
#[derive(Deserialize)]
struct Page {
    pending: Option<bool>,
    expired: Option<bool>,
    limit: Option<u32>,
    cursor: Option<i64>,
}
fn server_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
async fn list(
    State(w): State<Web>,
    Extension(actor): Extension<Actor>,
    Route(name): Route<String>,
    Query(page): Query<Page>,
) -> Api {
    let (table,projection)=match name.as_str(){
        "hosts"=>("hosts","json_object('host',id,'hostname',hostname,'policy_version',version,'ring',ring,'status',json_remove(status,'$.nonce','$.receipts'),'collection_modes',json(observed_modes),'capabilities_v2',capabilities_v2,'online',seen>?1-180,'seen',seen)"),
        "approvals"=>(APPROVAL_ROWS,"json_object('id',id,'host',host,'state',review_state,
            'request_expired',json(iif(review_state<>state,'true','false')),'requested',created,'expires',exp,
            'revision',revision,'request',json(request),'args',json_extract(request,'$.args'),
            'target_path',json_extract(request,'$.evidence.final_path'),
            'argv_digest',CASE WHEN argv_digest IS NOT NULL THEN lower(hex(argv_digest)) END,
            'job_id',(SELECT jobs.id FROM jobs WHERE approval_id=records.id LIMIT 1),
            'template_id',json_extract(request,'$.template_id'),'msi_has_custom_actions',json_extract(request,'$.evidence.msi_has_custom_actions'))"),
        "policy-previews"=>("policy_preview","json_object('preview_digest',digest,'actor',actor,'ring',ring,'expires',expires)"),
        "role-bindings"=>("role_binding","json_object('group_sid',group_sid,'role',role,'ring',ring)"),
        "principals"=>("ad_principals","data"),"discovery"=>("discovery","json_object('host',host,'hash',hex(full_hash),'kind',kind,'last_seen',last_seen)"),
        "acl-status"=>("acl_status","json_object('host',host,'rule_id',rule_id,'revision',revision,'counts',json(counts),'observation',json(observation))"),
        "acl-grants"=>("acl_grants","json_object('id',id,'host',host,'state',state,'raw',hex(rule))"),
        "admin-audit"=>("admin_audit_log","json_object('seq',seq,'event',json(CAST(event AS TEXT)),'prev_hash',hex(prev_hash),'hash',hex(hash))"),
        _=>return Err(fail(StatusCode::NOT_FOUND,"UnknownResource"))};
    let n = page.limit.unwrap_or(50).clamp(1, 100);
    let filter = match name.as_str() {
        "policy-previews" => "expires>?1 AND ring IN(SELECT value FROM json_each(?4))",
        "hosts" | "role-bindings" => "ring IN(SELECT value FROM json_each(?4))",
        "discovery" | "approvals" | "acl-status" | "acl-grants" => {
            "host IN(SELECT id FROM hosts WHERE ring IN(SELECT value FROM json_each(?4)))"
        }
        "admin-audit" => {
            "json_extract(CAST(event AS TEXT),'$.ring') IN(SELECT value FROM json_each(?4))"
        }
        _ => "?4 IS NOT NULL",
    };
    let queue = match (name.as_str(), page.pending, page.expired) {
        ("approvals", Some(true), Some(true)) => return Err(invalid()),
        ("approvals", Some(true), _) => " AND state='pending' AND review_state='pending'",
        ("approvals", _, Some(true)) => " AND state='pending' AND review_state='expired'",
        _ => "",
    };
    let sql = format!(
        "SELECT rowid,{projection} FROM {table} AS records
         WHERE rowid<?2 AND {filter}{queue} ORDER BY rowid DESC LIMIT ?3"
    );
    let conn = w.app.read().map_err(db)?;
    let mut stmt = conn.prepare(&sql).map_err(db)?;
    let rings = serde_json::to_string(&actor.rings).map_err(db)?;
    let as_of_ms = server_ms();
    let mut rows = stmt
        .query(params![
            as_of_ms / 1000,
            page.cursor.unwrap_or(i64::MAX),
            n + 1,
            rings
        ])
        .map_err(db)?;
    let mut items = Vec::new();
    let mut last = 0;
    let mut next = None;
    while let Some(row) = rows.next().map_err(db)? {
        if items.len() == n as usize {
            next = Some(last);
            break;
        }
        last = row.get::<_, i64>(0).map_err(db)?;
        let mut item =
            serde_json::from_str::<Value>(&row.get::<_, String>(1).map_err(db)?).map_err(db)?;
        if name == "approvals" {
            if let Some(request) = item["request"].as_object_mut() {
                request.remove("client_nonce");
                request.remove("session_correlation");
            }
        }
        if name == "admin-audit" {
            if let Some(event) = item["event"].as_object_mut() {
                event.remove("error");
                if let Some(receipt) = event.get_mut("receipt").and_then(Value::as_object_mut) {
                    receipt.remove("error");
                    receipt.remove("grant_envelope_sha256");
                }
            }
        }
        if name == "acl-grants" {
            let bytes = hex::decode(item["raw"].as_str().unwrap_or_default()).map_err(db)?;
            let rule = m2::AclRule::decode(bytes.as_slice()).map_err(db)?;
            item.as_object_mut().unwrap().remove("raw");
            item["revision"] = json!(rule.revision);
            item["rule"] = json!(rule);
        }
        items.push(item);
    }
    let tag = hex::encode(sha256(&serde_json::to_vec(&items).map_err(db)?));
    let mut result =
        json!({"items":items,"next_cursor":next,"as_of":as_of_ms/1000,"as_of_ms":as_of_ms});
    // The expired tab has no pending rows from which it could derive its
    // next refresh. Only expose a deadline from the viewer's own rings.
    if name == "approvals" && page.expired == Some(true) && page.cursor.is_none() {
        let sql = format!(
            "SELECT min(exp) FROM {APPROVAL_ROWS}
            WHERE state='pending' AND review_state='pending'
            AND host IN(SELECT id FROM hosts WHERE ring IN(SELECT value FROM json_each(?2)))"
        );
        let deadline: Option<i64> = conn
            .query_row(&sql, params![as_of_ms / 1000, rings], |r| r.get(0))
            .map_err(db)?;
        result["next_expiry"] = json!(deadline);
    }
    Ok(([("etag", format!("\"{tag}\""))], Json(result)).into_response())
}
async fn sync(State(w): State<Web>, Extension(actor): Extension<Actor>) -> Api {
    if !permits(&actor, "sync") {
        return Err(denied());
    }
    Ok(Json(json!({"count":directory::sync(&w.app).await.map_err(db)?})).into_response())
}
pub fn router(app: App, token: &str) -> Router {
    let w = Web {
        app,
        token: sha256(token.as_bytes()),
        origin: std::env::var("NAL_ADMIN_ORIGIN").unwrap_or_else(|_| {
            format!(
                "https://{}",
                std::env::var("NAL_ADMIN_ADDR").unwrap_or_else(|_| "127.0.0.1:9443".into())
            )
        }),
    };
    let protected = Router::new()
        .route("/events", get(operations::events))
        .route("/summary", get(operations::summary))
        .route("/trace/:id", get(operations::trace))
        .route("/policies/previews/:digest", get(publication::read_preview))
        .route("/hosts/:id/policy", get(publication::current_policy))
        .route("/artifacts/:digest", get(artifact))
        .route("/stream", get(stream))
        .route("/acl-grants/revoke", post(revoke))
        .route("/admin-audit/verify", get(audit_verify))
        .route(
            "/policies/preview",
            post(publication::preview_policy)
                .layer(axum::extract::DefaultBodyLimit::max(32 * 1024 * 1024)),
        )
        .route("/policies/publish", post(publication::publish_policy))
        .route("/rings/:id/enforce", post(publication::enforce))
        .route("/approvals/:id/preview", post(preview))
        .route("/approvals/:id/decision", post(decide))
        .route("/jobs/:id", get(job))
        .route("/me", get(me))
        .route("/auth/logout", post(logout))
        .route("/ad/sync", post(sync))
        .route("/:name", get(list))
        .route_layer(middleware::from_fn_with_state(w.clone(), guard));
    Router::new()
        .nest(
            "/api/v2",
            protected.route(
                "/auth/login",
                post(login).layer(axum::extract::DefaultBodyLimit::max(8192)),
            ),
        )
        .route("/", get(|| async { Html(nal_web::HTML) }))
        .route(
            "/console.js",
            get(|| async { ([("content-type", "application/javascript")], nal_web::JS) }),
        )
        .route(
            "/console.woff2",
            get(|| async { ([("content-type", "font/woff2")], nal_web::FONT) }),
        )
        .route(
            "/console.css",
            get(|| async { ([("content-type", "text/css")], nal_web::CSS) }),
        )
        .with_state(w)
        .layer(middleware::from_fn(response_headers))
}
async fn response_headers(req: Request, next: Next) -> Response {
    let started = std::time::Instant::now();
    let mut response = next.run(req).await;
    eprintln!(
        "NAL_HTTP status={} elapsed_us={}",
        response.status().as_u16(),
        started.elapsed().as_micros()
    );
    for (name,value) in [("cache-control","no-store"),("x-content-type-options","nosniff"),
        ("content-security-policy","default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'")]{
        response.headers_mut().insert(name,HeaderValue::from_static(value));
    }
    response
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Options {
    action: String,
    #[serde(default)]
    selector: Option<String>,
    #[serde(default)]
    flow: Option<i32>,
    #[serde(default)]
    max_duration_seconds: Option<u64>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    mask: Option<u32>,
    #[serde(default)]
    acl_expires: Option<i64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    decision: String,
    preview_digest: String,
    reason: String,
}
struct Facts {
    request: ApprovalRequest,
    host: String,
    revision: u64,
    state: String,
    expires: i64,
    policy: Option<(m2::BundleV2, Vec<u8>)>,
}
impl Facts {
    // Call only after checking role, ring and self-approval. A completed
    // decision stays completed even after the original request deadline.
    fn require_pending(&self, at: i64) -> std::result::Result<(), Error> {
        if self.state != "pending" {
            return Err(fail(StatusCode::CONFLICT, "AlreadyDecided"));
        }
        if self.expires <= at {
            return Err(fail(StatusCode::CONFLICT, "ApprovalExpired"));
        }
        Ok(())
    }
}
fn review_access(
    c: &Connection,
    actor: &Actor,
    id: &str,
) -> std::result::Result<(String, String), Error> {
    let (host, requester): (String, Option<String>) = c
        .query_row(
            "SELECT host,json_extract(request,'$.user_sid') FROM approvals WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(db)?
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "RequestNotFound"))?;
    let ring = require_host(c, actor, &host)?;
    let requester = requester.ok_or_else(|| fail(StatusCode::CONFLICT, "ResubmitApproval"))?;
    if requester.eq_ignore_ascii_case(&actor.sid) {
        return Err(denied());
    }
    Ok((requester, ring))
}
fn facts(c: &Connection, id: &str) -> std::result::Result<Facts, Error> {
    let (request, host, revision, state, expires): (String, String, u64, String, i64) = c
        .query_row(
            "SELECT a.request,a.host,a.revision,a.state,f.exp FROM approvals a
             JOIN approval_facts f ON a.id=f.approval_id WHERE a.id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(db)?
        .ok_or_else(|| fail(StatusCode::CONFLICT, "ResubmitApproval"))?;
    let request = serde_json::from_str(&request).map_err(db)?;
    let observed=c.query_row("SELECT j.envelope,r.observed FROM hosts h JOIN bundle_targets t ON t.host=h.id AND t.version=h.version JOIN publish_job j ON j.version=t.version JOIN apply_receipt r ON r.host=t.host AND r.version=t.version WHERE h.id=? AND h.seen>? AND r.layer='Applied' AND r.state='Applied' AND h.capabilities_v2<>0 AND NOT EXISTS(SELECT 1 FROM bundle_targets pending WHERE pending.host=h.id AND pending.version>h.version)",params![host,now()-180],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Vec<u8>>(1)?))).optional().map_err(db)?;
    let mut policy = None;
    if let Some((raw, receipt)) = observed {
        let report = common_proto::internal::v2::Receipt::decode(&receipt[..]).map_err(db)?;
        if report.raw_sha256 == sha256(&raw) {
            let envelope = SignedEnvelope::decode(&raw[..]).map_err(db)?;
            let bundle = m2::BundleV2::decode(&envelope.payload[..]).map_err(db)?;
            if bundle.expires > now() {
                policy = Some((bundle, report.raw_sha256))
            }
        }
    }
    Ok(Facts {
        request,
        host,
        revision,
        state,
        expires,
        policy,
    })
}
pub(crate) fn require_host(
    c: &Connection,
    actor: &Actor,
    host: &str,
) -> std::result::Result<String, Error> {
    let ring: String = c
        .query_row("SELECT ring FROM hosts WHERE id=?", [host], |r| r.get(0))
        .optional()
        .map_err(db)?
        .ok_or_else(denied)?;
    if !actor.rings.contains(&ring) {
        return Err(denied());
    }
    Ok(ring)
}
fn within_ceiling(f: &Facts, options: &Options) -> bool {
    let (Some((bundle, _)), Some(e)) = (&f.policy, &f.request.evidence) else {
        return false;
    };
    let possible_deny = bundle
        .rules
        .iter()
        .filter(|r| r.action == 2)
        .any(|r| match &r.selector {
            Some(m2::rule_v2::Selector::Hash(hash)) => {
                e.ci_hashes.is_empty()
                    || e.ci_hashes.contains(&hash.authenticode_sha256)
                    || hash
                        .applocker_hash
                        .as_ref()
                        .is_some_and(|v| e.applocker_hash.as_ref().is_none_or(|h| h == v))
                    || hash.page_hashes.iter().any(|h| e.ci_hashes.contains(h))
                    || hash.authenticode_sha1.is_some()
                    || hash.file_sha256.as_ref() == Some(&e.full_sha256)
            }
            _ => true,
        });
    if possible_deny {
        return false;
    }
    bundle.rules.iter().any(|rule| {
        let identity = match &rule.selector {
            Some(m2::rule_v2::Selector::Hash(hash)) => {
                hash.file_sha256.as_ref() == Some(&e.full_sha256)
                    && e.ci_hashes.contains(&hash.authenticode_sha256)
                    && hash.applocker_hash.is_some()
                    && hash.applocker_hash == e.applocker_hash
            }
            Some(m2::rule_v2::Selector::SignerAndAttrs(s)) => {
                common_policy::matches_verified_publisher(s, e)
            }
            _ => false,
        };
        let scope = match rule.scope.as_ref().and_then(|s| s.value.as_ref()) {
            Some(scope::Value::Everyone(_)) => true,
            Some(scope::Value::Principals(p)) => p.sids.contains(&f.request.user_sid),
            _ => false,
        };
        let template = match &rule.execution {
            Some(m2::rule_v2::Execution::Elevation(spec)) => {
                spec.template_id == f.request.template_id
                    && spec.flow == 4
                    && spec.max_duration_seconds.is_none_or(|limit| {
                        options
                            .max_duration_seconds
                            .or(Some(f.request.requested_duration_seconds).filter(|n| *n > 0))
                            .is_some_and(|n| n <= limit)
                    })
            }
            Some(m2::rule_v2::Execution::DropTemplateId(id)) => id == &f.request.template_id,
            _ => false,
        };
        let everyone_allow = rule.action == 1
            && matches!(
                rule.scope.as_ref().and_then(|s| s.value.as_ref()),
                Some(scope::Value::Everyone(_))
            );
        let already_permitted =
            everyone_allow || (rule.action == f.request.action && template && scope);
        already_permitted
            && rule.kind == e.kind
            && rule.conditions.is_none()
            && rule.start.is_none()
            && rule.end.is_none()
            && identity
    })
}
fn promotion(
    request: &ApprovalRequest,
    options: &Options,
) -> std::result::Result<m2::RuleV2, Error> {
    let e = request.evidence.as_ref().ok_or_else(invalid)?;
    let select = match options.selector.as_deref() {
        Some("hash") => m2::rule_v2::Selector::Hash(Hash {
            authenticode_sha256: e.ci_hashes.first().cloned().ok_or_else(invalid)?,
            file_sha256: Some(e.full_sha256.clone()),
            applocker_hash: e.applocker_hash.clone(),
            page_hashes: e.ci_hashes.iter().skip(1).cloned().collect(),
            ..Default::default()
        }),
        Some("signer_attrs") => {
            let attrs = e.attribs.as_ref().ok_or_else(invalid)?;
            let signer = m2::Signer {
                publisher: Some(Publisher {
                    ca_tbs_hash: e.ca_tbs.clone(),
                    leaf_cn: e.leaf_cn.clone(),
                    publisher_dn: e.publisher_dn.clone(),
                    ..Default::default()
                }),
                attrs: Some(m2::Attributes {
                    original_filename: Some(attrs.original_filename.clone().ok_or_else(invalid)?),
                    min_version: Some(e.file_version.clone()),
                    max_version: Some(e.file_version.clone()),
                    ..Default::default()
                }),
                ..Default::default()
            };
            if !common_policy::matches_verified_publisher(&signer, e) {
                return Err(invalid());
            }
            m2::rule_v2::Selector::SignerAndAttrs(signer)
        }
        _ => return Err(invalid()),
    };
    let rule = m2::RuleV2 {
        id: request.request_id.clone(),
        kind: e.kind,
        scope: Some(Scope {
            value: Some(scope::Value::Principals(Sids {
                sids: vec![request.user_sid.clone()],
            })),
        }),
        action: request.action,
        selector: Some(select),
        execution: match request.action {
            3 => Some(m2::rule_v2::Execution::Elevation(m2::ElevationSpec {
                template_id: request.template_id.clone(),
                flow: options.flow.unwrap_or(4),
                max_duration_seconds: options.max_duration_seconds,
                require_staging: true,
            })),
            4 => Some(m2::rule_v2::Execution::DropTemplateId(
                request.template_id.clone(),
            )),
            _ => None,
        },
        ..Default::default()
    };
    common_policy::validate_rule_v2(&rule)
        .map_err(|e| fail(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    Ok(rule)
}
fn narrowed_acl(r: &ApprovalRequest, o: &Options) -> std::result::Result<m2::AclRule, Error> {
    let mut a = r.acl_request.clone().ok_or_else(invalid)?;
    if let Some(scope) = &o.scope {
        if scope != &a.scope && !(a.scope == "tree" && scope == "self") {
            return Err(invalid());
        }
        a.scope = scope.clone();
    }
    if let Some(mask) = o.mask {
        if mask & !a.mask != 0 {
            return Err(invalid());
        }
        a.mask = mask;
    }
    if let Some(exp) = o.acl_expires {
        if exp > a.exp {
            return Err(invalid());
        }
        a.exp = exp;
    }
    if a.exp <= now() {
        return Err(invalid());
    }
    common_policy::validate_acl_rule(&a).map_err(|s| fail(StatusCode::UNPROCESSABLE_ENTITY, s))?;
    Ok(a)
}
fn preview_data(f: &Facts, o: &Options, expires: i64) -> std::result::Result<Value, Error> {
    let r = &f.request;
    if (o.action != "acl" && (o.mask.is_some() || o.acl_expires.is_some()))
        || o.max_duration_seconds == Some(0)
        || o.selector
            .as_deref()
            .is_some_and(|s| !matches!(s, "hash" | "signer_attrs"))
    {
        return Err(invalid());
    }
    match o.action.as_str() {
        "grant"
            if matches!(r.action, 3 | 4)
                && o.scope.is_none()
                && o.selector.as_deref().is_none_or(|s| s == "hash")
                && (if r.action == 3 {
                    matches!(o.flow.unwrap_or(2), 1..=3)
                        && !(o.flow == Some(1) && !r.args.is_empty())
                } else {
                    o.flow.unwrap_or(0) == 0
                }) =>
        {
            ()
        }
        "promote" if r.evidence.is_some() && o.selector.is_some() => (),
        "acl" if r.acl_request.is_some() => (),
        "reject" => (),
        _ => return Err(invalid()),
    }
    let mut warnings = Vec::new();
    if r.evidence
        .as_ref()
        .is_some_and(|e| e.msi_has_custom_actions)
    {
        warnings.push("MSI Custom Action DLL/EXE는 WDAC UMCI에서 별도 서명 또는 허용이 필요합니다.")
    }
    let diff = match o.action.as_str() {
        "promote" => json!({"rule":promotion(r,o)?}),
        "acl" => json!({"acl":narrowed_acl(r,o)?}),
        "grant" => json!({"broker":"Grant","max_uses":1}),
        _ => json!({}),
    };
    let policy = f.policy.as_ref().map(|p| hex::encode(&p.1));
    let binding = json!([
        r,
        f.host,
        f.revision,
        o,
        expires,
        diff,
        policy,
        f.policy.as_ref().map(|p| p.0.target_generation)
    ]);
    Ok(
        json!({"preview_digest":hex::encode(sha256(&serde_json::to_vec(&binding).map_err(db)?)),"policy_digest":policy,"expires":expires,"warnings":warnings,"impact":o,"layer_diff":diff,"unsupported":[],"request":r,"revision":f.revision,"within_os_ceiling":within_ceiling(f,o)}),
    )
}
async fn preview(
    State(w): State<Web>,
    Extension(actor): Extension<Actor>,
    Route(id): Route<String>,
    Json(o): Json<Options>,
) -> Api {
    if !permits(&actor, &o.action)
        || (actor.role == "Approver"
            && o.action == "promote"
            && o.selector.as_deref() != Some("hash"))
    {
        return Err(denied());
    }
    let c = w.app.conn().map_err(db)?;
    review_access(&c, &actor, &id)?;
    let f = facts(&c, &id)?;
    f.require_pending(now())?;
    let expires = (now() + 300).min(f.policy.as_ref().map_or(i64::MAX, |p| p.0.expires));
    let mut data = preview_data(&f, &o, expires)?;
    // The preview's original expiry is bound into a grant. A shorter review
    // window must not change the lifetime of a grant approved in time.
    data["review_until"] = json!(expires.min(f.expires));
    c.execute("DELETE FROM previews WHERE expires<=?", [now()])
        .map_err(db)?;
    f.require_pending(now())?;
    c.execute(
        "INSERT OR REPLACE INTO previews VALUES(?,?,?,?,?)",
        params![
            data["preview_digest"].as_str(),
            actor.sid,
            id,
            serde_json::to_string(&o).map_err(db)?,
            expires
        ],
    )
    .map_err(db)?;
    Ok(Json(data).into_response())
}
pub(crate) fn audit(c: &Connection, record: Value) -> std::result::Result<(), Error> {
    let prev: Vec<u8> = c
        .query_row(
            "SELECT hash FROM admin_audit_log ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(db)?
        .unwrap_or(vec![0; 32]);
    let event = serde_json::to_vec(&record).map_err(db)?;
    let hash = sha256(&[prev.as_slice(), &event].concat());
    c.execute(
        "INSERT INTO admin_audit_log(event,prev_hash,hash) VALUES(?,?,?)",
        params![event, prev, hash],
    )
    .map_err(db)?;
    Ok(())
}
pub(crate) fn cas(headers: &HeaderMap) -> std::result::Result<(&str, u64), Error> {
    let key = string(headers, "idempotency-key")
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or_else(invalid)?;
    let rev = string(headers, "if-match")
        .and_then(|s| s.strip_prefix('"')?.strip_suffix('"')?.parse().ok())
        .ok_or_else(|| fail(StatusCode::PRECONDITION_REQUIRED, "IfMatchRequired"))?;
    Ok((key, rev))
}
pub(crate) fn replay(
    c: &Connection,
    actor: &Actor,
    key: &str,
    hash: &[u8],
) -> std::result::Result<Option<Response>, Error> {
    let previous = c
        .query_row(
            "SELECT body_hash,result_id FROM operation WHERE actor=? AND idem=?",
            params![actor.sid, key],
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(db)?;
    if let Some((old, result)) = previous {
        let result: Value = serde_json::from_str(&result).map_err(db)?;
        let authorized:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM admin_audit_log WHERE json_extract(CAST(event AS TEXT),'$.job')=? AND json_extract(CAST(event AS TEXT),'$.ring') IN (SELECT value FROM json_each(?)))",params![result["job_id"].as_str(),serde_json::to_string(&actor.rings).map_err(db)?],|r|r.get(0)).map_err(db)?;
        if !authorized {
            return Err(denied());
        }
        if old != hash {
            return Err(fail(StatusCode::CONFLICT, "IdempotencyConflict"));
        }
        return Ok(Some((StatusCode::ACCEPTED, Json(result)).into_response()));
    }
    Ok(None)
}
async fn decide(
    State(w): State<Web>,
    Extension(actor): Extension<Actor>,
    Route(id): Route<String>,
    h: HeaderMap,
    Json(d): Json<Decision>,
) -> Api {
    if !permits(&actor, &d.decision) {
        return Err(denied());
    }
    let (key, expected) = cas(&h)?;
    if d.reason.trim().is_empty() || d.reason.chars().count() > 500 {
        return Err(invalid());
    }
    let hash = sha256(
        &serde_json::to_vec(&json!([id, d.preview_digest, d.decision, d.reason])).map_err(db)?,
    );
    let mut c = w.app.conn().map_err(db)?;
    let tx = c.transaction().map_err(db)?;
    let (requester, ring) = review_access(&tx, &actor, &id)?;
    if let Some(response) = replay(&tx, &actor, key, &hash)? {
        return Ok(response);
    }
    let f = facts(&tx, &id)?;
    if expected != f.revision {
        return Err(fail(StatusCode::PRECONDITION_FAILED, "RevisionChanged"));
    }
    let checked_at = now();
    f.require_pending(checked_at)?;
    let (options, expires): (String, i64) = tx
        .query_row(
            "SELECT options,expires FROM previews
             WHERE digest=? AND actor=? AND approval_id=? AND expires>?",
            params![d.preview_digest, actor.sid, id, checked_at],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(db)?
        .ok_or_else(|| fail(StatusCode::CONFLICT, "PreviewExpired"))?;
    let o: Options = serde_json::from_str(&options).map_err(db)?;
    if actor.role == "Approver" && o.action == "promote" && o.selector.as_deref() != Some("hash") {
        return Err(denied());
    }
    if o.action != d.decision
        || preview_data(&f, &o, expires)?["preview_digest"] != d.preview_digest
    {
        return Err(fail(StatusCode::CONFLICT, "PreviewChanged"));
    }
    let rev = f
        .revision
        .checked_add(1)
        .filter(|v| *v <= i64::MAX as u64)
        .ok_or_else(invalid)?;
    let job =
        uuid::Builder::from_random_bytes(keys::random().map_err(db)?[..16].try_into().unwrap())
            .into_uuid()
            .to_string();
    let mut input = serde_json::to_vec(&json!({"request":f.request,"options":o})).map_err(db)?;
    if d.decision == "grant"
        && o.max_duration_seconds.is_some_and(|v| {
            f.request.requested_duration_seconds != 0 && v > f.request.requested_duration_seconds
        })
    {
        return Err(invalid());
    }
    let state = match d.decision.as_str() {
        "grant" => {
            if !within_ceiling(&f, &o) {
                return Err(fail(StatusCode::CONFLICT, "RequiresPolicyPublication"));
            }
            let r = &f.request;
            let e = r.evidence.as_ref().ok_or_else(invalid)?;
            let (_, digest) = f.policy.as_ref().ok_or_else(invalid)?;
            let grant = m2::Grant {
                grant_id: job.clone(),
                request_id: id.clone(),
                host: f.host.clone(),
                user_sid: r.user_sid.clone(),
                full_sha256: r.file_sha256.clone(),
                argv_digest: r.argv_digest.clone(),
                template_id: r.template_id.clone(),
                policy_digest: digest.clone(),
                nbf: now(),
                exp: expires,
                max_uses: 1,
                action: r.action,
                flow: o.flow.unwrap_or(if r.action == 3 { 2 } else { 0 }),
                max_duration_seconds: o
                    .max_duration_seconds
                    .or(Some(r.requested_duration_seconds).filter(|n| *n > 0)),
                require_staging: r.action == 3,
                target_path: e.final_path.clone(),
                target_volume_file_id: e.volume_file_id.clone(),
            };
            input = grant.encode_to_vec();
            "Queued"
        }
        "reject" => "rejected",
        "promote" => {
            input = promotion(&f.request, &o)?.encode_to_vec();
            "AwaitingPublication"
        }
        "acl" => {
            input = narrowed_acl(&f.request, &o)?.encode_to_vec();
            "AwaitingPublication"
        }
        _ => return Err(invalid()),
    };
    let decided_at = now();
    f.require_pending(decided_at)?;
    if expires <= decided_at {
        return Err(fail(StatusCode::CONFLICT, "PreviewExpired"));
    }
    tx.execute(
        "INSERT INTO decision VALUES(?,?,?,?,?,?,?)",
        params![
            id,
            requester,
            actor.sid,
            rev,
            options,
            hex::decode(&d.preview_digest).map_err(db)?,
            decided_at
        ],
    )
    .map_err(db)?;
    if d.decision == "grant" {
        tx.execute(
            "INSERT INTO signed_grant VALUES(?,?,?,?,NULL,'Queued')",
            params![job, id, f.host, input],
        )
        .map_err(db)?;
    }
    tx.execute(
        "INSERT INTO jobs(id,kind,input,state,error,approval_id) VALUES(?,?,?,?,NULL,?)",
        params![job, d.decision, input, state, id],
    )
    .map_err(db)?;
    tx.execute(
        "UPDATE approvals SET revision=?,state=?,note=? WHERE id=?",
        params![rev, state, d.reason, id],
    )
    .map_err(db)?;
    let result = json!({"id":id,"state":state,"revision":rev,"job_id":job});
    audit(
        &tx,
        json!({"ring":ring,"actor":actor.sid,"request_id":id,"host":f.host,"decision":d.decision,"reviewed_policy":f.policy.as_ref().map(|p|p.0.version),"preview_digest":d.preview_digest,"argv_digest":hex::encode(f.request.argv_digest),"job":job,"revision":rev,"at":decided_at}),
    )?;
    tx.execute(
        "INSERT INTO operation VALUES(?,?,?,?)",
        params![actor.sid, key, hash, result.to_string()],
    )
    .map_err(db)?;
    tx.commit().map_err(db)?;
    Ok((StatusCode::ACCEPTED, Json(result)).into_response())
}
async fn job(
    State(w): State<Web>,
    Extension(actor): Extension<Actor>,
    Route(id): Route<String>,
) -> Api {
    let c = w.app.read().map_err(db)?;
    let visible:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM jobs j WHERE j.id=?1 AND
     CASE WHEN j.approval_id IS NOT NULL THEN EXISTS(SELECT 1 FROM approvals a JOIN hosts h ON a.host=h.id
      WHERE a.id=j.approval_id AND h.ring IN(SELECT value FROM json_each(?2)))
     WHEN j.version IS NOT NULL THEN EXISTS(SELECT 1 FROM bundle_targets t JOIN hosts h ON h.id=t.host
      WHERE t.version=j.version AND h.ring IN(SELECT value FROM json_each(?2)))
     ELSE EXISTS(SELECT 1 FROM admin_audit_log WHERE
      CASE WHEN json_valid(CAST(event AS TEXT)) THEN json_extract(CAST(event AS TEXT),'$.job') END=j.id
      AND json_extract(CAST(event AS TEXT),'$.ring') IN(SELECT value FROM json_each(?2))) END)",
      params![id,serde_json::to_string(&actor.rings).map_err(db)?],|r|r.get(0)).map_err(db)?;
    if !visible {
        return Err(fail(StatusCode::NOT_FOUND, "JobNotFound"));
    }
    let value=c.query_row("SELECT json_object('id',id,'kind',kind,'state',state,'error',error,'approval_id',approval_id,'version',version,'receipts',(SELECT json_group_array(json_object('host',r.host,'phase',r.layer,'state',r.state)) FROM apply_receipt r JOIN bundle_targets t USING(host,version) WHERE r.version=jobs.version AND r.host IN(SELECT id FROM hosts WHERE ring IN(SELECT value FROM json_each(?1))))) FROM jobs WHERE id=?2",params![serde_json::to_string(&actor.rings).map_err(db)?, id],|r|r.get::<_,String>(0)).optional().map_err(db)?.ok_or_else(||fail(StatusCode::NOT_FOUND,"JobNotFound"))?;
    let mut result: Value = serde_json::from_str(&value).map_err(db)?;
    if result["state"] == "AwaitingPublication" {
        let input: Vec<u8> = c
            .query_row("SELECT input FROM jobs WHERE id=?", [&id], |r| r.get(0))
            .map_err(db)?;
        result["change"] = match result["kind"].as_str() {
            Some("promote") => json!(m2::RuleV2::decode(&input[..]).map_err(db)?),
            _ => json!(m2::AclRule::decode(&input[..]).map_err(db)?),
        };
    }
    Ok(Json(result).into_response())
}
pub(crate) fn sign_next(app: &App) -> Result<bool> {
    let item=app.read()?.query_row("SELECT id,immutable_input,approval_id FROM signed_grant WHERE envelope IS NULL AND state='Queued' LIMIT 1",[],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,String>(2)?))).optional()?;
    let Some((id, input, approval)) = item else {
        return Ok(false);
    };
    let grant = m2::Grant::decode(input.as_slice())?;
    let envelope = common_crypto::sign_grant(&app.keys.grant.0, &app.keys.grant.1, &grant);
    ensure!(envelope.payload == input, "grant serialization changed");
    let target = common_crypto::GrantTarget {
        host: &grant.host,
        request_id: &approval,
        user_sid: &grant.user_sid,
        full_sha256: grant.full_sha256.as_slice().try_into()?,
        argv_digest: grant.argv_digest.as_slice().try_into()?,
        policy_digest: grant.policy_digest.as_slice().try_into()?,
        template_id: &grant.template_id,
        path: &grant.target_path,
        object: grant
            .target_volume_file_id
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("missing object"))?,
        action: grant.action,
    };
    let bytes = envelope.encode_to_vec();
    let mut c = app.conn()?;
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let valid = common_crypto::verify_grant(
        &bytes,
        &common_crypto::Trust {
            roots: &[app.keys.root],
            revoked_key_ids: &app.revocations(&tx)?.1,
            trusted_unix_seconds: now(),
        },
        &target,
    )
    .is_ok();
    let state = if valid { "approved_grant" } else { "Failed" };
    let ring: String = tx.query_row("SELECT ring FROM hosts WHERE id=?", [&grant.host], |r| {
        r.get(0)
    })?;
    if tx.execute("UPDATE signed_grant SET state=?,envelope=? WHERE id=? AND envelope IS NULL AND state='Queued'",params![state,valid.then_some(bytes),id])?==1{
        tx.execute("UPDATE jobs SET state=?,error=? WHERE id=?",params![if valid {"Signed"} else {"Failed"},(!valid).then_some("GrantVerificationFailed"),id])?;
        tx.execute("UPDATE approvals SET state=?,revision=revision+1 WHERE id=?",params![state,approval])?;
        audit(&tx,json!({"ring":ring,"job":id,"state":state,"request_id":approval,"at":now()})).map_err(|_|anyhow::anyhow!("audit failed"))?;
    }
    tx.commit()?;
    Ok(true)
}

pub(crate) struct Downloads {
    global: Arc<tokio::sync::Semaphore>,
    actors: Mutex<std::collections::HashMap<String, std::sync::Weak<tokio::sync::Semaphore>>>,
}
impl Default for Downloads {
    fn default() -> Self {
        Self {
            global: Arc::new(tokio::sync::Semaphore::new(8)),
            actors: Mutex::default(),
        }
    }
}
impl Downloads {
    fn acquire(
        &self,
        sid: &str,
    ) -> std::result::Result<
        (
            tokio::sync::OwnedSemaphorePermit,
            tokio::sync::OwnedSemaphorePermit,
        ),
        Error,
    > {
        let busy = || fail(StatusCode::TOO_MANY_REQUESTS, "DownloadLimit");
        let global = self
            .global
            .clone()
            .try_acquire_owned()
            .map_err(|_| busy())?;
        let mut actors = self.actors.lock().map_err(db)?;
        actors.retain(|_, v| v.strong_count() > 0);
        let actor = actors
            .get(sid)
            .and_then(|v| v.upgrade())
            .unwrap_or_else(|| {
                let sem = Arc::new(tokio::sync::Semaphore::new(2));
                actors.insert(sid.to_owned(), Arc::downgrade(&sem));
                sem
            });
        Ok((global, actor.try_acquire_owned().map_err(|_| busy())?))
    }
}

const ARTIFACT_CHUNK: usize = 64 * 1024;

fn verified_artifact(
    connection: &Connection,
    hash: &[u8],
    rings: &[String],
    cancelled: impl Fn() -> bool,
) -> std::result::Result<std::fs::File, Error> {
    use std::io::{Seek, Write};
    let snapshot = connection.unchecked_transaction().map_err(db)?;
    let rowid=snapshot
        .query_row(
            "SELECT b.rowid FROM artifact_blob b WHERE b.digest=?1 AND length(b.data) BETWEEN 1 AND 33554432
             AND EXISTS(SELECT 1 FROM artifact_version a JOIN bundle_targets t USING(version)
             JOIN hosts h ON h.id=t.host WHERE a.digest=b.digest AND h.ring IN(SELECT value FROM json_each(?2)))",
            params![hash,serde_json::to_string(rings).map_err(db)?],
            |row|row.get(0)
        )
        .optional().map_err(db)?
        .ok_or_else(||fail(StatusCode::NOT_FOUND,"UnknownArtifact"))?;
    // An anonymous file keeps the verified bytes stable without pinning a WAL snapshot
    // or database reader while the client drains its response.
    let mut file = match connection.path().and_then(|path| Path::new(path).parent()) {
        Some(dir) => tempfile::tempfile_in(dir),
        None => tempfile::tempfile(),
    }
    .map_err(db)?;
    let blob = snapshot
        .blob_open(
            rusqlite::DatabaseName::Main,
            "artifact_blob",
            "data",
            rowid,
            true,
        )
        .map_err(db)?;
    let size = blob.len();
    let mut digest = openssl::sha::Sha256::new();
    let mut buffer = vec![0; ARTIFACT_CHUNK];
    for offset in (0..size).step_by(ARTIFACT_CHUNK) {
        if cancelled() {
            return Err(fail(StatusCode::REQUEST_TIMEOUT, "DownloadCancelled"));
        }
        let block = &mut buffer[..ARTIFACT_CHUNK.min(size - offset)];
        blob.read_at_exact(block, offset).map_err(db)?;
        digest.update(block);
        file.write_all(block).map_err(db)?;
    }
    if digest.finish().as_slice() != hash {
        return Err(db("artifact digest mismatch"));
    }
    file.rewind().map_err(db)?;
    Ok(file)
}

async fn artifact(
    State(w): State<Web>,
    Extension(actor): Extension<Actor>,
    Route(digest): Route<String>,
) -> Api {
    let hash = hex::decode(&digest).map_err(|_| invalid())?;
    if hash.len() != 32 || hex::encode(&hash) != digest {
        return Err(invalid());
    }
    let permits = w.app.downloads.acquire(&actor.sid)?;
    let (ready, verification) = tokio::sync::oneshot::channel();
    let (chunks, mut receiver) = tokio::sync::mpsc::channel(2);
    let worker = tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut file = verified_artifact(&*w.app.read().map_err(db)?, &hash, &actor.rings, || {
            ready.is_closed()
        })?;
        if ready.send(permits).is_err() {
            return Ok(());
        }
        loop {
            let mut block = vec![0; ARTIFACT_CHUNK];
            let n = file.read(&mut block).map_err(db)?;
            if n == 0 {
                break;
            }
            block.truncate(n);
            if chunks
                .blocking_send(axum::body::Bytes::from(block))
                .is_err()
            {
                break;
            }
        }
        Ok::<_, Error>(())
    });
    let permits = match verification.await {
        Ok(permits) => permits,
        Err(_) => {
            worker.await.map_err(db)??;
            return Err(db("artifact verification interrupted"));
        }
    };
    let body = axum::body::Body::from_stream(async_stream::stream! {
        let _permits=permits;
        while let Some(chunk)=receiver.recv().await {
            yield Ok::<_,std::io::Error>(chunk);
        }
        if !matches!(worker.await,Ok(Ok(()))) {
            yield Err(std::io::Error::other("artifact read interrupted"));
        }
    });
    Ok((
        [
            ("content-type", "application/octet-stream"),
            ("content-disposition", "attachment"),
        ],
        body,
    )
        .into_response())
}
async fn audit_verify(State(w): State<Web>) -> Api {
    let c = w.app.read().map_err(db)?;
    let mut s = c
        .prepare("SELECT seq,event,prev_hash,hash FROM admin_audit_log ORDER BY seq")
        .map_err(db)?;
    let mut rows = s.query([]).map_err(db)?;
    let mut seq = 0;
    let mut prev = vec![0; 32];
    while let Some(r) = rows.next().map_err(db)? {
        let n: i64 = r.get(0).map_err(db)?;
        let e: Vec<u8> = r.get(1).map_err(db)?;
        let p: Vec<u8> = r.get(2).map_err(db)?;
        let hash: Vec<u8> = r.get(3).map_err(db)?;
        if seq + 1 != n || p != prev || hash != sha256(&[&p[..], &e].concat()) {
            return Ok(Json(json!({"valid":false,"first_mismatch":n})).into_response());
        }
        prev = hash;
        seq = n;
    }
    Ok(Json(json!({"valid":true,"seq":seq,"head":hex::encode(prev)})).into_response())
}
async fn stream(State(w): State<Web>, Extension(actor): Extension<Actor>) -> Api {
    use axum::response::sse::{Event, Sse};
    let c = w.app.read().map_err(db)?;
    let rev:String=c.query_row("SELECT printf('%d-%d-%d',coalesce((SELECT max(seq) FROM admin_audit_log WHERE json_extract(CAST(event AS TEXT),'$.ring') IN(SELECT value FROM json_each(?1))),0),(SELECT count(*) FROM approvals a JOIN hosts h ON a.host=h.id WHERE h.ring IN(SELECT value FROM json_each(?1))),coalesce((SELECT max(seen) FROM hosts WHERE ring IN(SELECT value FROM json_each(?1))),0))",[serde_json::to_string(&actor.rings).map_err(db)?],|r|r.get(0)).map_err(db)?;
    let event = Event::default()
        .event("revision")
        .id(&rev)
        .data(rev.clone())
        .retry(Duration::from_secs(5));
    // Re-anchor open tabs after sleep without a second polling loop.
    let time = Event::default().event("time").data(server_ms().to_string());
    Ok(Sse::new(tokio_stream::iter([
        Ok::<_, std::convert::Infallible>(event),
        Ok(time),
    ]))
    .into_response())
}
#[derive(Deserialize)]
struct Revoke {
    rule_id: String,
}
async fn revoke(
    State(w): State<Web>,
    Extension(actor): Extension<Actor>,
    h: HeaderMap,
    Json(q): Json<Revoke>,
) -> Api {
    if !permits(&actor, "acl") {
        return Err(denied());
    }
    let (key, revision) = cas(&h)?;
    let hash = sha256(&serde_json::to_vec(&json!(["revoke", q.rule_id])).map_err(db)?);
    let mut c = w.app.conn().map_err(db)?;
    let tx = c.transaction().map_err(db)?;
    if let Some(r) = replay(&tx, &actor, key, &hash)? {
        return Ok(r);
    }
    let (bytes, state): (Vec<u8>, String) = tx
        .query_row(
            "SELECT rule,state FROM acl_grants WHERE id=?",
            [&q.rule_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(db)?
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "UnknownRule"))?;
    let rule = m2::AclRule::decode(&bytes[..]).map_err(db)?;
    let ring = require_host(&tx, &actor, &rule.host)?;
    if revision != rule.revision {
        return Err(fail(StatusCode::PRECONDITION_FAILED, "RevisionChanged"));
    }
    if state != "Published" {
        return Err(fail(StatusCode::CONFLICT, "AlreadyRevoking"));
    }
    let id = hex::encode(keys::random().map_err(db)?);
    tx.execute(
        "INSERT INTO jobs(id,kind,input,state) VALUES(?,'revoke',?,'AwaitingPublication')",
        params![id, bytes],
    )
    .map_err(db)?;
    tx.execute(
        "UPDATE acl_grants SET state='RevocationRequested' WHERE id=?",
        [&q.rule_id],
    )
    .map_err(db)?;
    let result =
        json!({"job_id":id,"rule_id":q.rule_id,"state":"AwaitingPublication","revision":revision});
    audit(
        &tx,
        json!({"ring":ring,"actor":actor.sid,"operation":"revoke","rule":q.rule_id,"job":id,"at":now()}),
    )?;
    tx.execute(
        "INSERT INTO operation VALUES(?,?,?,?)",
        params![actor.sid, key, hash, result.to_string()],
    )
    .map_err(db)?;
    tx.commit().map_err(db)?;
    Ok((StatusCode::ACCEPTED, Json(result)).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    mod expiry;
    #[tokio::test]
    async fn downloads_hold_permits_until_body_completion_or_drop() -> Result<()> {
        let f = Fixture::new()?;
        const SIZE: usize = 32 * 1024 * 1024;
        let zero_chunk = vec![0; ARTIFACT_CHUNK];
        let mut expected = openssl::sha::Sha256::new();
        for _ in 0..SIZE / ARTIFACT_CHUNK {
            expected.update(&zero_chunk);
        }
        let digest = expected.finish();
        let rowid = {
            let c = f.web.app.conn()?;
            c.execute(
                "INSERT INTO publish_job VALUES(1,NULL,x'00',x'00','Signed',x'00')",
                [],
            )?;
            c.execute("INSERT INTO bundle_targets VALUES('h',1,1)", [])?;
            c.execute(
                "INSERT INTO artifact_blob VALUES(?,zeroblob(?))",
                params![digest, SIZE],
            )?;
            let rowid = c.last_insert_rowid();
            c.execute("INSERT INTO artifact_version VALUES(?,1)", [digest])?;
            rowid
        };
        let get = |sid: String| {
            artifact(
                State(f.web.clone()),
                Extension(Actor {
                    sid,
                    role: "viewer".into(),
                    rings: vec!["default".into()],
                }),
                Route(hex::encode(digest)),
            )
        };
        let mut held = vec![];
        for n in 0..4 {
            let (a, b) = tokio::join!(get(n.to_string()), get(n.to_string()));
            held.push(a.unwrap());
            held.push(b.unwrap());
            assert_eq!(
                get(n.to_string()).await.unwrap_err().0,
                StatusCode::TOO_MANY_REQUESTS
            );
        }
        assert_eq!(
            get("extra".into()).await.unwrap_err().0,
            StatusCode::TOO_MANY_REQUESTS
        );
        // Alter the last byte after verification while eight response bodies remain open.
        // A verified download must still serve its original snapshot in bounded chunks.
        {
            let c = f.web.app.conn()?;
            let mut blob = c.blob_open(
                rusqlite::DatabaseName::Main,
                "artifact_blob",
                "data",
                rowid,
                false,
            )?;
            blob.write_at(&[1], SIZE - 1)?;
            drop(blob);
            let busy: i32 = c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
            assert_eq!(busy, 0);
        }
        let mut body = held.pop().unwrap().into_body().into_data_stream();
        let mut received = 0;
        use tokio_stream::StreamExt;
        while let Some(chunk) = body.next().await {
            let chunk = chunk?;
            assert_eq!(chunk.len(), ARTIFACT_CHUNK);
            assert_eq!(chunk.as_ref(), zero_chunk);
            received += chunk.len();
        }
        assert_eq!(received, SIZE);
        // The completed body released a global permit. A new request checks even the
        // last byte before creating an HTTP response.
        assert_eq!(
            get("extra".into()).await.unwrap_err().0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        {
            let c = f.web.app.conn()?;
            let mut blob = c.blob_open(
                rusqlite::DatabaseName::Main,
                "artifact_blob",
                "data",
                rowid,
                false,
            )?;
            blob.write_at(&[0], SIZE - 1)?;
        }
        held.push(get("extra".into()).await.unwrap());
        drop(held);
        // Dropping unpolled bodies frees both actor slots immediately.
        let (a, b) = tokio::join!(get("0".into()), get("0".into()));
        assert!(a.is_ok() && b.is_ok());
        Ok(())
    }

    const REQUEST: &str = "92b0cd1f-b7f4-4209-9f65-8bf5b4d90d59";
    const USER: &str = "S-1-5-21-1-2-3-1001";
    struct Fixture {
        _dir: tempfile::TempDir,
        web: Web,
        request: ApprovalRequest,
    }
    impl Fixture {
        fn new() -> Result<Self> {
            Self::expiring(now() + 3600)
        }
        fn expiring(expires: i64) -> Result<Self> {
            let dir = tempfile::tempdir()?;
            let keydir = dir.path().join("keys");
            keys::init(&keydir, &dir.path().join("offline"), "localhost")?;
            let app = App::open(&dir.path().join("db"), &keydir)?;
            let args = vec!["한 글".into()];
            let hash = vec![7; 32];
            let request = ApprovalRequest {
                request_id: REQUEST.into(),
                user_sid: USER.into(),
                file_sha256: hash.clone(),
                template_id: "elev.app".into(),
                reason: "inventory".into(),
                action: 3,
                evidence: Some(m2::Evidence {
                    full_sha256: hash.clone(),
                    ci_hashes: vec![hash.clone()],
                    applocker_hash: Some(hash),
                    volume_file_id: Some(m2::ObjectId {
                        volume: 1,
                        file_id: vec![1; 16],
                    }),
                    final_path: r"C:\Apps\work.exe".into(),
                    ..Default::default()
                }),
                session_correlation: vec![4],
                client_nonce: vec![5],
                argv_digest: common_policy::compute_argv_digest(&args).to_vec(),
                args,
                revision: 5,
                ..Default::default()
            };
            common_policy::validate_approval_request(&request).map_err(anyhow::Error::msg)?;
            {
                let c = app.conn()?;
                c.execute("INSERT INTO hosts(id,hostname,fingerprint,status,seen,version,capabilities_v2) VALUES('h','test',x'face','{}',?,4,127)",[now()])?;
                c.execute("INSERT INTO approvals(id,host,state,request,revision) VALUES(?,'h','pending',?,5)",params![REQUEST,serde_json::to_string(&request)?])?;
                c.execute(
                    "INSERT INTO approval_facts VALUES(?,5,3,?,?,?,?,?,'null',?,?)",
                    params![
                        REQUEST,
                        request.evidence.as_ref().unwrap().final_path,
                        serde_json::to_string(&request.args)?,
                        request.argv_digest,
                        request.template_id,
                        request.evidence.as_ref().unwrap().encode_to_vec(),
                        expires - 86400,
                        expires
                    ],
                )?;
            }
            Ok(Self {
                web: Web {
                    app,
                    token: [0; 32],
                    origin: "https://localhost".into(),
                },
                _dir: dir,
                request,
            })
        }
        fn install_policy(&self) -> Result<()> {
            let o = Options {
                action: "promote".into(),
                flow: Some(4),
                max_duration_seconds: None,
                scope: None,
                mask: None,
                acl_expires: None,
                selector: Some("hash".into()),
            };
            let rule = promotion(&self.request, &o).unwrap();
            let b = m2::BundleV2 {
                schema_major: 2,
                group_id: "default".into(),
                host_ids: vec!["h".into()],
                version: 4,
                target_generation: 1,
                rules: vec![rule],
                issued: now(),
                expires: now() + 7200,
                ..Default::default()
            };
            let app = &self.web.app;
            let raw =
                common_crypto::sign_bundle_v2(&app.keys.v2.0, &app.keys.v2.1, &b).encode_to_vec();
            let c = app.conn()?;
            c.execute(
                "INSERT INTO publish_job VALUES(4,NULL,?,?,'Signed',?)",
                params![sha256(&b.encode_to_vec()), b.encode_to_vec(), raw],
            )?;
            c.execute("INSERT INTO bundle_targets VALUES('h',1,4)", [])?;
            let receipt = common_proto::internal::v2::Receipt {
                version: 4,
                raw_sha256: sha256(&raw).to_vec(),
                phase: "Applied".into(),
                ..Default::default()
            };
            c.execute(
                "INSERT INTO apply_receipt VALUES('h',4,'Applied',?,'Applied')",
                [receipt.encode_to_vec()],
            )?;
            Ok(())
        }
    }
    #[test]
    #[ignore = "requires policy-server binary, Python Playwright and Chromium"]
    fn browser_workflow() -> Result<()> {
        let f = Fixture::new()?;
        f.install_policy()?;
        {
            let c = f.web.app.conn()?;
            c.execute("UPDATE hosts SET hostname='Demo-01',status=json_object('telemetry_v1',json_array(3,unixepoch()-80,unixepoch()-35,unixepoch(),unixepoch(),-unixepoch(),0))",[])?;
            c.execute("INSERT INTO hosts(id,hostname,fingerprint,status,seen,ring) VALUES('x','OtherRing',x'01','{}',0,'other')",[])?;
            c.execute("INSERT INTO hosts(id,hostname,fingerprint,status,seen) VALUES('a','Demo-02',x'02','{}',unixepoch()-600)",[])?;
            let mut req = f.request.clone();
            req.request_id = "00000000-0000-4000-8000-000000000001".into();
            c.execute(
                "INSERT INTO approvals(id,host,state,request,revision) VALUES(?,'h','pending',?,5)",
                params![req.request_id, serde_json::to_string(&req)?],
            )?;
            c.execute("INSERT INTO approval_facts SELECT ?,rev,action,target_path,args_json,argv_digest,template_id,evidence,scope,created,exp FROM approval_facts WHERE approval_id=?",params![req.request_id,REQUEST])?;
            expiry::copy_request(&c, "archived", "h", "pending", Some(now() - 600))?;
            expiry::copy_request(&c, "private", "x", "pending", Some(now() - 600))?;
            let e = json!({"sequence":1,"provider":"Microsoft-Windows-AppLocker","event_id":8006,"timestamp":now(),"received_at":now(),"user_sid":USER,"path":"demo/setup.msi","authenticode_sha256":vec![7u8;32]});
            c.execute(
                "INSERT INTO audit_events VALUES('h',1,?,zeroblob(32))",
                [e.to_string()],
            )?;
            let gap = json!({"sequence":2,"provider":"NAL.Telemetry","event_id":1,"timestamp":now(),"received_at":now(),"path":"Microsoft-Windows-AppLocker/MSI and Script"});
            c.execute(
                "INSERT INTO audit_events VALUES('h',2,?,zeroblob(32))",
                [gap.to_string()],
            )?;
            c.execute("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<512) INSERT INTO audit_events SELECT 'x',i,?,zeroblob(32) FROM n",[e.to_string()])?;
        }
        let status = std::process::Command::new("python3")
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/browser.py"))
            .arg(f._dir.path())
            .arg(REQUEST)
            .status()?;
        ensure!(status.success(), "browser checks failed");
        Ok(())
    }
    fn approver() -> Actor {
        Actor {
            sid: "S-1-5-21-1-2-3-1200".into(),
            role: "Approver".into(),
            rings: vec!["default".into()],
        }
    }
    async fn view(w: &Web, actor: Actor) -> std::result::Result<String, Error> {
        let r = preview(
            State(w.clone()),
            Extension(actor),
            Route(REQUEST.into()),
            Json(Options {
                action: "grant".into(),
                flow: Some(2),
                selector: None,
                scope: None,
                mask: None,
                acl_expires: None,
                max_duration_seconds: Some(120),
            }),
        )
        .await?;
        let data = axum::body::to_bytes(r.into_body(), 65536).await.unwrap();
        Ok(
            serde_json::from_slice::<Value>(&data).unwrap()["preview_digest"]
                .as_str()
                .unwrap()
                .into(),
        )
    }
    async fn submit(
        w: Web,
        a: Actor,
        digest: String,
        key: &str,
        revision: u64,
        reason: &str,
    ) -> Api {
        let mut h = HeaderMap::new();
        h.insert("if-match", format!("\"{revision}\"").parse().unwrap());
        h.insert("idempotency-key", key.parse().unwrap());
        decide(
            State(w),
            Extension(a),
            Route(REQUEST.into()),
            h,
            Json(Decision {
                decision: "grant".into(),
                preview_digest: digest,
                reason: reason.into(),
            }),
        )
        .await
    }
    #[tokio::test]
    async fn trace_requires_exact_request_and_current_ring() -> Result<()> {
        let fixture = Fixture::new()?;
        let read = |actor: Actor| {
            operations::trace(
                State(fixture.web.clone()),
                Extension(actor),
                Route(REQUEST.into()),
            )
        };
        let mut actor = approver();
        actor.rings.clear();
        assert_eq!(read(actor).await.unwrap_err().0, StatusCode::NOT_FOUND);
        let value = read(approver()).await.unwrap();
        let data: Value =
            serde_json::from_slice(&axum::body::to_bytes(value.into_body(), 65536).await?)?;
        assert_eq!(data["reason"], "inventory");
        assert_eq!(data["receipts"], json!([]));
        Ok(())
    }
    #[tokio::test]
    async fn filters_and_masks_event_pages_and_scopes_receipts() -> Result<()> {
        let f = Fixture::new()?;
        f.install_policy()?;
        {
            let c = f.web.app.conn()?;
            c.execute("INSERT INTO hosts(id,hostname,fingerprint,status,seen,ring) VALUES('x','hidden',x'01','{}',0,'other')",[])?;
            for (host, seq) in [("h", 1), ("x", 1), ("h", 2)] {
                let e = json!({"sequence":seq,"provider":"Microsoft-Windows-AppLocker","event_id":8006,"timestamp":50,"user_sid":"private","path":"private/demo.msi"});
                c.execute(
                    "INSERT INTO audit_events VALUES(?,?,?,zeroblob(32))",
                    params![host, seq, e.to_string()],
                )?;
            }
            c.execute("INSERT INTO jobs(id,kind,input,state,approval_id,version) VALUES('j','grant',x'00','GrantConsumed',?,4)",[REQUEST])?;
            c.execute("INSERT INTO bundle_targets VALUES('x',1,4)", [])?;
            for host in ["x"] {
                c.execute(
                    "INSERT INTO apply_receipt VALUES(?,4,'Applied',x'00','Applied')",
                    [host],
                )?;
            }
            for id in ["different", REQUEST] {
                audit(&c,json!({"job":"j","host":"h","ring":"default","state":"GrantConsumed","receipt":{"grant_id":"j","request_id":id,"pid":42}})).unwrap();
            }
        }
        async fn value(r: Api) -> Result<Value> {
            Ok(serde_json::from_slice(
                &axum::body::to_bytes(r.unwrap().into_body(), 65536).await?,
            )?)
        }
        for (cursor, seq) in [(4, 2), (3, 1)] {
            let q = serde_json::from_value(
                json!({"cursor":cursor,"limit":1,"target":"demo","outcome":"audit","from":49,"until":50}),
            )?;
            let page = value(
                operations::events(State(f.web.clone()), Extension(approver()), Query(q)).await,
            )
            .await?;
            assert_eq!(page["items"][0]["event"]["sequence"], seq);
            assert_eq!(page["items"][0]["host"], "h");
            assert!(!page.to_string().contains("private"));
        }
        let data = value(
            operations::trace(
                State(f.web.clone()),
                Extension(approver()),
                Route(REQUEST.into()),
            )
            .await,
        )
        .await?;
        assert_eq!(data["receipts"].as_array().unwrap().len(), 1);
        assert_eq!(data["receipts"][0]["pid"], 42);
        assert_eq!(data["apply"].as_array().unwrap().len(), 1);
        let dashboard =
            value(operations::summary(State(f.web.clone()), Extension(approver())).await).await?;
        assert_eq!(dashboard["hosts"], 1);
        assert_eq!(dashboard["unknown"], 1);
        let result =
            value(job(State(f.web), Extension(approver()), Route("j".into())).await).await?;
        assert_eq!(result["id"], "j");
        assert_eq!(result["receipts"].as_array().unwrap().len(), 1);
        Ok(())
    }
    #[tokio::test]
    async fn reviewed_version_survives_window_and_only_applied_confirms() -> Result<()> {
        let f = Fixture::new()?;
        f.install_policy()?;
        {
            let c = f.web.app.conn()?;
            c.execute("UPDATE hosts SET status=json_object('telemetry_v1',json_array(2,0,0,0,-5,1,unixepoch()))",[])?;
            c.execute("INSERT INTO jobs(id,kind,input,state,approval_id) VALUES('j','grant',x'00','GrantFailed',?)",[REQUEST])?;
            audit(&c,json!({"request_id":REQUEST,"job":"j","host":"h","ring":"default","decision":"grant","reviewed_policy":4})).unwrap();
            for _ in 0..66 {
                audit(
                    &c,
                    json!({"job":"j","host":"h","ring":"default","state":"GrantFailed","error":""}),
                )
                .unwrap();
            }
        }
        for (phase, state) in [
            ("Applied", "Applied"),
            ("Applying", "Applying"),
            ("Partial", "Partial"),
            ("Failed", "Failed"),
            ("Applied", "private error"),
        ] {
            f.web.app.conn()?.execute(
                "UPDATE apply_receipt SET layer=?,state=?",
                params![phase, state],
            )?;
            let r = operations::trace(
                State(f.web.clone()),
                Extension(approver()),
                Route(REQUEST.into()),
            )
            .await
            .unwrap();
            let data: Value =
                serde_json::from_slice(&axum::body::to_bytes(r.into_body(), 65536).await?)?;
            assert_eq!(data["receipts"].as_array().unwrap().len(), 64);
            assert_eq!(data["truncated"], true);
            assert_eq!(data["version"], 4);
            assert_eq!(data["receipts"][0]["failed"], true);
            assert_eq!(
                data["apply"][0]["ok"],
                i32::from(phase == "Applied" && state == "Applied")
            );
            assert!(!data.to_string().contains("private error"));
        }
        let r = operations::summary(State(f.web.clone()), Extension(approver()))
            .await
            .unwrap();
        let data: Value =
            serde_json::from_slice(&axum::body::to_bytes(r.into_body(), 65536).await?)?;
        for key in ["queue_unknown", "unconfirmed", "errors", "stale"] {
            assert_eq!(data[key], 1);
        }
        assert_eq!(data["backlog"], 0);
        assert_eq!(data["unknown"], 0);
        Ok(())
    }
    #[tokio::test]
    async fn event_horizon_filters_by_server_time_without_deleting_acks() -> Result<()> {
        let mut f = Fixture::new()?;
        assert!(f.web.app.clone().with_event_view_days(0).is_err());
        f.web.app = f.web.app.with_event_view_days(1)?;
        {
            let c = f.web.app.conn()?;
            for (i, t) in [None, Some(now() - 90000), Some(now())]
                .into_iter()
                .enumerate()
            {
                let e = json!({"sequence":i+1,"provider":"NAL.Telemetry","event_id":1,"timestamp":now(),"received_at":t,"path":"Microsoft-Windows-AppLocker/MSI and Script"});
                c.execute(
                    "INSERT INTO audit_events VALUES('h',?,?,zeroblob(32))",
                    params![i + 1, e.to_string()],
                )?;
            }
        }
        let response = operations::events(
            State(f.web.clone()),
            Extension(approver()),
            Query(Default::default()),
        )
        .await
        .unwrap();
        let page: Value =
            serde_json::from_slice(&axum::body::to_bytes(response.into_body(), 65536).await?)?;
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        assert_eq!(page["items"][0]["outcome"], "gap");
        assert_eq!(
            page["items"][0]["event"]["path"],
            "AppLocker · MSI / Script"
        );
        assert_eq!(
            crate::admin::events(State(f.web.app.clone()))
                .await
                .unwrap()
                .0
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            f.web
                .app
                .read()?
                .query_row("SELECT count(*) FROM audit_events", [], |r| r
                    .get::<_, usize>(0))?,
            3
        );
        Ok(())
    }
    #[test]
    fn t19_preview_binds_msi_warning_path_object_args_and_flow() -> Result<()> {
        let fixture = Fixture::new()?;
        let mut f = facts(&*fixture.web.app.read()?, REQUEST).unwrap();
        let e = f.request.evidence.as_mut().unwrap();
        e.kind = FileKind::Msi as i32;
        e.final_path = r"C:\Apps\package.msi".into();
        e.msi_has_custom_actions = true;
        f.request.args.clear();
        f.request.argv_digest = common_policy::compute_argv_digest(&[]).to_vec();
        let mut options = Options {
            action: "grant".into(),
            flow: Some(2),
            max_duration_seconds: None,
            scope: None,
            mask: None,
            acl_expires: None,
            selector: None,
        };
        let exp = now() + 300;
        let first = preview_data(&f, &options, exp).unwrap();
        assert!(first["warnings"][0].as_str().unwrap().contains("UMCI"));
        options.flow = Some(3);
        let second = preview_data(&f, &options, exp).unwrap();
        assert_ne!(first["preview_digest"], second["preview_digest"]);
        f.request
            .evidence
            .as_mut()
            .unwrap()
            .volume_file_id
            .as_mut()
            .unwrap()
            .file_id[0] ^= 1;
        let changed = preview_data(&f, &options, exp).unwrap();
        assert_ne!(second["preview_digest"], changed["preview_digest"]);
        options.flow = Some(0);
        assert_eq!(
            preview_data(&f, &options, exp).unwrap_err().0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
        Ok(())
    }
    #[tokio::test]
    async fn t17_roles_self_approval_and_ring_check() -> Result<()> {
        let f = Fixture::new()?;
        for actor in [
            Actor {
                sid: USER.into(),
                ..approver()
            },
            Actor {
                role: "Auditor".into(),
                ..approver()
            },
            Actor {
                rings: vec!["different".into()],
                ..approver()
            },
        ] {
            assert_eq!(
                view(&f.web, actor.clone()).await.unwrap_err().0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                submit(f.web.clone(), actor, "fake".into(), "try", 5, "test")
                    .await
                    .unwrap_err()
                    .0,
                StatusCode::FORBIDDEN
            );
        }
        assert!(directory::identity(&f.web.app, "user", Some(""))
            .await
            .is_err());
        Ok(())
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn t20_concurrent_decisions_and_first_signed_bytes_survive_restart() -> Result<()> {
        let f = Fixture::new()?;
        let a = approver();
        let d = view(&f.web, a.clone()).await.unwrap();
        let error = submit(f.web.clone(), a.clone(), d, "before", 5, "reviewed")
            .await
            .unwrap_err();
        assert_eq!(error.1 .0["code"], "RequiresPolicyPublication");
        f.install_policy()?;
        let d = view(&f.web, a.clone()).await.unwrap();
        let mut tasks = Vec::new();
        for _ in 0..6 {
            tasks.push(tokio::spawn(submit(
                f.web.clone(),
                a.clone(),
                d.clone(),
                "same",
                5,
                "reviewed",
            )));
        }
        let mut first = None;
        for t in tasks {
            let r = t.await?.unwrap();
            assert_eq!(r.status(), StatusCode::ACCEPTED);
            let bytes = axum::body::to_bytes(r.into_body(), 65536).await?;
            if let Some(previous) = &first {
                assert_eq!(previous, &bytes)
            } else {
                first = Some(bytes)
            }
        }
        assert_eq!(
            submit(
                f.web.clone(),
                a.clone(),
                d.clone(),
                "different",
                5,
                "reviewed"
            )
            .await
            .unwrap_err()
            .0,
            StatusCode::PRECONDITION_FAILED
        );
        assert_eq!(
            submit(f.web.clone(), a, d, "same", 5, "changed")
                .await
                .unwrap_err()
                .0,
            StatusCode::CONFLICT
        );
        let root = f._dir.path();
        let new = App::open(&root.join("db"), &root.join("keys"))?;
        assert!(sign_next(&new)?);
        let read = |app: &App| -> Result<Vec<u8>> {
            Ok(app.read()?.query_row(
                "SELECT envelope FROM signed_grant WHERE approval_id=?",
                [REQUEST],
                |r| r.get(0),
            )?)
        };
        let first = read(&new)?;
        drop(new);
        let restarted = App::open(&root.join("db"), &root.join("keys"))?;
        assert!(!sign_next(&restarted)?);
        assert_eq!(read(&restarted)?, first);
        let raw = SignedEnvelope::decode(&first[..])?;
        let g = m2::Grant::decode(&raw.payload[..])?;
        assert_eq!(g.argv_digest, f.request.argv_digest);
        assert_eq!(g.max_uses, 1);
        assert_eq!(
            restarted
                .read()?
                .query_row("SELECT count(*) FROM decision", [], |r| r
                    .get::<_, usize>(0))?,
            1
        );
        assert!(restarted
            .conn()?
            .execute("UPDATE signed_grant SET immutable_input=x'00'", [])
            .is_err());
        let _ = restarted
            .conn()?
            .execute("UPDATE admin_audit_log SET event=x'00' WHERE seq=1", [])?;
        let r = audit_verify(State(f.web)).await.unwrap();
        let body = axum::body::to_bytes(r.into_body(), 65536).await?;
        assert_eq!(serde_json::from_slice::<Value>(&body)?["first_mismatch"], 1);
        Ok(())
    }
}

#[cfg(test)]
impl Web {
    pub(crate) fn for_test(app: App) -> Self {
        Self {
            app,
            token: [0; 32],
            origin: "https://localhost".into(),
        }
    }
}
