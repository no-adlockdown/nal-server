use super::*;
use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
type Api = std::result::Result<Json<Value>, (StatusCode, String)>;
fn error(e: anyhow::Error) -> (StatusCode, String) {
    eprintln!("admin: {e}");
    (StatusCode::INTERNAL_SERVER_ERROR, "server error".into())
}
async fn authorize(State(expected): State<[u8; 32]>, r: Request, next: Next) -> Response {
    if r.headers()
        .get("authorization")
        .map(|h| openssl::memcmp::eq(&expected, &sha256(h.as_bytes())))
        != Some(true)
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(r).await
}
pub fn router(app: App, token: &str) -> Result<Router> {
    ensure!(
        token.len() >= 32,
        "NAL_ADMIN_TOKEN must have at least 32 characters"
    );
    Ok(Router::new()
        .route("/hosts", get(hosts))
        .route("/tokens", post(token_issue))
        .route("/policies", post(publish))
        .route("/policies/validate", post(validate))
        .route("/events", get(events))
        .route("/ad/sync", post(sync))
        .route("/ad/principals", get(principals))
        .layer(middleware::from_fn_with_state(
            sha256(format!("Bearer {token}").as_bytes()),
            authorize,
        ))
        .with_state(app.clone())
        .merge(crate::console::router(app, token)))
}
async fn token_issue(State(a): State<App>) -> Api {
    Ok(Json(
        json!({"token":a.token().map_err(error)?,"ttl_seconds":900}),
    ))
}
async fn publish(State(a): State<App>, Json(p): Json<Policy>) -> Api {
    policy(&a, p, false)
}
async fn validate(State(a): State<App>, Json(p): Json<Policy>) -> Api {
    policy(&a, p, true)
}
fn policy(a: &App, p: Policy, check: bool) -> Api {
    a.publish(p, check)
        .map(Json)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))
}
async fn sync(State(a): State<App>) -> Api {
    Ok(Json(
        json!({"count":directory::sync(&a).await.map_err(error)?}),
    ))
}
fn list(a: &App, sql: &str) -> Result<Value> {
    let c = a.read()?;
    let mut stmt = c.prepare(sql)?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::<Value>::new();
    while let Some(r) = rows.next()? {
        out.push(serde_json::from_str(&r.get::<_, String>(0)?)?);
    }
    Ok(json!(out))
}
async fn hosts(State(a): State<App>) -> Api {
    list(
        &a,
        "SELECT json_object(
        'id',id,'hostname',hostname,'computer_sid',computer_sid,'computer_guid',computer_guid,
        'version',version,'status',json(status),'last_seen',seen,'last_seq',last_seq)
        FROM hosts ORDER BY hostname,id",
    )
    .map(Json)
    .map_err(error)
}
pub(crate) async fn events(State(a): State<App>) -> Api {
    // The legacy endpoint remains limited to the most recent 1,000 rows.
    let cutoff = a.event_cutoff();
    let mut result = list(
        &a,
        "SELECT json_object('host',host,'event',json(data),'batch_hash',hex(batch_hash))
        FROM audit_events ORDER BY rowid DESC LIMIT 1000",
    )
    .map_err(error)?;
    if let (Some(items), Some(min)) = (result.as_array_mut(), cutoff) {
        items.retain(|v| v["event"]["received_at"].as_i64().is_some_and(|t| t >= min));
    }
    Ok(Json(result))
}
async fn principals(State(a): State<App>) -> Api {
    list(&a, "SELECT data FROM ad_principals ORDER BY dn")
        .map(Json)
        .map_err(error)
}
