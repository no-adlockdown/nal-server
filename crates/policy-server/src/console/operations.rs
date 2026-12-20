use super::*;

#[derive(Default, Deserialize)]
pub(super) struct Search {
    cursor: Option<i64>,
    limit: Option<usize>,
    from: Option<i64>,
    until: Option<i64>,
    #[serde(default)]
    target: String,
    #[serde(default)]
    outcome: String,
}

fn classify(provider: &str, id: u64) -> &'static str {
    match (provider, id) {
        ("Microsoft-Windows-AppLocker", 8002 | 8005) => "allowed",
        ("Microsoft-Windows-AppLocker", 8003 | 8006)
        | ("Microsoft-Windows-CodeIntegrity", 3076) => "audit",
        ("Microsoft-Windows-AppLocker", 8004 | 8007)
        | ("Microsoft-Windows-CodeIntegrity", 3077)
        | ("NAL.Broker", 1001) => "blocked",
        ("NAL.Telemetry", 1) => "gap",
        ("NAL.Broker", 1002 | 1004) => "attempt",
        ("Microsoft-Windows-Security-Auditing", 4688) => "created",
        _ => "unknown",
    }
}
fn pseudonym(v: &Value) -> Value {
    v.as_str()
        .filter(|s| !s.is_empty())
        .map(|s| json!(format!("…{}", hex::encode(&sha256(s.as_bytes())[..6]))))
        .unwrap_or_default()
}

// Bound work even when no visible rows match. A sparse page can still have a cursor.
pub(super) async fn events(
    State(w): State<Web>,
    Extension(actor): Extension<Actor>,
    Query(q): Query<Search>,
) -> Api {
    if q.target.len() > 128
        || q.outcome.len() > 24
        || q.from.zip(q.until).is_some_and(|(a, b)| a > b)
    {
        return Err(invalid());
    }
    let c = w.app.read().map_err(db)?;
    let mut stmt = c
        .prepare(
            "SELECT e.rowid,e.host,substr(h.hostname,1,128),e.data
 FROM audit_events e NOT INDEXED CROSS JOIN hosts h ON h.id=e.host
 WHERE e.rowid<?1 AND e.rowid>=?2 AND h.ring IN (SELECT value FROM json_each(?3))
 ORDER BY e.rowid DESC",
        )
        .map_err(db)?;
    let end = match q.cursor {
        Some(n) if n > 0 => n,
        Some(_) => return Err(invalid()),
        None => c
            .query_row(
                "SELECT coalesce(max(rowid),0)+1 FROM audit_events",
                [],
                |r| r.get(0),
            )
            .map_err(db)?,
    };
    let start = (end - 512).max(1);
    let mut next = (start > 1).then_some(start);
    let mut rows = stmt
        .query(params![
            end,
            start,
            serde_json::to_string(&actor.rings).map_err(db)?
        ])
        .map_err(db)?;
    let mut items = vec![];
    let query = q.target.to_lowercase();
    let cutoff = w.app.event_cutoff();
    let mut bytes = 0usize;
    while let Some(row) = rows.next().map_err(db)? {
        let id: i64 = row.get(0).map_err(db)?;
        let data: String = row.get(3).map_err(db)?;
        if bytes > 2 * 1024 * 1024 {
            next = Some(id + 1);
            break;
        }
        bytes += data.len();
        let e: Value = serde_json::from_str(&data).map_err(db)?;
        if cutoff.is_some_and(|min| e["received_at"].as_i64().is_none_or(|t| t < min)) {
            continue;
        }
        let name: String = row.get(2).map_err(db)?;
        let host: String = row.get(1).map_err(db)?;
        let outcome = classify(
            e["provider"].as_str().unwrap_or_default(),
            e["event_id"].as_u64().unwrap_or_default(),
        );
        let at = e["timestamp"].as_i64().unwrap_or_default();
        if (!q.outcome.is_empty() && q.outcome != outcome)
            || q.from.is_some_and(|v| v > at)
            || q.until.is_some_and(|v| v < at)
        {
            continue;
        }
        let file = e["path"]
            .as_str()
            .unwrap_or_default()
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .chars()
            .take(256)
            .collect::<String>();
        let file = if outcome == "gap" {
            match e["path"].as_str() {
                Some("Microsoft-Windows-AppLocker/EXE and DLL") => "AppLocker · EXE / DLL",
                Some("Microsoft-Windows-AppLocker/MSI and Script") => "AppLocker · MSI / Script",
                Some("Microsoft-Windows-CodeIntegrity/Operational") => "코드 무결성",
                Some("Security") => "보안",
                _ => "채널 미확인",
            }
            .to_owned()
        } else {
            file
        };
        if ![&name, &host, &file]
            .iter()
            .any(|v| v.to_lowercase().contains(&query))
        {
            continue;
        }
        let public = json!({"sequence":e["sequence"],"path":file,"timestamp":at,"received_at":e["received_at"],
 "event_id":e["event_id"],"provider":e["provider"].as_str().unwrap_or_default().chars().take(96).collect::<String>(),
 "user_sid":pseudonym(&e["user_sid"]),"authenticode_sha256":e["authenticode_sha256"].as_array().filter(|a|a.len()==32 && a.iter().all(|n|n.as_u64().is_some_and(|x|x<=255)))});
        items.push(json!({"host":host,"hostname":name,"outcome":outcome,"event":public}));
        if items.len() >= q.limit.unwrap_or(50).clamp(1, 100) {
            next = (id > 1).then_some(id);
            break;
        }
    }
    Ok(
        Json(json!({"items":items,"next_cursor":next,"as_of":now(),"received_since":cutoff}))
            .into_response(),
    )
}

pub(super) async fn trace(
    State(w): State<Web>,
    Extension(actor): Extension<Actor>,
    Route(id): Route<String>,
) -> Api {
    if id.len() > 128 {
        return Err(invalid());
    }
    let mut conn = w.app.read().map_err(db)?;
    let c = conn.transaction().map_err(db)?;
    let as_of_ms = server_ms();
    let raw:String=c.query_row(&format!("SELECT json_object('id',a.id,'host',a.host,'hostname',h.hostname,'ring',h.ring,
 'requester',json_extract(a.request,'$.user_sid'),'reason',json_extract(a.request,'$.reason'),
 'target',a.target_path,'requested',a.created,'expires',a.exp,'state',a.review_state,'reviewer',d.actor_sid,
 'request_expired',json(iif(a.review_state<>a.state,'true','false')),'as_of_ms',?4,
 'note',a.note,'decided',d.decided_at,'kind',j.kind,'job',j.id,'phase',j.state,'version',j.version,
 'grant',g.state)
 FROM {APPROVAL_ROWS} a JOIN hosts h ON h.id=a.host
 LEFT JOIN decision d ON d.approval_id=a.id LEFT JOIN jobs j ON j.approval_id=a.id
 LEFT JOIN signed_grant g ON g.id=j.id AND g.host=a.host AND g.approval_id=a.id
 WHERE a.id=?2 AND h.ring IN(SELECT value FROM json_each(?3))"),params![as_of_ms/1000,id,serde_json::to_string(&actor.rings).map_err(db)?,as_of_ms],|r|r.get(0)).optional().map_err(db)?.ok_or_else(||fail(StatusCode::NOT_FOUND,"RequestNotFound"))?;
    let mut item: Value = serde_json::from_str(&raw).map_err(db)?;
    if !matches!(actor.role.as_str(), "Admin" | "Approver" | "AclAdmin") {
        for field in ["requester", "reviewer"] {
            item[field] = pseudonym(&item[field]);
        }
        item["target"] = json!(item["target"]
            .as_str()
            .unwrap_or_default()
            .rsplit(['/', '\\'])
            .next());
        item["reason"] = Value::Null;
        item["note"] = Value::Null;
    }
    let mut receipts = vec![];
    let mut reviewed = None;
    let mut truncated = false;
    if let Some(job) = item["job"].as_str() {
        reviewed=c.query_row("SELECT json_extract(CAST(event AS TEXT),'$.reviewed_policy')
 FROM admin_audit_log INDEXED BY audit_by_job
 WHERE CASE WHEN json_valid(CAST(event AS TEXT)) THEN json_extract(CAST(event AS TEXT),'$.job') END=?1
 AND json_extract(CAST(event AS TEXT),'$.request_id')=?2
 AND json_extract(CAST(event AS TEXT),'$.host')=?3
 AND json_extract(CAST(event AS TEXT),'$.ring')=?4
 AND json_extract(CAST(event AS TEXT),'$.decision')='grant'
 ORDER BY seq LIMIT 1",params![job,id,item["host"].as_str(),item["ring"].as_str()],|r|r.get::<_,Option<u64>>(0)).optional().map_err(db)?.flatten();
        let mut stmt=c.prepare("SELECT seq,event FROM admin_audit_log
 WHERE CASE WHEN json_valid(CAST(event AS TEXT)) THEN json_extract(CAST(event AS TEXT),'$.job') END=?
 ORDER BY seq DESC LIMIT 65").map_err(db)?;
        let mut rows = stmt.query([job]).map_err(db)?;
        let mut inspected = 0;
        while let Some(row) = rows.next().map_err(db)? {
            if inspected == 64 {
                truncated = true;
                break;
            }
            inspected += 1;
            let raw: Vec<u8> = row.get(1).map_err(db)?;
            let e: Value = serde_json::from_slice(&raw).map_err(db)?;
            if e["ring"] != item["ring"] || e["host"] != item["host"] {
                continue;
            }
            let r = &e["receipt"];
            if !r.is_null() && (r["request_id"] != id || r["grant_id"] != job) {
                continue;
            }
            if e["state"].is_null() {
                continue;
            }
            receipts.push(json!({"audit":row.get::<_,i64>(0).map_err(db)?,"received":e["at"],"phase":e["state"],"seq":r["seq"],"occurred":r["occurred_at_unix"],"pid":r["pid"],"failed":e["state"]=="GrantFailed" || r["phase"]=="GrantFailed" || e["error"].as_str().is_some_and(|s|!s.is_empty())}));
        }
    }
    item["truncated"] = json!(truncated);
    item["apply"] = json!([]);
    if let Some(version) = reviewed.or_else(|| item["version"].as_u64()) {
        item["version"] = json!(version);
        let raw:String=c.query_row("SELECT json_group_array(json_object('phase',layer,'ok',layer='Applied' AND state='Applied','failed',layer='Failed' OR layer<>state)) FROM apply_receipt WHERE host=? AND version=? AND layer IN ('Prepared','Applying','Applied','Partial','Failed','recovery')",params![item["host"].as_str(),version],|r|r.get(0)).map_err(db)?;
        item["apply"] = serde_json::from_str(&raw).map_err(db)?;
    }
    item["receipts"] = json!(receipts);
    Ok(Json(item).into_response())
}

pub(super) async fn summary(State(w): State<Web>, Extension(actor): Extension<Actor>) -> Api {
    let c = w.app.read().map_err(db)?;
    let rings = serde_json::to_string(&actor.rings).map_err(db)?;
    let as_of_ms = server_ms();
    let raw:String=c.query_row(&format!("WITH visible AS (SELECT * FROM hosts WHERE ring IN (SELECT value FROM json_each(?2))),
 queue AS (SELECT count(*) AS total, min(exp) AS deadline FROM {APPROVAL_ROWS}
           WHERE state='pending' AND review_state='pending' AND host IN(SELECT id FROM visible))
 SELECT json_object('hosts',count(*),'offline',count(*) FILTER(WHERE seen<=?1-180),
 'unknown',count(*) FILTER(WHERE json_type(status,'$.telemetry_v1') IS NULL),
 'unconfirmed',count(*) FILTER(WHERE EXISTS(SELECT 1 FROM json_each(status,'$.telemetry_v1') WHERE key>=3 AND value=0)),
 'queue_unknown',count(*) FILTER(WHERE json_extract(status,'$.telemetry_v1[0]')>0 AND json_extract(status,'$.telemetry_v1[1]')=0),
 'stale',count(*) FILTER(WHERE EXISTS(SELECT 1 FROM json_each(status,'$.telemetry_v1') WHERE key>=3 AND value>0 AND value<?1-180)),
 'backlog',count(*) FILTER(WHERE json_extract(status,'$.telemetry_v1[0]')>=3276 OR
 (json_extract(status,'$.telemetry_v1[0]')>0 AND json_extract(status,'$.telemetry_v1[1]') BETWEEN 1 AND ?1-61)),
 'errors',count(*) FILTER(WHERE EXISTS(SELECT 1 FROM json_each(status,'$.telemetry_v1') WHERE key>=3 AND value<0)),
 'pending',(SELECT total FROM queue),'next_expiry',(SELECT deadline FROM queue),'as_of_ms',?3,
 'directory',(SELECT CASE WHEN healthy=1 THEN synced END FROM directory_state WHERE id=1)) FROM visible"),
 params![as_of_ms/1000,rings,as_of_ms],|r|r.get(0)).map_err(db)?;
    Ok(Json(serde_json::from_str::<Value>(&raw).map_err(db)?).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn channel_outcomes() {
        for (id, class) in [
            (8002, "allowed"),
            (8003, "audit"),
            (8004, "blocked"),
            (8005, "allowed"),
            (8006, "audit"),
            (8007, "blocked"),
        ] {
            assert_eq!(classify("Microsoft-Windows-AppLocker", id), class);
            assert_eq!(classify("other", id), "unknown");
        }
        assert_eq!(classify("NAL.Broker", 1002), "attempt");
    }
}
