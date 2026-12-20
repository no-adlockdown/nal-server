use super::*;

// Populate an existing database, including pre-v2 rows without immutable facts.
pub(super) fn copy_request(
    c: &Connection,
    id: &str,
    host: &str,
    state: &str,
    expires: Option<i64>,
) -> Result<()> {
    c.execute(
        "INSERT INTO approvals(id,host,state,request,revision)
         SELECT ?1,?2,?3,json_set(request,'$.request_id',?1,'$.reason',?1),revision
         FROM approvals WHERE id=?4",
        params![id, host, state, REQUEST],
    )?;
    if let Some(exp) = expires {
        c.execute(
            "INSERT INTO approval_facts SELECT ?1,rev,action,target_path,args_json,argv_digest,
             template_id,evidence,scope,?2-86400,?2 FROM approval_facts WHERE approval_id=?3",
            params![id, exp, REQUEST],
        )?;
    }
    Ok(())
}

async fn body(result: Api) -> Result<Value> {
    let bytes = axum::body::to_bytes(result.unwrap().into_body(), 65536).await?;
    Ok(serde_json::from_slice(&bytes)?)
}
async fn page(w: &Web, query: Value) -> Api {
    list(
        State(w.clone()),
        Extension(approver()),
        Route("approvals".into()),
        Query(serde_json::from_value(query).unwrap()),
    )
    .await
}
fn conflict<T: std::fmt::Debug>(result: std::result::Result<T, Error>, code: &str) {
    let (status, Json(error)) = result.unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["code"], code);
}

#[test]
fn exact_boundary_agrees_for_reads_and_writes() -> Result<()> {
    let exp = 1_800_000_000;
    let f = Fixture::expiring(exp)?;
    let c = f.web.app.read()?;
    let facts = facts(&c, REQUEST).unwrap();
    let sql = format!("SELECT review_state FROM {APPROVAL_ROWS} WHERE id=?2");
    for (at, state) in [(exp - 1, "pending"), (exp, "expired"), (exp + 1, "expired")] {
        assert_eq!(
            c.query_row(&sql, params![at, REQUEST], |r| r.get::<_, String>(0))?,
            state
        );
        if at < exp {
            facts.require_pending(at).unwrap();
        } else {
            conflict(facts.require_pending(at), "ApprovalExpired");
        }
    }
    Ok(())
}

#[tokio::test]
async fn existing_records_filter_before_paging_and_preserve_decisions_and_scope() -> Result<()> {
    let deadline = now() + 600;
    let f = Fixture::expiring(deadline)?;
    let old = deadline - 3600;
    {
        let c = f.web.app.conn()?;
        c.execute("INSERT INTO hosts(id,hostname,fingerprint,status,seen,ring) VALUES('x','hidden',x'01','{}',0,'other')",[])?;
        copy_request(&c, "first", "h", "pending", Some(old))?;
        copy_request(&c, "legacy", "h", "pending", None)?;
        copy_request(&c, "last", "h", "pending", Some(old))?;
        copy_request(&c, "hidden", "x", "pending", Some(old))?;
        copy_request(&c, "outside", "x", "pending", Some(deadline - 60))?;
        for state in [
            "rejected",
            "approved_grant",
            "published",
            "AwaitingPublication",
            "Queued",
            "expired",
        ] {
            copy_request(&c, state, "h", state, Some(old))?;
            c.execute(
                "INSERT INTO decision VALUES(?,?,?,6,'{}',x'00',?)",
                params![state, USER, approver().sid, old - 1],
            )?;
            c.execute(
                "UPDATE approvals SET revision=6,note='reviewed' WHERE id=?",
                [state],
            )?;
        }
    }
    let root = f._dir.path();
    let w = Web::for_test(App::open(&root.join("db"), &root.join("keys"))?);
    let queue = body(page(&w, json!({"pending":true})).await).await?;
    let pending = queue["items"].as_array().unwrap();
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0]["id"], "legacy");
    assert!(pending[0]["expires"].is_null() && pending[0]["argv_digest"].is_null());
    assert_eq!(pending[1]["id"], REQUEST);
    assert_eq!(pending[1]["expires"], deadline);
    assert_eq!(pending[1]["request_expired"], false);
    assert_eq!(queue["as_of_ms"].as_i64().unwrap() / 1000, queue["as_of"]);
    let summary = body(operations::summary(State(w.clone()), Extension(approver())).await).await?;
    assert_eq!(summary["pending"], 2);
    assert_eq!(summary["next_expiry"], deadline);
    assert_eq!(
        page(&w, json!({"pending":true,"expired":true}))
            .await
            .unwrap_err()
            .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let mut cursor = Value::Null;
    for id in ["last", "first"] {
        let mut q = json!({"expired":true,"limit":1});
        if !cursor.is_null() {
            q["cursor"] = cursor;
        }
        let result = body(page(&w, q).await).await?;
        if id == "last" {
            assert_eq!(result["next_expiry"], deadline);
        }
        assert_eq!(result["items"].as_array().unwrap().len(), 1);
        let item = &result["items"][0];
        assert_eq!(item["id"], id);
        assert_eq!(item["state"], "expired");
        assert_eq!(item["request_expired"], true);
        assert_eq!(item["expires"], old);
        assert!(item["request"].get("client_nonce").is_none());
        assert!(item["request"].get("session_correlation").is_none());
        cursor = result["next_cursor"].clone();
    }
    assert!(cursor.is_null());
    let all = body(page(&w, json!({})).await).await?;
    assert_eq!(all["items"].as_array().unwrap().len(), 10);
    let trace = |id: &str, actor| {
        operations::trace(State(w.clone()), Extension(actor), Route(id.to_owned()))
    };
    assert_eq!(
        trace("hidden", approver()).await.unwrap_err().0,
        StatusCode::NOT_FOUND
    );
    let masked = body(
        trace(
            "first",
            Actor {
                role: "Auditor".into(),
                ..approver()
            },
        )
        .await,
    )
    .await?;
    assert_eq!(masked["state"], "expired");
    assert_eq!(masked["request_expired"], true);
    assert!(masked["reason"].is_null() && masked["reviewer"].is_null());
    assert_ne!(masked["requester"], USER);
    for item in all["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["revision"] == 6)
    {
        let id = item["id"].as_str().unwrap();
        assert_eq!(item["state"], id);
        assert_eq!(item["request_expired"], false);
        let record = body(trace(id, approver()).await).await?;
        assert_eq!(record["state"], id);
        assert_eq!(record["request_expired"], false);
        assert_eq!(record["note"], "reviewed");
        assert_eq!(record["decided"], old - 1);
    }
    let review = |id: &str| {
        preview(
            State(w.clone()),
            Extension(approver()),
            Route(id.into()),
            Json(serde_json::from_value(json!({"action":"reject"})).unwrap()),
        )
    };
    conflict(review("legacy").await, "ResubmitApproval");
    conflict(review("rejected").await, "AlreadyDecided");
    assert_eq!(review("hidden").await.unwrap_err().0, StatusCode::FORBIDDEN);
    Ok(())
}

#[tokio::test]
async fn expired_grant_and_rejection_do_not_create_a_decision_or_job() -> Result<()> {
    let f = Fixture::expiring(now() - 1)?;
    f.install_policy()?;
    let w = &f.web;
    for actor in [
        Actor {
            sid: USER.into(),
            ..approver()
        },
        Actor {
            rings: vec![],
            ..approver()
        },
        Actor {
            role: "Auditor".into(),
            ..approver()
        },
    ] {
        assert_eq!(
            view(w, actor.clone()).await.unwrap_err().0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            submit(w.clone(), actor, "old".into(), "key", 5, "test")
                .await
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
    }
    for action in ["grant", "reject"] {
        let options: Options = serde_json::from_value(json!({"action":action}))?;
        conflict(
            preview(
                State(w.clone()),
                Extension(approver()),
                Route(REQUEST.into()),
                Json(options.clone()),
            )
            .await,
            "ApprovalExpired",
        );
        // A previously issued preview may still be inside its own five minutes.
        let digest = {
            let c = w.app.conn()?;
            let expires = now() + 200;
            let data = preview_data(&facts(&c, REQUEST).unwrap(), &options, expires).unwrap();
            let digest = data["preview_digest"].as_str().unwrap().to_owned();
            c.execute(
                "INSERT INTO previews VALUES(?,?,?,?,?)",
                params![
                    digest,
                    approver().sid,
                    REQUEST,
                    serde_json::to_string(&options)?,
                    expires
                ],
            )?;
            digest
        };
        let mut h = HeaderMap::new();
        h.insert("if-match", "\"5\"".parse()?);
        h.insert("idempotency-key", "key".parse()?);
        conflict(
            decide(
                State(w.clone()),
                Extension(approver()),
                Route(REQUEST.into()),
                h,
                Json(Decision {
                    decision: action.into(),
                    preview_digest: digest,
                    reason: "reviewed".into(),
                }),
            )
            .await,
            "ApprovalExpired",
        );
    }
    let c = w.app.read()?;
    for table in [
        "decision",
        "signed_grant",
        "jobs",
        "operation",
        "admin_audit_log",
    ] {
        assert_eq!(
            c.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                .get::<_, i64>(0))?,
            0
        );
    }
    assert!(c.query_row(
        "SELECT state='pending' AND revision=5 AND note='' FROM approvals WHERE id=?",
        [REQUEST],
        |r| r.get::<_, bool>(0)
    )?);
    Ok(())
}

#[tokio::test]
async fn short_review_window_keeps_other_conflicts_and_idempotency_distinct() -> Result<()> {
    let exp = now() + 90;
    let f = Fixture::expiring(exp)?;
    f.install_policy()?;
    let w = &f.web;
    let send = |digest, reason| submit(w.clone(), approver(), digest, "key", 5, reason);
    conflict(send("missing".into(), "ok").await, "PreviewExpired");
    let data = body(
        preview(
            State(w.clone()),
            Extension(approver()),
            Route(REQUEST.into()),
            Json(serde_json::from_value(json!({"action":"grant"}))?),
        )
        .await,
    )
    .await?;
    assert_eq!(data["review_until"], exp);
    assert!(data["expires"].as_i64().unwrap() > exp);
    let digest = data["preview_digest"].as_str().unwrap().to_owned();
    let first = body(send(digest.clone(), "ok").await).await?;
    assert_eq!(first["state"], "Queued");
    assert_eq!(first, body(send(digest.clone(), "ok").await).await?);
    conflict(send(digest, "different").await, "IdempotencyConflict");
    conflict(view(w, approver()).await, "AlreadyDecided");
    Ok(())
}
