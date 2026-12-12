use anyhow::Result;
use policy_server::{keys, App};
use rusqlite::Connection;
use std::path::Path;
fn assert_preserved(path: &Path, version: i32) -> Result<()> {
    let c = Connection::open(path)?;
    assert_eq!(
        c.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))?,
        version
    );
    for sql in [
        "SELECT hostname FROM hosts WHERE fingerprint=x'face'",
        "SELECT request FROM approvals WHERE host='h'",
        "SELECT data FROM audit_events WHERE sequence=9 AND batch_hash=x'beef'",
        "SELECT hex(envelope) FROM policies WHERE version=7",
        "SELECT hex(hash) FROM bootstrap_tokens WHERE expires=79",
    ] {
        let result: String = c.query_row(sql, [], |r| r.get(0))?;
        assert!(
            matches!((sql,result.as_str()),(s,"test-host") if s.contains("hostname"))
                || result == "{}"
                || result == "FEED"
                || result == "1234"
        );
    }
    assert!(c
        .prepare("PRAGMA foreign_key_check")?
        .query([])?
        .next()?
        .is_none());
    Ok(())
}
#[test]
fn t26_upgrade_backup_and_restart_preserve_v1_rows() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("server.sqlite");
    let keydir = dir.path().join("keys");
    keys::init(&keydir, &dir.path().join("offline"), "localhost")?;
    let c = Connection::open(&path)?;
    c.execute_batch(include_str!("../migrations/001.sql"))?;
    c.execute_batch("INSERT INTO hosts(id,hostname,fingerprint,status,seen) VALUES('h','test-host',x'face','{}',42);
    INSERT INTO policies VALUES(7,42,x'feed'); INSERT INTO audit_events VALUES('h',9,'{}',x'beef');
    INSERT INTO bootstrap_tokens VALUES(x'1234',79); INSERT INTO approvals VALUES('r','h','pending','{}');")?;
    drop(c);
    for _ in 0..2 {
        drop(App::open(&path, &keydir)?);
        assert_preserved(&path, 3)?;
    }
    let backups: Vec<_> = std::fs::read_dir(dir.path())?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".v1-"))
        .collect();
    assert_eq!(backups.len(), 1);
    assert_preserved(&backups[0].path(), 1)?;
    Ok(())
}
