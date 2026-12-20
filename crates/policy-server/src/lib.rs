pub mod admin;
pub mod artifacts;
mod console;
pub mod directory;
pub mod gateway;
pub mod keys;
mod publication;
mod revocations;
use anyhow::{ensure, Result};
use common_proto::*;
use openssl::sha::sha256;
use prost::Message;
use rusqlite::{params, Connection, OptionalExtension};
use std::{
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
    time::{SystemTime, UNIX_EPOCH},
};
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

// Bind ?1 to one server timestamp (Unix seconds) for the whole query. Keep
// the stored state indexable and the immutable request and decision untouched.
// Legacy requests have no facts. An existing expired grant is a different event.
const APPROVAL_ROWS: &str = "(SELECT a.rowid, a.*, f.created, f.exp, f.target_path, f.argv_digest,
    CASE WHEN a.state='pending' AND f.exp<=?1 THEN 'expired' ELSE a.state END AS review_state
    FROM approvals a LEFT JOIN approval_facts f ON f.approval_id=a.id)";

#[derive(Clone)]
pub struct App {
    event_view_days: Option<u32>,
    downloads: Arc<console::Downloads>,
    sync: Arc<tokio::sync::Mutex<()>>,
    ingest_slots: Arc<tokio::sync::Semaphore>,
    db: Arc<Mutex<Connection>>,
    readers: Arc<Vec<Mutex<Connection>>>,
    keys: Arc<keys::Keys>,
    changes: tokio::sync::watch::Sender<u64>,
}
impl App {
    pub fn open(path: &Path, dir: &Path) -> Result<Self> {
        let keys = keys::Keys::load(dir)?;
        let mut c = Connection::open(path)?;
        c.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;",
        )?;
        c.busy_timeout(std::time::Duration::from_secs(5))?;
        let existing: i64 = c.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if existing == 1 && path != Path::new(":memory:") {
            let backup =
                path.with_added_extension(format!("v1-{}.sqlite", hex::encode(keys::random()?)));
            c.execute(
                "VACUUM INTO ?",
                [backup
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("invalid backup path"))?],
            )?;
        }
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        match tx.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))? {
            0 => {
                tx.execute_batch(include_str!("../migrations/001.sql"))?;
                tx.execute_batch(include_str!("../migrations/002_m2.sql"))?;
            }
            1 => tx.execute_batch(include_str!("../migrations/002_m2.sql"))?,
            2 | 3 => (),
            _ => anyhow::bail!("unsupported database version"),
        }
        if tx.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))? == 2 {
            tx.execute_batch(include_str!("../migrations/003_security.sql"))?;
        }
        tx.execute_batch("CREATE INDEX IF NOT EXISTS jobs_approval_lookup ON jobs(approval_id)")?;
        tx.commit()?;
        let mut readers = Vec::new();
        if path != Path::new(":memory:") {
            for _ in 0..8 {
                let reader =
                    Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
                reader.busy_timeout(std::time::Duration::from_secs(5))?;
                readers.push(Mutex::new(reader));
            }
        }
        let version = c.query_row("SELECT coalesce(max(version),0) FROM policies", [], |r| {
            r.get(0)
        })?;
        Ok(Self {
            event_view_days: None,
            downloads: Arc::default(),
            readers: Arc::new(readers),
            sync: Arc::default(),
            ingest_slots: Arc::new(tokio::sync::Semaphore::new(4)),
            db: Arc::new(Mutex::new(c)),
            keys: Arc::new(keys),
            changes: tokio::sync::watch::channel(version).0,
        })
    }
    /// Optional online access horizon. The immutable ACK ledger remains intact.
    pub fn with_event_view_days(mut self, days: u32) -> Result<Self> {
        ensure!(
            (1..=3650).contains(&days),
            "NAL_EVENT_VIEW_DAYS must be 1..3650"
        );
        self.event_view_days = Some(days);
        Ok(self)
    }
    fn event_cutoff(&self) -> Option<i64> {
        self.event_view_days.map(|d| now() - i64::from(d) * 86400)
    }
    pub fn start_workers(&self) {
        let monitor = self.clone();
        tokio::spawn(async move {
            loop {
                let app = monitor.clone();
                let result = tokio::task::spawn_blocking(move || -> Result<()> {
                    let head = app
                        .read()?
                        .query_row(
                            "SELECT seq,hex(hash) FROM admin_audit_log ORDER BY seq DESC LIMIT 1",
                            [],
                            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                        )
                        .optional()?;
                    if let Some((seq, hash)) = head {
                        eprintln!("NAL_AUDIT_HEAD seq={seq} sha256={hash}")
                    }
                    let (_, pages, done) =
                        app.conn()?
                            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
                                Ok((
                                    r.get::<_, i64>(0)?,
                                    r.get::<_, i64>(1)?,
                                    r.get::<_, i64>(2)?,
                                ))
                            })?;
                    if pages > done {
                        eprintln!("WAL checkpoint pending_pages={}", pages - done)
                    }
                    Ok(())
                })
                .await;
                if let Ok(Err(e)) = result {
                    eprintln!("monitor: {e}")
                }
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            }
        });
        let app = self.clone();
        tokio::spawn(async move {
            loop {
                let a = app.clone();
                match tokio::task::spawn_blocking(move || {
                    if console::sign_next(&a)? {
                        Ok(true)
                    } else {
                        publication::sign_next(&a)
                    }
                })
                .await
                {
                    Ok(Ok(true)) => continue,
                    Ok(Err(e)) => eprintln!("signing worker: {e}"),
                    _ => (),
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
        });
    }
    fn conn(&self) -> Result<MutexGuard<'_, Connection>> {
        self.db
            .lock()
            .map_err(|_| anyhow::anyhow!("database unavailable"))
    }
    fn read(&self) -> Result<MutexGuard<'_, Connection>> {
        for reader in self.readers.iter() {
            if let Ok(c) = reader.try_lock() {
                return Ok(c);
            }
        }
        match self.readers.first() {
            Some(reader) => reader
                .lock()
                .map_err(|_| anyhow::anyhow!("database unavailable")),
            None => self.conn(),
        }
    }
    pub fn token(&self) -> Result<String> {
        let t = hex::encode(keys::random()?);
        self.conn()?.execute(
            "INSERT INTO bootstrap_tokens VALUES(?,?)",
            params![sha256(t.as_bytes()), now() + 900],
        )?;
        Ok(t)
    }
    fn latest(c: &Connection) -> Result<Option<(u64, SignedEnvelope)>> {
        let row: Option<(u64, Vec<u8>)> = c
            .query_row(
                "SELECT version,envelope FROM policies ORDER BY version DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(v, b)| Ok((v, SignedEnvelope::decode(b.as_slice())?)))
            .transpose()
    }
    pub fn publish(&self, policy: Policy, validate: bool) -> Result<serde_json::Value> {
        let mut c = self.conn()?;
        let tx = c.transaction()?;
        let last = publication::floor(&tx)?;
        let v = last
            .checked_add(1)
            .filter(|v| *v <= i64::MAX as u64)
            .ok_or_else(|| anyhow::anyhow!("version exhausted"))?;
        let t = now();
        let compiled = policy_compiler::compile_audit(policy, "default", v, t, t + 7 * 86400, &[])
            .map_err(anyhow::Error::msg)?;
        let envelope =
            common_crypto::sign_bundle(&self.keys.signing, &self.keys.cert, &compiled.bundle);
        common_crypto::verify_bundle(
            &envelope,
            &common_crypto::Trust {
                roots: &[self.keys.root],
                revoked_key_ids: &self.revocations(&tx)?.1,
                trusted_unix_seconds: t,
            },
            "default",
            last,
        )?;
        let raw = envelope.encode_to_vec();
        let legacy_body = serde_json::to_vec(
            &serde_json::json!({"op":"policy","host_id":"f".repeat(64),"envelope_hex":hex::encode(&raw)}),
        )?;
        ensure!(
            legacy_body.len() + 2 <= 65_536,
            "legacy broker frame exceeds 65536 bytes"
        );
        if !validate {
            tx.execute("INSERT INTO policies VALUES(?,?,?)", params![v, t, raw])?;
            tx.commit()?;
            self.changes.send_replace(v);
        }
        Ok(serde_json::json!({"version":v,"warnings":compiled.warnings,"published":!validate}))
    }
    fn ingest(&self, host: &str, b: EventBatch) -> Result<EventAck> {
        ensure!(
            !b.events.is_empty() && b.batch_hash == common_crypto::batch_digest(&b),
            "invalid batch digest or empty batch"
        );
        let end = b
            .first_seq
            .checked_add(b.events.len() as u64 - 1)
            .filter(|v| *v <= i64::MAX as u64)
            .ok_or_else(|| anyhow::anyhow!("sequence overflow"))?;
        ensure!(
            b.events
                .iter()
                .enumerate()
                .all(|(i, e)| e.sequence == b.first_seq + i as u64),
            "non-contiguous sequence"
        );
        let received = now();
        let rows = b
            .events
            .iter()
            .map(|e| {
                let mut data = serde_json::to_value(e)?;
                data["received_at"] = received.into();
                serde_json::to_string(&data)
            })
            .collect::<serde_json::Result<Vec<_>>>()?;
        let mut c = self.conn()?;
        let tx = c.transaction()?;
        let (seq, prev): (u64, Vec<u8>) =
            tx.query_row("SELECT last_seq,ack FROM hosts WHERE id=?", [host], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        if end <= seq {
            let digest: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT batch_hash FROM audit_events WHERE host=? AND sequence=?",
                    params![host, end],
                    |r| r.get(0),
                )
                .optional()?;
            ensure!(digest.as_ref() == Some(&b.batch_hash), "conflicting replay");
            return Ok(EventAck {
                last_seq: end,
                ack_hash: b.batch_hash,
            });
        }
        ensure!(
            b.first_seq == seq + 1 && prev == b.prev_hash,
            "broken chain"
        );
        {
            let mut stmt = tx.prepare_cached("INSERT INTO audit_events VALUES(?,?,?,?)")?;
            for (e, data) in b.events.iter().zip(rows) {
                stmt.execute(params![host, e.sequence, data, b.batch_hash])?;
            }
        }
        tx.execute(
            "UPDATE hosts SET last_seq=?,ack=? WHERE id=?",
            params![end, b.batch_hash, host],
        )?;
        tx.commit()?;
        Ok(EventAck {
            last_seq: end,
            ack_hash: b.batch_hash,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::init;
    #[test]
    fn failed_compile_preserves_version_and_parallel_publications_are_ordered() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let keys = dir.path().join("keys");
        init(&keys, &dir.path().join("offline"), "localhost")?;
        let app = App::open(Path::new(":memory:"), &keys)?;
        let mut malformed = Policy::default();
        malformed.rules.push(Rule::default());
        assert!(app.publish(malformed, false).is_err());
        let workers: Vec<_> = (0..4)
            .map(|_| {
                let app = app.clone();
                std::thread::spawn(move || app.publish(Policy::default(), false))
            })
            .collect();
        let mut versions = Vec::new();
        for worker in workers {
            versions.push(worker.join().unwrap()?["version"].as_u64().unwrap());
        }
        versions.sort();
        assert_eq!(versions, [1, 2, 3, 4]);
        Ok(())
    }
}

#[cfg(test)]
mod throughput {
    use super::*;
    use std::time::{Duration, Instant};
    #[test]
    #[ignore = "paced 100 events/sec, run explicitly with --ignored --nocapture"]
    fn sustained_ingest() -> Result<()> {
        let temp = tempfile::tempdir()?;
        keys::init(
            &temp.path().join("keys"),
            &temp.path().join("offline"),
            "localhost",
        )?;
        let app = App::open(&temp.path().join("db"), &temp.path().join("keys"))?;
        let hosts = (0..1000).map(|i| format!("demo-{i}")).collect::<Vec<_>>();
        {
            let mut c = app.conn()?;
            let tx = c.transaction()?;
            for h in &hosts {
                tx.execute("INSERT INTO hosts(id,hostname,fingerprint,status,seen) VALUES(?1,?1,?2,'{}',0)",params![h,sha256(h.as_bytes())])?;
            }
            tx.commit()?;
        }
        let seconds: u64 = std::env::var("NAL_TEST_SECONDS")
            .unwrap_or_else(|_| "120".into())
            .parse()?;
        ensure!((10..=3600).contains(&seconds));
        let mut heads = vec![vec![0; 32]; 1000];
        let mut latency = vec![];
        let mut commits = vec![];
        let start = Instant::now();
        for n in 0..100 * seconds {
            let due = start + Duration::from_millis(n * 10);
            std::thread::sleep(due.saturating_duration_since(Instant::now()));
            let idx = n as usize % 1000;
            let h = &hosts[idx];
            let seq = n / 1000 + 1;
            let mut b = EventBatch {
                first_seq: seq,
                prev_hash: heads[idx].clone(),
                events: vec![Event {
                    sequence: seq,
                    timestamp: now(),
                    provider: "Microsoft-Windows-AppLocker".into(),
                    event_id: 8006,
                    path: "demo.msi".into(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            b.batch_hash = common_crypto::batch_digest(&b).to_vec();
            let t = Instant::now();
            let ack = app.ingest(h, b)?;
            commits.push(t.elapsed().as_micros());
            heads[idx] = ack.ack_hash;
            let found: String = app.read()?.query_row(
                "SELECT json_extract(data,'$.path') FROM audit_events WHERE host=? AND sequence=?",
                params![h, seq],
                |r| r.get(0),
            )?;
            assert_eq!(found, "demo.msi");
            latency.push(due.elapsed().as_micros());
        }
        let elapsed = start.elapsed().as_secs_f64();
        let count = app
            .read()?
            .query_row("SELECT count(*) FROM audit_events", [], |r| {
                r.get::<_, usize>(0)
            })?;
        assert_eq!(count, latency.len());
        latency.sort_unstable();
        commits.sort_unstable();
        println!("events={count} elapsed={elapsed:.3}s eps={:.2} ingest_p95={}us due_to_read_p95={}us max={}us",count as f64/elapsed,commits[count*95/100-1],latency[count*95/100-1],latency[count-1]);
        Ok(())
    }
}
