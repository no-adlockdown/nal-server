ALTER TABLE hosts ADD COLUMN grant_ack INTEGER NOT NULL DEFAULT 0;
CREATE TABLE heartbeat_rate(host TEXT PRIMARY KEY REFERENCES hosts(id), window INTEGER NOT NULL, requests INTEGER NOT NULL, receipts INTEGER NOT NULL);
CREATE TABLE grant_receipts(host TEXT NOT NULL REFERENCES hosts(id), seq INTEGER NOT NULL, event BLOB NOT NULL, PRIMARY KEY(host,seq));
CREATE TABLE revocations(id INTEGER PRIMARY KEY CHECK(id=1), epoch INTEGER NOT NULL, digest BLOB NOT NULL CHECK(length(digest)=32), raw BLOB NOT NULL);
CREATE TABLE audited_phase(host TEXT NOT NULL REFERENCES hosts(id),version INTEGER NOT NULL REFERENCES publish_job(version),phase TEXT NOT NULL,PRIMARY KEY(host,version,phase));
PRAGMA user_version=3;
