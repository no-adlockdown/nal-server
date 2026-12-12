CREATE TABLE hosts(id TEXT PRIMARY KEY, hostname TEXT NOT NULL, computer_sid TEXT, computer_guid TEXT, fingerprint BLOB UNIQUE NOT NULL, version INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL, seen INTEGER NOT NULL, last_seq INTEGER NOT NULL DEFAULT 0, ack BLOB NOT NULL DEFAULT (zeroblob(32)));
CREATE TABLE bootstrap_tokens(hash BLOB PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE policies(version INTEGER PRIMARY KEY, issued INTEGER NOT NULL, envelope BLOB NOT NULL);
CREATE TABLE audit_events(host TEXT REFERENCES hosts, sequence INTEGER, data TEXT NOT NULL, batch_hash BLOB NOT NULL, PRIMARY KEY(host,sequence));
CREATE TABLE ad_principals(dn TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE approvals(id TEXT PRIMARY KEY, host TEXT REFERENCES hosts, state TEXT NOT NULL, request TEXT NOT NULL);
PRAGMA user_version=1;
