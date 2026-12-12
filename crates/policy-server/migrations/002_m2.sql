CREATE TABLE decision (
 approval_id TEXT PRIMARY KEY REFERENCES approvals(id), requester_sid TEXT NOT NULL,
 actor_sid TEXT NOT NULL CHECK(actor_sid<>requester_sid), revision INTEGER NOT NULL,
 scope_json TEXT NOT NULL, input_digest BLOB NOT NULL, decided_at INTEGER NOT NULL);
CREATE TABLE operation (
 actor TEXT NOT NULL, idem TEXT NOT NULL, body_hash BLOB NOT NULL, result_id TEXT NOT NULL,
 PRIMARY KEY(actor,idem));
CREATE TABLE publish_job (
 version INTEGER PRIMARY KEY, approval_id TEXT REFERENCES decision(approval_id),
 input_hash BLOB NOT NULL, immutable_input BLOB NOT NULL, state TEXT NOT NULL, envelope BLOB);
CREATE TABLE signed_grant (
 id TEXT PRIMARY KEY, approval_id TEXT UNIQUE NOT NULL REFERENCES decision(approval_id),
 host TEXT NOT NULL REFERENCES hosts(id), immutable_input BLOB NOT NULL, envelope BLOB, state TEXT NOT NULL);
CREATE TABLE apply_receipt (
 host TEXT NOT NULL REFERENCES hosts(id), version INTEGER NOT NULL, layer TEXT NOT NULL,
 observed BLOB NOT NULL, state TEXT NOT NULL, PRIMARY KEY(host,version,layer));
CREATE INDEX approval_queue ON approvals(state,id);
CREATE TABLE admin_audit_log (
 seq INTEGER PRIMARY KEY, event BLOB NOT NULL, prev_hash BLOB NOT NULL, hash BLOB NOT NULL);

CREATE TABLE approval_facts(
 approval_id TEXT PRIMARY KEY REFERENCES approvals(id),
 rev INTEGER NOT NULL, action INTEGER NOT NULL, target_path TEXT NOT NULL,
 args_json TEXT NOT NULL, argv_digest BLOB NOT NULL, template_id TEXT NOT NULL,
 evidence BLOB NOT NULL, scope TEXT NOT NULL, created INTEGER NOT NULL, exp INTEGER NOT NULL);
CREATE TABLE role_binding(group_sid TEXT, role TEXT, ring TEXT, PRIMARY KEY(group_sid,role,ring));
CREATE TABLE group_edge(generation INTEGER, member_sid TEXT, group_sid TEXT, PRIMARY KEY(generation,member_sid,group_sid));
CREATE TABLE admin_session(token_hash BLOB PRIMARY KEY,sid TEXT NOT NULL,csrf_hash BLOB NOT NULL,
 idle_exp INTEGER NOT NULL, exp INTEGER NOT NULL);
CREATE TABLE discovery(host TEXT REFERENCES hosts(id), full_hash BLOB, kind INTEGER,
 last_seen INTEGER NOT NULL, PRIMARY KEY(host,full_hash,kind));
CREATE TABLE acl_status(host TEXT REFERENCES hosts(id), rule_id TEXT, revision INTEGER,
 counts TEXT NOT NULL, conflict_cursor BLOB, PRIMARY KEY(host,rule_id,revision));
CREATE INDEX discovery_page ON discovery(host,last_seen DESC,full_hash);

ALTER TABLE approvals ADD COLUMN revision INTEGER NOT NULL DEFAULT 0;
ALTER TABLE approvals ADD COLUMN note TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN capabilities_v2 INTEGER NOT NULL DEFAULT 0;
CREATE TABLE acl_grants(id TEXT PRIMARY KEY, host TEXT NOT NULL REFERENCES hosts(id), rule BLOB NOT NULL,state TEXT NOT NULL);
CREATE TABLE jobs(id TEXT PRIMARY KEY, kind TEXT NOT NULL, input BLOB NOT NULL, state TEXT NOT NULL, error TEXT, approval_id TEXT REFERENCES approvals(id));
CREATE TABLE bundle_targets(host TEXT NOT NULL REFERENCES hosts(id),generation INTEGER NOT NULL,version INTEGER NOT NULL REFERENCES publish_job(version),PRIMARY KEY(host,generation,version));
CREATE TABLE previews(digest TEXT NOT NULL,actor TEXT NOT NULL,approval_id TEXT NOT NULL REFERENCES approvals(id),options TEXT NOT NULL,expires INTEGER NOT NULL,PRIMARY KEY(actor,digest));
CREATE VIEW idempotency_keys AS SELECT * FROM operation;
CREATE TRIGGER immutable_facts BEFORE UPDATE ON approval_facts BEGIN SELECT RAISE(ABORT,'immutable facts'); END;
CREATE TRIGGER immutable_grant BEFORE UPDATE OF immutable_input ON signed_grant BEGIN SELECT RAISE(ABORT,'immutable grant'); END;
CREATE TRIGGER immutable_publish BEFORE UPDATE OF immutable_input ON publish_job BEGIN SELECT RAISE(ABORT,'immutable publication'); END;
ALTER TABLE admin_session ADD COLUMN account TEXT NOT NULL DEFAULT '';
ALTER TABLE admin_session ADD COLUMN role TEXT NOT NULL DEFAULT '';
CREATE TABLE login_attempt(account TEXT PRIMARY KEY, since INTEGER NOT NULL, attempts INTEGER NOT NULL);
CREATE TABLE policy_preview(digest TEXT PRIMARY KEY,actor TEXT NOT NULL,input BLOB NOT NULL,manifest BLOB NOT NULL,expires INTEGER NOT NULL);
CREATE TABLE recovery_manifests(version INTEGER PRIMARY KEY REFERENCES publish_job(version), envelope BLOB NOT NULL);
ALTER TABLE jobs ADD COLUMN version INTEGER REFERENCES publish_job(version);
CREATE TRIGGER immutable_envelope BEFORE UPDATE OF envelope ON signed_grant WHEN OLD.envelope IS NOT NULL BEGIN SELECT RAISE(ABORT,'immutable envelope'); END;
CREATE TRIGGER immutable_bundle BEFORE UPDATE OF envelope ON publish_job WHEN OLD.envelope IS NOT NULL BEGIN SELECT RAISE(ABORT,'immutable bundle'); END;
ALTER TABLE hosts ADD COLUMN ring TEXT NOT NULL DEFAULT 'default';
CREATE TABLE directory_state(id INTEGER PRIMARY KEY CHECK(id=1), synced INTEGER NOT NULL,healthy INTEGER NOT NULL);
ALTER TABLE admin_session ADD COLUMN rings TEXT NOT NULL DEFAULT '[]';
CREATE INDEX group_by_member ON group_edge(member_sid,group_sid);
CREATE TABLE artifact_blob(digest BLOB PRIMARY KEY CHECK(length(digest)=32), data BLOB NOT NULL);
CREATE TABLE artifact_version(digest BLOB REFERENCES artifact_blob(digest),version INTEGER REFERENCES publish_job(version),PRIMARY KEY(digest,version));
ALTER TABLE policy_preview ADD COLUMN ring TEXT NOT NULL DEFAULT 'default';
CREATE INDEX approval_host ON approvals(host);
CREATE INDEX audit_by_ring ON admin_audit_log(CASE WHEN json_valid(CAST(event AS TEXT)) THEN json_extract(CAST(event AS TEXT),'$.ring') END,seq DESC);
CREATE INDEX audit_by_job ON admin_audit_log(CASE WHEN json_valid(CAST(event AS TEXT)) THEN json_extract(CAST(event AS TEXT),'$.job') END);
CREATE INDEX pending_grant ON signed_grant(state) WHERE envelope IS NULL;
CREATE INDEX target_version ON bundle_targets(version,host);
ALTER TABLE hosts ADD COLUMN min_domain INTEGER NOT NULL DEFAULT 1;
ALTER TABLE hosts ADD COLUMN observed_modes TEXT;
ALTER TABLE acl_status ADD COLUMN observation TEXT;
CREATE TRIGGER immutable_approval_request BEFORE UPDATE OF request,host,id ON approvals
BEGIN SELECT RAISE(ABORT,'immutable approval'); END;
PRAGMA user_version=2;
