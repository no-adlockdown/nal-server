"""Isolated SQLite backup, validation and fenced restore for schema v3."""
import argparse
from contextlib import closing
import hashlib
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def reader(path):
    return closing(sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=ro", uri=True))


def check(c):
    require(c.execute("PRAGMA user_version").fetchone() == (3,), "schema mismatch")
    require(c.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "integrity")
    require(not c.execute("PRAGMA foreign_key_check").fetchone(), "foreign keys")
    prior = bytes(32)
    for expected, (seq, event, prev, head) in enumerate(c.execute(
        "SELECT seq,event,prev_hash,hash FROM admin_audit_log ORDER BY seq"
    ), 1):
        require(seq == expected and prev == prior and
                hashlib.sha256(prior + event).digest() == head, "audit chain")
        prior = head
    require(not c.execute("""
        SELECT 1 FROM hosts h WHERE
        last_seq<>(SELECT count(*) FROM audit_events WHERE host=h.id)
        OR last_seq<>coalesce((SELECT max(sequence) FROM audit_events WHERE host=h.id),0)
        OR ack IS NOT coalesce((SELECT batch_hash FROM audit_events
                               WHERE host=h.id AND sequence=h.last_seq),zeroblob(32))
        OR grant_ack<>coalesce((SELECT max(seq) FROM grant_receipts WHERE host=h.id),0)
        LIMIT 1""").fetchone(), "host acknowledgement mismatch")


def checkpoint(c):
    # Host heads cover both acknowledgement streams. Audit heads bind decisions.
    h = hashlib.sha256()
    for table in ("hosts", "role_binding", "decision", "signed_grant", "jobs",
                  "approvals", "publish_job", "bundle_targets", "policies",
                  "apply_receipt", "acl_grants", "revocations", "operation",
                  "admin_audit_log", "grant_receipts", "recovery_manifests"):
        h.update(table.encode())
        for row in c.execute(f"SELECT * FROM {table} ORDER BY rowid"):
            h.update(hashlib.sha256(repr(row).encode()).digest())
    return h.hexdigest()


def publish(command, source, target, sha=None, floor=None):
    require(target.parent.stat().st_mode & 0o077 == 0, "private target directory required")
    for suffix in ("", "-wal", "-shm", "-journal"):
        require(not os.path.lexists(str(target) + suffix), "use a fresh destination")
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        scratch = Path(tmp) / "db"
        scratch.touch(mode=0o600)
        if command == "backup":
            with reader(source) as src, closing(sqlite3.connect(scratch)) as dst:
                src.backup(dst, pages=256)
                dst.execute("PRAGMA journal_mode=DELETE")
        else:
            # Never open unverified bytes as a database or reuse existing sidecars.
            shutil.copyfile(source, scratch)
            require(digest(scratch) == sha, "snapshot hash mismatch")
        with closing(sqlite3.connect(scratch)) as c:
            check(c)
            state = checkpoint(c)
            if command == "restore":
                require(state == floor, "external checkpoint mismatch")
                with c:
                    c.execute("DELETE FROM admin_session")
                    c.execute("DELETE FROM bootstrap_tokens")
                    c.execute("UPDATE directory_state SET healthy=0")
                check(c)
        with scratch.open("rb") as f:
            os.fsync(f.fileno())
        checksum = digest(scratch)
        os.link(scratch, target)
        fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return checksum, state


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("backup", "checkpoint", "restore"):
        op = sub.add_parser(name)
        op.add_argument("source", type=Path)
        if name != "checkpoint":
            op.add_argument("target", type=Path)
        if name == "restore":
            op.add_argument("sha")
            op.add_argument("floor")
    args = parser.parse_args()
    if args.command == "checkpoint":
        with reader(args.source) as c:
            c.execute("BEGIN")
            print(checkpoint(c))
    else:
        print(*publish(**vars(args)))


if __name__ == "__main__":
    main()
