"""SQLite-backed HA job queue and leader leases.

Uses WAL mode and ``BEGIN IMMEDIATE`` transactions so multiple worker
processes can safely claim, heartbeat and complete durable jobs.  Expired
leases from crashed workers are reclaimed.  No external service required.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import time
from pathlib import Path

from . import agentstate

SCHEMA = 1
DB_FILE = "state/ha.db"
SNAPSHOT_FILE = "state/ha-status.json"
BASE_BACKOFF = 30


def _now(now=None) -> float:
    return float(now if now is not None else time.time())


def _iso_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def db_path(root) -> Path:
    path = agentstate.base(root) / DB_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _connect(root) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path(root)), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def init(root) -> dict:
    with _connect(root) as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            payload TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 3,
            lease_owner TEXT,
            lease_expires_at REAL,
            next_run_at REAL NOT NULL,
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL,
            result TEXT,
            idempotency_key TEXT UNIQUE
        );
        CREATE TABLE IF NOT EXISTS leases (
            name TEXT PRIMARY KEY,
            owner TEXT NOT NULL,
            expires_at REAL NOT NULL,
            updated_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_jobs_due ON jobs(status, next_run_at);
        """)
    _write_snapshot(root)
    return {"ok": True, "path": str(db_path(root)), "schema": SCHEMA,
            "backend": "sqlite-wal"}


def enqueue(root, payload, job_id=None, max_attempts=3,
            idempotency_key=None, now=None) -> dict:
    stamp = _now(now)
    job_id = job_id or ("ha-" + secrets.token_hex(8))
    body = json.dumps(payload, sort_keys=True, default=str)
    with _connect(root) as conn:
        conn.execute("BEGIN IMMEDIATE")
        if idempotency_key:
            row = conn.execute(
                "SELECT * FROM jobs WHERE idempotency_key=?",
                (idempotency_key,)).fetchone()
            if row:
                conn.commit()
                _write_snapshot(root)
                return {"ok": True, "deduplicated": True,
                        "job": _job_row(row)}
        conn.execute(
            "INSERT INTO jobs(id,status,payload,attempts,max_attempts,"
            "next_run_at,created_at,updated_at,idempotency_key) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (job_id, "queued", body, 0, max(1, int(max_attempts)), stamp,
             stamp, stamp, idempotency_key))
        row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        conn.commit()
    _write_snapshot(root)
    return {"ok": True, "job": _job_row(row)}


def _job_row(row) -> dict:
    if row is None:
        return {}
    item = dict(row)
    try:
        item["payload"] = json.loads(item.get("payload") or "null")
    except json.JSONDecodeError:
        pass
    try:
        item["result"] = json.loads(item.get("result") or "null")
    except json.JSONDecodeError:
        pass
    return item


def claim(root, worker: str, lease_seconds: int = 60,
          now=None) -> dict:
    stamp = _now(now)
    worker = str(worker or "worker")
    with _connect(root) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT * FROM jobs WHERE ("
            " status IN ('queued','retry') AND next_run_at <= ?)"
            " OR (status='running' AND lease_expires_at IS NOT NULL "
            " AND lease_expires_at < ?)"
            " ORDER BY next_run_at ASC, created_at ASC LIMIT 1",
            (stamp, stamp)).fetchone()
        if not row:
            conn.commit()
            return {"ok": True, "claimed": False}
        attempts = int(row["attempts"] or 0) + 1
        conn.execute(
            "UPDATE jobs SET status='running', attempts=?, lease_owner=?, "
            "lease_expires_at=?, updated_at=? WHERE id=?",
            (attempts, worker, stamp + max(5, int(lease_seconds)), stamp,
             row["id"]))
        claimed = conn.execute("SELECT * FROM jobs WHERE id=?",
                               (row["id"],)).fetchone()
        conn.commit()
    _write_snapshot(root)
    return {"ok": True, "claimed": True, "job": _job_row(claimed)}


def heartbeat(root, job_id: str, worker: str, seconds: int = 60,
              now=None) -> dict:
    stamp = _now(now)
    with _connect(root) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        if not row or row["status"] != "running":
            conn.commit()
            return {"ok": False, "error": "job not running"}
        if row["lease_owner"] != worker:
            conn.commit()
            return {"ok": False, "error": "lease owner mismatch"}
        conn.execute(
            "UPDATE jobs SET lease_expires_at=?, updated_at=? WHERE id=?",
            (stamp + max(5, int(seconds)), stamp, job_id))
        conn.commit()
    _write_snapshot(root)
    return {"ok": True, "job_id": job_id,
            "lease_expires_at": stamp + max(5, int(seconds))}


def complete(root, job_id: str, worker: str, ok: bool,
             result=None, now=None) -> dict:
    stamp = _now(now)
    with _connect(root) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        if not row or row["status"] != "running":
            conn.commit()
            return {"ok": False, "error": "job not running"}
        if row["lease_owner"] != worker:
            conn.commit()
            return {"ok": False, "error": "lease owner mismatch"}
        payload = json.dumps(result, sort_keys=True, default=str)
        if ok:
            conn.execute(
                "UPDATE jobs SET status='succeeded', result=?, "
                "lease_owner=NULL, lease_expires_at=NULL, updated_at=? "
                "WHERE id=?", (payload, stamp, job_id))
            status = "succeeded"
        elif int(row["attempts"] or 0) < int(row["max_attempts"] or 1):
            delay = min(300, BASE_BACKOFF * (2 ** (
                int(row["attempts"] or 1) - 1)))
            conn.execute(
                "UPDATE jobs SET status='retry', result=?, next_run_at=?, "
                "lease_owner=NULL, lease_expires_at=NULL, updated_at=? "
                "WHERE id=?", (payload, stamp + delay, stamp, job_id))
            status = "retry"
        else:
            conn.execute(
                "UPDATE jobs SET status='failed', result=?, "
                "lease_owner=NULL, lease_expires_at=NULL, updated_at=? "
                "WHERE id=?", (payload, stamp, job_id))
            status = "failed"
        conn.commit()
    _write_snapshot(root)
    return {"ok": True, "job_id": job_id, "status": status}


def cancel(root, job_id: str, now=None) -> dict:
    stamp = _now(now)
    with _connect(root) as conn:
        cur = conn.execute(
            "UPDATE jobs SET status='cancelled', updated_at=? "
            "WHERE id=? AND status IN ('queued','retry','running')",
            (stamp, job_id))
        conn.commit()
    if cur.rowcount > 0:
        _write_snapshot(root)
    return {"ok": cur.rowcount > 0, "job_id": job_id,
            "cancelled": cur.rowcount > 0}


def stats(root) -> dict:
    doc = _write_snapshot(root)
    return {"ok": True, "total": doc["total"],
            "by_status": doc["by_status"], "backend": "sqlite-wal"}


def _snapshot_doc(root) -> dict:
    with _connect(root) as conn:
        rows = conn.execute(
            "SELECT status, COUNT(*) AS count FROM jobs GROUP BY status"
        ).fetchall()
        jobs = conn.execute(
            "SELECT id,status,attempts,max_attempts,lease_owner,"
            "lease_expires_at,next_run_at,updated_at FROM jobs "
            "ORDER BY updated_at DESC, id DESC LIMIT 50"
        ).fetchall()
        leases = conn.execute(
            "SELECT name,owner,expires_at,updated_at FROM leases "
            "ORDER BY updated_at DESC, name ASC LIMIT 20"
        ).fetchall()
        lease_count = conn.execute(
            "SELECT COUNT(*) AS count FROM leases").fetchone()["count"]
    by_status = {row["status"]: int(row["count"]) for row in rows}
    return {
        "schema": "plasma.ha.status/1", "updated_at": _iso_now(),
        "total": sum(by_status.values()), "by_status": by_status,
        "jobs": [dict(row) for row in jobs],
        "lease_count": int(lease_count), "leases": [dict(row) for row in leases],
    }


def _write_snapshot(root) -> dict:
    doc = _snapshot_doc(root)
    path = agentstate.base(root) / SNAPSHOT_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    # The snapshot is a portable read model, not the queue of record.  On
    # Windows concurrent workers can briefly collide on os.replace; serialize
    # writers and never fail a queue transaction because the mirror raced.
    try:
        with agentstate.lock(path.with_suffix(".lock"), timeout=5, stale=60):
            for attempt in range(3):
                try:
                    agentstate.write_json(path, doc)
                    break
                except OSError:
                    if attempt == 2:
                        break
                    time.sleep(0.05)
    except (OSError, TimeoutError):
        pass
    return doc


def status_snapshot(root) -> dict | None:
    path = agentstate.base(root) / SNAPSHOT_FILE
    doc = agentstate.read_json(path, None)
    return doc if isinstance(doc, dict) else None


def status(root, job_id: str) -> dict:
    with _connect(root) as conn:
        row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    if not row:
        return {"ok": False, "error": "job not found"}
    return {"ok": True, "job": _job_row(row)}


def acquire_lease(root, name: str, owner: str, ttl: int = 60,
                  now=None) -> dict:
    stamp = _now(now)
    with _connect(root) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM leases WHERE name=?",
                           (name,)).fetchone()
        if row and row["owner"] != owner and float(row["expires_at"]) > stamp:
            conn.commit()
            return {"ok": False, "acquired": False, "owner": row["owner"],
                    "expires_at": row["expires_at"]}
        conn.execute(
            "INSERT INTO leases(name,owner,expires_at,updated_at) "
            "VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET "
            "owner=excluded.owner, expires_at=excluded.expires_at, "
            "updated_at=excluded.updated_at",
            (name, owner, stamp + max(5, int(ttl)), stamp))
        conn.commit()
    _write_snapshot(root)
    return {"ok": True, "acquired": True, "name": name, "owner": owner,
            "expires_at": stamp + max(5, int(ttl))}


def lease_status(root, name: str) -> dict:
    with _connect(root) as conn:
        row = conn.execute("SELECT * FROM leases WHERE name=?",
                           (name,)).fetchone()
    if not row:
        return {"ok": True, "exists": False}
    return {"ok": True, "exists": True, "name": row["name"],
            "owner": row["owner"], "expires_at": row["expires_at"]}
