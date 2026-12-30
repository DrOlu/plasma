"""Durable findings inbox for agentic loops.

`watch`, `estate sync` and other producers append findings to one bounded
queue. A consumer (an agent loop) pulls with a cursor + lease, acks when it
has finished with an item, and can nack to release a claim. Every finding
gets a stable ``id`` derived from its content, so repeated producers dedupe.

Rows live in ``<root>/inbox.json`` (bounded at ``MAX_ROWS``). All mutations
go through a cross-process lock and an atomic rewrite.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from . import agentstate, flock

SCHEMA = 1
MAX_ROWS = 5000
DEFAULT_LIMIT = 50
DEFAULT_LEASE_SECONDS = 60
PRIORITY_SCORE = 8
PRIORITY_PREFIXES = ("canary_", "chain_", "swarm_", "edge_swarm_", "edge_army_",
                     "estate_spray", "estate_swarm")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def inbox_path(root) -> Path:
    return Path(root) / "inbox.json"


def _empty() -> dict:
    return {"schema": SCHEMA, "next_seq": 1, "rows": []}


def _load(root) -> dict:
    path = inbox_path(root)
    if not path.exists():
        return _empty()
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        agentstate.preserve_corrupt(path)
        return _empty()
    if not isinstance(data, dict) or not isinstance(data.get("rows"), list):
        agentstate.preserve_corrupt(path)
        return _empty()
    rows = []
    for row in data["rows"]:
        if not isinstance(row, dict):
            continue
        try:
            row["seq"] = int(row.get("seq") or 0)
        except (TypeError, ValueError):
            continue
        if row["seq"] <= 0:
            continue
        rows.append(row)
    data["rows"] = rows
    max_seq = max((r["seq"] for r in rows), default=0)
    try:
        next_seq = int(data.get("next_seq") or 0)
    except (TypeError, ValueError):
        next_seq = 0
    data["next_seq"] = max(next_seq, max_seq + 1)
    data.setdefault("schema", SCHEMA)
    return data


def _save(root, data: dict) -> None:
    path = inbox_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, separators=(",", ":"), sort_keys=True)
                   + "\n", encoding="utf-8")
    os.replace(tmp, path)


def finding_id(finding: dict) -> str:
    """Stable id from the finding's identity fields.

    Timestamps move as events age, so the id uses the finding's own fields
    plus its first evidence timestamp when present."""
    if not isinstance(finding, dict):
        return hashlib.sha256(str(finding).encode()).hexdigest()[:16]
    evidence = finding.get("events") or []
    first_ts = ""
    if isinstance(evidence, list) and evidence and isinstance(evidence[0], dict):
        first_ts = str(evidence[0].get("ts") or "")
    identity = {
        "type": finding.get("type"),
        "host": finding.get("host"),
        "user": finding.get("user"),
        "users": sorted(str(u) for u in (finding.get("users") or [])),
        "process": finding.get("process"),
        "path": finding.get("path"),
        "key": finding.get("key"),
        "detail": str(finding.get("detail") or "")[:160],
        "first_ts": first_ts,
    }
    return hashlib.sha256(
        json.dumps(identity, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:16]


def is_priority(finding: dict) -> bool:
    """High-signal findings a flood must never push out of the queue."""
    if not isinstance(finding, dict):
        return False
    try:
        score = float(finding.get("score") or 0)
    except (TypeError, ValueError):
        score = 0.0
    if score >= PRIORITY_SCORE:
        return True
    ftype = str(finding.get("type") or "")
    return ftype.startswith(PRIORITY_PREFIXES)


def _row_priority(row: dict) -> bool:
    return bool(row.get("priority")) or is_priority(row.get("finding") or {})


def _prune(rows: list[dict]) -> list[dict]:
    """Bound the queue, protecting priority findings under flood.

    Drop order: low-priority acked (oldest) -> low-priority unacked (oldest)
    -> priority acked -> priority unacked only as a last resort. A swarm
    generating thousands of low-score rows cannot evict a canary trip or a
    score-9 swarm finding.
    """
    if len(rows) <= MAX_ROWS:
        return rows
    ordered = sorted(rows, key=lambda r: int(r.get("seq") or 0))
    excess = len(ordered) - MAX_ROWS

    def drop_rank(row):
        pri = 1 if _row_priority(row) else 0
        acked = 1 if row.get("acked") else 0
        return (pri, -acked, int(row.get("seq") or 0))

    eviction = sorted(ordered, key=drop_rank)[:excess]
    drop = {id(row) for row in eviction}
    return [row for row in ordered if id(row) not in drop]


def _coalesce_key(finding: dict) -> tuple:
    return (str(finding.get("type") or ""), str(finding.get("key") or ""),
            str(finding.get("host") or ""), str(finding.get("process") or ""))


def ingest(root, findings, source: str = "watch") -> dict:
    """Append unseen findings. Returns counts of new and duplicate items."""
    root = Path(root)
    items = [f for f in (findings or []) if isinstance(f, dict)]
    if not items:
        return {"ingested": 0, "duplicates": 0, "ids": []}
    with flock.locked(inbox_path(root)):
        data = _load(root)
        rows = data["rows"]
        seen = {r.get("id") for r in rows}
        # Coalescing index for low-priority rows: an ongoing noisy source
        # (many non-priority findings of the same shape) bumps one row's
        # occurrence count instead of filling the queue.
        coalesced_rows: dict[tuple, dict] = {}
        for row in rows:
            if row.get("acked"):
                continue
            finding = row.get("finding") or {}
            if not _row_priority(row):
                coalesced_rows.setdefault(_coalesce_key(finding), row)
        new_rows, ids, duplicates, coalesced = [], [], 0, 0
        for finding in items:
            fid = finding_id(finding)
            if fid in seen:
                duplicates += 1
                continue
            seen.add(fid)
            priority = is_priority(finding)
            if not priority:
                key = _coalesce_key(finding)
                existing = coalesced_rows.get(key)
                if existing is not None:
                    existing["occurrences"] = int(
                        existing.get("occurrences") or 1) + 1
                    existing["last_occurrence_at"] = _now()
                    if str(finding.get("detail") or "") != str(
                            (existing.get("finding") or {}).get("detail") or ""):
                        existing.setdefault("recent_details", [])
                        existing["recent_details"] = (
                            existing["recent_details"] + [
                                str(finding.get("detail") or "")[:160]]
                        )[-5:]
                    coalesced += 1
                    continue
            seq = int(data["next_seq"])
            data["next_seq"] = seq + 1
            row = {
                "seq": seq,
                "id": fid,
                "ingested_at": _now(),
                "source": str(source),
                "finding": finding,
                "priority": priority,
                "occurrences": 1,
                "claims": {},
                "acked": {},
                "nacks": {},
            }
            new_rows.append(row)
            ids.append(fid)
            if not priority:
                coalesced_rows[_coalesce_key(finding)] = row
        if new_rows or coalesced:
            rows.extend(new_rows)
            data["rows"] = _prune(rows)
            _save(root, data)
    return {"ingested": len(new_rows), "duplicates": duplicates,
            "coalesced": coalesced, "ids": ids}


def _active_claim(row: dict, consumer: str, now: float) -> bool:
    for holder, claim in (row.get("claims") or {}).items():
        if holder == consumer:
            continue
        try:
            until = float((claim or {}).get("until") or 0)
        except (TypeError, ValueError):
            continue
        if until > now:
            return True
    return False


def _any_active_claim(row: dict, now: float) -> bool:
    for claim in (row.get("claims") or {}).values():
        try:
            if float((claim or {}).get("until") or 0) > now:
                return True
        except (TypeError, ValueError):
            continue
    return False


def pull(root, consumer: str = "agent", cursor: int = 0,
         limit: int = DEFAULT_LIMIT,
         lease_seconds: int = DEFAULT_LEASE_SECONDS) -> dict:
    """Claim up to `limit` claimable findings newer than `cursor`."""
    root = Path(root)
    limit = max(1, min(int(limit), 500))
    lease = max(1, min(int(lease_seconds), 3600))
    consumer = str(consumer or "agent")[:64] or "agent"
    now = time.time()
    with flock.locked(inbox_path(root)):
        data = _load(root)
        rows = data["rows"]
        cursor_int = int(cursor or 0)
        claimed, last_seq = [], cursor_int
        for row in sorted(rows, key=lambda r: int(r.get("seq") or 0)):
            seq = int(row.get("seq") or 0)
            if seq <= cursor_int:
                # Released (nacked) rows stay claimable even after the
                # caller's cursor moved past them; permanent skipping made
                # nack a silent starvation.
                if row.get("acked") or not row.get("nacks") or \
                        _any_active_claim(row, now):
                    continue
            elif seq <= last_seq:
                continue
            if consumer in (row.get("acked") or {}):
                continue
            if _active_claim(row, consumer, now):
                continue
            row.setdefault("claims", {})[consumer] = {
                "until": round(now + lease, 3), "at": _now()}
            claimed.append(json.loads(json.dumps(row)))
            last_seq = max(last_seq, seq)
            if len(claimed) >= limit:
                break
        if claimed:
            _save(root, data)
    return {
        "ok": True,
        "consumer": consumer,
        "cursor": last_seq,
        "count": len(claimed),
        "items": claimed,
    }


def ack(root, ids, consumer: str = "agent") -> dict:
    root = Path(root)
    wanted = {str(i) for i in (ids or [])}
    consumer = str(consumer or "agent")[:64] or "agent"
    done = []
    with flock.locked(inbox_path(root)):
        data = _load(root)
        rows = data["rows"]
        for row in rows:
            if row.get("id") in wanted:
                row.setdefault("acked", {})[consumer] = _now()
                (row.get("claims") or {}).pop(consumer, None)
                done.append(row["id"])
        if done:
            _save(root, data)
    return {"ok": True, "acked": done, "missing": sorted(wanted - set(done))}


def nack(root, ids, consumer: str = "agent", reason: str = "") -> dict:
    root = Path(root)
    wanted = {str(i) for i in (ids or [])}
    consumer = str(consumer or "agent")[:64] or "agent"
    released = []
    with flock.locked(inbox_path(root)):
        data = _load(root)
        for row in data["rows"]:
            if row.get("id") not in wanted:
                continue
            (row.get("claims") or {}).pop(consumer, None)
            nacks = row.setdefault("nacks", {})
            nacks[consumer] = int(nacks.get(consumer) or 0) + 1
            if reason:
                row["last_nack_reason"] = str(reason)[:200]
            released.append(row["id"])
            if nacks[consumer] >= 3:
                # A row that three consumers refused does not keep
                # resurfacing forever; park it as acked-by-exhaustion.
                row.setdefault("acked", {})[consumer] = _now()
        if released:
            _save(root, data)
    return {"ok": True, "released": released}


def list_items(root, status: str | None = None, limit: int = 100) -> dict:
    data = _load(root)
    rows = data["rows"]
    if status == "new":
        rows = [r for r in rows if not r.get("acked")]
    elif status == "acked":
        rows = [r for r in rows if r.get("acked")]
    rows = sorted(rows, key=lambda r: int(r.get("seq") or 0))[-max(1, min(int(limit), 500)):]
    return {"ok": True, "count": len(rows), "items": rows,
            "pending": sum(1 for r in data["rows"] if not r.get("acked"))}


def get(root, finding_id_value: str) -> dict | None:
    for row in _load(root)["rows"]:
        if row.get("id") == finding_id_value:
            return row
    return None


def stats(root) -> dict:
    rows = _load(root)["rows"]
    unacked = [r for r in rows if not r.get("acked")]
    return {
        "ok": True,
        "total": len(rows),
        "pending": len(unacked),
        "acked": len(rows) - len(unacked),
        "claimed": sum(1 for r in unacked if r.get("claims")),
        "oldest": (min((r.get("seq") for r in rows), default=None)),
        "newest": (max((r.get("seq") for r in rows), default=None)),
    }
