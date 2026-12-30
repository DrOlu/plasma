"""Scoped, short-lived agent tokens with budgets.

An agent token narrows what a caller may do through `plasma serve` and the
MCP server:

    token  = pls_<random>
    allow  = ["query", "inbox", "watch"]   # command/tool prefixes
    scope  = read-only or allowed mutating commands
    budget = calls per hour, actions, max_rows, max_bytes

Only the SHA-256 of a token is stored (`<root>/agent-tokens.json`, mode
0600). Every call consumes a call slot; mutating calls also consume an
action slot. The token id doubles as the session id so the serve audit log
can reconstruct what an agent did.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import agentstate, flock

SCHEMA = 1
DEFAULT_EXPIRES_MINUTES = 60
DEFAULT_CALLS_PER_HOUR = 100
DEFAULT_ACTIONS = 10
DEFAULT_MAX_ROWS = 5000
DEFAULT_MAX_BYTES = 1_000_000
TOKEN_PREFIX = "pls_"
HOUR_SECONDS = 3600
MAX_CALL_LOG = 5000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _stamp(value) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def tokens_path(root) -> Path:
    return Path(root) / "agent-tokens.json"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _load(root) -> dict:
    path = tokens_path(root)
    if not path.exists():
        return {"schema": SCHEMA, "next": 1, "tokens": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        agentstate.preserve_corrupt(path)
        return {"schema": SCHEMA, "next": 1, "tokens": {}}
    if not isinstance(data, dict) or not isinstance(data.get("tokens"), dict):
        agentstate.preserve_corrupt(path)
        return {"schema": SCHEMA, "next": 1, "tokens": {}}
    highest = 0
    for tid in data["tokens"]:
        text = str(tid)
        if text.startswith("tok-") and text[4:].isdigit():
            highest = max(highest, int(text[4:]))
    try:
        next_id = int(data.get("next") or 0)
    except (TypeError, ValueError):
        next_id = 0
    data["next"] = max(next_id, highest + 1, len(data["tokens"]) + 1)
    return data


def _save(root, data: dict) -> None:
    path = tokens_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n",
                   encoding="utf-8")
    try:
        # chmod the temp file before replace: chmodding the destination
        # after replace protected the old file and left the new one 0644.
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def _public(record: dict) -> dict:
    return {k: v for k, v in record.items() if k != "hash"}


def issue(root, label: str = "agent", allow=None, deny=None,
          expires_minutes: int = DEFAULT_EXPIRES_MINUTES,
          calls_per_hour: int = DEFAULT_CALLS_PER_HOUR,
          actions: int = DEFAULT_ACTIONS,
          max_rows: int = DEFAULT_MAX_ROWS,
          max_bytes: int = DEFAULT_MAX_BYTES,
          read_only: bool = False,
          tenant: str | None = None) -> dict:
    """Mint a token. The plaintext is returned once and never stored."""
    allow = [str(a).strip().lower() for a in (allow or []) if str(a).strip()]
    deny = [str(a).strip().lower() for a in (deny or []) if str(a).strip()]
    token = TOKEN_PREFIX + secrets.token_urlsafe(32)
    expires_at = (datetime.now(timezone.utc) + timedelta(
        minutes=max(1, int(expires_minutes)))).isoformat().replace("+00:00", "Z")
    with flock.locked(tokens_path(root)):
        data = _load(root)
        tid = f"tok-{int(data['next']):04d}"
        data["next"] = int(data["next"]) + 1
        record = {
            "id": tid,
            "label": str(label)[:80] or "agent",
            "hash": _hash(token),
            "created_at": _now(),
            "expires_at": expires_at,
            "allow": allow,
            "deny": deny,
            "read_only": bool(read_only),
            "tenant": tenant,
            "budget": {
                "calls_per_hour": max(1, min(int(calls_per_hour),
                                             MAX_CALL_LOG)),
                "actions": max(0, int(actions)),
                "max_rows": max(1, int(max_rows)),
                "max_bytes": max(1024, int(max_bytes)),
            },
            "usage": {"calls": [], "actions": 0},
            "revoked": False,
        }
        data["tokens"][tid] = record
        _save(root, data)
    return {"ok": True, "id": tid, "token": token, "record": _public(record)}


def _allowed(record: dict, name: str | None) -> bool:
    if name is None:
        return True
    name = str(name).lower()
    for pattern in record.get("deny") or []:
        if name == pattern or name.startswith(pattern + " "):
            return False
    allow = record.get("allow") or []
    if not allow:
        return False
    for pattern in allow:
        if name == pattern or name.startswith(pattern + " "):
            return True
    return False


def verify(root, token: str | None, name: str | None = None) -> dict:
    """Check a token for a command/tool name. Does not consume budget."""
    if not token:
        return {"ok": False, "code": "NO_TOKEN", "error": "token required"}
    token = str(token).strip()
    digest = _hash(token)
    data = _load(root)
    record = None
    for rec in data["tokens"].values():
        if hmac.compare_digest(str(rec.get("hash") or ""), digest):
            record = rec
            break
    if record is None:
        return {"ok": False, "code": "INVALID_TOKEN", "error": "unknown token"}
    if record.get("revoked"):
        return {"ok": False, "code": "REVOKED", "error": "token revoked"}
    expires = _stamp(record.get("expires_at"))
    if expires is not None and datetime.now(timezone.utc) > expires:
        return {"ok": False, "code": "EXPIRED", "error": "token expired"}
    if not _allowed(record, name):
        return {"ok": False, "code": "NOT_ALLOWED",
                "error": f"token is not allowed to call {name!r}"}
    return {"ok": True, "id": record["id"], "record": _public(record),
            "read_only": bool(record.get("read_only")),
            "budget": record.get("budget") or {}}


def consume(root, token_id: str, action: bool = False) -> dict:
    """Charge one call (and optionally one action) to a token's budget."""
    now = time.time()
    with flock.locked(tokens_path(root)):
        data = _load(root)
        record = data["tokens"].get(token_id)
        if record is None:
            return {"ok": False, "code": "INVALID_TOKEN"}
        budget = record.get("budget") or {}
        usage = record.setdefault("usage", {"calls": [], "actions": 0})
        calls = [float(t) for t in usage.get("calls") or []
                 if now - float(t) < HOUR_SECONDS]
        limit = min(int(budget.get("calls_per_hour") or DEFAULT_CALLS_PER_HOUR),
                    MAX_CALL_LOG)
        if action:
            used = int(usage.get("actions") or 0)
            allowed = int(budget.get("actions") or 0)
            if used >= allowed:
                usage["calls"] = calls[-MAX_CALL_LOG:]
                _save(root, data)
                return {"ok": False, "code": "ACTION_BUDGET",
                        "error": f"token exceeded {allowed} actions"}
        if len(calls) >= limit:
            usage["calls"] = calls[-MAX_CALL_LOG:]
            _save(root, data)
            return {"ok": False, "code": "CALL_BUDGET",
                    "error": f"token exceeded {limit} calls/hour"}
        if action:
            usage["actions"] = used + 1
        calls.append(now)
        usage["calls"] = calls[-MAX_CALL_LOG:]
        _save(root, data)
    return {"ok": True, "remaining_calls": max(0, limit - len(calls))}


def list_tokens(root) -> dict:
    data = _load(root)
    now = datetime.now(timezone.utc)
    items = []
    for rec in data["tokens"].values():
        pub = _public(rec)
        expires = _stamp(rec.get("expires_at"))
        pub["expired"] = bool(expires and now > expires)
        pub["active"] = not pub["expired"] and not rec.get("revoked")
        items.append(pub)
    return {"ok": True, "count": len(items), "tokens": items}


def revoke(root, token_id: str) -> dict:
    with flock.locked(tokens_path(root)):
        data = _load(root)
        rec = data["tokens"].get(token_id)
        if rec is None:
            return {"ok": False, "error": f"no such token: {token_id}",
                    "code": "NOT_FOUND"}
        rec["revoked"] = True
        _save(root, data)
    return {"ok": True, "id": token_id, "revoked": True}
