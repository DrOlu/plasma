"""Request-id idempotency for agent retries.

An agent loop retries tool calls after a timeout. Without an idempotency
key a retried `apply` either fails (plan already consumed) or repeats a
mutation. Callers pass a `request_id` (or `Idempotency-Key` header). The
first successful call stores its result under that key for 24 hours; a
repeat with the same key and same fingerprint returns the stored result
with ``replayed: true`` without re-executing.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

from . import flock

TTL_SECONDS = 24 * 3600
MAX_ENTRIES = 2000


def _path(root) -> Path:
    return Path(root) / "idempotency.json"


def _load(root) -> dict:
    path = _path(root)
    if not path.exists():
        return {"entries": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return {"entries": {}}
    if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
        return {"entries": {}}
    return data


def _save(root, data: dict) -> None:
    path = _path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, separators=(",", ":")) + "\n",
                   encoding="utf-8")
    os.replace(tmp, path)


def fingerprint(payload) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()[:32]


def _prune(entries: dict) -> dict:
    now = time.time()
    fresh = {k: v for k, v in entries.items()
             if now - float(v.get("at") or 0) < TTL_SECONDS}
    if len(fresh) > MAX_ENTRIES:
        ordered = sorted(fresh.items(), key=lambda kv: kv[1].get("at") or 0)
        fresh = dict(ordered[-MAX_ENTRIES:])
    return fresh


def lookup(root, request_id: str | None, fp: str) -> dict | None:
    if not request_id:
        return None
    entry = (_load(root)["entries"]).get(request_id)
    if not entry:
        return None
    if entry.get("fingerprint") != fp:
        return None
    if time.time() - float(entry.get("at") or 0) > TTL_SECONDS:
        return None
    replay = dict(entry.get("result") or {})
    replay["replayed"] = True
    return replay


def store(root, request_id: str | None, fp: str, result: dict) -> None:
    if not request_id:
        return
    with flock.locked(_path(root)):
        data = _load(root)
        entries = _prune(data["entries"])
        entries[request_id] = {"fingerprint": fp, "at": time.time(),
                               "result": result}
        data["entries"] = entries
        _save(root, data)
