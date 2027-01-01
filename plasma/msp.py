"""MSP / multi-tenant isolation with per-tenant scoped state and quotas.

Each tenant owns a directory under ``tenants/<id>/`` and a quota over bytes
and event rows.  Tenant tokens are stored hashed and authenticate API
clients.  Lightweight and lake-less: no shared log store.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import time
from pathlib import Path

from . import agentstate

SCHEMA = "plasma.tenants/1"
DEFAULT_MAX_BYTES = 50 * 1024 * 1024
DEFAULT_MAX_EVENTS = 100_000
MAX_TENANTS = 500
MAX_TOKENS = 20


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _registry_path(root) -> Path:
    return agentstate.base(root) / "tenants" / "registry.json"


def _load(root) -> dict:
    doc = agentstate.read_json(_registry_path(root), None)
    if not isinstance(doc, dict) or not isinstance(doc.get("tenants"), dict):
        return {"schema": SCHEMA, "tenants": {}}
    return doc


def _save(root, doc: dict) -> None:
    agentstate.write_json(_registry_path(root), doc)


def _slug(name: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", str(name).strip().lower()).strip("-")
    if not slug or len(slug) > 48:
        raise ValueError("tenant name must yield a 1-48 char slug")
    return slug


def scope_root(root, tenant_id: str) -> Path:
    return agentstate.base(root) / "tenants" / tenant_id


def create(root, name: str, plan: str = "standard",
           max_bytes: int = DEFAULT_MAX_BYTES,
           max_events: int = DEFAULT_MAX_EVENTS) -> dict:
    try:
        tid = _slug(name)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    doc = _load(root)
    if tid in doc["tenants"]:
        return {"ok": False, "error": f"tenant exists: {tid}"}
    if len(doc["tenants"]) >= MAX_TENANTS:
        return {"ok": False, "error": "tenant limit reached"}
    doc["tenants"][tid] = {
        "id": tid, "name": str(name)[:120], "plan": str(plan)[:40],
        "status": "active", "created_at": _now(),
        "quota": {"max_bytes": max(1024, int(max_bytes)),
                  "max_events": max(1, int(max_events))},
        "tokens": [],
    }
    _save(root, doc)
    scope = scope_root(root, tid)
    (scope / "state").mkdir(parents=True, exist_ok=True)
    (scope / "logs").mkdir(parents=True, exist_ok=True)
    return {"ok": True, "tenant": _public(doc["tenants"][tid]),
            "root": str(scope)}


def _public(tenant: dict) -> dict:
    return {"id": tenant["id"], "name": tenant["name"],
            "plan": tenant["plan"], "status": tenant["status"],
            "created_at": tenant["created_at"],
            "quota": tenant.get("quota") or {},
            "tokens": len(tenant.get("tokens") or [])}


def get(root, tenant_id: str) -> dict | None:
    return _load(root)["tenants"].get(str(tenant_id))


def list_tenants(root) -> dict:
    doc = _load(root)
    items = [_public(t) for t in doc["tenants"].values()]
    return {"ok": True, "tenants": items, "count": len(items)}


def set_status(root, tenant_id: str, status: str) -> dict:
    if status not in ("active", "suspended"):
        return {"ok": False, "error": "status must be active or suspended"}
    doc = _load(root)
    tenant = doc["tenants"].get(str(tenant_id))
    if not tenant:
        return {"ok": False, "error": "tenant not found"}
    tenant["status"] = status
    _save(root, doc)
    return {"ok": True, "tenant": _public(tenant)}


def issue_token(root, tenant_id: str) -> dict:
    doc = _load(root)
    tenant = doc["tenants"].get(str(tenant_id))
    if not tenant:
        return {"ok": False, "error": "tenant not found"}
    if tenant["status"] != "active":
        return {"ok": False, "error": "tenant is suspended"}
    tokens = tenant.setdefault("tokens", [])
    if len(tokens) >= MAX_TOKENS:
        tokens = tokens[-(MAX_TOKENS - 1):]
        tenant["tokens"] = tokens
    raw = "ptn_" + secrets.token_urlsafe(24)
    tokens.append({"hash": hashlib.sha256(raw.encode()).hexdigest(),
                   "prefix": raw[:10], "created_at": _now()})
    _save(root, doc)
    return {"ok": True, "tenant": tenant["id"], "token": raw,
            "prefix": raw[:10]}


def authenticate(root, token: str) -> dict | None:
    if not token:
        return None
    want = hashlib.sha256(str(token).encode()).hexdigest()
    doc = _load(root)
    for tenant in doc["tenants"].values():
        for item in tenant.get("tokens") or []:
            if secrets.compare_digest(str(item.get("hash")), want) and \
                    tenant.get("status") == "active":
                return {"tenant": tenant["id"], "plan": tenant["plan"],
                        "name": tenant["name"]}
    return None


def usage(root, tenant_id: str) -> dict:
    tenant = get(root, tenant_id)
    if not tenant:
        return {"ok": False, "error": "tenant not found"}
    scope = scope_root(root, str(tenant_id))
    total = 0
    events = 0
    if scope.exists():
        for path in scope.rglob("*"):
            if path.is_file():
                try:
                    total += path.stat().st_size
                except OSError:
                    continue
                if path.name in ("events.jsonl", "ledger.jsonl"):
                    try:
                        with open(path, "r", encoding="utf-8",
                                  errors="replace") as handle:
                            events += sum(1 for _ in handle)
                    except OSError:
                        continue
    quota = tenant.get("quota") or {}
    return {"ok": True, "tenant": tenant["id"], "bytes": total,
            "events": events, "max_bytes": quota.get("max_bytes"),
            "max_events": quota.get("max_events"),
            "over_quota": total > int(quota.get("max_bytes") or 0) or
            events > int(quota.get("max_events") or 0)}


def check_quota(root, tenant_id: str, incoming_events: int = 0) -> dict:
    result = usage(root, tenant_id)
    if not result.get("ok"):
        return result
    allowed = not result["over_quota"] and (
        result["events"] + max(0, int(incoming_events)) <=
        int(result["max_events"] or 0))
    return {"ok": True, "tenant": tenant_id, "allowed": allowed}


def summary(root) -> dict:
    doc = _load(root)
    rows = []
    for tenant in doc["tenants"].values():
        item = _public(tenant)
        use = usage(root, tenant["id"])
        item.update(bytes=use.get("bytes", 0), events=use.get("events", 0),
                    over_quota=use.get("over_quota", False))
        rows.append(item)
    return {"ok": True, "tenants": rows, "count": len(rows),
            "over_quota": sum(1 for row in rows if row.get("over_quota")),
            "suspended": sum(1 for row in rows
                             if row.get("status") == "suspended")}
