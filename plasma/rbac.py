"""Enterprise identity, roles and separation of duties.

Local users and tokens work out of the box; OIDC/SAML and SCIM settings are
stored so an identity provider can front the console.  Permissions are
explicit and capability-based; high-impact approvals enforce four-eyes with
an audited break-glass exception.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import agentstate

SCHEMA = 1
STATE_FILE = "rbac.json"
SESSIONS_FILE = "rbac-sessions.json"
AUDIT_FILE = "rbac-audit.jsonl"
MAX_SESSIONS = 1000
MAX_AUDIT = 2000
SESSION_HOURS = 12

ROLES = {
    "viewer": {"read"},
    "analyst": {"read", "triage"},
    "responder": {"read", "triage", "plan"},
    "approver": {"read", "triage", "approve"},
    "admin": {"read", "triage", "plan", "approve", "apply", "admin",
              "policy", "connect", "fleet", "live", "audit", "console"},
    "auditor": {"read", "audit"},
}
ALL_PERMISSIONS = sorted(set().union(*ROLES.values()))
VALID_ROLES = tuple(ROLES)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def path(root) -> Path:
    return agentstate.base(root) / STATE_FILE


def _load(root) -> dict:
    doc = agentstate.read_json(path(root), None)
    if isinstance(doc, dict) and isinstance(doc.get("users"), dict):
        return doc
    return {"schema": SCHEMA, "users": {}, "sso": {"enabled": False},
            "break_glass": {"enabled": False}, "created_at": _now()}


def _save(root, doc: dict) -> None:
    doc["updated_at"] = _now()
    agentstate.write_json(path(root), doc)


def audit(root, event: str, actor: str | None = None, detail=None) -> dict:
    target = agentstate.base(root) / AUDIT_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    row = {"ts": _now(), "event": str(event)[:120],
           "actor": str(actor or "system")[:120],
           "detail": detail if isinstance(detail, (dict, list, str, int,
                                                   float, bool)) or detail is None
           else str(detail)[:300]}
    with agentstate.lock(target.parent / ".rbac-audit.lock", stale=60):
        rows = []
        if target.exists():
            for line in target.read_text(encoding="utf-8",
                                         errors="replace").splitlines()[-MAX_AUDIT:]:
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        row["prev"] = rows[-1].get("hash", "0" * 64) if rows else "0" * 64
        row["hash"] = _hash(json.dumps(
            {k: v for k, v in row.items() if k != "hash"},
            sort_keys=True, separators=(",", ":")))
        rows.append(row)
        rows = rows[-MAX_AUDIT:]
        target.write_text("".join(json.dumps(item, sort_keys=True) + "\n"
                                  for item in rows), encoding="utf-8")
    return row


def audit_verify(root) -> dict:
    target = agentstate.base(root) / AUDIT_FILE
    if not target.exists():
        return {"ok": True, "rows": 0, "valid": True}
    prev = "0" * 64
    rows = 0
    for line in target.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            return {"ok": False, "valid": False, "reason": "bad json",
                    "rows": rows}
        expected = _hash(json.dumps(
            {k: v for k, v in row.items() if k != "hash"},
            sort_keys=True, separators=(",", ":")))
        if row.get("prev") != prev or row.get("hash") != expected:
            return {"ok": False, "valid": False, "rows": rows,
                    "reason": "hash chain mismatch"}
        prev = row["hash"]
        rows += 1
    return {"ok": True, "rows": rows, "valid": True}


def _normalize_roles(roles) -> list[str]:
    if isinstance(roles, str):
        roles = [part.strip() for part in roles.split(",")]
    clean = []
    for role in roles or []:
        name = str(role).strip().lower()
        if name not in ROLES:
            raise ValueError(f"unknown role: {role!r}")
        if name not in clean:
            clean.append(name)
    if not clean:
        raise ValueError("at least one role is required")
    return clean


def _permissions(user: dict) -> set[str]:
    perms: set[str] = set()
    for role in user.get("roles") or []:
        perms |= ROLES.get(role, set())
    return perms


def init(root, admin_name: str = "admin") -> dict:
    doc = _load(root)
    if doc["users"]:
        return {"ok": False, "error": "RBAC already initialized"}
    token = "pls_" + secrets.token_urlsafe(24)
    user_id = "u-" + secrets.token_hex(6)
    doc["users"][user_id] = {
        "id": user_id, "name": admin_name, "email": "", "idp": "local",
        "roles": ["admin"], "disabled": False, "token_sha256": _hash(token),
        "created_at": _now(),
    }
    _save(root, doc)
    audit(root, "rbac.init", admin_name, {"user": user_id})
    return {"ok": True, "user_id": user_id, "token": token,
            "roles": ["admin"], "note": "store this token; it is shown once"}


def add_user(root, name: str, roles="analyst", email: str = "",
             idp: str = "local") -> dict:
    doc = _load(root)
    role_list = _normalize_roles(roles)
    token = "pls_" + secrets.token_urlsafe(24)
    user_id = "u-" + secrets.token_hex(6)
    doc["users"][user_id] = {
        "id": user_id, "name": str(name)[:120], "email": str(email)[:200],
        "idp": str(idp)[:40], "roles": role_list, "disabled": False,
        "token_sha256": _hash(token), "created_at": _now(),
    }
    _save(root, doc)
    audit(root, "rbac.add_user", actor=name, detail={"user": user_id,
                                                     "roles": role_list})
    return {"ok": True, "user_id": user_id, "token": token,
            "roles": role_list, "note": "store this token; it is shown once"}


def list_users(root) -> dict:
    doc = _load(root)
    return {"ok": True, "users": [
        {key: value for key, value in user.items()
         if key != "token_sha256"}
        for user in doc["users"].values()]}


def assign_roles(root, user_id: str, roles) -> dict:
    doc = _load(root)
    user = doc["users"].get(user_id)
    if not user:
        return {"ok": False, "error": "user not found"}
    role_list = _normalize_roles(roles)
    user["roles"] = role_list
    _save(root, doc)
    audit(root, "rbac.assign_roles", detail={"user": user_id, "roles": role_list})
    return {"ok": True, "user_id": user_id, "roles": role_list}


def disable_user(root, user_id: str, disabled: bool = True) -> dict:
    doc = _load(root)
    user = doc["users"].get(user_id)
    if not user:
        return {"ok": False, "error": "user not found"}
    user["disabled"] = bool(disabled)
    _save(root, doc)
    audit(root, "rbac.disable_user", detail={"user": user_id,
                                             "disabled": bool(disabled)})
    return {"ok": True, "user_id": user_id, "disabled": bool(disabled)}


def _find_by_token(root, token: str):
    digest = _hash(str(token or ""))
    doc = _load(root)
    for user in doc["users"].values():
        stored = str(user.get("token_sha256") or "")
        if stored and secrets.compare_digest(stored, digest) and \
                not user.get("disabled"):
            return doc, user
    return doc, None


def authenticate(root, token: str) -> dict | None:
    _doc, user = _find_by_token(root, token)
    if not user:
        return None
    return {"user_id": user["id"], "name": user["name"], "roles": user["roles"],
            "permissions": sorted(_permissions(user))}


def check(root, token_or_user: str, permission: str) -> dict:
    doc = _load(root)
    user = None
    for candidate in doc["users"].values():
        if candidate["id"] == token_or_user:
            user = candidate
            break
    if user is None:
        user = _find_by_token(root, token_or_user)[1]
    if not user:
        return {"ok": False, "allowed": False, "reason": "unknown principal"}
    if user.get("disabled"):
        return {"ok": False, "allowed": False, "reason": "disabled"}
    allowed = permission in _permissions(user)
    return {"ok": True, "allowed": allowed, "user_id": user["id"],
            "roles": user["roles"], "permission": permission}


def can_approve(root, approver_token_or_id: str, requester: str,
                break_glass_reason: str | None = None) -> dict:
    doc = _load(root)
    approver = None
    if approver_token_or_id in doc["users"]:
        approver = doc["users"][approver_token_or_id]
    else:
        approver = _find_by_token(root, approver_token_or_id)[1]
    if not approver or approver.get("disabled"):
        return {"ok": False, "allowed": False, "reason": "unknown approver"}
    perms = _permissions(approver)
    if "approve" not in perms:
        return {"ok": False, "allowed": False,
                "reason": "approver role required"}
    same = str(approver.get("id")) == str(requester) or (
        approver.get("name") == requester)
    if same and approver.get("break_glass") and break_glass_reason:
        audit(root, "rbac.break_glass_approve", approver["id"],
              {"reason": break_glass_reason[:200], "requester": requester})
        return {"ok": True, "allowed": True, "break_glass": True}
    if same:
        return {"ok": False, "allowed": False,
                "reason": "separation of duties: requester cannot approve"}
    audit(root, "rbac.approve", approver["id"],
          {"requester": requester})
    return {"ok": True, "allowed": True}


def login(root, token: str) -> dict:
    user = authenticate(root, token)
    if not user:
        return {"ok": False, "error": "invalid credentials"}
    session = "plsess_" + secrets.token_urlsafe(24)
    sessions = _load_sessions(root)
    sessions["sessions"] = [s for s in sessions["sessions"]
                            if s.get("expires", "") > _now()]
    expires = (datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)
               ).isoformat().replace("+00:00", "Z")
    sessions["sessions"].append({
        "sha256": _hash(session), "user_id": user["user_id"],
        "created_at": _now(), "expires": expires,
    })
    sessions["sessions"] = sessions["sessions"][-MAX_SESSIONS:]
    agentstate.write_json(agentstate.base(root) / SESSIONS_FILE, sessions)
    audit(root, "rbac.login", user["user_id"])
    return {"ok": True, "session": session, "expires": expires, **user}


def _load_sessions(root) -> dict:
    doc = agentstate.read_json(agentstate.base(root) / SESSIONS_FILE, None)
    if isinstance(doc, dict) and isinstance(doc.get("sessions"), list):
        return doc
    return {"sessions": []}


def verify_session(root, session: str) -> dict | None:
    digest = _hash(str(session or ""))
    doc = _load_sessions(root)
    now = _now()
    for item in doc["sessions"]:
        if item.get("expires", "") <= now:
            continue
        if secrets.compare_digest(str(item.get("sha256") or ""), digest):
            user = _load(root)["users"].get(item["user_id"])
            if user and not user.get("disabled"):
                return {"user_id": user["id"], "name": user["name"],
                        "roles": user["roles"],
                        "permissions": sorted(_permissions(user))}
    return None


def logout(root, session: str) -> dict:
    digest = _hash(str(session or ""))
    doc = _load_sessions(root)
    before = len(doc["sessions"])
    doc["sessions"] = [item for item in doc["sessions"]
                       if not secrets.compare_digest(
                           str(item.get("sha256") or ""), digest)]
    agentstate.write_json(agentstate.base(root) / SESSIONS_FILE, doc)
    return {"ok": True, "removed": before - len(doc["sessions"])}


def configure_sso(root, provider: str, issuer: str, client_id: str,
                  metadata_url: str = "", enabled: bool = True,
                  client_secret_env: str = "", group_roles: dict | None = None,
                  default_role: str = "viewer", redirect_uri: str = "",
                  scopes: str = "openid email profile") -> dict:
    provider = str(provider).lower()
    if provider not in ("oidc", "saml"):
        return {"ok": False, "error": "provider must be oidc or saml"}
    if not issuer or not client_id:
        return {"ok": False, "error": "issuer and client_id are required"}
    if default_role not in ROLES:
        return {"ok": False, "error": f"unknown default role: {default_role}"}
    if group_roles is not None and not isinstance(group_roles, dict):
        return {"ok": False, "error": "group_roles must be an object"}
    doc = _load(root)
    doc["sso"] = {
        "enabled": bool(enabled), "provider": provider,
        "issuer": str(issuer)[:300], "client_id": str(client_id)[:300],
        "metadata_url": str(metadata_url)[:400],
        "client_secret_env": str(client_secret_env)[:120],
        "redirect_uri": str(redirect_uri)[:400],
        "scopes": str(scopes)[:200],
        "group_roles": group_roles or {},
        "default_role": default_role,
        "configured_at": _now(),
        "note": "client secret is read from the named environment variable",
    }
    _save(root, doc)
    audit(root, "rbac.sso_configure", detail={"provider": provider,
                                              "issuer": issuer})
    return {"ok": True, "sso": doc["sso"]}


def sso_config(root) -> dict:
    doc = _load(root)
    sso = doc.get("sso") or {}
    return {"enabled": bool(sso.get("enabled")),
            "provider": sso.get("provider"), "issuer": sso.get("issuer"),
            "client_id": sso.get("client_id"),
            "metadata_url": sso.get("metadata_url") or "",
            "client_secret_env": sso.get("client_secret_env") or "",
            "redirect_uri": sso.get("redirect_uri") or "",
            "scopes": sso.get("scopes") or "openid email profile",
            "group_roles": sso.get("group_roles") or {},
            "default_role": sso.get("default_role") or "viewer"}


def set_scim_token(root) -> dict:
    token = "plscim_" + secrets.token_urlsafe(24)
    doc = _load(root)
    doc["scim"] = {"token_sha256": _hash(token), "created_at": _now()}
    _save(root, doc)
    audit(root, "rbac.scim_token")
    return {"ok": True, "token": token,
            "note": "store this token; SCIM clients use Bearer auth"}


def scim_authorized(root, token: str | None) -> bool:
    doc = _load(root)
    stored = str((doc.get("scim") or {}).get("token_sha256") or "")
    if not stored or not token:
        return False
    return secrets.compare_digest(stored, _hash(token))


def provision_sso_user(root, email: str, name: str, roles: list[str]) -> dict:
    email = str(email or "").strip()
    if not email:
        raise ValueError("email is required")
    doc = _load(root)
    existing = next((u for u in doc["users"].values()
                     if str(u.get("email") or "").lower() == email.lower()
                     or str(u.get("name") or "").lower() == email.lower()), None)
    if existing:
        existing["email"] = email[:200]
        if name:
            existing["name"] = str(name)[:120]
        existing["roles"] = _normalize_roles(roles)
        existing["idp"] = "oidc"
        existing["disabled"] = False
        user_id = existing["id"]
    else:
        user_id = "u-" + secrets.token_hex(6)
        doc["users"][user_id] = {
            "id": user_id, "name": str(name or email)[:120],
            "email": email[:200], "idp": "oidc",
            "roles": _normalize_roles(roles), "disabled": False,
            "token_sha256": "", "created_at": _now(),
        }
    _save(root, doc)
    audit(root, "rbac.sso_login", user_id, {"email": email})
    return {"user_id": user_id, "name": doc["users"][user_id]["name"],
            "roles": doc["users"][user_id]["roles"]}


def issue_session(root, user_id: str) -> dict:
    user = _load(root)["users"].get(user_id)
    if not user or user.get("disabled"):
        return {"ok": False, "error": "user not found or disabled"}
    session = "plsess_" + secrets.token_urlsafe(24)
    sessions = _load_sessions(root)
    sessions["sessions"] = [s for s in sessions["sessions"]
                            if s.get("expires", "") > _now()]
    expires = (datetime.now(timezone.utc) + timedelta(hours=SESSION_HOURS)
               ).isoformat().replace("+00:00", "Z")
    sessions["sessions"].append({
        "sha256": _hash(session), "user_id": user_id,
        "created_at": _now(), "expires": expires,
    })
    sessions["sessions"] = sessions["sessions"][-MAX_SESSIONS:]
    agentstate.write_json(agentstate.base(root) / SESSIONS_FILE, sessions)
    return {"ok": True, "session": session, "expires": expires,
            "user_id": user_id, "name": user["name"], "roles": user["roles"]}


def sso_status(root) -> dict:
    doc = _load(root)
    sso = doc.get("sso") or {}
    return {"ok": True, "enabled": bool(sso.get("enabled")),
            "provider": sso.get("provider"), "issuer": sso.get("issuer"),
            "client_id": sso.get("client_id")}


def scim_sync(root, users: list[dict]) -> dict:
    """Upsert users from a SCIM-like list (userName, emails, active, roles)."""
    doc = _load(root)
    created = updated = skipped = 0
    for item in users or []:
        if not isinstance(item, dict):
            skipped += 1
            continue
        name = str(item.get("userName") or item.get("name") or "").strip()
        if not name:
            skipped += 1
            continue
        emails = item.get("emails") or []
        email = ""
        if isinstance(emails, list) and emails:
            first = emails[0]
            email = str(first.get("value") if isinstance(first, dict)
                        else first)
        roles = item.get("roles") or item.get("groups") or ["viewer"]
        try:
            role_list = _normalize_roles(roles)
        except ValueError:
            skipped += 1
            continue
        existing = next((u for u in doc["users"].values()
                         if u.get("name") == name), None)
        if existing:
            existing["roles"] = role_list
            existing["email"] = email[:200]
            existing["disabled"] = not bool(item.get("active", True))
            updated += 1
        else:
            user_id = "u-" + secrets.token_hex(6)
            doc["users"][user_id] = {
                "id": user_id, "name": name[:120], "email": email[:200],
                "idp": "scim", "roles": role_list,
                "disabled": not bool(item.get("active", True)),
                "token_sha256": "", "created_at": _now(),
            }
            created += 1
    _save(root, doc)
    audit(root, "rbac.scim_sync", detail={"created": created,
                                          "updated": updated,
                                          "skipped": skipped})
    return {"ok": True, "created": created, "updated": updated,
            "skipped": skipped}


def enable_break_glass(root, enable: bool = True) -> dict:
    doc = _load(root)
    user = next((u for u in doc["users"].values()
                 if u.get("break_glass")), None)
    if enable and user is None:
        token = "pls_bg_" + secrets.token_urlsafe(24)
        user_id = "bg-" + secrets.token_hex(6)
        user = {"id": user_id, "name": "break-glass", "email": "",
                "idp": "local", "roles": ["admin"], "disabled": False,
                "break_glass": True, "token_sha256": _hash(token),
                "created_at": _now()}
        doc["users"][user_id] = user
        doc["break_glass"] = {"enabled": True, "user_id": user_id}
        _save(root, doc)
        audit(root, "rbac.break_glass_create", detail={"user": user_id})
        return {"ok": True, "enabled": True, "user_id": user_id,
                "token": token,
                "note": "store token; break-glass use is audited"}
    doc["break_glass"] = {"enabled": bool(enable),
                          "user_id": user["id"] if user else None}
    if user:
        user["disabled"] = not bool(enable)
    _save(root, doc)
    audit(root, "rbac.break_glass", detail={"enabled": bool(enable)})
    return {"ok": True, "enabled": bool(enable),
            "user_id": user["id"] if user else None}


def status(root) -> dict:
    doc = _load(root)
    return {"ok": True, "initialized": bool(doc.get("users")),
            "users": len(doc["users"]),
            "roles": {role: sorted(perms) for role, perms in ROLES.items()},
            "sso": sso_status(root), "audit": audit_verify(root),
            "break_glass": doc.get("break_glass") or {"enabled": False}}
