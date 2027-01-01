"""Identity and cloud audit normalisation (Entra ID, Okta, M365, AWS, GCP).

These connectors convert provider audit records into bounded Plasma event
rows (``kind=auth`` or ``kind=cloud``), so existing identity, swarm and
estate correlation can use them without a central log lake.  Parsing is
offline and deterministic; HTTP fetching is left to a deployment adapter.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from . import agentstate

PROVIDERS = ("entra", "okta", "m365", "aws", "gcp")
MAX_ROWS = 5000


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _first(mapping, *path, default=""):
    current = mapping
    for key in path:
        if not isinstance(current, dict):
            return default
        current = current.get(key)
        if current is None:
            return default
    return current


def _row(**kw) -> dict:
    base = {"ts": _now(), "host": "cloud", "kind": "cloud", "event_id": 0,
            "process": "", "parent": "", "user": "", "src_ip": "",
            "dest_ip": "", "description": "", "source": "", "raw_id": ""}
    base.update(kw)
    return base


def _fingerprint(row: dict) -> str:
    return hashlib.sha256(json.dumps(row, sort_keys=True,
                                     default=str).encode()).hexdigest()[:24]


def _entra(record: dict) -> dict:
    error_code = _first(record, "status", "errorCode", default=0)
    try:
        success = int(error_code or 0) == 0
    except (TypeError, ValueError):
        success = str(error_code) in ("0", "success", "")
    return _row(
        ts=str(record.get("createdDateTime") or _now()),
        host=str(record.get("appDisplayName") or "entra")[:80],
        kind="auth", source="entra",
        user=str(record.get("userPrincipalName") or
                 record.get("userDisplayName") or "")[:160],
        src_ip=str(record.get("ipAddress") or "")[:64],
        description=(f"entra sign-in app={record.get('appDisplayName')} "
                     f"error={error_code} success={success} "
                     f"location={_first(record, 'location', 'city')}"),
        action="signin", success=success,
        raw_id=str(record.get("id") or _fingerprint(record))[:80])


def _okta(record: dict) -> dict:
    result = str(_first(record, "outcome", "result", default="")).lower()
    success = result in ("success", "allow", "allowed")
    return _row(
        ts=str(record.get("published") or _now()),
        host=str(record.get("displayMessage") or "okta")[:80],
        kind="auth", source="okta",
        user=str(_first(record, "actor", "alternateId", default="") or
                 _first(record, "actor", "displayName", default=""))[:160],
        src_ip=str(_first(record, "client", "ipAddress", default=""))[:64],
        description=(f"okta event={record.get('eventType')} "
                     f"outcome={result} target={_first(record, 'target', 0, 'displayName', default='')}"),
        action=str(record.get("eventType") or "event")[:80],
        success=success,
        raw_id=str(record.get("uuid") or _fingerprint(record))[:80])


def _m365(record: dict) -> dict:
    result = str(record.get("ResultStatus") or "Succeeded").lower()
    success = result not in ("failed", "failure", "false", "denied")
    return _row(
        ts=str(record.get("CreationTime") or _now()),
        host=str(record.get("Workload") or "m365")[:80],
        kind="cloud", source="m365",
        user=str(record.get("UserId") or "")[:160],
        src_ip=str(record.get("ClientIP") or record.get("ActorIpAddress")
                   or "")[:64],
        description=(f"m365 operation={record.get('Operation')} "
                     f"object={record.get('ObjectId')} result={result}"),
        action=str(record.get("Operation") or "operation")[:80],
        success=success,
        raw_id=str(record.get("Id") or _fingerprint(record))[:80])


def _aws(record: dict) -> dict:
    identity = record.get("userIdentity") if isinstance(
        record.get("userIdentity"), dict) else {}
    user = (identity.get("userName") or identity.get("arn") or
            identity.get("principalId") or identity.get("type") or "")
    error = record.get("errorCode")
    return _row(
        ts=str(record.get("eventTime") or _now()),
        host=str(record.get("awsRegion") or "aws")[:80],
        kind="cloud", source="aws",
        user=str(user)[:200],
        src_ip=str(record.get("sourceIPAddress") or "")[:64],
        description=(f"aws event={record.get('eventName')} region="
                     f"{record.get('awsRegion')} error={error or 'none'} "
                     f"account={record.get('recipientAccountId')}"),
        action=str(record.get("eventName") or "event")[:80],
        success=not bool(error),
        raw_id=str(record.get("eventID") or _fingerprint(record))[:80])


def _gcp(record: dict) -> dict:
    payload = record.get("protoPayload") if isinstance(
        record.get("protoPayload"), dict) else {}
    method = payload.get("methodName") or record.get("operation", {}).get(
        "id") if isinstance(record.get("operation"), dict) else \
        payload.get("methodName", "")
    status = payload.get("status") if isinstance(payload.get("status"),
                                                 dict) else {}
    code = status.get("code", 0)
    return _row(
        ts=str(record.get("timestamp") or _now()),
        host=str(_first(record, "resource", "type", default="gcp"))[:80],
        kind="cloud", source="gcp",
        user=str(_first(payload, "authenticationInfo", "principalEmail",
                        default=""))[:200],
        src_ip=str(_first(payload, "requestMetadata", "callerIp",
                          default=""))[:64],
        description=(f"gcp method={method} severity={record.get('severity')} "
                     f"status={code} resource={_first(record, 'resource', 'labels', 'instance_id', default='')}"),
        action=str(method or "method")[:120],
        success=str(code) in ("0", "None", ""),
        raw_id=str(record.get("insertId") or _fingerprint(record))[:80])


PARSERS = {"entra": _entra, "okta": _okta, "m365": _m365, "aws": _aws, "gcp": _gcp}


def normalize(provider: str, records) -> dict:
    provider = str(provider).lower()
    if provider not in PARSERS:
        return {"ok": False, "error": f"provider must be one of {PROVIDERS}"}
    if isinstance(records, dict):
        for key in ("value", "records", "events", "items", "entries"):
            if isinstance(records.get(key), list):
                records = records[key]
                break
        else:
            records = [records]
    rows = []
    skipped = 0
    parser = PARSERS[provider]
    for record in (records or [])[:MAX_ROWS]:
        if not isinstance(record, dict):
            skipped += 1
            continue
        try:
            rows.append(parser(record))
        except (KeyError, TypeError, ValueError):
            skipped += 1
    return {"ok": True, "provider": provider, "rows": rows,
            "count": len(rows), "skipped": skipped}


def append_rows(out_events, rows: list[dict]) -> dict:
    path = Path(out_events)
    path.parent.mkdir(parents=True, exist_ok=True)
    with agentstate.lock(path.parent / ".identitycloud.lock", stale=60):
        agentstate.ensure_trailing_newline(path)
        with path.open("a", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, sort_keys=True,
                                        default=str) + "\n")
    return {"ok": True, "written": len(rows), "events": str(path)}


def ingest_file(root, provider: str, path, out_events=None,
                max_rows: int = MAX_ROWS) -> dict:
    source = Path(path)
    if not source.exists():
        return {"ok": False, "error": "input file not found"}
    try:
        doc = json.loads(source.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": f"invalid JSON: {exc}"}
    result = normalize(provider, doc)
    if not result["ok"]:
        return result
    rows = result["rows"][:max(1, min(int(max_rows), MAX_ROWS))]
    target = out_events or (agentstate.base(root) / "data" / "events.jsonl")
    appended = append_rows(target, rows)
    return {"ok": True, "provider": provider, "normalized": len(rows),
            "skipped": result["skipped"], **appended}


def summary(rows: list[dict]) -> dict:
    users: dict[str, int] = {}
    sources: dict[str, int] = {}
    actions: dict[str, int] = {}
    failures = 0
    providers: dict[str, int] = {}
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        if row.get("user"):
            users[row["user"]] = users.get(row["user"], 0) + 1
        if row.get("src_ip"):
            sources[row["src_ip"]] = sources.get(row["src_ip"], 0) + 1
        if row.get("action"):
            actions[row["action"]] = actions.get(row["action"], 0) + 1
        if row.get("success") is False:
            failures += 1
        provider = row.get("source") or "unknown"
        providers[provider] = providers.get(provider, 0) + 1
    return {"ok": True, "rows": len(rows or []), "users": len(users),
            "sources": len(sources), "failures": failures,
            "providers": providers,
            "top_users": sorted(users.items(), key=lambda x: -x[1])[:10],
            "top_actions": sorted(actions.items(), key=lambda x: -x[1])[:10]}
