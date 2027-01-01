"""Enterprise integration bus: SIEM, SOAR, ITSM, chat and OCSF/OTel.

Connectors are outbound-only and opt-in.  Every payload is rendered from a
bounded finding or evidence summary; raw event lakes are never pushed by
default.  Dry-run renders the payload without network access.  Secrets come
from environment variables or files and are never written to state/journals.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
import urllib.parse
import urllib.request
from pathlib import Path

from . import agentstate, edgeapi

CONFIG_FILE = "connectors.json"
STATE_FILE = "connectors-state.json"
JOURNAL_FILE = "connectors-journal.jsonl"
SPOOL_FILE = "connectors-spool.json"
MAX_SPOOL = 500
MAX_JOURNAL = 1000

TYPES = {
    "splunk_hec", "sentinel", "elastic", "qradar", "syslog", "ocsf",
    "otel", "servicenow", "jira", "pagerduty", "opsgenie", "slack",
    "teams", "webhook",
}
HTTP_TYPES = TYPES - {"qradar", "syslog"}


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _scrub(text, secrets: list[str]) -> str:
    value = str(text)
    for secret in secrets:
        if secret:
            value = value.replace(secret, "[REDACTED]")
    return value


def config_path(root) -> Path:
    return agentstate.base(root) / CONFIG_FILE


def load_config(root) -> dict:
    doc = agentstate.read_json(config_path(root), None)
    if isinstance(doc, dict) and isinstance(doc.get("connectors"), list):
        return doc
    return {"schema": 1, "connectors": []}


def _public(connector: dict) -> dict:
    return {key: value for key, value in connector.items()
            if key not in ("token", "password", "api_key", "api_token")}


def list_connectors(root) -> dict:
    doc = load_config(root)
    items = []
    for connector in doc["connectors"]:
        if isinstance(connector, dict):
            entry = _public(connector)
            entry["type_valid"] = connector.get("type") in TYPES
            items.append(entry)
    return {"ok": True, "connectors": items, "count": len(items)}


def _resolve_secret(connector: dict, secrets: list[str]) -> str | None:
    for key in ("token", "api_key", "api_token", "password"):
        value = connector.get(key)
        if value:
            secrets.append(str(value))
            return str(value)
    for key, env_key in (("token_env", "token_env"),
                         ("token_file", "token_file"),
                         ("api_key_env", "api_key_env"),
                         ("api_key_file", "api_key_file")):
        if connector.get(key):
            if key.endswith("_env"):
                value = os.environ.get(str(connector[key]))
            else:
                try:
                    value = Path(str(connector[key])).read_text(
                        encoding="utf-8-sig").strip()
                except OSError:
                    value = None
            if value:
                secrets.append(str(value))
                return str(value)
    return None


def _severity_id(score) -> int:
    try:
        value = float(score or 0)
    except (TypeError, ValueError):
        value = 0.0
    if value >= 9:
        return 5
    if value >= 7:
        return 4
    if value >= 5:
        return 3
    if value >= 3:
        return 2
    return 1


def ocsf_event(finding: dict) -> dict:
    """Render a bounded OCSF-style security finding event (subset)."""
    finding = finding if isinstance(finding, dict) else {}
    score = finding.get("score", 0)
    return {
        "class_uid": 2001,
        "class_name": "Security Finding",
        "category_uid": 2,
        "category_name": "Findings",
        "activity_id": 1,
        "activity_name": "Create",
        "severity_id": _severity_id(score),
        "severity": ["Unknown", "Informational", "Low", "Medium", "High",
                     "Critical"][_severity_id(score)],
        "time": int(time.time() * 1000),
        "metadata": {
            "version": "1.3.0-subset",
            "product": {"name": "Plasma", "vendor_name": "Hyperspace",
                        "version": "enterprise"},
            "uid": str(finding.get("id") or finding.get("key") or
                       hashlib.sha256(json.dumps(
                           finding, sort_keys=True, default=str).encode()
                       ).hexdigest()[:24]),
        },
        "finding_info": {
            "title": str(finding.get("type") or "plasma finding")[:160],
            "desc": str(finding.get("detail") or "")[:1000],
            "uid": str(finding.get("id") or finding.get("key") or "")[:120],
            "types": [str(finding.get("type") or "finding")[:80]],
        },
        "resources": [{
            "type": "host" if finding.get("host") else "endpoint",
            "name": str(finding.get("host") or finding.get("process") or
                        finding.get("image") or "unknown")[:200],
            "uid": str(finding.get("pid") or "")[:60],
        }],
        "evidence": {"data": {key: finding[key] for key in
                              ("src_ip", "dest_ip", "user", "hash", "process",
                               "parent", "key", "paths") if key in finding}},
    }


def otel_logs(finding: dict) -> dict:
    event = ocsf_event(finding)
    return {
        "resourceLogs": [{
            "resource": {"attributes": [
                {"key": "service.name", "value": {"stringValue": "plasma"}},
                {"key": "service.version", "value": {
                    "stringValue": "enterprise"}},
            ]},
            "scopeLogs": [{
                "scope": {"name": "plasma.findings"},
                "logRecords": [{
                    "timeUnixNano": str(int(time.time() * 1_000_000_000)),
                    "severityNumber": 9 + min(6, _severity_id(event.get(
                        "severity_id"))),
                    "body": {"stringValue": event["finding_info"]["title"]},
                    "attributes": [
                        {"key": "ocsf.severity_id", "value": {
                            "intValue": str(event["severity_id"])}},
                        {"key": "finding.uid", "value": {
                            "stringValue": event["finding_info"]["uid"]}},
                    ],
                }],
            }],
        }],
    }


def cef_line(finding: dict) -> str:
    event = ocsf_event(finding)
    def esc(value):
        return str(value or "").replace("\\", "\\\\").replace(
            "|", "\\|").replace("=", "\\=").replace("\n", " ")
    return ("CEF:0|Hyperspace|Plasma|1.40|{type}|{title}|{sev}|src={src} "
            "suser={user} fname={proc} msg={detail}").format(
        type=esc(finding.get("type")),
        title=esc(event["finding_info"]["title"]),
        sev=event["severity_id"],
        src=esc(finding.get("src_ip") or finding.get("dest_ip") or ""),
        user=esc(finding.get("user") or ""),
        proc=esc(finding.get("process") or finding.get("image") or ""),
        detail=esc(str(finding.get("detail") or "")[:500]))


def render(connector: dict, finding: dict) -> dict:
    ctype = str(connector.get("type") or "")
    if ctype not in TYPES:
        raise ValueError(f"unsupported connector type: {ctype}")
    finding = finding if isinstance(finding, dict) else {}
    event = ocsf_event(finding)
    headers = {"Content-Type": "application/json"}
    url = str(connector.get("url") or "")
    body: object
    if ctype == "ocsf":
        body = event
    elif ctype == "otel":
        body = otel_logs(finding)
    elif ctype == "splunk_hec":
        body = {"time": time.time(), "sourcetype": "plasma:finding",
                "source": "plasma", "event": event}
        token = str(connector.get("token") or connector.get("_secret") or "")
        if token:
            headers["Authorization"] = f"Splunk {token}"
        if not url:
            url = str(connector.get("base_url") or "").rstrip("/") + \
                "/services/collector/event"
    elif ctype == "sentinel":
        body = [event]
    elif ctype == "elastic":
        body = {"@timestamp": _now(), "event": {"kind": "alert",
                                                "category": ["security"],
                                                "dataset": "plasma.findings"},
                "ocsf": event}
    elif ctype == "qradar" or ctype == "syslog":
        body = cef_line(finding)
        headers["Content-Type"] = "text/plain"
    elif ctype == "servicenow":
        body = {"short_description": event["finding_info"]["title"],
                "description": event["finding_info"]["desc"],
                "urgency": min(3, max(1, 4 - _severity_id(event["severity_id"])
                                      // 2)),
                "impact": min(3, max(1, _severity_id(event["severity_id"])
                                     // 2)),
                "category": "security", "cmdb_ci": finding.get("host"),
                "correlation_id": event["metadata"]["uid"]}
    elif ctype == "jira":
        body = {"fields": {
            "project": {"key": connector.get("project", "SEC")},
            "issuetype": {"name": connector.get("issue_type", "Task")},
            "summary": event["finding_info"]["title"][:240],
            "description": event["finding_info"]["desc"],
            "labels": ["plasma", str(finding.get("type") or "finding")],
        }}
    elif ctype == "pagerduty":
        body = {"routing_key": connector.get("_secret") or
                connector.get("routing_key") or "",
                "event_action": "trigger",
                "dedup_key": event["metadata"]["uid"],
                "payload": {"summary": event["finding_info"]["title"],
                            "source": finding.get("host") or "plasma",
                            "severity": ["info", "info", "warning", "error",
                                         "error", "critical"][
                                _severity_id(event["severity_id"])],
                            "custom_details": event["finding_info"]}}
    elif ctype == "opsgenie":
        body = {"message": event["finding_info"]["title"][:130],
                "alias": event["metadata"]["uid"],
                "description": event["finding_info"]["desc"],
                "priority": "P1" if event["severity_id"] >= 4 else "P3",
                "source": "plasma"}
        headers["Authorization"] = f"GenieKey {connector.get('_secret') or ''}"
    elif ctype == "slack":
        body = {"text": f"*Plasma finding* — {event['finding_info']['title']}\n"
                        f"{event['finding_info']['desc']}",
                "blocks": [{"type": "section", "text": {
                    "type": "mrkdwn",
                    "text": f"*Plasma finding*\n{event['finding_info']['title']}"
                            f"\n{event['finding_info']['desc'][:800]}"}}]}
    elif ctype == "teams":
        body = {"@type": "MessageCard", "summary": event["finding_info"]["title"],
                "title": "Plasma finding",
                "text": (event["finding_info"]["title"] + "<br>" +
                         event["finding_info"]["desc"][:800]),
                "sections": [{"facts": [
                    {"name": "Severity", "value": event["severity"]},
                    {"name": "Host", "value": str(finding.get("host") or "")},
                ]}]}
    else:  # webhook
        body = {"source": "plasma", "type": "finding",
                "sent_at": _now(), "finding": finding}
    return {"type": ctype, "url": url, "headers": headers, "body": body,
            "connector": connector.get("name")}


def _signature(body, secret: str) -> str:
    raw = body if isinstance(body, str) else json.dumps(
        body, sort_keys=True, separators=(",", ":"), default=str)
    return "sha256=" + hmac.new(secret.encode("utf-8"), raw.encode("utf-8"),
                                hashlib.sha256).hexdigest()


def _default_transport(method, url, headers, body, timeout=15):
    """Transport matching edgeapi's low-level shape: (method,url,hdr,data,t)."""
    if isinstance(body, (dict, list)):
        return edgeapi.http_json(method, url, headers=headers, body=body,
                                 timeout=timeout)
    raw = body if isinstance(body, bytes) else str(body).encode("utf-8")
    parsed = urllib.parse.urlsplit(str(url))
    if parsed.scheme not in ("http", "https"):
        raise edgeapi.EdgeApiError("only http(s) URLs are allowed")
    request = urllib.request.Request(str(url), data=raw,
                                     headers=dict(headers or {}),
                                     method=str(method or "POST").upper())
    with urllib.request.urlopen(request, timeout=timeout) as resp:  # nosec B310
        return resp.status, resp.read(8192).decode("utf-8", "replace")


def _spool_path(root):
    return agentstate.base(root) / SPOOL_FILE


def _spool_load(root) -> list[dict]:
    doc = agentstate.read_json(_spool_path(root), None)
    if isinstance(doc, dict) and isinstance(doc.get("items"), list):
        return [item for item in doc["items"] if isinstance(item, dict)]
    return []


def _spool_save(root, items: list[dict]) -> None:
    agentstate.write_json(_spool_path(root),
                          {"schema": 1, "items": items[-MAX_SPOOL:]})


def _spool_add(root, connector_name: str, finding: dict,
               error: str) -> None:
    path = _spool_path(root)
    try:
        with agentstate.lock(path.parent / ".connectors-spool.lock",
                             timeout=5, stale=60):
            items = _spool_load(root)
            items.append({
                "connector": connector_name, "finding": finding,
                "attempts": 1, "last_error": str(error)[:200],
                "next_attempt_at": _now(),
            })
            _spool_save(root, items)
    except (OSError, TimeoutError):
        pass


def spool_status(root) -> dict:
    items = _spool_load(root)
    return {"ok": True, "count": len(items),
            "items": [{"connector": item.get("connector"),
                       "attempts": item.get("attempts"),
                       "last_error": item.get("last_error")}
                      for item in items[:50]]}


def flush(root, connector_name: str | None = None, limit: int = 20,
          transport=None) -> dict:
    """Retry due spooled deliveries; successful items are removed."""
    path = _spool_path(root)
    with agentstate.lock(path.parent / ".connectors-spool.lock",
                         timeout=10, stale=60):
        items = _spool_load(root)
        now = time.time()
        due = []
        for item in items:
            if connector_name and item.get("connector") != connector_name:
                due.append(item)
                continue
            try:
                stamp = time.mktime(time.strptime(
                    str(item.get("next_attempt_at") or _now()),
                    "%Y-%m-%dT%H:%M:%SZ"))
            except (ValueError, OverflowError):
                stamp = 0
            if stamp <= now:
                due.append(item)
            else:
                item["_due"] = False
                due.append(item)
    # Deliver outside the lock to avoid holding it over network calls.
    remaining = []
    sent = failed = 0
    now = time.time()
    for item in due:
        if item.pop("_due", True) is False:
            remaining.append(item)
            continue
        result = send(root, str(item.get("connector") or ""),
                      item.get("finding") or {}, apply=True,
                      transport=transport, _spool=False)
        if result.get("ok"):
            sent += 1
        else:
            failed += 1
            item["attempts"] = int(item.get("attempts") or 0) + 1
            item["last_error"] = str(result.get("error") or "send failed")[:200]
            delay = min(300, 30 * (2 ** max(0, item["attempts"] - 2)))
            item["next_attempt_at"] = _now(now + delay)
            remaining.append(item)
    with agentstate.lock(path.parent / ".connectors-spool.lock",
                         timeout=10, stale=60):
        _spool_save(root, remaining)
    return {"ok": failed == 0, "sent": sent, "failed": failed,
            "remaining": len(remaining)}


def send(root, connector_name: str, finding: dict, apply: bool = False,
         transport=None, secrets: list[str] | None = None,
         _spool: bool = True) -> dict:
    doc = load_config(root)
    connector = next((c for c in doc["connectors"]
                      if isinstance(c, dict) and c.get("name") == connector_name),
                     None)
    if not connector:
        return {"ok": False, "error": f"connector not found: {connector_name}"}
    secrets = secrets if secrets is not None else []
    secret = _resolve_secret(connector, secrets)
    rendered = render(dict(connector, _secret=secret or ""), finding)
    headers = rendered["headers"]
    if secret and connector.get("type") == "webhook":
        headers["X-Plasma-Signature"] = _signature(rendered["body"], secret)
    ctype = rendered["type"]
    request = {"url": rendered["url"], "headers": headers,
               "body": rendered["body"], "type": ctype}
    if ctype in ("qradar", "syslog") and not connector.get("url"):
        # Caller's transport decides UDP/TCP for syslog; dry-run still renders.
        pass
    if not apply:
        return {"ok": True, "dry_run": True, "connector": connector_name,
                "type": ctype, "request": request,
                "body_preview": _scrub(json.dumps(rendered["body"],
                                                  default=str)[:1200], secrets)}
    if not rendered["url"] and ctype in HTTP_TYPES:
        return {"ok": False, "error": "connector has no url"}
    transport = transport or _default_transport
    started = time.time()
    try:
        result = transport("POST", rendered["url"], headers, rendered["body"],
                           15)
    except Exception as exc:  # noqa: BLE001
        error = _scrub(str(exc)[:300], secrets)
        if _spool:
            _spool_add(root, connector_name, finding, error)
        return {"ok": False, "error": error,
                "connector": connector_name}
    elapsed = round((time.time() - started) * 1000, 1)
    if isinstance(result, (tuple, list)) and len(result) == 2:
        ok = 200 <= int(result[0]) < 300
        result = {"status": result[0], "body": result[1]}
    else:
        ok = bool(result.get("ok", True)) if isinstance(result, dict) else True
    if not ok and _spool:
        _spool_add(root, connector_name, finding,
                   str(result)[:200] if isinstance(result, dict) else "send failed")
    row = {"ts": _now(), "connector": connector_name, "type": ctype,
           "ok": ok, "elapsed_ms": elapsed}
    state = agentstate.read_json(agentstate.base(root) / STATE_FILE, {}) or {}
    if not isinstance(state, dict):
        state = {}
    entry = dict(state.get(connector_name) or {})
    entry.update({"last_attempt": _now(), "last_ok": ok,
                  "attempts": int(entry.get("attempts") or 0) + 1})
    if not ok:
        entry["last_error"] = _scrub(str(result)[:200], secrets)
    state[connector_name] = entry
    agentstate.write_json(agentstate.base(root) / STATE_FILE, state)
    journal = agentstate.base(root) / JOURNAL_FILE
    journal.parent.mkdir(parents=True, exist_ok=True)
    with agentstate.lock(journal.parent / ".connectors-journal.lock",
                         stale=60):
        lines = []
        if journal.exists():
            lines = journal.read_text(encoding="utf-8",
                                      errors="replace").splitlines()[
                -(MAX_JOURNAL - 1):]
        lines.append(json.dumps(row, sort_keys=True))
        journal.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {"ok": ok, "dry_run": False, "connector": connector_name,
            "type": ctype, "elapsed_ms": elapsed,
            "response": result if isinstance(result, (dict, str, list))
            else str(result)}


def test_connector(root, connector_name: str, apply: bool = False,
                   transport=None) -> dict:
    sample = {"type": "connector_test", "score": 3, "host": "test-host",
              "detail": "Plasma connector test event", "key": "test"}
    return send(root, connector_name, sample, apply=apply,
                transport=transport)
