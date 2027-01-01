"""Plasma frozen-instance bridge.

The engine selects a probe from needle_menu.json; this file executes it
against the endpoint's local normalized event store. Contract:

* every record passes through models.PlasmaEvent before it reaches a probe;
* results are digests (<= ROW_CAP rows) plus counts — never a raw dump;
* errors are data ({"error": ...}), never exceptions across the boundary;
* the event path comes from PLASMA_EVENTS, then the instance directory,
  then the packaged samples, then C:\\ProgramData\\Plasma\\data\\events.jsonl.
* read-only: this bridge performs no writes, no response actions.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import Counter
from pathlib import Path

# A frozen bundle is immutable: never write bytecode caches into it.
sys.dont_write_bytecode = True

from models import PlasmaEvent

ROW_CAP = 25
EVENTS_ENV = "PLASMA_EVENTS"
ROOT_ENV = "PLASMA_ROOT"
DEFAULT_ROOT_WIN = r"C:\ProgramData\Plasma"
DEFAULT_ROOT_POSIX = "/var/lib/plasma"
VALIDATION = {"parsed": 0, "failed": 0, "errors": []}

DIGEST_FIELDS = (
    "ts", "host", "source", "kind", "event_id", "severity", "user",
    "process", "pid", "parent", "cmdline", "dest_ip", "dest_port",
    "dns_query", "file_path", "file_hash", "registry_path", "technique",
    "alert_id", "score", "action", "description",
)


def _candidates():
    here = Path(__file__).resolve().parent
    return [
        here / "events.jsonl",
        here.parent / "samples" / "plasma_events.jsonl",
        Path(r"C:\ProgramData\Plasma\data\events.jsonl"),
        Path("/var/lib/plasma/events.jsonl"),
    ]


def source_path() -> str:
    env = os.environ.get(EVENTS_ENV)
    if env:
        return env
    for candidate in _candidates():
        if candidate.exists():
            return str(candidate)
    return str(_candidates()[0])


def _load():
    """Parse and validate every event. Unreadable source is data, not a raise."""
    path = source_path()
    if not Path(path).exists():
        return None, {"error": f"event store not found: {path}"}
    rows = []
    VALIDATION["parsed"] = VALIDATION["failed"] = 0
    VALIDATION["errors"] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    raw = json.loads(line)
                except json.JSONDecodeError as exc:
                    VALIDATION["failed"] += 1
                    VALIDATION["errors"].append(f"json: {exc}"[:200])
                    continue
                try:
                    row = PlasmaEvent(**raw).model_dump(mode="json")
                    rows.append(row)
                    VALIDATION["parsed"] += 1
                except Exception as exc:  # noqa: BLE001 - errors are data
                    VALIDATION["failed"] += 1
                    if len(VALIDATION["errors"]) < 5:
                        VALIDATION["errors"].append(str(exc)[:200])
    except OSError as exc:
        return None, {"error": f"event store unreadable: {exc}"[:200]}
    return rows, None


def coverage() -> dict:
    _, err = _load()
    if err:
        return err
    total = VALIDATION["parsed"] + VALIDATION["failed"]
    pct = round(100.0 * VALIDATION["parsed"] / total, 2) if total else 0.0
    return {
        "total": total,
        "parsed": VALIDATION["parsed"],
        "failed": VALIDATION["failed"],
        "coverage_pct": pct,
        "errors": VALIDATION["errors"],
    }


def _digest(row: dict) -> dict:
    return {k: row.get(k) for k in DIGEST_FIELDS if row.get(k) is not None}


def _sort_desc(rows):
    return sorted(rows, key=lambda r: str(r.get("ts") or ""), reverse=True)


def _cap(rows):
    return [_digest(r) for r in rows[:ROW_CAP]]


def _match(value, needle):
    return needle.lower() in str(value or "").lower()


def _filter(rows, **criteria):
    out = []
    for row in rows:
        ok = True
        for field, needle in criteria.items():
            if needle in (None, "", 0):
                continue
            if not _match(row.get(field), str(needle)):
                ok = False
                break
        if ok:
            out.append(row)
    return out


# --------------------------------------------------------------------------
# Probes (read-only)
# --------------------------------------------------------------------------

def plasma_overview() -> dict:
    rows, err = _load()
    if err:
        return err
    kinds = Counter(r["kind"] for r in rows)
    severities = Counter(r["severity"] for r in rows)
    hosts = Counter(r["host"] for r in rows)
    sources = Counter(r["source"] for r in rows)
    alerts = [r for r in rows if r["kind"] == "alert"]
    return {
        "events": len(rows),
        "alerts": len(alerts),
        "killed": sum(1 for r in alerts if r.get("action") == "killed"),
        "by_kind": dict(kinds.most_common()),
        "by_severity": dict(severities.most_common()),
        "by_host": dict(hosts.most_common(ROW_CAP)),
        "by_source": dict(sources.most_common()),
        "techniques": dict(Counter(
            r["technique"] for r in rows if r.get("technique")
        ).most_common(ROW_CAP)),
        "coverage_pct": coverage()["coverage_pct"],
    }


def plasma_recent(limit: int = 10, host: str = "") -> dict:
    rows, err = _load()
    if err:
        return err
    try:
        limit = max(1, min(int(limit), ROW_CAP))
    except (TypeError, ValueError):
        limit = 10
    if host:
        rows = [r for r in rows if _match(r["host"], host)]
    ordered = _sort_desc(rows)
    return {"returned": min(limit, len(ordered)), "events": _cap(ordered[:limit])}


def plasma_alerts(severity: str = "", technique: str = "") -> dict:
    rows, err = _load()
    if err:
        return err
    alerts = [r for r in rows if r["kind"] == "alert"]
    if severity:
        alerts = [r for r in alerts if r["severity"] == severity]
    if technique:
        alerts = [r for r in alerts if _match(r.get("technique"), technique)]
    ordered = _sort_desc(alerts)
    return {
        "count": len(alerts),
        "by_technique": dict(Counter(
            r.get("technique") or "unknown" for r in alerts
        ).most_common(ROW_CAP)),
        "by_severity": dict(Counter(r["severity"] for r in alerts).most_common()),
        "by_action": dict(Counter(
            r.get("action") or "unknown" for r in alerts
        ).most_common()),
        "alerts": _cap(ordered),
    }


def plasma_processes(host: str = "", process: str = "", user: str = "") -> dict:
    rows, err = _load()
    if err:
        return err
    procs = [r for r in rows if r["kind"] in ("process", "image_load")]
    if host:
        procs = [r for r in procs if _match(r["host"], host)]
    if process:
        procs = [r for r in procs if _match(r.get("process"), process)]
    if user:
        procs = [r for r in procs if _match(r.get("user"), user)]
    ordered = _sort_desc(procs)
    return {
        "count": len(procs),
        "by_process": dict(Counter(
            r.get("process") or "unknown" for r in procs
        ).most_common(ROW_CAP)),
        "by_technique": dict(Counter(
            r.get("technique") or "none" for r in procs
        ).most_common(ROW_CAP)),
        "events": _cap(ordered),
    }


def plasma_network(dest_ip: str = "", dest_port: int = 0) -> dict:
    rows, err = _load()
    if err:
        return err
    net = [r for r in rows if r["kind"] == "network"]
    if dest_ip:
        net = [r for r in net if _match(r.get("dest_ip"), dest_ip)]
    if dest_port:
        net = [r for r in net if int(r.get("dest_port") or 0) == int(dest_port)]
    ordered = _sort_desc(net)
    return {
        "count": len(net),
        "by_destination": dict(Counter(
            f"{r.get('dest_ip')}:{r.get('dest_port')}" for r in net
        ).most_common(ROW_CAP)),
        "by_process": dict(Counter(
            r.get("process") or "unknown" for r in net
        ).most_common(ROW_CAP)),
        "connections": _cap(ordered),
    }


def plasma_dns(query: str = "") -> dict:
    rows, err = _load()
    if err:
        return err
    dns = [r for r in rows if r["kind"] == "dns"]
    if query:
        dns = [r for r in dns if _match(r.get("dns_query"), query)]
    ordered = _sort_desc(dns)
    return {
        "count": len(dns),
        "by_query": dict(Counter(
            r.get("dns_query") or "unknown" for r in dns
        ).most_common(ROW_CAP)),
        "lookups": _cap(ordered),
    }


def plasma_persistence() -> dict:
    rows, err = _load()
    if err:
        return err
    markers = ("T154", "T1053", "T1547", "T1546")
    hits = [
        r for r in rows
        if r["kind"] == "registry"
        or r["kind"] == "file" and r.get("technique")
        or (r.get("technique") or "").startswith(markers)
    ]
    ordered = _sort_desc(hits)
    return {
        "count": len(hits),
        "by_technique": dict(Counter(
            r.get("technique") or "unclassified" for r in hits
        ).most_common(ROW_CAP)),
        "by_artifact": dict(Counter(
            "registry" if r.get("registry_path") else "file" for r in hits
        ).most_common()),
        "events": _cap(ordered),
    }


def plasma_search(text: str = "") -> dict:
    rows, err = _load()
    if err:
        return err
    fields = (
        "cmdline", "description", "file_path", "file_hash", "registry_path",
        "dns_query", "user", "process", "image", "technique", "alert_id",
    )
    if not text:
        return {"error": "text is required"}
    hits = [r for r in rows if any(_match(r.get(f), text) for f in fields)]
    ordered = _sort_desc(hits)
    return {"count": len(hits), "query": text, "events": _cap(ordered)}


def plasma_graph_overview() -> dict:
    import graph_bridge
    rows, err = _load()
    if err:
        return err
    return graph_bridge.overview(rows)


def plasma_graph_neighbors(node: str = "") -> dict:
    import graph_bridge
    rows, err = _load()
    if err:
        return err
    if not node:
        return {"error": "node is required"}
    return graph_bridge.neighbors(rows, node)


# --------------------------------------------------------------------------
# Local artifact probes (2.4.0) - read-only views of saved Plasma state
# --------------------------------------------------------------------------

SEVERITIES = ("info", "low", "medium", "high", "critical")
ITDR_TYPES = (
    "itdr_privileged_path", "itdr_mfa_missing_privileged",
    "itdr_stale_privileged", "itdr_privileged_password_age",
    "itdr_disabled_privileged_member", "itdr_service_account_privileged",
    "itdr_service_account_old_secret", "itdr_kerberoastable_service",
)
QUEUE_STATUSES = ("queued", "running", "retry", "succeeded", "failed",
                  "cancelled", "partial")
PLAYBOOK_STATUSES = ("succeeded", "awaiting_approval", "failed", "running")
ENTERPRISE_MODULES = (
    "assess", "rbac", "policy", "connectors", "fleetjobs", "intel",
    "compliance", "k8s", "crypto", "itdr", "sbom", "ha", "playflow",
    "ecosystem", "tenants", "supply",
)


def root_path() -> Path:
    env = os.environ.get(ROOT_ENV)
    if env:
        return Path(env)
    events = os.environ.get(EVENTS_ENV)
    if events:
        path = Path(events)
        if path.name.lower() == "events.jsonl" and \
                path.parent.name.lower() == "data":
            return path.parent.parent
    if os.name == "nt":
        return Path(DEFAULT_ROOT_WIN)
    return Path(DEFAULT_ROOT_POSIX)


def _artifact(relative: str, max_bytes: int = 2_000_000):
    path = root_path() / relative
    if not path.exists():
        return None, "missing"
    try:
        if path.stat().st_size > max_bytes:
            return None, f"artifact too large: {relative}"
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"invalid artifact {relative}: {exc}"[:200]
    return doc, None


def _seal_valid(doc) -> bool | None:
    if not isinstance(doc, dict):
        return None
    integrity = doc.get("integrity")
    if not isinstance(integrity, dict) or not isinstance(
            integrity.get("sha256"), str):
        return None
    body = {key: value for key, value in doc.items()
            if key not in ("integrity", "signature")}
    try:
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return False
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return digest == integrity["sha256"].lower()


def _limit(value, default: int = 10) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = default
    return max(1, min(number, ROW_CAP))


def _bool_arg(value):
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("true", "1", "yes"):
        return True
    if text in ("false", "0", "no"):
        return False
    return "invalid"


def _missing(note: str, **extra) -> dict:
    return {"configured": False, "note": note, **extra}


def _finding_digest(finding: dict) -> dict:
    keys = ("id", "type", "category", "severity", "score", "title", "detail",
            "evidence", "remediation", "techniques", "controls",
            "requires_approval")
    return {key: finding.get(key) for key in keys
            if finding.get(key) is not None}


def _counter(values) -> dict:
    return dict(Counter(str(value or "unknown") for value in values)
                .most_common(ROW_CAP))


def plasma_assessment(severity: str = "", focus: str = "all",
                      limit: int = 10) -> dict:
    if severity and severity not in SEVERITIES:
        return {"error": f"invalid severity: {severity}"}
    focus = focus or "all"
    if focus not in ("all", "risk", "config", "paths", "remediation"):
        return {"error": f"invalid focus: {focus}"}
    doc, problem = _artifact("assess/report.json")
    if doc is None:
        if problem == "missing":
            return _missing(
                "no saved assessment report; run plasma assess report --apply")
        return {"configured": False, "error": problem}
    if not isinstance(doc, dict):
        return {"configured": False, "error": "assessment report is not an object"}
    limit = _limit(limit)
    findings = [item for item in (doc.get("findings") or [])
                if isinstance(item, dict)]
    selected = list(findings)
    if severity:
        selected = [item for item in selected
                    if item.get("severity") == severity]
    if focus == "config":
        selected = [item for item in selected
                    if item.get("category") == "config" or
                    (not item.get("category") and
                     not (isinstance(item.get("evidence"), dict) and
                          item["evidence"].get("path")))]
    elif focus == "paths":
        selected = [item for item in selected
                    if item.get("category") == "attack_path" or
                    (isinstance(item.get("evidence"), dict) and
                     item["evidence"].get("path"))]
    elif focus == "remediation":
        selected = [item for item in selected if item.get("remediation")]
    remediation = [item for item in (doc.get("remediation") or [])
                   if isinstance(item, dict)]
    if severity:
        remediation = [item for item in remediation
                       if item.get("severity") == severity]
    return {
        "configured": True, "integrity_valid": _seal_valid(doc),
        "generated_at": doc.get("generated_at"), "host": doc.get("host"),
        "risk_score": doc.get("risk_score"), "grade": doc.get("grade"),
        "summary": doc.get("summary") or {},
        "finding_count": len(findings), "matched_count": len(selected),
        "by_severity": _counter(item.get("severity") for item in selected),
        "by_type": _counter(item.get("type") for item in selected),
        "attack_paths": doc.get("attack_paths") or {},
        "inventory_summary": doc.get("inventory_summary") or {},
        "active": doc.get("active") or {},
        "focus": focus,
        "findings": [_finding_digest(item) for item in selected[:limit]],
        "remediation": remediation[:limit],
    }


def _normalize_exposure(finding: dict, source: str) -> dict:
    evidence = finding.get("evidence") if isinstance(
        finding.get("evidence"), dict) else {}
    score = float(finding.get("score") or 0)
    if source == "assess":
        priority = round(min(100.0, score * 10.0), 1)
        item = {
            "id": finding.get("id"), "type": finding.get("type"),
            "severity": finding.get("severity"), "score": score,
            "priority": priority,
            "kev": bool(evidence.get("exploit_known")),
            "epss": float(evidence.get("epss") or 0),
            "ransomware": False,
            "cve": str(evidence.get("cve") or ""),
            "software": evidence.get("software"),
            "version": evidence.get("version"),
            "fixed_version": evidence.get("fixed_version"),
            "title": finding.get("title"), "detail": finding.get("detail"),
            "remediation": finding.get("remediation"),
            "techniques": finding.get("techniques"),
        }
        return item
    return {
        "id": finding.get("id"), "type": finding.get("type"),
        "severity": finding.get("severity"), "score": score,
        "priority": round(float(finding.get("priority") or 0), 1),
        "kev": bool(finding.get("kev")),
        "epss": float(finding.get("epss") or 0),
        "ransomware": bool(finding.get("ransomware")),
        "cve": str(evidence.get("cve") or finding.get("cve") or ""),
        "software": evidence.get("software"),
        "version": evidence.get("version"),
        "fixed_version": evidence.get("fixed_version"),
        "title": finding.get("title"), "detail": finding.get("detail"),
        "remediation": finding.get("remediation"),
        "techniques": finding.get("techniques"),
    }


def plasma_exposure(severity: str = "", kev=None, limit: int = 10) -> dict:
    if severity and severity not in SEVERITIES:
        return {"error": f"invalid severity: {severity}"}
    kev_filter = _bool_arg(kev)
    if kev_filter == "invalid":
        return {"error": "kev must be true or false"}
    doc, problem = _artifact("sbom/report.json")
    source = "sbom"
    if doc is None and problem == "missing":
        doc, problem = _artifact("assess/report.json")
        source = "assess"
        if doc is None:
            if problem == "missing":
                return _missing(
                    "no saved SBOM or assessment report; run plasma enterprise "
                    "sbom --action scan --apply or plasma assess report --apply")
            return {"configured": False, "error": problem}
        if not isinstance(doc, dict):
            return {"configured": False,
                    "error": "assessment report is not an object"}
        raw = [item for item in (doc.get("findings") or [])
               if isinstance(item, dict) and
               (item.get("type") == "exposure" or
                item.get("category") == "exposure")]
        inventory_summary = doc.get("inventory_summary") or {}
        components = int(inventory_summary.get("software") or 0)
    elif doc is None:
        return {"configured": False, "error": problem}
    else:
        if not isinstance(doc, dict):
            return {"configured": False, "error": "SBOM report is not an object"}
        raw = [item for item in (doc.get("findings") or [])
               if isinstance(item, dict)]
        components = int(doc.get("components") or 0)
    limit = _limit(limit)
    findings = [_normalize_exposure(item, source) for item in raw]
    selected = list(findings)
    if severity:
        selected = [item for item in selected
                    if item.get("severity") == severity]
    if kev_filter is not None:
        selected = [item for item in selected
                    if bool(item.get("kev")) is kev_filter]
    selected.sort(key=lambda item: (-float(item.get("priority") or 0),
                                    str(item.get("id") or "")))
    keys = ("id", "severity", "score", "priority", "kev", "epss",
            "ransomware", "cve", "software", "version", "fixed_version",
            "title", "detail", "remediation", "techniques")
    return {
        "configured": True, "source": source,
        "integrity_valid": _seal_valid(doc),
        "generated_at": doc.get("generated_at"),
        "components": components, "finding_count": len(findings),
        "matched_count": len(selected),
        "severity": _counter(item.get("severity") for item in findings),
        "kev_hits": sum(1 for item in findings if item.get("kev")),
        "top_priority": round(max((float(item.get("priority") or 0)
                                   for item in findings), default=0), 1),
        "findings": [{key: item.get(key) for key in keys
                      if item.get(key) is not None}
                     for item in selected[:limit]],
    }


def plasma_itdr(severity: str = "", finding_type: str = "", user: str = "",
                limit: int = 10) -> dict:
    if severity and severity not in SEVERITIES:
        return {"error": f"invalid severity: {severity}"}
    if finding_type and finding_type not in ITDR_TYPES:
        return {"error": f"invalid finding_type: {finding_type}"}
    doc, problem = _artifact("itdr/report.json")
    if doc is None:
        if problem == "missing":
            return _missing(
                "no saved ITDR report; run plasma enterprise itdr --action "
                "scan --apply")
        return {"configured": False, "error": problem}
    if not isinstance(doc, dict):
        return {"configured": False, "error": "ITDR report is not an object"}
    limit = _limit(limit)
    findings = [item for item in (doc.get("findings") or [])
                if isinstance(item, dict)]
    selected = list(findings)
    if severity:
        selected = [item for item in selected
                    if item.get("severity") == severity]
    if finding_type:
        selected = [item for item in selected
                    if item.get("type") == finding_type]
    needle = str(user or "").strip().lower()
    if needle:
        def matches(item):
            evidence = json.dumps(item.get("evidence") or {},
                                  sort_keys=True, default=str).lower()
            return needle in (
                str(item.get("detail") or "") + " " +
                str(item.get("title") or "") + " " + evidence).lower()
        selected = [item for item in selected if matches(item)]
    plans = [item for item in (doc.get("response_plans") or [])
             if isinstance(item, dict)]
    plan_count = len(plans)
    if severity or finding_type or needle:
        ids = {item.get("id") for item in selected}
        plans = [item for item in plans if item.get("finding") in ids or
                 (needle and needle in str(item.get("principal") or "").lower())]
    graph = doc.get("graph") if isinstance(doc.get("graph"), dict) else {}
    nodes = graph.get("node_count")
    edges = graph.get("edge_count")
    if nodes is None and isinstance(graph.get("nodes"), list):
        nodes = len(graph["nodes"])
    if edges is None and isinstance(graph.get("edges"), list):
        edges = len(graph["edges"])
    return {
        "configured": True, "integrity_valid": _seal_valid(doc),
        "generated_at": doc.get("generated_at"),
        "schema": doc.get("schema"),
        "finding_count": len(findings), "matched_count": len(selected),
        "severity": doc.get("severity") or {},
        "matched_severity": _counter(item.get("severity")
                                     for item in selected),
        "by_type": _counter(item.get("type") for item in selected),
        "privileged_paths": doc.get("privileged_paths", 0),
        "response_plan_count": plan_count,
        "graph": {"nodes": nodes, "edges": edges},
        "findings": [_finding_digest(item) for item in selected[:limit]],
        "response_plans": plans[:limit],
    }


def _read_fleet_jobs() -> list[dict]:
    directory = root_path() / "jobs"
    jobs = []
    if not directory.is_dir():
        return jobs
    paths = sorted(directory.glob("*.json"))[:1000]
    for path in paths:
        try:
            doc = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        if isinstance(doc, dict) and doc.get("id"):
            jobs.append(doc)
    jobs.sort(key=lambda item: (str(item.get("updated_at") or
                                    item.get("created_at") or ""),
                                str(item.get("id") or "")), reverse=True)
    return jobs


def _fleet_job_digest(job: dict) -> dict:
    command = job.get("command")
    if isinstance(command, list):
        command = " ".join(str(item) for item in command[:20])
    elif command is not None:
        command = str(command)
    targets = job.get("targets")
    if isinstance(targets, list):
        targets = [str(item) for item in targets[:20]]
    tags = job.get("tags")
    if isinstance(tags, list):
        tags = [str(item) for item in tags[:10]]
    out = {
        "id": job.get("id"), "status": job.get("status"),
        "command": command, "targets": targets, "tags": tags,
        "attempts": job.get("attempts"),
        "max_attempts": job.get("max_attempts"),
        "created_at": job.get("created_at"),
        "updated_at": job.get("updated_at"),
        "next_run_at": job.get("next_run_at"),
        "lease_owner": job.get("lease_owner"),
        "lease_expires_at": job.get("lease_expires_at"),
        "last_error": job.get("last_error"),
    }
    return {key: value for key, value in out.items() if value is not None}


def _ha_snapshot_from_db(db) -> dict | None:
    import sqlite3

    try:
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5.0)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT status, COUNT(*) AS count FROM jobs GROUP BY status"
        ).fetchall()
        jobs = conn.execute(
            "SELECT id,status,attempts,max_attempts,lease_owner,"
            "lease_expires_at,next_run_at,updated_at FROM jobs "
            "ORDER BY updated_at DESC, id DESC LIMIT 50").fetchall()
        leases = conn.execute(
            "SELECT name,owner,expires_at,updated_at FROM leases "
            "ORDER BY updated_at DESC, name ASC LIMIT 20").fetchall()
        lease_count = conn.execute(
            "SELECT COUNT(*) AS count FROM leases").fetchone()["count"]
        conn.close()
    except (sqlite3.Error, OSError):
        return None
    by_status = {row["status"]: int(row["count"]) for row in rows}
    return {"schema": "plasma.ha.status/1", "updated_at": None,
            "total": sum(by_status.values()), "by_status": by_status,
            "jobs": [dict(row) for row in jobs],
            "lease_count": int(lease_count),
            "leases": [dict(row) for row in leases],
            "source": "sqlite-ro"}


def plasma_queue(status: str = "", limit: int = 10) -> dict:
    if status and status not in QUEUE_STATUSES:
        return {"error": f"invalid status: {status}"}
    limit = _limit(limit)
    root = root_path()
    jobs = _read_fleet_jobs()
    fleet_counts = dict(Counter(str(item.get("status") or "unknown")
                                for item in jobs).most_common())
    fleet_selected = [item for item in jobs
                      if not status or item.get("status") == status]
    ha_doc, ha_problem = _artifact("state/ha-status.json")
    ha_source = "snapshot"
    if ha_doc is None and ha_problem == "missing":
        db = root / "state" / "ha.db"
        if db.is_file():
            ha_doc = _ha_snapshot_from_db(db)
            ha_source = "sqlite-ro" if ha_doc else "snapshot"
    elif ha_doc is not None and not isinstance(ha_doc, dict):
        ha_problem = "HA snapshot is not an object"
        ha_doc = None
    ha_jobs = [item for item in (ha_doc or {}).get("jobs") or []
               if isinstance(item, dict)]
    ha_counts = (ha_doc or {}).get("by_status")
    if not isinstance(ha_counts, dict):
        ha_counts = dict(Counter(str(item.get("status") or "unknown")
                                 for item in ha_jobs).most_common())
    ha_selected = [item for item in ha_jobs
                   if not status or item.get("status") == status]
    leases = [item for item in (ha_doc or {}).get("leases") or []
              if isinstance(item, dict)]
    combined = dict(Counter(fleet_counts) + Counter(
        {str(key): int(value) for key, value in ha_counts.items()}))
    configured = ((root / "jobs").is_dir() or ha_doc is not None or
                  (root / "state" / "ha.db").is_file())
    result = {
        "configured": configured, "status_filter": status or "all",
        "total": len(jobs) + int((ha_doc or {}).get("total") or 0),
        "by_status": combined,
        "fleetjobs": {
            "configured": (root / "jobs").is_dir(), "total": len(jobs),
            "by_status": fleet_counts, "matched": len(fleet_selected),
            "jobs": [_fleet_job_digest(item)
                     for item in fleet_selected[:limit]],
        },
        "ha": {
            "available": ha_doc is not None, "source": ha_source,
            "updated_at": (ha_doc or {}).get("updated_at"),
            "total": int((ha_doc or {}).get("total") or 0),
            "by_status": ha_counts, "matched": len(ha_selected),
            "jobs": ha_selected[:limit],
            "lease_count": int((ha_doc or {}).get("lease_count") or
                               len(leases)),
            "leases": leases[:limit],
        },
    }
    if ha_problem not in (None, "missing") and ha_doc is None:
        result["ha"]["error"] = ha_problem
    if not configured:
        result["note"] = ("no fleet jobs or HA queue state; run a fleetjob or "
                          "plasma enterprise ha --action init")
    return result


def _playbook_digest(run: dict) -> dict:
    steps = run.get("steps") if isinstance(run.get("steps"), list) else []
    notifications = run.get("notifications") if isinstance(
        run.get("notifications"), list) else []
    out = {
        "id": run.get("id"), "playbook": run.get("playbook"),
        "mode": run.get("mode"), "status": run.get("status"),
        "started_at": run.get("started_at"),
        "finished_at": run.get("finished_at"),
        "paused_at": run.get("paused_at"),
        "failed_at": run.get("failed_at"),
        "step_count": len(steps),
        "step_errors": sum(1 for item in steps if isinstance(item, dict) and
                           item.get("status") == "error"),
        "notification_count": len(notifications),
        "error": run.get("error"),
    }
    return {key: value for key, value in out.items() if value is not None}


def plasma_playbooks(status: str = "", limit: int = 10) -> dict:
    if status and status not in PLAYBOOK_STATUSES:
        return {"error": f"invalid status: {status}"}
    limit = _limit(limit)
    doc, problem = _artifact("playflow/runs.json")
    if doc is None:
        if problem == "missing":
            return _missing(
                "no playbook runs recorded; built-ins: exposure-patch, "
                "phishing-triage", builtins=["exposure-patch",
                                              "phishing-triage"],
                total=0, by_status={}, awaiting_approval=[], runs=[])
        return {"configured": False, "error": problem}
    if not isinstance(doc, dict):
        return {"configured": False,
                "error": "playflow runs file is not an object"}
    runs = [item for item in (doc.get("runs") or [])
            if isinstance(item, dict)]
    summaries = [_playbook_digest(item) for item in runs]
    counts = dict(Counter(str(item.get("status") or "unknown")
                          for item in summaries).most_common())
    awaiting = [item for item in reversed(summaries)
                if item.get("status") == "awaiting_approval"]
    selected = [item for item in summaries
                if not status or item.get("status") == status]
    recent = list(reversed(selected))[:limit]
    return {
        "configured": True, "total": len(summaries), "by_status": counts,
        "awaiting_count": len(awaiting),
        "awaiting_approval": awaiting[:limit],
        "matched_count": len(selected), "runs": recent,
        "builtins": ["exposure-patch", "phishing-triage"],
    }


def plasma_supply() -> dict:
    att_doc, att_problem = _artifact("supply/attestation.json")
    bom_doc, bom_problem = _artifact("supply/sbom.json")
    attestation = {"present": False}
    sbom = {"present": False}
    if att_doc is not None:
        if not isinstance(att_doc, dict):
            att_problem = "attestation is not an object"
        else:
            stmt = att_doc.get("attestation") if isinstance(
                att_doc.get("attestation"), dict) else att_doc
            integrity = _seal_valid(stmt)
            if integrity is None and stmt is not att_doc:
                integrity = _seal_valid(att_doc)
            subjects = [item for item in (stmt.get("subject") or [])
                        if isinstance(item, dict)]
            predicate = stmt.get("predicate") if isinstance(
                stmt.get("predicate"), dict) else {}
            run_details = predicate.get("runDetails") if isinstance(
                predicate.get("runDetails"), dict) else {}
            builder = run_details.get("builder") if isinstance(
                run_details.get("builder"), dict) else {}
            metadata = run_details.get("metadata") if isinstance(
                run_details.get("metadata"), dict) else {}
            attestation = {
                "present": True, "integrity_valid": integrity,
                "signed": bool(stmt.get("signature") or
                               att_doc.get("signature")),
                "statement_type": stmt.get("_type"),
                "predicate_type": stmt.get("predicateType"),
                "subject_count": len(subjects),
                "subjects": [
                    {"name": item.get("name"),
                     "sha256": (item.get("digest") or {}).get("sha256")
                     if isinstance(item.get("digest"), dict) else None}
                    for item in subjects[:10]
                ],
                "builder": builder.get("id"),
                "invocation_id": metadata.get("invocationId"),
                "finished_on": metadata.get("finishedOn"),
            }
    if att_problem not in (None, "missing") and not attestation["present"]:
        attestation["error"] = att_problem
    if bom_doc is not None:
        if not isinstance(bom_doc, dict):
            bom_problem = "SBOM is not an object"
        else:
            source = bom_doc.get("sbom") if isinstance(
                bom_doc.get("sbom"), dict) else bom_doc
            components = [item for item in (source.get("components") or [])
                          if isinstance(item, dict)]
            metadata = source.get("metadata") if isinstance(
                source.get("metadata"), dict) else {}
            component = metadata.get("component") if isinstance(
                metadata.get("component"), dict) else {}
            sbom = {
                "present": True, "bom_format": source.get("bomFormat"),
                "spec_version": source.get("specVersion"),
                "name": component.get("name"),
                "version": component.get("version"),
                "component_count": len(components),
                "components": [
                    {"name": item.get("name"),
                     "version": item.get("version"),
                     "publisher": item.get("publisher")}
                    for item in components[:10]
                ],
            }
    if bom_problem not in (None, "missing") and not sbom["present"]:
        sbom["error"] = bom_problem
    configured = attestation["present"] or sbom["present"]
    result = {
        "configured": configured, "attestation": attestation, "sbom": sbom,
    }
    if not configured:
        result["note"] = (
            "no supply-chain artifacts; run plasma enterprise supply --action "
            "attest ... --apply or --action sbom ... --apply")
    return result


def _tenant_usage(root: Path, tenant_id: str) -> tuple[int, int]:
    scope = root / "tenants" / str(tenant_id)
    if not scope.is_dir():
        return 0, 0
    files = []
    try:
        for path in sorted(scope.rglob("*")):
            if path.is_file():
                files.append(path)
                if len(files) >= 2000:
                    break
    except OSError:
        pass
    total = 0
    events = 0
    for path in files:
        try:
            total += path.stat().st_size
        except OSError:
            continue
        if path.name.lower() in ("events.jsonl", "ledger.jsonl"):
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    for _line in fh:
                        events += 1
            except OSError:
                continue
    return total, events


def plasma_tenants(status: str = "", limit: int = 25) -> dict:
    if status and status not in ("active", "suspended"):
        return {"error": f"invalid status: {status}"}
    limit = _limit(limit, 25)
    doc, problem = _artifact("tenants/registry.json")
    if doc is None:
        if problem == "missing":
            return _missing(
                "no tenant registry; run plasma enterprise tenant --action "
                "create --name TENANT", tenants=[], total=0, by_status={},
                over_quota_count=0)
        return {"configured": False, "error": problem}
    if not isinstance(doc, dict) or not isinstance(doc.get("tenants"), dict):
        return {"configured": False,
                "error": "tenant registry has no tenants object"}
    root = root_path()
    items = []
    for key in sorted(doc["tenants"]):
        tenant = doc["tenants"][key]
        if not isinstance(tenant, dict):
            continue
        quota = tenant.get("quota") if isinstance(
            tenant.get("quota"), dict) else {}
        max_bytes = int(quota.get("max_bytes") or 0)
        max_events = int(quota.get("max_events") or 0)
        tokens = tenant.get("tokens") if isinstance(
            tenant.get("tokens"), list) else []
        tenant_id = str(tenant.get("id") or key)
        bytes_used, events_used = _tenant_usage(root, tenant_id)
        items.append({
            "id": tenant_id, "name": tenant.get("name"),
            "plan": tenant.get("plan"), "status": tenant.get("status"),
            "created_at": tenant.get("created_at"),
            "quota": {"max_bytes": max_bytes, "max_events": max_events},
            "token_count": len(tokens), "bytes": bytes_used,
            "events": events_used,
            "over_quota": (bytes_used > max_bytes if max_bytes else False) or
                          (events_used > max_events if max_events else False),
        })
    counts = dict(Counter(str(item.get("status") or "unknown")
                          for item in items).most_common())
    selected = [item for item in items
                if not status or item.get("status") == status]
    return {
        "configured": True, "total": len(items), "by_status": counts,
        "over_quota_count": sum(1 for item in items
                                if item.get("over_quota")),
        "matched_count": len(selected), "tenants": selected[:limit],
    }


def _enterprise_modules(root: Path) -> dict:
    modules = {}

    def sealed(rel, fields_fn):
        exists = (root / rel).is_file()
        doc, problem = _artifact(rel)
        detail = {"configured": exists}
        if isinstance(doc, dict):
            detail.update(fields_fn(doc))
            detail["integrity_valid"] = _seal_valid(doc)
        elif problem not in (None, "missing"):
            detail["error"] = problem
        return detail

    modules["assess"] = sealed("assess/report.json", lambda doc: {
        "risk_score": doc.get("risk_score"), "grade": doc.get("grade"),
        "finding_count": len(doc.get("findings") or []),
        "host": doc.get("host"),
    })
    modules["itdr"] = sealed("itdr/report.json", lambda doc: {
        "finding_count": doc.get("finding_count",
                                 len(doc.get("findings") or [])),
        "privileged_paths": doc.get("privileged_paths", 0),
    })
    modules["sbom"] = sealed("sbom/report.json", lambda doc: {
        "count": doc.get("count", len(doc.get("findings") or [])),
        "kev_hits": doc.get("kev_hits", 0),
        "top_priority": doc.get("top_priority"),
    })

    rbac_path = root / "rbac.json"
    detail = {"configured": rbac_path.is_file()}
    rdoc, rproblem = _artifact("rbac.json")
    if isinstance(rdoc, dict):
        users = rdoc.get("users") if isinstance(rdoc.get("users"), dict) else {}
        detail.update({
            "users": len(users),
            "disabled": sum(1 for item in users.values()
                            if isinstance(item, dict) and item.get("disabled")),
            "sso_enabled": bool((rdoc.get("sso") or {}).get("enabled"))
            if isinstance(rdoc.get("sso"), dict) else False,
            "break_glass": bool((rdoc.get("break_glass") or {}).get("enabled"))
            if isinstance(rdoc.get("break_glass"), dict) else False,
        })
    elif rproblem not in (None, "missing"):
        detail["error"] = rproblem
    modules["rbac"] = detail

    active = root / "policies" / "active.json"
    detail = {"configured": active.is_file()}
    pdoc, pproblem = _artifact("policies/active.json")
    if isinstance(pdoc, dict):
        detail["keys"] = len(pdoc)
        history = root / "policies" / "history"
        if history.is_dir():
            detail["history"] = len(list(history.glob("active-*.json"))[:100])
    elif pproblem not in (None, "missing"):
        detail["error"] = pproblem
    modules["policy"] = detail

    cpath = root / "connectors.json"
    detail = {"configured": cpath.is_file()}
    cdoc, cproblem = _artifact("connectors.json")
    if isinstance(cdoc, dict):
        connectors = cdoc.get("connectors") if isinstance(
            cdoc.get("connectors"), list) else []
        detail["count"] = len(connectors)
    elif cproblem not in (None, "missing"):
        detail["error"] = cproblem
    modules["connectors"] = detail

    jobs_dir = root / "jobs"
    jobs = _read_fleet_jobs()
    modules["fleetjobs"] = {
        "configured": jobs_dir.is_dir(), "total": len(jobs),
        "by_status": dict(Counter(str(item.get("status") or "unknown")
                                  for item in jobs).most_common()),
    }

    ipath = root / "intel" / "indicators.json"
    detail = {"configured": ipath.is_file()}
    idoc, iproblem = _artifact("intel/indicators.json")
    if isinstance(idoc, dict):
        indicators = idoc.get("indicators") if isinstance(
            idoc.get("indicators"), list) else []
        detail.update({"count": len(indicators),
                       "signed": bool(idoc.get("signature"))})
    elif iproblem not in (None, "missing"):
        detail["error"] = iproblem
    modules["intel"] = detail

    worm = root / "worm"
    detail = {"configured": worm.is_dir()}
    chain = worm / "chain.jsonl"
    rows = 0
    if chain.is_file():
        try:
            with open(chain, "r", encoding="utf-8", errors="replace") as fh:
                for index, _line in enumerate(fh):
                    rows = index + 1
                    if rows >= 5000:
                        break
        except OSError:
            pass
    holds = 0
    hold_doc, _ = _artifact("worm/legalhold.json")
    if isinstance(hold_doc, dict) and isinstance(hold_doc.get("holds"), list):
        holds = len(hold_doc["holds"])
    detail.update({"chain_rows": rows, "legal_holds": holds})
    modules["compliance"] = detail

    kpath = root / "k8s-policy.json"
    detail = {"configured": kpath.is_file()}
    kdoc, kproblem = _artifact("k8s-policy.json")
    if isinstance(kdoc, dict):
        detail["enforce"] = bool(kdoc.get("enforce", True))
    elif kproblem not in (None, "missing"):
        detail["error"] = kproblem
    modules["k8s"] = detail

    key_env = bool(os.environ.get("PLASMA_STATE_KEY") or
                   os.environ.get("PLASMA_STATE_KEY_FILE"))
    modules["crypto"] = {
        "configured": key_env, "algorithm": "AES-256-GCM",
        "fips_mode": os.environ.get("PLASMA_FIPS_MODE", "").lower()
        in ("1", "true", "yes"),
    }

    snap_path = root / "state" / "ha-status.json"
    ha_doc, ha_problem = _artifact("state/ha-status.json")
    ha_detail = {
        "configured": snap_path.is_file() or
        (root / "state" / "ha.db").is_file(),
        "snapshot_present": isinstance(ha_doc, dict),
    }
    if isinstance(ha_doc, dict):
        ha_detail.update({"total": int(ha_doc.get("total") or 0),
                          "by_status": ha_doc.get("by_status") or {}})
    elif ha_problem not in (None, "missing"):
        ha_detail["error"] = ha_problem
    modules["ha"] = ha_detail

    runs_path = root / "playflow" / "runs.json"
    detail = {"configured": runs_path.is_file()}
    pdoc, pproblem = _artifact("playflow/runs.json")
    if isinstance(pdoc, dict):
        runs = [item for item in (pdoc.get("runs") or [])
                if isinstance(item, dict)]
        detail.update({
            "runs": len(runs),
            "awaiting_approval": sum(
                1 for item in runs
                if item.get("status") == "awaiting_approval"),
        })
    elif pproblem not in (None, "missing"):
        detail["error"] = pproblem
    modules["playflow"] = detail

    modules["ecosystem"] = sealed("ecosystem/catalog.json", lambda doc: {
        "packages": len(doc.get("packages") or []),
        "signed": bool(doc.get("signature")),
    })

    tpath = root / "tenants" / "registry.json"
    detail = {"configured": tpath.is_file()}
    tdoc, tproblem = _artifact("tenants/registry.json")
    if isinstance(tdoc, dict) and isinstance(tdoc.get("tenants"), dict):
        tenants = tdoc["tenants"]
        detail.update({
            "count": len(tenants),
            "by_status": dict(Counter(
                str(item.get("status") or "unknown")
                for item in tenants.values() if isinstance(item, dict)
            ).most_common()),
        })
    elif tproblem not in (None, "missing"):
        detail["error"] = tproblem
    modules["tenants"] = detail

    att_exists = (root / "supply" / "attestation.json").is_file()
    bom_exists = (root / "supply" / "sbom.json").is_file()
    detail = {"configured": att_exists or bom_exists,
              "attestation": att_exists, "sbom": bom_exists}
    if att_exists:
        sdoc = _artifact("supply/attestation.json")[0]
        if isinstance(sdoc, dict):
            stmt = sdoc.get("attestation") if isinstance(
                sdoc.get("attestation"), dict) else sdoc
            detail["subject_count"] = len(stmt.get("subject") or [])
            detail["signed"] = bool(stmt.get("signature") or
                                    sdoc.get("signature"))
    modules["supply"] = detail
    return modules


def plasma_enterprise(module: str = "") -> dict:
    if module and module not in ENTERPRISE_MODULES:
        return {"error": f"invalid module: {module}"}
    root = root_path()
    all_modules = _enterprise_modules(root)
    selected = ({module: all_modules[module]} if module else all_modules)
    configured_count = sum(1 for item in all_modules.values()
                           if item.get("configured"))
    result = {
        "configured": (bool(selected[module].get("configured"))
                       if module else configured_count > 0),
        "module": module or "all", "root": str(root),
        "module_count": configured_count, "modules": selected,
    }
    if not result["configured"]:
        result["note"] = ("no enterprise state found under root; configure a "
                          "module or run plasma enterprise status --root ROOT")
    return result


PROBES = {
    "plasma_overview": plasma_overview,
    "plasma_recent": plasma_recent,
    "plasma_alerts": plasma_alerts,
    "plasma_processes": plasma_processes,
    "plasma_network": plasma_network,
    "plasma_dns": plasma_dns,
    "plasma_persistence": plasma_persistence,
    "plasma_search": plasma_search,
    "plasma_graph_overview": plasma_graph_overview,
    "plasma_graph_neighbors": plasma_graph_neighbors,
    "plasma_assessment": plasma_assessment,
    "plasma_exposure": plasma_exposure,
    "plasma_itdr": plasma_itdr,
    "plasma_queue": plasma_queue,
    "plasma_playbooks": plasma_playbooks,
    "plasma_supply": plasma_supply,
    "plasma_tenants": plasma_tenants,
    "plasma_enterprise": plasma_enterprise,
}


def run_tool(name: str, args: dict | None = None) -> dict:
    fn = PROBES.get(name)
    if fn is None:
        return {"error": f"unknown probe: {name}"}
    args = args or {}
    try:
        return fn(**args)
    except TypeError as exc:
        return {"error": f"bad arguments for {name}: {exc}"[:300]}
    except Exception as exc:  # noqa: BLE001 - errors are data
        return {"error": f"{type(exc).__name__}: {exc}"[:300]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Execute one Plasma probe.")
    ap.add_argument("--tool")
    ap.add_argument("--args", default="{}")
    ap.add_argument("--events")
    ap.add_argument("--root")
    ap.add_argument("--coverage", action="store_true")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args(argv)
    if a.events:
        os.environ[EVENTS_ENV] = a.events
    if a.root:
        os.environ[ROOT_ENV] = a.root
    if a.list:
        print(json.dumps({"probes": sorted(PROBES)}, indent=2))
        return 0
    if a.coverage:
        print(json.dumps(coverage(), indent=2))
        return 0
    if not a.tool:
        ap.error("--tool is required (or --coverage / --list)")
    try:
        args = json.loads(a.args)
    except json.JSONDecodeError as exc:
        print(json.dumps({"error": f"bad --args JSON: {exc}"}))
        return 2
    print(json.dumps(run_tool(a.tool, args), indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
