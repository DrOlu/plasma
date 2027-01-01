"""Security baselines (CIS/STIG-style), patch exposure and backup checks.

This module assesses facts supplied by a collector or already present in
Plasma config.  A control with no observed fact is reported ``unknown`` —
never silently marked passed.  The goal is a compact, auditable posture
record, not a false claim of certification.
"""

from __future__ import annotations

import time

from . import agentstate

CHECKLIST = [
    {"id": "OS-01", "name": "Credential Guard / LSA protection",
     "fact": "credential_guard", "cis": "5.3", "stig": "WN11-CC-000080"},
    {"id": "OS-02", "name": "Attack Surface Reduction rules",
     "fact": "asr_rules", "cis": "18.1", "stig": "WN11-EP-000310"},
    {"id": "OS-03", "name": "Application allowlisting (WDAC/AppLocker)",
     "fact": "app_allowlist", "cis": "2.3", "stig": "WN11-AC-000020"},
    {"id": "OS-04", "name": "Host firewall enabled",
     "fact": "firewall", "cis": "9.1", "stig": "WN11-FW-000001"},
    {"id": "OS-05", "name": "Disk encryption",
     "fact": "disk_encryption", "cis": "3.1", "stig": "WN11-00-000070"},
    {"id": "OS-06", "name": "Backup / shadow copy available",
     "fact": "backup_shadow_copy", "cis": "11.1", "stig": "WN11-00-000015"},
    {"id": "OS-07", "name": "Audit policy and PowerShell script block logging",
     "fact": "audit_logging", "cis": "17.1", "stig": "WN11-CC-000327"},
    {"id": "OS-08", "name": "Removable storage policy",
     "fact": "usb_control", "cis": "18.5", "stig": "WN11-CC-000145"},
]


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _load_facts(root, facts) -> dict:
    if isinstance(facts, dict):
        return facts
    candidate = agentstate.read_json(agentstate.base(root) / "baseline-facts.json",
                                     None)
    return candidate if isinstance(candidate, dict) else {}


def _judge(value) -> str:
    if value is None:
        return "unknown"
    if value is True or str(value).lower() in ("true", "1", "enabled", "pass",
                                               "passed", "ok", "yes"):
        return "pass"
    if str(value).lower() in ("partial", "audit", "mixed"):
        return "partial"
    return "fail"


def assess(root, framework: str = "CIS", facts=None) -> dict:
    framework = str(framework).upper()
    if framework not in ("CIS", "STIG"):
        return {"ok": False, "error": "framework must be CIS or STIG"}
    data = _load_facts(root, facts)
    controls = []
    for check in CHECKLIST:
        status = _judge(data.get(check["fact"]))
        controls.append({
            "id": check["id"], "name": check["name"],
            "control": check.get(framework.lower()),
            "status": status, "observed": data.get(check["fact"]),
        })
    summary = {"pass": 0, "partial": 0, "fail": 0, "unknown": 0}
    for item in controls:
        summary[item["status"]] += 1
    return {"ok": True, "generated_at": _now(), "framework": framework,
            "controls": controls, "summary": summary,
            "note": "unknown means no fact supplied; not a certification"}


def patch_exposure(patches: list[dict], vulnerabilities: list[dict]) -> dict:
    """Compare installed patch IDs with a vulnerability feed (simple match)."""
    installed = {str(item.get("id") or item.get("kb") or item.get("cve") or
                     item).upper()
                 for item in patches or [] if str(item).strip()}
    exposed = []
    for vuln in vulnerabilities or []:
        if not isinstance(vuln, dict):
            continue
        cve = str(vuln.get("cve") or vuln.get("id") or "").upper()
        raw_fixes = vuln.get("fixed_by") or vuln.get("kb") or []
        if isinstance(raw_fixes, str):
            raw_fixes = [raw_fixes]
        fixes = [str(x).upper() for x in raw_fixes if str(x).strip()]
        if not fixes:
            fixes = [str(vuln.get("patch") or "").upper()] if vuln.get(
                "patch") else []
        if not cve:
            continue
        covered = any(fix and fix in installed for fix in fixes) if fixes \
            else False
        if not covered:
            exposed.append({
                "cve": cve, "severity": str(vuln.get("severity") or
                                             "unknown").lower(),
                "title": str(vuln.get("title") or "")[:200],
                "fixed_by": fixes,
                "exposed": True,
            })
    exposed.sort(key=lambda item: (
        {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(
            item["severity"], 4), item["cve"]))
    return {"ok": True, "installed_patches": len(installed),
            "vulnerabilities": len(vulnerabilities or []),
            "exposed": exposed, "exposed_count": len(exposed),
            "critical": sum(1 for item in exposed
                            if item["severity"] == "critical"),
            "high": sum(1 for item in exposed if item["severity"] == "high")}


def backup_check(root, facts=None) -> dict:
    data = _load_facts(root, facts)
    shadow = data.get("backup_shadow_copy")
    last_backup = data.get("last_backup_at")
    encrypted_backup = data.get("backup_encrypted")
    return {"ok": _judge(shadow) == "pass",
            "shadow_copy": _judge(shadow),
            "last_backup_at": last_backup,
            "backup_encrypted": encrypted_backup,
            "recommendation": ("verify shadow copies and test restore" if
                               _judge(shadow) != "pass" else "ok")}
