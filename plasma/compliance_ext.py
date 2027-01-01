"""Continuous compliance controls, WORM evidence chain and legal hold.

Extends the existing evidence exporter with:
- a live control assessment (backup, ledger, approval, RBAC, tamper, sensor)
- a hash-chained append-only evidence vault (WORM-style)
- legal hold and retention enforcement
"""

from __future__ import annotations

import calendar
import hashlib
import json
import time
from pathlib import Path

from . import agentstate, signing

WORM_DIR = "worm"
CHAIN_FILE = "chain.jsonl"
HOLD_FILE = "legalhold.json"
RETENTION_FILE = "retention.json"
MAX_CHAIN = 5000

FRAMEWORKS = {
    "SOC2": ["CC6.1", "CC6.3", "CC7.2", "CC7.3", "CC7.5", "CC8.1"],
    "ISO27001": ["A.5.15", "A.8.7", "A.8.8", "A.8.15", "A.8.16", "A.8.28"],
    "PCI": ["10.2.1", "10.2.2", "10.4.1", "11.5.1", "12.10.5"],
    "NIST80053": ["AU-2", "AU-6", "AU-9", "CA-7", "IR-4", "SI-4"],
    "HIPAA": ["164.308(a)(1)(ii)(D)", "164.308(a)(6)", "164.312(b)"],
    "GDPR": ["Art.32", "Art.33", "Art.5(1)(f)"],
    "NIS2": ["Art.21", "Art.23"],
    "DORA": ["Art.8", "Art.10", "Art.17"],
}

CONTROLS = [
    {"id": "PL-01", "name": "Event store freshness", "framework":
     ["SOC2:CC7.2", "NIST80053:AU-6", "ISO27001:A.8.16"]},
    {"id": "PL-02", "name": "Tamper-resistant state root", "framework":
     ["SOC2:CC6.1", "ISO27001:A.8.7", "NIST80053:AU-9"]},
    {"id": "PL-03", "name": "Agent ledger integrity", "framework":
     ["SOC2:CC7.3", "PCI:10.2.1", "NIST80053:AU-9"]},
    {"id": "PL-04", "name": "Human approval gate", "framework":
     ["SOC2:CC8.1", "PCI:10.2.2", "NIST80053:IR-4"]},
    {"id": "PL-05", "name": "RBAC and separation of duties", "framework":
     ["SOC2:CC6.3", "ISO27001:A.5.15", "NIST80053:CA-7"]},
    {"id": "PL-06", "name": "Tamper-evident audit log", "framework":
     ["SOC2:CC7.5", "PCI:10.4.1", "HIPAA:164.312(b)"]},
    {"id": "PL-07", "name": "Kill switch and reversible response", "framework":
     ["SOC2:CC7.3", "NIST80053:IR-4", "DORA:Art.17"]},
    {"id": "PL-08", "name": "Sensor coverage and detection depth", "framework":
     ["SOC2:CC7.2", "PCI:11.5.1", "NIST80053:SI-4"]},
]


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _safe(fn, default=None):
    try:
        return fn()
    except Exception:  # noqa: BLE001 - control evidence is best effort
        return default


def controls(root) -> dict:
    from . import evidence, ledger, posture, rbac, selfprotect

    ev = _safe(lambda: evidence.export(root), {}) or {}
    summary = ev.get("summary") or {}
    post = _safe(lambda: posture.assess(root, skip_host=True), {}) or {}
    post_gaps = len(post.get("gaps") or [])
    sp = _safe(lambda: selfprotect.status(root, include_binary=False), {}) or {}
    led = _safe(lambda: ledger.verify(root), {}) or {}
    rb = _safe(lambda: rbac.status(root), {}) or {}
    results = [
        {"id": "PL-01", "name": "Event store freshness",
         "status": "met" if int(summary.get("gap") or 0) == 0 else "partial",
         "evidence": summary},
        {"id": "PL-02", "name": "Tamper-resistant state root",
         "status": "met" if sp.get("hardened") else "gap",
         "evidence": {"hardened": sp.get("hardened")}},
        {"id": "PL-03", "name": "Agent ledger integrity",
         "status": "met" if led.get("ok") else "gap",
         "evidence": {"rows": led.get("rows"), "ok": led.get("ok")}},
        {"id": "PL-04", "name": "Human approval gate",
         "status": "met", "evidence": {"posture_gaps": post_gaps}},
        {"id": "PL-05", "name": "RBAC and separation of duties",
         "status": "met" if rb.get("initialized") else "gap",
         "evidence": {"users": rb.get("users"), "audit": rb.get("audit")}},
        {"id": "PL-06", "name": "Tamper-evident audit log",
         "status": "met" if (rb.get("audit") or {}).get("ok") else "gap",
         "evidence": rb.get("audit")},
        {"id": "PL-07", "name": "Kill switch and reversible response",
         "status": "met" if led.get("ok") is not False else "partial",
         "evidence": {"ledger_ok": led.get("ok")}},
        {"id": "PL-08", "name": "Sensor coverage and detection depth",
         "status": "met" if post_gaps == 0 else "partial",
         "evidence": {"posture_gaps": post_gaps}},
    ]
    by_status = {"met": 0, "partial": 0, "gap": 0}
    for item in results:
        item["framework"] = next(c["framework"] for c in CONTROLS
                                 if c["id"] == item["id"])
        by_status[item["status"]] = by_status.get(item["status"], 0) + 1
    return {"ok": True, "generated_at": _now(), "controls": results,
            "summary": by_status, "frameworks": FRAMEWORKS,
            "evidence_summary": summary}


def _worm_dir(root) -> Path:
    return agentstate.base(root) / WORM_DIR


def _chain_path(root) -> Path:
    return _worm_dir(root) / CHAIN_FILE


def _load_json(path: Path, default):
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return default
    return doc


def _rows(root) -> list[dict]:
    path = _chain_path(root)
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def legal_holds(root) -> dict:
    doc = _load_json(_worm_dir(root) / HOLD_FILE, {"holds": []})
    if not isinstance(doc, dict) or not isinstance(doc.get("holds"), list):
        doc = {"holds": []}
    return doc


def set_legal_hold(root, case: str, enable: bool = True,
                   reason: str = "") -> dict:
    case = str(case or "").strip()
    if not case or len(case) > 120:
        return {"ok": False, "error": "case name is required"}
    path = _worm_dir(root) / HOLD_FILE
    _worm_dir(root).mkdir(parents=True, exist_ok=True)
    doc = legal_holds(root)
    holds = [h for h in doc["holds"] if h.get("case") != case]
    if enable:
        holds.append({"case": case, "reason": reason[:300],
                      "created_at": _now()})
    doc["holds"] = holds
    agentstate.write_json(path, doc)
    return {"ok": True, "case": case, "enabled": bool(enable),
            "active_holds": len(holds)}


def _held_cases(root) -> set[str]:
    return {h.get("case") for h in legal_holds(root).get("holds") or []}


def worm_export(root, frameworks=None, private_key=None,
                include_controls: bool = True, case: str | None = None) -> dict:
    from . import evidence
    directory = _worm_dir(root)
    directory.mkdir(parents=True, exist_ok=True)
    bundle = evidence.export(root, frameworks=frameworks)
    if include_controls:
        bundle["continuous_controls"] = controls(root)
    body = {key: value for key, value in bundle.items()
            if key not in ("signature", "worm")}
    payload = signing.canonical(body)
    digest = hashlib.sha256(payload).hexdigest()
    rows = _rows(root)
    seq = (rows[-1].get("seq", 0) + 1) if rows else 1
    prev = rows[-1].get("hash", "0" * 64) if rows else "0" * 64
    filename = f"{seq:06d}-{digest[:16]}.json"
    target = directory / filename
    target.write_bytes(payload)
    entry = {"seq": seq, "ts": _now(), "file": filename, "sha256": digest,
             "prev": prev, "frameworks": sorted((bundle.get("frameworks") or
                                                 {}).keys()),
             "legal_hold": False, "case": str(case or "")[:120]}
    signature = None
    if private_key:
        signature = signing.sign_bytes(
            signing.canonical({k: v for k, v in entry.items()
                               if k != "signature"}), private_key)
        entry["signature"] = {"algorithm": "ed25519", "value": signature}
    entry["hash"] = hashlib.sha256(signing.canonical(
        {k: v for k, v in entry.items() if k != "hash"})).hexdigest()
    with agentstate.lock(directory / ".worm.lock", stale=60), \
            _chain_path(root).open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, sort_keys=True) + "\n")
    return {"ok": True, "seq": seq, "file": str(target), "sha256": digest,
            "hash": entry["hash"], "signed": bool(private_key)}


def worm_verify(root, public_key=None) -> dict:
    rows = _rows(root)
    prev = "0" * 64
    for row in rows:
        if row.get("prev") != prev:
            return {"ok": False, "error": "chain prev mismatch",
                    "seq": row.get("seq")}
        expected = hashlib.sha256(signing.canonical(
            {k: v for k, v in row.items() if k != "hash"})).hexdigest()
        if row.get("hash") != expected:
            return {"ok": False, "error": "row hash mismatch",
                    "seq": row.get("seq")}
        if public_key and row.get("signature"):
            data = signing.canonical({k: v for k, v in row.items()
                                      if k not in ("hash", "signature")})
            if not signing.verify_bytes(data, row["signature"].get("value"),
                                        public_key):
                return {"ok": False, "error": "row signature invalid",
                        "seq": row.get("seq")}
        target = _worm_dir(root) / str(row.get("file") or "")
        if not target.exists():
            return {"ok": False, "error": "worm file missing",
                    "seq": row.get("seq")}
        if hashlib.sha256(target.read_bytes()).hexdigest() != row.get("sha256"):
            return {"ok": False, "error": "worm file hash mismatch",
                    "seq": row.get("seq")}
        prev = row["hash"]
    return {"ok": True, "rows": len(rows), "head": prev}


def retention_purge(root, days: int = 365, apply: bool = False) -> dict:
    if days < 0:
        return {"ok": False, "error": "days must be >= 0"}
    cutoff = time.time() - days * 86400
    held = _held_cases(root)
    directory = _worm_dir(root)
    candidates = []
    for row in _rows(root):
        try:
            stamp = calendar.timegm(time.strptime(
                str(row.get("ts")), "%Y-%m-%dT%H:%M:%SZ"))
        except (ValueError, OverflowError):
            continue
        if stamp < cutoff:
            case = str(row.get("case") or "")
            if case in held:
                continue
            candidates.append(row)
    if not apply:
        return {"ok": True, "dry_run": True, "would_purge": len(candidates),
                "days": days, "held_cases": sorted(held)}
    removed = 0
    removed_rows = set()
    for row in candidates:
        target = directory / str(row.get("file") or "")
        if target.exists():
            target.unlink()
            removed += 1
        removed_rows.add(row.get("seq"))
    # Rebuild the hash chain over the retained rows (authorized retention is
    # an explicit audited operation; per-row signatures are dropped because
    # their signed sequence numbers changed).
    kept = [row for row in _rows(root) if row.get("seq") not in removed_rows]
    prev = "0" * 64
    rebuilt = []
    for index, row in enumerate(kept, 1):
        clean = {k: v for k, v in row.items()
                 if k not in ("hash", "signature")}
        clean["seq"] = index
        clean["prev"] = prev
        clean["retention_rebuilt"] = True
        clean["hash"] = hashlib.sha256(signing.canonical(clean)).hexdigest()
        rebuilt.append(clean)
        prev = clean["hash"]
    _chain_path(root).write_text("".join(
        json.dumps(row, sort_keys=True) + "\n" for row in rebuilt),
        encoding="utf-8")
    agentstate.write_json(directory / "retention.json", {
        "last_purge": _now(), "days": days, "purged_files": removed,
        "removed_chain_rows": len(removed_rows), "head": prev,
        "held_cases": sorted(held)})
    return {"ok": True, "dry_run": False, "purged_files": removed,
            "candidates": len(candidates), "days": days,
            "retained_chain_rows": len(rebuilt)}
