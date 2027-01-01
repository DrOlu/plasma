"""Live response and DFIR helpers: quarantine vault, persistence rollback,
device policy and chain-of-custody evidence collection.

All host-changing operations are dry-run by default.  File moves and
evidence copies are cross-platform and testable; Windows-specific removal
commands are rendered as argv and executed only through an injected runner
or an explicit apply on Windows.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import subprocess
import time
from pathlib import Path

from . import agentstate

JOURNAL = "liveresponse-journal.jsonl"
QUARANTINE_DIR = "quarantine"
DEVICE_POLICY = "device-policy.json"
MAX_QUARANTINE_BYTES = 256 * 1024 * 1024
MAX_EVIDENCE_BYTES = 16 * 1024 * 1024
MAX_EVIDENCE_FILES = 200

PROTECTED_MARKERS = (
    "\\windows\\system32", "\\windows\\syswow64", "\\program files\\plasma",
)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _journal(root, entry: dict) -> dict:
    path = agentstate.base(root) / JOURNAL
    path.parent.mkdir(parents=True, exist_ok=True)
    with agentstate.lock(path.parent / ".liveresponse.lock", stale=60):
        rows = []
        if path.exists():
            for line in path.read_text(encoding="utf-8",
                                       errors="replace").splitlines()[-1000:]:
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        entry = {"ts": _now(), "seq": (rows[-1].get("seq", 0) + 1)
                 if rows else 1, **entry}
        rows.append(entry)
        path.write_text("".join(json.dumps(row, sort_keys=True) + "\n"
                                for row in rows[-1000:]), encoding="utf-8")
    return entry


def _protected(path: Path) -> bool:
    text = str(path).replace("/", "\\").lower()
    return any(marker in text for marker in PROTECTED_MARKERS)


def quarantine_list(root) -> dict:
    directory = agentstate.base(root) / QUARANTINE_DIR
    items = []
    if directory.exists():
        for meta in sorted(directory.glob("*/manifest.json")):
            try:
                doc = json.loads(meta.read_text(encoding="utf-8-sig"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(doc, dict):
                items.append({"id": doc.get("id"), "original_path":
                              doc.get("original_path"), "sha256":
                              doc.get("sha256"), "size": doc.get("size"),
                              "reason": doc.get("reason"),
                              "created_at": doc.get("created_at"),
                              "case": doc.get("case")})
    return {"ok": True, "count": len(items), "items": items}


def quarantine(root, file_path, reason: str, apply: bool = False,
               case: str | None = None) -> dict:
    source = Path(str(file_path))
    if not source.exists():
        return {"ok": False, "error": "file not found"}
    if source.is_symlink() or not source.is_file():
        return {"ok": False, "error": "only regular files can be quarantined"}
    if _protected(source):
        return {"ok": False, "error": "protected system path refused"}
    size = source.stat().st_size
    if size > MAX_QUARANTINE_BYTES:
        return {"ok": False, "error": "file exceeds quarantine size limit"}
    digest = _sha256(source)
    plan = {"original_path": str(source.resolve()), "sha256": digest,
            "size": size, "reason": reason[:300], "case": case}
    if not apply:
        return {"ok": True, "dry_run": True, "plan": plan}
    item_id = "q-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + \
        secrets.token_hex(4)
    qdir = agentstate.base(root) / QUARANTINE_DIR / item_id
    qdir.mkdir(parents=True, exist_ok=False)
    target = qdir / source.name
    shutil.copy2(source, target)
    if _sha256(target) != digest:
        target.unlink(missing_ok=True)
        return {"ok": False, "error": "copy hash mismatch; original untouched"}
    manifest = {"id": item_id, **plan, "quarantined_path": str(target),
                "created_at": _now(), "status": "quarantined"}
    agentstate.write_json(qdir / "manifest.json", manifest)
    try:
        source.unlink()
    except OSError as exc:
        target.unlink(missing_ok=True)
        return {"ok": False, "error": f"cannot remove original: {exc}"}
    entry = _journal(root, {"action": "quarantine", "id": item_id,
                            "path": str(source), "sha256": digest,
                            "reason": reason[:300]})
    return {"ok": True, "dry_run": False, "id": item_id,
            "manifest": manifest, "journal": entry}


def restore(root, item_id: str, apply: bool = False) -> dict:
    qdir = agentstate.base(root) / QUARANTINE_DIR / str(item_id)
    manifest_path = qdir / "manifest.json"
    if not manifest_path.exists():
        return {"ok": False, "error": "quarantine item not found"}
    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    original = Path(manifest.get("original_path") or "")
    staged = Path(manifest.get("quarantined_path") or "")
    if not staged.exists():
        return {"ok": False, "error": "quarantined file missing"}
    if original.exists():
        return {"ok": False, "error": "original path already exists"}
    if _sha256(staged) != manifest.get("sha256"):
        return {"ok": False, "error": "stored file hash mismatch"}
    if not apply:
        return {"ok": True, "dry_run": True, "id": item_id,
                "restore_to": str(original)}
    original.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(staged, original)
    if _sha256(original) != manifest.get("sha256"):
        original.unlink(missing_ok=True)
        return {"ok": False, "error": "restore hash mismatch; quarantined kept"}
    staged.unlink()
    manifest["status"] = "restored"
    manifest["restored_at"] = _now()
    agentstate.write_json(manifest_path, manifest)
    entry = _journal(root, {"action": "restore", "id": item_id,
                            "path": str(original)})
    return {"ok": True, "dry_run": False, "restored": str(original),
            "journal": entry}


def _schema_name(value: str) -> str:
    text = str(value or "").strip()
    if not text or len(text) > 200 or any(ch in text for ch in "\r\n;|&`"):
        raise ValueError("invalid target name")
    return text


def persistence_plan(kind: str, target: str) -> dict:
    kind = str(kind).lower()
    name = _schema_name(target)
    if kind == "registry_run":
        return {"kind": kind, "target": name,
                "argv": ["reg", "delete", name, "/f"],
                "note": "deletes one Run value (name = full key path\\value)"}
    if kind == "scheduled_task":
        return {"kind": kind, "target": name,
                "argv": ["schtasks", "/delete", "/tn", name, "/f"]}
    if kind == "service":
        if name.lower() in ("lsass", "dfsc", "eventlog", "winmgmt", "bfe",
                            "mpssvc", "term service", "termservice", "whids",
                            "sysmon64", "plasma"):
            raise ValueError("protected service refused")
        return {"kind": kind, "target": name,
                "argv": ["sc.exe", "delete", name]}
    if kind == "startup_file":
        return {"kind": kind, "target": name,
                "argv": ["remove_file", name],
                "note": "file deletion through the quarantine vault is preferred"}
    raise ValueError("kind must be registry_run, scheduled_task, service "
                     "or startup_file")


def _run_argv(argv, runner=None) -> dict:
    if runner is not None:
        return runner(argv)
    if os.name == "nt":
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=60, check=False)
        return {"ok": proc.returncode == 0, "exit_code": proc.returncode,
                "stdout": (proc.stdout or "")[-1000:],
                "stderr": (proc.stderr or "")[-500:]}
    return {"ok": False, "error": "host apply is Windows-only; use --dry-run",
            "argv": argv}


def rollback_persistence(root, kind: str, target: str,
                         apply: bool = False, runner=None,
                         reason: str = "") -> dict:
    try:
        plan = persistence_plan(kind, target)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    if not apply:
        return {"ok": True, "dry_run": True, "plan": plan}
    if kind == "startup_file":
        result = quarantine(root, target, reason or "persistence rollback",
                            apply=True)
    else:
        result = _run_argv(plan["argv"], runner=runner)
    entry = _journal(root, {"action": "persistence_rollback",
                            "kind": kind, "target": target,
                            "ok": bool(result.get("ok")),
                            "reason": reason[:300]})
    return {"ok": bool(result.get("ok")), "dry_run": False,
            "plan": plan, "result": result, "journal": entry}


def device_policy(root, action: str = "status", allow_usb: bool = True,
                  apply: bool = False, runner=None, reason: str = "") -> dict:
    path = agentstate.base(root) / DEVICE_POLICY
    doc = agentstate.read_json(path, None)
    if not isinstance(doc, dict):
        doc = {"schema": 1, "usb_storage_allowed": True,
               "updated_at": None, "applied": False}
    if action == "status":
        return {"ok": True, "policy": doc}
    if action == "set":
        plan = {"usb_storage_allowed": bool(allow_usb),
                "registry": "HKLM\\SYSTEM\\CurrentControlSet\\Services\\"
                            "USBSTOR\\Start",
                "start_value": 3 if allow_usb else 4,
                "argv": ["reg", "add",
                         "HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR",
                         "/v", "Start", "/t", "REG_DWORD", "/d",
                         "3" if allow_usb else "4", "/f"]}
        if not apply:
            return {"ok": True, "dry_run": True, "plan": plan}
        if runner is not None:
            result = _run_argv(plan["argv"], runner=runner)
        elif os.name == "nt":
            result = _run_argv(plan["argv"])
        else:
            result = {"ok": False, "error": "device policy apply requires "
                                           "Windows or an injected runner"}
        if not result.get("ok"):
            return {"ok": False, "dry_run": False, "plan": plan,
                    "result": result}
        doc = {"schema": 1, "usb_storage_allowed": bool(allow_usb),
               "updated_at": _now(), "applied": bool(result.get("ok")),
               "reason": reason[:300], "plan": plan}
        agentstate.write_json(path, doc)
        _journal(root, {"action": "device_policy", "allow_usb": bool(allow_usb),
                        "reason": reason[:300]})
        return {"ok": bool(result.get("ok")), "dry_run": False,
                "plan": plan, "result": result, "policy": doc}
    return {"ok": False, "error": "action must be status or set"}


def collect_evidence(root, case: str, paths: list[str],
                     apply: bool = False, dest=None, max_bytes: int = 65536,
                     max_files: int = 25, collector: str = "plasma") -> dict:
    """Copy bounded evidence files into a hash-chained case bundle."""
    if not case or any(ch in case for ch in "\\./"):
        return {"ok": False, "error": "case must be a simple name"}
    files = []
    total = 0
    for raw in paths[:max(1, min(int(max_files), MAX_EVIDENCE_FILES))]:
        source = Path(str(raw))
        if not source.exists() or not source.is_file():
            files.append({"path": str(source), "error": "not found"})
            continue
        size = source.stat().st_size
        take = min(size, max(1, min(int(max_bytes), MAX_EVIDENCE_BYTES)))
        if total + take > MAX_EVIDENCE_BYTES:
            files.append({"path": str(source), "error": "budget exceeded"})
            continue
        total += take
        with source.open("rb") as handle:
            head = handle.read(take)
        digest = hashlib.sha256(head).hexdigest()
        files.append({"path": str(source), "size": size, "captured": take,
                      "sha256": digest})
    plan = {"case": case, "files": files, "total_bytes": total}
    if not apply:
        return {"ok": True, "dry_run": True, "plan": plan}
    base = Path(dest) if dest else (agentstate.base(root) / "cases" /
                                    str(case) / "evidence")
    base.mkdir(parents=True, exist_ok=True)
    manifest_path = base / "manifest.json"
    chain = []
    if manifest_path.exists():
        try:
            existing = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
            chain = existing.get("chain") or []
        except (OSError, json.JSONDecodeError):
            chain = []
    prev = chain[-1].get("hash") if chain else "0" * 64
    for index, item in enumerate(files):
        if "error" in item:
            chain.append({"seq": len(chain) + 1, "path": item["path"],
                          "error": item["error"], "prev": prev,
                          "collected_at": _now()})
            chain[-1]["hash"] = hashlib.sha256(json.dumps(
                chain[-1], sort_keys=True).encode()).hexdigest()
            prev = chain[-1]["hash"]
            continue
        source = Path(item["path"])
        with source.open("rb") as handle:
            captured = handle.read(item["captured"])
        target = base / f"{index:03d}-{source.name}"
        target.write_bytes(captured)
        record = {"seq": len(chain) + 1, "path": str(source),
                  "bundle_path": str(target), "captured": item["captured"],
                  "sha256": item["sha256"], "collector": collector,
                  "collected_at": _now(), "prev": prev}
        record["hash"] = hashlib.sha256(json.dumps(
            record, sort_keys=True).encode()).hexdigest()
        chain.append(record)
        prev = record["hash"]
    doc = {"case": case, "schema": 1, "chain": chain,
           "updated_at": _now(), "hash": prev}
    agentstate.write_json(manifest_path, doc)
    _journal(root, {"action": "collect_evidence", "case": case,
                    "items": len(chain), "hash": prev})
    return {"ok": True, "dry_run": False, "manifest": str(manifest_path),
            "items": len(chain), "chain_hash": prev}


def verify_evidence(manifest_path) -> dict:
    path = Path(manifest_path)
    if not path.exists():
        return {"ok": False, "error": "manifest not found"}
    doc = json.loads(path.read_text(encoding="utf-8-sig"))
    prev = "0" * 64
    for item in doc.get("chain") or []:
        if item.get("prev") != prev:
            return {"ok": False, "error": "chain prev mismatch",
                    "seq": item.get("seq")}
        expected = hashlib.sha256(json.dumps(
            {key: value for key, value in item.items() if key != "hash"},
            sort_keys=True).encode()).hexdigest()
        if expected != item.get("hash"):
            return {"ok": False, "error": "row hash mismatch",
                    "seq": item.get("seq")}
        bundle = item.get("bundle_path")
        if bundle:
            file_path = Path(bundle)
            if not file_path.exists():
                return {"ok": False, "error": "bundle file missing",
                        "seq": item.get("seq")}
            with file_path.open("rb") as handle:
                digest = hashlib.sha256(
                    handle.read(item.get("captured", 0))).hexdigest()
            if digest != item.get("sha256"):
                return {"ok": False, "error": "bundle hash mismatch",
                        "seq": item.get("seq")}
        prev = item["hash"]
    return {"ok": True, "items": len(doc.get("chain") or []),
            "chain_hash": prev}
