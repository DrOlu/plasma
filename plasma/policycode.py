"""Signed policy-as-code and configuration lifecycle.

A policy bundle is a small signed JSON document: base configuration,
overrides selected by target attributes (role, site, tag, ring), and optional
agent/intercept policy fragments.  Apply is journaled, keeps a backup and can
be rolled back; drift is detected by verifying the signature and comparing
the active snapshot with the current configuration.
"""

from __future__ import annotations

import copy
import hashlib
import json
import time
from pathlib import Path

from . import agentstate, signing

SCHEMA = "plasma.policy/1"
RINGS = ("canary", "pilot", "broad")
ALLOWED_CONFIG_KEYS = {
    "enforcement", "canary", "update", "blocklist", "notify", "retention",
    "serve", "search", "watch", "canary_tokens",
}
MAX_BUNDLE_BYTES = 1 << 20


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _dir(root) -> Path:
    return agentstate.base(root) / "policies"


def _active_path(root) -> Path:
    return _dir(root) / "active.json"


def _history_dir(root) -> Path:
    return _dir(root) / "history"


def _journal_path(root) -> Path:
    return _dir(root) / "journal.jsonl"


def _digest(obj) -> str:
    return hashlib.sha256(signing.canonical(obj)).hexdigest()


def validate(bundle: dict) -> dict:
    errors = []
    if not isinstance(bundle, dict):
        return {"ok": False, "errors": ["bundle must be an object"]}
    if bundle.get("schema") != SCHEMA:
        errors.append(f"schema must be {SCHEMA}")
    ring = bundle.get("ring", "broad")
    if ring not in RINGS:
        errors.append(f"ring must be one of {RINGS}")
    config = bundle.get("config", {})
    if not isinstance(config, dict):
        errors.append("config must be an object")
    else:
        unknown = sorted(set(config) - ALLOWED_CONFIG_KEYS)
        if unknown:
            errors.append(f"unsupported config keys: {', '.join(unknown)}")
        if len(signing.canonical(config)) > 512 * 1024:
            errors.append("config section exceeds 512 KiB")
    overrides = bundle.get("overrides", [])
    if not isinstance(overrides, list):
        errors.append("overrides must be a list")
    else:
        for index, item in enumerate(overrides):
            if not isinstance(item, dict) or not isinstance(
                    item.get("selector"), dict) or not isinstance(
                    item.get("config"), dict):
                errors.append(f"override {index} needs selector and config")
            elif set(item.get("config") or {}) - ALLOWED_CONFIG_KEYS:
                errors.append(f"override {index} has unsupported config keys")
    for key in ("agent_policy", "intercept", "canary"):
        if key in bundle and not isinstance(bundle[key], dict):
            errors.append(f"{key} must be an object")
    return {"ok": not errors, "errors": errors,
            "ring": ring, "overrides": len(overrides) if isinstance(
                overrides, list) else 0}


def resolve(bundle: dict, target: dict | None = None) -> dict:
    """Resolve base config plus matching overrides for one target."""
    target = target or {}
    merged = copy.deepcopy(bundle.get("config") or {})
    for item in bundle.get("overrides") or []:
        selector = item.get("selector") or {}
        if all(str(target.get(key)) == str(value)
               for key, value in selector.items()):
            for key, value in (item.get("config") or {}).items():
                if isinstance(value, dict) and isinstance(merged.get(key), dict):
                    merged[key] = {**merged[key], **value}
                else:
                    merged[key] = copy.deepcopy(value)
    result = {"config": merged}
    for key in ("agent_policy", "intercept", "canary"):
        if isinstance(bundle.get(key), dict):
            result[key] = copy.deepcopy(bundle[key])
    return result


def sign_bundle(bundle: dict, private_key_path) -> dict:
    check = validate(bundle)
    if not check["ok"]:
        return {"ok": False, "errors": check["errors"]}
    body = dict(bundle)
    body["bundle_sha256"] = _digest({k: v for k, v in body.items()
                                     if k != "bundle_sha256"})
    doc = signing.seal(body, private_key_path, field="signature")
    return {"ok": True, "bundle": doc, "bundle_sha256": doc["bundle_sha256"]}


def verify_bundle(bundle: dict, public_key_path) -> dict:
    check = validate(bundle)
    if not check["ok"]:
        return {"ok": False, "errors": check["errors"]}
    valid = signing.verify(bundle, public_key_path, field="signature")
    return {"ok": valid, "errors": [] if valid else ["signature invalid"],
            "ring": check["ring"]}


def flatten(value, prefix: str = "") -> dict:
    out = {}
    if isinstance(value, dict):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(item, dict):
                out.update(flatten(item, path))
            elif isinstance(item, list):
                out[path] = json.dumps(item, sort_keys=True)
            else:
                out[path] = item
    else:
        out[prefix] = value
    return out


def diff(old: dict, new: dict) -> dict:
    a = flatten(old or {})
    b = flatten(new or {})
    added = {key: b[key] for key in b if key not in a}
    removed = {key: a[key] for key in a if key not in b}
    changed = {key: {"from": a[key], "to": b[key]}
               for key in a if key in b and a[key] != b[key]}
    return {"ok": True, "added": added, "removed": removed,
            "changed": changed, "count": len(added) + len(removed) + len(changed)}


def load_bundle(path) -> dict:
    p = Path(path)
    if p.stat().st_size > MAX_BUNDLE_BYTES:
        raise ValueError("policy bundle exceeds 1 MiB")
    doc = json.loads(p.read_text(encoding="utf-8-sig"))
    if not isinstance(doc, dict):
        raise TypeError("bundle must be a JSON object")
    return doc


def _journal(root, row: dict) -> dict:
    path = _journal_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    if path.exists():
        for line in path.read_text(encoding="utf-8",
                                   errors="replace").splitlines()[-500:]:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    row = {"ts": _now(), "seq": (rows[-1].get("seq", 0) + 1) if rows else 1,
           **row}
    rows.append(row)
    path.write_text("".join(json.dumps(r, sort_keys=True) + "\n"
                            for r in rows[-500:]), encoding="utf-8")
    return row


def apply(root, bundle_path, public_key_path=None, ring: str | None = None,
          apply_config: bool = False, reason: str = "") -> dict:
    bundle = load_bundle(bundle_path)
    if ring:
        bundle = dict(bundle, ring=ring)
    validation = validate(bundle)
    if not validation["ok"]:
        return {"ok": False, "errors": validation["errors"]}
    verify_key = public_key_path or (_dir(root) / "trusted.pub")
    if not Path(verify_key).exists():
        return {"ok": False, "error": "trusted public key not found; "
                                      "pass --public-key or install trusted.pub"}
    verdict = verify_bundle(bundle, verify_key)
    if not verdict["ok"]:
        return {"ok": False, "errors": verdict["errors"]}
    directory = _dir(root)
    history = _history_dir(root)
    history.mkdir(parents=True, exist_ok=True)
    directory.mkdir(parents=True, exist_ok=True)
    active = _active_path(root)
    previous = None
    if active.exists():
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        backup = history / f"active-{stamp}.json"
        backup.write_bytes(active.read_bytes())
        previous = str(backup)
    record = {"bundle": bundle, "applied_at": _now(),
              "bundle_sha256": _digest({k: v for k, v in bundle.items()
                                        if k != "signature"}),
              "ring": bundle.get("ring", "broad"), "reason": reason[:300],
              "config_applied": False}
    if apply_config:
        config_path = agentstate.base(root) / "config.json"
        config = agentstate.read_json(config_path, {}) or {}
        if not isinstance(config, dict):
            config = {}
        config_backup = None
        if config_path.exists():
            stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            config_backup = history / f"config-{stamp}.json"
            config_backup.write_bytes(config_path.read_bytes())
        merged = dict(config)
        for key, value in (bundle.get("config") or {}).items():
            if key in ALLOWED_CONFIG_KEYS:
                merged[key] = value
        agentstate.write_json(config_path, merged)
        record["config_applied"] = True
        record["config_backup"] = str(config_backup) if config_backup else None
    active.write_text(json.dumps(record, indent=1, sort_keys=True) + "\n",
                      encoding="utf-8")
    entry = _journal(root, {"action": "apply", "bundle": record["bundle_sha256"],
                            "ring": record["ring"], "reason": reason[:300],
                            "config_applied": record["config_applied"]})
    try:
        from . import rbac
        rbac.audit(root, "policy.apply", detail={"sha256": record["bundle_sha256"],
                                                "ring": record["ring"]})
    except Exception as exc:  # noqa: BLE001
        entry["audit_note"] = str(exc)[:120]
    return {"ok": True, "applied": record, "journal": entry,
            "previous": previous}


def drift(root, public_key_path=None) -> dict:
    active = _active_path(root)
    if not active.exists():
        return {"ok": False, "drift": False, "error": "no active policy"}
    record = json.loads(active.read_text(encoding="utf-8-sig"))
    bundle = record.get("bundle") or {}
    verify_key = public_key_path or (_dir(root) / "trusted.pub")
    signature_ok = False
    if Path(verify_key).exists():
        signature_ok = verify_bundle(bundle, verify_key)["ok"]
    config_path = agentstate.base(root) / "config.json"
    expected = bundle.get("config") or {}
    actual = agentstate.read_json(config_path, {}) or {}
    diffs = {}
    if record.get("config_applied") and isinstance(actual, dict):
        diffs = diff(expected, {k: actual[k] for k in expected if k in actual})
    return {"ok": True, "drift": bool(not signature_ok or diffs.get("count")),
            "signature_valid": signature_ok,
            "bundle_sha256": record.get("bundle_sha256"),
            "config_diff": diffs}


def rollback(root, reason: str = "") -> dict:
    history = _history_dir(root)
    if not history.exists():
        return {"ok": False, "error": "no policy history"}
    backups = sorted(history.glob("active-*.json"))
    if not backups:
        return {"ok": False, "error": "no policy backup"}
    latest = backups[-1]
    target = latest.read_bytes()
    # Restore the config snapshot taken when the current policy was applied,
    # if that apply had written config.json.
    current = _active_path(root)
    config_restored = None
    if current.exists():
        try:
            old_record = json.loads(current.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError):
            old_record = {}
        config_backup = old_record.get("config_backup")
        if config_backup and Path(config_backup).exists():
            config_path = agentstate.base(root) / "config.json"
            config_path.write_bytes(Path(config_backup).read_bytes())
            config_restored = str(config_backup)
    active = current
    active.write_bytes(target)
    entry = _journal(root, {"action": "rollback", "restored": latest.name,
                            "config_restored": config_restored,
                            "reason": reason[:300]})
    return {"ok": True, "restored": latest.name,
            "config_restored": config_restored, "journal": entry}


def status(root) -> dict:
    active = _active_path(root)
    if not active.exists():
        return {"ok": True, "configured": False}
    record = json.loads(active.read_text(encoding="utf-8-sig"))
    bundle = record.get("bundle") or {}
    return {"ok": True, "configured": True,
            "applied_at": record.get("applied_at"),
            "ring": record.get("ring"),
            "bundle_sha256": record.get("bundle_sha256"),
            "overrides": len(bundle.get("overrides") or []),
            "config_applied": record.get("config_applied")}
