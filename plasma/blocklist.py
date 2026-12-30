"""Expiring blocklist for swarm containment (lake-less, bounded).

When an edge detector or a propagated indicator names a source address, the
desk can block it — but a permanent block of a NAT'd or CDN address is an
outage waiting to happen. This module keeps a small local list of IP/CIDR
entries with an expiry and an allowlist guard, and exports it in the formats
an edge device already understands (nginx ``deny``, IIS ``ipSecurity``,
plain CIDR, JSON).

The list is not a firewall by itself: ``actuate block_ip`` applies the
Windows rule, and an operator or reverse-proxy automation consumes
``plasma edge blocklist export``. Nothing leaves the host unless exported.
"""

from __future__ import annotations

import ipaddress
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = 1
DEFAULT_TTL_MINUTES = 60
MAX_ENTRIES = 2000
MIN_PREFIX = 8          # refuse to block anything wider than /8

_FILE = "blocklist.json"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _path(root) -> Path:
    return Path(root) / _FILE


def _config(root) -> dict:
    path = Path(root) / "config.json"
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _block_cfg(root) -> dict:
    block = _config(root).get("blocklist")
    return block if isinstance(block, dict) else {}


def allowlist(root) -> list[str]:
    """CIDR/IP allowlist from config: blocklist.allowlist (or edge.allowlist)."""
    values = _block_cfg(root).get("allowlist")
    if values is None:
        edge = _config(root).get("edge")
        values = edge.get("allowlist") if isinstance(edge, dict) else None
    if not isinstance(values, (list, tuple)):
        return []
    out = []
    for value in values:
        normalized = _normalize(value)
        if normalized and normalized not in out:
            out.append(normalized)
    return out


def _normalize(value):
    """Canonical IP or CIDR text, or None when invalid."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=False)
            if network.prefixlen < MIN_PREFIX:
                return None
            return str(network)
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def protected_reason(root, value):
    """Why this value must not be blocked, or None."""
    normalized = _normalize(value)
    if not normalized:
        return "invalid address"
    try:
        target = ipaddress.ip_network(normalized, strict=False)
    except ValueError:
        return "invalid address"
    for entry in allowlist(root):
        try:
            allowed = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if target.overlaps(allowed):
            return f"overlaps allowlist {entry}"
    return None


def _load(root) -> dict:
    path = _path(root)
    if not path.exists():
        return {"schema": SCHEMA, "entries": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return {"schema": SCHEMA, "entries": []}
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        return {"schema": SCHEMA, "entries": []}
    return data


def _save(root, data: dict) -> None:
    path = _path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n",
                   encoding="utf-8")
    os.replace(tmp, path)


def _entry_expired(entry: dict, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    try:
        return float(entry.get("expires_epoch") or 0) <= now
    except (TypeError, ValueError):
        return True


def _public(entry: dict) -> dict:
    return {key: value for key, value in entry.items()
            if key != "expires_epoch"}


def expire(root) -> dict:
    """Drop expired entries. Returns the removed values."""
    data = _load(root)
    kept = [e for e in data["entries"] if not _entry_expired(e)]
    removed = [e.get("value") for e in data["entries"] if _entry_expired(e)]
    if removed:
        data["entries"] = kept
        _save(root, data)
    return {"ok": True, "removed": removed, "count": len(kept)}


def add(root, value, reason: str = "", score: int = 0,
        ttl_minutes: int | None = None, source: str = "") -> dict:
    """Add or refresh one entry. Refuses invalid values and allowlisted ranges."""
    normalized = _normalize(value)
    if not normalized:
        return {"ok": False, "code": "INVALID",
                "error": f"not an IP or CIDR (prefix >= /{MIN_PREFIX}): {value!r}"}
    why = protected_reason(root, normalized)
    if why:
        return {"ok": False, "code": "ALLOWLISTED", "error": why}
    cfg = _block_cfg(root)
    if ttl_minutes is None:
        try:
            ttl_minutes = int(cfg.get("default_ttl_minutes")
                              or DEFAULT_TTL_MINUTES)
        except (TypeError, ValueError):
            ttl_minutes = DEFAULT_TTL_MINUTES
    ttl = max(1, min(int(ttl_minutes), 60 * 24 * 30))
    now = time.time()
    entry = {
        "value": normalized,
        "reason": str(reason or "")[:200],
        "score": int(score or 0),
        "source": str(source or "")[:60],
        "created_at": _now(),
        "expires_at": _iso(now + ttl * 60),
        "expires_epoch": round(now + ttl * 60, 3),
        "ttl_minutes": ttl,
    }
    data = _load(root)
    entries = [e for e in data["entries"] if not _entry_expired(e, now)]
    entries = [e for e in entries if e.get("value") != normalized]
    entries.append(entry)
    if len(entries) > MAX_ENTRIES:
        entries = entries[-MAX_ENTRIES:]
    data["entries"] = entries
    _save(root, data)
    return {"ok": True, "entry": _public(entry), "count": len(entries)}


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat().replace(
        "+00:00", "Z")


def remove(root, value) -> dict:
    normalized = _normalize(value) or str(value or "")
    data = _load(root)
    before = len(data["entries"])
    data["entries"] = [e for e in data["entries"]
                       if e.get("value") != normalized]
    removed = before != len(data["entries"])
    if removed:
        _save(root, data)
    return {"ok": True, "removed": removed, "value": normalized,
            "count": len(data["entries"])}


def list_entries(root, include_expired: bool = False) -> dict:
    data = _load(root)
    now = time.time()
    entries = data["entries"]
    if not include_expired:
        entries = [e for e in entries if not _entry_expired(e, now)]
    return {"ok": True, "count": len(entries),
            "entries": [_public(e) for e in sorted(
                entries, key=lambda e: str(e.get("value") or ""))]}


def is_blocked(root, ip: str) -> bool:
    try:
        target = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    now = time.time()
    for entry in _load(root)["entries"]:
        if _entry_expired(entry, now):
            continue
        try:
            network = ipaddress.ip_network(entry.get("value"), strict=False)
        except ValueError:
            continue
        if target in network:
            return True
    return False


def export(root, fmt: str = "cidr") -> dict:
    """Render unexpired entries for an edge device."""
    entries = list_entries(root)["entries"]
    fmt = str(fmt or "cidr").lower()
    values = [e["value"] for e in entries]
    if fmt == "cidr":
        lines = ["# plasma blocklist — generated " + _now()]
        for entry in entries:
            note = f" # {entry.get('reason') or entry.get('source') or ''}; expires {entry.get('expires_at')}"
            lines.append(f"{entry['value']}{note}".rstrip())
        content = "\n".join(lines) + ("\n" if len(lines) > 1 else "")
        return {"ok": True, "format": "cidr", "count": len(values),
                "content": content, "entries": entries}
    if fmt == "nginx":
        lines = ["# plasma blocklist — generated " + _now()]
        for entry in entries:
            lines.append(f"deny {entry['value']};  # {entry.get('reason') or ''}".rstrip())
        return {"ok": True, "format": "nginx", "count": len(values),
                "content": "\n".join(lines) + "\n", "entries": entries}
    if fmt == "iis":
        rows = [f'      <add ipAddress="{e["value"]}" allowed="false" />'
                for e in entries]
        content = (
            '<configuration>\n  <system.webServer>\n    <security>\n'
            '      <ipSecurity allowUnlisted="true">\n'
            + ("\n".join(rows) + "\n" if rows else "")
            + "      </ipSecurity>\n    </security>\n  </system.webServer>\n"
            "</configuration>\n")
        return {"ok": True, "format": "iis", "count": len(values),
                "content": content, "entries": entries}
    if fmt == "json":
        return {"ok": True, "format": "json", "count": len(values),
                "content": json.dumps({"generated_at": _now(),
                                       "entries": entries}, indent=1),
                "entries": entries}
    return {"ok": False, "error": f"unknown export format: {fmt}",
            "formats": ["cidr", "nginx", "iis", "json"]}


def status(root) -> dict:
    listed = list_entries(root)
    cfg = _block_cfg(root)
    return {"ok": True, "count": listed["count"],
            "allowlist": allowlist(root),
            "default_ttl_minutes": int(cfg.get("default_ttl_minutes")
                                       or DEFAULT_TTL_MINUTES),
            "entries": listed["entries"][:50]}