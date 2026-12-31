"""Expiring blocklist for swarm containment (lake-less, bounded).

When an edge detector or a propagated indicator names a source address, the
desk can block it — but a permanent block of a NAT'd or CDN address is an
outage waiting to happen. This module keeps a small local list of IP/CIDR
entries with an expiry and an allowlist guard, and exports it in the formats
an edge device already understands (nginx ``deny``, IIS ``ipSecurity``,
HAProxy ``src -f``, CrowdSec decisions CSV, nftables/ipset, plain CIDR,
JSON).

The list is not a firewall by itself: ``actuate block_ip`` applies the
Windows rule, ``plasma edge blocklist push`` reconciles configured edge
targets (nginx/IIS/Windows firewall/HAProxy/CrowdSec), and an operator can
always consume ``plasma edge blocklist export``. Nothing leaves the host
unless exported.
"""

from __future__ import annotations

import ipaddress
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from . import agentstate

SCHEMA = 1
DEFAULT_TTL_MINUTES = 60
MAX_ENTRIES = 2000
MIN_PREFIX = 8          # refuse to block anything wider than /8

_FILE = "blocklist.json"
EXPORT_FORMATS = ("cidr", "nginx", "iis", "json", "haproxy", "crowdsec",
                  "nftables", "ipset", "modsecurity", "cloudflare", "aws_waf")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _path(root) -> Path:
    return Path(root) / _FILE


def _lock_path(root) -> Path:
    return _path(root).with_suffix(".lock")


def _config_state(root):
    """Return ``(config_dict, readable)``.

    A missing config.json means an empty (and valid) config. An unreadable
    or wrong-shaped file is reported as not readable so allowlist checks
    can fail closed instead of silently accepting every address.
    """
    path = Path(root) / "config.json"
    if not path.exists():
        return {}, True
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return {}, False
    if not isinstance(data, dict):
        return {}, False
    return data, True


def _config(root) -> dict:
    return _config_state(root)[0]


def _block_cfg(root) -> dict:
    block = _config(root).get("blocklist")
    return block if isinstance(block, dict) else {}


def _normalize(value, min_prefix: int = MIN_PREFIX):
    """Canonical IP or CIDR text, or None when invalid."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=False)
            if network.prefixlen < min_prefix:
                return None
            return str(network)
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _networks_from_config(data: dict) -> list:
    block = data.get("blocklist") if isinstance(data.get("blocklist"), dict) else {}
    values = block.get("allowlist")
    if values is None:
        edge = data.get("edge")
        values = edge.get("allowlist") if isinstance(edge, dict) else None
    if not isinstance(values, (list, tuple)):
        return []
    out = []
    seen = set()
    for value in values:
        # an allowlist may name a wide range (0.0.0.0/0, 10.0.0.0/7)
        normalized = _normalize(value, min_prefix=0)
        if normalized and normalized not in seen:
            seen.add(normalized)
            out.append(normalized)
    return out


def allowlist(root) -> list[str]:
    """CIDR/IP allowlist from config: blocklist.allowlist (or edge.allowlist)."""
    data, ok = _config_state(root)
    if not ok:
        return []
    return _networks_from_config(data)


def _allowlist_networks(root) -> list:
    out = []
    for entry in allowlist(root):
        try:
            out.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue
    return out


def _overlap(value: str, allowed_nets: list):
    try:
        target = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    for allowed in allowed_nets:
        if target.version != allowed.version:
            continue
        if target.overlaps(allowed):
            return str(allowed)
    return None


def protected_reason(root, value):
    """Why this value must not be blocked, or None."""
    normalized = _normalize(value)
    if not normalized:
        return "invalid address"
    data, ok = _config_state(root)
    if not ok:
        return "config.json is unreadable — allowlist unknown (failing closed)"
    overlap = _overlap(normalized, _allowlist_networks_from(data))
    if overlap:
        return f"overlaps allowlist {overlap}"
    return None


def _allowlist_networks_from(data: dict) -> list:
    out = []
    for entry in _networks_from_config(data):
        try:
            out.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue
    return out


def _load(root) -> dict:
    path = _path(root)
    if not path.exists():
        return {"schema": SCHEMA, "entries": []}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        agentstate.preserve_corrupt(path)
        return {"schema": SCHEMA, "entries": []}
    if not isinstance(data, dict) or not isinstance(data.get("entries"), list):
        agentstate.preserve_corrupt(path)
        return {"schema": SCHEMA, "entries": []}
    data["entries"] = [e for e in data["entries"] if isinstance(e, dict)]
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
    with agentstate.lock(_lock_path(root), stale=60):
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
    with agentstate.lock(_lock_path(root), stale=60):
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
    with agentstate.lock(_lock_path(root), stale=60):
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
        data_cfg, ok = _config_state(root)
        allowed = _allowlist_networks_from(data_cfg) if ok else []
        active = []
        for entry in entries:
            if _entry_expired(entry, now):
                continue
            value = _normalize(entry.get("value"))
            if value is None:
                continue
            if allowed and _overlap(value, allowed):
                # an address later added to the allowlist is lifted at once
                continue
            active.append(entry)
        entries = active
    return {"ok": True, "count": len(entries),
            "entries": [_public(e) for e in sorted(
                entries, key=lambda e: str(e.get("value") or ""))]}


def _ip_in_network(target, network) -> bool:
    if target.version != network.version:
        if target.version == 6 and target.ipv4_mapped is not None:
            target = target.ipv4_mapped
            if target.version != network.version:
                return False
        else:
            return False
    return target in network


def is_blocked(root, ip: str) -> bool:
    try:
        target = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    data_cfg, ok = _config_state(root)
    if ok:
        allowed = _allowlist_networks_from(data_cfg)
        if allowed and _overlap(str(target), allowed):
            return False
    now = time.time()
    for entry in _load(root)["entries"]:
        if _entry_expired(entry, now):
            continue
        try:
            network = ipaddress.ip_network(entry.get("value"), strict=False)
        except ValueError:
            continue
        if _ip_in_network(target, network):
            return True
    return False


def _split_versions(entries):
    v4, v6 = [], []
    for entry in entries:
        value = entry["value"]
        try:
            version = ipaddress.ip_network(value, strict=False).version
        except ValueError:
            continue
        (v6 if version == 6 else v4).append(value)
    return v4, v6


def _crowdsec_duration(entry: dict) -> str:
    try:
        ttl = int(entry.get("ttl_minutes") or DEFAULT_TTL_MINUTES)
    except (TypeError, ValueError):
        ttl = DEFAULT_TTL_MINUTES
    ttl = max(1, ttl)
    if ttl < 60:
        return f"{ttl}m"
    hours = max(1, ttl // 60)
    return f"{hours}h"


def crowdsec_csv(entries: list[dict]) -> str:
    """CrowdSec decisions CSV (``cscli decisions import -i file.csv``)."""
    lines = ["duration,reason,scope,type,value"]
    for entry in entries:
        value = str(entry.get("value") or "")
        if not value:
            continue
        scope = "range" if "/" in value else "ip"
        lines.append(f"{_crowdsec_duration(entry)},plasma-edge,{scope},ban,{value}")
    return "\n".join(lines) + "\n"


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
    if fmt == "haproxy":
        # one IP/CIDR per line for: http-request deny if { src -f <file> }
        content = "".join(f"{value}\n" for value in values)
        return {"ok": True, "format": "haproxy", "count": len(values),
                "content": content, "entries": entries}
    if fmt == "crowdsec":
        content = crowdsec_csv(entries)
        return {"ok": True, "format": "crowdsec", "count": len(values),
                "content": content, "entries": entries}
    if fmt == "nftables":
        v4, v6 = _split_versions(entries)
        blocks = []
        if v4:
            blocks.append(
                "  set blocked4 {\n    type ipv4_addr\n    flags interval\n"
                f"    elements = {{ {', '.join(v4)} }}\n  }}")
        if v6:
            blocks.append(
                "  set blocked6 {\n    type ipv6_addr\n    flags interval\n"
                f"    elements = {{ {', '.join(v6)} }}\n  }}")
        content = ("# plasma blocklist — load with: nft -f <file>; reference "
                   "@blocked4 / @blocked6 from your input chain\n"
                   "table inet plasma_blocklist {\n"
                   + ("\n".join(blocks) + "\n" if blocks else "")
                   + "}\n")
        return {"ok": True, "format": "nftables", "count": len(values),
                "content": content, "entries": entries}
    if fmt == "ipset":
        v4, v6 = _split_versions(entries)
        lines = ["# plasma blocklist — load with: ipset restore < <file>"]
        if v4:
            lines.append("create plasma_blocklist4 hash:net family inet -exist")
            lines.append("flush plasma_blocklist4")
            lines.extend(f"add plasma_blocklist4 {v} -exist" for v in v4)
        if v6:
            lines.append("create plasma_blocklist6 hash:net family inet6 -exist")
            lines.append("flush plasma_blocklist6")
            lines.extend(f"add plasma_blocklist6 {v} -exist" for v in v6)
        return {"ok": True, "format": "ipset", "count": len(values),
                "content": "\n".join(lines) + "\n", "entries": entries}
    if fmt == "modsecurity":
        lines = ["# plasma blocklist — ModSecurity SecRule file",
                 "# include from modsecurity.conf or nginx http block"]
        for index in range(0, len(values), 100):
            group = values[index:index + 100]
            rule_id = 9001001 + index // 100
            lines.append(
                'SecRule REMOTE_ADDR "@ipMatch ' + ",".join(group) + '" '
                f'\"id:{rule_id},phase:1,deny,status:403,log,'
                "msg:'Plasma blocklist'\"")
        return {"ok": True, "format": "modsecurity", "count": len(values),
                "content": "\n".join(lines) + "\n", "entries": entries}
    if fmt == "cloudflare":
        items = [{"ip": e["value"],
                  "comment": f"plasma: {e.get('reason') or 'blocked'}"[:500]}
                 for e in entries]
        return {"ok": True, "format": "cloudflare", "count": len(values),
                "content": json.dumps(items, indent=1), "entries": entries}
    if fmt == "aws_waf":
        from .edgeapi import waf_cidr
        addresses = sorted({waf_cidr(e["value"]) for e in entries})
        content = json.dumps({"Addresses": addresses}, indent=1)
        return {"ok": True, "format": "aws_waf", "count": len(addresses),
                "content": content, "entries": entries}
    return {"ok": False, "error": f"unknown export format: {fmt}",
            "formats": list(EXPORT_FORMATS)}


def status(root) -> dict:
    listed = list_entries(root)
    cfg = _block_cfg(root)
    return {"ok": True, "count": listed["count"],
            "allowlist": allowlist(root),
            "default_ttl_minutes": int(cfg.get("default_ttl_minutes")
                                       or DEFAULT_TTL_MINUTES),
            "entries": listed["entries"][:50]}
