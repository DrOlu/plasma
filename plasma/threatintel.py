"""Threat-intel ingestion and matching: STIX 2.1, MISP and plain IOCs.

Indicators are compact, timestamped and bounded.  Optionally the store is
Ed25519-signed.  Matching is local over bounded event rows; blocklist export
returns only network indicators.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from . import agentstate, signing

STATE_FILE = "intel/indicators.json"
MAX_INDICATORS = 10000
MAX_MATCH_FINDINGS = 200

STIX_RE = re.compile(
    r"^\[?\s*(?P<object>[a-z0-9-]+)\s*:\s*(?P<field>[^=]+?)\s*=\s*'(?P<value>[^']+)'\s*\]?$")
URL_RE = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?$")
HASH_RE = re.compile(r"^[a-fA-F0-9]{32,64}$")
DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.IGNORECASE)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def store_path(root) -> Path:
    return agentstate.base(root) / STATE_FILE


def _type_for(stix_object: str, field: str, value: str) -> str | None:
    obj = stix_object.lower()
    low_field = field.lower()
    if obj in ("ipv4-addr", "ipv6-addr") or IPV4_RE.match(value):
        return "ip"
    if obj == "domain-name" or DOMAIN_RE.match(value):
        return "domain"
    if obj == "url":
        return "url"
    if obj == "file" and "hash" in low_field:
        if len(value) == 64:
            return "sha256"
        if len(value) == 32:
            return "md5"
        return "sha1"
    if HASH_RE.match(value):
        return "sha256" if len(value) == 64 else (
            "md5" if len(value) == 32 else "sha1")
    return None


def parse_stix(doc: dict) -> list[dict]:
    items = []
    for obj in (doc or {}).get("objects") or []:
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        pattern = str(obj.get("pattern") or "").strip()
        match = STIX_RE.match(pattern)
        if not match:
            # Handle simple AND/OR patterns conservatively: first atom only.
            atoms = re.findall(
                r"([a-z0-9-]+):([^=]+?)\s*=\s*'([^']+)'", pattern, re.IGNORECASE)
            if not atoms:
                continue
            stix_object, field, value = atoms[0]
        else:
            stix_object = match.group("object")
            field = match.group("field")
            value = match.group("value")
        kind = _type_for(stix_object, field, value)
        if not kind:
            continue
        items.append({
            "type": kind, "value": value.strip().lower(), "source": "stix",
            "name": str(obj.get("name") or "")[:160],
            "confidence": int(obj.get("confidence") or 50),
            "valid_from": obj.get("valid_from"),
            "valid_until": obj.get("valid_until"),
            "pattern": pattern[:400],
        })
    return items


def parse_misp(doc: dict) -> list[dict]:
    items = []
    attributes = (doc or {}).get("Attribute") or (doc or {}).get("attributes") or []
    for attr in attributes:
        if not isinstance(attr, dict):
            continue
        kind_raw = str(attr.get("type") or "").lower()
        value = str(attr.get("value") or "").strip().lower()
        if not value:
            continue
        kind = {
            "ip-src": "ip", "ip-dst": "ip", "ip": "ip",
            "domain": "domain", "hostname": "domain",
            "url": "url", "link": "url",
            "sha256": "sha256", "sha1": "sha1", "md5": "md5",
        }.get(kind_raw)
        if not kind:
            continue
        items.append({
            "type": kind, "value": value, "source": "misp",
            "name": str(attr.get("comment") or "")[:160],
            "confidence": 80 if attr.get("to_ids", True) else 50,
            "valid_from": attr.get("timestamp"),
            "valid_until": attr.get("valid_until"),
        })
    return items


def parse_plain(text: str, source: str = "manual") -> list[dict]:
    items = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "," in line:
            kind, _, value = line.partition(",")
        elif "\t" in line:
            kind, _, value = line.partition("\t")
        else:
            kind, value = "", line
        value = value.strip().lower()
        kind = kind.strip().lower()
        if kind not in ("ip", "domain", "url", "sha256", "sha1", "md5"):
            if URL_RE.match(value):
                kind = "url"
            else:
                kind = _type_for("", "", value) or "domain"
        if value:
            items.append({"type": kind, "value": value, "source": source,
                          "confidence": 60, "name": ""})
    return items


def _expired(item: dict, now: float) -> bool:
    stamp = item.get("valid_until")
    if not stamp:
        return False
    try:
        text = str(stamp)
        if text.isdigit():
            parsed = datetime.fromtimestamp(int(text), timezone.utc)
        else:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return parsed.timestamp() < now
    except (ValueError, OSError):
        return False


def load(root) -> dict:
    doc = agentstate.read_json(store_path(root), None)
    if isinstance(doc, dict) and isinstance(doc.get("indicators"), list):
        return doc
    return {"schema": 1, "indicators": [], "updated_at": None}


def import_indicators(root, items: list[dict], source: str = "manual",
                      private_key=None) -> dict:
    doc = load(root)
    existing = {(item.get("type"), item.get("value")): item
                for item in doc["indicators"] if isinstance(item, dict)}
    added = updated = skipped = 0
    for item in items or []:
        if not isinstance(item, dict):
            skipped += 1
            continue
        kind = str(item.get("type") or "").lower()
        value = str(item.get("value") or "").strip().lower()
        if kind not in ("ip", "domain", "url", "sha256", "sha1", "md5") or \
                not value or len(value) > 2048:
            skipped += 1
            continue
        try:
            confidence = int(item.get("confidence") or 50)
        except (TypeError, ValueError):
            confidence = 50
        record = {"type": kind, "value": value,
                  "source": str(item.get("source") or source)[:60],
                  "name": str(item.get("name") or "")[:160],
                  "confidence": max(0, min(100, confidence)),
                  "valid_from": item.get("valid_from"),
                  "valid_until": item.get("valid_until"),
                  "imported_at": _now()}
        key = (kind, value)
        if key in existing:
            existing[key].update(record)
            updated += 1
        else:
            existing[key] = record
            added += 1
    now = time.time()
    values = [item for item in existing.values()
              if not _expired(item, now)]
    if len(values) > MAX_INDICATORS:
        values.sort(key=lambda i: (-int(i.get("confidence") or 0),
                                   str(i.get("imported_at") or "")))
        values = values[:MAX_INDICATORS]
    doc["indicators"] = values
    doc["updated_at"] = _now()
    doc["count"] = len(values)
    if private_key:
        doc = signing.seal(doc, private_key, field="signature")
    path = store_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    agentstate.write_json(path, doc)
    return {"ok": True, "added": added, "updated": updated,
            "skipped": skipped, "count": len(values),
            "signed": bool(private_key), "path": str(path)}


def status(root, public_key=None) -> dict:
    doc = load(root)
    verdict = None
    if public_key and Path(public_key).exists():
        verdict = signing.verify(doc, public_key, field="signature")
    counts: dict[str, int] = {}
    for item in doc.get("indicators") or []:
        kind = str(item.get("type") or "unknown")
        counts[kind] = counts.get(kind, 0) + 1
    return {"ok": True, "count": len(doc.get("indicators") or []),
            "by_type": counts, "updated_at": doc.get("updated_at"),
            "signed": bool(doc.get("signature")),
            "signature_valid": verdict}


def _row_values(row: dict) -> dict[str, str]:
    out = {}
    for key in ("dest_ip", "src_ip", "dns_query", "domain", "url",
                "file_hash", "sha256", "hash"):
        value = row.get(key)
        if value:
            out[key] = str(value).strip().lower()
    cmd = str(row.get("cmdline") or row.get("command_line") or "").lower()
    return out, cmd


def match_rows(rows: list[dict], root, limit: int = 50) -> dict:
    doc = load(root)
    index: dict[str, list[dict]] = {}
    for item in doc.get("indicators") or []:
        if not _expired(item, time.time()):
            index.setdefault(str(item.get("type")), []).append(item)
    findings = []
    for position, row in enumerate(rows or []):
        if not isinstance(row, dict):
            continue
        values, cmd = _row_values(row)
        hits = []
        for key, value in values.items():
            kind = "sha256" if key in ("file_hash", "sha256", "hash") else (
                "domain" if key in ("dns_query", "domain") else (
                    "url" if key == "url" else "ip"))
            pool = index.get(kind, [])
            if kind == "domain":
                for item in pool:
                    if value == item["value"] or value.endswith(
                            "." + item["value"]):
                        hits.append((kind, item))
            elif kind == "ip":
                for item in pool:
                    base = item["value"].split("/")[0]
                    if value == base or value == item["value"]:
                        hits.append((kind, item))
            else:
                for item in pool:
                    if value == item["value"] or value.startswith(
                            item["value"]):
                        hits.append((kind, item))
        for kind in ("domain", "ip", "url", "sha256"):
            for item in index.get(kind, []):
                if item["value"] in cmd:
                    hits.append((kind, item))
        if hits:
            kind, item = hits[0]
            findings.append({
                "type": "intel_match", "key": f"intel:{kind}:{item['value']}",
                "score": 9 if int(item.get("confidence") or 0) >= 70 else 7,
                "indicator_type": kind, "indicator": item["value"],
                "confidence": item.get("confidence"), "source": item.get("source"),
                "row_index": position, "host": row.get("host"),
                "process": row.get("process") or row.get("image"),
                "detail": (f"event matched {kind} indicator {item['value']} "
                           f"({item.get('source')}, confidence "
                           f"{item.get('confidence')})"),
            })
    findings.sort(key=lambda f: (-f["score"], f["key"]))
    return {"ok": True, "findings": findings[:max(1, min(int(limit),
                                                          MAX_MATCH_FINDINGS))],
            "count": len(findings)}


def export_blocklist(root, min_confidence: int = 60) -> dict:
    doc = load(root)
    ips, domains = [], []
    for item in doc.get("indicators") or []:
        if _expired(item, time.time()):
            continue
        if int(item.get("confidence") or 0) < int(min_confidence):
            continue
        if item.get("type") == "ip":
            ips.append(item["value"])
        elif item.get("type") == "domain":
            domains.append(item["value"])
    return {"ok": True, "ips": sorted(set(ips)), "domains": sorted(set(domains))}


def fetch_taxii(url: str, collection: str | None = None,
                token_env: str = "TAXII_TOKEN", transport=None,
                timeout: int = 20) -> dict:
    base = str(url).rstrip("/")
    if not base.startswith(("http://", "https://")):
        return {"ok": False, "error": "taxii url must be http(s)"}
    target = f"{base}/collections/{collection}/objects/" if collection \
        else f"{base}/objects/"
    headers = {"Accept": "application/taxii+json;version=2.1"}
    token = os.environ.get(token_env) if token_env else None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if transport is not None:
        status_code, body = transport("GET", target, headers, None, timeout)
    else:
        request = urllib.request.Request(target, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as resp:  # nosec B310
                status_code = resp.status
                body = resp.read(16 << 20).decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)[:300]}
    try:
        doc = json.loads(body) if isinstance(body, (str, bytes)) else body
    except (json.JSONDecodeError, TypeError):
        return {"ok": False, "error": "taxii response is not JSON",
                "status": status_code}
    items = parse_stix(doc)
    return {"ok": 200 <= int(status_code) < 300, "status": status_code,
            "items": items, "count": len(items)}
