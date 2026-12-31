"""Cross-host behavioural vaccines (privacy-preserving, lake-less).

A zero-day that recurs across the estate has a behavioural shape even when
it has no hash or signature.  Each host reduces risky causal sequences to a
64-bit SimHash, splits it into LSH bands, and ships only those 16-byte
fingerprints in its normal estate ledger.  The desk looks for the same
fingerprint on two or more hosts and emits a shared-behaviour finding.

Raw events, command lines, paths, users and addresses never leave the host.
"""

from __future__ import annotations

import hashlib
import time
from collections import Counter

BANDS = 4
BAND_BITS = 16
MAX_FINGERPRINTS = 64
MAX_ESTATE_FINGERPRINTS = 512
MIN_HOSTS = 2


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _hash64(value: str) -> int:
    digest = hashlib.blake2b(value.encode("utf-8", "replace"),
                             digest_size=8).digest()
    return int.from_bytes(digest, "big")


def simhash(tokens: list[str]) -> int:
    """64-bit SimHash over normalised behaviour tokens."""
    weights = [0] * 64
    for token in tokens:
        value = _hash64(token)
        for bit in range(64):
            weights[bit] += 1 if (value >> bit) & 1 else -1
    out = 0
    for bit, weight in enumerate(weights):
        if weight > 0:
            out |= 1 << bit
    return out


def bands(value: int) -> list[int]:
    mask = (1 << BAND_BITS) - 1
    return [(value >> (index * BAND_BITS)) & mask for index in range(BANDS)]


def _risky_tokens(row: dict, atoms: list[str]) -> list[str]:
    from . import zeroday
    from .profile import _image, _parent

    image, parent = _image(row), _parent(row)
    tokens = [str(atom) for atom in atoms if str(atom).startswith(
        ("img:", "par:", "edge:", "cmd:", "dst:", "reg:", "file:"))]
    text = " ".join(str(row.get(key) or "") for key in (
        "cmdline", "command_line", "image_path", "process_path",
        "file_path", "registry_path", "description")).lower()
    if any(term in text for term in zeroday.CREDENTIAL_TERMS):
        tokens.append("motif:credential_access")
    if any(term in text for term in zeroday.PERSISTENCE_TERMS):
        tokens.append("motif:persistence_write")
    if zeroday._is_user_writable(row.get("image_path") or image):
        tokens.append("motif:user_writable_exec")
    if parent and image:
        tokens.append(f"edge:{parent}>{image}")
    if len(tokens) < 2:
        return []
    # Only share sequences carrying at least one risk marker.
    risk_terms = zeroday.CREDENTIAL_TERMS + zeroday.PERSISTENCE_TERMS
    if not any(term in text for term in risk_terms) and not \
            zeroday._is_user_writable(row.get("image_path") or image) and \
            not row.get("dest_ip"):
        return []
    return sorted(set(tokens))[:24]


def build(rows: list[dict], host: str, window_minutes: int = 0) -> dict:
    """Build a host's bounded vaccine block from already-loaded rows."""
    counts: Counter = Counter()
    motifs: dict[str, list[str]] = {}
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        try:
            from . import zeroday
            atoms = zeroday.behavior_atoms(row)
        except (KeyError, TypeError, ValueError):
            continue
        tokens = _risky_tokens(row, atoms)
        if not tokens:
            continue
        value = simhash(tokens)
        key = f"{value:016x}"
        counts[key] += 1
        if key not in motifs:
            motifs[key] = [token for token in tokens
                           if token.startswith("motif:")][:4]
    fingerprints = []
    for key, count in sorted(counts.items(), key=lambda item: (-item[1],
                                                               item[0]))[:MAX_FINGERPRINTS]:
        value = int(key, 16)
        fingerprints.append({
            "hash": key,
            "bands": [f"{band:04x}" for band in bands(value)],
            "count": int(count),
            "motifs": motifs.get(key, []),
        })
    return {
        "host": host,
        "generated_at": _now(),
        "window_minutes": int(window_minutes),
        "fingerprints": fingerprints,
        "truncated": max(0, len(counts) - len(fingerprints)),
    }


def merge(blocks: list[dict]) -> dict:
    """Merge per-host vaccine blocks; bounded by MAX_ESTATE_FINGERPRINTS."""
    merged: dict[str, dict] = {}
    for block in blocks or []:
        if not isinstance(block, dict):
            continue
        host = str(block.get("host") or "")
        for item in block.get("fingerprints") or []:
            if not isinstance(item, dict):
                continue
            key = str(item.get("hash") or "").strip().lower()
            if len(key) != 16:
                continue
            entry = merged.setdefault(key, {
                "hosts": {}, "bands": item.get("bands") or [],
                "motifs": list(item.get("motifs") or []),
            })
            if host:
                entry["hosts"][host] = int(item.get("count") or 0)
            for motif in item.get("motifs") or []:
                if motif not in entry["motifs"] and len(entry["motifs"]) < 8:
                    entry["motifs"].append(motif)
    ordered = sorted(merged.items(),
                     key=lambda kv: (-len(kv[1]["hosts"]), kv[0]))
    return {key: value for key, value in
            ordered[:MAX_ESTATE_FINGERPRINTS]}


def findings(estate: dict, min_hosts: int = MIN_HOSTS) -> list[dict]:
    """Find fingerprints repeated on at least two hosts."""
    vaccines = estate.get("vaccines") if isinstance(estate, dict) else None
    if not isinstance(vaccines, dict):
        return []
    out = []
    for key, entry in vaccines.items():
        if not isinstance(entry, dict):
            continue
        hosts = entry.get("hosts") or {}
        if len(hosts) < max(MIN_HOSTS, int(min_hosts)):
            continue
        motifs = list(entry.get("motifs") or [])
        high = any(m in ("motif:credential_access",
                         "motif:persistence_write") for m in motifs)
        out.append({
            "type": "estate_shared_behaviour",
            "key": f"vaccine:{key}",
            "score": 9 if high else 8,
            "fingerprint": key,
            "hosts": sorted(hosts),
            "host_count": len(hosts),
            "motifs": motifs,
            "detail": (f"the same risky behaviour fingerprint appeared on "
                       f"{len(hosts)} hosts: {', '.join(sorted(hosts))[:200]}"),
        })
    return out
