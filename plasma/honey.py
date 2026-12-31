"""Honey bait: zero-signature tripwires for unknown attacks.

A zero-day does not need to look malicious to touch something it should not.
This module deploys believable, harmless bait files and records their
basenames and fake identities in a bounded manifest.  Any later event that
references a bait name, marker or fake identity is a high-confidence
deception hit — the attacker did not need a known signature to reveal
itself.

The bait contains no working credentials or network callbacks.  It is safe
to deploy on a host, and the manifest is hash-sealed.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import time
from pathlib import Path

from . import agentstate

SCHEMA = 1
MANIFEST_FILE = "honey-manifest.json"
MAX_FILES = 12
MAX_ROWS = 5000


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _sha256(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()


def manifest_path(root) -> Path:
    return agentstate.base(root) / MANIFEST_FILE


def _bait_files(token: str) -> list[dict]:
    """Return plausible bait files.  None can actually authenticate."""
    files = [
        {
            "name": "vpn-onboard.cmd",
            "body": (
                "@echo off\r\n"
                "rem Corporate VPN onboarding helper\r\n"
                f"rem support-ref: {token}-vpn\r\n"
                "echo Opening VPN portal...\r\n"
                "rem No network action is performed by this bait file.\r\n"
            ),
        },
        {
            "name": "svc-backup.ps1",
            "body": (
                "# Nightly backup helper (bait)\n"
                f"# marker: {token}-backup\n"
                "# This script intentionally performs no action.\n"
                "Write-Output 'Backup helper is not configured'\n"
            ),
        },
        {
            "name": "cloud-keys.json",
            "body": json.dumps({
                "_comment": f"bait credential file {token}",
                "access_key_id": "AKIA" + secrets.token_hex(8).upper(),
                "secret_access_key": "honey-" + secrets.token_hex(16),
                "region": "us-east-1",
            }, indent=2) + "\n",
        },
        {
            "name": "credentials.txt",
            "body": (
                "portal=https://vpn.invalid.example/login\n"
                "username=CORP\\svc-backup\n"
                "password=not-a-real-password-" + secrets.token_hex(6) + "\n"
                f"marker={token}-credential\n"
            ),
        },
    ]
    return files


def deploy(root, directory=None) -> dict:
    root = Path(root)
    target = Path(directory) if directory else root / "honey"
    target.mkdir(parents=True, exist_ok=True)
    token = "PLASMA-HONEY-" + secrets.token_hex(4).upper()
    entries = []
    for item in _bait_files(token)[:MAX_FILES]:
        path = target / item["name"]
        path.write_text(item["body"], encoding="utf-8")
        entries.append({
            "name": item["name"],
            "path": str(path.resolve()),
            "sha256": _sha256(item["body"]),
            "markers": [token, f"{token}-vpn", f"{token}-backup",
                        f"{token}-credential"],
        })
    manifest = {
        "schema": SCHEMA,
        "generated_at": _now(),
        "token": token,
        "directory": str(target.resolve()).lower(),
        "files": entries,
        "usernames": ["corp\\svc-backup"],
        "fake_domains": ["vpn.invalid.example"],
    }
    body = {key: value for key, value in manifest.items()}
    manifest["integrity"] = {
        "sha256": hashlib.sha256(json.dumps(
            body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    }
    agentstate.write_json(manifest_path(root), manifest)
    return {"ok": True, "directory": str(target), "files": len(entries),
            "manifest": str(manifest_path(root)), "token": token}


def load_manifest(root) -> dict | None:
    doc = agentstate.read_json(manifest_path(root), None)
    if not isinstance(doc, dict):
        return None
    return doc


def status(root) -> dict:
    doc = load_manifest(root)
    if not doc:
        return {"ok": True, "deployed": False, "files": 0}
    return {
        "ok": True, "deployed": True, "generated_at": doc.get("generated_at"),
        "files": len(doc.get("files") or []),
        "usernames": doc.get("usernames") or [],
        "directory": str(Path((doc.get("files") or [{}])[0].get("path")
                              or "").parent) if doc.get("files") else None,
    }


def scan_rows(rows: list[dict], root=None, manifest: dict | None = None) -> list[dict]:
    """Return bait hits for already-loaded event rows.

    Matching is by exact basename, bait marker, fake username or fake domain.
    A normal user opening a file with a common name is not a hit; the
    per-deployment random marker makes accidental matches negligible.
    """
    doc = manifest if isinstance(manifest, dict) else load_manifest(root)
    if not doc:
        return []
    by_name: dict[str, dict] = {}
    markers = []
    bait_paths = []
    for item in doc.get("files") or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").lower()
        if name:
            by_name[name] = item
        if item.get("path"):
            bait_paths.append(str(item["path"]).replace("\\", "/").lower())
        for marker in item.get("markers") or []:
            markers.append(str(marker).lower())
    usernames = {str(u).lower() for u in (doc.get("usernames") or [])}
    domains = {str(d).lower() for d in (doc.get("fake_domains") or [])}
    hits: list[dict] = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        values = [str(value) for key, value in row.items()
                  if isinstance(value, (str, int, float))]
        blob = " ".join(values).replace("\\", "/").lower()
        matched = None
        # A bare basename such as credentials.txt is too common to match.
        # Require the full bait path or the per-deployment marker.
        for path in bait_paths:
            if path and path in blob:
                matched = f"bait file {path.rsplit('/', 1)[-1]}"
                break
        if not matched:
            for marker in markers:
                if marker and marker in blob:
                    matched = f"bait marker {marker}"
                    break
        if not matched:
            user = str(row.get("user") or "").strip().lower()
            if user in usernames:
                matched = f"fake honey identity {user}"
        if not matched:
            for domain in domains:
                if domain and domain in blob:
                    matched = f"fake honey domain {domain}"
                    break
        if matched:
            hits.append({
                "row_index": index,
                "pid": row.get("pid"),
                "ts": row.get("ts"),
                "reason": matched,
                "score": 10.0,
                "row": row,
            })
    return hits[:MAX_ROWS]
