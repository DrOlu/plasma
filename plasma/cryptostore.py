"""Encryption at rest, key handling and signed air-gap bundles.

AES-256-GCM protects state files with a key from an explicit key file or
environment variable.  FIPS mode is a configuration signal using only
AES-GCM/SHA-256/Ed25519 primitives; this module does not claim a validated
cryptographic module.  Air-gap bundles carry files plus a signed manifest
for offline transfer.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import time
from pathlib import Path

from . import agentstate, signing

MAGIC = b"PLASMAENC1"
NONCE_BYTES = 12
KEY_BYTES = 32
AIRGAP_MANIFEST = "airgap-manifest.json"


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _aes():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM
    except ImportError as exc:  # pragma: no cover
        raise ValueError("cryptography is required for encryption") from exc


def generate_key(out_path=None, env_var: str = "PLASMA_STATE_KEY") -> dict:
    key = secrets.token_bytes(KEY_BYTES)
    if out_path:
        path = Path(out_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(key)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return {"ok": True, "path": str(path), "key_id":
                hashlib.sha256(key).hexdigest()[:16],
                "note": "key file stored 0600; keep it out of backups of state"}
    os.environ[env_var] = key.hex()
    return {"ok": True, "env_var": env_var,
            "key_id": hashlib.sha256(key).hexdigest()[:16],
            "key_hex": key.hex(),
            "note": "shown once; set the environment variable before encryption"}


def resolve_key(key_file=None, env_var: str = "PLASMA_STATE_KEY") -> bytes:
    raw = None
    if key_file:
        try:
            raw = Path(key_file).read_bytes().strip()
        except OSError as exc:
            raise ValueError(f"cannot read key file: {exc}") from exc
    elif os.environ.get(env_var):
        text = str(os.environ[env_var]).strip()
        try:
            raw = bytes.fromhex(text) if len(text) == KEY_BYTES * 2 else \
                text.encode("utf-8")
        except ValueError:
            raw = text.encode("utf-8")
    if not raw:
        raise ValueError("no encryption key: pass --key-file or set "
                         f"{env_var}")
    # Allow passphrase-like keys by deriving a fixed-length key.
    if len(raw) != KEY_BYTES:
        raw = hashlib.sha256(raw).digest()
    return raw


def encrypt_bytes(data: bytes, key: bytes) -> bytes:
    aes = _aes()
    nonce = secrets.token_bytes(NONCE_BYTES)
    ciphertext = aes(key).encrypt(nonce, data, MAGIC)
    return MAGIC + nonce + ciphertext


def decrypt_bytes(blob: bytes, key: bytes) -> bytes:
    aes = _aes()
    if not blob.startswith(MAGIC):
        raise ValueError("not a Plasma encrypted blob")
    nonce = blob[len(MAGIC):len(MAGIC) + NONCE_BYTES]
    ciphertext = blob[len(MAGIC) + NONCE_BYTES:]
    return aes(key).decrypt(nonce, ciphertext, MAGIC)


def encrypt_file(source, dest=None, key_file=None, env_var="PLASMA_STATE_KEY"):
    src = Path(source)
    if not src.exists():
        return {"ok": False, "error": "source not found"}
    key = resolve_key(key_file, env_var)
    target = Path(dest) if dest else src.with_name(src.name + ".enc")
    blob = encrypt_bytes(src.read_bytes(), key)
    target.write_bytes(blob)
    return {"ok": True, "source": str(src), "dest": str(target),
            "bytes": len(blob), "algorithm": "AES-256-GCM",
            "key_id": hashlib.sha256(key).hexdigest()[:16]}


def decrypt_file(source, dest=None, key_file=None,
                 env_var="PLASMA_STATE_KEY"):
    src = Path(source)
    if not src.exists():
        return {"ok": False, "error": "source not found"}
    key = resolve_key(key_file, env_var)
    try:
        data = decrypt_bytes(src.read_bytes(), key)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"decryption failed: {exc}"}
    target = Path(dest) if dest else src.with_name(
        src.name[:-4] if src.name.endswith(".enc") else src.name + ".dec")
    target.write_bytes(data)
    return {"ok": True, "source": str(src), "dest": str(target),
            "bytes": len(data), "algorithm": "AES-256-GCM"}


def status() -> dict:
    return {"ok": True, "encryption": "AES-256-GCM",
            "signing": "Ed25519", "hash": "SHA-256",
            "fips_mode": os.environ.get("PLASMA_FIPS_MODE", "").lower()
            in ("1", "true", "yes"),
            "note": "FIPS mode is a deployment signal; use a validated "
                    "cryptographic module where certification is required."}


def airgap_create(files: list[str], out_dir, private_key=None) -> dict:
    out = Path(out_dir)
    payload_dir = out / "files"
    out.mkdir(parents=True, exist_ok=True)
    payload_dir.mkdir(parents=True, exist_ok=True)
    entries = []
    for index, raw in enumerate(files[:500]):
        source = Path(raw)
        if not source.exists() or not source.is_file():
            return {"ok": False, "error": f"file not found: {raw}"}
        if source.stat().st_size > 128 * 1024 * 1024:
            return {"ok": False, "error": f"file too large: {raw}"}
        name = f"{index:03d}-{source.name}"
        target = payload_dir / name
        shutil.copy2(source, target)
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        entries.append({"name": name, "source": str(source),
                        "sha256": digest, "size": target.stat().st_size})
    manifest = {"schema": "plasma.airgap/1", "created_at": _now(),
                "files": entries}
    if private_key:
        manifest = signing.seal(manifest, private_key, field="signature")
    agentstate.write_json(out / AIRGAP_MANIFEST, manifest)
    return {"ok": True, "directory": str(out), "files": len(entries),
            "signed": bool(private_key),
            "manifest": str(out / AIRGAP_MANIFEST)}


def airgap_verify(bundle_dir, public_key=None) -> dict:
    directory = Path(bundle_dir)
    manifest_path = directory / AIRGAP_MANIFEST
    if not manifest_path.exists():
        return {"ok": False, "error": "manifest not found"}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": str(exc)}
    signed = bool(manifest.get("signature"))
    if public_key and signed:
        if not signing.verify(manifest, public_key, field="signature"):
            return {"ok": False, "error": "manifest signature invalid"}
    elif public_key and not signed:
        return {"ok": False, "error": "bundle is unsigned"}
    for entry in manifest.get("files") or []:
        target = directory / "files" / str(entry.get("name") or "")
        if not target.exists():
            return {"ok": False, "error": f"missing file: {entry.get('name')}"}
        if hashlib.sha256(target.read_bytes()).hexdigest() != entry.get("sha256"):
            return {"ok": False, "error": f"hash mismatch: {entry.get('name')}"}
    return {"ok": True, "files": len(manifest.get("files") or []),
            "signed": signed, "signature_valid": True if public_key else None}
