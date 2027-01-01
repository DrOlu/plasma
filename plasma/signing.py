"""Small Ed25519 signing helpers for enterprise artifacts.

Policy bundles, threat-intel feeds, compliance evidence and image provenance
are signed with Ed25519.  Keys are PEM files; private keys are written 0600.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path


class SigningError(ValueError):
    pass


def _require():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise SigningError("cryptography is required for signing") from exc
    return (InvalidSignature, serialization, Ed25519PrivateKey,
            Ed25519PublicKey)


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str).encode("utf-8")


def keygen(out_dir, name: str = "plasma-signing") -> dict:
    (_inv, serialization, Ed25519PrivateKey, _pub) = _require()
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    private_path = directory / f"{name}.key"
    public_path = directory / f"{name}.pub"
    private_path.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()))
    try:
        os.chmod(private_path, 0o600)
    except OSError:
        pass
    public_path.write_bytes(key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo))
    return {"ok": True, "private_key": str(private_path),
            "public_key": str(public_path)}


def _load_private(path):
    (_inv, serialization, Ed25519PrivateKey, _pub) = _require()
    try:
        key = serialization.load_pem_private_key(
            Path(path).read_bytes(), password=None)
    except (OSError, ValueError) as exc:
        raise SigningError(f"cannot load private key: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningError("private key must be Ed25519")
    return key


def _load_public(path):
    (_inv, serialization, _priv, Ed25519PublicKey) = _require()
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
    except (OSError, ValueError) as exc:
        raise SigningError(f"cannot load public key: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise SigningError("public key must be Ed25519")
    return key


def sign_bytes(data: bytes, private_key_path) -> str:
    key = _load_private(private_key_path)
    return base64.b64encode(key.sign(data)).decode("ascii")


def verify_bytes(data: bytes, signature: str, public_key_path) -> bool:
    (InvalidSignature, _ser, _priv, _pub) = _require()
    try:
        sig = base64.b64decode(str(signature), validate=True)
        _load_public(public_key_path).verify(sig, data)
        return True
    except (InvalidSignature, ValueError, TypeError, SigningError):
        return False


def seal(doc: dict, private_key_path, field: str = "signature") -> dict:
    """Return a copy of doc with an Ed25519 signature over the body."""
    if not isinstance(doc, dict):
        raise SigningError("document must be an object")
    body = {key: value for key, value in doc.items() if key != field}
    out = dict(body)
    out[field] = {
        "algorithm": "ed25519",
        "value": sign_bytes(canonical(body), private_key_path),
    }
    return out


def verify(doc: dict, public_key_path, field: str = "signature") -> bool:
    if not isinstance(doc, dict) or not isinstance(doc.get(field), dict):
        return False
    signature = doc[field].get("value")
    body = {key: value for key, value in doc.items() if key != field}
    return verify_bytes(canonical(body), signature, public_key_path)
