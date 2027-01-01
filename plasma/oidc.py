"""OpenID Connect authorization-code flow with PKCE and JWKS verification.

Depends only on the standard library and ``cryptography`` for RS256.  The
console uses these helpers for browser SSO; unit tests can inject an HTTP
transport and a local mock IdP without network access.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import urllib.parse
import urllib.request

ALLOWED_ALGS = ("RS256", "RS384", "RS512")
CLOCK_SKEW = 120


class OidcError(ValueError):
    pass


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def pkce_pair() -> tuple[str, str]:
    verifier = _b64url(secrets.token_bytes(48))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def _http(method, url, headers=None, body=None, timeout=10):
    parsed = urllib.parse.urlsplit(str(url))
    if parsed.scheme not in ("http", "https"):
        raise OidcError("OIDC URL must use http or https")
    request = urllib.request.Request(
        str(url), data=body, headers=dict(headers or {}),
        method=str(method or "GET").upper())
    with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310
        return response.status, response.read(2 << 20)


def _decode_body(body):
    if isinstance(body, (dict, list)):
        return body
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    try:
        return json.loads(body)
    except (TypeError, json.JSONDecodeError) as exc:
        raise OidcError(f"OIDC endpoint returned non-JSON: {exc}") from exc


def discover(issuer: str, metadata_url: str | None = None,
             transport=None) -> dict:
    issuer = str(issuer or "").rstrip("/")
    url = metadata_url or f"{issuer}/.well-known/openid-configuration"
    sender = transport or _http
    status, body = sender("GET", url, {"Accept": "application/json"}, None, 10)
    if not 200 <= int(status) < 300:
        raise OidcError(f"discovery failed with HTTP {status}")
    doc = _decode_body(body)
    required = ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")
    for key in required:
        if not doc.get(key):
            raise OidcError(f"discovery document missing {key}")
    if str(doc["issuer"]).rstrip("/") != issuer:
        raise OidcError("discovery issuer mismatch")
    return doc


def authorization_url(metadata: dict, client_id: str, redirect_uri: str,
                      state: str, nonce: str, verifier: str,
                      scope: str = "openid email profile") -> str:
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    params = {
        "response_type": "code", "client_id": client_id,
        "redirect_uri": redirect_uri, "scope": scope,
        "state": state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256",
    }
    return metadata["authorization_endpoint"] + "?" + urllib.parse.urlencode(
        params)


def exchange_code(metadata: dict, client_id: str, code: str,
                  redirect_uri: str, verifier: str,
                  client_secret: str | None = None, transport=None) -> dict:
    sender = transport or _http
    form = {
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": redirect_uri, "client_id": client_id,
        "code_verifier": verifier,
    }
    headers = {"Content-Type": "application/x-www-form-urlencoded",
               "Accept": "application/json"}
    if client_secret:
        form["client_secret"] = client_secret
    status, body = sender(
        "POST", metadata["token_endpoint"], headers,
        urllib.parse.urlencode(form).encode("utf-8"), 10)
    if not 200 <= int(status) < 300:
        raise OidcError(f"token endpoint failed with HTTP {status}")
    doc = _decode_body(body)
    if not doc.get("id_token"):
        raise OidcError("token response has no id_token")
    return doc


def _rsa_public_key(jwk: dict):
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers
    if jwk.get("kty") != "RSA":
        raise OidcError("only RSA JWKS keys are supported")
    try:
        n = int.from_bytes(_b64url_decode(jwk["n"]), "big")
        e = int.from_bytes(_b64url_decode(jwk["e"]), "big")
    except (KeyError, ValueError) as exc:
        raise OidcError("invalid RSA JWK") from exc
    return RSAPublicNumbers(e, n).public_key()


def verify_id_token(token: str, metadata: dict, jwks: dict | None = None,
                    transport=None, nonce: str | None = None,
                    client_id: str | None = None,
                    issuer: str | None = None) -> dict:
    try:
        header_b64, payload_b64, signature_b64 = str(token).split(".")
    except ValueError as exc:
        raise OidcError("malformed JWT") from exc
    header = json.loads(_b64url_decode(header_b64))
    payload = json.loads(_b64url_decode(payload_b64))
    alg = str(header.get("alg") or "")
    if alg not in ALLOWED_ALGS:
        raise OidcError(f"unsupported id_token alg: {alg}")
    if jwks is None:
        sender = transport or _http
        status, body = sender("GET", metadata["jwks_uri"],
                              {"Accept": "application/json"}, None, 10)
        if not 200 <= int(status) < 300:
            raise OidcError(f"JWKS fetch failed with HTTP {status}")
        jwks = _decode_body(body)
    candidates = [key for key in (jwks.get("keys") or [])
                  if key.get("use", "sig") == "sig"]
    kid = header.get("kid")
    if kid:
        candidates = [key for key in candidates if key.get("kid") == kid]
    if not candidates:
        raise OidcError("no matching JWKS key")
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    algorithms = {"RS256": hashes.SHA256(), "RS384": hashes.SHA384(),
                  "RS512": hashes.SHA512()}
    signed = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = _b64url_decode(signature_b64)
    verified = False
    for jwk in candidates:
        try:
            _rsa_public_key(jwk).verify(signature, signed,
                                       padding.PKCS1v15(),
                                       algorithms[alg])
            verified = True
            break
        except (InvalidSignature, ValueError, OidcError):
            continue
    if not verified:
        raise OidcError("id_token signature invalid")
    now = time.time()
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or exp < now - CLOCK_SKEW:
        raise OidcError("id_token expired")
    expected_issuer = str(issuer or metadata.get("issuer") or "").rstrip("/")
    if expected_issuer and str(payload.get("iss") or "").rstrip("/") != expected_issuer:
        raise OidcError("id_token issuer mismatch")
    if client_id:
        audience = payload.get("aud")
        audiences = audience if isinstance(audience, list) else [audience]
        if client_id not in audiences:
            raise OidcError("id_token audience mismatch")
    if nonce is not None and payload.get("nonce") != nonce:
        raise OidcError("id_token nonce mismatch")
    return payload


def claims_to_identity(claims: dict, group_roles: dict | None = None,
                       default_roles: list[str] | None = None) -> dict:
    email = str(claims.get("email") or claims.get("preferred_username")
                or claims.get("sub") or "").strip()
    if not email:
        raise OidcError("id_token has no usable identity")
    name = str(claims.get("name") or email)[:160]
    roles: list[str] = []
    groups = claims.get("groups") or claims.get("roles") or []
    if isinstance(groups, str):
        groups = [groups]
    mapping = group_roles or {}
    for group in groups:
        for role in mapping.get(str(group), []):
            if role not in roles:
                roles.append(role)
    if not roles:
        roles = list(default_roles or ["viewer"])
    if "sub" in claims:
        pass
    return {"email": email, "name": name, "roles": roles,
            "subject": str(claims.get("sub") or email)}
