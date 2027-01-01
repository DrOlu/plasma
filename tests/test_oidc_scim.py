"""OIDC authorization-code flow, JWKS verification and SCIM endpoints."""

from __future__ import annotations

import base64
import json
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from plasma import console, oidc, rbac


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _rsa_material():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()

    def enc(number: int) -> str:
        length = (number.bit_length() + 7) // 8
        return _b64(number.to_bytes(length, "big"))

    jwk = {"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
           "n": enc(numbers.n), "e": enc(numbers.e)}
    return key, jwk


def _jwt(key, claims, header=None):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    header = header or {"alg": "RS256", "kid": "k1", "typ": "JWT"}
    h = _b64(json.dumps(header, separators=(",", ":")).encode())
    p = _b64(json.dumps(claims, separators=(",", ":")).encode())
    signature = key.sign(f"{h}.{p}".encode(),
                         padding.PKCS1v15(), hashes.SHA256())
    return f"{h}.{p}.{_b64(signature)}"


def _metadata(base="https://idp.example"):
    return {"issuer": base,
            "authorization_endpoint": base + "/authorize",
            "token_endpoint": base + "/token",
            "jwks_uri": base + "/jwks"}


def test_oidc_discovery_pkce_token_verify_and_claims():
    key, jwk = _rsa_material()
    meta = _metadata()
    seen = {}

    def transport(method, url, headers, body, timeout):
        if url.endswith("/.well-known/openid-configuration"):
            return 200, json.dumps(meta)
        if url.endswith("/jwks"):
            return 200, json.dumps({"keys": [jwk]})
        if url.endswith("/token"):
            form = urllib.parse.parse_qs(body.decode())
            seen["form"] = form
            now = int(time.time())
            token = _jwt(key, {
                "iss": meta["issuer"], "aud": "plasma-web",
                "sub": "user-1", "email": "alice@example.com",
                "name": "Alice", "groups": ["soc-admins"],
                "nonce": "n1", "exp": now + 300, "iat": now,
            })
            return 200, json.dumps({"id_token": token,
                                    "access_token": "at"})
        return 404, "{}"

    discovered = oidc.discover(meta["issuer"], transport=transport)
    assert discovered["jwks_uri"].endswith("/jwks")
    verifier, challenge = oidc.pkce_pair()
    url = oidc.authorization_url(discovered, "plasma-web",
                                 "https://console.example/sso/callback",
                                 "s1", "n1", verifier)
    parsed = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    assert parsed["code_challenge"][0] == challenge
    assert parsed["code_challenge_method"][0] == "S256"
    assert parsed["state"][0] == "s1" and parsed["nonce"][0] == "n1"
    tokens = oidc.exchange_code(discovered, "plasma-web", "code-1",
                                "https://console.example/sso/callback",
                                verifier, transport=transport)
    assert seen["form"]["code_verifier"][0] == verifier
    claims = oidc.verify_id_token(tokens["id_token"], discovered,
                                  transport=transport, nonce="n1",
                                  client_id="plasma-web")
    assert claims["email"] == "alice@example.com"
    identity = oidc.claims_to_identity(
        claims, {"soc-admins": ["admin"]}, ["viewer"])
    assert identity["roles"] == ["admin"]
    assert identity["email"] == "alice@example.com"
    with pytest.raises(oidc.OidcError):
        oidc.verify_id_token(tokens["id_token"], discovered,
                             transport=transport, nonce="wrong")
    with pytest.raises(oidc.OidcError):
        oidc.verify_id_token(tokens["id_token"], discovered,
                             transport=transport, client_id="other")
    # tampered payload
    parts = tokens["id_token"].split(".")
    parts[1] = _b64(json.dumps({**claims, "email": "evil@example.com"}).encode())
    with pytest.raises(oidc.OidcError):
        oidc.verify_id_token(".".join(parts), discovered, jwks={"keys": [jwk]},
                             client_id="plasma-web", nonce="n1")
    # expired
    expired = _jwt(key, {**claims, "exp": int(time.time()) - 3600})
    with pytest.raises(oidc.OidcError):
        oidc.verify_id_token(expired, discovered, jwks={"keys": [jwk]},
                             client_id="plasma-web", nonce="n1")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def test_console_oidc_login_callback_and_scim(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    admin = rbac.init(root)
    key, jwk = _rsa_material()
    meta = _metadata()
    holder = {}

    def transport(method, url, headers, body, timeout):
        if url.endswith("openid-configuration"):
            return 200, json.dumps(meta)
        if url.endswith("/jwks"):
            return 200, json.dumps({"keys": [jwk]})
        if url.endswith("/token"):
            now = int(time.time())
            token = _jwt(key, {
                "iss": meta["issuer"], "aud": "plasma-web",
                "sub": "oidc-alice", "email": "alice@example.com",
                "name": "Alice", "groups": ["soc-admins"],
                "nonce": holder["nonce"], "exp": now + 300,
            })
            return 200, json.dumps({"id_token": token})
        return 404, "{}"

    configured = rbac.configure_sso(
        root, "oidc", meta["issuer"], "plasma-web",
        group_roles={"soc-admins": ["admin"]}, default_role="viewer",
        redirect_uri="")
    assert configured["ok"]
    server = console.make_server(root, "127.0.0.1", 0,
                                 oidc_transport=transport,
                                 oidc_metadata=meta)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        try:
            opener.open(base + "/sso/login", timeout=5)
            raise AssertionError("expected redirect")
        except urllib.error.HTTPError as exc:
            assert exc.code == 302
            location = exc.headers["Location"]
        params = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)
        assert params["code_challenge_method"][0] == "S256"
        holder["nonce"] = params["nonce"][0]
        state = params["state"][0]
        try:
            opener.open(base + "/sso/callback?code=abc&state=" +
                        urllib.parse.quote(state), timeout=5)
            raise AssertionError("expected redirect")
        except urllib.error.HTTPError as exc:
            assert exc.code == 302
            cookie = exc.headers["Set-Cookie"].split(";", 1)[0]
        req = urllib.request.Request(base + "/api/status",
                                     headers={"Cookie": cookie})
        with urllib.request.urlopen(req, timeout=5) as response:
            body = json.loads(response.read().decode())
            assert body["principal"]["name"] == "Alice"
            assert body["principal"]["roles"] == ["admin"]
        # bad state fails
        try:
            opener.open(base + "/sso/callback?code=abc&state=wrong", timeout=5)
            raise AssertionError("expected 400")
        except urllib.error.HTTPError as exc:
            assert exc.code == 400

        # SCIM endpoints
        scim = rbac.set_scim_token(root)
        req = urllib.request.Request(
            base + "/scim/v2/Users",
            headers={"Authorization": "Bearer " + scim["token"]})
        with urllib.request.urlopen(req, timeout=5) as response:
            users = json.loads(response.read().decode())
            assert users["totalResults"] >= 2
        req = urllib.request.Request(
            base + "/scim/v2/Users", method="POST",
            headers={"Authorization": "Bearer " + scim["token"],
                     "Content-Type": "application/json"},
            data=json.dumps({"userName": "bob", "emails": [
                {"value": "bob@example.com"}], "active": True,
                "roles": ["analyst"]}).encode())
        with urllib.request.urlopen(req, timeout=5) as response:
            assert response.status == 201
            assert json.loads(response.read().decode())["created"] == 1
        try:
            urllib.request.urlopen(base + "/scim/v2/Users", timeout=5)
            raise AssertionError("expected 401")
        except urllib.error.HTTPError as exc:
            assert exc.code == 401
    finally:
        server.shutdown()
        server.server_close()
