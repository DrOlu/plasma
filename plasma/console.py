"""Lightweight enterprise console: RBAC web UI and JSON control plane.

The console is a read/control plane over bounded local/estate state.  It
never stores raw events: status, inbox findings and approval queues are
read from the existing Plasma files.  Authentication is a local RBAC token
or an identity-provider front (SSO metadata is exposed for the proxy).
"""

from __future__ import annotations

import html
import json
import os
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import __version__, agentstate, oidc, rbac

COOKIE = "plasma_session"
MAX_BODY = 256 * 1024


def _json_response(handler, code: int, body: dict, cookie: str | None = None):
    data = json.dumps(body, default=str).encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("X-Frame-Options", "DENY")
    handler.send_header("Referrer-Policy", "no-referrer")
    if cookie:
        handler.send_header("Set-Cookie",
                            f"{COOKIE}={cookie}; HttpOnly; SameSite=Lax; Path=/")
    handler.end_headers()
    handler.wfile.write(data)


def _html(handler, code: int, body: str):
    data = body.encode("utf-8")
    handler.send_response(code)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("X-Frame-Options", "DENY")
    handler.send_header("Content-Security-Policy",
                        "default-src 'self'; script-src 'unsafe-inline'; "
                        "style-src 'unsafe-inline'")
    handler.end_headers()
    handler.wfile.write(data)


def _cookie_session(handler) -> str | None:
    raw = handler.headers.get("Cookie") or ""
    for part in raw.split(";"):
        name, _, value = part.strip().partition("=")
        if name == COOKIE and value:
            return value
    return None


def _state_summary(root) -> dict:
    base = Path(root)
    estate_doc = agentstate.read_json(base / "estate" / "estate.json", None)
    if not isinstance(estate_doc, dict):
        estate_doc = agentstate.read_json(base / "estate.json", None)
    if isinstance(estate_doc, dict):
        estate = {
            "hosts": len(estate_doc.get("hosts") or {}),
            "users": len(estate_doc.get("users") or {}),
            "findings": len(estate_doc.get("findings") or []),
        }
    else:
        estate = {"hosts": 0, "users": 0, "findings": 0}
    try:
        from . import inbox
        stats = inbox.stats(root)
    except Exception:  # noqa: BLE001
        stats = {"total": 0}
    return {"version": __version__, "estate": estate, "inbox": stats,
            "host": "local"}


def dashboard_html(principal: dict | None) -> str:
    if not principal:
        return """<!doctype html><html><head><title>Plasma Console</title>
<style>body{font-family:system-ui;background:#0f172a;color:#e2e8f0;padding:40px}
input,button{font-size:16px;padding:10px;margin:4px 0;width:320px}
.card{background:#1e293b;padding:24px;border-radius:10px;max-width:380px}</style></head>
<body><div class="card"><h1>Plasma Console</h1>
<p>Sign in with a Plasma RBAC token.</p>
<input id="token" type="password" placeholder="pls_...">
<button onclick="login()">Sign in</button><p id="msg"></p></div>
<script>async function login(){const r=await fetch('/api/login',{method:'POST',
headers:{'Content-Type':'application/json'},body:JSON.stringify({token:document.getElementById('token').value})});
const j=await r.json(); if(j.ok){location.reload()}else{document.getElementById('msg').textContent=j.error||'login failed'}}</script>
</body></html>"""
    name = html.escape(str(principal.get("name") or "user"))
    roles = html.escape(", ".join(principal.get("roles") or []))
    return f"""<!doctype html><html><head><title>Plasma Console</title>
<style>body{{font-family:system-ui;background:#0f172a;color:#e2e8f0;padding:28px}}
.cards{{display:flex;gap:16px;flex-wrap:wrap}}.card{{background:#1e293b;padding:18px;border-radius:10px;min-width:190px}}
pre{{background:#111827;padding:16px;border-radius:8px;overflow:auto}}</style></head>
<body><h1>Plasma Console</h1><p>Signed in as <b>{name}</b> ({roles})</p>
<div class="cards"><div class="card"><h3>Status</h3><pre id="status">loading…</pre></div>
<div class="card"><h3>Findings</h3><pre id="findings">loading…</pre></div>
<div class="card"><h3>Approvals</h3><pre id="approvals">loading…</pre></div></div>
<button onclick="load()">Refresh</button> <button onclick="logout()">Sign out</button>
<script>
async function load(){{for(const [id,url] of [['status','/api/status'],['findings','/api/findings'],['approvals','/api/approvals']]){{const r=await fetch(url);document.getElementById(id).textContent=JSON.stringify(await r.json(),null,2)}}}}
async function logout(){{await fetch('/api/logout',{{method:'POST'}});location.reload()}}
load();
</script></body></html>"""


def _redirect(handler, location: str, cookie: str | None = None):
    handler.send_response(302)
    handler.send_header("Location", location)
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    if cookie:
        handler.send_header("Set-Cookie",
                            f"{COOKIE}={cookie}; HttpOnly; SameSite=Lax; Path=/")
    handler.end_headers()


def make_handler(root, oidc_transport=None, oidc_metadata=None):
    pending = {}
    pending_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        server_version = f"PlasmaConsole/{__version__}"

        def log_message(self, fmt, *args):  # keep stdout quiet
            return

        def _principal(self):
            session = _cookie_session(self)
            principal = rbac.verify_session(root, session) if session else None
            if principal:
                return principal
            auth = self.headers.get("Authorization") or ""
            if auth.lower().startswith("bearer "):
                return rbac.authenticate(root, auth.split(" ", 1)[1].strip())
            return None

        def _require(self, permission: str):
            principal = self._principal()
            if not principal:
                _json_response(self, 401, {"ok": False, "error": "unauthenticated"})
                return None
            if permission not in principal.get("permissions", []):
                _json_response(self, 403, {"ok": False,
                                           "error": "permission denied",
                                           "permission": permission})
                return None
            return principal

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path == "/":
                _html(self, 200, dashboard_html(self._principal()))
                return
            if parsed.path == "/healthz":
                _json_response(self, 200, {"ok": True, "version": __version__})
                return
            if parsed.path == "/api/status":
                principal = self._require("read")
                if not principal:
                    return
                _json_response(self, 200, {"ok": True, "principal": principal,
                                           **_state_summary(root)})
                return
            if parsed.path == "/api/findings":
                principal = self._require("read")
                if not principal:
                    return
                try:
                    from . import inbox
                    items = inbox.list_items(root, limit=100)
                except Exception as exc:  # noqa: BLE001
                    items = {"items": [], "error": str(exc)[:200]}
                _json_response(self, 200, {"ok": True, **items})
                return
            if parsed.path == "/api/approvals":
                principal = self._require("read")
                if not principal:
                    return
                try:
                    from . import enforce
                    pending = enforce.pending(root)
                except Exception as exc:  # noqa: BLE001
                    pending = {"count": 0, "pending": [], "error": str(exc)[:200]}
                _json_response(self, 200, {"ok": True, **pending})
                return
            if parsed.path == "/api/sso":
                _json_response(self, 200, rbac.sso_status(root))
                return
            if parsed.path == "/sso/login":
                self._sso_login()
                return
            if parsed.path == "/sso/callback":
                self._sso_callback(parsed)
                return
            if parsed.path in ("/scim/v2/Users", "/scim/v2/Users/"):
                if not self._scim_auth():
                    return
                users = rbac.list_users(root).get("users") or []
                resources = []
                for user in users:
                    resources.append({
                        "id": user["id"], "userName": user["name"],
                        "name": {"formatted": user["name"]},
                        "emails": ([{"value": user["email"], "primary": True}]
                                   if user.get("email") else []),
                        "active": not user.get("disabled"),
                        "roles": user.get("roles") or [],
                    })
                _json_response(self, 200, {
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                    "totalResults": len(resources),
                    "startIndex": 1, "itemsPerPage": len(resources),
                    "Resources": resources})
                return
            _json_response(self, 404, {"ok": False, "error": "not found"})

        def _scim_auth(self):
            auth = self.headers.get("Authorization") or ""
            token = auth.split(" ", 1)[1].strip() if auth.lower().startswith(
                "bearer ") else None
            if not rbac.scim_authorized(root, token):
                _json_response(self, 401, {"ok": False,
                                           "error": "invalid SCIM token"})
                return False
            return True

        def _sso_login(self):
            config = rbac.sso_config(root)
            if not config.get("enabled") or config.get("provider") != "oidc":
                _json_response(self, 400, {"ok": False,
                                           "error": "OIDC SSO is not enabled"})
                return
            try:
                metadata = oidc_metadata or oidc.discover(
                    config["issuer"], config["metadata_url"] or None,
                    transport=oidc_transport)
                state = oidc._b64url(os.urandom(24))
                nonce = oidc._b64url(os.urandom(24))
                verifier, _challenge = oidc.pkce_pair()
                redirect = config["redirect_uri"]
                if not redirect:
                    host = self.headers.get("Host") or "127.0.0.1"
                    scheme = "https" if config.get("redirect_uri", "").startswith(
                        "https") else "http"
                    redirect = f"{scheme}://{host}/sso/callback"
                url = oidc.authorization_url(
                    metadata, config["client_id"], redirect, state, nonce,
                    verifier, scope=config.get("scopes") or
                    "openid email profile")
                with pending_lock:
                    pending[state] = {"verifier": verifier, "nonce": nonce,
                                      "redirect": redirect,
                                      "created": time.time()}
                    for key in list(pending):
                        if time.time() - pending[key]["created"] > 600:
                            pending.pop(key, None)
                _redirect(self, url)
            except Exception as exc:  # noqa: BLE001
                _json_response(self, 400, {"ok": False,
                                           "error": str(exc)[:300]})

        def _sso_callback(self, parsed):
            params = parse_qs(parsed.query)
            state = (params.get("state") or [""])[0]
            code = (params.get("code") or [""])[0]
            with pending_lock:
                record = pending.pop(state, None)
            if not record or not code:
                _json_response(self, 400, {"ok": False,
                                           "error": "invalid SSO state"})
                return
            config = rbac.sso_config(root)
            try:
                metadata = oidc_metadata or oidc.discover(
                    config["issuer"], config["metadata_url"] or None,
                    transport=oidc_transport)
                secret_env = config.get("client_secret_env") or ""
                secret = os.environ.get(secret_env) if secret_env else None
                tokens = oidc.exchange_code(
                    metadata, config["client_id"], code, record["redirect"],
                    record["verifier"], client_secret=secret,
                    transport=oidc_transport)
                claims = oidc.verify_id_token(
                    tokens["id_token"], metadata, transport=oidc_transport,
                    nonce=record["nonce"], client_id=config["client_id"],
                    issuer=config["issuer"])
                identity = oidc.claims_to_identity(
                    claims, config.get("group_roles"),
                    [config.get("default_role") or "viewer"])
                user = rbac.provision_sso_user(
                    root, identity["email"], identity["name"],
                    identity["roles"])
                session = rbac.issue_session(root, user["user_id"])
                _redirect(self, "/", cookie=session["session"])
            except Exception as exc:  # noqa: BLE001
                _json_response(self, 401, {"ok": False,
                                           "error": str(exc)[:300]})

        def do_POST(self):
            parsed = urlparse(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                _json_response(self, 413, {"ok": False, "error": "body too large"})
                return
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                _json_response(self, 400, {"ok": False, "error": "bad JSON"})
                return
            if parsed.path in ("/scim/v2/Users", "/scim/v2/Users/"):
                if not self._scim_auth():
                    return
                if isinstance(body, dict):
                    payload = [body]
                elif isinstance(body, list):
                    payload = body
                else:
                    payload = []
                result = rbac.scim_sync(root, payload)
                _json_response(self, 201, {"ok": result.get("ok"),
                                           "created": result.get("created"),
                                           "updated": result.get("updated"),
                                           "skipped": result.get("skipped")})
                return
            if parsed.path == "/api/login":
                result = rbac.login(root, str(body.get("token") or ""))
                if result.get("ok"):
                    _json_response(self, 200,
                                   {"ok": True, "user_id": result["user_id"],
                                    "roles": result["roles"]},
                                   cookie=result["session"])
                else:
                    _json_response(self, 401, {"ok": False,
                                               "error": result.get("error")})
                return
            if parsed.path == "/api/logout":
                session = _cookie_session(self)
                if session:
                    rbac.logout(root, session)
                _json_response(self, 200, {"ok": True})
                return
            if parsed.path == "/api/approve":
                principal = self._require("approve")
                if not principal:
                    return
                try:
                    from . import enforce
                    entry_id = int(body.get("entry_id"))
                    pending = enforce.pending(root).get("pending") or []
                    entry = next((row for row in pending
                                  if int(row.get("id") or
                                         row.get("entry_id") or 0) == entry_id),
                                 None)
                    requester = str((entry or {}).get("requester") or
                                    body.get("requester") or "unknown")
                    verdict = rbac.can_approve(
                        root, principal["user_id"], requester,
                        break_glass_reason=body.get("break_glass_reason"))
                    if not verdict.get("allowed"):
                        _json_response(self, 403, {"ok": False,
                                                   "error": verdict.get("reason")})
                        return
                    result = enforce.approve(root, entry_id,
                                             apply=bool(body.get("apply", False)))
                except (TypeError, ValueError) as exc:
                    _json_response(self, 400, {"ok": False,
                                               "error": str(exc)[:200]})
                    return
                except Exception as exc:  # noqa: BLE001
                    _json_response(self, 500, {"ok": False,
                                               "error": str(exc)[:200]})
                    return
                _json_response(self, 200, {"ok": True, "result": result})
                return
            _json_response(self, 404, {"ok": False, "error": "not found"})

    return Handler


def make_server(root, host: str = "127.0.0.1", port: int = 8443,
                cert: str | None = None, key: str | None = None,
                oidc_transport=None, oidc_metadata=None):
    server = ThreadingHTTPServer(
        (host, int(port)),
        make_handler(root, oidc_transport=oidc_transport,
                     oidc_metadata=oidc_metadata))
    if cert and key:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def serve(root, host: str = "127.0.0.1", port: int = 8443,
          cert: str | None = None, key: str | None = None,
          oidc_transport=None, oidc_metadata=None) -> None:
    server = make_server(root, host, port, cert, key,
                         oidc_transport=oidc_transport,
                         oidc_metadata=oidc_metadata)
    try:
        server.serve_forever()
    finally:
        server.server_close()
