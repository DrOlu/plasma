"""Edge enforcement API clients (lake-less, stdlib only).

Plasma's edge push reconciler talks to local/remote enforcement points that
already exist on the perimeter. This module keeps the wire protocols small
and testable without adding SDK dependencies:

* HAProxy Runtime API over a local Unix socket (``show map`` / ``add map`` /
  ``del map``) — no reload needed;
* CrowdSec LAPI (machine key: ``POST /v1/alerts``, ``GET /v1/decisions``,
  ``DELETE /v1/decisions/{id}``);
* Cloudflare Lists API (paginated list items, bulk create/delete) guarded by
  a managed comment prefix so unrelated list entries are never touched;
* AWS WAFv2 ``GetIPSet`` / ``UpdateIPSet`` with a pure-Python SigV4 signer and
  optimistic-lock retry.

Secrets stay in process memory / environment; callers pass only sanitized
errors and never put tokens into state or journal rows.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import ipaddress
import json
import os
import socket
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_TIMEOUT = 30
AWS_WAF_SERVICE = "wafv2"


class EdgeApiError(Exception):
    """A sanitized error from an edge API call."""


def _scrub(text, secrets=()):
    out = str(text)
    for secret in secrets:
        if secret:
            out = out.replace(str(secret), "***")
    return out


def _json_bytes(body) -> bytes:
    if body is None:
        return b""
    if isinstance(body, (bytes, bytearray)):
        return bytes(body)
    return json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _urllib_transport(method, url, headers, body, timeout):
    """Default HTTP transport: returns ``(status, body_bytes, headers)``."""
    request = urllib.request.Request(
        url, data=body if body else None, method=method.upper())
    for key, value in (headers or {}).items():
        request.add_header(key, str(value))
    try:
        # scheme validated above before urlopen
        with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310
            return response.getcode(), response.read(), dict(response.headers)
    except urllib.error.HTTPError as exc:
        try:
            payload = exc.read()
        except Exception:  # noqa: BLE001
            payload = b""
        return int(exc.code), payload, dict(exc.headers or {})
    except urllib.error.URLError as exc:
        raise EdgeApiError(_scrub(f"request failed: {exc.reason}")) from exc
    except OSError as exc:
        raise EdgeApiError(_scrub(f"request failed: {exc}")) from exc


def http_json(method, url, headers=None, body=None, timeout=DEFAULT_TIMEOUT,
              transport=None, secrets=(), ok_statuses=(200, 201, 204)):
    """Send one JSON request and return ``(status, parsed_json_or_text)``.

    All errors are scrubbed of ``secrets``; non-2xx responses raise
    :class:`EdgeApiError` with a bounded body excerpt.
    """
    parsed_url = urllib.parse.urlsplit(str(url))
    if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
        raise EdgeApiError("only http(s) URLs are allowed for edge API targets")
    hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
    data = _json_bytes(body)
    if body is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    if "User-Agent" not in hdrs:
        hdrs["User-Agent"] = "plasma-edge/1"
    transport = transport or _urllib_transport
    try:
        outcome = transport(method.upper(), url, hdrs, data, int(timeout))
        if isinstance(outcome, (tuple, list)) and len(outcome) == 2:
            status, raw = outcome
        else:
            status, raw, _resp_headers = outcome
    except EdgeApiError as exc:
        raise EdgeApiError(_scrub(str(exc), secrets)) from exc
    except Exception as exc:  # transport failures are surfaced
        raise EdgeApiError(_scrub(f"request failed: {exc}", secrets)) from exc
    text = raw.decode("utf-8", errors="replace") if isinstance(
        raw, (bytes, bytearray)) else str(raw or "")
    if int(status) not in ok_statuses:
        excerpt = _scrub(" ".join(text.split())[:300], secrets)
        raise EdgeApiError(f"HTTP {int(status)}: {excerpt}")
    if not text.strip():
        return int(status), None
    try:
        return int(status), json.loads(text)
    except json.JSONDecodeError:
        return int(status), _scrub(text, secrets)


def _norm_net(value):
    """Canonical IP/CIDR (single IP becomes /32 or /128)."""
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        if "/" in text:
            return str(ipaddress.ip_network(text, strict=False))
        address = ipaddress.ip_address(text)
        return (f"{address}/32" if address.version == 4 else
                f"{address}/128")
    except ValueError:
        return text.lower()


def _same_net(left, right) -> bool:
    try:
        return ipaddress.ip_network(left, strict=False) == ipaddress.ip_network(
            right, strict=False)
    except ValueError:
        return str(left).lower() == str(right).lower()


# ---------------------------------------------------------------------------
# HAProxy Runtime API (Unix socket)
# ---------------------------------------------------------------------------

def _unix_command(socket_path: str, command: str,
                  timeout: int = 10) -> dict:
    """Send one command to a HAProxy runtime socket and read its reply."""
    payload = (command.rstrip("\n") + "\n").encode("utf-8")
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(str(socket_path))
            sock.sendall(payload)
            chunks = []
            total = 0
            prompt = b"\n> "
            while total < 1_000_000:
                try:
                    chunk = sock.recv(65536)
                except socket.timeout:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                joined = b"".join(chunks)
                if joined.endswith((b"> ", prompt)):
                    break
        finally:
            try:
                sock.close()
            except OSError:
                pass
        text = b"".join(chunks).decode("utf-8", errors="replace")
        # strip the trailing interactive prompt and the echoed command
        text = text.replace("\r\n", "\n")
        if text.endswith("\n> "):
            text = text[:-3]
        elif text.endswith("> "):
            text = text[:-2]
        return {"rc": 0, "stdout": text, "stderr": ""}
    except OSError as exc:
        return {"rc": 127, "stdout": "", "stderr": str(exc)}


class HaproxyRuntime:
    """HAProxy runtime socket client managing one map file."""

    def __init__(self, socket_path: str, map_name: str, timeout: int = 10,
                 transport=None):
        self.socket_path = str(socket_path)
        self.map_name = str(map_name)
        self.timeout = int(timeout)
        self._transport = transport or _unix_command

    def command(self, text: str) -> str:
        result = self._transport(self.socket_path, text, self.timeout)
        if not isinstance(result, dict):
            raise EdgeApiError("HAProxy runtime returned no result")
        if int(result.get("rc") if result.get("rc") is not None else 1) != 0:
            detail = str(result.get("stderr") or result.get("error") or "")
            raise EdgeApiError(
                f"HAProxy runtime command failed: {detail.strip()[:240]}")
        out = str(result.get("stdout") or "")
        first = " ".join(out.strip().splitlines()[:1]).lower()
        if first.startswith(("no such map", "unknown command", "can't",
                             "cannot", "error")):
            raise EdgeApiError(f"HAProxy runtime error: {first[:200]}")
        return out

    def show_map(self) -> dict:
        out = self.command(f"show map {self.map_name}")
        keys: dict[str, str] = {}
        for raw in out.splitlines():
            line = raw.strip()
            if not line or line == self.map_name or line.startswith("#"):
                continue
            if line.startswith("0x"):
                parts = line.split()
                # show map lines are "<ptr> <key> <value>" or "<key> <value>"
                if len(parts) >= 3:
                    keys[parts[1]] = parts[2]
                elif len(parts) == 2:
                    keys[parts[1]] = ""
                continue
            parts = line.split()
            if len(parts) >= 2:
                keys[parts[0]] = parts[1]
            else:
                keys[parts[0]] = ""
        return keys

    def add(self, key: str, value: str = "1") -> None:
        key = str(key)
        if not key or any(ch.isspace() for ch in key):
            raise EdgeApiError(f"invalid map key: {key!r}")
        self.command(f"add map {self.map_name} {key} {value}")

    def delete(self, key: str) -> None:
        key = str(key)
        if not key or any(ch.isspace() for ch in key):
            raise EdgeApiError(f"invalid map key: {key!r}")
        self.command(f"del map {self.map_name} {key}")


# ---------------------------------------------------------------------------
# CrowdSec LAPI
# ---------------------------------------------------------------------------

def _iso_utc(epoch: float) -> str:
    return _dt.datetime.fromtimestamp(
        float(epoch), tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class CrowdSecLapi:
    """CrowdSec Local API machine client for Plasma-managed decisions."""

    def __init__(self, base_url: str, api_key: str, scenario: str,
                 timeout: int = DEFAULT_TIMEOUT, transport=None,
                 origin: str = "plasma"):
        self.base_url = str(base_url).rstrip("/")
        self.api_key = str(api_key or "")
        self.scenario = str(scenario or "plasma/edge/blocklist")
        self.origin = str(origin or "plasma")
        self.timeout = int(timeout)
        self._transport = transport

    def _headers(self):
        return {"X-Api-Key": self.api_key, "Content-Type": "application/json"}

    def decisions(self, ip: str) -> list[dict]:
        query = urllib.parse.urlencode({"ip": str(ip)})
        _status, data = http_json(
            "GET", f"{self.base_url}/v1/decisions?{query}",
            headers=self._headers(), timeout=self.timeout,
            transport=self._transport, secrets=(self.api_key,))
        if data is None:
            return []
        if isinstance(data, dict):
            rows = data.get("decisions") or data.get("items") or []
        elif isinstance(data, list):
            rows = data
        else:
            rows = []
        return [row for row in rows if isinstance(row, dict)]

    def managed_decisions(self, ip: str) -> list[dict]:
        return [row for row in self.decisions(ip)
                if str(row.get("scenario") or "") == self.scenario
                and str(row.get("type") or "ban").lower() == "ban"]

    def create_alert(self, entry: dict, now: float | None = None) -> dict:
        value = str(entry.get("value") or "").strip()
        if not value:
            raise EdgeApiError("cannot create a CrowdSec decision without a value")
        import time as _time
        now = _time.time() if now is None else float(now)
        try:
            expires = float(entry.get("expires_epoch"))
        except (TypeError, ValueError):
            expires = now + 3600
        start_at = _iso_utc(now)
        stop_at = _iso_utc(max(expires, now + 60))
        network = ipaddress.ip_network(value, strict=False)
        scope = "Range" if "/" in value else "Ip"
        source_ip = str(network.network_address)
        alert = {
            "capacity": 1,
            "leakspeed": "0",
            "scenario": self.scenario,
            "message": "Plasma edge blocklist",
            "labels": ["plasma", "edge-blocklist"],
            "remediation": True,
            "simulated": False,
            "events_count": 1,
            "start_at": start_at,
            "stop_at": stop_at,
            "source": {"scope": scope, "value": value, "ip": source_ip},
            "events": [{
                "timestamp": start_at,
                "type": self.scenario,
                "meta": [
                    {"key": "source", "value": str(entry.get("source") or "plasma")},
                    {"key": "reason", "value": str(entry.get("reason") or "")[:300]},
                ],
            }],
        }
        _status, data = http_json(
            "POST", f"{self.base_url}/v1/alerts",
            headers=self._headers(), body=[alert], timeout=self.timeout,
            transport=self._transport, secrets=(self.api_key,))
        return {"ok": True, "response": data}

    def delete_decision(self, decision_id) -> bool:
        if decision_id in (None, ""):
            return False
        try:
            _status, _data = http_json(
                "DELETE", f"{self.base_url}/v1/decisions/{decision_id}",
                headers=self._headers(), timeout=self.timeout,
                transport=self._transport, secrets=(self.api_key,),
                ok_statuses=(200, 204, 404))
            return True
        except EdgeApiError:
            return False


# ---------------------------------------------------------------------------
# Cloudflare Lists API
# ---------------------------------------------------------------------------

class CloudflareList:
    """Cloudflare custom IP list client, managing items with a comment prefix."""

    def __init__(self, account_id: str, list_id: str, api_token: str,
                 base_url: str = "https://api.cloudflare.com/client/v4",
                 timeout: int = DEFAULT_TIMEOUT, transport=None,
                 comment_prefix: str = "plasma"):
        self.account_id = str(account_id)
        self.list_id = str(list_id)
        self.api_token = str(api_token or "")
        self.base_url = str(base_url).rstrip("/")
        self.timeout = int(timeout)
        self._transport = transport
        self.comment_prefix = str(comment_prefix or "plasma")
        self._items_url = (
            f"{self.base_url}/accounts/{self.account_id}/rules/lists/"
            f"{self.list_id}/items")

    def _headers(self):
        return {"Authorization": f"Bearer {self.api_token}",
                "Content-Type": "application/json"}

    def _call(self, method, url, body=None):
        _status, data = http_json(
            method, url, headers=self._headers(), body=body,
            timeout=self.timeout, transport=self._transport,
            secrets=(self.api_token,))
        if isinstance(data, dict) and data.get("success") is False:
            errors = data.get("errors") or []
            message = "; ".join(
                str(e.get("message") if isinstance(e, dict) else e)
                for e in errors)[:300] or "API reported failure"
            raise EdgeApiError(f"Cloudflare API error: {message}")
        return data if data is not None else {}

    def items(self) -> list[dict]:
        out: list[dict] = []
        cursor = None
        seen_cursors = set()
        for _page in range(200):
            params = {"per_page": 1000}
            if cursor:
                params["cursor"] = cursor
            url = self._items_url + "?" + urllib.parse.urlencode(params)
            data = self._call("GET", url)
            result = data.get("result") if isinstance(data, dict) else None
            if isinstance(result, list):
                out.extend(row for row in result if isinstance(row, dict))
            elif isinstance(result, dict) and isinstance(result.get("items"), list):
                out.extend(row for row in result["items"] if isinstance(row, dict))
            info = data.get("result_info") if isinstance(data, dict) else {}
            cursors = (info or {}).get("cursors") if isinstance(info, dict) else {}
            after = (cursors or {}).get("after") if isinstance(cursors, dict) else None
            if not after or after in seen_cursors:
                break
            seen_cursors.add(after)
            cursor = after
        return out

    def managed_items(self) -> list[dict]:
        prefix = self.comment_prefix
        return [item for item in self.items()
                if str(item.get("comment") or "").startswith(prefix)]

    def create(self, items: list[dict]) -> dict:
        result = {}
        for start in range(0, len(items), 1000):
            chunk = items[start:start + 1000]
            data = self._call("POST", self._items_url, {"items": chunk})
            result = data
        return result

    def delete(self, ids: list[str]) -> dict:
        result = {}
        for start in range(0, len(ids), 1000):
            chunk = [{"id": str(item)} for item in ids[start:start + 1000]]
            data = self._call("DELETE", self._items_url, {"items": chunk})
            result = data
        return result

    def sync(self, desired_entries: list[dict], now: float | None = None) -> dict:
        """Ensure managed items match the active blocklist; returns a summary."""
        desired: dict[str, dict] = {}
        for entry in desired_entries:
            value = str(entry.get("value") or "").strip()
            if value:
                desired[_norm_net(value)] = entry
        existing = self.items()
        managed = [item for item in existing
                   if str(item.get("comment") or "").startswith(
                       self.comment_prefix)]
        present = {}
        stale_ids: list[str] = []
        for item in managed:
            key = _norm_net(item.get("ip"))
            if key in desired and key not in present:
                present[key] = item
            else:
                stale_ids.append(str(item.get("id")))
        missing_entries = [entry for key, entry in desired.items()
                           if key not in present]
        to_create = []
        for entry in missing_entries:
            value = str(entry.get("value") or "").strip()
            reason = str(entry.get("reason") or "blocked")[:300]
            to_create.append({
                "ip": value,
                "comment": f"{self.comment_prefix}: {reason}"[:500],
            })
        created = False
        deleted = False
        if to_create:
            self.create(to_create)
            created = True
        if stale_ids:
            self.delete(stale_ids)
            deleted = True
        after = self.managed_items() if (created or deleted) else managed
        after_keys = {_norm_net(item.get("ip")) for item in after}
        missing_after = sorted(key for key in desired if key not in after_keys)
        extra_after = sorted(str(item.get("id")) for item in after
                             if _norm_net(item.get("ip")) not in desired)
        return {
            "created": len(to_create), "deleted": len(stale_ids),
            "missing": missing_after, "extra": extra_after,
            "actual": len(after),
        }

    def summary(self, desired_entries: list[dict]) -> dict:
        desired_keys = {_norm_net(e.get("value")) for e in desired_entries
                        if str(e.get("value") or "").strip()}
        managed = self.managed_items()
        keys = {}
        extra_ids = []
        for item in managed:
            key = _norm_net(item.get("ip"))
            if key in desired_keys and key not in keys:
                keys[key] = item
            else:
                extra_ids.append(str(item.get("id")))
        missing = sorted(key for key in desired_keys if key not in keys)
        return {"missing": missing, "extra": sorted(extra_ids),
                "actual": len(managed)}


# ---------------------------------------------------------------------------
# AWS WAFv2 IPSet with SigV4
# ---------------------------------------------------------------------------

def _hmac(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def sigv4_headers(method: str, url: str, headers: dict, body: bytes,
                  service: str, region: str, access_key: str,
                  secret_key: str, session_token: str | None = None,
                  now: _dt.datetime | None = None) -> dict:
    """Return headers signed with AWS Signature Version 4.

    Pure stdlib implementation used for WAFv2 JSON protocol; accepts an
    explicit UTC datetime for deterministic tests.
    """
    now = now or _dt.datetime.now(_dt.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=_dt.timezone.utc)
    now = now.astimezone(_dt.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    parsed = urllib.parse.urlsplit(url)
    host = parsed.netloc
    canonical_uri = urllib.parse.quote(parsed.path or "/", safe="/~-._")
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    pairs.sort()
    canonical_query = "&".join(
        f"{urllib.parse.quote(k, safe='~-._')}="
        f"{urllib.parse.quote(v, safe='~-._')}" for k, v in pairs)
    signed = {str(k).lower(): str(v).strip() for k, v in (headers or {}).items()}
    signed["host"] = host
    signed["x-amz-date"] = amz_date
    if session_token:
        signed["x-amz-security-token"] = session_token
    signed_headers = ";".join(sorted(signed))
    canonical_headers = "\n".join(
        f"{key}:{signed[key]}" for key in sorted(signed)) + "\n"
    payload_hash = hashlib.sha256(body or b"").hexdigest()
    canonical_request = (
        f"{method.upper()}\n{canonical_uri}\n{canonical_query}\n"
        f"{canonical_headers}\n{signed_headers}\n{payload_hash}")
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = (
        f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n"
        f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}")
    key = ("AWS4" + secret_key).encode("utf-8")
    key = _hmac(key, date_stamp)
    key = _hmac(key, region)
    key = _hmac(key, service)
    key = _hmac(key, "aws4_request")
    signature = hmac.new(
        key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    out = {str(k): str(v) for k, v in (headers or {}).items()}
    out["Host"] = host
    out["X-Amz-Date"] = amz_date
    if session_token:
        out["X-Amz-Security-Token"] = session_token
    out["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}")
    return out


def waf_cidr(value) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        if "/" in text:
            return str(ipaddress.ip_network(text, strict=False))
        address = ipaddress.ip_address(text)
        return (f"{address}/32" if address.version == 4 else
                f"{address}/128")
    except ValueError:
        return text


class AwsWafIpSet:
    """AWS WAFv2 IPSet client (GetIPSet / UpdateIPSet)."""

    def __init__(self, name: str, ipset_id: str, region: str,
                 scope: str = "REGIONAL", access_key: str | None = None,
                 secret_key: str | None = None,
                 session_token: str | None = None,
                 endpoint: str | None = None, timeout: int = DEFAULT_TIMEOUT,
                 transport=None, now_fn=None):
        self.name = str(name)
        self.ipset_id = str(ipset_id)
        self.region = str(region)
        self.scope = str(scope or "REGIONAL").upper()
        self.access_key = access_key or os.environ.get("AWS_ACCESS_KEY_ID", "")
        self.secret_key = secret_key or os.environ.get(
            "AWS_SECRET_ACCESS_KEY", "")
        self.session_token = (session_token
                              or os.environ.get("AWS_SESSION_TOKEN", "")
                              or None)
        self.endpoint = (endpoint or
                         f"https://wafv2.{self.region}.amazonaws.com").rstrip("/")
        self.timeout = int(timeout)
        self._transport = transport
        self._now_fn = now_fn or (lambda: _dt.datetime.now(_dt.timezone.utc))

    def _call(self, action: str, payload: dict) -> dict:
        if not self.access_key or not self.secret_key:
            raise EdgeApiError(
                "AWS credentials not configured (set AWS_ACCESS_KEY_ID and "
                "AWS_SECRET_ACCESS_KEY)")
        url = self.endpoint + "/"
        headers = {
            "Content-Type": "application/x-amz-json-1.1",
            "X-Amz-Target": f"AWSWAF_20190729.{action}",
        }
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        signed = sigv4_headers(
            "POST", url, headers, body, AWS_WAF_SERVICE, self.region,
            self.access_key, self.secret_key, self.session_token,
            now=self._now_fn())
        _status, data = http_json(
            "POST", url, headers=signed, body=body, timeout=self.timeout,
            transport=self._transport,
            secrets=(self.secret_key, self.session_token, self.access_key))
        return data if isinstance(data, dict) else {}

    def get(self) -> dict:
        data = self._call("GetIPSet", {
            "Name": self.name, "Scope": self.scope, "Id": self.ipset_id})
        ipset = data.get("IPSet") if isinstance(data.get("IPSet"), dict) else {}
        lock = data.get("LockToken") or ipset.get("LockToken") or ""
        addresses = ipset.get("Addresses") if isinstance(
            ipset.get("Addresses"), list) else []
        return {"addresses": [str(a) for a in addresses], "lock_token": str(lock)}

    def update(self, addresses: list[str], lock_token: str) -> dict:
        data = self._call("UpdateIPSet", {
            "Name": self.name, "Scope": self.scope, "Id": self.ipset_id,
            "Addresses": sorted(str(a) for a in addresses),
            "LockToken": str(lock_token),
        })
        return {"lock_token": str(data.get("NextLockToken") or "")}

    def desired(self, values) -> list[str]:
        out = []
        for value in values:
            converted = waf_cidr(value)
            if converted and converted not in out:
                out.append(converted)
        return sorted(out)

    def sync(self, values, current: dict | None = None) -> dict:
        desired = self.desired(values)
        current = current or self.get()
        before = sorted(str(a) for a in current.get("addresses") or [])
        if before == desired:
            return {"changed": False, "addresses": desired, "lock_token":
                    current.get("lock_token") or ""}
        lock = current.get("lock_token") or ""
        for attempt in range(2):
            try:
                result = self.update(desired, lock)
                return {"changed": True, "addresses": desired,
                        "lock_token": result.get("lock_token") or ""}
            except EdgeApiError as exc:
                if "WAFOptimisticLock" in str(exc) and attempt == 0:
                    fresh = self.get()
                    lock = fresh.get("lock_token") or ""
                    continue
                raise
        raise EdgeApiError("AWS WAF update failed after lock retry")

    def summary(self, values) -> dict:
        desired = self.desired(values)
        current = self.get()
        actual = sorted(str(a) for a in current.get("addresses") or [])
        desired_norm = {_norm_net(v) for v in desired}
        actual_norm = {_norm_net(v) for v in actual}
        return {
            "missing": sorted(desired_norm - actual_norm),
            "extra": sorted(actual_norm - desired_norm),
            "actual": len(actual),
            "lock_token": current.get("lock_token") or "",
        }
