"""Response-breadth tests: ModSecurity, HAProxy runtime, CrowdSec LAPI,
Cloudflare Lists and AWS WAFv2 IPSet edge targets."""

import json
import urllib.parse

from plasma import blocklist, edgeapi, edgepush


def _write_config(root, targets):
    (root / "config.json").write_text(
        json.dumps({"blocklist": {"targets": targets}}), encoding="utf-8")


class _HttpTransport:
    def __init__(self, handler):
        self.calls = []
        self.handler = handler

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url, dict(headers), body))
        return self.handler(method, url, headers, body)


# ---------------------------------------------------------------------------
# exports + configuration
# ---------------------------------------------------------------------------

def test_new_export_formats_modsecurity_cloudflare_aws(tmp_path):
    assert blocklist.add(tmp_path, "203.0.113.9", reason="login")["ok"]
    assert blocklist.add(tmp_path, "198.51.100.0/24", reason="scan")["ok"]
    modsec = blocklist.export(tmp_path, "modsecurity")
    assert modsec["ok"] is True and modsec["count"] == 2
    assert 'SecRule REMOTE_ADDR "@ipMatch 198.51.100.0/24,203.0.113.9"' in modsec["content"]
    assert "id:9001001,phase:1,deny,status:403" in modsec["content"]
    cf = blocklist.export(tmp_path, "cloudflare")
    items = json.loads(cf["content"])
    assert {item["ip"] for item in items} == {"198.51.100.0/24", "203.0.113.9"}
    assert all(item["comment"].startswith("plasma:") for item in items)
    waf = blocklist.export(tmp_path, "aws_waf")
    assert json.loads(waf["content"]) == {
        "Addresses": ["198.51.100.0/24", "203.0.113.9/32"]}


def test_configured_targets_breadth_validation_and_defaults(tmp_path):
    _write_config(tmp_path, [
        {"name": "mod", "type": "modsecurity", "path": "/tmp/x.conf"},
        {"name": "modbad", "type": "modsecurity"},
        {"name": "hr", "type": "haproxy_runtime", "socket": "/run/h.sock",
         "map": "/etc/h.map"},
        {"name": "hrbad", "type": "haproxy_runtime", "socket": "/run/h.sock"},
        {"name": "cs", "type": "crowdsec_lapi", "url": "http://127.0.0.1:8080"},
        {"name": "csbad", "type": "crowdsec_lapi", "url": "ftp://x"},
        {"name": "cf", "type": "cloudflare", "account_id": "a", "list_id": "l"},
        {"name": "cfbad", "type": "cloudflare", "account_id": "a"},
        {"name": "waf", "type": "aws_waf", "region": "us-east-1",
         "ipset_name": "n", "ipset_id": "i"},
        {"name": "wafbad", "type": "aws_waf", "region": "us-east-1",
         "ipset_name": "n", "ipset_id": "i", "scope": "MARS"},
        {"name": "wafmiss", "type": "aws_waf", "region": "us-east-1",
         "ipset_name": "n"},
    ])
    targets, errors = edgepush.configured_targets(tmp_path)
    assert [t["name"] for t in targets] == ["mod", "hr", "cs", "cf", "waf"]
    joined = "\n".join(errors)
    assert "modsecurity target needs 'path'" in joined
    assert "haproxy_runtime target needs 'socket' and 'map'" in joined
    assert "crowdsec_lapi target needs http(s) 'url'" in joined
    assert "cloudflare target needs 'account_id' and 'list_id'" in joined
    assert "aws_waf target needs" in joined
    assert "aws_waf scope must be" in joined
    by = {t["name"]: t for t in targets}
    assert by["mod"]["test_cmd"] is None
    assert by["cs"]["scenario"] == "plasma/edge/blocklist"
    assert by["cf"]["comment_prefix"] == "plasma"
    assert by["waf"]["scope"] == "REGIONAL"


# ---------------------------------------------------------------------------
# ModSecurity file target
# ---------------------------------------------------------------------------

def test_modsecurity_push_verify_chunking_drift_restore(tmp_path):
    conf = tmp_path / "plasma-blocklist.conf"
    conf.write_text("# old\n")
    _write_config(tmp_path, [{
        "name": "mod", "type": "modsecurity", "path": str(conf),
        "chunk_size": 2, "test_cmd": ["t"], "reload_cmd": ["r"]}])
    for ip in ("203.0.113.9", "203.0.113.10", "203.0.113.11"):
        assert blocklist.add(tmp_path, ip, reason="probe")["ok"]
    calls = []
    def runner(argv, timeout):
        calls.append(argv)
        return {"rc": 0, "stdout": "", "stderr": ""}
    dry = edgepush.push(tmp_path, runner=runner)
    assert dry["ok"] is True and dry["results"][0]["changed"] is True
    assert not calls
    applied = edgepush.push(tmp_path, apply=True, runner=runner)
    assert applied["ok"] is True and calls == [["t"], ["r"]]
    text = conf.read_text()
    assert text.count("SecRule REMOTE_ADDR") == 2
    assert "id:9001001" in text and "id:9001002" in text
    assert blocklist.add(tmp_path, "203.0.113.12")["ok"]
    assert blocklist.add(tmp_path, "203.0.113.13")["ok"]
    second = edgepush.push(tmp_path, apply=True, runner=runner)
    assert second["ok"] is True
    assert "9001003" in conf.read_text()
    assert conf.read_text().count("SecRule REMOTE_ADDR") == 3
    assert edgepush.verify(tmp_path)["results"][0]["state"] == "in_sync"
    conf.write_text(conf.read_text() + "# tamper\n")
    assert edgepush.verify(tmp_path)["results"][0]["state"] == "drifted"
    restored = edgepush.restore(tmp_path, target="mod", apply=True,
                                runner=runner)
    assert restored["ok"] is True
    restored_text = conf.read_text()
    assert "203.0.113.12" not in restored_text
    assert restored_text.count("SecRule REMOTE_ADDR") == 2


# ---------------------------------------------------------------------------
# HAProxy runtime socket target
# ---------------------------------------------------------------------------

class _FakeHaproxy:
    def __init__(self):
        self.map = {}

    def __call__(self, socket_path, command, timeout):
        assert socket_path == "/run/haproxy.sock"
        parts = command.split()
        if command.startswith("show map"):
            stdout = "\n".join(f"0xabc {k} {v}" for k, v in sorted(self.map.items()))
        elif command.startswith("add map"):
            self.map[parts[3]] = parts[4]
            stdout = ""
        elif command.startswith("del map"):
            self.map.pop(parts[3], None)
            stdout = ""
        else:
            return {"rc": 1, "stdout": "", "stderr": "unknown command"}
        return {"rc": 0, "stdout": stdout, "stderr": ""}


def test_haproxy_runtime_client_and_push_verify_restore(tmp_path):
    fake = _FakeHaproxy()
    client = edgeapi.HaproxyRuntime("/run/haproxy.sock", "plasma-map",
                                    transport=fake)
    client.add("203.0.113.9")
    assert client.show_map() == {"203.0.113.9": "1"}
    client.delete("203.0.113.9")
    assert client.show_map() == {}

    _write_config(tmp_path, [{
        "name": "hr", "type": "haproxy_runtime", "socket": "/run/haproxy.sock",
        "map": "plasma-map"}])
    assert blocklist.add(tmp_path, "203.0.113.9")["ok"]
    assert blocklist.add(tmp_path, "203.0.113.10")["ok"]
    assert blocklist.add(tmp_path, "198.51.100.0/24")["ok"]
    clients = {"hr": client}
    dry = edgepush.push(tmp_path, clients=clients)
    assert dry["ok"] is True and dry["results"][0]["changed"] is True
    assert fake.map == {}
    applied = edgepush.push(tmp_path, apply=True, clients=clients)
    assert applied["ok"] is True, applied
    assert fake.map == {"203.0.113.9": "1", "203.0.113.10": "1"}
    assert applied["results"][0]["skipped_cidrs"] == 1
    state = edgepush._load_state(tmp_path)["targets"]["hr"]
    assert state["applied"] == ["203.0.113.10", "203.0.113.9"]
    assert state["skipped_cidrs"] == 1
    check = edgepush.verify(tmp_path, clients=clients)
    assert check["ok"] is True and check["results"][0]["state"] == "in_sync"

    # unrelated map entry must be ignored by verify and left alone
    fake.map["192.0.2.50"] = "1"
    assert edgepush.verify(tmp_path, clients=clients)["ok"] is True

    assert blocklist.remove(tmp_path, "203.0.113.9")["removed"] is True
    assert blocklist.add(tmp_path, "203.0.113.11")["ok"]
    second = edgepush.push(tmp_path, apply=True, clients=clients)
    assert second["ok"] is True, second
    assert fake.map == {"203.0.113.10": "1", "203.0.113.11": "1",
                        "192.0.2.50": "1"}
    restored = edgepush.restore(tmp_path, target="hr", apply=True,
                                clients=clients)
    assert restored["ok"] is True, restored
    assert fake.map == {"203.0.113.9": "1", "203.0.113.10": "1",
                        "192.0.2.50": "1"}
    state2 = edgepush._load_state(tmp_path)["targets"]["hr"]
    assert state2.get("restored_at")


# ---------------------------------------------------------------------------
# Cloudflare Lists target
# ---------------------------------------------------------------------------

class _FakeCloudflare:
    def __init__(self, fail=None):
        self.items = []
        self.seq = 0
        self.page_size = 2
        self.fail = fail
        self.calls = []

    def __call__(self, method, url, headers, body, timeout=None):
        self.calls.append((method, url, dict(headers)))
        if self.fail:
            return self.fail, b'{"success":false,"errors":[{"message":"denied secret-token"}]}'
        assert headers["Authorization"] == "Bearer secret-token"
        parsed = urllib.parse.urlsplit(url)
        query = urllib.parse.parse_qs(parsed.query)
        if method == "GET":
            ordered = list(self.items)
            start = int(query.get("cursor", ["0"])[0])
            page = ordered[start:start + self.page_size]
            after = str(start + self.page_size) if start + self.page_size < len(ordered) else ""
            data = {"success": True, "result": page,
                    "result_info": {"cursors": {"after": after}}}
            return 200, json.dumps(data).encode()
        if method == "POST":
            payload = json.loads(body)
            result = []
            for item in payload["items"]:
                self.seq += 1
                row = dict(item, id=f"id-{self.seq}")
                self.items.append(row)
                result.append(row)
            return 200, json.dumps({"success": True, "result": result}).encode()
        if method == "DELETE":
            ids = {row["id"] for row in json.loads(body)["items"]}
            self.items = [row for row in self.items if row["id"] not in ids]
            return 200, json.dumps({"success": True, "result": []}).encode()
        raise AssertionError((method, url))


def test_cloudflare_list_client_pagination_sync_and_redaction():
    fake = _FakeCloudflare()
    client = edgeapi.CloudflareList("acct", "list", "secret-token",
                                    base_url="https://cf.test/client/v4",
                                    transport=fake)
    fake.items = [
        {"id": "id-a", "ip": "203.0.113.9", "comment": "plasma: a"},
        {"id": "id-b", "ip": "198.51.100.0/24", "comment": "plasma: b"},
        {"id": "id-c", "ip": "192.0.2.7", "comment": "manual: keep"},
    ]
    assert len(client.items()) == 3
    summary = client.sync([
        {"value": "203.0.113.9", "reason": "login"},
        {"value": "203.0.113.10", "reason": "login"},
    ])
    assert summary["created"] == 1 and summary["deleted"] == 1
    assert summary["missing"] == [] and summary["extra"] == []
    ips = {row["ip"] for row in fake.items}
    assert ips == {"203.0.113.9", "203.0.113.10", "192.0.2.7"}
    # unmanaged item survived
    assert any(row["comment"] == "manual: keep" for row in fake.items)
    # error messages never leak the token
    bad = edgeapi.CloudflareList("acct", "list", "secret-token",
                                 base_url="https://cf.test/client/v4",
                                 transport=_FakeCloudflare(fail=403))
    try:
        bad.items()
        raise AssertionError("expected EdgeApiError")
    except edgeapi.EdgeApiError as exc:
        assert "secret-token" not in str(exc)
        assert "***" in str(exc)


def test_cloudflare_edgepush_apply_drift_remove_restore(tmp_path):
    fake = _FakeCloudflare()
    fake.items = [{"id": "id-old", "ip": "192.0.2.7",
                   "comment": "manual: keep"}]
    client = edgeapi.CloudflareList(
        "acct", "list", "secret-token", base_url="https://cf.test/client/v4",
        transport=fake)
    _write_config(tmp_path, [{
        "name": "cf", "type": "cloudflare", "account_id": "acct",
        "list_id": "list", "api_token": "secret-token",
        "base_url": "https://cf.test/client/v4"}])
    assert blocklist.add(tmp_path, "203.0.113.9", reason="login")["ok"]
    assert blocklist.add(tmp_path, "203.0.113.10", reason="burst")["ok"]
    clients = {"cf": client}
    dry = edgepush.push(tmp_path, clients=clients)
    assert dry["ok"] is True and dry["results"][0]["changed"] is True
    assert fake.calls == []
    applied = edgepush.push(tmp_path, apply=True, clients=clients)
    assert applied["ok"] is True, applied
    assert edgepush.verify(tmp_path, clients=clients)["ok"] is True
    assert edgepush._load_state(tmp_path)["targets"]["cf"]["applied"] == [
        "203.0.113.10", "203.0.113.9"]
    # drift: a managed stale item appears in the cloud list
    fake.seq += 1
    fake.items.append({"id": "id-stale", "ip": "198.51.100.55",
                       "comment": "plasma: old"})
    drift = edgepush.verify(tmp_path, clients=clients)
    assert drift["ok"] is False and drift["results"][0]["state"] == "drifted"
    assert blocklist.remove(tmp_path, "203.0.113.9")["removed"] is True
    second = edgepush.push(tmp_path, apply=True, clients=clients)
    assert second["ok"] is True, second
    assert not any(row.get("id") == "id-stale" for row in fake.items)
    # restore puts 203.0.113.9 back and removes 203.0.113.10? previous was both
    restored = edgepush.restore(tmp_path, target="cf", apply=True,
                                clients=clients)
    assert restored["ok"] is True, restored
    ips = {row["ip"] for row in fake.items}
    assert "203.0.113.9" in ips and "203.0.113.10" in ips
    assert "192.0.2.7" in ips


# ---------------------------------------------------------------------------
# CrowdSec LAPI target
# ---------------------------------------------------------------------------

class _FakeCrowdSec:
    def __init__(self):
        self.decisions = []
        self.alerts = []
        self.next_id = 1
        self.calls = []

    def __call__(self, method, url, headers, body, timeout=None):
        self.calls.append((method, url, dict(headers), body))
        assert headers["X-Api-Key"] == "cs-key"
        parsed = urllib.parse.urlsplit(url)
        query = urllib.parse.parse_qs(parsed.query)
        if method == "GET" and parsed.path == "/v1/decisions":
            ip = query["ip"][0]
            rows = []
            import ipaddress
            target = ipaddress.ip_address(ip)
            for row in self.decisions:
                value = row["value"]
                net = ipaddress.ip_network(value, strict=False)
                if target in net:
                    rows.append(row)
            if not rows:
                return 200, b"null"
            return 200, json.dumps(rows).encode()
        if method == "POST" and parsed.path == "/v1/alerts":
            payload = json.loads(body)
            for alert in payload:
                self.alerts.append(alert)
                src = alert["source"]
                self.decisions.append({
                    "id": self.next_id, "origin": "plasma", "type": "ban",
                    "scope": src["scope"], "value": src["value"],
                    "scenario": alert["scenario"],
                    "duration": "1h",
                })
                self.next_id += 1
            return 200, json.dumps({"message": "ok"}).encode()
        if method == "DELETE" and parsed.path.startswith("/v1/decisions/"):
            did = int(parsed.path.rsplit("/", 1)[-1])
            before = len(self.decisions)
            self.decisions = [row for row in self.decisions
                              if row.get("id") != did]
            return 200, json.dumps({"message": "deleted",
                                    "removed": before - len(self.decisions)}).encode()
        raise AssertionError((method, url))


def test_crowdsec_lapi_client_and_edgepush_lifecycle(tmp_path):
    fake = _FakeCrowdSec()
    # unmanaged decision must be ignored
    fake.decisions.append({"id": 999, "origin": "other", "type": "ban",
                           "scope": "Ip", "value": "203.0.113.9",
                           "scenario": "other/scenario", "duration": "1h"})
    client = edgeapi.CrowdSecLapi("http://127.0.0.1:8080", "cs-key",
                                  "plasma/edge/blocklist", transport=fake)
    assert len(client.managed_decisions("203.0.113.9")) == 0
    _write_config(tmp_path, [{
        "name": "cs-lapi", "type": "crowdsec_lapi",
        "url": "http://127.0.0.1:8080", "api_key": "cs-key"}])
    assert blocklist.add(tmp_path, "203.0.113.9", reason="login")["ok"]
    assert blocklist.add(tmp_path, "198.51.100.0/24", reason="scan")["ok"]
    clients = {"cs-lapi": client}
    dry = edgepush.push(tmp_path, clients=clients)
    assert dry["ok"] is True and dry["results"][0]["changed"] is True
    assert not fake.alerts
    applied = edgepush.push(tmp_path, apply=True, clients=clients)
    assert applied["ok"] is True, applied
    assert len(fake.alerts) == 2
    alert = fake.alerts[0]
    assert alert["scenario"] == "plasma/edge/blocklist"
    assert alert["source"]["scope"] in ("Ip", "Range")
    assert "stop_at" in alert and "events" in alert
    assert edgepush.verify(tmp_path, clients=clients)["ok"] is True
    # idempotent
    again = edgepush.push(tmp_path, apply=True, clients=clients)
    assert again["ok"] is True and len(fake.alerts) == 2
    # remove entry -> stale managed decision deleted, unmanaged kept
    assert blocklist.remove(tmp_path, "203.0.113.9")["removed"] is True
    second = edgepush.push(tmp_path, apply=True, clients=clients)
    assert second["ok"] is True, second
    managed = [row for row in fake.decisions
               if row.get("scenario") == "plasma/edge/blocklist"]
    assert {row["value"] for row in managed} == {"198.51.100.0/24"}
    assert any(row["id"] == 999 for row in fake.decisions)
    restored = edgepush.restore(tmp_path, target="cs-lapi", apply=True,
                                clients=clients)
    assert restored["ok"] is True, restored
    values = {row["value"] for row in fake.decisions
              if row.get("scenario") == "plasma/edge/blocklist"}
    assert values == {"203.0.113.9", "198.51.100.0/24"}


def test_crowdsec_lapi_missing_key_is_clear_error(tmp_path):
    _write_config(tmp_path, [{
        "name": "cs", "type": "crowdsec_lapi",
        "url": "http://127.0.0.1:8080", "api_key_env": "NO_SUCH_PLASMA_KEY"}])
    assert blocklist.add(tmp_path, "203.0.113.9")["ok"]
    out = edgepush.push(tmp_path, apply=True)
    assert out["ok"] is False
    assert "CrowdSec API key not configured" in out["results"][0]["error"]


# ---------------------------------------------------------------------------
# AWS WAFv2 IPSet target + SigV4
# ---------------------------------------------------------------------------

class _FakeWaf:
    def __init__(self):
        self.addresses = []
        self.lock = "lock-1"
        self.optimistic_fail_once = False
        self.calls = []

    def __call__(self, method, url, headers, body, timeout=None):
        self.calls.append((method, url, dict(headers), body))
        assert method == "POST" and url == "https://waf.test/"
        assert headers["Authorization"].startswith("AWS4-HMAC-SHA256 ")
        assert "X-Amz-Date" in headers
        action = headers["X-Amz-Target"].split(".")[-1]
        payload = json.loads(body)
        if action == "GetIPSet":
            return 200, json.dumps({
                "IPSet": {"Addresses": list(self.addresses),
                          "Name": payload["Name"], "Id": payload["Id"]},
                "LockToken": self.lock}).encode()
        if action == "UpdateIPSet":
            if self.optimistic_fail_once:
                self.optimistic_fail_once = False
                return 400, json.dumps({
                    "__type": "WAFOptimisticLockException",
                    "message": "stale lock"}).encode()
            assert payload["LockToken"] == self.lock
            self.addresses = list(payload["Addresses"])
            self.lock = self.lock + "x"
            return 200, json.dumps({"NextLockToken": self.lock}).encode()
        raise AssertionError(action)


def test_sigv4_matches_reference_vector():
    # Reference signature cross-checked against botocore SigV4Auth.
    import datetime
    now = datetime.datetime(2026, 12, 31, 1, 2, 3, tzinfo=datetime.timezone.utc)
    headers = {"Content-Type": "application/x-amz-json-1.1",
               "X-Amz-Target": "AWSWAF_20190729.GetIPSet"}
    body = b'{"Name":"x","Scope":"REGIONAL","Id":"abc"}'
    signed = edgeapi.sigv4_headers(
        "POST", "https://wafv2.us-east-1.amazonaws.com/", headers, body,
        "wafv2", "us-east-1", "AKIDEXAMPLE", "SECRETEXAMPLE", now=now)
    assert signed["Authorization"] == (
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261231/us-east-1/wafv2/"
        "aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-target, "
        "Signature=4aaaf1c5d8edc56dd2f092b77ceba603e6fcf49ac973b263f544b3f5eb8f4b28")


def test_aws_waf_client_optimistic_retry_and_edgepush(tmp_path):
    fake = _FakeWaf()
    client = edgeapi.AwsWafIpSet(
        "plasma-set", "set-id", "us-east-1", access_key="AKIDEXAMPLE",
        secret_key="SECRETEXAMPLE", endpoint="https://waf.test",
        transport=fake)
    result = client.sync(["203.0.113.9", "198.51.100.0/24"])
    assert result["changed"] is True
    assert fake.addresses == ["198.51.100.0/24", "203.0.113.9/32"]
    # optimistic lock failure triggers one fresh GetIPSet + retry
    fake.addresses = []
    fake.optimistic_fail_once = True
    result = client.sync(["203.0.113.9"])
    assert result["changed"] is True
    assert fake.addresses == ["203.0.113.9/32"]

    _write_config(tmp_path, [{
        "name": "waf", "type": "aws_waf", "region": "us-east-1",
        "ipset_name": "plasma-set", "ipset_id": "set-id",
        "endpoint": "https://waf.test", "access_key": "AKIDEXAMPLE",
        "secret_key": "SECRETEXAMPLE"}])
    assert blocklist.add(tmp_path, "203.0.113.9", reason="login")["ok"]
    assert blocklist.add(tmp_path, "2001:db8::1", reason="v6")["ok"]
    clients = {"waf": client}
    fake.addresses = []
    dry = edgepush.push(tmp_path, clients=clients)
    assert dry["ok"] is True and dry["results"][0]["changed"] is True
    applied = edgepush.push(tmp_path, apply=True, clients=clients)
    assert applied["ok"] is True, applied
    assert set(fake.addresses) == {"203.0.113.9/32", "2001:db8::1/128"}
    assert edgepush.verify(tmp_path, clients=clients)["ok"] is True
    state = edgepush._load_state(tmp_path)["targets"]["waf"]
    assert state["applied"] == ["2001:db8::1", "203.0.113.9"]
    assert "SECRETEXAMPLE" not in json.dumps(state)
    assert "AKIDEXAMPLE" not in json.dumps(state)
    assert blocklist.remove(tmp_path, "203.0.113.9")["removed"] is True
    second = edgepush.push(tmp_path, apply=True, clients=clients)
    assert second["ok"] is True, second
    assert fake.addresses == ["2001:db8::1/128"]
    restored = edgepush.restore(tmp_path, target="waf", apply=True,
                                clients=clients)
    assert restored["ok"] is True, restored
    assert set(fake.addresses) == {"203.0.113.9/32", "2001:db8::1/128"}
    # secrets never appear in journal or state
    blob = (tmp_path / "edgepush-state.json").read_text() + (
        tmp_path / "edgepush-journal.jsonl").read_text()
    assert "SECRETEXAMPLE" not in blob and "AKIDEXAMPLE" not in blob


def test_remote_target_failure_is_recorded_and_killswitch_blocks(tmp_path):
    _write_config(tmp_path, [{
        "name": "cf", "type": "cloudflare", "account_id": "a",
        "list_id": "l", "api_token": "tok"}])
    assert blocklist.add(tmp_path, "203.0.113.9")["ok"]
    bad = edgeapi.CloudflareList("a", "l", "tok",
                                 base_url="https://cf.test/client/v4",
                                 transport=_FakeCloudflare(fail=500))
    out = edgepush.push(tmp_path, apply=True, clients={"cf": bad})
    assert out["ok"] is False
    state = edgepush._load_state(tmp_path)["targets"]["cf"]
    assert state["ok"] is False and "HTTP 500" in state["error"]
    from plasma import killswitch
    killswitch.set_global(tmp_path, True, "freeze")
    blocked = edgepush.push(tmp_path, apply=True, clients={"cf": bad})
    assert blocked["ok"] is False and blocked.get("killswitch") is True
    preview = edgepush.restore(tmp_path, target="cf")
    assert preview["ok"] is False or preview.get("mode") == "dry-run"
