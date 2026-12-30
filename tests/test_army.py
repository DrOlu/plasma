"""Army and swarm defence upgrades (1.36.0): edge streaming, army signatures,
XFF/trusted proxies, expiring blocklist, auto-undo leases, per-type caps,
decayed failure memory, spray success, adaptive thresholds, SPN honeytoken,
second-wave host detectors, flood priority, heartbeat, incremental watch,
signed indicators and the new CLI surface."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from plasma import (
    blocklist,
    cli,
    edge,
    enforce,
    estate,
    inbox,
    plugin_api,
    posture,
    sketch,
    swarm,
    watch,
)


def _now():
    return datetime.now(timezone.utc)


def _ts(seconds_ago=0):
    return (_now() - timedelta(seconds=seconds_ago)).isoformat().replace(
        "+00:00", "Z")


def _proc(seconds_ago=0, process="powershell.exe", parent="cmd.exe",
          cmdline="powershell -c whoami", user="CORP\\bob", pid=100,
          host="WS1", **fields):
    row = {"ts": _ts(seconds_ago), "host": host, "kind": "process",
           "process": process, "parent": parent, "user": user, "pid": pid,
           "cmdline": cmdline}
    row.update(fields)
    return row


# ---------------------------------------------------------------------------
# sketch (HyperLogLog)
# ---------------------------------------------------------------------------

def test_sketch_hll_accuracy_and_bounds():
    hll = sketch.HLL()
    for index in range(1000):
        hll.add(f"10.0.{index // 250}.{index % 250}")
    estimate = hll.estimate()
    assert 850 <= estimate <= 1150
    assert len(hll.to_dict()["registers"]) == 344      # 256 bytes -> b64
    assert sketch.HLL().estimate() == 0
    assert sketch.distinct(["a", "b", "c"]) == 3


def test_sketch_hll_merge_and_roundtrip():
    left = sketch.HLL.from_values(f"192.0.2.{i}" for i in range(500))
    right = sketch.HLL.from_values(f"198.51.100.{i}" for i in range(500))
    restored = sketch.HLL.from_dict(left.to_dict())
    assert restored.estimate() == left.estimate()
    merged = left.merge(right)
    assert 800 <= merged.estimate() <= 1200
    # merging an incompatible precision is a no-op, not a crash
    assert merged.merge(sketch.HLL(p=10)).estimate() == merged.estimate()
    assert sketch.HLL.from_dict({"p": 8, "registers": "bad"}).estimate() == 0
    assert sketch.HLL.from_dict("nope").estimate() == 0


# ---------------------------------------------------------------------------
# blocklist
# ---------------------------------------------------------------------------

def _cfg(root, body):
    (Path(root) / "config.json").write_text(json.dumps(body))
    return root


def test_blocklist_add_list_expire_and_is_blocked(tmp_path, monkeypatch):
    added = blocklist.add(tmp_path, "203.0.113.9", "edge login", 9,
                          ttl_minutes=30)
    assert added["ok"] is True
    assert added["entry"]["value"] == "203.0.113.9"
    assert added["entry"]["ttl_minutes"] == 30
    assert blocklist.is_blocked(tmp_path, "203.0.113.9") is True
    assert blocklist.is_blocked(tmp_path, "203.0.113.10") is False
    assert blocklist.is_blocked(tmp_path, "not-an-ip") is False
    listed = blocklist.list_entries(tmp_path)
    assert listed["count"] == 1
    # a CIDR entry covers its members
    blocklist.add(tmp_path, "198.51.100.0/24", "subnet", ttl_minutes=30)
    assert blocklist.is_blocked(tmp_path, "198.51.100.77") is True
    # refresh replaces rather than duplicates
    blocklist.add(tmp_path, "203.0.113.9", "again", 8, ttl_minutes=30)
    assert blocklist.list_entries(tmp_path)["count"] == 2
    # expiry
    later = time.time() + 40 * 60
    monkeypatch.setattr(blocklist.time, "time", lambda: later)
    expired = blocklist.expire(tmp_path)
    assert expired["count"] == 0 and len(expired["removed"]) == 2
    assert blocklist.list_entries(tmp_path, include_expired=True)["count"] == 0
    assert blocklist.is_blocked(tmp_path, "203.0.113.9") is False


def test_blocklist_refuses_invalid_wide_and_allowlisted(tmp_path):
    _cfg(tmp_path, {"blocklist": {"allowlist": ["198.51.100.0/24"]}})
    assert blocklist.add(tmp_path, "nonsense")["code"] == "INVALID"
    wide = blocklist.add(tmp_path, "10.0.0.0/4")
    assert wide["code"] == "INVALID" and "/8" in wide["error"]
    blocked = blocklist.add(tmp_path, "198.51.100.9", "test")
    assert blocked["ok"] is False and blocked["code"] == "ALLOWLISTED"
    assert "overlaps allowlist" in blocked["error"]
    assert blocklist.add(tmp_path, "203.0.113.9")["ok"] is True
    assert blocklist.protected_reason(tmp_path, "198.51.100.1")
    assert blocklist.protected_reason(tmp_path, "203.0.113.1") is None
    assert blocklist.protected_reason(tmp_path, "garbage") == "invalid address"


def test_blocklist_remove_exports_and_status(tmp_path):
    _cfg(tmp_path, {"blocklist": {"default_ttl_minutes": 15}})
    blocklist.add(tmp_path, "203.0.113.9", "edge login", 9)
    blocklist.add(tmp_path, "198.51.100.0/24", "subnet", 8)
    nginx = blocklist.export(tmp_path, "nginx")
    assert "deny 203.0.113.9;" in nginx["content"]
    assert "deny 198.51.100.0/24;" in nginx["content"]
    assert nginx["count"] == 2
    iis = blocklist.export(tmp_path, "iis")
    assert '<add ipAddress="203.0.113.9" allowed="false" />' in iis["content"]
    assert 'allowUnlisted="true"' in iis["content"]
    cidr = blocklist.export(tmp_path, "cidr")
    assert "203.0.113.9" in cidr["content"]
    as_json = blocklist.export(tmp_path, "json")
    exported_values = {item["value"] for item in
                       json.loads(as_json["content"])["entries"]}
    assert exported_values == {"203.0.113.9", "198.51.100.0/24"}
    assert blocklist.export(tmp_path, "bogus")["ok"] is False
    removed = blocklist.remove(tmp_path, "203.0.113.9")
    assert removed["removed"] is True and removed["count"] == 1
    assert blocklist.remove(tmp_path, "203.0.113.9")["removed"] is False
    status = blocklist.status(tmp_path)
    assert status["count"] == 1 and status["default_ttl_minutes"] == 15


# ---------------------------------------------------------------------------
# edge: X-Forwarded-For and trusted proxies
# ---------------------------------------------------------------------------

def test_edge_xff_only_trusted_when_peer_is_a_trusted_proxy(tmp_path):
    _cfg(tmp_path, {"edge": {"trusted_proxies": ["10.0.0.0/8"]}})
    row = edge.parse_line(json.dumps({
        "ts": "2026-12-30T10:00:00Z", "remote_addr": "10.0.0.5",
        "x_forwarded_for": "203.0.113.44, 10.0.0.5",
        "method": "GET", "path": "/admin", "status": 404}), host="edge1")
    assert row["src_ip"] == "10.0.0.5" and row["peer_ip"] == "10.0.0.5"
    assert row["xff"] == ["203.0.113.44", "10.0.0.5"]
    assert edge.effective_source(row, ["10.0.0.0/8"]) == "203.0.113.44"
    assert edge.effective_source(row, []) == "10.0.0.5"
    # A public peer with an XFF header is NOT trusted.
    untrusted = edge.parse_line(json.dumps({
        "ts": "2026-12-30T10:00:01Z", "client_ip": "198.51.100.9",
        "x-forwarded-for": "203.0.113.45",
        "method": "GET", "path": "/", "status": 200}), host="edge1")
    assert edge.effective_source(untrusted, ["10.0.0.0/8"]) == "198.51.100.9"
    assert edge.trusted_proxies(tmp_path) == ["10.0.0.0/8"]


def test_edge_ingest_resolves_effective_source_with_root(tmp_path):
    _cfg(tmp_path, {"edge": {"trusted_proxies": ["10.0.0.0/8"]}})
    log = tmp_path / "access.log"
    log.write_text("\n".join([
        json.dumps({"ts": "2026-12-30T10:00:00Z", "remote_addr": "10.0.0.5",
                    "x_forwarded_for": "203.0.113.44, 10.0.0.5",
                    "method": "GET", "path": "/admin", "status": 404}),
        json.dumps({"ts": "2026-12-30T10:00:01Z", "remote_addr": "198.51.100.9",
                    "x_forwarded_for": "203.0.113.45",
                    "method": "GET", "path": "/x", "status": 404}),
    ]) + "\n")
    store = tmp_path / "events.jsonl"
    result = edge.ingest_log(log, store, host="edge1", root=tmp_path)
    rows = [json.loads(line) for line in store.read_text().splitlines()]
    assert result["written"] == 2
    assert rows[0]["src_ip"] == "203.0.113.44"
    assert rows[0]["peer_ip"] == "10.0.0.5"
    assert "from 203.0.113.44" in rows[0]["description"]
    assert rows[1]["src_ip"] == "198.51.100.9"


# ---------------------------------------------------------------------------
# edge: army detectors
# ---------------------------------------------------------------------------

def _http(ts, src, path, status, method="GET", user=None):
    row = {"ts": ts, "host": "edge1", "kind": "http", "src_ip": src,
           "path": path, "status": status, "method": method}
    if user:
        row["user"] = user
    return row


def test_edge_army_signature_and_single_shot_and_subnet():
    base = _now()
    rows = []
    for index in range(25):
        src = f"192.0.2.{index + 1}"
        for order, path in enumerate(["/", "/login", "/dashboard"]):
            rows.append(_http(
                (base - timedelta(seconds=200 - index * 2 - order))
                .isoformat(),
                src, path, 401 if path == "/login" else 200,
                "POST" if path == "/login" else "GET"))
    findings = edge.probe_findings(rows)
    types = {f["type"] for f in findings}
    assert {"edge_army_signature", "edge_swarm_single_shot",
            "edge_swarm_subnet"} <= types
    sig = next(f for f in findings if f["type"] == "edge_army_signature")
    assert sig["sources"] == 25
    assert sig["paths"] == ["/", "/login", "/dashboard"]
    single = next(f for f in findings if f["type"] == "edge_swarm_single_shot")
    assert single["sources"] == 25 and single["target_path"] == "/login"
    subnet = next(f for f in findings if f["type"] == "edge_swarm_subnet")
    assert subnet["subnet"] == "192.0.2.0/24" and subnet["sources"] == 25


def test_edge_army_detectors_quiet_below_thresholds():
    base = _now()
    rows = []
    for index in range(5):       # 5 sources: below single-shot/subnet/army
        src = f"192.0.2.{index + 1}"
        for order, path in enumerate(["/", "/login", "/dashboard"]):
            rows.append(_http((base - timedelta(seconds=90 - index - order))
                              .isoformat(), src, path,
                              404 if path == "/login" else 200))
    types = {f["type"] for f in edge.probe_findings(rows)}
    assert "edge_army_signature" not in types
    assert "edge_swarm_single_shot" not in types
    assert "edge_swarm_subnet" not in types
    # Varied sequences across many sources do not share a signature.
    rows = []
    letters = "abcdefghijklmnopqrstuvwxyz"
    for index in range(25):
        src = f"198.51.100.{index + 1}"
        for order in range(3):
            rows.append(_http(
                (base - timedelta(seconds=90 - index)).isoformat(), src,
                f"/{letters[index]}/{letters[(index + order) % 26]}", 200))
    assert "edge_army_signature" not in {
        f["type"] for f in edge.probe_findings(rows)}


# ---------------------------------------------------------------------------
# edge follow streaming
# ---------------------------------------------------------------------------

def _line(ts, src, path, status):
    return json.dumps({"ts": ts, "src_ip": src, "method": "GET",
                       "path": path, "status": status})


def test_edge_follow_reads_only_new_bytes_and_keeps_a_window(tmp_path):
    log = tmp_path / "access.log"
    base = _now()
    log.write_text("\n".join([
        _line((base - timedelta(seconds=120 - i)).isoformat(),
              "198.51.100.7", f"/p{i}", 404) for i in range(20)
    ]) + "\n")
    first = edge.follow_step(tmp_path, log, host="edge1")
    assert first["ok"] and first["new_rows"] == 20 and first["window_rows"] == 20
    assert first["new_lines"] == 20
    assert first["distinct_sources_estimate"] >= 1
    assert first["counts"].get("edge_swarm_enum") is None
    assert (tmp_path / edge.FOLLOW_STATE_FILE).exists()
    second = edge.follow_step(tmp_path, log, host="edge1")
    assert second["new_rows"] == 0 and second["window_rows"] == 20
    with log.open("a") as handle:
        for i in range(20, 35):
            handle.write(_line((base - timedelta(seconds=120 - i)).isoformat(),
                               "198.51.100.7", f"/p{i}", 404) + "\n")
    third = edge.follow_step(tmp_path, log, host="edge1")
    assert third["new_rows"] == 15 and third["window_rows"] == 35
    assert third["counts"].get("edge_swarm_enum") == 1


def test_edge_follow_rotation_and_partial_line_and_ingest(tmp_path):
    log = tmp_path / "access.log"
    base = _now()
    log.write_text(_line((base - timedelta(seconds=30)).isoformat(),
                         "203.0.113.5", "/a", 200) + "\n")
    first = edge.follow_step(tmp_path, log)
    assert first["new_rows"] == 1
    # A partial line is left for the next step.
    with log.open("a") as handle:
        handle.write('{"ts": "' + (base - timedelta(seconds=10))
                     .isoformat() + '", "src_ip": "203.0.113.5", "path": "/b"')
    partial = edge.follow_step(tmp_path, log)
    assert partial["new_rows"] == 0
    with log.open("a") as handle:
        handle.write(', "status": 200}\n')
    complete = edge.follow_step(tmp_path, log)
    assert complete["new_rows"] == 1
    # Truncation/rotation resets the offset and re-reads the small file.
    log.write_text(_line((base - timedelta(seconds=5)).isoformat(),
                         "203.0.113.6", "/c", 404) + "\n")
    rotated = edge.follow_step(tmp_path, log)
    assert rotated["new_rows"] == 1 and rotated["window_rows"] == 1
    # follow() feeds the inbox.
    log.write_text("\n".join([
        _line((base - timedelta(seconds=60 - i)).isoformat(), "198.51.100.7",
              f"/admin/{i}", 404) for i in range(30)]) + "\n")
    result = edge.follow(tmp_path, log)
    assert result["counts"].get("edge_swarm_enum") == 1
    assert inbox.stats(tmp_path)["pending"] >= 1
    assert edge.follow_step(tmp_path, tmp_path / "missing.log")["ok"] is False


def test_edge_follow_rejects_missing_log_and_loop_once(tmp_path):
    assert edge.follow(tmp_path, tmp_path / "nope.log")["ok"] is False
    log = tmp_path / "a.log"
    log.write_text(_line(_ts(5), "203.0.113.1", "/", 200) + "\n")
    res = edge.follow(tmp_path, log, ingest=False)
    assert res["ok"] and res["new_rows"] == 1
    assert inbox.stats(tmp_path)["pending"] == 0


# ---------------------------------------------------------------------------
# second-wave host detectors
# ---------------------------------------------------------------------------

def test_swarm_spawn_rate_detected_and_excluded_parents():
    rows = [_proc(100 - index, parent="cmd.exe", ppid=9000,
                  process="powershell.exe", pid=200 + index)
            for index in range(20)]
    findings = [f for f in swarm.scan_rows(rows)
                if f["type"] == "swarm_spawn_rate"]
    assert findings and findings[0]["spawns"] == 20
    assert findings[0]["parent"] == "cmd.exe" and findings[0]["ppid"] == "9000"
    below = rows[:19]
    assert [f for f in swarm.scan_rows(below)
            if f["type"] == "swarm_spawn_rate"] == []
    excluded = [_proc(100 - index, parent="services.exe", ppid=4,
                      process="svchost.exe", pid=300 + index)
                for index in range(25)]
    assert [f for f in swarm.scan_rows(excluded)
            if f["type"] == "swarm_spawn_rate"] == []
    # Cloud launch / install agents and Plasma's own installers are excluded.
    for parent in ("ec2launch.exe", "plasma-1.35.1-windows-x64.exe",
                   "setup.exe", "nssm.exe"):
        launch = [_proc(100 - index, parent=parent, ppid=7,
                        process="powershell.exe", pid=400 + index)
                  for index in range(22)]
        assert [f for f in swarm.scan_rows(launch)
                if f["type"] == "swarm_spawn_rate"] == [], parent


def test_swarm_recon_and_self_exclusion():
    verbs = ["whoami /all", "ipconfig /all", "nltest /dclist:x",
             "systeminfo", "net user /domain"]
    rows = [_proc(200 - index * 5, process="cmd.exe", parent="explorer.exe",
                  cmdline=f"cmd /c {verb}", pid=10 + index)
            for index, verb in enumerate(verbs)]
    findings = [f for f in swarm.scan_rows(rows) if f["type"] == "swarm_recon"]
    assert findings and findings[0]["distinct_verbs"] == 5
    assert set(findings[0]["verbs"]) == {"whoami", "ipconfig", "nltest",
                                         "systeminfo", "net_user"}
    below = rows[:4]
    assert [f for f in swarm.scan_rows(below)
            if f["type"] == "swarm_recon"] == []
    self_rows = [_proc(200 - index * 5, process="plasma.exe",
                       parent="services.exe",
                       cmdline=f"plasma.exe {verb}", pid=20 + index)
                 for index, verb in enumerate(verbs)]
    assert [f for f in swarm.scan_rows(self_rows)
            if f["type"] == "swarm_recon"] == []


def test_swarm_lolbin_breadth():
    images = ["certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe",
              "wmic.exe", "schtasks.exe"]
    rows = [_proc(300 - index * 5, process=image, parent="cmd.exe",
                  cmdline=f"{image} /?", pid=40 + index)
            for index, image in enumerate(images)]
    findings = [f for f in swarm.scan_rows(rows)
                if f["type"] == "swarm_lolbin_breadth"]
    assert findings and findings[0]["distinct_images"] == 6
    assert findings[0]["user"] == "bob"
    below = rows[:5]
    assert [f for f in swarm.scan_rows(below)
            if f["type"] == "swarm_lolbin_breadth"] == []
    # different users do not add up
    split = [_proc(300 - index * 5, process=image, parent="cmd.exe",
                   cmdline=image, user=f"CORP\\u{index}", pid=50 + index)
             for index, image in enumerate(images)]
    assert [f for f in swarm.scan_rows(split)
            if f["type"] == "swarm_lolbin_breadth"] == []
    # Rows with no named account ("-", machine accounts, SYSTEM) are ignored.
    unknown = [_proc(300 - index * 5, process=image, parent="cmd.exe",
                     cmdline=image, user="-", pid=60 + index)
               for index, image in enumerate(images)]
    unknown += [_proc(300 - index * 5, process=image, parent="cmd.exe",
                      cmdline=image, user=f"WS{index}$", pid=70 + index)
                for index, image in enumerate(images)]
    assert [f for f in swarm.scan_rows(unknown)
            if f["type"] == "swarm_lolbin_breadth"] == []


def test_swarm_beacon_regularity():
    base = _now()
    regular = []
    for index in range(7):
        regular.append({
            "ts": (base - timedelta(seconds=900 - index * 60 - index % 2))
            .isoformat(), "host": "WS1", "kind": "network",
            "process": "agent.exe", "dest_ip": "203.0.113.7",
            "dest_port": 443})
    findings = [f for f in swarm.scan_rows(regular)
                if f["type"] == "swarm_beacon"]
    assert findings and findings[0]["samples"] == 7
    assert findings[0]["cv"] <= 0.25
    irregular = []
    for index, gap in enumerate([10, 300, 45, 700, 90, 400]):
        irregular.append({
            "ts": (base - timedelta(seconds=sum(
                [10, 300, 45, 700, 90, 400][:index + 1]))).isoformat(),
            "host": "WS1", "kind": "network", "process": "agent.exe",
            "dest_ip": "203.0.113.8", "dest_port": 443})
    assert [f for f in swarm.scan_rows(irregular)
            if f["type"] == "swarm_beacon"] == []
    # Tight parallel retries (< 5s gaps) are not a beacon.
    tight = [{"ts": (base - timedelta(seconds=100 - index)).isoformat(),
              "host": "WS1", "kind": "network", "process": "agent.exe",
              "dest_ip": "203.0.113.9", "dest_port": 443}
             for index in range(7)]
    assert [f for f in swarm.scan_rows(tight)
            if f["type"] == "swarm_beacon"] == []


def test_swarm_identity_burst():
    creates = [{"ts": _ts(100 - index), "host": "WS1", "kind": "auth",
                "event_id": 4720, "user": f"CORP\\new{index}"}
               for index in range(3)]
    found = [f for f in swarm.scan_rows(creates)
             if f["type"] == "swarm_identity_burst"]
    assert found and found[0]["burst"] == "account_creation"
    assert found[0]["count"] == 3
    assert [f for f in swarm.scan_rows(creates[:2])
            if f["type"] == "swarm_identity_burst"] == []
    group_adds = [{"ts": _ts(100 - index), "host": "WS1", "kind": "auth",
                   "event_id": 4732, "user": "CORP\\bob",
                   "description": "group add"} for index in range(2)]
    found = [f for f in swarm.scan_rows(group_adds)
             if f["type"] == "swarm_identity_burst"]
    assert found and found[0]["burst"] == "privileged_group_add"
    # A single 4732 is normal administration.
    assert [f for f in swarm.scan_rows(group_adds[:1])
            if f["type"] == "swarm_identity_burst"] == []


# ---------------------------------------------------------------------------
# estate: decayed failure memory, spray success, adaptive threshold
# ---------------------------------------------------------------------------

def _write(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    return path


def test_estate_failure_decay_weights_and_merge(tmp_path):
    now = _now()
    rows = []
    for age_hours in (0, 6, 12):
        rows.append({"ts": (now - timedelta(hours=age_hours)).isoformat()
                     .replace("+00:00", "Z"), "host": "EW", "kind": "auth",
                     "event_id": 4625, "user": "CORP\\alice",
                     "dest_ip": "203.0.113.77"})
    path = _write(tmp_path / "ew.jsonl", rows)
    ledger = estate.build(path, host="EW", window_minutes=60)
    decay = ledger["failure_decay"]
    assert decay["half_life_hours"] == 6 and decay["lookback_hours"] == 24
    # 1.0 + 0.5 + 0.25 (within rounding of build-time drift)
    assert 1.6 <= decay["users"]["alice"] <= 1.8
    assert 1.6 <= decay["sources"]["203.0.113.77"]["weight"] <= 1.8
    assert "alice" in decay["sources"]["203.0.113.77"]["users"]
    # Rows older than 24h fall out of the sketch.
    old = estate.build(_write(tmp_path / "old.jsonl", [{
        "ts": (now - timedelta(hours=30)).isoformat().replace("+00:00", "Z"),
        "host": "EW2", "kind": "auth", "event_id": 4625,
        "user": "CORP\\old", "dest_ip": "203.0.113.77"}]), host="EW2")
    assert old["failure_decay"]["users"] == {}
    merged = estate.merge([ledger, old])
    source = merged["failure_decay"]["sources"]["203.0.113.77"]
    assert source["hosts"] == ["EW"]
    assert 1.6 <= source["weight"] <= 1.8


def test_estate_findings_slow_spray_and_spray_success():
    decay = {
        "failure_decay": {
            "half_life_hours": 6,
            "lookback_hours": 24,
            "sources": {
                "203.0.113.77": {
                    "weight": 5.2,
                    "hosts": ["EW"],
                    "users": {f"u{i}": 0.9 for i in range(6)},
                }
            },
            "users": {},
        }
    }
    found = {f["type"]: f for f in swarm.estate_findings(decay)}
    slow = found["estate_spray_swarm_slow"]
    assert slow["weight"] == 5.2 and len(slow["users"]) == 6
    # Too few distinct users and hosts: quiet.
    quiet = {"failure_decay": {"sources": {"s": {
        "weight": 2.0, "hosts": ["EW"], "users": {"u1": 1.0, "u2": 1.0}}}}}
    assert swarm.estate_findings(quiet) == []

    success = {"failure_decay": decay["failure_decay"],
               "failures": {"count": 0, "by_source": {}, "by_user": {}},
               "successes": {"count": 1, "by_source": {
                   "203.0.113.77": {"count": 1, "users": ["u0"],
                                    "hosts": ["EW"]}}}}
    found = {f["type"]: f for f in swarm.estate_findings(success)}
    assert found["estate_spray_success"]["score"] == 9
    assert found["estate_spray_success"]["successes"] == 1
    # A success without enough failure evidence is not a spray success.
    clean = {"successes": {"count": 1, "by_source": {
        "198.51.100.1": {"count": 1, "users": ["u0"], "hosts": ["EW"]}}}}
    assert "estate_spray_success" not in {
        f["type"] for f in swarm.estate_findings(clean)}
    # In-window failures of 4+ also qualify.
    windowed = {"failures": {"count": 5, "by_source": {
        "198.51.100.2": {"count": 5, "hosts": ["EW"], "users": ["a"]}}},
        "successes": {"count": 1, "by_source": {
            "198.51.100.2": {"count": 1, "users": ["a"],
                             "hosts": ["EW"]}}}}
    assert "estate_spray_success" in {
        f["type"] for f in swarm.estate_findings(windowed)}


def test_estate_build_successes_and_merge(tmp_path):
    rows = [
        {"ts": _ts(120), "host": "WS1", "kind": "auth", "event_id": 4625,
         "user": "CORP\\alice", "dest_ip": "203.0.113.50"},
        {"ts": _ts(60), "host": "WS1", "kind": "auth", "event_id": 4624,
         "user": "CORP\\alice", "dest_ip": "203.0.113.50"},
        {"ts": _ts(50), "host": "WS1", "kind": "auth", "event_id": 4768,
         "user": "CORP\\bob", "dest_ip": "203.0.113.50"},
    ]
    ledger = estate.build(_write(tmp_path / "ws1.jsonl", rows), host="WS1")
    assert ledger["successes"]["count"] == 2
    source = ledger["successes"]["by_source"]["203.0.113.50"]
    assert source["count"] == 2 and source["users"] == {"alice": 1, "bob": 1}
    merged = estate.merge([ledger])
    merged_source = merged["successes"]["by_source"]["203.0.113.50"]
    assert merged_source["count"] == 2 and merged_source["hosts"] == ["WS1"]
    assert sorted(merged_source["users"]) == ["alice", "bob"]


def test_estate_adaptive_threshold(tmp_path):
    assert estate.adaptive_threshold(5, 4) == 5
    assert estate.adaptive_threshold(5, 35) == 5
    assert estate.adaptive_threshold(5, 36) == 6
    assert estate.adaptive_threshold(5, 100) == 10
    assert estate.adaptive_threshold(5, 1000) == 32
    assert estate.adaptive_threshold(50, 1000) == 50
    # Effect on findings: a 100-host estate needs > 10 hosts for fan-out,
    # so an 8-host shared account is below the scaled threshold.
    users = {"shared": {"total": 8, "hosts": {
        f"H{h}": {"count": 1, "first": _ts(10), "last": _ts(1),
                  "sources": {}, "logon_types": {}} for h in range(8)}}}
    fake = estate.sign_ledger({
        "schema": estate.SCHEMA, "kind": "estate-edge-ledger",
        "generated_at": _ts(0), "window_minutes": 60,
        "hosts": {f"H{h}": {"generated_at": _ts(0), "n": 1, "users": 1,
                            "stale": False, "coverage": {}}
                  for h in range(100)},
        "users": users, "processes": {}, "hashes": {}, "hash_hosts": {},
        "truncated": {},
    })
    report = estate.findings(fake, threshold=5)
    assert not [f for f in report["findings"]
                if f["type"] == "estate_user_fanout"]
    assert report["threshold"] == 10
    # A small estate keeps the exact threshold.
    small_body = {k: v for k, v in fake.items() if k != "integrity"}
    small_body["hosts"] = {k: v for k, v in
                           list(fake["hosts"].items())[:5]}
    small_users = {"shared": {"total": 5, "hosts": {
        f"H{h}": {"count": 1, "first": _ts(10), "last": _ts(1),
                  "sources": {}, "logon_types": {}} for h in range(5)}}}
    small_body["users"] = small_users
    small = estate.sign_ledger(small_body)
    report = estate.findings(small, threshold=5)
    assert report["threshold"] == 5
    assert any(f["type"] == "estate_user_fanout" for f in report["findings"])


# ---------------------------------------------------------------------------
# canary SPN honeytoken
# ---------------------------------------------------------------------------

def test_canary_spn_findings_and_dedupe(tmp_path):
    (tmp_path / "config.json").write_text(json.dumps({
        "canary": {"spns": ["MSSQLSvc/svc-sql.corp.local:1433", "", "x"]}}))
    assert watch._configured_canary_spns(tmp_path) == [
        "MSSQLSvc/svc-sql.corp.local:1433"]
    rows = [
        {"ts": _ts(30), "kind": "auth", "event_id": 4769,
         "user": "CORP\\bob", "service": "MSSQLSvc/svc-sql.corp.local:1433",
         "description": "Kerberos service ticket success service=MSSQLSvc/..."},
        {"ts": _ts(20), "kind": "auth", "event_id": 4769,
         "user": "CORP\\bob", "service": "HTTP/web.corp.local",
         "description": "Kerberos service ticket success service=HTTP/web"},
    ]
    (tmp_path / "data").mkdir()
    store = _write(tmp_path / "data" / "events.jsonl", rows)
    found = watch._canary_spn_findings(
        tmp_path, ["MSSQLSvc/svc-sql.corp.local:1433"])
    assert len(found) == 1
    assert found[0]["type"] == "canary_spn_ticketed"
    assert found[0]["score"] == 10 and found[0]["service"].startswith("MSSQLSvc/")
    assert found[0]["user"] == "CORP\\bob"
    # Second sweep: the same ticket does not re-fire.
    assert watch._canary_spn_findings(
        tmp_path, ["MSSQLSvc/svc-sql.corp.local:1433"]) == []
    assert store.exists()


# ---------------------------------------------------------------------------
# flood priority (inbox + watch cap)
# ---------------------------------------------------------------------------

def test_inbox_coalesces_low_score_and_marks_priority(tmp_path):
    noise = [{"type": "noise", "score": 5, "key": "n1",
              "detail": f"noise {index}"} for index in range(6)]
    first = inbox.ingest(tmp_path, noise, source="test")
    assert first["ingested"] == 1 and first["coalesced"] == 5
    again = inbox.ingest(tmp_path, [{"type": "noise", "score": 5, "key": "n1",
                                     "detail": "later"}], source="test")
    assert again["coalesced"] == 1 and again["ingested"] == 0
    canary = inbox.ingest(tmp_path, [{"type": "canary_tripped", "score": 10,
                                      "detail": "hit"}])
    assert canary["ingested"] == 1
    items = inbox.list_items(tmp_path)["items"]
    noise_row = next(r for r in items if r["finding"]["type"] == "noise")
    canary_row = next(r for r in items
                      if r["finding"]["type"] == "canary_tripped")
    assert noise_row["occurrences"] == 7
    assert noise_row["priority"] is False and canary_row["priority"] is True
    # Two findings with distinct keys stay separate rows.
    inbox.ingest(tmp_path, [{"type": "noise", "score": 5, "key": "n2",
                             "detail": "other"}])
    assert len(inbox.list_items(tmp_path)["items"]) == 3


def test_inbox_prune_protects_priority_under_flood(tmp_path, monkeypatch):
    monkeypatch.setattr(inbox, "MAX_ROWS", 5)
    inbox.ingest(tmp_path, [{"type": "canary_tripped", "score": 10,
                             "detail": "hit 1"},
                            {"type": "edge_swarm_login", "score": 9,
                             "detail": "login"}])
    for index in range(8):
        inbox.ingest(tmp_path, [{"type": "noise", "score": 5,
                                 "key": f"n{index}",
                                 "detail": f"noise {index}"}])
    items = inbox.list_items(tmp_path)["items"]
    assert len(items) == 5
    types = {row["finding"]["type"] for row in items}
    assert "canary_tripped" in types and "edge_swarm_login" in types
    canary = next(row for row in items
                  if row["finding"]["type"] == "canary_tripped")
    # Low-score rows arrive last (newest) yet cannot evict priority rows.
    assert canary["seq"] < max(row["seq"] for row in items)


def test_watch_cap_findings_keeps_priority():
    findings = [{"type": "noise", "score": 5, "detail": str(index)}
                for index in range(80)]
    findings += [{"type": "canary_tripped", "score": 10, "detail": "c1"},
                 {"type": "edge_swarm_login", "score": 9, "detail": "e1"},
                 {"type": "swarm_churn", "score": 8, "detail": "s1"}]
    capped = watch._cap_findings(findings)
    assert len(capped) == watch.MAX_SWEEP_FINDINGS + 1
    types = {item["type"] for item in capped}
    assert {"canary_tripped", "edge_swarm_login", "swarm_churn",
            "sweep_truncated"} <= types
    assert sum(1 for item in capped if item["type"] == "noise") == 57
    assert watch._cap_findings(findings[:5]) == findings[:5]


# ---------------------------------------------------------------------------
# heartbeat
# ---------------------------------------------------------------------------

def test_heartbeat_write_verify_tamper_and_stale(tmp_path):
    missing = watch.verify_heartbeat(tmp_path)
    assert missing["exists"] is False and missing["ok"] is False
    first = watch.write_heartbeat(tmp_path, {"verdict": "clean",
                                             "top_score": 0, "findings": []})
    assert first["seq"] == 1 and first["prev"] == ""
    second = watch.write_heartbeat(tmp_path, {"verdict": "act now",
                                              "top_score": 9, "findings": [1]})
    assert second["seq"] == 2 and second["prev"] == first["digest"]
    verdict = watch.verify_heartbeat(tmp_path)
    assert verdict["ok"] is True and verdict["seq"] == 2
    assert verdict["fresh"] is True and verdict["chain_ok"] is True
    path = tmp_path / watch.HEARTBEAT_FILE
    data = json.loads(path.read_text())
    data["seq"] = 99
    path.write_text(json.dumps(data))
    tampered = watch.verify_heartbeat(tmp_path)
    assert tampered["chain_ok"] is False and tampered["ok"] is False
    stale = watch.verify_heartbeat(tmp_path, max_age_minutes=30,
                                   now=time.time() + 3600 * 2)
    assert stale["fresh"] is False and stale["ok"] is False


# ---------------------------------------------------------------------------
# incremental watch window
# ---------------------------------------------------------------------------

def test_incremental_rows_rolls_only_new_bytes(tmp_path):
    store = tmp_path / "data" / "events.jsonl"
    store.parent.mkdir(parents=True)
    store.write_text("".join(json.dumps(_proc(100 - index)) + "\n"
                             for index in range(3)))
    first = watch._incremental_rows(tmp_path, store)
    assert len(first) == 3 and (tmp_path / watch.SWARM_WINDOW_FILE).exists()
    with store.open("a") as handle:
        for index in range(3, 6):
            handle.write(json.dumps(_proc(100 - index)) + "\n")
    second = watch._incremental_rows(tmp_path, store)
    assert len(second) == 6
    # No new bytes: same window, snapshot intact.
    assert len(watch._incremental_rows(tmp_path, store)) == 6
    state = json.loads((tmp_path / watch.SWARM_WINDOW_FILE).read_text())
    assert state["offset"] == store.stat().st_size
    # Rewritten store resets the window.
    store.write_text(json.dumps(_proc(10)) + "\n")
    third = watch._incremental_rows(tmp_path, store)
    assert len(third) == 1


def test_incremental_rows_seeded_by_single_tail_read(tmp_path):
    store = tmp_path / "events.jsonl"
    rows = [_proc(50 - index) for index in range(4)]
    store.write_text("".join(json.dumps(row) + "\n" for row in rows))
    seeded = watch._incremental_rows(tmp_path, store, seed_rows=rows)
    assert len(seeded) == 4
    assert watch._incremental_rows(tmp_path, store, seed_rows=[]) == seeded


# ---------------------------------------------------------------------------
# enforce: leases, auto-undo, caps, blocklist guard, indicators
# ---------------------------------------------------------------------------

def _fake_execute(calls=None):
    def fake(action, root, target=None, reason=None, apply=False, plan=None):
        if calls is not None:
            calls.append((action, target, bool(apply)))
        if not apply:
            return {"id": 7}
        return {"id": 7, "ok": True, "mode": "applied"}
    return fake


def _edge_login_finding(src="203.0.113.9", score=9):
    return {"type": "edge_swarm_login", "score": score, "src_ip": src,
            "detail": "login burst"}


def test_enforce_auto_action_gets_lease_blocklist_and_auto_undo(tmp_path,
                                                                 monkeypatch):
    calls = []
    monkeypatch.setattr(enforce.actuate, "execute", _fake_execute(calls))
    out = enforce.run(tmp_path, findings=[_edge_login_finding()])
    assert out["applied"] == 1
    row = enforce._read_journal(tmp_path)[-1]
    assert row["auto"] is True and row["action"] == "block_ip"
    assert row["lease_until"] > time.time()
    assert row["blocklist"] is True
    assert blocklist.is_blocked(tmp_path, "203.0.113.9") is True
    # Not yet expired.
    assert enforce.expire(tmp_path)["expired"] == 0
    later = row["lease_until"] + 1
    dry = enforce.expire(tmp_path, now=later)
    assert dry["expired"] == 1 and dry["results"][0]["undo"] == "would-undo"
    undo_calls = []

    def fake_undo(root, entry_id, apply=False, plan=None, timeout=60):
        undo_calls.append((entry_id, bool(apply), plan))
        if not apply:
            return {"id": 900}
        return {"ok": True, "id": 900}

    applied = enforce.expire(tmp_path, apply=True, undo_fn=fake_undo,
                             now=later)
    assert applied["applied"] == 1 and applied["expired"] == 1
    assert undo_calls == [(row["id"], False, None), (row["id"], True, 900)]
    assert blocklist.is_blocked(tmp_path, "203.0.113.9") is False
    # A second expire does not repeat the undo.
    assert enforce.expire(tmp_path, apply=True, undo_fn=fake_undo,
                          now=later)["expired"] == 0
    journal = enforce._read_journal(tmp_path)
    assert journal[-1]["action"] == "auto_undo"
    assert journal[-1]["status"] == "applied"


def test_enforce_renew_keeps_lease_and_parse_policy(tmp_path):
    (tmp_path / "config.json").write_text(json.dumps({"enforcement": {
        "auto_undo_minutes": 30,
        "max_per_type_per_hour": {"block_ip": 3, "bogus": "x"}}}))
    policy = enforce.load_policy(tmp_path)
    assert policy["auto_undo_minutes"] == 30
    assert policy["max_per_type_per_hour"] == {"block_ip": 3}
    now = time.time()
    (tmp_path / "enforce-journal.jsonl").write_text(json.dumps({
        "id": 1, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                     time.gmtime(now - 600)),
        "action": "block_ip", "target": "203.0.113.9", "status": "applied",
        "auto": True, "lease_until": now - 30, "mode": "auto"}) + "\n")
    assert enforce.expire(tmp_path, now=now)["expired"] == 1
    renewed = enforce.renew(tmp_path, 1, minutes=60)
    assert renewed["ok"] is True and renewed["minutes"] == 60
    assert enforce.expire(tmp_path, now=now)["expired"] == 0
    assert enforce.renew(tmp_path, 999)["ok"] is False
    # A non-automatic journal row cannot be renewed.
    (tmp_path / "enforce-journal.jsonl").write_text(json.dumps({
        "id": 2, "ts": _ts(10), "action": "kill_process", "target": "5",
        "status": "applied"}) + "\n")
    assert enforce.renew(tmp_path, 2)["ok"] is False


def test_enforce_expire_tolerates_non_object_journal_lines(tmp_path):
    now = time.time()
    good = {"id": 1, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                         time.gmtime(now - 600)),
            "action": "block_ip", "target": "203.0.113.9",
            "status": "applied", "auto": True, "lease_until": now - 30,
            "mode": "auto"}
    # A JSON array line (hand-edited file) must be skipped, not crash.
    journal = tmp_path / "enforce-journal.jsonl"
    journal.write_text(json.dumps([good]) + "\n" + json.dumps(good) + "\n")
    result = enforce.expire(tmp_path, now=now)
    assert result["ok"] is True and result["expired"] == 1
    assert enforce._read_journal(tmp_path)[0]["id"] == 1


def test_enforce_per_type_hourly_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(enforce.actuate, "execute", _fake_execute())
    (tmp_path / "config.json").write_text(json.dumps({"enforcement": {
        "max_per_type_per_hour": {"block_ip": 1}}}))
    first = enforce.run(tmp_path, findings=[_edge_login_finding("203.0.113.9")])
    assert first["applied"] == 1
    second = enforce.run(tmp_path, findings=[_edge_login_finding("203.0.113.10")])
    assert second["applied"] == 0
    assert second["results"][0]["status"] == "skipped"
    assert "hourly cap" in second["results"][0]["reason"]
    # Journal counts visible in the result.
    assert first["hourly_counts"]["block_ip"] == 1


def test_enforce_blocklist_guard_denies_allowlisted_target(tmp_path,
                                                           monkeypatch):
    calls = []
    monkeypatch.setattr(enforce.actuate, "execute", _fake_execute(calls))
    (tmp_path / "config.json").write_text(json.dumps({
        "blocklist": {"allowlist": ["198.51.100.0/24"]}}))
    out = enforce.run(tmp_path, findings=[_edge_login_finding("198.51.100.5")])
    assert out["applied"] == 0
    assert out["results"][0]["status"] == "denied"
    assert "blocklist guard" in out["results"][0]["reason"]
    assert calls == []


def test_enforce_indicator_findings_proposals_and_signed_flow(tmp_path,
                                                               monkeypatch):
    keys = plugin_api.keygen(tmp_path / "keys")
    indicators = {"sources": [{"value": "203.0.113.50",
                               "reason": "estate_spray_swarm", "score": 9}],
                  "users": [{"value": "alice", "score": 9}],
                  "hashes": [], "hosts": [], "count": 2}
    signed = swarm.sign_indicators(indicators, keys["private_key"])
    findings = enforce.indicator_findings(signed)
    assert len(findings) == 2
    policy = enforce.load_policy(tmp_path)
    proposed = {item["type"]: item for item in enforce.proposals(findings,
                                                                 policy)}
    assert proposed["indicator_source"]["action"] == "block_ip"
    assert proposed["indicator_source"]["mode"] == "pending_approval"
    assert proposed["indicator_user"]["action"] == "disable_user"
    # With an auto-approve rule, indicator_source becomes auto at score 9.
    policy["auto_approve_findings"].append(
        {"finding": "indicator_source", "action": "block_ip"})
    proposed = {item["type"]: item for item in enforce.proposals(findings,
                                                                 policy)}
    assert proposed["indicator_source"]["mode"] == "auto"
    # CLI: signed indicators require the key; valid key dry-runs.
    path = tmp_path / "indicators.json"
    path.write_text(json.dumps(signed))
    import contextlib
    import io
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        rc = cli.main(["enforce", "run", "--root", str(tmp_path),
                       "--dry-run", "--indicators", str(path),
                       "--indicators-key", keys["public_key"]])
    assert rc == 0
    out = json.loads(buffer.getvalue())
    assert out["proposed"] == 2 and out["dry_run"] == 2
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        rc = cli.main(["enforce", "run", "--root", str(tmp_path),
                       "--dry-run", "--indicators", str(path)])
    assert rc == 2
    assert "indicators-key" in buffer.getvalue()


def test_swarm_sign_and_verify_indicators(tmp_path):
    keys = plugin_api.keygen(tmp_path / "keys")
    doc = swarm.indicators([{"type": "estate_spray_swarm", "score": 9,
                             "source": "203.0.113.50", "hosts": ["WS1"]}])
    signed = swarm.sign_indicators(doc, keys["private_key"])
    assert signed["signature"]["alg"] == "ed25519"
    verdict = swarm.verify_indicators(signed, keys["public_key"])
    assert verdict["ok"] is True and verdict["key_id"]
    tampered = json.loads(json.dumps(signed))
    tampered["sources"][0]["value"] = "198.51.100.1"
    assert swarm.verify_indicators(tampered, keys["public_key"])["ok"] is False
    assert swarm.verify_indicators(doc, keys["public_key"])["ok"] is False
    other = plugin_api.keygen(tmp_path / "other")
    assert swarm.verify_indicators(signed, other["public_key"])["ok"] is False
    assert swarm.verify_indicators("x", keys["public_key"])["ok"] is False
    # Wrong key type is rejected cleanly.
    bad = tmp_path / "bad.pem"
    bad.write_text("not a key")
    assert swarm.verify_indicators(signed, bad)["ok"] is False


def test_estate_sync_signs_indicators(tmp_path):
    keys = plugin_api.keygen(tmp_path / "keys")
    entries = []
    for index, host in enumerate(["WS1", "WS2"]):
        path = tmp_path / f"{host}.jsonl"
        rows = [{"ts": _ts(60), "host": host, "kind": "auth",
                 "event_id": 4625, "user": f"CORP\\u{index}",
                 "dest_ip": "203.0.113.50"},
                {"ts": _ts(60), "host": host, "kind": "auth",
                 "event_id": 4625, "user": "CORP\\alice",
                 "dest_ip": "203.0.113.50"},
                {"ts": _ts(30), "host": host, "kind": "auth",
                 "event_id": 4624, "user": "CORP\\alice",
                 "dest_ip": "203.0.113.50"}]
        _write(path, rows)
        entries.append({"name": host, "transport": "file",
                        "events_path": str(path)})
    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps({"hosts": entries}))
    out = tmp_path / "estate"
    result = estate.sync(inventory, out, threshold=2,
                         sign_key=keys["private_key"])
    assert result["ok"] is True
    indicators = json.loads((out / "indicators.json").read_text())
    assert indicators.get("signature", {}).get("alg") == "ed25519"
    assert swarm.verify_indicators(indicators, keys["public_key"])["ok"] is True


# ---------------------------------------------------------------------------
# posture: heartbeat and SPN gaps
# ---------------------------------------------------------------------------

def test_posture_reports_heartbeat_and_spn_gaps(tmp_path):
    res = posture.assess(tmp_path, skip_host=True)
    joined = " ".join(res["gaps"])
    assert "watch heartbeat" in joined and "canary SPNs" in joined
    controls = {c["control"]: c for c in res["controls"]}
    assert controls["watch_heartbeat"]["state"] == "missing"
    assert controls["canary_spns"]["state"] == "none"
    watch.write_heartbeat(tmp_path, {"verdict": "clean", "top_score": 0,
                                     "findings": []})
    (tmp_path / "config.json").write_text(json.dumps({
        "canary": {"spns": ["MSSQLSvc/svc-sql.corp.local:1433"]}}))
    res = posture.assess(tmp_path, skip_host=True)
    controls = {c["control"]: c for c in res["controls"]}
    assert controls["watch_heartbeat"]["state"] == "fresh"
    assert controls["canary_spns"]["state"] == "configured"
    assert "watch heartbeat" not in " ".join(res["gaps"])


# ---------------------------------------------------------------------------
# CLI surface
# ---------------------------------------------------------------------------

def test_cli_edge_blocklist_and_follow(tmp_path, capsys):
    assert cli.main(["edge", "blocklist", "add", "203.0.113.9", "--root",
                     str(tmp_path), "--reason", "edge login", "--ttl", "30"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["entry"]["value"] == "203.0.113.9"
    assert cli.main(["edge", "blocklist", "list", "--root", str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["count"] == 1
    assert cli.main(["edge", "blocklist", "export", "--root", str(tmp_path),
                     "--format", "nginx"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert "deny 203.0.113.9;" in out["content"]
    assert cli.main(["edge", "blocklist", "remove", "203.0.113.9", "--root",
                     str(tmp_path)]) == 0
    capsys.readouterr()
    assert cli.main(["edge", "blocklist", "expire", "--root",
                     str(tmp_path)]) == 0
    capsys.readouterr()
    assert cli.main(["edge", "blocklist", "add", "bogus", "--root",
                     str(tmp_path)]) == 1
    capsys.readouterr()
    log = tmp_path / "access.log"
    log.write_text(_line(_ts(30), "203.0.113.5", "/", 200) + "\n")
    assert cli.main(["edge", "follow", str(log), "--root", str(tmp_path),
                     "--no-ingest"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["new_rows"] == 1
    assert cli.main(["edge", "follow", str(tmp_path / "missing"), "--root",
                     str(tmp_path)]) == 1
    capsys.readouterr()
    # edge ingest accepts the trusted-proxy flags
    (tmp_path / "config.json").write_text(json.dumps({}))
    assert cli.main(["edge", "ingest", str(log), "--events",
                     str(tmp_path / "events.jsonl"), "--root",
                     str(tmp_path), "--trusted-proxy", "10.0.0.0/8"]) == 0
    capsys.readouterr()


def test_cli_swarm_indicators_sign_verify(tmp_path, capsys):
    keys = plugin_api.keygen(tmp_path / "keys")
    findings = tmp_path / "findings.json"
    findings.write_text(json.dumps({"findings": [
        {"type": "estate_spray_swarm", "score": 9, "source": "203.0.113.50",
         "hosts": ["WS1", "WS2"]}]}))
    signed_path = tmp_path / "signed.json"
    assert cli.main(["swarm", "indicators", "--findings", str(findings),
                     "--sign-key", keys["private_key"]]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out.get("signature", {}).get("alg") == "ed25519"
    signed_path.write_text(json.dumps(out))
    assert cli.main(["swarm", "indicators", "--findings", str(signed_path),
                     "--verify-key", keys["public_key"]]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["verified"]["ok"] is True
    other = plugin_api.keygen(tmp_path / "other")
    assert cli.main(["swarm", "indicators", "--findings", str(signed_path),
                     "--verify-key", other["public_key"]]) == 1
    capsys.readouterr()


def test_cli_enforce_expire_renew_and_watch_heartbeat(tmp_path, capsys,
                                                      monkeypatch):
    now = time.time()
    (tmp_path / "enforce-journal.jsonl").write_text(json.dumps({
        "id": 1, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                     time.gmtime(now - 600)),
        "action": "block_ip", "target": "203.0.113.9", "status": "applied",
        "auto": True, "lease_until": now - 30, "mode": "auto"}) + "\n")
    assert cli.main(["enforce", "expire", "--root", str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["expired"] == 1 and out["applied"] == 0
    assert cli.main(["enforce", "renew", "--root", str(tmp_path), "--id",
                     "1", "--minutes", "60"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert cli.main(["enforce", "renew", "--root", str(tmp_path), "--id",
                     "99"]) == 1
    capsys.readouterr()
    assert cli.main(["watch", "heartbeat", "--root", str(tmp_path)]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["exists"] is False
    assert cli.main(["watch", "heartbeat", "--root", str(tmp_path),
                     "--write"]) == 0
    capsys.readouterr()
    assert cli.main(["watch", "heartbeat", "--root", str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["seq"] == 1


def test_cli_eval_swarm_includes_new_scenarios(tmp_path, capsys):
    assert cli.main(["eval", "swarm"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["passed"] == out["total"] >= 17
    names = {item["name"] for item in out["scenarios"]}
    assert {"host_agent_toolkit", "army_wave_edge", "slow_spray",
            "xff_and_blocklist", "auto_undo_lease", "flood_priority",
            "signed_indicators"} <= names