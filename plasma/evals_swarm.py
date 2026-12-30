"""Purple-team scenarios for agentic swarm attacks — deterministic, offline.

Each scenario builds a small synthetic store, access log or estate ledger and
asserts what Plasma's deterministic engines report. The kill-chain shapes are
modelled on autonomous attack tools (recon churn, fan-out and port scanning,
a distributed low-and-slow spray, an edge enumeration/login/exploit burst, a
credential canary trip) plus the containment proposals the policy layer makes.

Run: ``plasma eval swarm`` — exits 0 only when every scenario holds.
"""

from __future__ import annotations

import json
import tempfile
import threading
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import blocklist, canary_tokens, edge, enforce, estate, inbox, swarm


def _ts(base: datetime, seconds: int) -> str:
    return (base + timedelta(seconds=seconds)).isoformat().replace(
        "+00:00", "Z")


def _base() -> datetime:
    return datetime.now(timezone.utc) - timedelta(minutes=30)


def _row(base, seconds, **fields) -> dict:
    row = {"ts": _ts(base, seconds), "host": "WS1", "kind": "process",
           "user": "CORP\\analyst"}
    row.update(fields)
    return row


def _scenario_clean_host(**_):
    base = _base()
    rows = []
    for index in range(12):
        rows.append(_row(base, index * 20, process="explorer.exe",
                         parent="userinit.exe", pid=1000 + index,
                         cmdline="explorer.exe"))
        rows.append(_row(base, index * 20 + 5, process="notepad.exe",
                         parent="explorer.exe", pid=2000 + index,
                         cmdline="notepad.exe C:\\docs\\note.txt"))
    findings = swarm.scan_rows(rows)
    return (not findings, "no swarm findings", [f["type"] for f in findings],
            "benign explorer/notepad activity must stay quiet")


def _scenario_agent_churn(**_):
    base = _base()
    commands = [
        "get-childitem", "get-netipaddress", "get-process", "whoami /all",
        "ipconfig /all", "net user", "nltest /dclist", "systeminfo",
        "tasklist /svc", "get-localgroup", "query user", "get-service",
    ]
    rows = []
    for index, command in enumerate(commands):
        rows.append(_row(base, index * 10, process="powershell.exe",
                         parent="cmd.exe", pid=3000 + index,
                         cmdline=f"powershell -NoProfile -Command {command}"))
    findings = swarm.scan_rows(rows)
    types = [f["type"] for f in findings]
    return ("swarm_churn" in types, ["swarm_churn"], types,
            f"{len(commands)} distinct shapes in 2 min")


def _scenario_scan_and_fanout(**_):
    base = _base()
    rows = []
    for index in range(16):
        rows.append(_row(base, index * 5, process="python.exe",
                         parent="cmd.exe", pid=4000,
                         cmdline=f"python.exe probe.py --target 10.0.0.{index}",
                         dest_ip=f"10.0.0.{index}", dest_port=445))
    for index in range(14):
        rows.append(_row(base, index * 5, process="masscan.exe",
                         parent="cmd.exe", pid=4001,
                         cmdline="masscan.exe 10.0.1.0/24 -p80,443",
                         dest_ip=f"10.0.1.{1 + index % 4}",
                         dest_port=1000 + index))
    findings = swarm.scan_rows(rows)
    types = {f["type"] for f in findings}
    expected = {"swarm_fanout", "swarm_scan"}
    return (expected <= types, sorted(expected), sorted(types),
            "many destinations and many ports from one image")


def _scenario_branching(**_):
    base = _base()
    children = [
        "whoami.exe", "ipconfig.exe", "net.exe", "nltest.exe", "curl.exe",
        "certutil.exe", "powershell.exe", "wmic.exe", "reg.exe", "sc.exe",
        "schtasks.exe", "findstr.exe", "systeminfo.exe",
    ]
    rows = [_row(base, index * 8, process=child, parent="cmd.exe",
                 pid=5000 + index, cmdline=f"{child} /?")
            for index, child in enumerate(children)]
    findings = swarm.scan_rows(rows)
    types = [f["type"] for f in findings]
    return ("swarm_branching" in types, ["swarm_branching"], types,
            f"cmd.exe spawned {len(children)} distinct children in 2 min")


def _scenario_local_spray(**_):
    base = _base()
    users = ["alice", "bob", "carol", "dave", "erin", "frank", "grace"]
    rows = []
    for index in range(9):
        rows.append(_row(base, index * 20, kind="auth", event_id=4625,
                         process=None, user=f"CORP\\{users[index % len(users)]}",
                         dest_ip="198.51.100.23", description="logon fail"))
    findings = swarm.scan_rows(rows)
    types = [f["type"] for f in findings]
    return ("swarm_spray_local" in types, ["swarm_spray_local"], types,
            "9 failures across 7 accounts in 3 min")


def _scenario_estate_burst_and_spray():
    now = datetime.now(timezone.utc)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        def store(name, rows):
            path = root / f"{name}.jsonl"
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            return path

        def row(seconds_ago, **fields):
            stamp = (now - timedelta(seconds=seconds_ago)).isoformat().replace(
                "+00:00", "Z")
            base = {"ts": stamp, "kind": "process", "process": "cmd.exe",
                    "parent": "explorer.exe", "user": "CORP\\user"}
            base.update(fields)
            return base

        # 240 + 120 rows inside a 40-second span: whatever 5-minute bucket
        # boundary falls in that span, the larger side holds >= 180 rows.
        ws1_rows = [row(60 + (i % 40), process="cmd.exe") for i in range(240)]
        ws1_rows += [row(60 + i, kind="auth", event_id=4625,
                         user=f"CORP\\spray{i % 6}", process=None,
                         dest_ip="203.0.113.50", description="logon fail")
                     for i in range(6)]
        ws1_rows += [row(60, kind="auth", event_id=4625, user="CORP\\alice",
                         process=None, dest_ip="203.0.113.50")]
        ws1_rows += [row(2400 + i * 300, process="cmd.exe") for i in range(6)]
        ws2_rows = [row(60 + (i % 40), process="cmd.exe") for i in range(120)]
        ws2_rows += [row(60, kind="auth", event_id=4625,
                         user="CORP\\spray0", process=None,
                         dest_ip="203.0.113.50")]
        ws2_rows += [row(60, kind="auth", event_id=4625, user="CORP\\alice",
                         process=None, dest_ip="203.0.113.50")]
        ws2_rows += [row(2400 + i * 300, process="cmd.exe") for i in range(6)]
        ws3_rows = [row(60, kind="auth", event_id=4625, user="CORP\\alice",
                        process=None, dest_ip="203.0.113.50")]
        ws3_rows += [row(1800 + i * 300, process="cmd.exe") for i in range(8)]
        ledgers = [
            estate.build(store("ws1", ws1_rows), host="WS1"),
            estate.build(store("ws2", ws2_rows), host="WS2"),
            estate.build(store("ws3", ws3_rows), host="WS3"),
        ]
        merged = estate.merge(ledgers)
        report = estate.findings(merged)
        found = [f for f in report["findings"]
                 if f["type"].startswith(("estate_swarm", "estate_spray"))]
        types = sorted({f["type"] for f in found})
        expected = ["estate_spray_slow", "estate_spray_swarm",
                    "estate_swarm_breadth", "estate_swarm_burst"]
        indicators = report.get("indicators") or {}
        sources = {item["value"] for item in indicators.get("sources") or []}
        ok = all(name in types for name in expected) and \
            "203.0.113.50" in sources
        return (ok, expected, types,
                ("burst + breadth + distributed spray across 3 host "
                 "ledgers; indicator carries the spray source"))


def _scenario_edge_probe_burst():
    base = _base()
    rows = []

    def http(seconds, src, path, status, user=None, ua="python-requests/2"):
        rows.append({
            "ts": _ts(base, seconds), "src_ip": src, "path": path,
            "method": "GET", "status": status, "user": user,
            "user_agent": ua, "host": "edge1",
        })

    for index in range(40):
        http(index * 5, "198.51.100.7", f"/admin/panel{index}", 404)
    for index in range(12):
        http(index * 15, "198.51.100.8", "/login", 401,
             user=f"acct{index % 6}", ua="curl/8.5")
    for index, path in enumerate([
            "/../../etc/passwd", "/search?q=1 union select password from users",
            "/comment?text=<script>alert(1)</script>",
            "/run?cmd=;cat /etc/passwd"]):
        http(index * 5, "198.51.100.9", path, 500)
    for index in range(16):
        for attempt in range(2):
            http(index * 2 + attempt, f"192.0.2.{index + 1}",
                 f"/probe{attempt}", 403)
    findings = edge.probe_findings(rows)
    types = {f["type"] for f in findings}
    expected = {"edge_swarm_enum", "edge_swarm_login",
                "edge_exploit_probe", "edge_swarm_distributed"}
    return (expected <= types, sorted(expected), sorted(types),
            ("one enum source, one login source, one exploit source and a "
             "distributed probe"))


def _scenario_edge_ingest_roundtrip():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        log = root / "access.log"
        lines = [
            '198.51.100.7 - - [10/Oct/2026:13:55:36 -0700] "GET /a HTTP/1.1" 404 10 "-" "curl/8"',
            '198.51.100.7 - - [10/10/2026:13:55:37 -0700] "GET /b HTTP/1.1" 200 10 "-" "curl/8"',
            '{"ts":"2026-10-10T20:55:38Z","src_ip":"198.51.100.8","method":"POST","path":"/login","status":401,"user":"alice"}',
            "not a log line",
        ]
        log.write_text("\n".join(lines) + "\n")
        store = root / "events.jsonl"
        result = edge.ingest_log(log, store, host="edge1")
        scanned = edge.scan_store(store)
        ok = (result["parsed"] == 3 and result["written"] == 3 and
              result["skipped"] == 1 and scanned["http_rows"] == 3)
        return (ok, "3 parsed, 1 skipped, 3 http rows",
                (f"parsed={result['parsed']} written={result['written']} "
                 f"skipped={result['skipped']} "
                 f"http_rows={scanned['http_rows']}"),
                "combined + JSON lines ingest into the bounded store")


def _scenario_credential_canary():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        token = canary_tokens.create(
            root, "credential", base_url="http://127.0.0.1:8088",
            name=".env")
        artifact = Path(token["artifact"]).read_text(encoding="utf-8")
        server, info = canary_tokens.make_server(
            root, "127.0.0.1", 0, max_requests=1)
        if server is None:
            return (False, "canary server", str(info), "server failed to bind")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{info['port']}/t/{token['id']}"
            # literal loopback HTTP URL with an integer port
            with urllib.request.urlopen(url, timeout=5) as response:  # nosec B310
                status = response.status
        finally:
            thread.join(timeout=5)
            server.server_close()
        store = root / "events.jsonl"
        hits = canary_tokens.collect_http_hits(root, store)
        ok = (status == 200 and token.get("category") == "credential" and
              "API_BASE_URL=" in artifact and token["id"] in artifact and
              hits.get("appended", 0) >= 1)
        return (ok, "200 + 1 appended canary hit",
                (f"status={status} appended={hits.get('appended')} "
                 f"category={token.get('category')}"),
                "credential file embeds a live HTTP canary URL")


def _scenario_containment_proposals():
    policy = enforce.load_policy("__no_such_root__")
    findings = [
        {"type": "edge_swarm_login", "score": 9, "src_ip": "198.51.100.8",
         "detail": "login burst"},
        {"type": "edge_exploit_probe", "score": 8, "src_ip": "198.51.100.9",
         "detail": "exploit probe"},
        {"type": "swarm_churn", "score": 8, "pid": 1234,
         "process": "powershell.exe", "detail": "churn"},
        {"type": "estate_spray_swarm", "score": 9, "source": "203.0.113.50",
         "detail": "spray"},
    ]
    proposed = enforce.proposals(findings, policy)
    by_type = {item["type"]: item for item in proposed}
    login = by_type.get("edge_swarm_login") or {}
    churn = by_type.get("swarm_churn") or {}
    spray = by_type.get("estate_spray_swarm") or {}
    ok = (login.get("action") == "block_ip" and
          login.get("target") == "198.51.100.8" and
          login.get("mode") == "auto" and
          churn.get("action") == "kill_process" and
          churn.get("mode") == "denied" and
          spray.get("action") == "block_ip" and
          spray.get("target") == "203.0.113.50")
    return (ok, "login auto block_ip, churn denied at score 8, spray block_ip",
            {k: (v.get("action"), v.get("mode")) for k, v in by_type.items()},
            ("narrow auto-approval fires at score 9 only; everything else "
             "stays gated"))



def _scenario_host_agent_toolkit():
    base = _base()
    rows = []
    verbs = [("whoami.exe", "whoami /all"), ("ipconfig.exe", "ipconfig /all"),
             ("nltest.exe", "nltest /dclist:corp"),
             ("systeminfo.exe", "systeminfo"),
             ("net.exe", "net user /domain")]
    for index, (image, cmd) in enumerate(verbs):
        rows.append(_row(base, 300 + index * 5, process=image,
                         parent="cmd.exe", pid=7000 + index, cmdline=cmd))
    lols = ["certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe",
            "wmic.exe", "schtasks.exe"]
    for index, image in enumerate(lols):
        rows.append(_row(base, 400 + index * 5, process=image,
                         parent="cmd.exe", pid=7100 + index,
                         cmdline=f"{image} /?"))
    for index in range(22):
        rows.append(_row(base, 500 + index * 2, process="powershell.exe",
                         parent="cmd.exe", ppid=9000, pid=7200 + index,
                         cmdline="powershell -Command echo"))
    for index in range(7):
        rows.append(_row(base, 900 + index * 60 + (index % 2),
                         kind="network", process="agent.exe",
                         parent="cmd.exe", dest_ip="203.0.113.7",
                         dest_port=443, cmdline=""))
    for index in range(3):
        rows.append(_row(base, 1100 + index, kind="auth", event_id=4720,
                         process=None, user=f"CORP\\new{index}"))
    findings = swarm.scan_rows(rows)
    types = {f["type"] for f in findings}
    expected = {"swarm_recon", "swarm_lolbin_breadth", "swarm_spawn_rate",
                "swarm_beacon", "swarm_identity_burst"}
    return (expected <= types, sorted(expected), sorted(types),
            ("recon + LOLBin breadth + spawn rate + beacon + identity "
             "burst from one synthetic agent toolkit"))


def _scenario_army_wave_edge():
    base = _base()
    rows = []
    paths = ["/", "/login", "/dashboard"]
    for index in range(30):
        src = f"192.0.2.{index + 1}"
        for order, path in enumerate(paths):
            rows.append({"ts": _ts(base, 100 + index * 2 + order),
                         "host": "edge1", "kind": "http", "src_ip": src,
                         "method": "POST" if path == "/login" else "GET",
                         "path": path,
                         "status": 401 if path == "/login" else 200})
    findings = edge.probe_findings(rows)
    types = {f["type"] for f in findings}
    expected = {"edge_army_signature", "edge_swarm_single_shot",
                "edge_swarm_subnet"}
    return (expected <= types, sorted(expected), sorted(types),
            ("30 single-shot sources sharing a 3-path sequence in one /24"))


def _scenario_slow_spray():
    now = datetime.now(timezone.utc)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "slow.jsonl"
        rows = []
        for index in range(6):
            rows.append({"ts": (now - timedelta(minutes=30 + index * 30))
                         .isoformat().replace("+00:00", "Z"),
                         "host": "EW", "kind": "auth", "event_id": 4625,
                         "user": f"CORP\\slow{index}",
                         "dest_ip": "203.0.113.77"})
        rows.append({"ts": (now - timedelta(minutes=20)).isoformat().replace(
            "+00:00", "Z"), "host": "EW", "kind": "auth", "event_id": 4624,
            "user": "CORP\\slow0", "dest_ip": "203.0.113.77"})
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        ledger = estate.build(path, host="EW", window_minutes=60)
        report = estate.findings(ledger)
        types = {f["type"] for f in report["findings"]}
        expected = {"estate_spray_swarm_slow", "estate_spray_success"}
        return (expected <= types, sorted(expected), sorted(types),
                ("six failures spread over 3h vanish from the 60-min window "
                 "but survive the 24h decayed sketch; then a success from the "
                 "same source"))


def _scenario_xff_and_blocklist():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "config.json").write_text(json.dumps({
            "edge": {"trusted_proxies": ["10.0.0.0/8"]},
            "blocklist": {"allowlist": ["198.51.100.0/24"]}}))
        log = root / "access.log"
        lines = [
            json.dumps({"ts": "2026-12-30T10:00:00Z",
                        "remote_addr": "10.0.0.5",
                        "x_forwarded_for": "203.0.113.44, 10.0.0.5",
                        "method": "GET", "path": "/admin", "status": 404}),
            json.dumps({"ts": "2026-12-30T10:00:01Z",
                        "remote_addr": "198.51.100.9",
                        "x_forwarded_for": "203.0.113.45",
                        "method": "GET", "path": "/x", "status": 404}),
        ]
        log.write_text("\n".join(lines) + "\n")
        store = root / "events.jsonl"
        result = edge.ingest_log(log, store, host="edge1", root=root)
        rows = [json.loads(line) for line in store.read_text().splitlines()]
        trusted_ok = (rows[0]["src_ip"] == "203.0.113.44"
                      and rows[0]["peer_ip"] == "10.0.0.5")
        untrusted_ok = rows[1]["src_ip"] == "198.51.100.9"
        blocked = blocklist.add(root, "198.51.100.9", "test")
        allowed_add = blocklist.add(root, "203.0.113.44", "edge login", 9,
                                    ttl_minutes=30)
        exported = blocklist.export(root, "nginx")["content"]
        ok = (trusted_ok and untrusted_ok and result["written"] == 2
              and blocked.get("code") == "ALLOWLISTED"
              and allowed_add.get("ok") is True
              and "deny 203.0.113.44;" in exported)
        return (ok, "XFF via trusted proxy; allowlist refuses; nginx export",
                (f"trusted={trusted_ok} untrusted={untrusted_ok} "
                 f"blocked={blocked.get('code')} add={allowed_add.get('ok')}"),
                "edge X-Forwarded-For handling and expiring blocklist")


def _scenario_auto_undo_lease():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        now = time.time()
        rows = [
            {"id": 1, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                          time.gmtime(now - 7200)),
             "action": "block_ip", "target": "203.0.113.77",
             "status": "applied", "auto": True, "lease_until": now - 600,
             "mode": "auto"},
            {"id": 2, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                          time.gmtime(now - 7200)),
             "action": "block_ip", "target": "203.0.113.78",
             "status": "applied", "auto": True, "lease_until": now + 600,
             "mode": "auto"},
        ]
        (root / "enforce-journal.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in rows))
        dry = enforce.expire(root, apply=False)
        calls = []

        def fake_undo(root_, entry_id, apply=False, plan=None, timeout=60):
            calls.append((entry_id, bool(apply)))
            if not apply:
                return {"id": 900 + entry_id}
            return {"ok": True, "id": 900 + entry_id}

        applied = enforce.expire(root, apply=True, undo_fn=fake_undo)
        ok = (dry["expired"] == 1 and [r["id"] for r in dry["results"]] == [1]
              and applied["applied"] == 1
              and calls == [(1, False), (1, True)])
        return (ok, "1 expired lease undone, 1 active kept",
                (f"dry_expired={dry['expired']} applied={applied['applied']} "
                 f"calls={calls}"),
                "automatic actions expire unless renewed")


def _scenario_flood_priority():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        noise = [{"type": "noise", "score": 5, "key": "n1",
                  "detail": f"noise {index}"} for index in range(5)]
        first = inbox.ingest(root, noise)
        canary = inbox.ingest(root, [{"type": "canary_tripped", "score": 10,
                                      "detail": "canary hit"}])
        second = inbox.ingest(root, [{"type": "noise", "score": 5, "key": "n1",
                                      "detail": "noise later"}])
        items = inbox.list_items(root)["items"]
        noise_rows = [r for r in items
                      if r["finding"].get("type") == "noise"]
        canary_rows = [r for r in items
                       if r["finding"].get("type") == "canary_tripped"]
        ok = (first["ingested"] == 1 and first["coalesced"] == 4
              and canary.get("ingested") == 1
              and second["coalesced"] == 1
              and noise_rows[0].get("occurrences") == 6
              and len(canary_rows) == 1
              and canary_rows[0].get("priority") is True
              and noise_rows[0].get("priority") is False)
        return (ok, "1 noise row with 6 occurrences; canary kept priority",
                (f"ingested={first['ingested']} coalesced={first['coalesced']}"
                 f"+{second['coalesced']} occ="
                 f"{noise_rows[0].get('occurrences')} canary="
                 f"{len(canary_rows)}"),
                "flood coalescing and priority reservation in the inbox")


def _scenario_signed_indicators():
    from . import plugin_api
    with tempfile.TemporaryDirectory() as tmp:
        keys = plugin_api.keygen(tmp)
        doc = {"sources": [{"value": "203.0.113.50",
                            "reason": "estate_spray_swarm", "score": 9}],
               "users": [{"value": "alice", "score": 9}],
               "hashes": [], "hosts": []}
        signed = swarm.sign_indicators(doc, keys["private_key"])
        good = swarm.verify_indicators(signed, keys["public_key"])
        tampered = dict(signed)
        tampered["sources"] = [{"value": "198.51.100.1"}]
        bad = swarm.verify_indicators(tampered, keys["public_key"])
        findings = enforce.indicator_findings(signed)
        policy = enforce.load_policy("__missing__")
        proposed = enforce.proposals(findings, policy)
        by_type = {item["type"]: item for item in proposed}
        ok = (good.get("ok") is True and bad.get("ok") is False
              and len(findings) == 2
              and by_type.get("indicator_source", {}).get("action")
              == "block_ip"
              and by_type.get("indicator_source", {}).get("mode")
              == "pending_approval"
              and by_type.get("indicator_user", {}).get("action")
              == "disable_user")
        return (ok, "signed bundle verifies; tamper fails; proposals map",
                (f"good={good.get('ok')} bad={bad.get('ok')} "
                 f"proposals={sorted(by_type)}"),
                "Ed25519-signed indicators become policy-evaluable findings")


SCENARIOS = [
    ("clean_host_store", _scenario_clean_host),
    ("agent_churn", _scenario_agent_churn),
    ("scan_and_fanout", _scenario_scan_and_fanout),
    ("branching", _scenario_branching),
    ("local_spray", _scenario_local_spray),
    ("estate_burst_and_spray", _scenario_estate_burst_and_spray),
    ("edge_probe_burst", _scenario_edge_probe_burst),
    ("edge_ingest_roundtrip", _scenario_edge_ingest_roundtrip),
    ("credential_canary", _scenario_credential_canary),
    ("containment_proposals", _scenario_containment_proposals),
    ("host_agent_toolkit", _scenario_host_agent_toolkit),
    ("army_wave_edge", _scenario_army_wave_edge),
    ("slow_spray", _scenario_slow_spray),
    ("xff_and_blocklist", _scenario_xff_and_blocklist),
    ("auto_undo_lease", _scenario_auto_undo_lease),
    ("flood_priority", _scenario_flood_priority),
    ("signed_indicators", _scenario_signed_indicators),
]


def run(names: list[str] | None = None) -> dict:
    """Run all (or named) swarm scenarios. Deterministic and offline."""
    wanted = set(names or [])
    results = []
    for name, fn in SCENARIOS:
        if wanted and name not in wanted:
            continue
        try:
            ok, expected, got, detail = fn()
        except Exception as exc:  # noqa: BLE001 - a scenario crashing is a failure
            ok, expected, got, detail = False, "no exception", str(exc), \
                "scenario raised"
        results.append({
            "name": name, "ok": bool(ok), "expected": expected,
            "got": got, "detail": detail,
        })
    passed = sum(1 for item in results if item["ok"])
    return {
        "ok": passed == len(results) and bool(results),
        "passed": passed,
        "total": len(results),
        "scenarios": results,
    }
