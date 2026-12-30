"""Edge automation tests: blocklist exports, push/verify/restore, loop closure."""

import json
from pathlib import Path

from plasma import blocklist, cli, edgepush, enforce, killswitch, posture


class FakeRunner:
    def __init__(self, handler=None):
        self.calls = []
        self.handler = handler

    def __call__(self, argv, timeout=30):
        argv = [str(a) for a in argv]
        self.calls.append(argv)
        if self.handler is not None:
            return self.handler(argv, timeout)
        return {"rc": 0, "stdout": "", "stderr": ""}


def _write_config(root, targets):
    (Path(root) / "config.json").write_text(
        json.dumps({"blocklist": {"targets": targets}}), encoding="utf-8")


def _nginx_target(path, **extra):
    target = {"name": "edge-nginx", "type": "nginx", "path": str(path),
              "test_cmd": ["fake-nginx", "-t"],
              "reload_cmd": ["fake-nginx", "-s", "reload"]}
    target.update(extra)
    return target


def _ok_handler(argv, timeout):
    return {"rc": 0, "stdout": "", "stderr": ""}


# ---------------------------------------------------------------------------
# blocklist exports + allowlist/locking fixes
# ---------------------------------------------------------------------------

def test_blocklist_new_export_formats(tmp_path):
    assert blocklist.add(tmp_path, "203.0.113.9", reason="login")["ok"]
    assert blocklist.add(tmp_path, "198.51.100.0/24", reason="scan")["ok"]
    haproxy = blocklist.export(tmp_path, "haproxy")
    assert haproxy["content"] == "198.51.100.0/24\n203.0.113.9\n"
    assert haproxy["count"] == 2
    crowd = blocklist.export(tmp_path, "crowdsec")
    lines = crowd["content"].splitlines()
    assert lines[0] == "duration,reason,scope,type,value"
    assert "1h,plasma-edge,range,ban,198.51.100.0/24" in lines
    assert "1h,plasma-edge,ip,ban,203.0.113.9" in lines
    nft = blocklist.export(tmp_path, "nftables")
    assert "table inet plasma_blocklist" in nft["content"]
    assert "type ipv4_addr" in nft["content"]
    assert "203.0.113.9" in nft["content"]
    ipset = blocklist.export(tmp_path, "ipset")
    assert "create plasma_blocklist4 hash:net family inet -exist" in ipset["content"]
    assert "add plasma_blocklist4 203.0.113.9 -exist" in ipset["content"]
    assert blocklist.export(tmp_path, "bogus")["formats"] == list(
        blocklist.EXPORT_FORMATS)


def test_blocklist_allowlist_accepts_wide_ranges_and_lifts_existing(tmp_path):
    (tmp_path / "config.json").write_text(json.dumps({"blocklist": {
        "allowlist": ["10.0.0.0/7"]}}))
    refused = blocklist.add(tmp_path, "10.1.2.3")
    assert refused["ok"] is False and refused["code"] == "ALLOWLISTED"
    assert "10.0.0.0/7" in refused["error"]
    assert blocklist.add(tmp_path, "203.0.113.9")["ok"]
    # adding the address to the allowlist later lifts the block immediately
    (tmp_path / "config.json").write_text(json.dumps({"blocklist": {
        "allowlist": ["203.0.113.0/24"]}}))
    assert blocklist.list_entries(tmp_path)["count"] == 0
    assert blocklist.is_blocked(tmp_path, "203.0.113.9") is False
    assert "203.0.113.9" not in blocklist.export(tmp_path, "nginx")["content"]


def test_blocklist_corrupt_config_fails_closed(tmp_path):
    (tmp_path / "config.json").write_text("{not json")
    result = blocklist.add(tmp_path, "203.0.113.9")
    assert result["ok"] is False and result["code"] == "ALLOWLISTED"
    assert "failing closed" in result["error"]


def test_blocklist_ipv4_mapped_is_blocked(tmp_path):
    assert blocklist.add(tmp_path, "10.0.0.0/8")["ok"]
    assert blocklist.is_blocked(tmp_path, "::ffff:10.4.5.6") is True
    assert blocklist.is_blocked(tmp_path, "::ffff:192.0.2.1") is False


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------

def test_configured_targets_validation(tmp_path):
    _write_config(tmp_path, [
        {"name": "n1", "type": "nginx", "path": "/tmp/x.conf"},
        {"name": "bad", "type": "nginx"},  # missing path
        {"name": "weird", "type": "teapot"},
        {"name": "off", "type": "haproxy", "path": "/tmp/y", "enabled": False},
        {"name": "fw", "type": "windows_firewall", "rule": "MyBlock",
         "chunk_size": 5000},
        {"name": "n1", "type": "iis"},  # duplicate
    ])
    targets, errors = edgepush.configured_targets(tmp_path)
    assert [t["name"] for t in targets] == ["n1", "fw"]
    assert any("needs 'path'" in e for e in errors)
    assert any("unknown type" in e for e in errors)
    assert any("duplicate" in e for e in errors)
    nginx = targets[0]
    assert nginx["test_cmd"] == ["nginx", "-t"]
    assert nginx["reload_cmd"] == ["nginx", "-s", "reload"]
    fw = targets[1]
    assert fw["rule"] == "MyBlock" and fw["chunk_size"] == 1000


def test_configured_targets_defaults_for_haproxy_crowdsec(tmp_path):
    _write_config(tmp_path, [
        {"name": "h", "type": "haproxy", "path": "/tmp/h.lst"},
        {"name": "c", "type": "crowdsec", "path": "/tmp/d.csv"},
        {"name": "i", "type": "iis"},
    ])
    targets, errors = edgepush.configured_targets(tmp_path)
    assert errors == []
    by = {t["name"]: t for t in targets}
    assert by["h"]["test_cmd"] is None
    assert by["h"]["reload_cmd"] == ["systemctl", "reload", "haproxy"]
    assert by["c"]["reload_cmd"] == ["cscli", "decisions", "import", "-i",
                                     "/tmp/d.csv"]
    assert by["i"]["rule"] == "PlasmaBlocklist"


# ---------------------------------------------------------------------------
# nginx target: dry-run, apply, verify, restore, failure rollback
# ---------------------------------------------------------------------------

def test_nginx_push_apply_verify_restore_and_loop(tmp_path):
    conf = tmp_path / "plasma-blocklist.conf"
    _write_config(tmp_path, [_nginx_target(conf)])
    assert blocklist.add(tmp_path, "203.0.113.9", reason="login")["ok"]
    assert blocklist.add(tmp_path, "198.51.100.0/24", reason="scan")["ok"]

    runner = FakeRunner(_ok_handler)
    dry = edgepush.push(tmp_path, runner=runner)
    assert dry["ok"] is True and dry["mode"] == "dry-run"
    item = dry["results"][0]
    assert item["changed"] is True and item["added_count"] == 2
    assert item["commands"] == [["fake-nginx", "-t"],
                                ["fake-nginx", "-s", "reload"]]
    assert not conf.exists() and runner.calls == []

    applied = edgepush.push(tmp_path, apply=True, runner=runner)
    assert applied["ok"] is True and applied["applied"] == 1
    text = conf.read_text()
    assert "deny 198.51.100.0/24;" in text and "deny 203.0.113.9;" in text
    assert "deny 203.0.113.9;" in text
    assert runner.calls == [["fake-nginx", "-t"],
                            ["fake-nginx", "-s", "reload"]]
    state = edgepush._load_state(tmp_path)["targets"]["edge-nginx"]
    assert state["ok"] is True and state["backup"] is None
    assert state["backup_existed"] is False
    assert state["applied"] == ["198.51.100.0/24", "203.0.113.9"]

    check = edgepush.verify(tmp_path, runner=runner)
    assert check["ok"] is True and check["results"][0]["state"] == "in_sync"

    # Manual edit -> drift detected (no commands run for file verify)
    conf.write_text(conf.read_text() + "deny 10.0.0.1;\n")
    drift = edgepush.verify(tmp_path, runner=runner)
    assert drift["ok"] is False and drift["results"][0]["state"] == "drifted"

    # A new entry -> apply writes a backup of the pre-change file
    assert blocklist.add(tmp_path, "203.0.113.10", reason="login")["ok"]
    runner2 = FakeRunner(_ok_handler)
    second = edgepush.push(tmp_path, apply=True, runner=runner2)
    assert second["ok"] is True
    state2 = edgepush._load_state(tmp_path)["targets"]["edge-nginx"]
    assert state2["backup"] and Path(state2["backup"]).exists()
    assert "deny 203.0.113.10;" in conf.read_text()
    assert state2["applied"] == ["198.51.100.0/24", "203.0.113.10",
                                 "203.0.113.9"]

    # Restore puts the pre-change backup back and reloads
    preview = edgepush.restore(tmp_path, target="edge-nginx", runner=runner2)
    assert preview["ok"] is True and preview["mode"] == "dry-run"
    restored = edgepush.restore(tmp_path, target="edge-nginx", apply=True,
                                runner=runner2)
    assert restored["ok"] is True and restored["applied"] == 1
    assert "203.0.113.10" not in conf.read_text()
    assert "deny 203.0.113.9;" in conf.read_text()
    assert ["fake-nginx", "-s", "reload"] in runner2.calls


def test_nginx_successful_push_is_idempotent(tmp_path):
    conf = tmp_path / "block.conf"
    _write_config(tmp_path, [_nginx_target(conf)])
    assert blocklist.add(tmp_path, "203.0.113.9")["ok"]
    runner = FakeRunner(_ok_handler)
    assert edgepush.push(tmp_path, apply=True, runner=runner)["ok"]
    runner.calls.clear()
    again = edgepush.push(tmp_path, apply=True, runner=runner)
    assert again["ok"] is True and again["in_sync"] == 1
    assert again["results"][0]["changed"] is False
    assert runner.calls == []          # no reload when the file is unchanged


def test_nginx_test_failure_rolls_back_file(tmp_path):
    conf = tmp_path / "block.conf"
    conf.write_text("# original\n")
    _write_config(tmp_path, [_nginx_target(conf)])
    assert blocklist.add(tmp_path, "203.0.113.9")["ok"]

    def handler(argv, timeout):
        if "-t" in argv:
            return {"rc": 1, "stdout": "", "stderr": "nginx: config test failed"}
        return {"rc": 0, "stdout": "", "stderr": ""}

    runner = FakeRunner(handler)
    failed = edgepush.push(tmp_path, apply=True, runner=runner)
    assert failed["ok"] is False and failed["failed"] == 1
    item = failed["results"][0]
    assert item["status"] == "failed" and "test command failed" in item["error"]
    assert conf.read_text() == "# original\n"
    # reload must never be attempted after a failed test
    assert not any("-s" in call for call in runner.calls)
    state = edgepush._load_state(tmp_path)["targets"]["edge-nginx"]
    assert state["ok"] is False and "test command failed" in state["error"]
    journal = edgepush.journal(tmp_path)
    assert journal[-1]["ok"] is False and journal[-1]["action"] == "apply"


def test_nginx_reload_failure_rolls_back_and_records(tmp_path):
    conf = tmp_path / "block.conf"
    conf.write_text("# original\n")
    _write_config(tmp_path, [_nginx_target(conf)])
    assert blocklist.add(tmp_path, "203.0.113.9")["ok"]

    def handler(argv, timeout):
        if "-s" in argv:
            return {"rc": 1, "stdout": "", "stderr": "reload failed"}
        return {"rc": 0, "stdout": "", "stderr": ""}

    failed = edgepush.push(tmp_path, apply=True, runner=FakeRunner(handler))
    assert failed["ok"] is False
    assert "reload command failed" in failed["results"][0]["error"]
    assert conf.read_text() == "# original\n"


def test_push_blocked_by_killswitch(tmp_path):
    conf = tmp_path / "block.conf"
    _write_config(tmp_path, [_nginx_target(conf)])
    assert blocklist.add(tmp_path, "203.0.113.9")["ok"]
    killswitch.set_global(tmp_path, True, "incident")
    runner = FakeRunner(_ok_handler)
    blocked = edgepush.push(tmp_path, apply=True, runner=runner)
    assert blocked["ok"] is False and blocked.get("killswitch") is True
    assert not conf.exists() and runner.calls == []
    assert edgepush.restore(tmp_path, apply=True, runner=runner).get(
        "killswitch") is True


def test_push_without_configured_targets(tmp_path):
    out = edgepush.push(tmp_path)
    assert out["ok"] is False and "no blocklist targets" in out["error"]
    assert edgepush.auto_sync(tmp_path)["skipped"] is True
    assert edgepush.verify(tmp_path)["ok"] is True


# ---------------------------------------------------------------------------
# haproxy + crowdsec file targets
# ---------------------------------------------------------------------------

def test_haproxy_writes_values_only_and_skips_commands_when_null(tmp_path):
    path = tmp_path / "haproxy.lst"
    _write_config(tmp_path, [{"name": "h", "type": "haproxy",
                              "path": str(path), "test_cmd": None,
                              "reload_cmd": None}])
    assert blocklist.add(tmp_path, "203.0.113.9")["ok"]
    applied = edgepush.push(tmp_path, apply=True)
    assert applied["ok"] is True
    assert path.read_text() == "203.0.113.9\n"
    assert edgepush.verify(tmp_path)["results"][0]["state"] == "in_sync"


def test_crowdsec_target_imports_csv_via_cscli(tmp_path):
    path = tmp_path / "decisions.csv"
    _write_config(tmp_path, [{"name": "cs", "type": "crowdsec",
                              "path": str(path)}])
    assert blocklist.add(tmp_path, "203.0.113.9", ttl_minutes=120)["ok"]
    assert blocklist.add(tmp_path, "198.51.100.0/24", ttl_minutes=30)["ok"]
    runner = FakeRunner(_ok_handler)
    dry = edgepush.push(tmp_path, runner=runner)
    assert dry["results"][0]["commands"] == [[
        "cscli", "decisions", "import", "-i", str(path)]]
    applied = edgepush.push(tmp_path, apply=True, runner=runner)
    assert applied["ok"] is True
    lines = path.read_text().splitlines()
    assert lines[0] == "duration,reason,scope,type,value"
    assert "2h,plasma-edge,ip,ban,203.0.113.9" in lines
    assert "30m,plasma-edge,range,ban,198.51.100.0/24" in lines
    assert runner.calls == [["cscli", "decisions", "import", "-i", str(path)]]


# ---------------------------------------------------------------------------
# windows firewall target
# ---------------------------------------------------------------------------

def test_firewall_apply_verify_chunking_and_restore(tmp_path):
    _write_config(tmp_path, [{"name": "fw", "type": "windows_firewall",
                              "rule": "PlasmaBlocklist", "chunk_size": 2}])
    for ip in ("203.0.113.9", "203.0.113.10", "203.0.113.11"):
        assert blocklist.add(tmp_path, ip)["ok"]

    holder = {"addrs": []}

    def handler(argv, timeout):
        script = argv[-1]
        if "foreach ($r in @(Get-NetFirewallRule" in script:
            return {"rc": 0, "stdout": "\n".join(holder["addrs"]), "stderr": ""}
        if "New-NetFirewallRule" in script:
            # parse the rules hashtable assignments from the generated script
            import re
            holder["addrs"] = re.findall(r"'(203\.0\.113\.\d+)'", script)
            holder["addrs"] = list(dict.fromkeys(holder["addrs"]))
        elif "Remove-NetFirewallRule" in script and "$rules" not in script:
            holder["addrs"] = []
        return {"rc": 0, "stdout": "ok", "stderr": ""}

    runner = FakeRunner(handler)
    dry = edgepush.push(tmp_path, runner=runner)
    script = dry["results"][0]["script"]
    assert "New-NetFirewallRule" in script
    assert "PlasmaBlocklist-2" in script
    assert "Set-NetFirewallAddressFilter" in script
    assert "203.0.113.9" in script
    assert runner.calls == []

    applied = edgepush.push(tmp_path, apply=True, runner=runner)
    assert applied["ok"] is True, applied
    state = edgepush._load_state(tmp_path)["targets"]["fw"]
    assert state["applied"] == ["203.0.113.10", "203.0.113.11", "203.0.113.9"]
    assert state["rule"] == "PlasmaBlocklist"
    check = edgepush.verify(tmp_path, runner=runner)
    assert check["ok"] is True and check["results"][0]["state"] == "in_sync"

    # drift: firewall lost an address
    holder["addrs"] = ["203.0.113.9"]
    drift = edgepush.verify(tmp_path, runner=runner)
    assert drift["results"][0]["state"] == "drifted"
    assert "203.0.113.10" in drift["results"][0]["missing"]

    restored = edgepush.restore(tmp_path, target="fw", apply=True, runner=runner)
    assert restored["ok"] is True
    state2 = edgepush._load_state(tmp_path)["targets"]["fw"]
    assert state2["applied"] == []
    remove_scripts = [c[-1] for c in runner.calls if "Remove-NetFirewallRule" in c[-1]]
    assert remove_scripts and "$rules" not in remove_scripts[-1]


def test_firewall_failure_recorded(tmp_path):
    _write_config(tmp_path, [{"name": "fw", "type": "windows_firewall"}])
    assert blocklist.add(tmp_path, "203.0.113.9")["ok"]

    def handler(argv, timeout):
        return {"rc": 1, "stdout": "", "stderr": "access denied"}

    out = edgepush.push(tmp_path, apply=True, runner=FakeRunner(handler))
    assert out["ok"] is False
    assert "apply command failed" in out["results"][0]["error"]
    state = edgepush._load_state(tmp_path)["targets"]["fw"]
    assert state["ok"] is False and "access denied" in state["error"]


# ---------------------------------------------------------------------------
# IIS target
# ---------------------------------------------------------------------------

def test_iis_apply_diff_and_restore(tmp_path):
    _write_config(tmp_path, [{"name": "iis", "type": "iis"}])
    assert blocklist.add(tmp_path, "203.0.113.9")["ok"]
    assert blocklist.add(tmp_path, "198.51.100.0/24")["ok"]
    server = {"ips": set()}

    def handler(argv, timeout):
        script = argv[-1]
        if "list config -section:system.webServer/security/ipSecurity" in script:
            return {"rc": 0, "stdout": "".join(
                f'<add ipAddress="{ip}" allowed="false" />'
                for ip in sorted(server["ips"])), "stderr": ""}
        import re
        for m in re.finditer(r"/\+\[ipAddress='([^']+)',allowed='false'\]", script):
            server["ips"].add(m.group(1))
        for m in re.finditer(r"/-\[ipAddress='([^']+)'\]", script):
            server["ips"].discard(m.group(1))
        if "remove failed" in script or "add failed" in script:
            return {"rc": 0, "stdout": "", "stderr": ""}
        return {"rc": 0, "stdout": "ok", "stderr": ""}

    runner = FakeRunner(handler)
    dry = edgepush.push(tmp_path, runner=runner)
    script = dry["results"][0]["script"]
    assert "appcmd.exe" in script
    assert "ipAddress='203.0.113.9'" in script
    assert "ipAddress='198.51.100.0,255.255.255.0'" in script

    applied = edgepush.push(tmp_path, apply=True, runner=runner)
    assert applied["ok"] is True, applied
    assert server["ips"] == {"203.0.113.9", "198.51.100.0,255.255.255.0"}

    # add one and remove one: diff script carries only the delta
    assert blocklist.add(tmp_path, "203.0.113.10")["ok"]
    assert blocklist.remove(tmp_path, "203.0.113.9")["removed"] is True
    before = len(runner.calls)
    second = edgepush.push(tmp_path, apply=True, runner=runner)
    assert second["ok"] is True, second
    apply_scripts = [c[-1] for c in runner.calls[before:]
                     if "appcmd.exe" in c[-1] and "list config" not in c[-1]]
    assert apply_scripts
    assert "ipAddress='203.0.113.10',allowed='false'" in apply_scripts[-1]
    assert "ipAddress='203.0.113.9'" in apply_scripts[-1]
    assert "198.51.100.0" not in apply_scripts[-1]

    restored = edgepush.restore(tmp_path, target="iis", apply=True, runner=runner)
    assert restored["ok"] is True, restored
    assert server["ips"] == {"203.0.113.9", "198.51.100.0,255.255.255.0"}


# ---------------------------------------------------------------------------
# loop closure: enforce -> blocklist -> edge target -> auto-undo -> edge target
# ---------------------------------------------------------------------------

def test_enforce_auto_block_and_auto_undo_close_the_loop(tmp_path, monkeypatch):
    conf = tmp_path / "edge.conf"
    _write_config(tmp_path, [{"name": "edge-nginx", "type": "nginx",
                              "path": str(conf), "test_cmd": None,
                              "reload_cmd": None}])

    def fake_execute(action, root, target=None, reason=None, apply=False, plan=None):
        if not apply:
            return {"id": 7}
        return {"id": 7, "ok": True, "mode": "applied"}

    monkeypatch.setattr(enforce.actuate, "execute", fake_execute)
    finding = {"type": "edge_swarm_login", "score": 9,
               "src_ip": "203.0.113.9", "detail": "login burst"}
    out = enforce.run(tmp_path, findings=[finding])
    assert out["applied"] == 1
    assert out["edge_push"]["ok"] is True
    assert out["edge_push"]["applied"] == 1
    assert "deny 203.0.113.9;" in conf.read_text()
    row = enforce._read_journal(tmp_path)[-1]
    assert row["blocklist"] is True

    def fake_undo(root, entry_id, apply=False, plan=None, timeout=60):
        return {"id": 900} if not apply else {"ok": True, "id": 900}

    expired = enforce.expire(tmp_path, apply=True, undo_fn=fake_undo,
                             now=row["lease_until"] + 1)
    assert expired["applied"] == 1
    assert expired["edge_push"]["ok"] is True
    assert "203.0.113.9" not in conf.read_text()
    assert "deny " not in conf.read_text()


# ---------------------------------------------------------------------------
# CLI + posture
# ---------------------------------------------------------------------------

def test_cli_blocklist_push_verify_targets_restore(tmp_path, capsys):
    conf = tmp_path / "edge.conf"
    _write_config(tmp_path, [{"name": "edge-nginx", "type": "nginx",
                              "path": str(conf), "test_cmd": None,
                              "reload_cmd": None}])
    assert blocklist.add(tmp_path, "203.0.113.9")["ok"]
    assert cli.main(["edge", "blocklist", "push", "--root", str(tmp_path)]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["mode"] == "dry-run" and plan["results"][0]["changed"] is True

    assert cli.main(["edge", "blocklist", "verify", "--root",
                     str(tmp_path)]) == 2
    capsys.readouterr()

    assert cli.main(["edge", "blocklist", "push", "--root", str(tmp_path),
                     "--apply"]) == 0
    capsys.readouterr()
    assert "deny 203.0.113.9;" in conf.read_text()

    assert cli.main(["edge", "blocklist", "verify", "--root",
                     str(tmp_path)]) == 0
    capsys.readouterr()

    assert cli.main(["edge", "blocklist", "targets", "--root",
                     str(tmp_path)]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["count"] == 1 and listed["targets"][0]["ok"] is True

    assert cli.main(["edge", "blocklist", "restore", "--root", str(tmp_path),
                     "--target", "edge-nginx"]) == 0
    capsys.readouterr()
    # original file did not exist -> restore removes it
    assert cli.main(["edge", "blocklist", "restore", "--root", str(tmp_path),
                     "--target", "edge-nginx", "--apply"]) == 0
    capsys.readouterr()
    assert not conf.exists()


def test_posture_reports_blocklist_push_and_telemetry(tmp_path):
    result = posture.assess(tmp_path, skip_host=True)
    controls = {c["control"]: c for c in result["controls"]}
    assert controls["telemetry_depth"]["state"] == "kernel-ready"
    assert "kernel=" in controls["telemetry_depth"]["detail"]
    assert controls["blocklist_push"]["state"] == "none"
    _write_config(tmp_path, [{"name": "edge-nginx", "type": "nginx",
                              "path": str(tmp_path / "x.conf"),
                              "test_cmd": None, "reload_cmd": None}])
    result = posture.assess(tmp_path, skip_host=True)
    controls = {c["control"]: c for c in result["controls"]}
    assert controls["blocklist_push"]["state"] == "configured"
