"""Host security assessment: inventory, config, exposure, paths, active, report."""

from __future__ import annotations

import json
import socket
import ssl
import threading

import pytest

from plasma import assess, cli, signing


def _inventory(**overrides):
    doc = {
        "host": "WS-TEST",
        "platform": "windows",
        "os": {"name": "Windows Server 2022", "version": "10.0", "build": "20348"},
        "patches": ["KB5001", "kb5001", "KB5002"],
        "software": [
            {"name": "OpenSSL", "version": "1.1.1", "vendor": "OpenSSL"},
            {"name": "nginx", "version": "1.24.0", "vendor": "F5"},
            {"name": "Contoso Agent", "version": "2.0.0", "vendor": "Contoso"},
        ],
        "services": [
            {"name": "EvilSvc", "state": "Running", "account": "LocalSystem",
             "binary_path": "C:\\Users\\Public\\EvilSvc.exe --service"},
            {"name": "SpacedSvc", "state": "Running", "account": "LocalSystem",
             "binary_path": "C:\\Program Files\\My App\\svc.exe -run"},
            {"name": "GoodSvc", "state": "Running", "account": "LocalService",
             "binary_path": "\"C:\\Program Files\\Good\\good.exe\" -run"},
        ],
        "ports": [
            {"port": 3389, "address": "0.0.0.0", "protocol": "tcp"},
            {"port": 445, "address": "0.0.0.0", "protocol": "tcp"},
            {"port": 8443, "address": "127.0.0.1", "protocol": "tcp"},
            {"port": 8080, "address": "127.0.0.1", "protocol": "tcp"},
        ],
        "local_admins": ["Administrator", "alice", "bob", "carol", "dave",
                         "eve", "frank"],
        "users": [
            {"name": "guest", "enabled": True, "password_required": False},
            {"name": "alice", "enabled": True, "password_required": True},
        ],
        "shares": [
            {"name": "Public", "path": "C:\\Shares\\Public",
             "access": "Everyone:Full;Administrators:Full"},
            {"name": "Private", "path": "C:\\Shares\\Private",
             "access": "Administrators:Full"},
        ],
        "firewall": {"enabled": False, "profiles": {"Domain": False,
                                                     "Private": False}},
        "config": {
            "smb_signing": "disabled", "smb_guest": True, "tls_min": "1.0",
            "defender_enabled": False, "uac": "disabled",
            "rdp_enabled": True,
        },
        "scheduled_tasks": [
            {"name": "Updater", "account": "SYSTEM",
             "command": "C:\\Users\\Public\\updater.exe /quiet"},
            {"name": "GoodTask", "account": "SYSTEM",
             "command": "\"C:\\Program Files\\Good\\task.exe\""},
        ],
        "certificates": [],
    }
    doc.update(overrides)
    return doc


def _feed(**overrides):
    doc = {"schema": assess.SCHEMA_FEED, "vulnerabilities": [
        {"id": "CVE-2024-0001", "cve": "CVE-2024-0001", "software": "openssl",
         "title": "OpenSSL bad thing", "severity": "critical", "cvss": 9.8,
         "epss": 0.4, "exploit_known": True,
         "affected": {"min": "1.0.0", "max": "3.0.0", "max_inclusive": False},
         "fixed_version": "3.0.0", "remediation": "Upgrade OpenSSL"},
        {"id": "CVE-2024-0002", "cve": "CVE-2024-0002", "software": "nginx",
         "title": "nginx old", "severity": "high", "cvss": 7.5,
         "affected": {"versions": ["1.20.0", "1.21.0"]}},
        {"id": "CVE-2024-0003", "cve": "CVE-2024-0003",
         "software": "contoso agent", "title": "Agent bug",
         "severity": "medium", "cvss": 5.0,
         "affected": {"min": "2.0.0", "max": "2.0.0"}},
    ]}
    doc.update(overrides)
    return doc


def test_inventory_normalize_bounds_and_collector():
    inv = assess.normalize_inventory(_inventory())
    assert inv["schema"] == assess.SCHEMA_INVENTORY
    assert inv["patches"] == ["KB5001", "KB5002"]
    assert inv["host"] == "WS-TEST"
    assert inv["ports"][0]["port"] == 3389
    with pytest.raises(TypeError):
        assess.normalize_inventory([])
    # bounded lists
    huge = _inventory(software=[{"name": f"pkg{i}", "version": "1"} for i in range(800)])
    bounded = assess.normalize_inventory(huge)
    assert len(bounded["software"]) <= assess.MAX_LIST
    # Windows collector path via injected runner
    collected = assess.collect_inventory(platform="win32",
                                         runner=lambda script: json.dumps(_inventory()))
    assert collected["host"] == "WS-TEST" and "Windows" in collected["os"]["name"]


def test_config_findings_cover_weaknesses_and_are_deterministic():
    inv = assess.normalize_inventory(_inventory())
    findings = assess.config_findings(inv)
    types = {f["type"] for f in findings}
    expected = {
        "exposed_management_port", "smb_signing_disabled", "smb_guest_enabled",
        "firewall_disabled", "service_path_hijack", "unquoted_service_path",
        "scheduled_task_user_writable", "share_world_writable",
        "too_many_local_admins", "weak_tls", "defender_disabled",
        "uac_disabled", "local_user_password_not_required",
    }
    assert expected <= types
    again = assess.config_findings(inv)
    assert [f["id"] for f in findings] == [f["id"] for f in again]
    hijack = next(f for f in findings if f["type"] == "service_path_hijack")
    assert hijack["severity"] == "critical" and hijack["controls"]
    # Services with arguments are not unquoted-path findings unless the
    # executable path itself contains a space.
    no_arg_fp = assess.normalize_inventory({
        "host": "x", "platform": "windows",
        "services": [{"name": "svc", "account": "LocalSystem",
                      "binary_path": "C:\\Windows\\System32\\svchost.exe -k netsvcs"},
                     {"name": "spaced", "account": "LocalSystem",
                      "binary_path": "C:\\Program Files\\My App\\svc.exe -run"}],
    })
    types = [f["type"] for f in assess.config_findings(no_arg_fp)]
    unquoted = [f for f in assess.config_findings(no_arg_fp)
                if f["type"] == "unquoted_service_path"]
    assert len(unquoted) == 1 and "spaced" in unquoted[0]["detail"]
    # Clean host has no high findings.
    clean = assess.normalize_inventory({
        "host": "clean", "platform": "windows",
        "services": [{"name": "Spooler", "state": "Running",
                      "account": "NT AUTHORITY\\SYSTEM",
                      "binary_path": "\"C:\\Windows\\System32\\spoolsv.exe\""}],
        "ports": [{"port": 443, "address": "127.0.0.1"}],
        "local_admins": ["Administrator"], "users": [],
        "shares": [], "firewall": {"enabled": True, "profiles": {"Domain": True}},
        "config": {"smb_signing": "required", "smb_guest": False,
                   "tls_min": "1.2", "defender_enabled": True,
                   "uac": "enabled"},
        "scheduled_tasks": [],
    })
    clean_findings = assess.config_findings(clean)
    assert not [f for f in clean_findings if f["severity"] in ("critical", "high")]


def test_version_compare_and_exposure_feed(tmp_path):
    assert assess.version_compare("1.1.1", "3.0.0") < 0
    assert assess.version_compare("1.2.10", "1.2.9") > 0
    assert assess.version_compare("2.0", "2.0.0") == 0
    inv = assess.normalize_inventory(_inventory())
    findings = assess.exposure_findings(inv, _feed())
    by_cve = {f["evidence"]["cve"]: f for f in findings}
    assert set(by_cve) == {"CVE-2024-0001", "CVE-2024-0003"}
    assert "CVE-2024-0002" not in by_cve  # nginx 1.24 not in affected versions
    openssl = by_cve["CVE-2024-0001"]
    assert openssl["severity"] == "critical" and openssl["score"] >= 9.8
    assert openssl["evidence"]["exploit_known"] is True
    # Signed feed accepted with public key, rejected after tamper
    keys = signing.keygen(tmp_path / "keys")
    signed = assess.sign_feed(_feed(), keys["private_key"])
    path = tmp_path / "feed.json"
    path.write_text(json.dumps(signed))
    assert assess.load_feed(path, keys["public_key"])["vulnerabilities"]
    signed["vulnerabilities"][0]["cvss"] = 1.0
    path.write_text(json.dumps(signed))
    with pytest.raises(ValueError):
        assess.load_feed(path, keys["public_key"])


def test_attack_paths_graph_and_findings():
    inv = assess.normalize_inventory(_inventory())
    result = assess.attack_paths(inv)
    assert result["ok"] and result["findings"]
    graph = result["graph"]
    assert graph["node_count"] <= assess.MAX_GRAPH_NODES
    assert graph["edge_count"] <= assess.MAX_GRAPH_EDGES
    assert any(node["id"] == "system" for node in graph["nodes"])
    relations = {(edge["src"], edge["dst"], edge["relation"])
                 for edge in graph["edges"]}
    assert ("user:low_privileged", "path:c:\\users\\public\\evilsvc.exe",
            "can_write") in relations
    assert any(edge["relation"] == "local_admin" for edge in graph["edges"])
    types = {f["type"] for f in result["findings"]}
    assert {"service_path_hijack", "scheduled_task_user_writable",
            "share_world_writable", "too_many_local_admins"} <= types
    path_finding = next(f for f in result["findings"]
                        if f["type"] == "service_path_hijack")
    assert path_finding["evidence"]["path"][-1] == "system"


def test_active_scan_requires_allowlist_and_is_dry_run_first():
    inv = assess.normalize_inventory(_inventory())
    plan = assess.active_scan(inv, target="127.0.0.1", ports=[8080],
                              apply=False)
    assert plan["ok"] and plan["dry_run"] and plan["plan"]["ports"] == [8080]
    denied = assess.active_scan(inv, target="203.0.113.5", ports=[80],
                                apply=True)
    assert denied["ok"] is False
    allowed = assess.active_scan(inv, target="192.0.2.10", ports=[80],
                                 apply=False, allowlist=["192.0.2.0/24"])
    assert allowed["ok"] and allowed["dry_run"]


def test_active_scan_tcp_and_tls(monkeypatch, tmp_path):
    # Plain TCP open port
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(2)
    port = server.getsockname()[1]
    stop = threading.Event()

    def accept_loop():
        server.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = server.accept()
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()
    try:
        inv = assess.normalize_inventory({"host": "x", "platform": "linux"})
        result = assess.active_scan(inv, target="127.0.0.1", ports=[port],
                                    apply=True, timeout=1.0, tls_ports=[])
        assert result["ok"] and result["summary"]["open"] == 1
        closed = assess.active_scan(inv, target="127.0.0.1",
                                    ports=[1], apply=True, timeout=0.2,
                                    tls_ports=[])
        assert closed["summary"]["open"] == 0
    finally:
        stop.set()
        server.close()
    # TLS self-signed certificate detection with a real local TLS listener
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=10))
            .sign(key, hashes.SHA256()))
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    tls_sock = socket.socket()
    tls_sock.bind(("127.0.0.1", 0))
    tls_sock.listen(2)
    tls_port = tls_sock.getsockname()[1]
    tls_stop = threading.Event()

    def tls_loop():
        tls_sock.settimeout(0.2)
        while not tls_stop.is_set():
            try:
                conn, _ = tls_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                with context.wrap_socket(conn, server_side=True) as secure:
                    secure.recv(1)
            except OSError:
                try:
                    conn.close()
                except OSError:
                    pass

    tls_thread = threading.Thread(target=tls_loop, daemon=True)
    tls_thread.start()
    try:
        inv = assess.normalize_inventory({"host": "x", "platform": "linux"})
        result = assess.active_scan(inv, target="127.0.0.1", ports=[tls_port],
                                    apply=True, timeout=2.0,
                                    tls_ports=[tls_port])
        tls_findings = {f["type"] for f in result["findings"]}
        assert "active_self_signed_cert" in tls_findings
        assert "active_cert_expiring" in tls_findings
    finally:
        tls_stop.set()
        tls_sock.close()


def test_report_seal_save_load_and_tamper(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    keys = signing.keygen(tmp_path / "keys")
    inv = assess.normalize_inventory(_inventory())
    report = assess.build_report(inv, feed=_feed())
    assert report["schema"] == assess.SCHEMA_REPORT
    assert report["risk_score"] > 0 and report["grade"] in (
        "low", "medium", "high", "critical")
    assert report["remediation"] and report["summary"]["critical"] >= 1
    saved_inv = assess.save_inventory(root, inv, keys["private_key"])
    assert saved_inv["ok"]
    loaded = assess.load_inventory(root, keys["public_key"])
    assert loaded["host"] == "WS-TEST"
    saved = assess.save_report(root, report, keys["private_key"])
    assert saved["ok"] and saved["risk_score"] == report["risk_score"]
    status = assess.status(root, keys["public_key"])
    assert status["inventory"]["valid"] and status["report"]["valid"]
    # Tamper inventory -> verification fails
    path = root / "assess" / "inventory.json"
    doc = json.loads(path.read_text())
    doc["local_admins"].append("mallory")
    path.write_text(json.dumps(doc))
    with pytest.raises(ValueError):
        assess.load_inventory(root, keys["public_key"])
    assert assess.status(root, keys["public_key"])["inventory"]["valid"] is False


def test_assess_cli_flow(tmp_path, capsys):
    root = tmp_path / "root"
    root.mkdir()
    inv_path = tmp_path / "inv.json"
    inv_path.write_text(json.dumps(_inventory()))
    feed_path = tmp_path / "feed.json"
    feed_path.write_text(json.dumps(_feed()))
    rc = cli.main(["assess", "inventory", "--root", str(root),
                   "--file", str(inv_path), "--apply"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["saved"]["host"] == "WS-TEST"
    rc = cli.main(["assess", "config", "--root", str(root)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["count"] >= 10
    rc = cli.main(["assess", "exposure", "--root", str(root),
                   "--feed", str(feed_path)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["count"] == 2
    rc = cli.main(["assess", "paths", "--root", str(root), "--graph"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["graph"]["node_count"] > 0
    rc = cli.main(["assess", "active", "--root", str(root),
                   "--target", "127.0.0.1", "--ports", "8080"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["dry_run"] is True
    rc = cli.main(["assess", "report", "--root", str(root),
                   "--feed", str(feed_path), "--apply"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["saved"]["risk_score"] > 0
    rc = cli.main(["assess", "status", "--root", str(root)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["report"]["valid"] is True
