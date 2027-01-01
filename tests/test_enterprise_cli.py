"""End-to-end CLI coverage for the enterprise command group."""

from __future__ import annotations

import json

from plasma import cli


def _run(capsys, argv):
    rc = cli.main(argv)
    out = capsys.readouterr().out
    try:
        body = json.loads(out)
    except json.JSONDecodeError:
        body = {"raw": out}
    return rc, body


def test_cli_policy_sign_apply_drift(tmp_path, capsys):
    root = tmp_path / "root"
    root.mkdir()
    keys = tmp_path / "keys"
    rc, body = _run(capsys, ["enterprise", "policy", "--root", str(root),
                             "--action", "keygen", "--out", str(keys),
                             "--name", "policy"])
    assert rc == 0 and body["ok"]
    bundle = {
        "schema": "plasma.policy/1", "ring": "canary",
        "config": {"retention": {"max_mb": 128}},
        "overrides": [],
    }
    src = tmp_path / "bundle.json"
    src.write_text(json.dumps(bundle))
    signed_path = tmp_path / "signed.json"
    rc, body = _run(capsys, ["enterprise", "policy", "--root", str(root),
                             "--action", "sign", "--path", str(src),
                             "--private-key", str(keys / "policy.key"),
                             "--out", str(signed_path)])
    assert rc == 0 and body["ok"]
    trusted = root / "policies" / "trusted.pub"
    trusted.parent.mkdir(parents=True, exist_ok=True)
    trusted.write_bytes((keys / "policy.pub").read_bytes())
    rc, body = _run(capsys, ["enterprise", "policy", "--root", str(root),
                             "--action", "apply", "--path", str(signed_path),
                             "--apply", "--reason", "cli-test"])
    assert rc == 0 and body["ok"]
    rc, body = _run(capsys, ["enterprise", "policy", "--root", str(root),
                             "--action", "drift"])
    assert rc == 0 and body["drift"] is False
    rc, body = _run(capsys, ["enterprise", "policy", "--root", str(root),
                             "--action", "status"])
    assert rc == 0 and body["configured"] is True


def test_cli_connector_add_test_live_and_fleet(tmp_path, capsys):
    root = tmp_path / "root"
    root.mkdir()
    spec = json.dumps({"name": "siem", "type": "ocsf",
                       "url": "https://siem.example/x"})
    rc, body = _run(capsys, ["enterprise", "connector", "--root", str(root),
                             "--action", "add", "--extra", spec])
    assert rc == 0 and body["ok"]
    rc, body = _run(capsys, ["enterprise", "connector", "--root", str(root),
                             "--action", "test", "--name", "siem"])
    assert rc == 0 and body["dry_run"] is True
    victim = tmp_path / "x.bin"
    victim.write_bytes(b"data")
    rc, body = _run(capsys, ["enterprise", "live", "--root", str(root),
                             "--action", "quarantine", "--path", str(victim),
                             "--reason", "test", "--apply"])
    assert rc == 0 and body["ok"] and not victim.exists()
    rc, body = _run(capsys, ["enterprise", "live", "--root", str(root),
                             "--action", "restore", "--value", body["id"],
                             "--apply"])
    assert rc == 0 and body["ok"] and victim.exists()
    rc, body = _run(capsys, ["enterprise", "fleetjob", "--root", str(root),
                             "--action", "submit", "--command", "posture",
                             "--targets", "WS1,WS2"])
    assert rc == 0 and body["ok"]
    job_id = body["job"]["id"]
    rc, body = _run(capsys, ["enterprise", "fleetjob", "--root", str(root),
                             "--action", "status", "--name", job_id])
    assert rc == 0 and body["job"]["status"] == "queued"
    rc, body = _run(capsys, ["enterprise", "fleetjob", "--root", str(root),
                             "--action", "cancel", "--name", job_id])
    assert rc == 0 and body["status"] == "cancelled"


def test_cli_intel_cloud_compliance_crypto(tmp_path, capsys):
    root = tmp_path / "root"
    root.mkdir()
    stix = {"objects": [{"type": "indicator", "name": "ip",
                         "pattern": "[ipv4-addr:value = '203.0.113.9']",
                         "confidence": 90}]}
    path = tmp_path / "stix.json"
    path.write_text(json.dumps(stix))
    events = tmp_path / "events.jsonl"
    events.write_text(json.dumps({"host": "WS1", "dest_ip": "203.0.113.9"}) + "\n")
    rc, body = _run(capsys, ["enterprise", "intel", "--root", str(root),
                             "--action", "import-stix", "--path", str(path)])
    assert rc == 0 and body["ok"] and body["count"] == 1
    rc, body = _run(capsys, ["enterprise", "intel", "--root", str(root),
                             "--action", "match", "--events", str(events)])
    assert rc == 0 and body["count"] == 1
    audit = [{"eventTime": "2026-01-01T00:00:00Z", "eventName": "GetObject",
              "awsRegion": "us-east-1", "sourceIPAddress": "1.2.3.4",
              "userIdentity": {"userName": "deploy"}}]
    path2 = tmp_path / "aws.json"
    path2.write_text(json.dumps(audit))
    rc, body = _run(capsys, ["enterprise", "cloud", "--root", str(root),
                             "--action", "ingest", "--name", "aws",
                             "--path", str(path2), "--events", str(events)])
    assert rc == 0 and body["written"] == 1
    rc, body = _run(capsys, ["enterprise", "compliance", "--root", str(root),
                             "--action", "controls"])
    assert rc == 0 and len(body["controls"]) == 8
    rc, body = _run(capsys, ["enterprise", "compliance", "--root", str(root),
                             "--action", "worm-export"])
    assert rc == 0 and body["ok"]
    rc, body = _run(capsys, ["enterprise", "crypto", "--action", "keygen",
                             "--out", str(tmp_path / "k.key")])
    assert rc == 0 and body["ok"]
    secret = tmp_path / "secret.txt"
    secret.write_text("hello")
    enc_path = tmp_path / "secret.enc"
    rc, body = _run(capsys, ["enterprise", "crypto", "--action", "encrypt",
                             "--path", str(secret), "--out", str(enc_path),
                             "--key-file", str(tmp_path / "k.key")])
    assert rc == 0 and body["ok"]
    dec_path = tmp_path / "secret.dec"
    rc, body = _run(capsys, ["enterprise", "crypto", "--action", "decrypt",
                             "--path", str(enc_path), "--out", str(dec_path),
                             "--key-file", str(tmp_path / "k.key")])
    assert rc == 0 and dec_path.read_text() == "hello"


def test_cli_k8s_support_aigov_platform_bench_detectci(tmp_path, capsys):
    root = tmp_path / "root"
    root.mkdir()
    review = {"apiVersion": "admission.k8s.io/v1",
              "kind": "AdmissionReview",
              "request": {"uid": "1", "namespace": "default",
                          "object": {"kind": "Pod", "spec": {
                              "containers": [{"name": "c",
                                              "image": "nginx:latest"}]}}}}
    path = tmp_path / "review.json"
    path.write_text(json.dumps(review))
    rc, body = _run(capsys, ["enterprise", "k8s", "--root", str(root),
                             "--action", "validate", "--path", str(path)])
    assert rc == 0 and body["response"]["allowed"] is False
    rc, body = _run(capsys, ["enterprise", "k8s", "--root", str(root),
                             "--action", "runtime-ingest", "--extra",
                             json.dumps({"items": [{"verb": "create",
                                                    "user": {"username": "a"},
                                                    "objectRef": {"resource": "pods",
                                                                  "subresource": "exec",
                                                                  "name": "x"}}]})])
    # runtime-ingest expects a path, so a missing path is an input error
    assert rc == 1
    rc, body = _run(capsys, ["enterprise", "support", "--root", str(root),
                             "--action", "preflight"])
    assert rc in (0, 1) and "checks" in body
    rc, body = _run(capsys, ["enterprise", "aigov", "--root", str(root),
                             "--action", "register", "--name", "bot",
                             "--autonomy", "read",
                             "--allowed-tools", "inbox_pull"])
    assert rc == 0 and body["ok"]
    rc, body = _run(capsys, ["enterprise", "aigov", "--root", str(root),
                             "--action", "redteam"])
    assert rc == 0 and body["ok"]
    audit = 'type=SYSCALL syscall=execve exe="/bin/sh" pid=1 uid=0\n'
    audit_path = tmp_path / "audit.log"
    audit_path.write_text(audit)
    events = tmp_path / "events2.jsonl"
    rc, body = _run(capsys, ["enterprise", "platform", "--root", str(root),
                             "--action", "ingest", "--name", "linux",
                             "--path", str(audit_path), "--events", str(events)])
    assert rc == 0 and body["written"] == 1
    facts = tmp_path / "facts.json"
    facts.write_text(json.dumps({"firewall": True}))
    rc, body = _run(capsys, ["enterprise", "bench", "--root", str(root),
                             "--action", "cis", "--path", str(facts)])
    assert rc == 0 and body["summary"]["pass"] == 1
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps({"rules": [{
        "name": "r", "provider": "kernel-process", "event_id": 1,
        "field": "process", "substr": "x.exe", "severity": "high",
        "technique": "T1204"}]}))
    rc, body = _run(capsys, ["enterprise", "detectci",
                             "--action", "validate-rules", "--path", str(rules)])
    assert rc == 0 and body["ok"] and body["rules"] == 1
