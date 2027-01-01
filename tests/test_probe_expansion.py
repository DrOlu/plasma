"""Expanded 2.4.0 probe menu: artifact probes, root plumbing, parity and safety."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from plasma import (
    agentstate,
    assess,
    cli,
    compliance_ext,
    fleetjobs,
    ha,
    itdr,
    k8s,
    msp,
    playflow,
    rbac,
    sbom,
    signing,
    supplychain,
)

ROOT = Path(__file__).resolve().parent.parent
PS_BRIDGE = ROOT / "instance" / "bridge.ps1"


def _feed():
    return {
        "schema": assess.SCHEMA_FEED,
        "vulnerabilities": [{
            "id": "CVE-2024-0001", "cve": "CVE-2024-0001",
            "software": "openssl", "title": "OpenSSL bad",
            "severity": "critical", "cvss": 9.8, "epss": 0.4,
            "exploit_known": True,
            "affected": {"min": "1.0.0", "max": "3.0.0"},
            "fixed_version": "3.0.0", "remediation": "Upgrade OpenSSL",
        }],
    }


def _inventory():
    return {
        "host": "WS1", "os": {"name": "Windows Server 2022",
                              "version": "10.0.20348"},
        "software": [{"name": "openssl", "version": "1.1.1"}],
        "services": [{"name": "bad",
                      "binary_path": "C:\\Users\\Public\\bad.exe",
                      "account": "LocalSystem"}],
        "ports": [{"port": 3389, "address": "0.0.0.0",
                   "process": "svchost.exe"}],
        "local_admins": ["Administrator"],
        "shares": [{"name": "data", "path": "C:\\data",
                    "permissions": ["Everyone"]}],
        "config": {"defender_disabled": True, "uac_disabled": True,
                   "smb_signing": False, "smb_guest": True},
    }


def _identity():
    return {
        "users": [
            {"name": "alice", "enabled": True, "mfa": False,
             "last_logon": "2020-01-01T00:00:00Z",
             "password_age_days": 500},
            {"name": "bob", "enabled": True, "mfa": True,
             "last_logon": "2027-12-30T00:00:00Z"},
        ],
        "groups": [{"name": "Domain Admins", "members": ["alice"]}],
        "service_accounts": [
            {"name": "svc-backup", "privileged": True, "spn": True,
             "password_age_days": 400, "owner": "alice"},
        ],
    }


@pytest.fixture
def state(tmp_path):
    root = tmp_path / "state"
    root.mkdir()
    keys = signing.keygen(tmp_path / "keys")
    priv = keys["private_key"]
    pub = keys["public_key"]

    inventory = assess.normalize_inventory(_inventory())
    assess.save_inventory(root, inventory)
    report = assess.build_report(inventory, feed=_feed())
    assess.save_report(root, report, private_key=priv)

    itdr.scan(root, _identity(), apply=True, private_key=priv)

    sbom_doc = {"bomFormat": "CycloneDX", "specVersion": "1.5",
                "components": [{"name": "openssl", "version": "1.1.1",
                                "publisher": "OpenSSL"}]}
    srep = sbom.scan(
        sbom_doc, _feed(),
        kev_doc={"vulnerabilities": [
            {"cveID": "CVE-2024-0001",
             "knownRansomwareCampaignUse": "Known"}]},
        epss_doc={"CVE-2024-0001": 0.9}, asset_criticality=1.5)
    sbom.save(root, srep, private_key=priv)

    ha.init(root)
    ha.enqueue(root, {"job": "scan"}, idempotency_key="k1", now=1000)
    claimed = ha.claim(root, "w1", lease_seconds=5, now=1000)
    ha.complete(root, claimed["job"]["id"], "w1", False,
                {"error": "boom"}, now=1001)
    ha.enqueue(root, {"job": "second"}, job_id="ha-second", now=1000)
    ha.acquire_lease(root, "leader", "node-a", ttl=60, now=1000)

    playflow.execute(root, "phishing-triage",
                     context={"severity": "high"})
    playflow.execute(root, "phishing-triage",
                     context={"severity": "critical"},
                     apply=True, approved=True)

    artifact = root / "app.bin"
    artifact.write_bytes(b"artifact-bytes")
    attestation = supplychain.attest(
        [artifact], builder="github-actions",
        parameters={"ref": "main"}, private_key=priv)
    supplychain.save(root, attestation["attestation"])
    supplychain.save(
        root, supplychain.sbom(
            [{"name": "openssl", "version": "3.0.1",
              "vendor": "OpenSSL"}], name="plasma", version="2.4.0"),
        name="sbom")

    msp.create(root, "Acme Corp", plan="pro", max_bytes=2048,
               max_events=5)
    msp.create(root, "Small", plan="free", max_bytes=1024, max_events=5)
    (root / "tenants" / "small" / "logs" / "events.jsonl").write_text(
        '{"a":1}\n' * 7, encoding="utf-8")
    token = msp.issue_token(root, "acme-corp")["token"]

    rbac.init(root, "admin")
    fleetjobs.submit(root, ["health"], targets=["WS1"],
                     idempotency_key="fj1")
    compliance_ext.worm_export(root, [])
    k8s.save_policy(root, {"enforce": True})
    agentstate.write_json(root / "connectors.json", {
        "schema": 1,
        "connectors": [{"name": "splunk", "type": "splunk_hec",
                        "url": "https://example.invalid"}]})
    agentstate.write_json(root / "policies" / "active.json", {
        "schema": "plasma.policy/1", "ring": "stable"})
    agentstate.write_json(root / "intel" / "indicators.json", {
        "indicators": [{"type": "ip", "value": "203.0.113.9"}],
        "updated_at": "2027-01-01T00:00:00Z"})
    return {"root": root, "priv": priv, "pub": pub, "token": token}


def _all_probes(bridge):
    return [
        ("plasma_assessment", {}),
        ("plasma_exposure", {}),
        ("plasma_itdr", {}),
        ("plasma_queue", {}),
        ("plasma_playbooks", {}),
        ("plasma_supply", {}),
        ("plasma_tenants", {}),
        ("plasma_enterprise", {}),
    ]


def _tree_digest(root: Path) -> dict:
    out = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            out[str(path.relative_to(root))] = hashlib.sha256(
                path.read_bytes()).hexdigest()
    return out


def _run_ps(tool, args, root):
    proc = subprocess.run(
        ["pwsh", "-NoProfile", "-File", str(PS_BRIDGE), "-Tool", tool,
         "-ArgsJson", json.dumps(args or {}), "-Root", str(root)],
        capture_output=True, text=True, timeout=120, check=False)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


# -- individual probes ----------------------------------------------------

def test_assessment_probe_filters_tamper_and_errors(state, bridge,
                                                     monkeypatch):
    root = state["root"]
    monkeypatch.setenv("PLASMA_ROOT", str(root))
    out = bridge.plasma_assessment()
    assert out["configured"] and out["integrity_valid"] is True
    assert out["host"] == "WS1" and out["grade"]
    assert out["finding_count"] >= 5 and out["matched_count"] == \
        out["finding_count"]
    assert out["attack_paths"]["nodes"] > 0
    assert out["summary"] and out["remediation"]

    config = bridge.plasma_assessment(focus="config")
    assert config["matched_count"] >= 1
    assert all(item.get("category") == "config" or
               "path" not in (item.get("evidence") or {})
               for item in config["findings"])
    paths = bridge.plasma_assessment(focus="paths")
    assert paths["matched_count"] >= 1
    assert all("path" in (item.get("evidence") or {})
               for item in paths["findings"])
    critical = bridge.plasma_assessment(severity="critical")
    assert all(item["severity"] == "critical" for item in critical["findings"])
    assert bridge.plasma_assessment(severity="bogus")["error"]
    assert bridge.plasma_assessment(focus="bogus")["error"]

    report_path = root / "assess" / "report.json"
    tampered = json.loads(report_path.read_text())
    tampered["risk_score"] = 0
    report_path.write_text(json.dumps(tampered))
    bad = bridge.plasma_assessment()
    assert bad["integrity_valid"] is False
    report_path.write_text("{not-json")
    broken = bridge.plasma_assessment()
    assert broken["configured"] is False and "error" in broken
    monkeypatch.setenv("PLASMA_ROOT", str(root / "missing"))
    missing = bridge.plasma_assessment()
    assert missing["configured"] is False and "note" in missing
    assert "error" not in missing


def test_exposure_probe_sbom_assess_fallback_and_kev(state, bridge,
                                                      monkeypatch, tmp_path):
    root = state["root"]
    monkeypatch.setenv("PLASMA_ROOT", str(root))
    out = bridge.plasma_exposure()
    assert out["configured"] and out["source"] == "sbom"
    assert out["integrity_valid"] is True
    assert out["kev_hits"] == 1 and out["top_priority"] == 100.0
    assert out["findings"][0]["kev"] is True
    assert out["findings"][0]["ransomware"] is True
    assert out["findings"][0]["priority"] == 100.0

    only_kev = bridge.plasma_exposure(kev=True)
    assert only_kev["matched_count"] == 1
    not_kev = bridge.plasma_exposure(kev=False)
    assert not_kev["matched_count"] == 0
    assert bridge.plasma_exposure(kev="maybe")["error"]
    assert bridge.plasma_exposure(severity="critical")["matched_count"] == 1
    assert bridge.plasma_exposure(severity="bogus")["error"]

    root2 = tmp_path / "assess-only"
    root2.mkdir()
    (root2 / "assess").mkdir()
    shutil.copy2(root / "assess" / "report.json",
                 root2 / "assess" / "report.json")
    monkeypatch.setenv("PLASMA_ROOT", str(root2))
    fallback = bridge.plasma_exposure()
    assert fallback["source"] == "assess" and fallback["configured"]
    assert fallback["integrity_valid"] is True
    assert fallback["finding_count"] >= 1
    assert fallback["findings"][0]["cve"] == "CVE-2024-0001"
    assert fallback["kev_hits"] >= 1
    assert fallback["findings"][0]["kev"] is True


def test_itdr_probe_filters_user_type_tamper(state, bridge, monkeypatch):
    root = state["root"]
    monkeypatch.setenv("PLASMA_ROOT", str(root))
    out = bridge.plasma_itdr()
    assert out["configured"] and out["integrity_valid"] is True
    assert out["finding_count"] >= 5
    assert out["privileged_paths"] >= 1
    assert out["response_plan_count"] >= 1
    assert out["graph"]["nodes"] > 0 and out["graph"]["edges"] > 0

    alice = bridge.plasma_itdr(user="alice")
    assert alice["matched_count"] >= 1
    assert alice["matched_count"] < out["finding_count"]
    assert all("alice" in json.dumps(item).lower()
               for item in alice["findings"])
    assert alice["response_plans"]
    paths = bridge.plasma_itdr(finding_type="itdr_privileged_path")
    assert paths["matched_count"] >= 1
    assert all(item["type"] == "itdr_privileged_path"
               for item in paths["findings"])
    assert bridge.plasma_itdr(severity="critical")["matched_count"] >= 1
    assert bridge.plasma_itdr(finding_type="bogus")["error"]
    assert bridge.plasma_itdr(severity="bogus")["error"]

    path = root / "itdr" / "report.json"
    doc = json.loads(path.read_text())
    doc["finding_count"] = 0
    path.write_text(json.dumps(doc))
    assert bridge.plasma_itdr()["integrity_valid"] is False


def test_queue_probe_fleet_ha_filters_and_fallback(state, bridge,
                                                    monkeypatch, tmp_path):
    root = state["root"]
    monkeypatch.setenv("PLASMA_ROOT", str(root))
    out = bridge.plasma_queue()
    assert out["configured"] is True
    assert out["fleetjobs"]["total"] >= 1
    assert out["fleetjobs"]["by_status"]["queued"] >= 1
    assert out["ha"]["available"] is True
    assert out["ha"]["total"] == 2
    assert out["ha"]["by_status"]["retry"] == 1
    assert out["ha"]["by_status"]["queued"] == 1
    assert out["ha"]["lease_count"] == 1
    assert out["ha"]["leases"][0]["owner"] == "node-a"
    assert out["total"] == out["fleetjobs"]["total"] + out["ha"]["total"]

    failed = bridge.plasma_queue(status="retry")
    assert failed["ha"]["matched"] == 1
    assert failed["ha"]["jobs"][0]["status"] == "retry"
    assert failed["fleetjobs"]["matched"] == 0
    assert bridge.plasma_queue(status="bogus")["error"]
    assert len(bridge.plasma_queue(limit=1)["ha"]["jobs"]) == 1

    # Read-only SQLite fallback when the snapshot is missing but ha.db exists
    root2 = tmp_path / "ha-only"
    (root2 / "state").mkdir(parents=True)
    for item in (root / "state").glob("ha.db*"):
        shutil.copy2(item, root2 / "state" / item.name)
    monkeypatch.setenv("PLASMA_ROOT", str(root2))
    fallback = bridge.plasma_queue()
    assert fallback["ha"]["available"] is True
    assert fallback["ha"]["source"] == "sqlite-ro"
    assert fallback["ha"]["total"] == 2

    monkeypatch.setenv("PLASMA_ROOT", str(tmp_path / "none"))
    empty = bridge.plasma_queue()
    assert empty["configured"] is False and "note" in empty


def test_playbooks_probe_filters_missing_and_errors(state, bridge,
                                                     monkeypatch):
    root = state["root"]
    monkeypatch.setenv("PLASMA_ROOT", str(root))
    out = bridge.plasma_playbooks()
    assert out["configured"] and out["total"] == 2
    assert out["by_status"]["awaiting_approval"] == 1
    assert out["by_status"]["succeeded"] == 1
    assert out["awaiting_count"] == 1
    pending = out["awaiting_approval"][0]
    assert pending["playbook"] == "phishing-triage"
    assert pending["paused_at"] == "high-gate"
    succeeded = bridge.plasma_playbooks(status="succeeded")
    assert succeeded["matched_count"] == 1
    assert succeeded["runs"][0]["status"] == "succeeded"
    assert succeeded["runs"][0]["notification_count"] == 1
    assert bridge.plasma_playbooks(status="bogus")["error"]
    monkeypatch.setenv("PLASMA_ROOT", str(root / "none"))
    missing = bridge.plasma_playbooks()
    assert missing["configured"] is False
    assert "phishing-triage" in missing["builtins"]


def test_supply_probe_signed_tamper_and_missing(state, bridge, monkeypatch,
                                                tmp_path):
    root = state["root"]
    monkeypatch.setenv("PLASMA_ROOT", str(root))
    out = bridge.plasma_supply()
    assert out["configured"] is True
    att = out["attestation"]
    assert att["present"] and att["integrity_valid"] is True
    assert att["signed"] is True and att["subject_count"] == 1
    assert att["subjects"][0]["name"] == "app.bin"
    assert att["builder"] == "github-actions"
    assert att["statement_type"] == supplychain.STATEMENT_TYPE
    assert out["sbom"]["present"] is True
    assert out["sbom"]["component_count"] == 1
    assert out["sbom"]["name"] == "plasma"
    assert out["sbom"]["version"] == "2.4.0"

    path = root / "supply" / "attestation.json"
    doc = json.loads(path.read_text())
    doc["predicate"]["buildDefinition"]["buildType"] = "tampered"
    path.write_text(json.dumps(doc))
    tampered = bridge.plasma_supply()
    assert tampered["attestation"]["integrity_valid"] is False

    root2 = tmp_path / "unsigned"
    root2.mkdir()
    (root2 / "supply").mkdir()
    artifact = root2 / "x.bin"
    artifact.write_bytes(b"x")
    unsigned = supplychain.attest([artifact])
    (root2 / "supply" / "attestation.json").write_text(
        json.dumps(unsigned["attestation"]))
    monkeypatch.setenv("PLASMA_ROOT", str(root2))
    result = bridge.plasma_supply()
    assert result["attestation"]["integrity_valid"] is True
    assert result["attestation"]["signed"] is False
    assert result["sbom"]["present"] is False

    monkeypatch.setenv("PLASMA_ROOT", str(root2 / "missing"))
    missing = bridge.plasma_supply()
    assert missing["configured"] is False and "note" in missing


def test_tenants_probe_usage_quota_and_no_secrets(state, bridge,
                                                   monkeypatch):
    root = state["root"]
    monkeypatch.setenv("PLASMA_ROOT", str(root))
    out = bridge.plasma_tenants()
    assert out["configured"] and out["total"] == 2
    assert out["by_status"] == {"active": 2}
    assert out["over_quota_count"] == 1
    by_id = {item["id"]: item for item in out["tenants"]}
    small = by_id["small"]
    assert small["bytes"] > 0 and small["events"] == 7
    assert small["over_quota"] is True
    assert small["quota"] == {"max_bytes": 1024, "max_events": 5}
    acme = by_id["acme-corp"]
    assert acme["token_count"] == 1 and acme["plan"] == "pro"
    assert acme["over_quota"] is False
    serialized = json.dumps(out)
    assert state["token"] not in serialized
    assert "hash" not in serialized
    assert "tokens" not in serialized

    suspended = msp.set_status(root, "acme-corp", "suspended")["ok"]
    assert suspended
    only = bridge.plasma_tenants(status="suspended")
    assert only["matched_count"] == 1
    assert only["tenants"][0]["id"] == "acme-corp"
    assert bridge.plasma_tenants(status="bogus")["error"]
    assert bridge.plasma_tenants(limit=1)["matched_count"] == 2
    assert len(bridge.plasma_tenants(limit=1)["tenants"]) == 1
    monkeypatch.setenv("PLASMA_ROOT", str(root / "missing"))
    assert bridge.plasma_tenants()["configured"] is False


def test_enterprise_probe_modules_and_filter(state, bridge, monkeypatch):
    root = state["root"]
    monkeypatch.setenv("PLASMA_ROOT", str(root))
    out = bridge.plasma_enterprise()
    assert out["configured"] is True
    modules = out["modules"]
    for name in ("assess", "itdr", "sbom", "rbac", "policy", "connectors",
                 "fleetjobs", "intel", "compliance", "k8s", "ha",
                 "playflow", "tenants", "supply"):
        assert modules[name]["configured"] is True, name
    assert modules["assess"]["integrity_valid"] is True
    assert modules["itdr"]["integrity_valid"] is True
    assert modules["sbom"]["integrity_valid"] is True
    assert modules["rbac"]["users"] == 1 and modules["rbac"]["disabled"] == 0
    assert modules["fleetjobs"]["total"] >= 1
    assert modules["intel"]["count"] == 1
    assert modules["compliance"]["chain_rows"] >= 1
    assert modules["k8s"]["enforce"] is True
    assert modules["ha"]["total"] == 2
    assert modules["playflow"]["runs"] == 2
    assert modules["tenants"]["count"] == 2
    assert modules["supply"]["subject_count"] == 1
    assert out["module_count"] >= 14
    assert "token_sha256" not in json.dumps(out)
    assert state["token"] not in json.dumps(out)

    only = bridge.plasma_enterprise(module="itdr")
    assert only["module"] == "itdr"
    assert list(only["modules"]) == ["itdr"]
    assert only["configured"] is True
    assert bridge.plasma_enterprise(module="bogus")["error"]
    monkeypatch.setenv("PLASMA_ROOT", str(root / "missing"))
    missing = bridge.plasma_enterprise()
    assert missing["configured"] is False and "note" in missing


def test_all_new_probes_are_read_only(state, bridge, monkeypatch):
    root = state["root"]
    monkeypatch.setenv("PLASMA_ROOT", str(root))
    before = _tree_digest(root)
    for tool, args in _all_probes(bridge):
        result = bridge.run_tool(tool, args)
        assert isinstance(result, dict), tool
    assert _tree_digest(root) == before
    if shutil.which("pwsh"):
        for tool, args in _all_probes(bridge):
            assert isinstance(_run_ps(tool, args, root), dict), tool
        assert _tree_digest(root) == before


# -- CLI and root plumbing ------------------------------------------------

def test_cli_probe_and_parser_root_plumbing(state, capsys):
    root = state["root"]
    rc = cli.main(["probe", "--tool", "plasma_itdr", "--root", str(root)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["configured"] and out["integrity_valid"] is True
    assert out["finding_count"] >= 5

    rc = cli.main(["probe", "--tool", "plasma_tenants", "--root",
                   str(root), "--args", '{"status":"active"}'])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["total"] == 2 and out["matched_count"] == 2

    parser = cli.build_parser()
    ask = parser.parse_args(["ask", "--prompt", "x", "--root", "/tmp/r"])
    probe = parser.parse_args(["probe", "--tool", "plasma_itdr",
                               "--root", "/tmp/r"])
    hidden = parser.parse_args(["_bridge", "--dir", "/tmp/i", "--tool",
                                "plasma_itdr", "--root", "/tmp/r"])
    assert ask.root == probe.root == hidden.root == "/tmp/r"


def test_run_bridge_passes_root_in_every_execution_mode(monkeypatch,
                                                        tmp_path):
    calls = []

    class FakeProc:
        returncode = 0
        stdout = '{"ok": true}'
        stderr = ""

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return FakeProc()

    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    monkeypatch.setattr(cli, "_frozen", lambda: False)
    cli._run_bridge(None, "plasma_itdr", {}, None, "/tmp/root")
    assert "--root" in calls[-1] and "/tmp/root" in calls[-1]
    monkeypatch.setattr(cli, "_frozen", lambda: True)
    cli._run_bridge(None, "plasma_itdr", {}, None, "/tmp/root")
    assert calls[-1][1] == "_bridge" and "--root" in calls[-1]
    # PowerShell fallback branch: point the instance dir at a PS-only bundle
    bundle = tmp_path / "bundle"
    (bundle / "instance").mkdir(parents=True)
    (bundle / "instance" / "bridge.ps1").write_text("# stub")
    monkeypatch.setattr(cli, "_frozen", lambda: False)
    cli._run_bridge(str(bundle), "plasma_itdr", {}, None, "/tmp/root")
    assert "-Root" in calls[-1] and "/tmp/root" in calls[-1]


# -- PowerShell parity ----------------------------------------------------

@pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh not installed")
def test_powershell_artifact_probe_parity(state, bridge, monkeypatch):
    root = state["root"]
    monkeypatch.setenv("PLASMA_ROOT", str(root))
    py = {tool: bridge.run_tool(tool, {}) for tool, _ in _all_probes(bridge)}
    ps = {tool: _run_ps(tool, {}, root) for tool, _ in _all_probes(bridge)}

    for key in ("configured", "integrity_valid", "risk_score", "grade",
                "finding_count", "matched_count", "host"):
        assert ps["plasma_assessment"][key] == py["plasma_assessment"][key], key
    for key in ("configured", "source", "integrity_valid", "components",
                "finding_count", "matched_count", "kev_hits",
                "top_priority"):
        assert ps["plasma_exposure"][key] == py["plasma_exposure"][key], key
    assert ps["plasma_exposure"]["findings"] == py["plasma_exposure"]["findings"]
    for key in ("configured", "integrity_valid", "finding_count",
                "matched_count", "privileged_paths", "response_plan_count",
                "by_type", "graph"):
        assert ps["plasma_itdr"][key] == py["plasma_itdr"][key], key
    for key in ("configured", "total", "by_status", "status_filter"):
        assert ps["plasma_queue"][key] == py["plasma_queue"][key], key
    assert ps["plasma_queue"]["ha"]["total"] == py["plasma_queue"]["ha"]["total"]
    assert ps["plasma_queue"]["ha"]["by_status"] == \
        py["plasma_queue"]["ha"]["by_status"]
    assert ps["plasma_queue"]["ha"]["lease_count"] == \
        py["plasma_queue"]["ha"]["lease_count"]
    for key in ("configured", "total", "by_status", "awaiting_count",
                "matched_count", "builtins"):
        assert ps["plasma_playbooks"][key] == py["plasma_playbooks"][key], key
    assert [r["playbook"] for r in ps["plasma_playbooks"]["awaiting_approval"]] == \
        [r["playbook"] for r in py["plasma_playbooks"]["awaiting_approval"]]
    pa = py["plasma_supply"]
    sa = ps["plasma_supply"]
    for key in ("present", "integrity_valid", "signed", "subject_count",
                "builder", "statement_type", "predicate_type"):
        assert sa["attestation"][key] == pa["attestation"][key], key
    assert sa["attestation"]["subjects"] == pa["attestation"]["subjects"]
    for key in ("present", "component_count", "name", "version",
                "bom_format", "spec_version"):
        assert sa["sbom"][key] == pa["sbom"][key], key
    for key in ("configured", "total", "by_status", "over_quota_count",
                "matched_count"):
        assert ps["plasma_tenants"][key] == py["plasma_tenants"][key], key
    ps_tenants = {item["id"]: item for item in ps["plasma_tenants"]["tenants"]}
    py_tenants = {item["id"]: item for item in py["plasma_tenants"]["tenants"]}
    assert ps_tenants == py_tenants
    assert ps["plasma_enterprise"]["module_count"] == \
        py["plasma_enterprise"]["module_count"]
    for name, detail in py["plasma_enterprise"]["modules"].items():
        assert ps["plasma_enterprise"]["modules"][name]["configured"] == \
            detail["configured"], name
        if "integrity_valid" in detail:
            assert ps["plasma_enterprise"]["modules"][name]["integrity_valid"] == \
                detail["integrity_valid"], name


@pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh not installed")
def test_powershell_filters_tamper_and_missing_state(state, monkeypatch):
    root = state["root"]
    assert _run_ps("plasma_itdr", {"user": "alice"}, root)["matched_count"] >= 1
    assert _run_ps("plasma_exposure", {"kev": True}, root)["matched_count"] == 1
    assert _run_ps("plasma_playbooks", {"status": "succeeded"}, root)[
        "matched_count"] == 1
    assert _run_ps("plasma_enterprise", {"module": "itdr"}, root)[
        "modules"]["itdr"]["configured"] is True
    assert "error" in _run_ps("plasma_queue", {"status": "bogus"}, root)
    assert _run_ps("plasma_assessment", {}, root / "missing")["configured"] is False

    report = root / "assess" / "report.json"
    doc = json.loads(report.read_text())
    doc["grade"] = "none"
    report.write_text(json.dumps(doc))
    assert _run_ps("plasma_assessment", {}, root)["integrity_valid"] is False
