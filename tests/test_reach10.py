"""ITDR, SBOM/exposure, HA SQLite queue, conditional SOAR playbooks,
supply-chain attestations, ecosystem templates/catalog and tenants."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from plasma import (
    assess,
    cli,
    ecosystem,
    ha,
    itdr,
    msp,
    playflow,
    sbom,
    signing,
    supplychain,
)


def _keys(tmp_path):
    out = signing.keygen(tmp_path / "keys")
    return out["private_key"], out["public_key"]


def _identity():
    return {
        "users": [
            {"name": "alice", "enabled": True, "mfa": False,
             "last_logon": "2020-01-01T00:00:00Z",
             "password_age_days": 500},
            {"name": "bob", "enabled": True, "mfa": True,
             "last_logon": "2027-12-30T00:00:00Z",
             "password_age_days": 30},
            {"name": "carol", "enabled": False, "mfa": True},
        ],
        "groups": [
            {"name": "Domain Admins", "members": ["alice", "carol"]},
            {"name": "Helpdesk", "members": ["bob"]},
        ],
        "roles": [
            {"name": "Global Administrator", "members": ["alice"]},
        ],
        "service_accounts": [
            {"name": "svc-backup", "privileged": True, "spn": True,
             "password_age_days": 400, "owner": "alice"},
            {"name": "svc-web", "privileged": False, "spn": False,
             "password_age_days": 30},
        ],
    }


def _software_sbom():
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"name": "openssl", "version": "1.1.1", "publisher": "OpenSSL"},
        {"name": "nginx", "version": "1.20.0", "publisher": "F5"},
    ]}


def _feed():
    return {"schema": assess.SCHEMA_FEED, "vulnerabilities": [
        {"id": "CVE-2024-0001", "cve": "CVE-2024-0001", "software": "openssl",
         "title": "OpenSSL bad thing", "severity": "high", "cvss": 9.8,
         "epss": 0.4, "exploit_known": True,
         "affected": {"min": "1.0.0", "max": "3.0.0"}, "fixed_version": "3.0.0"},
        {"id": "CVE-2024-0002", "cve": "CVE-2024-0002", "software": "nginx",
         "title": "nginx old", "severity": "high", "cvss": 7.5,
         "affected": {"versions": ["1.20.0"]}, "fixed_version": "1.24.0"},
    ]}


# -- ITDR ---------------------------------------------------------------

def test_itdr_graph_findings_and_response_plans():
    report = itdr.scan_identity(_identity())
    assert report["schema"] == itdr.SCHEMA_OUT
    graph = report["graph"]
    assert graph["node_count"] <= itdr.MAX_NODES
    assert graph["edge_count"] <= itdr.MAX_EDGES
    assert graph["node_count"] > 5
    kinds = {item["type"] for item in report["findings"]}
    assert "itdr_privileged_path" in kinds
    assert "itdr_mfa_missing_privileged" in kinds
    assert "itdr_stale_privileged" in kinds
    assert "itdr_privileged_password_age" in kinds
    assert "itdr_disabled_privileged_member" in kinds
    assert "itdr_service_account_privileged" in kinds
    assert "itdr_service_account_old_secret" in kinds
    assert "itdr_kerberoastable_service" in kinds
    assert report["response_plans"]
    plan = report["response_plans"][0]
    assert plan["requires_approval"] is True
    assert "disable_user" in plan["actions"]
    # bob is enabled, non-privileged and healthy: never on a privileged path
    paths = [f for f in report["findings"]
             if f["type"] == "itdr_privileged_path"]
    assert not any("bob" in str(f["evidence"]).lower() for f in paths)


def test_itdr_bounds_and_empty_document():
    doc = {"users": [{"name": f"u{i}", "groups": ["Domain Admins"]}
                     for i in range(800)]}
    report = itdr.scan_identity(doc)
    assert report["graph"]["node_count"] <= itdr.MAX_NODES
    assert report["finding_count"] <= itdr.MAX_FINDINGS
    empty = itdr.scan_identity({})
    assert empty["finding_count"] == 0 and empty["response_plans"] == []
    with pytest.raises(TypeError):
        itdr.build_graph([])


def test_itdr_scan_apply_seal_tamper_and_cli(tmp_path, capsys):
    root = tmp_path / "root"
    root.mkdir()
    priv, pub = _keys(tmp_path)
    dry = itdr.scan(root, _identity(), apply=False)
    assert dry["dry_run"] is True and dry["report"]["finding_count"] > 0
    assert not (root / "itdr" / "report.json").exists()
    saved = itdr.scan(root, _identity(), apply=True, private_key=priv)
    assert saved["ok"] and not saved["dry_run"]
    st = itdr.status(root, public_key=pub)
    assert st["configured"] and st["valid"]
    path = Path(saved["path"])
    doc = json.loads(path.read_text())
    doc["findings"] = []
    path.write_text(json.dumps(doc))
    assert not itdr.status(root, public_key=pub)["valid"]

    # dry-run through CLI
    src = tmp_path / "identity.json"
    src.write_text(json.dumps(_identity()))
    rc = cli.main(["enterprise", "itdr", "--action", "scan",
                   "--root", str(root), "--path", str(src)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["dry_run"] and out["report"]["finding_count"] > 0


# -- SBOM -----------------------------------------------------------------

def test_sbom_parse_formats_and_scan_enrichment():
    assert len(sbom.parse_sbom(_software_sbom())) == 2
    spdx = {"packages": [{"name": "openssl", "versionInfo": "1.1.1",
                          "supplier": "OpenSSL"}]}
    assert sbom.parse_sbom(spdx)[0]["version"] == "1.1.1"
    plain = sbom.parse_sbom({"software": [{"name": "nginx",
                                          "version": "1.20.0"}]})
    assert plain[0]["name"] == "nginx"
    assert sbom.kev_map({"vulnerabilities": [
        {"cveID": "CVE-2024-0001", "knownRansomwareCampaignUse": "Known"}]}
    )["CVE-2024-0001"]["ransomware"] is True
    assert sbom.epss_map("CVE-2024-0001,0.42\n")["CVE-2024-0001"] == 0.42
    assert sbom.epss_map([{"cve": "CVE-2024-0002", "epss": 0.1}])[
        "CVE-2024-0002"] == 0.1

    report = sbom.scan(
        _software_sbom(), _feed(),
        kev_doc={"vulnerabilities": [
            {"cveID": "CVE-2024-0001",
             "knownRansomwareCampaignUse": "Known"}]},
        epss_doc={"CVE-2024-0001": 0.9}, asset_criticality=1.5)
    assert report["schema"] == "plasma.sbom.report/1"
    assert report["count"] == 2
    assert report["kev_hits"] == 1
    top = report["findings"][0]
    assert top["evidence"]["cve"] == "CVE-2024-0001"
    assert top["kev"] is True and top["ransomware"] is True
    assert top["epss"] == 0.9 and top["priority"] == 100.0
    assert top["asset_criticality"] == 1.5
    second = report["findings"][1]
    assert second["priority"] < top["priority"]
    # lower criticality lowers priority for the same finding
    low = sbom.scan(_software_sbom(), _feed(), asset_criticality=0.5)
    assert low["top_priority"] < report["top_priority"]


def test_sbom_save_tamper_and_cli(tmp_path, capsys):
    root = tmp_path / "root"
    root.mkdir()
    priv, pub = _keys(tmp_path)
    report = sbom.scan(_software_sbom(), _feed())
    saved = sbom.save(root, report, private_key=priv)
    assert saved["ok"] and saved["count"] == 2
    assert sbom.status(root, public_key=pub)["valid"] is True
    path = Path(saved["path"])
    doc = json.loads(path.read_text())
    doc["findings"] = []
    path.write_text(json.dumps(doc))
    assert sbom.status(root, public_key=pub)["valid"] is False

    sfile = tmp_path / "sbom.json"
    sfile.write_text(json.dumps(_software_sbom()))
    ffile = tmp_path / "feed.json"
    ffile.write_text(json.dumps(_feed()))
    kfile = tmp_path / "kev.json"
    kfile.write_text(json.dumps({"vulnerabilities": [
        {"cveID": "CVE-2024-0001"}]}))
    efile = tmp_path / "epss.csv"
    efile.write_text("CVE-2024-0001,0.5\n")
    rc = cli.main(["enterprise", "sbom", "--action", "scan",
                   "--root", str(root), "--path", str(sfile),
                   "--file", str(ffile), "--kev", str(kfile),
                   "--epss", str(efile), "--criticality", "1.2"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["report"]["kev_hits"] == 1
    assert out["report"]["findings"][0]["epss"] == 0.5


# -- HA SQLite queue ------------------------------------------------------

def test_ha_enqueue_claim_complete_retry_and_reclaim(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    assert ha.init(root)["backend"] == "sqlite-wal"
    first = ha.enqueue(root, {"job": "scan"}, idempotency_key="k1", now=100)
    again = ha.enqueue(root, {"job": "scan"}, idempotency_key="k1", now=101)
    assert first["job"]["id"] == again["job"]["id"]
    assert again["deduplicated"] is True
    claimed = ha.claim(root, "w1", lease_seconds=30, now=102)
    assert claimed["claimed"] and claimed["job"]["attempts"] == 1
    # another worker cannot claim while lease is live
    assert ha.claim(root, "w2", lease_seconds=30, now=110)["claimed"] is False
    assert ha.heartbeat(root, claimed["job"]["id"], "w2", 30,
                        now=111)["ok"] is False
    assert ha.heartbeat(root, claimed["job"]["id"], "w1", 30,
                        now=112)["ok"] is True
    assert ha.complete(root, claimed["job"]["id"], "w2", True,
                       now=113)["ok"] is False
    # expiry: lease was renewed to 142; at 200 another worker reclaims
    reclaimed = ha.claim(root, "w2", lease_seconds=30, now=200)
    assert reclaimed["claimed"] and reclaimed["job"]["attempts"] == 2
    assert ha.complete(root, reclaimed["job"]["id"], "w2", False,
                       {"error": "boom"}, now=201)["status"] == "retry"
    # backoff: retry is not due yet
    assert ha.claim(root, "w3", now=210)["claimed"] is False
    done = ha.claim(root, "w3", now=500)
    assert done["claimed"] and done["job"]["attempts"] == 3
    assert ha.complete(root, done["job"]["id"], "w3", True,
                       {"ok": 1}, now=501)["status"] == "succeeded"
    assert ha.stats(root)["by_status"]["succeeded"] == 1
    st = ha.status(root, first["job"]["id"])
    assert st["job"]["result"] == {"ok": 1}
    assert ha.cancel(root, first["job"]["id"])["cancelled"] is False


def test_ha_retry_exhaustion_cancel_and_lease(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    ha.init(root)
    ha.enqueue(root, {"x": 1}, max_attempts=1, now=10)
    claimed = ha.claim(root, "w", now=11)["job"]
    assert ha.complete(root, claimed["id"], "w", False, now=12)["status"] == \
        "failed"
    other = ha.enqueue(root, {"y": 2}, now=13)["job"]
    assert ha.cancel(root, other["id"])["cancelled"] is True
    assert ha.claim(root, "w", now=1000)["claimed"] is False
    assert ha.status(root, "missing")["ok"] is False

    lease = ha.acquire_lease(root, "leader", "node-a", ttl=60, now=100)
    assert lease["acquired"] is True
    assert ha.acquire_lease(root, "leader", "node-b", ttl=60,
                            now=110)["acquired"] is False
    assert ha.acquire_lease(root, "leader", "node-a", ttl=60,
                            now=120)["acquired"] is True
    taken = ha.acquire_lease(root, "leader", "node-b", ttl=60, now=200)
    assert taken["acquired"] is True and taken["owner"] == "node-b"
    assert ha.lease_status(root, "leader")["owner"] == "node-b"


def test_ha_concurrent_claims_are_unique(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    ha.init(root)
    for i in range(24):
        ha.enqueue(root, {"n": i}, now=1000)
    claimed = []
    lock = __import__("threading").Lock()

    def worker(name):
        local = []
        while True:
            res = ha.claim(root, name, lease_seconds=60, now=1000)
            if not res["claimed"]:
                break
            local.append(res["job"]["id"])
            ha.complete(root, res["job"]["id"], name, True, now=1001)
        with lock:
            claimed.extend(local)

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(worker, [f"w{i}" for i in range(6)]))
    assert len(claimed) == 24 and len(set(claimed)) == 24
    assert ha.stats(root)["by_status"]["succeeded"] == 24
    snapshot = ha.status_snapshot(root)
    assert snapshot and snapshot["total"] == 24
    assert snapshot["by_status"]["succeeded"] == 24


# -- conditional SOAR playbooks -------------------------------------------

def test_playflow_conditions_and_approval_gate(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    assert playflow.evaluate({"field": "a.b", "op": "eq", "value": 2},
                             {"a": {"b": 2}}) is True
    assert playflow.evaluate({"field": "x", "op": "exists",
                              "value": False}, {}) is True
    assert playflow.evaluate({"not": {"field": "x", "op": "exists"}},
                             {}) is True
    assert playflow.evaluate({"all": [
        {"field": "severity", "op": "in", "value": ["high"]},
        {"field": "score", "op": "gte", "value": 7}]},
        {"severity": "high", "score": 8}) is True
    with pytest.raises(playflow.ConditionError):
        playflow.evaluate({"field": "x", "op": "bogus"}, {})

    dry = playflow.execute(root, "phishing-triage",
                           context={"severity": "high"}, apply=False)
    assert dry["ok"] and dry["run"]["status"] == "awaiting_approval"
    assert dry["run"]["paused_at"] == "high-gate"
    steps = {s["id"]: s for s in dry["run"]["steps"]}
    assert steps["normalize"]["matched"] is True
    assert steps["normalize"]["result"] == {"ok": True, "set": "triaged"}
    assert "notify" not in steps
    assert dry["run"]["context"]["triaged"] is True

    paused = playflow.execute(root, "phishing-triage",
                              context={"severity": "critical"},
                              apply=True, approved=False)
    assert paused["run"]["status"] == "awaiting_approval"
    assert "notifications" not in paused["run"]

    applied = playflow.execute(root, "phishing-triage",
                               context={"severity": "critical"},
                               apply=True, approved=True)
    assert applied["run"]["status"] == "succeeded"
    assert applied["run"]["notifications"][0]["channel"] == "soc"

    low = playflow.execute(root, "exposure-patch",
                           context={"kev": False, "priority": 10},
                           apply=True, approved=True)
    assert low["run"]["status"] == "succeeded"
    assert low["run"]["steps"][0]["skipped"] == "condition"
    assert low["run"]["notifications"][0]["channel"] == "patch"
    runs = playflow.runs(root, limit=10)
    assert runs["ok"] and len(runs["runs"]) == 4
    assert "phishing-triage" in playflow.list_playbooks()["playbooks"]


def test_playflow_custom_handlers_and_errors(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    spec = {"name": "custom", "steps": [
        {"id": "a", "action": "collect", "with": {"x": "$sev"}},
        {"id": "b", "action": "assert",
         "with": {"field": "seen", "op": "eq", "value": True}},
        {"id": "c", "action": "boom", "on_error": "continue"},
        {"id": "d", "action": "notify", "with": {"text": "done"}},
    ]}
    seen = {}

    def collect(ctx, args):
        seen["x"] = args.get("x")
        ctx["seen"] = True
        return {"ok": True}

    def boom(ctx, args):
        raise RuntimeError("nope")

    res = playflow.execute(root, spec, context={"sev": "high"},
                           handlers={"collect": collect, "boom": boom},
                           apply=True)
    assert res["run"]["status"] == "succeeded"
    assert seen["x"] == "high"
    by_id = {s["id"]: s for s in res["run"]["steps"]}
    assert by_id["c"]["status"] == "error"
    assert by_id["d"]["status"] == "ok"

    failing = {"name": "bad", "steps": [
        {"id": "a", "action": "fail", "with": {"message": "stop"}},
        {"id": "b", "action": "noop"}]}
    res = playflow.execute(root, failing, apply=True)
    assert res["run"]["status"] == "failed"
    assert res["run"]["failed_at"] == "a"
    assert len(res["run"]["steps"]) == 1
    assert playflow.execute(root, "missing-playbook")["ok"] is False
    assert playflow.execute(root, {"steps": [{"id": "a"},
                                              {"id": "a"}]})["ok"] is False
    huge = {"steps": [{"action": "noop"} for _ in range(60)]}
    assert playflow.execute(root, huge)["ok"] is False


# -- supply chain ---------------------------------------------------------

def test_supplychain_attest_verify_and_sbom(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    priv, pub = _keys(tmp_path)
    artifact = tmp_path / "plasma.exe"
    artifact.write_bytes(b"plasma-binary")
    result = supplychain.attest(
        [artifact], builder="github-actions", parameters={"ref": "main"},
        private_key=priv)
    assert result["ok"] and result["signed"] and result["subjects"] == 1
    doc = result["attestation"]
    assert doc["_type"] == supplychain.STATEMENT_TYPE
    assert doc["subject"][0]["digest"]["sha256"] == \
        supplychain.sha256_file(artifact)
    assert supplychain.verify(doc, public_key=pub, artifacts=[artifact],
                              require_signature=True)["valid"] is True
    assert supplychain.verify(doc, public_key=pub)["valid"] is True
    other = tmp_path / "other.bin"
    other.write_bytes(b"different")
    assert supplychain.verify(doc, public_key=pub,
                              artifacts=[other])["valid"] is False
    tampered = json.loads(json.dumps(doc))
    tampered["predicate"]["buildDefinition"]["buildType"] = "evil"
    assert supplychain.verify(tampered, public_key=pub)["valid"] is False
    unsigned = supplychain.attest([artifact])
    assert supplychain.verify(unsigned["attestation"], require_signature=True)[
        "valid"] is False
    assert supplychain.verify(unsigned["attestation"])["valid"] is True
    saved = supplychain.save(root, doc)
    assert saved["ok"] and Path(saved["path"]).exists()
    with pytest.raises(FileNotFoundError):
        supplychain.attest([tmp_path / "missing.bin"])

    bom = supplychain.sbom([{"name": "openssl", "version": "3.0.1",
                             "vendor": "OpenSSL", "license": "Apache-2.0"}],
                           name="plasma", version="2.3.0")
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.5"
    comp = bom["components"][0]
    assert comp.get("purl", True)
    assert comp["licenses"][0]["license"]["id"] == "Apache-2.0"


# -- ecosystem templates and catalog --------------------------------------

def test_ecosystem_templates_all_kinds(tmp_path):
    out = tmp_path / "templates"
    result = ecosystem.write_templates(out)
    assert result["ok"] and result["count"] >= 8
    assert (out / "main.tf").exists()
    assert "aws_security_group" in (out / "main.tf").read_text()
    assert "win_package" in (out / "playbook.yml").read_text()
    assert (out / "Chart.yaml").read_text().startswith("apiVersion: v2")
    assert "runAsNonRoot: true" in (out / "templates/deployment.yaml").read_text()
    workflow = (out / ".github/workflows/plasma-ci.yml").read_text()
    assert "pytest -q" in workflow and "permissions:" in workflow
    only = ecosystem.write_templates(tmp_path / "helm", kind="helm")
    assert only["ok"] and (tmp_path / "helm" / "values.yaml").exists()
    assert ecosystem.write_templates(tmp_path / "x", kind="bogus")["ok"] is False


def test_ecosystem_catalog_publish_install_and_tamper(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    priv, pub = _keys(tmp_path)
    pkg = tmp_path / "pkg"
    (pkg / "templates").mkdir(parents=True)
    (pkg / "plugin.json").write_text(json.dumps({"name": "my-plugin"}))
    (pkg / "templates" / "rule.yml").write_text("title: demo\n")
    manifest = {"name": "My-Plugin", "version": "1.2.0", "kind": "plugin",
                "description": "demo plugin",
                "files": ["plugin.json", "templates/rule.yml"]}
    (pkg / "package.json").write_text(json.dumps(manifest))
    pub_res = ecosystem.publish(root, pkg / "package.json",
                               private_key=priv)
    assert pub_res["ok"] and pub_res["name"] == "my-plugin"
    listed = ecosystem.catalog(root, public_key=pub)
    assert listed["count"] == 1 and listed["signed"] is True
    out = tmp_path / "installed"
    inst = ecosystem.install(root, "my-plugin", out=out, public_key=pub)
    assert inst["ok"] and inst["count"] == 2
    assert (out / "templates" / "rule.yml").read_text() == "title: demo\n"
    # tampering with a stored file makes install refuse
    stored = root / "ecosystem" / "packages" / "my-plugin" / "1.2.0" / \
        "files" / "plugin.json"
    stored.write_text("tampered")
    bad = ecosystem.install(root, "my-plugin", out=tmp_path / "again",
                            public_key=pub)
    assert bad["ok"] is False and "digest mismatch" in bad["error"]
    assert ecosystem.install(root, "none", public_key=pub)["ok"] is False
    # path traversal rejected
    (pkg / "bad.json").write_text(json.dumps({
        "name": "bad", "version": "1", "files": ["../escape.txt"]}))
    assert ecosystem.publish(root, pkg / "bad.json")["ok"] is False
    # catalog tamper detection
    cat_path = root / "ecosystem" / "catalog.json"
    cat = json.loads(cat_path.read_text())
    cat["packages"].append({"name": "evil", "version": "9"})
    cat_path.write_text(json.dumps(cat))
    assert ecosystem.catalog(root, public_key=pub)["ok"] is False


# -- multi-tenant ---------------------------------------------------------

def test_tenants_lifecycle_tokens_and_quota(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    created = msp.create(root, "Acme Corp", plan="pro", max_bytes=2048,
                             max_events=10)
    assert created["ok"] and created["tenant"]["id"] == "acme-corp"
    assert msp.create(root, "Acme Corp")["ok"] is False
    assert msp.create(root, "!!!")["ok"] is False
    token = msp.issue_token(root, "acme-corp")
    assert token["ok"] and token["token"].startswith("ptn_")
    auth = msp.authenticate(root, token["token"])
    assert auth and auth["tenant"] == "acme-corp" and auth["plan"] == "pro"
    assert msp.authenticate(root, "wrong") is None
    assert msp.issue_token(root, "missing")["ok"] is False

    scope = msp.scope_root(root, "acme-corp")
    (scope / "logs" / "events.jsonl").write_text(
        "{\"a\":1}\n" * 11, encoding="utf-8")
    use = msp.usage(root, "acme-corp")
    assert use["ok"] and use["events"] == 11 and use["over_quota"] is True
    assert msp.check_quota(root, "acme-corp")["allowed"] is False
    assert msp.check_quota(root, "acme-corp", incoming_events=1)[
        "allowed"] is False

    small = msp.create(root, "Small", max_bytes=1024, max_events=5)
    assert small["ok"]
    (msp.scope_root(root, "small") / "state" / "blob.bin").write_bytes(
        b"x" * 2000)
    assert msp.usage(root, "small")["over_quota"] is True

    assert msp.set_status(root, "acme-corp", "suspended")["ok"]
    assert msp.authenticate(root, token["token"]) is None
    assert msp.issue_token(root, "acme-corp")["ok"] is False
    assert msp.set_status(root, "acme-corp", "active")["ok"]
    assert msp.authenticate(root, token["token"])["tenant"] == "acme-corp"
    assert msp.set_status(root, "missing", "active")["ok"] is False

    summary = msp.summary(root)
    assert summary["count"] == 2 and summary["over_quota"] == 2
    assert msp.list_tenants(root)["count"] == 2


# -- CLI end-to-end for new groups ----------------------------------------

def test_cli_new_enterprise_groups(tmp_path, capsys):
    root = tmp_path / "root"
    root.mkdir()
    priv, _pub = _keys(tmp_path)

    rc = cli.main(["enterprise", "ha", "--action", "init", "--root",
                   str(root)])
    assert rc == 0 and json.loads(capsys.readouterr().out)["backend"] == \
        "sqlite-wal"
    rc = cli.main(["enterprise", "ha", "--action", "enqueue", "--root",
                   str(root), "--extra", '{"job":"scan"}',
                   "--idempotency-key", "cli-1"])
    assert rc == 0
    job_id = json.loads(capsys.readouterr().out)["job"]["id"]
    rc = cli.main(["enterprise", "ha", "--action", "claim", "--root",
                   str(root), "--name", "w1"])
    assert rc == 0 and json.loads(capsys.readouterr().out)["claim" if False
                                                             else "job"]["id"] == job_id
    rc = cli.main(["enterprise", "ha", "--action", "complete", "--root",
                   str(root), "--target", job_id, "--name", "w1",
                   "--value", "ok", "--extra", '{"done":true}'])
    assert rc == 0 and json.loads(capsys.readouterr().out)["status"] == \
        "succeeded"
    rc = cli.main(["enterprise", "ha", "--action", "stats", "--root",
                   str(root)])
    assert json.loads(capsys.readouterr().out)["total"] == 1

    rc = cli.main(["enterprise", "playflow", "--action", "run", "--root",
                   str(root), "--name", "phishing-triage", "--extra",
                   '{"severity":"high"}'])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["run"]["status"] == "awaiting_approval"

    artifact = tmp_path / "app.bin"
    artifact.write_bytes(b"artifact")
    rc = cli.main(["enterprise", "supply", "--action", "attest", "--root",
                   str(root), "--path", str(artifact), "--private-key", priv,
                   "--apply"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["saved"]["path"].endswith("attestation.json")

    out_dir = tmp_path / "tf"
    rc = cli.main(["enterprise", "ecosystem", "--action", "templates",
                   "--root", str(root), "--out", str(out_dir),
                   "--name", "terraform"])
    assert rc == 0 and json.loads(capsys.readouterr().out)["count"] == 2
    assert (out_dir / "main.tf").exists()

    rc = cli.main(["enterprise", "tenant", "--action", "create", "--root",
                   str(root), "--name", "Globex", "--value", "standard"])
    assert rc == 0
    tenant_id = json.loads(capsys.readouterr().out)["tenant"]["id"]
    assert tenant_id == "globex"
    rc = cli.main(["enterprise", "tenant", "--action", "token", "--root",
                   str(root), "--target", tenant_id])
    assert rc == 0
    token = json.loads(capsys.readouterr().out)["token"]
    rc = cli.main(["enterprise", "tenant", "--action", "auth", "--root",
                   str(root), "--value", token])
    assert rc == 0
    assert json.loads(capsys.readouterr().out)["tenant"]["tenant"] == "globex"

    rc = cli.main(["enterprise", "status", "--root", str(root)])
    assert rc == 0
    status = json.loads(capsys.readouterr().out)
    for key in ("itdr", "sbom", "ha", "playflow", "ecosystem", "tenants"):
        assert key in status
