"""Zero-day evidence ladder: bounded sketches, proof, bait and vaccines."""

from __future__ import annotations

import json
import time

from plasma import (
    agentguard,
    cli,
    edge,
    estate,
    honey,
    vaccine,
    zeroday,
)


def _row(**kw):
    base = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": "WS1",
        "kind": "process",
        "event_id": 1,
        "process": "explorer.exe",
        "parent": "userinit.exe",
        "user": "CORP\\analyst",
    }
    base.update(kw)
    return base


def _benign():
    rows = []
    for index in range(20):
        rows.append(_row(
            ts=f"2026-12-30T09:{index:02d}:00Z",
            process="chrome.exe" if index % 2 else "explorer.exe",
            parent="explorer.exe",
            image_path="C:\\Program Files\\Google\\Chrome\\chrome.exe",
            cmdline="chrome.exe --type=renderer",
            dest_ip="203.0.113.5", dest_port=443,
            pid=1000 + index,
        ))
    return rows


def _evil():
    return _row(
        ts="2026-12-30T11:00:00Z",
        process="dropper.exe",
        parent="winword.exe",
        image_path="C:\\Users\\analyst\\AppData\\Local\\Temp\\dropper.exe",
        cmdline="powershell -encodedcommand SQBFAFgA",
        registry_path="HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x",
        dest_ip="198.51.100.20", dest_port=4444,
        pid=4242,
    )


def test_behavior_atoms_are_shapes_not_raw_addresses():
    atoms = zeroday.behavior_atoms(_evil())
    assert any(atom.startswith("img:dropper.exe") for atom in atoms)
    assert any(atom.startswith("edge:winword.exe>dropper.exe") for atom in atoms)
    assert any(atom.startswith("dst:") for atom in atoms)
    assert all("198.51.100.20" not in atom for atom in atoms)
    assert len(atoms) <= 24


def test_sketch_is_bounded_sealed_and_scores_novel_evil():
    sketch = zeroday.CausalSketch()
    for row in _benign():
        sketch.observe(row)
    assert sketch.total == 20
    assert len(sketch.atoms) <= zeroday.MAX_ATOMS
    assert len(sketch.edges) <= zeroday.MAX_EDGES
    result = sketch.novelty(_evil())
    assert result["score"] >= zeroday.WATCH_CONVICTION
    assert "credential_access" in result["motifs"] or \
        "persistence_write" in result["motifs"]
    assert result["risk_flags"]
    sealed = sketch.seal()
    assert sketch.verify()
    other = zeroday.CausalSketch.from_dict(sealed)
    assert other.total == sketch.total and other.verify()
    other.motifs["tampered"] = 99
    assert other.verify() is False


def test_cold_sketch_never_reaches_high_conviction():
    sketch = zeroday.CausalSketch()
    result = sketch.novelty(_evil())
    assert result["cold_start"] is True
    assert result["score"] <= 4.0


def test_pure_novelty_cannot_reach_high_conviction():
    sketch = zeroday.CausalSketch()
    for row in _benign():
        sketch.observe(row)
    benign_new = _row(process="newapp.exe", parent="explorer.exe",
                      image_path="C:\\Program Files\\NewApp\\newapp.exe",
                      cmdline="newapp.exe --tray")
    result = sketch.novelty(benign_new)
    assert result["new_atom_count"] >= 1
    assert result["score"] <= 6.4
    assert result["score"] < zeroday.HIGH_CONVICTION


def test_write_then_exec_is_a_generic_motif():
    sketch = zeroday.CausalSketch()
    sketch.observe(_row(
        kind="file", event_id=30, process="powershell.exe",
        image_path="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        file_path="C:\\Users\\analyst\\AppData\\Local\\Temp\\stage.exe",
    ))
    result = sketch.observe(_row(
        process="stage.exe", parent="powershell.exe",
        image_path="C:\\Users\\analyst\\AppData\\Local\\Temp\\stage.exe",
        cmdline="stage.exe",
        dest_ip="198.51.100.9",
    ))
    assert "write_then_exec" in result["motifs"]
    assert "exec_network" in result["motifs"]


def test_office_child_and_hive_dump_motifs():
    sketch = zeroday.CausalSketch()
    first = sketch.observe(_evil())
    assert "office_child" in first["motifs"]
    assert "suspicious_encoded" in first["motifs"]
    second = sketch.observe(_row(
        process="reg.exe", parent="cmd.exe",
        cmdline="reg save HKLM\\SAM C:\\Windows\\Temp\\sam.hiv",
    ))
    assert "hive_dump" in second["motifs"]


def test_memory_proof_and_gate():
    proof = zeroday.memory_proof(findings=[{
        "pid": 4242, "kind": "hollowing", "process": "dropper.exe",
    }])
    assert proof["triggered"] is True
    assert proof["score"] >= 3.0
    none = zeroday.memory_proof(findings=[])
    assert none["triggered"] is False and none["checked"] is True
    unseen = zeroday.memory_proof(None)
    assert unseen["triggered"] is False and unseen["checked"] is False
    sketch = zeroday.CausalSketch()
    for row in _benign():
        sketch.observe(row)
    gate = zeroday.memory_gate([_evil()], sketch)
    assert gate and gate[0]["pid"] == 4242


def test_evidence_ladder_requires_corroboration_for_high_band():
    sketch = zeroday.CausalSketch()
    for row in _benign():
        sketch.observe(row)
    rows = [_evil()]
    only_novelty = zeroday.evidence_ladder(rows, sketch, limit=10)
    first = only_novelty["findings"][0]
    assert first["score"] < zeroday.HIGH_CONVICTION
    proof = {"findings": [{"pid": 4242, "kind": "shellcode",
                           "process": "dropper.exe"}]}
    combined = zeroday.evidence_ladder(rows, sketch, memory_scan=proof,
                                       limit=10)
    assert combined["findings"][0]["score"] >= zeroday.HIGH_CONVICTION
    assert "memory_proof" in combined["findings"][0]["reasons"]


def test_evidence_ladder_deception_is_ten():
    sketch = zeroday.CausalSketch()
    for row in _benign():
        sketch.observe(row)
    rows = [_evil()]
    result = zeroday.evidence_ladder(
        rows, sketch,
        deception_hits=[{"row_index": 0, "reason": "bait file"}], limit=5)
    assert result["findings"][0]["score"] == 10.0
    assert "deception" in result["findings"][0]["reasons"]


def test_analyst_brief_is_deterministic_and_suggests_probe():
    brief = zeroday.analyst_brief([{
        "score": 9.0, "image": "dropper.exe", "pid": 4242,
        "key": "zd:abc", "motifs": ["credential_access", "write_then_exec"],
    }])
    assert brief["model"] == "deterministic-fallback"
    assert "memory scan --pid 4242" in brief["next_probe"]
    assert brief["hypotheses"]
    empty = zeroday.analyst_brief([])
    assert "No zero-day candidates" in empty["summary"]
    seen = {}

    def explainer(prompt):
        seen["prompt"] = prompt
        return "Likely credential access and dropped executable."

    modelled = zeroday.analyst_brief([{
        "score": 9.0, "image": "dropper.exe", "pid": 4242,
        "key": "zd:abc", "motifs": ["credential_access"],
    }], explainer=explainer)
    assert modelled["model"] == "local-explainer-advisory"
    assert "credential access" in modelled["explanation"]
    assert "credential theft or credential-dumping behaviour" in modelled["hypotheses"]


def test_honey_deploy_and_match_requires_marker_or_path(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    deployed = honey.deploy(root)
    assert deployed["files"] == 4
    assert (root / "honey" / "credentials.txt").exists()
    status = honey.status(root)
    assert status["deployed"] is True
    manifest = honey.load_manifest(root)
    token = manifest["token"]
    rows = [
        _row(cmdline=f"cmd.exe /c type {token}-backup"),
        _row(cmdline="cmd.exe /c type credentials.txt"),  # generic, not bait
    ]
    hits = honey.scan_rows(rows, root=root)
    assert len(hits) == 1 and hits[0]["row_index"] == 0
    path_hit = honey.scan_rows(
        [_row(file_path=str(root / "honey" / "cloud-keys.json"))],
        root=root)
    assert path_hit and "bait file" in path_hit[0]["reason"]


def test_vaccines_find_shared_behaviour_across_hosts(tmp_path):
    rows_a = [_row(host="WS1", cmdline="powershell -enc AAAA",
                   image_path="C:\\Users\\a\\AppData\\Local\\Temp\\x.exe",
                   process="x.exe")]
    rows_b = [_row(host="WS2", cmdline="powershell -enc AAAA",
                   image_path="C:\\Users\\b\\AppData\\Local\\Temp\\x.exe",
                   process="x.exe")]
    block_a = vaccine.build(rows_a, "WS1")
    block_b = vaccine.build(rows_b, "WS2")
    assert block_a["fingerprints"]
    assert block_a["fingerprints"][0]["hash"] == \
        block_b["fingerprints"][0]["hash"]
    merged = vaccine.merge([block_a, block_b])
    estate_doc = {"vaccines": merged}
    found = vaccine.findings(estate_doc)
    assert found and found[0]["type"] == "estate_shared_behaviour"
    assert found[0]["host_count"] == 2
    # A single host must not raise a cross-host finding.
    assert vaccine.findings({"vaccines": vaccine.merge([block_a])}) == []


def test_estate_build_and_merge_include_shared_vaccines(tmp_path):
    events_a = tmp_path / "a.jsonl"
    events_b = tmp_path / "b.jsonl"
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    row = _row(ts=now, cmdline="powershell -enc AAAA",
               image_path="C:\\Users\\a\\AppData\\Local\\Temp\\x.exe",
               process="x.exe", user="CORP\\alice", dest_ip="192.0.2.5")
    events_a.write_text(json.dumps(row) + "\n")
    row["host"] = "WS2"
    row["user"] = "CORP\\bob"
    events_b.write_text(json.dumps(row) + "\n")
    ledger_a = estate.build(events_a, host="WS1")
    ledger_b = estate.build(events_b, host="WS2")
    assert ledger_a["vaccines"]["fingerprints"]
    merged = estate.merge([ledger_a, ledger_b])
    assert merged["vaccines"]
    report = estate.findings(merged)
    assert any(f["type"] == "estate_shared_behaviour"
               for f in report["findings"])


def test_edge_shape_detects_novel_high_entropy_probe_and_stays_quiet():
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    # Deterministic high-entropy payload shapes with distinct templates.
    payloads = [
        "aB3dE5fG7hI9jK2lM4nO6pQ8rS0tU1vW3xY5zA7bC9dE2fG4hI6jK8lM0nO2pQ4rS6tU8vW0xY2zA4bC6dE8fG0hI2jK4lM6nO8pQ0rS2tU4vW6xY8zA0bC2dE4fG6hI8jK0lM2n",
        "zY8xW6vU4tS2rQ0pO8nM6lK4jI2hG0fE8dC6bA4zY2xW0vU8tS6rQ4pO2nM0lK8jI6hG4fE2dC0bAzY8xW6vU4tS2rQ0pO8nM6lK4jI2hG0fE8dC6bA",
        "qQ1wW2eE3rR4tT5yY6uU7iI8oO9pP0aA1sS2dD3fF4gG5hH6jJ7kK8lL9zZ0xX1cC2vV3bB4nN5mM6aA7sS8dD9fF0gG1hH2jJ3kK4lL5zZ6xX7cC8vV9bB0nN1mM2qQ3wW4eE5rR6tT7yY8uU9iI0oO",
        "Mf8Kp2Qx7Vn4Lb9Rt3Yc6Wd1Zh5Js0Ag8Ue4Io2Pa7Sd3Fg9Hj5Kl1Zx6Cv2Bn8Mm4Qa9Ws3Ed7Rf1Tg5Yh0Uj6Ik2Ol8Pq4As9Df3Gh7Jk1Lz5Xc0Vb6Nm2Mn8Qw4Er9Ty3Ui7Op1As5Df9Gh3Jk7Lz1Xc5Vb9Nm3Mn7Qw1Er5Ty9Ui3Op7",
        "Xk9Jd2Lm5Np8Qr1St4Uv7Wx0Yz3Ab6Cd9Ef2Gh5Ij8Kl1Mn4Op7Qr0St3Uv6Wx9Yz2Ab5Cd8Ef1Gh4Ij7Kl0Mn3Op6Qr9St2Uv5Wx8Yz1Ab4Cd7Ef0Gh3Ij6Kl9Mn2Op5Qr8St1Uv4Wx7Yz0Ab3Cd6Ef9Gh2Ij5Kl8Mn1Op4Qr7St0Uv3Wx6",
    ]
    rows = []
    for index, payload in enumerate(payloads):
        rows.append({
            "ts": now, "host": "edge", "kind": "http", "event_id": 0,
            "src_ip": "203.0.113.77",
            "path": f"/api/{payload}/{index}",
            "status": 404, "method": "GET",
        })
    found = edge.shape_findings(rows)
    assert found and found[0]["type"] == "edge_shape_anomaly"
    assert found[0]["src_ip"] == "203.0.113.77"
    benign = [{
        "ts": now, "host": "edge", "kind": "http", "event_id": 0,
        "src_ip": "203.0.113.88", "path": f"/assets/app-{i}.js",
        "status": 200, "method": "GET",
    } for i in range(10)]
    assert edge.shape_findings(benign) == []


def test_agentguard_flags_source_to_sink_taint():
    rows = []
    for index in range(9):
        rows.append({"seq": index + 1, "tool": "inbox_list",
                     "context": {"agent": "triage"}, "ts": "2026-12-30T10:00:00Z"})
    rows.append({"seq": 10, "tool": "web_fetch",
                 "context": {"agent": "triage"}, "ts": "2026-12-30T10:01:00Z"})
    rows.append({"seq": 11, "tool": "contain_user",
                 "context": {"agent": "triage"}, "ts": "2026-12-30T10:02:00Z"})
    findings = agentguard.assess_rows(rows)
    assert findings
    assert "untrusted_source_to_sink" in findings[0]["components"]
    assert findings[0]["score"] >= 9.0
    benign = rows[:-2] + [{"seq": 10, "tool": "inbox_list",
                           "context": {"agent": "triage"}}]
    assert agentguard.assess_rows(benign) == []


def test_zeroday_cli_baseline_scan_brief_and_bait(tmp_path, capsys):
    root = tmp_path / "root"
    root.mkdir()
    events = tmp_path / "events.jsonl"
    rows = _benign()
    events.write_text("".join(json.dumps(row) + "\n" for row in rows))
    rc = cli.main(["zeroday", "baseline", "--events", str(events),
                   "--root", str(root)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["rows"] == 20
    with events.open("a") as handle:
        handle.write(json.dumps(_evil()) + "\n")
    rc = cli.main(["zeroday", "scan", "--events", str(events),
                   "--root", str(root), "--limit", "5"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] and out["findings"]
    rc = cli.main(["zeroday", "brief", "--events", str(events),
                   "--root", str(root)])
    assert rc == 0
    brief = json.loads(capsys.readouterr().out)
    assert brief["ok"] and brief["next_probe"]
    rc = cli.main(["zeroday", "bait", "deploy", "--root", str(root)])
    assert rc == 0
    capsys.readouterr()
    rc = cli.main(["zeroday", "bait", "status", "--root", str(root)])
    assert rc == 0
    status = json.loads(capsys.readouterr().out)
    assert status["deployed"] is True
    rc = cli.main(["zeroday", "status", "--root", str(root)])
    assert rc == 0
    status = json.loads(capsys.readouterr().out)
    assert status["total"] == 20 and status["verified"] is True


def test_watch_zero_day_findings_dedupe(tmp_path):
    from plasma import watch
    root = tmp_path / "root"
    data = root / "data"
    data.mkdir(parents=True)
    events = data / "events.jsonl"
    rows = _benign()
    events.write_text("".join(json.dumps(row) + "\n" for row in rows))
    zeroday.build_baseline(rows, root=root)
    with events.open("a") as handle:
        handle.write(json.dumps(_evil()) + "\n")
    first = watch._zeroday_findings(root)
    assert first and first[0]["type"] == "zeroday_chain"
    second = watch._zeroday_findings(root)
    assert second == []
