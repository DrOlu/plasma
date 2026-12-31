"""Kernel depth tests: Network enable flag, rule excludes, CreateNewFile
event id, ETW-TI broker verification/ingestion and adversary/soak harnesses."""

import json
from pathlib import Path

import pytest

from plasma import adversary, cli, soak, tap

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "sensors" / "plasma-tap-rules.json"
CPP = ROOT / "tap" / "plasma-tap.cpp"


def _write_jsonl(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows),
                    encoding="utf-8")


def test_kernel_rules_have_excludes_and_createnewfile_event():
    rules = tap.load_rules(RULES)
    by = {r["name"]: r for r in rules}
    assert by["kp-process-from-temp"]["exclude"] == ["\\_MEI"]
    assert by["kp-process-from-appdata-temp"]["exclude"] == ["\\_MEI"]
    assert by["kf-create-public"]["event_id"] == 30
    assert by["kf-create-startup"]["event_id"] == 30
    out = Path(ROOT / "tests" / "_tmp_rules_check.txt")
    try:
        tap.build_rules_txt(rules, out)
        text = out.read_text()
        assert "kp-process-from-temp|kernel-process|1|ImageName|\\Temp\\|medium|T1204.002|\\_MEI" in text
    finally:
        if out.exists():
            out.unlink()


def test_load_rules_rejects_bad_excludes(tmp_path):
    for bad in ("a;b", "a|b", "a\nb", ""):
        path = tmp_path / "rules.json"
        path.write_text(json.dumps({"rules": [{
            "name": "r", "provider": "kernel-process", "event_id": 1,
            "field": "ImageName", "substr": "x", "severity": "high",
            "technique": "T1055", "exclude": [bad]}]}), encoding="utf-8")
        with pytest.raises(ValueError):
            tap.load_rules(path)
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"rules": [{
        "name": "r", "provider": "kernel-process", "event_id": 1,
        "field": "ImageName", "substr": "x", "severity": "high",
        "technique": "T1055", "exclude": 5}]}), encoding="utf-8")
    with pytest.raises(ValueError):
        tap.load_rules(path)


def test_tap_cpp_has_exclude_and_createnewfile_updates():
    source = CPP.read_text(encoding="utf-8")
    assert "0x1480ULL" in source          # Kernel-File CreateNewFile keyword
    assert "Excluded(" in source
    assert "expected 7 or 8 fields" in source
    assert "Microsoft-Windows-Kernel-Network" in source
    # the classic kernel-trace experiment was removed after live calibration:
    # Server 2022 SystemIoProvider network events stayed silent in testing.
    assert "ParseClassicNet" not in source
    assert "g_tap_dbg" not in source


class _Runner:
    def __init__(self, payload=None, rc=0):
        self.payload = payload
        self.rc = rc
        self.calls = []

    def __call__(self, argv, timeout=30):
        self.calls.append([str(a) for a in argv])
        return {"rc": self.rc,
                "stdout": json.dumps(self.payload) if self.payload is not None else "",
                "stderr": "" if self.rc == 0 else "powershell error"}


def test_verify_broker_binary_signature_and_eku(tmp_path):
    exe = tmp_path / "broker.exe"
    exe.write_bytes(b"MZ-broker")
    non_win = tap.verify_broker_binary(exe, platform="linux")
    assert non_win["ok"] is True and non_win["sha256"]
    assert non_win["signature_known"] is False and non_win["signed"] is False
    missing = tap.verify_broker_binary(tmp_path / "absent.exe", platform="win32")
    assert missing["ok"] is False and "not found" in missing["error"]

    runner = _Runner({
        "exists": True, "status": "Valid", "message": "ok",
        "subject": "CN=Microsoft Windows", "thumbprint": "AA",
        "not_after": "2027-01-01T00:00:00Z",
        "eku_oids": ["1.3.6.1.5.5.7.3.3", tap.ELAM_EKU_HINT],
    })
    good = tap.verify_broker_binary(exe, runner=runner, platform="win32")
    assert good["ok"] is True and good["signed"] is True
    assert good["elam_candidate"] is True
    assert runner.calls and "Get-AuthenticodeSignature" in runner.calls[0][-1]

    bad_runner = _Runner({
        "exists": True, "status": "NotSigned", "message": "no signature",
        "subject": "", "thumbprint": "", "not_after": "", "eku_oids": [],
    })
    bad = tap.verify_broker_binary(exe, runner=bad_runner, platform="win32")
    assert bad["signed"] is False and bad["elam_candidate"] is False
    assert "ELAM" in bad["hint"]

    signed_no_eku = tap.verify_broker_binary(
        exe, runner=_Runner({"exists": True, "status": "Valid",
                             "eku_oids": ["1.3.6.1.5.5.7.3.3"]}),
        platform="win32")
    assert signed_no_eku["signed"] is True
    assert signed_no_eku["elam_candidate"] is False


def test_ingest_etwti_broker_rows_dedupe_and_validation(tmp_path):
    broker = tmp_path / "broker.jsonl"
    events = tmp_path / "events.jsonl"
    etwti_row = {
        "ts": "2026-12-31T01:00:00.000Z",
        "provider": "Microsoft-Windows-Threat-Intelligence",
        "event_id": 1, "event_name": "AllocVmRemote",
        "pid": 4242, "rule": "etwti-allocvm-remote", "severity": "high",
        "technique": "T1055", "field": "", "snippet": "",
        "props": {"CallingProcessId": "4242", "TargetProcessId": "888",
                  "CallingThreadId": "99"},
    }
    lines = [
        json.dumps(etwti_row),
        json.dumps(etwti_row),  # duplicate row -> content dedupe
        json.dumps({"provider": "Microsoft-Windows-Kernel-Process",
                    "event_id": 1, "rule": "kp-process-from-temp"}),
        "{not json",
        json.dumps({"provider": "etwti", "event_id": 2, "rule": "",
                    "props": {}}),
        json.dumps({"provider": "etwti", "event_id": 0,
                    "rule": "etwti-x", "props": {}}),
    ]
    broker.write_text("\n".join(lines) + "\n", encoding="utf-8")
    out = tap.ingest_etwti(broker, events, host="WS1")
    assert out["ok"] is True
    assert out["accepted"] == 2 and out["written"] == 1
    assert out["already_present"] == 1
    assert out["rejected"] == 3 and out["unparsable"] == 1
    rows = [json.loads(line) for line in
            events.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(rows) == 1
    event = rows[0]
    assert event["kind"] == "alert" and event["source"] == "tap"
    assert event["alert_id"] == "tap:etwti-allocvm-remote"
    assert "calling=4242" in event["description"]
    assert "target=888" in event["description"]
    assert "thread=99" in event["description"]
    assert event["pid"] == 4242

    again = tap.ingest_etwti(broker, events, host="WS1")
    assert again["written"] == 0 and again["already_present"] == 2
    capped = tap.ingest_etwti(broker, tmp_path / "events2.jsonl",
                              host="WS1", max_rows=1)
    assert capped["truncated"] is True and capped["accepted"] == 1


def test_tap_etwti_cli_verify_broker_and_ingest(tmp_path, capsys):
    broker = tmp_path / "broker.jsonl"
    _write_jsonl(broker, [{
        "provider": "etwti", "event_id": 13, "rule": "etwti-readvm-remote",
        "severity": "high", "technique": "T1003.001", "props": {
            "CallingProcessId": "7", "TargetProcessId": "8"}}])
    events = tmp_path / "events.jsonl"
    rc = cli.main(["tap", "etwti", "--ingest", str(broker),
                   "--events", str(events), "--max-rows", "10"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ingest"]["written"] == 1
    rc = cli.main(["tap", "etwti", "--ingest", str(broker)])
    assert rc == 2
    capsys.readouterr()
    missing = tmp_path / "nope.exe"
    rc = cli.main(["tap", "etwti", "--verify-broker", str(missing)])
    assert rc == 1
    capsys.readouterr()
    exe = tmp_path / "broker.exe"
    exe.write_bytes(b"MZ")
    rc = cli.main(["tap", "etwti", "--verify-broker", str(exe)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["broker"]["ok"] is True


# ---------------------------------------------------------------------------
# adversary validation harness
# ---------------------------------------------------------------------------

class _FakeStageRunner:
    def __init__(self, payload=None, rc=0):
        self.payload = payload
        self.rc = rc
        self.calls = []

    def __call__(self, argv, timeout=120):
        self.calls.append([str(a) for a in argv])
        return {"rc": self.rc,
                "stdout": json.dumps(self.payload or {}), "stderr": ""}


def test_adversary_plan_stage_clean_and_validation():
    plan = adversary.plan("rt1", ["process_from_temp", "registry_run_key"])
    assert plan["ok"] is True
    assert plan["techniques"] == ["process_from_temp", "registry_run_key"]
    assert "PlasmaAdversary-rt1" in plan["stage_script"]
    assert "registry_run_key" in plan["stage_script"]
    assert "process_from_temp" in plan["stage_script"]
    assert "PlasmaAdversary-rt1" in plan["clean_script"]
    with pytest.raises(ValueError):
        adversary.plan("bad id!", None)
    with pytest.raises(ValueError):
        adversary.plan("rt1", ["nope"])
    dry = adversary.stage("rt1", ["process_from_temp"])
    assert dry["ok"] is True and dry["mode"] == "dry-run"
    non_win = adversary.stage("rt1", ["process_from_temp"], apply=True,
                              platform="linux")
    assert non_win["ok"] is False
    runner = _FakeStageRunner({"staged": [{"technique": "process_from_temp",
                                           "artifact": "x"}],
                               "skipped": []})
    staged = adversary.stage("rt1", ["process_from_temp"], apply=True,
                             runner=runner, platform="win32")
    assert staged["ok"] is True and staged["mode"] == "staged"
    assert staged["staged"][0]["technique"] == "process_from_temp"
    assert "AddStaged" in runner.calls[0][-1]
    cleaned = adversary.clean("rt1", apply=True, runner=_FakeStageRunner(
        {"ok": True}), platform="win32")
    assert cleaned["ok"] is True and cleaned["mode"] == "cleaned"
    assert adversary.clean("rt1")["mode"] == "dry-run"


def test_adversary_score_detection_misses_and_baseline_fp():
    matches = [
        {"rule": "kp-process-from-temp", "severity": "medium"},
        {"rule": "kf-create-public", "severity": "medium"},
        {"rule": "kf-create-startup", "severity": "high"},
        {"rule": "something-else", "severity": "low"},
    ]
    result = adversary.score(
        matches, baseline_rows=[],
        techniques=["process_from_temp", "file_create_startup",
                    "network_port_4444"])
    assert result["total"] == 3 and result["detected"] == 2
    assert result["ok"] is False
    by = {row["technique"]: row for row in result["results"]}
    assert by["process_from_temp"]["detected"] is True
    assert by["network_port_4444"]["detected"] is False
    assert result["baseline"]["clean"] is True
    assert result["unexpected_rules"] == [
        {"rule": "kf-create-public", "count": 1},
        {"rule": "something-else", "count": 1},
    ]
    fp = adversary.score(
        matches, baseline_rows=[{"rule": "kf-create-public",
                                 "severity": "medium"}],
        techniques=["process_from_temp"])
    assert fp["baseline"]["clean"] is False
    assert fp["baseline"]["total"] == 1
    assert fp["ok"] is False
    assert fp["baseline"]["rules"][0]["rule"] == "kf-create-public"


def test_adversary_cli_dry_score_and_clean(tmp_path, capsys):
    rc = cli.main(["eval", "adversary", "--run-id", "cli1",
                   "--techniques", "process_from_temp"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["mode"] == "dry-run" and out["run_id"] == "cli1"
    matches = tmp_path / "m.jsonl"
    _write_jsonl(matches, [{"rule": "kp-process-from-temp"}])
    baseline = tmp_path / "b.jsonl"
    baseline.write_text("", encoding="utf-8")
    rc = cli.main(["eval", "adversary", "--score", "--matches", str(matches),
                   "--baseline", str(baseline),
                   "--techniques", "process_from_temp"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["detected"] == 1
    rc = cli.main(["eval", "adversary", "--clean", "--run-id", "cli1"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["mode"] == "dry-run" and "clean_script" in out


# ---------------------------------------------------------------------------
# bounded soak test
# ---------------------------------------------------------------------------

def test_soak_small_bounded_and_deterministic(tmp_path):
    result = soak.run(count=800, rounds=2, seed=7)
    assert result["ok"] is True and result["bounded"] is True
    assert result["events"] == 800 and result["rounds"] == 2
    assert result["max_loaded_rows"] <= result["load_cap"] == 5000
    assert result["max_window_rows"] <= 5000
    assert len(result["round_results"]) == 2
    assert result["peak_memory_mb"] > 0
    assert result["workdir"] is None

    keep = tmp_path / "keep"
    kept = soak.run(count=300, rounds=1, seed=7, keep_dir=keep)
    assert kept["workdir"] == str(keep)
    assert (keep / "data" / "events.jsonl").exists()
    first = (keep / "data" / "events.jsonl").read_text().splitlines()[0]
    keep2 = tmp_path / "keep2"
    soak.run(count=300, rounds=1, seed=7, keep_dir=keep2)
    second = (keep2 / "data" / "events.jsonl").read_text().splitlines()[0]
    assert json.loads(first)["kind"] == json.loads(second)["kind"]


def test_soak_cli_and_large_store_tail_cap(tmp_path, capsys):
    rc = cli.main(["eval", "soak", "--events", "500", "--rounds", "1"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["events"] == 500
    # A store larger than the cap still reads only the bounded tail.
    big = soak.run(count=6500, rounds=1, seed=11)
    assert big["ok"] is True
    assert big["store_bytes"] > 1_000_000
    assert big["max_loaded_rows"] == 5000
    assert big["max_window_rows"] <= 5000
