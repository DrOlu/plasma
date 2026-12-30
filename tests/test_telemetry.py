"""Telemetry depth tests: kernel ETW providers, normalization, ETW-TI readiness."""

import json
from pathlib import Path

from models import PlasmaEvent

from plasma import cli, tap

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "sensors" / "plasma-tap-rules.json"


def _row(provider, event_id, rule, **props):
    return {
        "ts": "2026-12-30T10:00:00.000Z",
        "provider": provider,
        "event_id": event_id,
        "event_name": "Event",
        "pid": 4,
        "rule": rule,
        "severity": "medium",
        "technique": "T1204.002",
        "field": "ImageName",
        "snippet": "x",
        "props": props,
    }


# ---------------------------------------------------------------------------
# provider catalog + rules
# ---------------------------------------------------------------------------

def test_kernel_and_etwti_aliases_registered():
    for alias in ("kernel-process", "kernel-network", "kernel-registry",
                  "kernel-file", "etwti"):
        assert alias in tap.TAP_PROVIDER_ALIASES
    assert tap.TAP_PROVIDER_ALIASES["kernel-process"] == (
        "Microsoft-Windows-Kernel-Process")
    assert tap.TAP_PROVIDER_ALIASES["etwti"] == (
        "Microsoft-Windows-Threat-Intelligence")


def test_expand_providers_groups_and_dedupe():
    providers, unknown = tap.expand_providers("gap,kernel,kernel-process,wmi")
    assert unknown == []
    assert providers[:3] == ["powershell", "wmi", "dns"]
    assert set(tap.TAP_PROVIDER_GROUPS["kernel"]) <= set(providers)
    assert "kernel-network" not in tap.TAP_PROVIDER_GROUPS["kernel"]
    assert providers.count("kernel-process") == 1
    assert providers.count("wmi") == 1
    providers, unknown = tap.expand_providers(["etwti", "bogus"])
    assert providers == ["etwti"] and unknown == ["bogus"]
    assert tap.expand_providers(" , ") == ([], [])


def test_rules_cover_kernel_and_etwti_with_exact_field():
    rules = tap.load_rules(RULES)
    by_name = {r["name"]: r for r in rules}
    for name in ("kp-process-from-temp", "kp-image-load-public",
                 "kf-create-startup", "kr-run-key-create", "kr-ifeo-create",
                 "kr-service-imagepath", "kn-connect-metadata",
                 "etwti-allocvm-remote", "etwti-queueuserapc-remote",
                 "etwti-driver-load"):
        assert name in by_name, name
    # Live calibration (1.37.1/1.37.2): noisy / dormant rules are not shipped.
    for name in ("kp-image-load-temp", "kr-service-create",
                 "kr-run-key-delete", "kr-run-key", "kr-ifeo", "kr-winlogon"):
        assert name not in by_name, name
    assert by_name["kr-service-imagepath"]["field"] == "=ValueName"
    assert by_name["kr-run-key-create"]["field"] == "RelativeName"
    assert by_name["kr-service-imagepath"]["event_id"] == 5
    assert "kernel-network" not in tap.TAP_PROVIDER_GROUPS["kernel"]
    assert by_name["kn-connect-port-4444"]["field"] == "=dport"
    assert by_name["etwti-allocvm-remote"]["provider"] == "etwti"
    assert by_name["etwti-allocvm-remote"]["substr"] == ""
    # every rule provider is a known alias
    assert {r["provider"] for r in rules} <= set(tap.TAP_PROVIDER_ALIASES)


def test_load_rules_accepts_powershell_utf8_bom(tmp_path):
    # PowerShell 5 Set-Content -Encoding UTF8 writes a BOM; round-trip must work.
    import json as _json
    path = tmp_path / "rules.json"
    path.write_text(_json.dumps({"rules": [{
        "name": "bom-rule", "provider": "kernel-process", "event_id": 1,
        "field": "ImageName", "substr": "\\Temp\\", "severity": "high",
        "technique": "T1055"}]}), encoding="utf-8-sig")
    rules = tap.load_rules(path)
    assert rules[0]["name"] == "bom-rule"


def test_pipe_format_preserves_exact_field(tmp_path):
    rules = tap.load_rules(RULES)
    out = tmp_path / "rules.txt"
    tap.build_rules_txt(rules, out)
    text = out.read_text()
    assert "kr-service-imagepath|kernel-registry|5|=ValueName|ImagePath|" in text
    assert "kn-connect-port-4444|kernel-network|12|=dport|4444|" in text


# ---------------------------------------------------------------------------
# normalization: kernel events
# ---------------------------------------------------------------------------

def test_kernel_process_start_normalizes_to_process_event():
    row = _row("Microsoft-Windows-Kernel-Process", 1, "kp-process-from-temp",
               ProcessID="4242", ParentProcessID="1000",
               ImageName=r"\Device\HarddiskVolume3\Temp\dropper.exe",
               CreateTime="...")
    event = tap.normalize_match(row, host="WS1")
    PlasmaEvent(**event)
    assert event["kind"] == "process"
    assert event["action"] == "observed"
    assert event["pid"] == 4242 and event["ppid"] == 1000
    assert event["process"] == "dropper.exe"
    assert event["image"].endswith(r"\Temp\dropper.exe")
    assert event["alert_id"] == "tap:kp-process-from-temp"
    assert event["source"] == "tap"


def test_kernel_image_load_normalizes_to_image_load():
    row = _row("Microsoft-Windows-Kernel-Process", 5, "kp-image-load-temp",
               ProcessID="777", ImageName=r"C:\Users\Public\mid.dll")
    event = tap.normalize_match(row, host="WS1")
    PlasmaEvent(**event)
    assert event["kind"] == "image_load"
    assert event["pid"] == 777
    assert event["process"] == "mid.dll"


def test_kernel_network_normalizes_addresses_and_port():
    row = _row("Microsoft-Windows-Kernel-Network", 12, "kn-connect-metadata",
               PID="5150", daddr="169.254.169.254", saddr="10.0.0.5",
               dport="80", sport="51000")
    event = tap.normalize_match(row, host="WS1")
    PlasmaEvent(**event)
    assert event["kind"] == "network"
    assert event["pid"] == 5150
    assert event["dest_ip"] == "169.254.169.254"
    assert event["dest_port"] == 80
    assert event["action"] == "observed"


def test_kernel_network_drops_invalid_address_and_port():
    row = _row("Microsoft-Windows-Kernel-Network", 12, "kn-connect-port-4444",
               PID="5150", daddr="not an ip!", dport="99999")
    event = tap.normalize_match(row, host="WS1")
    PlasmaEvent(**event)
    assert "dest_ip" not in event and "dest_port" not in event


def test_kernel_registry_builds_registry_path():
    row = _row("Microsoft-Windows-Kernel-Registry", 5, "kr-run-key",
               KeyName=r"\Registry\Machine\Software\Microsoft\Windows\CurrentVersion\Run",
               ValueName="Updater")
    event = tap.normalize_match(row, host="WS1")
    PlasmaEvent(**event)
    assert event["kind"] == "registry"
    assert event["registry_path"].endswith(r"CurrentVersion\Run\Updater")
    row2 = _row("Microsoft-Windows-Kernel-Registry", 5, "kr-run-key",
                KeyName=r"\Registry\Machine\Software\X")
    event2 = tap.normalize_match(row2, host="WS1")
    assert event2["registry_path"].endswith(r"\Software\X")
    PlasmaEvent(**event2)


def test_kernel_file_normalizes_file_path():
    row = _row("Microsoft-Windows-Kernel-File", 12, "kf-create-startup",
               FileName=r"\Device\HarddiskVolume3\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk")
    event = tap.normalize_match(row, host="WS1")
    PlasmaEvent(**event)
    assert event["kind"] == "file"
    assert event["file_path"].endswith("x.lnk")


def test_etwti_match_is_alert_with_calling_and_target_ids():
    row = _row("Microsoft-Windows-Threat-Intelligence", 1,
               "etwti-allocvm-remote",
               CallingProcessId="900", TargetProcessId="1234",
               CallingThreadId="901")
    row["severity"] = "high"
    row["technique"] = "T1055"
    event = tap.normalize_match(row, host="WS1")
    PlasmaEvent(**event)
    assert event["kind"] == "alert"
    assert event["action"] == "logged"
    assert event["pid"] == 900
    assert event["severity"] == "high"
    assert event["technique"] == "T1055"
    assert "calling=900" in event["description"]
    assert "target=1234" in event["description"]
    assert "thread=901" in event["description"]


def test_non_kernel_row_stays_alert_and_ignores_kernel_fallbacks():
    row = _row("Microsoft-Windows-PowerShell", 4104, "ps-base64-decode",
               ScriptBlockText="[Convert]::FromBase64String('x')")
    event = tap.normalize_match(row, host="WS1")
    PlasmaEvent(**event)
    assert event["kind"] == "alert"
    assert event["action"] == "logged"
    assert event["pid"] == 4
    assert "ppid" not in event and "image" not in event


def test_malformed_event_id_and_props_are_defensive():
    row = {"ts": "2026-12-30T10:00:00Z", "provider": "kernel-process",
           "event_id": "not-a-number", "rule": "x", "severity": "high",
           "technique": "T1055", "pid": "bad", "props": ["not", "a", "dict"]}
    event = tap.normalize_match(row, host="WS1")
    PlasmaEvent(**event)
    # bad event id clamps to 1; kernel-process id 1 is a process start
    assert event["kind"] == "process"
    assert event["event_id"] == 1


def test_collect_kernel_matches_roundtrip(tmp_path):
    row = _row("Microsoft-Windows-Kernel-Process", 1, "kp-process-from-temp",
               ProcessID="4242", ParentProcessID="1000",
               ImageName=r"\Device\HarddiskVolume3\Temp\dropper.exe")
    matches = tmp_path / "matches.jsonl"
    matches.write_text(json.dumps(row) + "\n", encoding="utf-8")
    events = tmp_path / "events.jsonl"
    first = tap.collect(matches, events, host="WS1")
    assert first["written"] == 1
    second = tap.collect(matches, events, host="WS1")
    assert second["written"] == 0 and second["already_present"] == 1
    stored = json.loads(events.read_text().splitlines()[0])
    assert stored["kind"] == "process" and stored["process"] == "dropper.exe"


# ---------------------------------------------------------------------------
# ETW-TI readiness
# ---------------------------------------------------------------------------

def test_etwti_status_non_windows_is_honest():
    status = tap.etwti_status(platform="darwin")
    assert status["ok"] is True
    assert status["supported"] is False
    assert status["eligible"] is False
    assert status["provider_present"] is False
    assert "not Windows" in status["detail"]


def _runner(rc, stdout):
    def run(cmd, timeout=15):
        return {"rc": rc, "stdout": stdout, "stderr": ""}
    return run


def test_etwti_status_eligible_for_antimalware_ppl():
    status = tap.etwti_status(
        platform="win32",
        runner=_runner(0, "Microsoft-Windows-Threat-Intelligence  {f4e1897c}"),
        protection_fn=lambda: 0x31,
        admin_fn=lambda: True)
    assert status["provider_present"] is True
    assert status["admin"] is True
    assert status["protection_level"] == 0x31
    assert status["protection"] == "antimalware-light"
    assert status["eligible"] is True
    assert "antimalware PPL" in status["detail"]


def test_etwti_status_ineligible_when_unprotected():
    status = tap.etwti_status(
        platform="win32",
        runner=_runner(0, "Microsoft-Windows-Threat-Intelligence"),
        protection_fn=lambda: 0,
        admin_fn=lambda: True)
    assert status["provider_present"] is True
    assert status["protection"] == "none"
    assert status["eligible"] is False
    assert "not protected" in status["detail"]


def test_etwti_status_ineligible_for_non_antimalware_signer():
    status = tap.etwti_status(
        platform="win32",
        runner=_runner(0, "Microsoft-Windows-Threat-Intelligence"),
        protection_fn=lambda: 0x61,   # winTcb-light
        admin_fn=lambda: True)
    assert status["protection"] == "winTcb-light"
    assert status["eligible"] is False
    assert "not antimalware" in status["detail"]


def test_etwti_status_missing_provider_and_unknown_level():
    status = tap.etwti_status(
        platform="win32", runner=_runner(1, ""),
        protection_fn=lambda: None, admin_fn=lambda: False)
    assert status["provider_present"] is False
    assert status["eligible"] is False
    assert "not registered" in status["detail"]
    status2 = tap.etwti_status(
        platform="win32",
        runner=_runner(0, "Microsoft-Windows-Threat-Intelligence"),
        protection_fn=lambda: None, admin_fn=lambda: True)
    assert status2["protection"] == "unknown"
    assert "protection level" in status2["detail"]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def test_cli_tap_etwti_and_list(capsys):
    assert cli.main(["tap", "etwti"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["status"]["provider"] == "Microsoft-Windows-Threat-Intelligence"

    assert cli.main(["tap", "list"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert "kernel" in listed["provider_groups"]
    assert "kernel-process" in listed["providers"]
    assert "etwti" in listed


def test_cli_tap_run_rejects_unknown_provider(capsys):
    rc = cli.main(["tap", "run", "--providers", "bogus", "--for", "1s"])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert "unknown providers" in out["error"]
    assert "kernel" in out["groups"]


def test_cli_tap_etwti_probe_without_binary(capsys, tmp_path):
    rc = cli.main(["tap", "etwti", "--probe",
                   "--tap-exe", str(tmp_path / "missing.exe")])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["probe"]["ok"] is False
