"""Tamper-protection tests: state-root ACL/mode hardening, binary baseline,
signature status, rollback, state audit and posture."""

import json
import os
import stat
import sys

import pytest

from plasma import lifecycle, posture, selfprotect, stateaudit


class _FakeWinRunner:
    def __init__(self, root, protected=False, bad=None, signature="NotSigned"):
        self.root = str(root)
        self.protected = protected
        self.bad = list(bad or ["BUILTIN\\Users"])
        self.signature = signature
        self.calls = []

    def __call__(self, argv, timeout=60):
        script = argv[-1]
        self.calls.append(script)
        if "Get-AuthenticodeSignature" in script:
            payload = {
                "exists": True, "status": self.signature,
                "message": "A certificate chain could not be built",
                "subject": "CN=Test Publisher",
                "thumbprint": "ABC", "not_after": "2027-01-01T00:00:00Z",
            }
            return {"rc": 0, "stdout": json.dumps(payload), "stderr": ""}
        if "non_admin_write" in script:
            payload = {
                "exists": True, "protected": self.protected,
                "owner": "BUILTIN\\Administrators", "sddl": "D:old",
                "non_admin_write": self.bad,
            }
            return {"rc": 0, "stdout": json.dumps(payload), "stderr": ""}
        if "Select-Object -First" in script and "sddl=[string]$acl.Sddl" in script:
            return {"rc": 0, "stdout": json.dumps(
                [{"path": self.root, "sddl": "D:old"}]), "stderr": ""}
        if "SetAccessRuleProtection($true, $false)" in script:
            self.protected = True
            self.bad = []
            return {"rc": 0, "stdout": "ok", "stderr": ""}
        if "SetSecurityDescriptorSddlForm" in script:
            self.protected = False
            self.bad = ["BUILTIN\\Users"]
            return {"rc": 0, "stdout": "ok", "stderr": ""}
        return {"rc": 1, "stdout": "", "stderr": f"unexpected script: {script[:80]}"}


def test_windows_acl_harden_signature_and_undo(tmp_path):
    runner = _FakeWinRunner(tmp_path)
    binary = tmp_path / "plasma.exe"
    binary.write_bytes(b"MZ-test-binary")
    before = selfprotect.status(tmp_path, binary=binary, runner=runner,
                                platform="win32")
    assert before["hardened"] is False and before["ok"] is False
    assert before["acl"]["non_admin_write"] == ["BUILTIN\\Users"]
    assert any("non-admin write" in issue for issue in before["issues"])

    dry = selfprotect.apply(tmp_path, binary=binary, runner=runner,
                            platform="win32", reason="test")
    assert dry["ok"] is True and dry["mode"] == "dry-run"
    assert runner.protected is False

    applied = selfprotect.apply(tmp_path, apply=True, binary=binary,
                                runner=runner, platform="win32",
                                reason="harden")
    assert applied["ok"] is True and applied["hardened"] is True
    assert applied["backup_items"] == 1
    state = selfprotect._load_state(tmp_path)
    assert state["hardened"] is True
    assert state["acl_backup"] == [{"path": str(tmp_path), "sddl": "D:old"}]
    assert state["binary"]["sha256"] == selfprotect._sha256_file(binary)
    assert state["binary"]["signed"] is False

    after = selfprotect.status(tmp_path, binary=binary, runner=runner,
                               platform="win32")
    assert after["hardened"] is True
    assert after["baseline"]["intact"] is True
    assert after["binary"]["signature_known"] is True
    assert after["binary"]["signed"] is False
    assert any("Authenticode" in issue for issue in after["issues"])
    # tampered binary detected against baseline
    binary.write_bytes(b"MZ-modified")
    tampered = selfprotect.status(tmp_path, binary=binary, runner=runner,
                                  platform="win32")
    assert tampered["baseline"]["intact"] is False
    assert tampered["ok"] is False
    assert any("differs from the recorded baseline" in issue
               for issue in tampered["issues"])

    # valid signature clears the signature issue
    runner.signature = "Valid"
    signed = selfprotect.status(tmp_path, binary=binary, runner=runner,
                                platform="win32", include_binary=True)
    assert signed["binary"]["signed"] is True
    assert not any("Authenticode" in issue for issue in signed["issues"])

    undo_dry = selfprotect.undo(tmp_path, runner=runner, platform="win32")
    assert undo_dry["ok"] is True and undo_dry["mode"] == "dry-run"
    assert runner.protected is True
    undone = selfprotect.undo(tmp_path, apply=True, runner=runner,
                              platform="win32", reason="rollback")
    assert undone["ok"] is True and undone["mode"] == "restored"
    assert undone["hardened"] is False
    assert runner.protected is False and runner.bad == ["BUILTIN\\Users"]
    final = selfprotect.status(tmp_path, binary=binary, runner=runner,
                               platform="win32")
    assert final["hardened"] is False
    actions = [row["action"] for row in selfprotect.journal(tmp_path)]
    assert actions == ["apply", "undo"]


def test_windows_apply_verification_failure_rolls_back(tmp_path):
    class NeverProtects(_FakeWinRunner):
        def __call__(self, argv, timeout=60):
            script = argv[-1]
            self.calls.append(script)
            if "Get-AuthenticodeSignature" in script:
                return {"rc": 0, "stdout": json.dumps(
                    {"exists": True, "status": "NotSigned"}), "stderr": ""}
            if "non_admin_write" in script:
                return {"rc": 0, "stdout": json.dumps({
                    "exists": True, "protected": self.protected,
                    "owner": "BUILTIN\\Administrators", "sddl": "D:old",
                    "non_admin_write": self.bad}), "stderr": ""}
            if "Select-Object -First" in script:
                return {"rc": 0, "stdout": json.dumps(
                    [{"path": str(tmp_path), "sddl": "D:old"}]), "stderr": ""}
            return {"rc": 0, "stdout": "ok", "stderr": ""}

    runner = NeverProtects(tmp_path)
    binary = tmp_path / "plasma.exe"
    binary.write_bytes(b"x")
    out = selfprotect.apply(tmp_path, apply=True, binary=binary,
                            runner=runner, platform="win32")
    assert out["ok"] is False
    assert "verification failed" in out["error"]
    assert any("SetSecurityDescriptorSddlForm" in call
               for call in runner.calls)
    assert selfprotect._load_state(tmp_path)["hardened"] is False
    assert selfprotect.journal(tmp_path)[-1]["ok"] is False


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode hardening test")
def test_posix_mode_harden_restore_and_binary_baseline(tmp_path):
    root = tmp_path / "state"
    root.mkdir()
    data = root / "events.jsonl"
    data.write_text("{}\n", encoding="utf-8")
    os.chmod(root, 0o755)
    os.chmod(data, 0o644)
    binary = tmp_path / "plasma"
    binary.write_bytes(b"#!/bin/sh\n")

    before = selfprotect.status(root, binary=binary, platform="linux")
    assert before["hardened"] is False and before["ok"] is False
    assert before["acl"]["mode"] == "0o755"

    dry = selfprotect.apply(root, binary=binary, platform="linux")
    assert dry["ok"] is True and dry["mode"] == "dry-run"
    assert stat.S_IMODE(root.stat().st_mode) == 0o755

    applied = selfprotect.apply(root, apply=True, binary=binary,
                                platform="linux", reason="harden")
    assert applied["ok"] is True and applied["hardened"] is True
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    assert stat.S_IMODE(data.stat().st_mode) == 0o600
    after = selfprotect.status(root, binary=binary, platform="linux")
    assert after["hardened"] is True and after["baseline"]["intact"] is True

    # tampering permissions is detected and rollback restores originals
    os.chmod(root, 0o777)
    assert selfprotect.status(root, binary=binary, platform="linux")[
        "hardened"] is False
    assert selfprotect.undo(root, apply=True, platform="linux")["ok"] is True
    assert stat.S_IMODE(root.stat().st_mode) == 0o755
    assert stat.S_IMODE(data.stat().st_mode) == 0o644
    assert selfprotect.status(root, binary=binary, platform="linux")[
        "hardened"] is False
    assert selfprotect.journal(root)[-1]["action"] == "undo"


def test_selfprotect_lifecycle_audit_and_posture(tmp_path, monkeypatch):
    assert lifecycle.selfprotect_state(None) == "unhardened"
    assert lifecycle.selfprotect_state({"hardened": True}) == "hardened"
    assert lifecycle.selfprotect_state({"error": "x"}) == "failed"
    assert lifecycle.selfprotect_state({}, hardened=True) == "hardened"
    names = [m["name"] for m in stateaudit.machines()]
    assert "self_protect" in names
    audit = stateaudit.audit(tmp_path)
    assert audit["observations"]["self_protect"] == "unhardened"
    (tmp_path / "selfprotect-state.json").write_text(
        json.dumps({"schema": 1, "hardened": True, "acl_backup": []}),
        encoding="utf-8")
    audit = stateaudit.audit(tmp_path)
    assert audit["observations"]["self_protect"] == "hardened"
    assert audit["ok"] is True
    (tmp_path / "selfprotect-state.json").write_text("{bad", encoding="utf-8")
    audit = stateaudit.audit(tmp_path)
    assert audit["ok"] is False
    assert any("selfprotect-state.json" in issue for issue in audit["issues"])
    (tmp_path / "selfprotect-state.json").unlink()

    if sys.platform != "win32":
        os.chmod(tmp_path, 0o755)
    result = posture.assess(tmp_path, skip_host=True)
    controls = {c["control"]: c for c in result["controls"]}
    assert controls["tamper_protection"]["state"] in (
        "soft", "hardened", "unknown")
    if sys.platform != "win32":
        assert controls["tamper_protection"]["state"] == "soft"
        assert any("selfprotect apply" in rec
                   for rec in result["recommendations"])
        assert selfprotect.apply(tmp_path, apply=True)["ok"] is True
        result = posture.assess(tmp_path, skip_host=True)
        controls = {c["control"]: c for c in result["controls"]}
        assert controls["tamper_protection"]["state"] == "hardened"
