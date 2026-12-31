"""Tamper protection for Plasma's own state root and binary.

Two layers, both local and reversible:

* **State-root ACLs** — on Windows the root (and its bounded contents) are
  restricted to SYSTEM and BUILTIN\\Administrators with inheritance disabled;
  on POSIX the root is made owner-only (no group/other write). The previous
  ACL SDDL / file modes are saved so ``undo --apply`` restores them.
* **Binary integrity / signature** — the current executable's SHA-256 is
  recorded as a baseline on apply and compared on status; on Windows its
  Authenticode status is read (``Get-AuthenticodeSignature``) so an unsigned
  or invalidly signed binary is visible. Plasma cannot sign itself with an
  ELAM/EV certificate; the status reports that honestly.

All mutations are dry-run by default, journaled to
``selfprotect-journal.jsonl``, and reversible. Nothing is written outside
the Plasma root.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

from . import agentstate

SCHEMA = 1
STATE_FILE = "selfprotect-state.json"
JOURNAL_FILE = "selfprotect-journal.jsonl"
MAX_ITEMS = 2000


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def state_path(root) -> Path:
    return Path(root) / STATE_FILE


def journal_path(root) -> Path:
    return Path(root) / JOURNAL_FILE


def _load_state(root) -> dict:
    data = agentstate.read_json(state_path(root), {}) or {}
    return data if isinstance(data, dict) else {}


def _save_state(root, data: dict) -> None:
    data = dict(data)
    data["schema"] = SCHEMA
    agentstate.write_json(state_path(root), data)


def _append_journal(root, entry: dict) -> None:
    path = journal_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = dict(entry)
    entry.setdefault("ts", _now())
    with agentstate.lock(Path(str(path) + ".lock"), stale=30):
        agentstate.ensure_trailing_newline(path)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")


def journal(root) -> list[dict]:
    path = journal_path(root)
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _default_runner(argv, timeout: int = 60) -> dict:
    try:
        proc = subprocess.run(
            [str(part) for part in argv], capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout, check=False)
        return {"rc": proc.returncode, "stdout": proc.stdout or "",
                "stderr": proc.stderr or ""}
    except subprocess.TimeoutExpired:
        return {"rc": 124, "stdout": "", "stderr": "command timed out"}
    except OSError as exc:
        return {"rc": 127, "stdout": "", "stderr": str(exc)}


def _powershell_argv(script: str) -> list[str]:
    import shutil
    exe = shutil.which("powershell.exe") or shutil.which("pwsh") or "powershell.exe"
    return [exe, "-NoProfile", "-NonInteractive", "-Command", script]


def _ps_quote(value) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _parse_json(stdout: str):
    text = str(stdout or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        for line in reversed(text.splitlines()):
            line = line.strip()
            if not line:
                continue
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    return None


def _rc(result) -> int:
    if not isinstance(result, dict):
        return 1
    try:
        return int(result.get("rc") if result.get("rc") is not None else 1)
    except (TypeError, ValueError):
        return 1


def _detail(result, limit: int = 240) -> str:
    if not isinstance(result, dict):
        return "no result"
    return str(result.get("stderr") or result.get("error") or
               result.get("stdout") or "").strip()[:limit]


# ---------------------------------------------------------------------------
# PowerShell scripts
# ---------------------------------------------------------------------------

def acl_check_script(root) -> str:
    return (
        "$ErrorActionPreference='Stop'; "
        f"$root = {_ps_quote(root)}; "
        "if (-not (Test-Path -LiteralPath $root)) { "
        "'{\"exists\":false}'; exit 0 }; "
        "$acl = Get-Acl -LiteralPath $root; "
        "$bad = @(); "
        "foreach ($r in @($acl.Access)) { "
        "if ($r.AccessControlType -ne 'Allow') { continue }; "
        "$rights = [string]$r.FileSystemRights; "
        "if ($rights -notmatch 'Write|Modify|FullControl|AppendData|ChangePermissions|TakeOwnership') { continue }; "
        "$id = $r.IdentityReference.Value; "
        "try { $id = $r.IdentityReference.Translate([System.Security.Principal.NTAccount]).Value } catch {}; "
        "if ($id -match '^(NT AUTHORITY\\\\SYSTEM|BUILTIN\\\\Administrators|NT SERVICE\\\\TrustedInstaller|CREATOR OWNER|S-1-5-18|S-1-5-32-544)$') { continue }; "
        "$bad += $id }; "
        "@{exists=$true; protected=[bool]$acl.AreAccessRulesProtected; "
        "owner=[string]$acl.Owner; sddl=[string]$acl.Sddl; "
        "non_admin_write=@($bad | Sort-Object -Unique)} | ConvertTo-Json -Compress -Depth 4"
    )


def signature_script(binary) -> str:
    return (
        "$ErrorActionPreference='Stop'; "
        f"$p = {_ps_quote(binary)}; "
        "if (-not (Test-Path -LiteralPath $p)) { '{\"exists\":false}'; exit 0 }; "
        "$s = Get-AuthenticodeSignature -LiteralPath $p; "
        "@{exists=$true; status=[string]$s.Status; "
        "message=[string]$s.StatusMessage; "
        "subject=if ($s.SignerCertificate) { [string]$s.SignerCertificate.Subject } else { '' }; "
        "thumbprint=if ($s.SignerCertificate) { [string]$s.SignerCertificate.Thumbprint } else { '' }; "
        "not_after=if ($s.SignerCertificate) { $s.SignerCertificate.NotAfter.ToString('o') } else { '' }} "
        "| ConvertTo-Json -Compress -Depth 3"
    )


def acl_capture_script(root) -> str:
    return (
        "$ErrorActionPreference='Stop'; "
        f"$root = {_ps_quote(root)}; "
        f"$items = @(Get-Item -LiteralPath $root -Force) + "
        f"@(Get-ChildItem -LiteralPath $root -Recurse -Force -ErrorAction Stop | "
        f"Select-Object -First {MAX_ITEMS}); "
        "$out = @(); foreach ($it in $items) { "
        "$acl = Get-Acl -LiteralPath $it.FullName; "
        "$out += @{path=[string]$it.FullName; sddl=[string]$acl.Sddl} }; "
        "ConvertTo-Json -InputObject @($out) -Compress -Depth 4"
    )


def acl_apply_script(root) -> str:
    return (
        "$ErrorActionPreference='Stop'; "
        f"$root = {_ps_quote(root)}; "
        "$items = @(Get-Item -LiteralPath $root -Force) + "
        "@(Get-ChildItem -LiteralPath $root -Recurse -Force -ErrorAction Stop); "
        "foreach ($it in $items) { "
        "$isDir = [bool]$it.PSIsContainer; "
        "if ($isDir) { $acl = New-Object System.Security.AccessControl.DirectorySecurity } "
        "else { $acl = New-Object System.Security.AccessControl.FileSecurity }; "
        "$acl.SetAccessRuleProtection($true, $false); "
        "if ($isDir) { $inh = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor "
        "[System.Security.AccessControl.InheritanceFlags]::ObjectInherit } "
        "else { $inh = [System.Security.AccessControl.InheritanceFlags]::None }; "
        "$prop = [System.Security.AccessControl.PropagationFlags]::None; "
        "foreach ($sid in @('S-1-5-18','S-1-5-32-544')) { "
        "$id = New-Object System.Security.Principal.SecurityIdentifier($sid); "
        "$rule = New-Object System.Security.AccessControl.FileSystemAccessRule("
        "$id, [System.Security.AccessControl.FileSystemRights]::FullControl, "
        "$inh, $prop, [System.Security.AccessControl.AccessControlType]::Allow); "
        "$acl.AddAccessRule($rule) }; "
        "Set-Acl -LiteralPath $it.FullName -AclObject $acl }; "
        "'ok'"
    )


def acl_restore_script(root) -> str:
    return (
        "$ErrorActionPreference='Stop'; "
        f"$statePath = {_ps_quote(Path(root) / STATE_FILE)}; "
        "$state = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json; "
        "$items = @($state.acl_backup); "
        "[array]::Reverse($items); "
        "foreach ($item in $items) { "
        "$p = [string]$item.path; if (-not (Test-Path -LiteralPath $p)) { continue }; "
        "$isDir = [bool](Get-Item -LiteralPath $p -Force).PSIsContainer; "
        "if ($isDir) { $acl = New-Object System.Security.AccessControl.DirectorySecurity } "
        "else { $acl = New-Object System.Security.AccessControl.FileSecurity }; "
        "$sddl = [string]$item.sddl; $dpos = $sddl.IndexOf('D:'); "
        "if ($dpos -ge 0) { $dacl = $sddl.Substring($dpos); "
        "$spos = $dacl.IndexOf('S:'); if ($spos -ge 0) { $dacl = $dacl.Substring(0, $spos) }; "
        "$acl.SetSecurityDescriptorSddlForm($dacl); try { "
        "Set-Acl -LiteralPath $p -AclObject $acl -ErrorAction Stop } "
        "catch { & icacls $p /reset | Out-Null } } }; "
        "'ok'"
    )


# ---------------------------------------------------------------------------
# binary integrity
# ---------------------------------------------------------------------------

def _sha256_file(path) -> str | None:
    p = Path(path)
    if not p.is_file():
        return None
    digest = hashlib.sha256()
    try:
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def binary_info(path, runner=None, platform=None) -> dict:
    plat = sys.platform if platform is None else platform
    p = Path(path) if path else None
    info = {
        "path": str(p) if p else None,
        "exists": bool(p and p.is_file()),
        "sha256": None,
        "size": None,
        "signature_known": False,
        "signed": False,
        "signature_status": "unknown",
        "signature_detail": "",
    }
    if not p or not p.is_file():
        info["signature_detail"] = "binary not found"
        return info
    info["sha256"] = _sha256_file(p)
    try:
        info["size"] = p.stat().st_size
    except OSError:
        info["size"] = None
    if plat != "win32":
        info["signature_detail"] = "Authenticode check applies on Windows only"
        return info
    if runner is None and sys.platform != "win32":
        info["signature_detail"] = "PowerShell unavailable on this host"
        return info
    run = runner or _default_runner
    res = run(_powershell_argv(signature_script(p)), 30)
    parsed = _parse_json(res.get("stdout") or "")
    if _rc(res) != 0 or not isinstance(parsed, dict):
        info["signature_detail"] = _detail(res)
        return info
    info["signature_known"] = True
    info["signature_status"] = str(parsed.get("status") or "unknown")
    info["signed"] = info["signature_status"].lower() == "valid"
    info["signature_detail"] = str(parsed.get("message") or "")[:240]
    info["signer_subject"] = str(parsed.get("subject") or "")
    info["signer_thumbprint"] = str(parsed.get("thumbprint") or "")
    info["signer_not_after"] = str(parsed.get("not_after") or "")
    return info


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------

def _posix_acl(root: Path) -> dict:
    if not root.exists():
        return {"exists": False, "known": True, "protected": False,
                "owner": None, "mode": None, "non_admin_write": []}
    try:
        st = root.stat()
        mode = stat.S_IMODE(st.st_mode)
        bad = []
        if mode & 0o077:
            bad.append("group/other access")
        return {
            "exists": True, "known": True,
            "protected": not bool(mode & 0o077),
            "owner": st.st_uid, "mode": oct(mode),
            "non_admin_write": bad,
        }
    except OSError as exc:
        return {"exists": False, "known": False, "protected": False,
                "owner": None, "mode": None, "non_admin_write": [],
                "error": str(exc)}


def _windows_acl(root: Path, run) -> dict:
    res = run(_powershell_argv(acl_check_script(root)), 30)
    parsed = _parse_json(res.get("stdout") or "")
    if _rc(res) != 0 or not isinstance(parsed, dict):
        return {"exists": root.exists(), "known": False, "protected": False,
                "owner": None, "sddl": None, "non_admin_write": [],
                "error": _detail(res) or "ACL check produced no JSON"}
    if parsed.get("exists") is False:
        return {"exists": False, "known": True, "protected": False,
                "owner": None, "sddl": None, "non_admin_write": []}
    bad = parsed.get("non_admin_write")
    if not isinstance(bad, list):
        bad = [bad] if bad else []
    return {
        "exists": True, "known": True,
        "protected": bool(parsed.get("protected")),
        "owner": parsed.get("owner"),
        "sddl": parsed.get("sddl"),
        "non_admin_write": [str(x) for x in bad],
    }


def status(root, binary=None, runner=None, platform=None,
           include_binary: bool = True) -> dict:
    """Read-only tamper-protection status (never mutates state)."""
    root = Path(root)
    plat = sys.platform if platform is None else platform
    run = runner or _default_runner
    if plat == "win32":
        acl = _windows_acl(root, run)
    else:
        acl = _posix_acl(root)
        acl["known"] = True
    hardened = bool(acl.get("exists") and acl.get("known")
                    and acl.get("protected")
                    and not acl.get("non_admin_write"))
    state = _load_state(root)
    binary_path = binary or state.get("binary", {}).get("path") or sys.executable
    b_info = (binary_info(binary_path, runner=runner, platform=plat)
              if include_binary else {
                  "path": str(binary_path), "exists": None, "sha256": None,
                  "signature_known": False, "signed": False,
                  "signature_status": "skipped", "signature_detail": ""})
    baseline = state.get("binary") if isinstance(state.get("binary"), dict) else {}
    baseline_sha = baseline.get("sha256")
    intact = None
    if baseline_sha and b_info.get("sha256"):
        intact = bool(baseline_sha == b_info["sha256"])
    issues = []
    if not acl.get("exists"):
        issues.append("state root does not exist")
    elif not acl.get("known"):
        issues.append("could not determine state-root ACL: "
                      + str(acl.get("error") or "")[:120])
    elif acl.get("non_admin_write"):
        issues.append("non-admin write access: "
                      + ", ".join(acl["non_admin_write"][:5]))
    elif not acl.get("protected"):
        issues.append("state-root ACL inherits permissions")
    if not hardened:
        issues.append("state root is not hardened against non-admin writes")
    if intact is False:
        issues.append("binary SHA-256 differs from the recorded baseline")
    if b_info.get("signature_known") and not b_info.get("signed"):
        issues.append("binary is not validly Authenticode-signed")
    recommendations = []
    if not hardened:
        recommendations.append("plasma selfprotect apply --apply --root "
                               "<root>   # restrict the state root to "
                               "SYSTEM/Administrators (reversible)")
    if intact is False:
        recommendations.append("verify the update source and re-record the "
                               "binary baseline with `plasma selfprotect apply`")
    if b_info.get("signature_known") and not b_info.get("signed"):
        recommendations.append("sign release binaries in CI (SIGNING_PFX_* "
                               "secrets) to enable Authenticode verification")
    return {
        "ok": bool(hardened and intact is not False),
        "platform": plat,
        "root": str(root),
        "exists": bool(acl.get("exists")),
        "hardened": hardened,
        "acl": acl,
        "binary": b_info,
        "baseline": {
            "recorded": bool(baseline_sha),
            "sha256": baseline_sha,
            "recorded_at": baseline.get("recorded_at"),
            "intact": intact,
        },
        "state": {
            "applied_at": state.get("applied_at"),
            "restored_at": state.get("restored_at"),
            "reason": state.get("reason"),
            "backup_items": len(state.get("acl_backup") or [])
            if isinstance(state.get("acl_backup"), list) else 0,
        },
        "issues": issues,
        "recommendations": recommendations,
    }


# ---------------------------------------------------------------------------
# apply / undo
# ---------------------------------------------------------------------------

def _posix_capture(root: Path) -> list[dict]:
    items = [{"path": str(root), "mode": stat.S_IMODE(root.stat().st_mode)}]
    for count, (dirpath, dirnames, filenames) in enumerate(
            os.walk(root)):
        if count > MAX_ITEMS:
            break
        for name in sorted(dirnames) + sorted(filenames):
            if len(items) >= MAX_ITEMS:
                return items
            p = Path(dirpath) / name
            try:
                items.append({"path": str(p),
                              "mode": stat.S_IMODE(p.lstat().st_mode)})
            except OSError:
                continue
    return items


def _posix_apply(root: Path) -> None:
    os.chmod(root, 0o700)
    for count, (dirpath, dirnames, filenames) in enumerate(os.walk(root)):
        if count > MAX_ITEMS:
            break
        for name in dirnames:
            try:
                os.chmod(Path(dirpath) / name, 0o700)
            except OSError:
                pass
        for name in filenames:
            p = Path(dirpath) / name
            try:
                mode = stat.S_IMODE(p.lstat().st_mode)
                os.chmod(p, 0o600 if not (mode & 0o111) else 0o700)
            except OSError:
                pass


def _posix_restore(backup: list[dict]) -> list[str]:
    errors = []
    for item in reversed(backup):
        try:
            p = Path(item["path"])
            if p.exists() or p.is_symlink():
                os.chmod(p, int(item["mode"]), follow_symlinks=False)
        except (OSError, KeyError, TypeError, ValueError) as exc:
            errors.append(f"{item.get('path')}: {exc}")
    return errors


def apply(root, apply: bool = False, reason: str = "", runner=None,
          platform=None, binary=None, timeout: int = 60) -> dict:
    """Harden the state root ACL/mode and record a binary baseline."""
    root = Path(root)
    plat = sys.platform if platform is None else platform
    run = runner or _default_runner
    basename = {"root": str(root), "platform": plat}
    if not apply:
        return {
            "ok": True, "mode": "dry-run", "would_harden": True,
            "plan": (
                "restrict state root (and bounded contents) to SYSTEM + "
                "Administrators on Windows, or owner-only (0700/0600) on "
                "POSIX; record the current binary SHA-256 as a baseline"),
            "already_hardened": bool(status(
                root, binary=binary, runner=runner, platform=plat).get(
                    "hardened")),
            **basename,
        }
    if not root.exists():
        try:
            root.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            return {"ok": False, "error": f"cannot create state root: {exc}",
                    **basename}
    before = status(root, binary=binary, runner=runner, platform=plat)
    previous = _load_state(root)
    backup: list[dict] = []
    if plat == "win32":
        res = run(_powershell_argv(acl_capture_script(root)), timeout)
        parsed = _parse_json(res.get("stdout") or "")
        if _rc(res) != 0 or not isinstance(parsed, list):
            return {"ok": False,
                    "error": "ACL capture failed: " + (_detail(res) or
                                                      "no JSON returned"),
                    **basename}
        backup = [{"path": str(row.get("path")), "sddl": str(row.get("sddl"))}
                  for row in parsed if isinstance(row, dict)]
        res = run(_powershell_argv(acl_apply_script(root)), timeout)
        if _rc(res) != 0:
            return {"ok": False,
                    "error": "ACL apply failed: " + _detail(res),
                    **basename}
    else:
        backup = _posix_capture(root)
        try:
            _posix_apply(root)
        except OSError as exc:
            return {"ok": False, "error": f"chmod failed: {exc}", **basename}
    binary_path = binary or previous.get("binary", {}).get("path") or sys.executable
    b_info = binary_info(binary_path, runner=runner, platform=plat)
    record = dict(previous)
    record.update({
        "platform": plat,
        "root": str(root),
        "hardened": None,
        "acl_backup": backup,
        "applied_at": _now(),
        "reason": str(reason or "")[:300],
        "binary": {
            "path": b_info.get("path"),
            "sha256": b_info.get("sha256"),
            "size": b_info.get("size"),
            "signed": b_info.get("signed"),
            "signature_status": b_info.get("signature_status"),
            "recorded_at": _now(),
        },
    })
    record.pop("restored_at", None)
    _save_state(root, record)
    after = status(root, binary=binary, runner=runner, platform=plat)
    if not after.get("hardened"):
        # best-effort rollback so a failed hardening never leaves a broken root
        if plat == "win32":
            run(_powershell_argv(acl_restore_script(root)), timeout)
        else:
            _posix_restore(backup)
        record.update({"hardened": False, "error": "verification failed"})
        _save_state(root, record)
        _append_journal(root, {"action": "apply", "ok": False, "reason": reason,
                               "error": "ACL verification failed after apply"})
        return {"ok": False, "error": "ACL verification failed after apply",
                "status": after, **basename}
    record["hardened"] = True
    _save_state(root, record)
    _append_journal(root, {"action": "apply", "ok": True, "reason": reason,
                           "backup_items": len(backup),
                           "hardened": True, "platform": plat})
    return {"ok": True, "mode": "applied", "hardened": True,
            "backup_items": len(backup), "reason": str(reason or ""),
            "before": {"hardened": before.get("hardened")},
            "after": {"hardened": after.get("hardened")},
            "binary": record["binary"], **basename}


def undo(root, apply: bool = False, reason: str = "", runner=None,
         platform=None, timeout: int = 60) -> dict:
    """Restore state-root ACL/mode from the saved backup."""
    root = Path(root)
    plat = sys.platform if platform is None else platform
    run = runner or _default_runner
    base = {"root": str(root), "platform": plat}
    state = _load_state(root)
    backup = state.get("acl_backup")
    if not isinstance(backup, list) or not backup:
        return {"ok": False, "error": "no ACL backup recorded to restore",
                **base}
    if not apply:
        return {"ok": True, "mode": "dry-run",
                "would_restore": len(backup), "backup_items": len(backup),
                **base}
    if plat == "win32":
        res = run(_powershell_argv(acl_restore_script(root)), timeout)
        if _rc(res) != 0:
            _append_journal(root, {"action": "undo", "ok": False,
                                   "error": _detail(res), "reason": reason})
            return {"ok": False, "error": "ACL restore failed: " +
                    _detail(res), **base}
        errors = []
    else:
        errors = _posix_restore(backup)
        if errors:
            _append_journal(root, {"action": "undo", "ok": False,
                                   "error": errors[0][:240],
                                   "reason": reason})
            return {"ok": False, "error": "chmod restore failed: " +
                    "; ".join(errors[:3]), **base}
    after = status(root, runner=runner, platform=plat)
    state = _load_state(root)
    state.update({"hardened": False, "restored_at": _now()})
    _save_state(root, state)
    _append_journal(root, {"action": "undo", "ok": True, "reason": reason,
                           "restored_items": len(backup)})
    return {"ok": True, "mode": "restored", "restored_items": len(backup),
            "hardened": after.get("hardened"), "reason": str(reason or ""),
            **base}
