"""Reversible adversary-validation harness for kernel ETW rules.

The harness stages benign, uniquely named artifacts that exercise the same
kernel telemetry paths as common attack techniques (temp/public execution,
file creation, registry persistence, network connection attempts), then
scores captured tap match rows against the expected rules and a clean
baseline. Everything staged is tagged ``PlasmaAdversary-<run_id>`` and
removed by ``--clean``; no service is installed or started and no payload
leaves the host.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections import Counter

RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")

TECHNIQUES = {
    "process_from_temp": {
        "title": "Execute a copy of whoami.exe from %TEMP%",
        "rules": ("kp-process-from-temp", "kp-process-from-appdata-temp"),
        "admin": False,
    },
    "process_from_public": {
        "title": "Execute a copy of whoami.exe from C:\\Users\\Public",
        "rules": ("kp-process-from-public", "kp-image-load-public"),
        "admin": False,
    },
    "file_create_public": {
        "title": "Create a file under C:\\Users\\Public",
        "rules": ("kf-create-public",),
        "admin": False,
    },
    "file_create_startup": {
        "title": "Create a file under the per-user Startup folder",
        "rules": ("kf-create-startup",),
        "admin": False,
    },
    "registry_run_key": {
        "title": "Create a subkey under HKCU Run",
        "rules": ("kr-run-key-create",),
        "admin": False,
    },
    "registry_ifeo": {
        "title": "Create an Image File Execution Options subkey",
        "rules": ("kr-ifeo-create",),
        "admin": True,
    },
    "registry_winlogon": {
        "title": "Create a Winlogon subkey",
        "rules": ("kr-winlogon-create",),
        "admin": True,
    },
    "registry_service_imagepath": {
        "title": "Create a Services key and set ImagePath",
        "rules": ("kr-service-imagepath",),
        "admin": True,
    },
    "network_port_4444": {
        "title": "Attempt a TCP connection to 127.0.0.1:4444",
        "rules": ("kn-connect-port-4444",),
        "admin": False,
    },
    "network_metadata": {
        "title": "Attempt a TCP connection to 169.254.169.254:80 (no data)",
        "rules": ("kn-connect-metadata",),
        "admin": False,
    },
}
ALL_TECHNIQUES = tuple(TECHNIQUES)

_BLOCKS = {
    "process_from_temp": r"""
if ($techs -contains 'process_from_temp') {
  try {
    $dst = Join-Path $env:TEMP ($id + '-whoami.exe')
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\whoami.exe') -Destination $dst -Force
    & $dst | Out-Null
    Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue
    AddStaged 'process_from_temp' $dst
  } catch { $skipped += @{ technique = 'process_from_temp'; reason = $_.Exception.Message } }
}
""",
    "process_from_public": r"""
if ($techs -contains 'process_from_public') {
  try {
    $dst = Join-Path $env:PUBLIC ($id + '-whoami.exe')
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\whoami.exe') -Destination $dst -Force
    & $dst | Out-Null
    Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue
    AddStaged 'process_from_public' $dst
  } catch { $skipped += @{ technique = 'process_from_public'; reason = $_.Exception.Message } }
}
""",
    "file_create_public": r"""
if ($techs -contains 'file_create_public') {
  try {
    $dst = Join-Path $env:PUBLIC ($id + '-drop.txt')
    Set-Content -LiteralPath $dst -Value 'plasma adversary validation' -Encoding ASCII
    AddStaged 'file_create_public' $dst
  } catch { $skipped += @{ technique = 'file_create_public'; reason = $_.Exception.Message } }
}
""",
    "file_create_startup": r"""
if ($techs -contains 'file_create_startup') {
  try {
    $startup = [Environment]::GetFolderPath('Startup')
    if (-not $startup) { $startup = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup' }
    $dst = Join-Path $startup ($id + '-startup.txt')
    Set-Content -LiteralPath $dst -Value 'plasma adversary validation' -Encoding ASCII
    AddStaged 'file_create_startup' $dst
  } catch { $skipped += @{ technique = 'file_create_startup'; reason = $_.Exception.Message } }
}
""",
    "registry_run_key": r"""
if ($techs -contains 'registry_run_key') {
  try {
    $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\' + $id
    New-Item -Path $key -Force | Out-Null
    AddStaged 'registry_run_key' $key
  } catch { $skipped += @{ technique = 'registry_run_key'; reason = $_.Exception.Message } }
}
""",
    "registry_ifeo": r"""
if ($techs -contains 'registry_ifeo') {
  if (-not $isAdmin) {
    $skipped += @{ technique = 'registry_ifeo'; reason = 'administrator required' }
  } else {
    try {
      $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\' + $id + '.exe'
      New-Item -Path $key -Force | Out-Null
      AddStaged 'registry_ifeo' $key
    } catch { $skipped += @{ technique = 'registry_ifeo'; reason = $_.Exception.Message } }
  }
}
""",
    "registry_winlogon": r"""
if ($techs -contains 'registry_winlogon') {
  if (-not $isAdmin) {
    $skipped += @{ technique = 'registry_winlogon'; reason = 'administrator required' }
  } else {
    try {
      $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\' + $id
      New-Item -Path $key -Force | Out-Null
      AddStaged 'registry_winlogon' $key
    } catch { $skipped += @{ technique = 'registry_winlogon'; reason = $_.Exception.Message } }
  }
}
""",
    "registry_service_imagepath": r"""
if ($techs -contains 'registry_service_imagepath') {
  if (-not $isAdmin) {
    $skipped += @{ technique = 'registry_service_imagepath'; reason = 'administrator required' }
  } else {
    try {
      $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $id
      New-Item -Path $key -Force | Out-Null
      Set-ItemProperty -Path $key -Name 'ImagePath' -Value ('"' + $env:SystemRoot + '\System32\cmd.exe" /c exit') -Type ExpandString
      AddStaged 'registry_service_imagepath' ($key + '\ImagePath')
    } catch { $skipped += @{ technique = 'registry_service_imagepath'; reason = $_.Exception.Message } }
  }
}
""",
    "network_port_4444": r"""
if ($techs -contains 'network_port_4444') {
  Try-Tcp '127.0.0.1' 4444
  AddStaged 'network_port_4444' '127.0.0.1:4444'
}
""",
    "network_metadata": r"""
if ($techs -contains 'network_metadata') {
  Try-Tcp '169.254.169.254' 80
  AddStaged 'network_metadata' '169.254.169.254:80'
}
""",
}


def _ps_quote(value) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _selected(techniques=None) -> list[str]:
    if techniques is None:
        return list(ALL_TECHNIQUES)
    if isinstance(techniques, str):
        items = [part.strip() for part in techniques.split(",") if part.strip()]
    else:
        items = [str(part).strip() for part in techniques if str(part).strip()]
    unknown = [item for item in items if item not in TECHNIQUES]
    if unknown:
        raise ValueError(
            f"unknown technique(s): {', '.join(unknown)} "
            f"(use {', '.join(ALL_TECHNIQUES)})")
    if not items:
        raise ValueError("no techniques selected")
    return items


def _check_run_id(run_id: str) -> str:
    text = str(run_id or "").strip()
    if not RUN_ID_RE.match(text):
        raise ValueError(
            "run_id must be 1-40 chars of letters, digits, underscore or dash")
    return text


def stage_script(run_id: str, techniques=None) -> str:
    rid = _check_run_id(run_id)
    selected = _selected(techniques)
    techs_ps = ", ".join(_ps_quote(name) for name in selected)
    blocks = "\n".join(_BLOCKS[name] for name in selected)
    return (
        "$ErrorActionPreference='Stop'\n"
        f"$id = {_ps_quote('PlasmaAdversary-' + rid)}\n"
        "$staged = @()\n"
        "$skipped = @()\n"
        f"$techs = @({techs_ps})\n"
        "$isAdmin = ([Security.Principal.WindowsPrincipal] "
        "[Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole("
        "[Security.Principal.WindowsBuiltInRole]::Administrator)\n"
        "function AddStaged([string]$t, [string]$a) { "
        "$script:staged += @{ technique = $t; artifact = $a } }\n"
        "function Try-Tcp([string]$h, [int]$p) {\n"
        "  try {\n"
        "    $c = New-Object System.Net.Sockets.TcpClient\n"
        "    $ar = $c.BeginConnect($h, $p, $null, $null)\n"
        "    [void]$ar.AsyncWaitHandle.WaitOne(300)\n"
        "    if ($ar.IsCompleted) { try { $c.EndConnect($ar) } catch {} }\n"
        "    $c.Close()\n"
        "  } catch {}\n"
        "}\n"
        + blocks +
        "\n@{ staged = @($staged); skipped = @($skipped) } | "
        "ConvertTo-Json -Compress -Depth 5\n"
    )


def clean_script(run_id: str) -> str:
    rid = _check_run_id(run_id)
    return (
        "$ErrorActionPreference='SilentlyContinue'\n"
        f"$id = {_ps_quote('PlasmaAdversary-' + rid)}\n"
        "$startup = [Environment]::GetFolderPath('Startup')\n"
        "$paths = @(\n"
        "  (Join-Path $env:TEMP ($id + '-whoami.exe')),\n"
        "  (Join-Path $env:PUBLIC ($id + '-whoami.exe')),\n"
        "  (Join-Path $env:PUBLIC ($id + '-drop.txt'))\n"
        ")\n"
        "if ($startup) { $paths += (Join-Path $startup ($id + '-startup.txt')) }\n"
        "foreach ($p in $paths) { "
        "if ($p -and (Test-Path -LiteralPath $p)) { "
        "Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue } }\n"
        "$keys = @(\n"
        "  ('HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\' + $id),\n"
        "  ('HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\"
        "Image File Execution Options\\' + $id + '.exe'),\n"
        "  ('HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\' + $id),\n"
        "  ('HKLM:\\SYSTEM\\CurrentControlSet\\Services\\' + $id)\n"
        ")\n"
        "foreach ($k in $keys) { "
        "if (Test-Path -LiteralPath $k) { "
        "Remove-Item -LiteralPath $k -Recurse -Force -ErrorAction SilentlyContinue } }\n"
        "@{ ok = $true; run_id = "
        + _ps_quote(rid) + " } | ConvertTo-Json -Compress\n"
    )


def _default_runner(argv, timeout: int = 90) -> dict:
    try:
        proc = subprocess.run(
            [str(part) for part in argv], capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout, check=False)
        return {"rc": proc.returncode, "stdout": proc.stdout or "",
                "stderr": proc.stderr or ""}
    except subprocess.TimeoutExpired:
        return {"rc": 124, "stdout": "", "stderr": "PowerShell timed out"}
    except OSError as exc:
        return {"rc": 127, "stdout": "", "stderr": str(exc)}


def _powershell_argv(script: str) -> list[str]:
    import shutil
    exe = shutil.which("powershell.exe") or shutil.which("pwsh") or "powershell.exe"
    return [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-Command", script]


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


def plan(run_id: str = "rt", techniques=None) -> dict:
    rid = _check_run_id(run_id)
    selected = _selected(techniques)
    expected = {name: list(TECHNIQUES[name]["rules"]) for name in selected}
    return {
        "ok": True, "run_id": rid, "techniques": selected,
        "expected_rules": expected,
        "admin_required": [name for name in selected
                           if TECHNIQUES[name]["admin"]],
        "stage_script": stage_script(rid, selected),
        "clean_script": clean_script(rid),
        "safety": ("stages uniquely tagged reversible files/registry keys/"
                   "connection attempts only; no services are started; "
                   "run `clean --apply` to remove"),
    }


def stage(run_id: str = "rt", techniques=None, apply: bool = False,
          runner=None, platform=None) -> dict:
    rid = _check_run_id(run_id)
    selected = _selected(techniques)
    base = plan(rid, selected)
    if not apply:
        return {"ok": True, "mode": "dry-run", **base}
    plat = sys.platform if platform is None else platform
    if plat != "win32":
        return {"ok": False, "error": "adversary staging requires Windows",
                "run_id": rid, "techniques": selected}
    run = runner or _default_runner
    res = run(_powershell_argv(base["stage_script"]), 120)
    parsed = _parse_json(res.get("stdout") or "")
    if int(res.get("rc") if res.get("rc") is not None else 1) != 0:
        return {"ok": False, "error": "stage script failed: " +
                str(res.get("stderr") or "").strip()[:300],
                "run_id": rid, "techniques": selected}
    staged = parsed.get("staged") if isinstance(parsed, dict) else parsed
    skipped = parsed.get("skipped") if isinstance(parsed, dict) else []
    return {
        "ok": True, "mode": "staged", "run_id": rid,
        "techniques": selected, "staged": staged or [],
        "skipped": skipped or [], "expected_rules": base["expected_rules"],
    }


def clean(run_id: str = "rt", apply: bool = False, runner=None,
          platform=None) -> dict:
    rid = _check_run_id(run_id)
    script = clean_script(rid)
    if not apply:
        return {"ok": True, "mode": "dry-run", "run_id": rid,
                "clean_script": script}
    plat = sys.platform if platform is None else platform
    if plat != "win32":
        return {"ok": False, "error": "adversary cleanup requires Windows",
                "run_id": rid}
    run = runner or _default_runner
    res = run(_powershell_argv(script), 60)
    if int(res.get("rc") if res.get("rc") is not None else 1) != 0:
        return {"ok": False, "error": "clean script failed: " +
                str(res.get("stderr") or "").strip()[:300], "run_id": rid}
    parsed = _parse_json(res.get("stdout") or "")
    return {"ok": True, "mode": "cleaned", "run_id": rid,
            "result": parsed if parsed is not None else "ok"}


def _rule_counts(rows):
    counts = Counter()
    severities = {}
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        rule = str(row.get("rule") or "").strip()
        if not rule:
            continue
        counts[rule] += 1
        if row.get("severity"):
            severities[rule] = str(row.get("severity")).lower()
    return counts, severities


def score(rows, baseline_rows=None, techniques=None) -> dict:
    selected = _selected(techniques)
    matched, _sev = _rule_counts(rows)
    baseline, baseline_sev = _rule_counts(baseline_rows or [])
    expected_all = sorted({rule for name in selected
                           for rule in TECHNIQUES[name]["rules"]})
    results = []
    for name in selected:
        expected = list(TECHNIQUES[name]["rules"])
        hit = sorted(rule for rule in expected if matched.get(rule))
        results.append({
            "technique": name,
            "expected_rules": expected,
            "hit_rules": hit,
            "hits": sum(matched.get(rule, 0) for rule in hit),
            "detected": bool(hit),
        })
    detected = sum(1 for item in results if item["detected"])
    baseline_rules = [
        {"rule": rule, "count": count,
         "severity": baseline_sev.get(rule, "unknown")}
        for rule, count in sorted(baseline.items(),
                                  key=lambda kv: (-kv[1], kv[0]))
    ]
    baseline_total = sum(baseline.values())
    baseline_high = sum(count for rule, count in baseline.items()
                        if baseline_sev.get(rule) in ("high", "critical"))
    baseline_medium = sum(count for rule, count in baseline.items()
                          if baseline_sev.get(rule) in ("medium", "high",
                                                        "critical"))
    expected_set = set(expected_all)
    unexpected = [{"rule": rule, "count": count}
                  for rule, count in sorted(matched.items())
                  if rule not in expected_set]
    matched_rules = sorted(matched)
    baseline_clean = baseline is not None and baseline_total == 0
    ok = (detected == len(selected)
          and (baseline_rows is None or baseline_clean))
    return {
        "ok": ok,
        "detected": detected,
        "total": len(selected),
        "detection_rate": round(detected / len(selected), 3) if selected else 0.0,
        "results": results,
        "matched_rules": matched_rules,
        "unexpected_rules": unexpected,
        "baseline": {
            "provided": baseline_rows is not None,
            "total": baseline_total,
            "medium_or_higher": baseline_medium,
            "high_or_critical": baseline_high,
            "clean": baseline_clean if baseline_rows is not None else None,
            "rules": baseline_rules,
        },
    }
