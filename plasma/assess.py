"""Lake-less per-host security assessment.

Passive inventory, configuration analysis, offline vulnerability exposure,
attack-path graph and opt-in safe active checks (TCP/TLS handshake only).
No exploitation, credential guessing, brute force or arbitrary scanning.
Artifacts are bounded, hash-sealed JSON under ``assess/``.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import platform as _platform
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

from . import agentstate, signing

SCHEMA_INVENTORY = "plasma.assess.inventory/1"
SCHEMA_REPORT = "plasma.assess.report/1"
SCHEMA_FEED = "plasma.assess.vulnfeed/1"
MAX_LIST = 500
MAX_PORTS = 200
MAX_FINDINGS = 250
MAX_ACTIVE_PORTS = 64
MAX_GRAPH_NODES = 300
MAX_GRAPH_EDGES = 600
USER_WRITABLE = (
    "\\users\\", "\\temp\\", "\\appdata\\", "\\programdata\\",
    "\\windows\\temp\\", "/tmp/", "/var/tmp/", "/home/", "/users/",
    "/private/tmp/",  # nosec B108 - path-marker strings, not temp writes
)
WILDCARD_ADDRESSES = ("0.0.0.0", "::", "[::]", "*", "")  # nosec B104 - comparison values
RISKY_PORTS = {21, 23, 135, 139, 445, 1433, 3389, 5900, 5985, 5986,
               6379, 3306, 5432, 27017}
DEFAULT_TLS_PORTS = {443, 636, 993, 995, 8443, 9443}
SEVERITY_WEIGHTS = {"critical": 25, "high": 12, "medium": 5, "low": 2,
                    "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

CONTROL_MAP = {
    "exposed_management_port": ["CIS 9.1", "STIG WN11-FW-000001", "SOC2 CC6.6"],
    "firewall_disabled": ["CIS 9.1", "STIG WN11-FW-000001", "SOC2 CC6.6"],
    "weak_tls": ["CIS 3.1", "PCI 4.1", "SOC2 CC6.7"],
    "smb_signing_disabled": ["CIS 2.3.9", "STIG WN11-CC-000040"],
    "smb_guest_enabled": ["CIS 2.3.10", "STIG WN11-CC-000050"],
    "service_path_hijack": ["CIS 4.1", "STIG WN11-00-000060", "SOC2 CC6.1"],
    "unquoted_service_path": ["CIS 4.1", "STIG WN11-00-000060"],
    "share_world_writable": ["CIS 2.3.4", "SOC2 CC6.1"],
    "too_many_local_admins": ["CIS 5.1", "STIG WN11-00-000035", "SOC2 CC6.3"],
    "scheduled_task_user_writable": ["CIS 5.3", "STIG WN11-00-000070"],
    "defender_disabled": ["CIS 8.1", "STIG WN11-EP-000010"],
    "uac_disabled": ["CIS 2.3.17", "STIG WN11-CC-000315"],
    "exposure": ["CIS 7.3", "PCI 6.3", "SOC2 CC7.1"],
    "active_weak_tls": ["CIS 3.1", "PCI 4.1"],
    "active_self_signed_cert": ["CIS 3.1", "SOC2 CC6.7"],
    "active_cert_expiring": ["CIS 3.1", "SOC2 CC6.7"],
}


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _norm_path(value) -> str:
    return str(value or "").strip().replace("/", "\\").lower()


def _is_user_writable(value: str) -> bool:
    text = _norm_path(value)
    compact = str(value or "").replace("\\", "/").lower()
    return any(marker in text or marker in compact for marker in USER_WRITABLE)


def _clip(value, limit: int = 400) -> str:
    return str(value if value is not None else "")[:limit]


def _list(value) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _bool(value, default=False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on",
                                           "enabled", "required")


def _int(value, default=None):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _empty_inventory(host=None, plat=None) -> dict:
    return {
        "schema": SCHEMA_INVENTORY,
        "host": _clip(host or _platform.node() or "host", 120),
        "platform": _clip(plat or _platform.system().lower(), 40),
        "collected_at": _now(),
        "os": {}, "patches": [], "software": [], "services": [],
        "ports": [], "local_admins": [], "users": [], "shares": [],
        "firewall": {"enabled": None, "profiles": {}},
        "config": {}, "scheduled_tasks": [], "certificates": [],
    }


def normalize_inventory(doc) -> dict:
    """Bound and normalise arbitrary collector JSON into the inventory schema."""
    if not isinstance(doc, dict):
        raise TypeError("inventory must be a JSON object")
    base = _empty_inventory(doc.get("host"), doc.get("platform"))
    base["collected_at"] = _clip(doc.get("collected_at") or _now(), 40)
    os_raw = doc.get("os") if isinstance(doc.get("os"), dict) else {}
    base["os"] = {key: _clip(os_raw.get(key), 160) for key in
                  ("name", "version", "build", "kernel", "arch") if
                  os_raw.get(key) is not None}
    patches = []
    for item in _list(doc.get("patches"))[:MAX_LIST]:
        value = item.get("id") if isinstance(item, dict) else item
        if value:
            patches.append(_clip(value, 80).upper())
    base["patches"] = sorted(set(patches))
    software = []
    for item in _list(doc.get("software"))[:MAX_LIST]:
        if not isinstance(item, dict):
            continue
        name = _clip(item.get("name") or item.get("display_name")
                     or item.get("DisplayName"), 160)
        if not name:
            continue
        software.append({
            "name": name,
            "version": _clip(item.get("version") or item.get("display_version")
                             or item.get("DisplayVersion"), 80),
            "vendor": _clip(item.get("vendor") or item.get("publisher")
                            or item.get("Publisher"), 120),
        })
    base["software"] = software
    services = []
    for item in _list(doc.get("services"))[:MAX_LIST]:
        if not isinstance(item, dict):
            continue
        name = _clip(item.get("name") or item.get("Name"), 160)
        if not name:
            continue
        services.append({
            "name": name,
            "display_name": _clip(item.get("display_name")
                                  or item.get("DisplayName"), 160),
            "state": _clip(item.get("state") or item.get("State"), 40),
            "start_mode": _clip(item.get("start_mode")
                                or item.get("StartMode"), 40),
            "account": _clip(item.get("account") or item.get("start_name")
                             or item.get("StartName"), 120),
            "binary_path": _clip(item.get("binary_path")
                                 or item.get("path_name")
                                 or item.get("PathName"), 500),
        })
    base["services"] = services
    ports = []
    for item in _list(doc.get("ports"))[:MAX_PORTS]:
        if not isinstance(item, dict):
            continue
        port = _int(item.get("port") or item.get("local_port")
                    or item.get("LocalPort"))
        if not port or not 1 <= port <= 65535:
            continue
        ports.append({
            "port": port,
            "protocol": _clip(item.get("protocol") or item.get("Protocol")
                              or "tcp", 12).lower(),
            "address": _clip(item.get("address") or item.get("local_address")
                             or item.get("LocalAddress") or "*", 80),
            "pid": _int(item.get("pid") or item.get("owning_process")
                        or item.get("OwningProcess")),
            "process": _clip(item.get("process") or item.get("ProcessName"),
                             120),
        })
    base["ports"] = ports
    admins = []
    for item in _list(doc.get("local_admins"))[:MAX_LIST]:
        value = item.get("name") if isinstance(item, dict) else item
        if value:
            admins.append(_clip(value, 160))
    base["local_admins"] = sorted(set(admins))
    users = []
    for item in _list(doc.get("users"))[:MAX_LIST]:
        if not isinstance(item, dict):
            continue
        name = _clip(item.get("name") or item.get("Name"), 160)
        if not name:
            continue
        users.append({
            "name": name, "enabled": _bool(item.get("enabled",
                                                     item.get("Enabled")), True),
            "password_required": _bool(item.get("password_required",
                                                item.get("PasswordRequired")),
                                       True),
            "admin": _bool(item.get("admin"), name in admins),
        })
    base["users"] = users
    shares = []
    for item in _list(doc.get("shares"))[:MAX_LIST]:
        if not isinstance(item, dict):
            continue
        name = _clip(item.get("name") or item.get("Name"), 160)
        if not name:
            continue
        access = item.get("access") or item.get("permissions") or ""
        if isinstance(access, list):
            access = ";".join(str(part) for part in access)
        shares.append({"name": name,
                       "path": _clip(item.get("path") or item.get("Path"), 400),
                       "access": _clip(access, 300)})
    base["shares"] = shares
    fw = doc.get("firewall") if isinstance(doc.get("firewall"), dict) else {}
    profiles = fw.get("profiles") if isinstance(fw.get("profiles"), dict) else {}
    base["firewall"] = {
        "enabled": None if fw.get("enabled") is None else _bool(
            fw.get("enabled")),
        "profiles": {str(k): _bool(v) for k, v in
                     list(profiles.items())[:10]},
    }
    cfg = doc.get("config") if isinstance(doc.get("config"), dict) else {}
    base["config"] = {str(k)[:80]: value for k, value in list(cfg.items())[:60]
                      if isinstance(value, (str, int, float, bool, type(None)))}
    tasks = []
    for item in _list(doc.get("scheduled_tasks"))[:MAX_LIST]:
        if not isinstance(item, dict):
            continue
        name = _clip(item.get("name") or item.get("TaskName"), 160)
        if not name:
            continue
        tasks.append({
            "name": name, "path": _clip(item.get("path")
                                        or item.get("TaskPath"), 200),
            "command": _clip(item.get("command") or item.get("Actions")
                             or item.get("Execute"), 500),
            "account": _clip(item.get("account") or item.get("Principal")
                             or item.get("UserId"), 160),
            "state": _clip(item.get("state") or item.get("State"), 40),
        })
    base["scheduled_tasks"] = tasks
    certs = []
    for item in _list(doc.get("certificates"))[:MAX_LIST]:
        if isinstance(item, dict):
            certs.append({key: _clip(item.get(key), 300) for key in
                          ("subject", "issuer", "not_after", "port",
                           "self_signed") if key in item})
    base["certificates"] = certs
    if len(signing.canonical(base)) > 1_500_000:
        # Hard bound: drop the least essential large lists.
        base["scheduled_tasks"] = base["scheduled_tasks"][:100]
        base["services"] = base["services"][:150]
        base["software"] = base["software"][:200]
    return base


# -- collectors ----------------------------------------------------------

def windows_collect_script() -> str:
    return r"""
$ErrorActionPreference = 'SilentlyContinue'
function Safe-Arr($x) { if ($null -eq $x) { return @() } return @($x) }
$os = Get-CimInstance Win32_OperatingSystem | Select-Object -First 1
$patches = Safe-Arr (Get-HotFix | Select-Object -First 300 -ExpandProperty HotFixID)
$keys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
          'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
$software = Safe-Arr (Get-ItemProperty $keys | Where-Object { $_.DisplayName } |
  Select-Object -First 400 @{n='name';e={$_.DisplayName}},
    @{n='version';e={$_.DisplayVersion}}, @{n='vendor';e={$_.Publisher}})
$services = Safe-Arr (Get-CimInstance Win32_Service | Select-Object -First 400 `
  @{n='name';e={$_.Name}}, @{n='display_name';e={$_.DisplayName}},
  @{n='state';e={$_.State}}, @{n='start_mode';e={$_.StartMode}},
  @{n='account';e={$_.StartName}}, @{n='binary_path';e={$_.PathName}})
$ports = Safe-Arr (Get-NetTCPConnection -State Listen |
  Select-Object -First 200 @{n='port';e={$_.LocalPort}},
    @{n='address';e={$_.LocalAddress}}, @{n='pid';e={$_.OwningProcess}},
    @{n='protocol';e={'tcp'}}, @{n='process';e={
      (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}})
$admins = Safe-Arr (Get-LocalGroupMember -Group 'Administrators' |
  Select-Object -ExpandProperty Name)
$users = Safe-Arr (Get-LocalUser | Select-Object -First 200 `
  @{n='name';e={$_.Name}}, @{n='enabled';e={$_.Enabled}},
  @{n='password_required';e={$_.PasswordRequired}})
$shares = Safe-Arr (Get-SmbShare | Select-Object -First 100 `
  @{n='name';e={$_.Name}}, @{n='path';e={$_.Path}},
  @{n='access';e={(Get-SmbShareAccess -Name $_.Name |
    ForEach-Object { "$($_.AccountName):$($_.AccessRight)" }) -join ';'}})
$fw = Safe-Arr (Get-NetFirewallProfile | Select-Object `
  @{n='name';e={$_.Name}}, @{n='enabled';e={$_.Enabled}})
$fwprofiles = @{}
$fwEnabled = $true
foreach ($p in $fw) { $fwprofiles[[string]$p.name] = [bool]$p.enabled; if (-not $p.enabled) { $fwEnabled = $false } }
$tasks = Safe-Arr (Get-ScheduledTask | Select-Object -First 250 |
  ForEach-Object {
    $a = $_.Actions | Select-Object -First 1
    [pscustomobject]@{ name = $_.TaskName; path = $_.TaskPath;
      command = ("$($a.Execute) $($a.Arguments)").Trim();
      account = $_.Principal.UserId; state = [string]$_.State }
  })
$smb = Get-SmbServerConfiguration
$uac = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System'
$rdp = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
$defender = Get-MpComputerStatus
$tls = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server' -ErrorAction SilentlyContinue
$tls11 = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.1\Server' -ErrorAction SilentlyContinue
$tlsMin = '1.2'
if ($tls11 -and $tls11.Enabled -eq 1) { $tlsMin = '1.1' }
if ($tls -and $tls.Enabled -eq 1) { $tlsMin = '1.0' }
$cfg = @{
  smb_signing = $(if ($smb.RequireSecuritySignature) { 'required' } elseif ($smb.EnableSecuritySignature) { 'enabled' } else { 'disabled' })
  smb_guest = [bool]$smb.EnableGuestAccess
  rdp_enabled = $true
  winrm_enabled = $(if (Get-Service WinRM -ErrorAction SilentlyContinue) { (Get-Service WinRM).Status -eq 'Running' } else { $false })
  defender_enabled = $(if ($defender -and $defender.AntivirusEnabled -ne $null) { [bool]$defender.AntivirusEnabled } else { $false })
  uac = $(if ($uac.EnableLUA -eq 0) { 'disabled' } else { 'enabled' })
  tls_min = $tlsMin
}
if ($rdp.fDenyTSConnections -eq 1) { $cfg.rdp_enabled = $false }
$out = [pscustomobject]@{
  host = $env:COMPUTERNAME; platform = 'windows'; collected_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  os = @{ name = $os.Caption; version = $os.Version; build = [string]$os.BuildNumber; arch = $os.OSArchitecture }
  patches = @($patches); software = @($software); services = @($services); ports = @($ports)
  local_admins = @($admins); users = @($users); shares = @($shares)
  firewall = @{ enabled = $fwEnabled; profiles = $fwprofiles }
  config = $cfg; scheduled_tasks = @($tasks); certificates = @()
}
$out | ConvertTo-Json -Depth 8 -Compress
"""


def _first_json(text: str):
    text = str(text or "").strip()
    if not text:
        return None
    decoder = json.JSONDecoder()
    for index, char in enumerate(text):
        if char == "{":
            try:
                obj, _end = decoder.raw_decode(text[index:])
                if isinstance(obj, dict):
                    return obj
            except json.JSONDecodeError:
                continue
    return None


def _default_windows_runner(script: str) -> dict:
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive",
         "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True, text=True, timeout=90, check=False)
    payload = _first_json(proc.stdout or "")
    if payload is None:
        raise RuntimeError(f"collector failed: {(proc.stderr or '')[:200]}")
    return payload


def _posix_runner() -> dict:
    data = _empty_inventory()
    data["platform"] = _platform.system().lower()
    data["os"] = {"name": _platform.system(),
                  "version": _platform.release(),
                  "build": _platform.version(),
                  "arch": _platform.machine()}
    # installed packages
    software = []
    for cmd in (["dpkg-query", "-W", "-f=${Package}\t${Version}\n"],
                ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"]):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=15, check=False)
        except (OSError, subprocess.TimeoutExpired):
            continue
        for line in (proc.stdout or "").splitlines()[:MAX_LIST]:
            parts = line.split("\t", 1)
            if parts[0]:
                software.append({"name": parts[0],
                                 "version": parts[1] if len(parts) > 1 else "",
                                 "vendor": ""})
        if software:
            break
    data["software"] = software
    try:
        data["os"]["version"] += " " + subprocess.run(
            ["sw_vers", "-productVersion"], capture_output=True, text=True,
            timeout=5, check=False).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        import pwd
        data["local_admins"] = [entry.pw_name for entry in pwd.getpwall()
                                if entry.pw_uid == 0][:20]
    except (ImportError, KeyError):
        data["local_admins"] = ["root"]
    return normalize_inventory(data)


def collect_inventory(platform: str | None = None, runner=None) -> dict:
    """Collect a bounded inventory from the local host (or injected runner)."""
    plat = (platform or sys.platform).lower()
    if runner is not None:
        raw = runner(windows_collect_script()) if plat.startswith("win") \
            else runner("posix")
        if isinstance(raw, str):
            raw = _first_json(raw)
        if not isinstance(raw, dict):
            raise ValueError("collector returned no JSON object")
        return normalize_inventory(raw)
    if plat.startswith("win"):
        return normalize_inventory(_default_windows_runner(
            windows_collect_script()))
    if plat in ("linux", "darwin", "macos"):
        return _posix_runner()
    raise ValueError("unsupported platform; pass --file to import an inventory")


# -- configuration analysis ---------------------------------------------

def _finding(kind: str, severity: str, score: float, title: str,
             detail: str, evidence=None, remediation: str = "",
             techniques=None, category: str = "config") -> dict:
    return {
        "id": "ASM-" + hashlib.sha256(
            f"{kind}:{title}:{detail}".encode("utf-8",
                                               "replace")).hexdigest()[:10],
        "type": kind, "category": category, "severity": severity,
        "score": round(max(0.0, min(10.0, float(score))), 2),
        "title": title, "detail": detail[:500],
        "evidence": evidence if isinstance(evidence, (dict, list, str)) else {},
        "remediation": remediation[:500],
        "techniques": list(techniques or []),
        "controls": CONTROL_MAP.get(kind, []),
    }


def _binary_path(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if raw.startswith('"'):
        end = raw.find('"', 1)
        return raw[1:end] if end > 0 else raw[1:]
    low = raw.lower()
    index = low.find(".exe")
    if index >= 0:
        return raw[:index + 4]
    return raw.split(" ", 1)[0]


def _service_account_privileged(account: str) -> bool:
    low = str(account or "").lower()
    return low in ("", "localsystem", "nt authority\\system", "system",
                   "local system", "root", "localservice", "networkservice")


def config_findings(inventory: dict) -> list[dict]:
    inv = normalize_inventory(inventory) if not inventory.get(
        "schema") else inventory
    findings: list[dict] = []
    cfg = inv.get("config") or {}
    ports = inv.get("ports") or []
    exposed = [p for p in ports if str(p.get("address") or "*") in
               WILDCARD_ADDRESSES]
    exposed_risky = [p for p in exposed if p.get("port") in RISKY_PORTS]
    if exposed_risky:
        names = ", ".join(f"{p.get('address')}:{p.get('port')}"
                          for p in exposed_risky[:10])
        score = 8 if any(p.get("port") in (445, 3389, 5985, 5986)
                         for p in exposed_risky) else 6
        findings.append(_finding(
            "exposed_management_port", "high" if score >= 7 else "medium",
            score, "Remote/management port listening on all interfaces",
            f"Listening on wildcard address: {names}",
            {"ports": exposed_risky[:20]},
            "Bind admin services to management interfaces or restrict with "
            "host firewall; disable unused services.",
            ["T1021"]))
    if cfg.get("smb_signing") in ("disabled", "false", 0) or \
            cfg.get("smb_signing") == "off":
        findings.append(_finding(
            "smb_signing_disabled", "high", 7.5,
            "SMB signing is disabled",
            "SMB signing disabled allows relay attacks against SMB traffic.",
            {"smb_signing": cfg.get("smb_signing")},
            "Enable and require SMB signing on all SMB server/client paths.",
            ["T1557.001"]))
    if _bool(cfg.get("smb_guest")):
        findings.append(_finding(
            "smb_guest_enabled", "high", 8,
            "SMB guest access enabled",
            "Guest/anonymous SMB access exposes shares without credentials.",
            {"smb_guest": cfg.get("smb_guest")},
            "Disable guest access and require authenticated SMB sessions.",
            ["T1135"]))
    firewall = inv.get("firewall") or {}
    profiles = firewall.get("profiles") or {}
    disabled_profiles = [name for name, enabled in profiles.items()
                         if not enabled]
    if firewall.get("enabled") is False or disabled_profiles:
        findings.append(_finding(
            "firewall_disabled", "high", 7,
            "Host firewall disabled",
            "One or more firewall profiles are disabled: "
            + ", ".join(disabled_profiles or ["all"]),
            {"firewall": firewall},
            "Enable host firewall on all profiles and apply default-deny "
            "inbound rules.",
            ["T1562.004"]))
    for service in inv.get("services") or []:
        binary = _binary_path(service.get("binary_path", ""))
        raw = service.get("binary_path", "")
        privileged = _service_account_privileged(service.get("account", ""))
        if binary and _is_user_writable(binary) and privileged:
            findings.append(_finding(
                "service_path_hijack", "critical", 9.5,
                "Privileged service runs a binary from a user-writable path",
                f"Service {service.get('name')} runs as "
                f"{service.get('account') or 'SYSTEM'} from {binary}",
                {"service": service.get("name"), "binary": binary,
                 "account": service.get("account")},
                "Move the service binary to an administrator-only directory "
                "and restrict write ACLs.",
                ["T1574.009"]))
        stripped = raw.strip()
        unquoted_binary = _binary_path(stripped)
        if stripped and not stripped.startswith('"') and \
                " " in unquoted_binary and ".exe" in unquoted_binary.lower() \
                and privileged:
            findings.append(_finding(
                "unquoted_service_path", "high", 8,
                "Unquoted service path",
                f"Service {service.get('name')} has an unquoted path: {raw}",
                {"service": service.get("name"), "binary_path": raw},
                "Quote the service ImagePath or move it to a path without "
                "spaces.",
                ["T1574.009"]))
    for task in inv.get("scheduled_tasks") or []:
        command = task.get("command", "")
        binary = _binary_path(command.split(" ", 1)[0] if command else "")
        if binary and _is_user_writable(binary):
            privileged = _service_account_privileged(task.get("account", ""))
            findings.append(_finding(
                "scheduled_task_user_writable", "high" if privileged else
                "medium", 8 if privileged else 5,
                "Scheduled task runs from a user-writable path",
                f"Task {task.get('name')} command {command[:200]} runs as "
                f"{task.get('account') or 'unknown'}",
                {"task": task.get("name"), "command": command,
                 "account": task.get("account")},
                "Move task binaries to an admin-only path and restrict ACLs.",
                ["T1053.005"]))
    for share in inv.get("shares") or []:
        access = str(share.get("access") or "").lower()
        if any(token in access for token in (
                "everyone:full", "everyone:write", "everyone:change",
                "authenticated users:full", "world:full", "all:full")):
            findings.append(_finding(
                "share_world_writable", "high", 7.5,
                "World-writable SMB share",
                f"Share {share.get('name')} permits broad write access: "
                f"{share.get('access')}",
                {"share": share.get("name"), "access": share.get("access")},
                "Remove Everyone/Authenticated Users write access and grant "
                "least privilege.",
                ["T1135"]))
    admins = inv.get("local_admins") or []
    if len(admins) > 5:
        findings.append(_finding(
            "too_many_local_admins", "medium", 5.5,
            "Large local administrator group",
            f"{len(admins)} local administrators: " + ", ".join(admins[:12]),
            {"count": len(admins), "admins": admins[:30]},
            "Reduce standing local admin membership; use JIT/PIM elevation.",
            ["T1078.003"]))
    if cfg.get("tls_min") in ("1.0", "1.1", "ssl3", "tls1.0", "tls1.1"):
        findings.append(_finding(
            "weak_tls", "high", 7,
            "Weak minimum TLS version",
            f"Minimum TLS version is {cfg.get('tls_min')}",
            {"tls_min": cfg.get("tls_min")},
            "Disable TLS 1.0/1.1 and require TLS 1.2 or 1.3.",
            ["T1040"]))
    if cfg.get("defender_enabled") is False:
        findings.append(_finding(
            "defender_disabled", "high", 7,
            "Microsoft Defender antivirus disabled",
            "Defender AntivirusEnabled reports false or protection is absent.",
            {"defender_enabled": cfg.get("defender_enabled")},
            "Enable real-time protection and investigate why it is disabled.",
            ["T1562.001"]))
    if cfg.get("uac") == "disabled" or cfg.get("uac") is False:
        findings.append(_finding(
            "uac_disabled", "high", 8,
            "User Account Control disabled",
            "UAC is disabled, removing the consent boundary for admin users.",
            {"uac": cfg.get("uac")},
            "Enable UAC via policy and reboot.",
            ["T1548.002"]))
    for user in inv.get("users") or []:
        if user.get("enabled", True) and user.get("password_required") is False:
            findings.append(_finding(
                "local_user_password_not_required", "medium", 5,
                "Enabled local user does not require a password",
                f"Local user {user.get('name')} has PasswordRequired=false.",
                {"user": user.get("name")},
                "Set a strong password or disable the account.",
                ["T1078.003"]))
    return _dedupe(findings)


def _dedupe(findings: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for item in sorted(findings, key=lambda f: (
            SEVERITY_ORDER.get(f.get("severity"), 9), -float(
                f.get("score") or 0), f.get("id", ""))):
        key = (item.get("type"), item.get("title"),
               json.dumps(item.get("evidence"), sort_keys=True, default=str))
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out[:MAX_FINDINGS]


# -- version/exposure ----------------------------------------------------

def _version_parts(value: str) -> tuple[int, ...]:
    import re
    parts = [int(match) for match in re.findall(r"\d+", str(value or ""))[:6]]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def version_compare(left: str, right: str) -> int:
    a, b = _version_parts(left), _version_parts(right)
    return (a > b) - (a < b)


def _version_in_range(version: str, constraint: dict) -> bool:
    if not isinstance(constraint, dict):
        return False
    if constraint.get("versions"):
        allowed = [str(v).lower() for v in constraint["versions"]]
        return str(version).lower() in allowed
    low = constraint.get("min") or constraint.get("min_version")
    high = constraint.get("max") or constraint.get("max_version")
    if low is None and high is None:
        return False
    if low is not None:
        cmp = version_compare(version, str(low))
        if cmp < 0 or (cmp == 0 and not constraint.get("min_inclusive", True)):
            return False
    if high is not None:
        cmp = version_compare(version, str(high))
        if cmp > 0 or (cmp == 0 and not constraint.get("max_inclusive", True)):
            return False
    return True


def load_feed(path, public_key=None) -> dict:
    doc = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(doc, dict) or not isinstance(
            doc.get("vulnerabilities"), list):
        raise TypeError("feed must contain a vulnerabilities list")
    if public_key and not signing.verify(doc, public_key, field="signature"):
        raise ValueError("vulnerability feed signature invalid")
    return doc


def sign_feed(doc: dict, private_key) -> dict:
    doc = {**doc, "schema": doc.get("schema") or SCHEMA_FEED}
    return signing.seal(doc, private_key, field="signature")


def exposure_findings(inventory: dict, feed: dict) -> list[dict]:
    inv = inventory if inventory.get("schema") else normalize_inventory(
        inventory)
    installed = {}
    for item in inv.get("software") or []:
        name = str(item.get("name") or "").strip().lower()
        if name:
            installed[name] = item
    findings = []
    for vuln in feed.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        target = str(vuln.get("software") or "").strip().lower()
        if not target:
            continue
        matches = []
        for name, item in installed.items():
            if name == target or (vuln.get("match") == "contains" and
                                  target in name):
                matches.append(item)
        if not matches:
            continue
        affected = vuln.get("affected")
        constraints = affected if isinstance(affected, list) else [affected]
        for item in matches:
            if constraints and constraints[0] is not None and not any(
                    _version_in_range(str(item.get("version") or ""),
                                      constraint) for constraint in constraints):
                continue
            cve = str(vuln.get("cve") or vuln.get("id") or "").upper()
            cvss = float(vuln.get("cvss") or 0)
            severity = str(vuln.get("severity") or "").lower()
            if severity not in SEVERITY_WEIGHTS:
                severity = ("critical" if cvss >= 9 else
                            "high" if cvss >= 7 else
                            "medium" if cvss >= 4 else "low")
            score = min(10.0, cvss if cvss else {
                "critical": 9.5, "high": 8, "medium": 5.5, "low": 3}.get(
                    severity, 3))
            if _bool(vuln.get("exploit_known")):
                score = min(10.0, score + 0.5)
            try:
                epss = float(vuln.get("epss") or 0)
            except (TypeError, ValueError):
                epss = 0.0
            if epss >= 0.1:
                score = min(10.0, score + 0.5)
            findings.append(_finding(
                "exposure", severity, score,
                f"{cve or 'Vulnerability'} in {item.get('name')} {item.get('version')}",
                str(vuln.get("title") or "Known vulnerability affecting "
                    f"installed software {item.get('name')}")[:300],
                {"cve": cve, "software": item.get("name"),
                 "version": item.get("version"),
                 "fixed_version": vuln.get("fixed_version"),
                 "cvss": cvss, "epss": epss,
                 "exploit_known": bool(vuln.get("exploit_known"))},
                str(vuln.get("remediation") or
                    f"Upgrade to {vuln.get('fixed_version') or 'a fixed version'}")[:500],
                ["T1190"], category="exposure"))
    return _dedupe(findings)


# -- attack paths --------------------------------------------------------

def attack_paths(inventory: dict) -> dict:
    inv = inventory if inventory.get("schema") else normalize_inventory(
        inventory)
    nodes = {}
    edges = []

    def node(nid, ntype, label, risk=0):
        if nid not in nodes and len(nodes) < MAX_GRAPH_NODES:
            nodes[nid] = {"id": nid, "type": ntype, "label": label,
                          "risk": risk}

    def edge(src, dst, relation, risk=0, evidence=None):
        if len(edges) >= MAX_GRAPH_EDGES:
            return
        if src not in nodes or dst not in nodes:
            return
        edges.append({"src": src, "dst": dst, "relation": relation,
                      "risk": risk, "evidence": evidence or {}})

    node("system", "privilege", "SYSTEM / root", 10)
    findings = []
    admins = inv.get("local_admins") or []
    for admin in admins:
        node(f"user:{admin}", "user", admin, 6)
        edge(f"user:{admin}", "system", "local_admin", 8,
             {"member_of": "administrators"})
    for service in inv.get("services") or []:
        binary = _binary_path(service.get("binary_path", ""))
        if not binary:
            continue
        sid = f"service:{service.get('name')}"
        node(sid, "service", service.get("name"), 3)
        node(f"path:{binary.lower()}", "path", binary,
             9 if _is_user_writable(binary) else 1)
        edge(sid, f"path:{binary.lower()}", "executes", 3)
        edge(f"path:{binary.lower()}", "system", "runs_as", 4,
             {"account": service.get("account")})
        if _is_user_writable(binary) and _service_account_privileged(
                service.get("account", "")):
            node("user:low_privileged", "user", "any local user", 2)
            edge("user:low_privileged", f"path:{binary.lower()}",
                 "can_write", 9, {"binary": binary})
            findings.append(_finding(
                "service_path_hijack", "critical", 9.5,
                "Attack path: user-writable privileged service binary",
                f"Low-privileged user -> {binary} -> {sid} -> SYSTEM",
                {"path": ["user:low_privileged", f"path:{binary.lower()}",
                          sid, "system"], "service": service.get("name")},
                "Remove write access to the service binary and directory.",
                ["T1574.009"], category="attack_path"))
    for task in inv.get("scheduled_tasks") or []:
        command = task.get("command", "")
        binary = _binary_path(command.split(" ", 1)[0] if command else "")
        if binary and _is_user_writable(binary):
            tid = f"task:{task.get('name')}"
            node(tid, "scheduled_task", task.get("name"), 4)
            node(f"path:{binary.lower()}", "path", binary, 9)
            edge(tid, f"path:{binary.lower()}", "executes", 3)
            edge(f"path:{binary.lower()}", "system", "runs_as", 4,
                 {"account": task.get("account")})
            node("user:low_privileged", "user", "any local user", 2)
            edge("user:low_privileged", f"path:{binary.lower()}",
                 "can_write", 8, {"binary": binary})
            findings.append(_finding(
                "scheduled_task_user_writable", "high", 8,
                "Attack path: scheduled task from user-writable path",
                f"User -> {binary} -> {tid} -> SYSTEM",
                {"task": task.get("name"), "command": command,
                 "account": task.get("account")},
                "Restrict write ACL on the task command path.",
                ["T1053.005"], category="attack_path"))
    for share in inv.get("shares") or []:
        access = str(share.get("access") or "").lower()
        if any(token in access for token in ("everyone:full", "everyone:write",
                                              "everyone:change",
                                              "world:full", "all:full")):
            sid = f"share:{share.get('name')}"
            node(sid, "share", share.get("name"), 4)
            node("user:low_privileged", "user", "any local user", 2)
            edge("user:low_privileged", sid, "can_write", 7,
                 {"access": share.get("access")})
            findings.append(_finding(
                "share_world_writable", "high", 7.5,
                "Attack path: world-writable share",
                f"Any user -> {sid} ({share.get('path')})",
                {"share": share.get("name"), "path": share.get("path"),
                 "access": share.get("access")},
                "Remove broad write permissions from the share.",
                ["T1135"], category="attack_path"))
    if len(admins) > 5:
        findings.append(_finding(
            "too_many_local_admins", "medium", 5.5,
            "Attack path: broad local administrator membership",
            f"{len(admins)} accounts can reach SYSTEM directly",
            {"admins": admins[:30], "count": len(admins)},
            "Reduce standing admin membership and use just-in-time access.",
            ["T1078.003"], category="attack_path"))
    for port in inv.get("ports") or []:
        if port.get("port") in (445, 3389, 5985, 5986) and str(
                port.get("address") or "*") in WILDCARD_ADDRESSES:
            pid = f"port:{port.get('port')}"
            node(pid, "port", f"tcp/{port.get('port')}", 5)
            node("external", "network", "network attacker", 5)
            edge("external", pid, "reachable", 6,
                 {"address": port.get("address")})
            edge(pid, "system", "management_surface", 6,
                 {"port": port.get("port")})
    return {
        "ok": True,
        "findings": _dedupe(findings),
        "graph": {
            "nodes": list(nodes.values()),
            "edges": edges,
            "node_count": len(nodes), "edge_count": len(edges),
        },
    }


# -- safe active checks --------------------------------------------------

def _target_allowed(target: str, allowlist=None) -> bool:
    try:
        address = ipaddress.ip_address(str(target))
    except ValueError:
        return str(target).lower() == "localhost"
    if address.is_loopback:
        return True
    for item in allowlist or []:
        try:
            if address in ipaddress.ip_network(str(item), strict=False):
                return True
        except ValueError:
            continue
    return False


def _parse_certificate(der: bytes) -> dict:
    from cryptography import x509
    cert = x509.load_der_x509_certificate(der)
    now = time.time()
    not_after = cert.not_valid_after_utc.timestamp() if hasattr(
        cert, "not_valid_after_utc") else cert.not_valid_after.replace(
        tzinfo=__import__("datetime").timezone.utc).timestamp()
    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    return {"subject": subject[:300], "issuer": issuer[:300],
            "self_signed": subject == issuer,
            "not_after": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                       time.gmtime(not_after)),
            "days_remaining": int((not_after - now) // 86400)}


def active_scan(inventory: dict, target: str = "127.0.0.1",
                ports=None, apply: bool = False, timeout: float = 1.0,
                allowlist=None, tls_ports=None,
                risky_ports=None) -> dict:
    """Opt-in safe active checks: TCP connect and TLS handshake only."""
    inv = inventory if inventory.get("schema") else normalize_inventory(
        inventory)
    if not _target_allowed(target, allowlist):
        return {"ok": False,
                "error": "active target is not loopback or in the allowlist"}
    if ports:
        candidates = sorted({_int(p) for p in ports if _int(p) and
                             1 <= _int(p) <= 65535})[:MAX_ACTIVE_PORTS]
    else:
        candidates = sorted({p["port"] for p in inv.get("ports") or []
                             if isinstance(p, dict) and p.get("port")})[
            :MAX_ACTIVE_PORTS]
    tls_set = {_int(p) for p in (tls_ports or DEFAULT_TLS_PORTS) if _int(p)}
    risky_set = set(risky_ports or RISKY_PORTS)
    plan = {"target": target, "ports": candidates, "tls_ports":
            sorted(set(candidates) & tls_set), "timeout": timeout,
            "max_ports": MAX_ACTIVE_PORTS,
            "actions": ["tcp_connect", "tls_handshake"]}
    if not apply:
        return {"ok": True, "dry_run": True, "plan": plan}
    results = []
    findings = []
    for port in candidates:
        entry = {"port": port, "open": False}
        try:
            sock = socket.create_connection((target, port), timeout=timeout)
            entry["open"] = True
            sock.close()
        except OSError as exc:
            entry["error"] = str(exc)[:120]
        results.append(entry)
        if not entry["open"]:
            continue
        if port in risky_set:
            findings.append(_finding(
                "active_port_open", "medium", 5,
                f"Active check: risky port {port} accepts TCP connections",
                f"{target}:{port} accepted a TCP connection during an "
                "authorized safe active check.",
                {"target": target, "port": port},
                "Restrict the listener to management networks or disable it.",
                ["T1046"], category="active"))
        if port in tls_set:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            try:
                with socket.create_connection((target, port),
                                              timeout=timeout) as raw, \
                        context.wrap_socket(raw, server_hostname=target) as tls:
                    version = tls.version()
                    cipher = tls.cipher()
                    der = tls.getpeercert(binary_form=True)
                entry["tls"] = {"version": version,
                                "cipher": cipher[0] if cipher else None}
                if version in ("SSLv3", "TLSv1", "TLSv1.1"):
                    findings.append(_finding(
                        "active_weak_tls", "high", 8,
                        f"Active check: weak TLS protocol {version}",
                        f"{target}:{port} negotiated {version}.",
                        {"target": target, "port": port, "version": version},
                        "Disable TLS 1.0/1.1 and require TLS 1.2 or 1.3.",
                        ["T1040"], category="active"))
                if der:
                    cert = _parse_certificate(der)
                    entry["certificate"] = cert
                    if cert["self_signed"]:
                        findings.append(_finding(
                            "active_self_signed_cert", "medium", 4,
                            "Active check: self-signed TLS certificate",
                            f"{target}:{port} presents a self-signed "
                            f"certificate ({cert['subject']}).",
                            {"target": target, "port": port, "cert": cert},
                            "Use a certificate from a trusted enterprise CA.",
                            ["T1587.003"], category="active"))
                    if cert["days_remaining"] < 0:
                        findings.append(_finding(
                            "active_cert_expiring", "critical", 9,
                            "Active check: TLS certificate expired",
                            f"{target}:{port} certificate expired "
                            f"{abs(cert['days_remaining'])} days ago.",
                            {"target": target, "port": port, "cert": cert},
                            "Renew the certificate immediately.",
                            ["T1587.003"], category="active"))
                    elif cert["days_remaining"] <= 30:
                        findings.append(_finding(
                            "active_cert_expiring", "high", 7,
                            "Active check: TLS certificate expires soon",
                            f"{target}:{port} expires in "
                            f"{cert['days_remaining']} days.",
                            {"target": target, "port": port, "cert": cert},
                            "Renew the certificate before expiry.",
                            ["T1587.003"], category="active"))
            except (OSError, ssl.SSLError, ValueError) as exc:
                entry["tls_error"] = str(exc)[:160]
    return {"ok": True, "dry_run": False, "target": target,
            "results": results,
            "findings": _dedupe(findings),
            "summary": {"checked": len(candidates),
                        "open": sum(1 for item in results if item["open"]),
                        "findings": len(findings)}}


# -- report --------------------------------------------------------------

def build_report(inventory: dict, feed: dict | None = None,
                 active: dict | None = None, host: str | None = None) -> dict:
    inv = inventory if inventory.get("schema") else normalize_inventory(
        inventory)
    config = config_findings(inv)
    paths = attack_paths(inv)
    exposure = exposure_findings(inv, feed) if feed else []
    active_findings = (active or {}).get("findings") or []
    findings = _dedupe(config + paths["findings"] + exposure + active_findings)
    risk = min(100, sum(SEVERITY_WEIGHTS.get(item["severity"], 0)
                        for item in findings))
    grade = ("critical" if risk >= 75 else "high" if risk >= 50 else
             "medium" if risk >= 25 else "low" if risk > 0 else "none")
    summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        summary[item["severity"]] = summary.get(item["severity"], 0) + 1
    remediation = [{"id": item["id"], "severity": item["severity"],
                    "title": item["title"], "action": item["remediation"]}
                   for item in findings[:25] if item["remediation"]]
    report = {
        "schema": SCHEMA_REPORT, "generated_at": _now(),
        "host": host or inv.get("host"),
        "risk_score": risk, "grade": grade, "summary": summary,
        "findings": findings,
        "remediation": remediation,
        "inventory_summary": {
            "software": len(inv.get("software") or []),
            "patches": len(inv.get("patches") or []),
            "services": len(inv.get("services") or []),
            "ports": len(inv.get("ports") or []),
            "local_admins": len(inv.get("local_admins") or []),
            "shares": len(inv.get("shares") or []),
            "scheduled_tasks": len(inv.get("scheduled_tasks") or []),
        },
        "attack_paths": {"nodes": paths["graph"]["node_count"],
                         "edges": paths["graph"]["edge_count"],
                         "findings": len(paths["findings"])},
        "active": {"checked": (active or {}).get("summary", {}).get("checked", 0),
                   "open": (active or {}).get("summary", {}).get("open", 0)},
        "limits": ["passive-first; no exploitation or brute force",
                   "point-in-time inventory; re-run after changes"],
    }
    return report


def _assess_dir(root) -> Path:
    return agentstate.base(root) / "assess"


def seal_artifact(doc: dict, private_key=None) -> dict:
    body = {key: value for key, value in doc.items()
            if key not in ("integrity", "signature")}
    doc = dict(body)
    doc["integrity"] = {"sha256":
                        hashlib.sha256(signing.canonical(body)).hexdigest()}
    if private_key:
        doc = signing.seal(doc, private_key, field="signature")
    return doc


def verify_artifact(doc: dict, public_key=None) -> bool:
    if not isinstance(doc, dict) or not isinstance(doc.get("integrity"), dict):
        return False
    stored = doc["integrity"].get("sha256")
    body = {key: value for key, value in doc.items()
            if key not in ("integrity", "signature")}
    if hashlib.sha256(signing.canonical(body)).hexdigest() != stored:
        return False
    if public_key:
        return signing.verify(doc, public_key, field="signature")
    return True


def save_inventory(root, inventory: dict, private_key=None) -> dict:
    directory = _assess_dir(root)
    directory.mkdir(parents=True, exist_ok=True)
    doc = seal_artifact(inventory, private_key)
    agentstate.write_json(directory / "inventory.json", doc)
    return {"ok": True, "path": str(directory / "inventory.json"),
            "bytes": (directory / "inventory.json").stat().st_size,
            "sha256": doc["integrity"]["sha256"],
            "host": doc.get("host")}


def load_inventory(root, public_key=None) -> dict | None:
    doc = agentstate.read_json(_assess_dir(root) / "inventory.json", None)
    if not isinstance(doc, dict):
        return None
    if not verify_artifact(doc, public_key=public_key):
        raise ValueError("inventory integrity or signature failed")
    return doc


def save_report(root, report: dict, private_key=None) -> dict:
    directory = _assess_dir(root)
    directory.mkdir(parents=True, exist_ok=True)
    doc = seal_artifact(report, private_key)
    target = directory / "report.json"
    agentstate.write_json(target, doc)
    history = directory / "history.jsonl"
    row = {"ts": doc.get("generated_at"), "host": doc.get("host"),
           "risk_score": doc.get("risk_score"), "grade": doc.get("grade"),
           "summary": doc.get("summary"),
           "report_sha256": doc["integrity"]["sha256"]}
    with agentstate.lock(directory / ".assess.lock", stale=60):
        lines = []
        if history.exists():
            lines = history.read_text(encoding="utf-8",
                                      errors="replace").splitlines()[-200:]
        lines.append(json.dumps(row, sort_keys=True))
        history.write_text("\n".join(lines[-200:]) + "\n", encoding="utf-8")
    return {"ok": True, "path": str(target),
            "sha256": doc["integrity"]["sha256"],
            "risk_score": doc.get("risk_score"), "grade": doc.get("grade")}


def status(root, public_key=None) -> dict:
    directory = _assess_dir(root)
    inv_path = directory / "inventory.json"
    rep_path = directory / "report.json"
    out = {"ok": True, "inventory": None, "report": None}
    if inv_path.exists():
        doc = agentstate.read_json(inv_path, None)
        out["inventory"] = {
            "exists": True,
            "valid": bool(isinstance(doc, dict) and verify_artifact(
                doc, public_key=public_key)),
            "host": doc.get("host") if isinstance(doc, dict) else None,
            "collected_at": doc.get("collected_at") if isinstance(
                doc, dict) else None,
        }
    if rep_path.exists():
        doc = agentstate.read_json(rep_path, None)
        out["report"] = {
            "exists": True,
            "valid": bool(isinstance(doc, dict) and verify_artifact(
                doc, public_key=public_key)),
            "risk_score": doc.get("risk_score") if isinstance(doc, dict) else None,
            "grade": doc.get("grade") if isinstance(doc, dict) else None,
            "generated_at": doc.get("generated_at") if isinstance(
                doc, dict) else None,
            "summary": doc.get("summary") if isinstance(doc, dict) else None,
        }
    return out
