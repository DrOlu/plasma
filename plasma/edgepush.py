"""Push the expiring blocklist to edge enforcement points (loop closure).

Closing the loop on an edge node means a finding that names a source address
does not stop at ``blocklist.json``: the active entries are reconciled into
the enforcement point that actually sees traffic — nginx ``deny``, ModSecurity
``@ipMatch`` rules, HAProxy ``src -f`` file or live runtime map, IIS
``ipSecurity`` (appcmd), Windows Firewall (``PlasmaBlocklist*`` rules),
CrowdSec decisions CSV or direct LAPI alerts, Cloudflare IP Lists, and AWS
WAFv2 IPSets. Requests stay bounded and deterministic: no raw log lake; cloud
targets are opt-in and send only the blocklist delta.

Guarantees:

* dry-run by default; ``apply=True`` (CLI ``--apply``) is required to change
  any target;
* file targets: deterministic content, atomic replace, backup, optional
  ``test_cmd`` then ``reload_cmd``; any failure rolls the file back;
* API targets: only the difference against the last applied state is sent,
  and a verification query checks the desired set is present;
* the kill switch blocks every apply;
* state (``edgepush-state.json``) and an append-only journal
  (``edgepush-journal.jsonl``) live under ``--root``; ``restore`` puts the
  previous applied state back and reloads;
* ``verify`` compares each target with the current blocklist (drift check);
* ``enforce`` calls :func:`auto_sync` after an automatic ``block_ip`` or
  auto-undo, so configured edge targets move with the blocklist.

Targets are configured in ``config.json``::

    {
      "blocklist": {
        "targets": [
          {"name": "edge-nginx", "type": "nginx",
           "path": "/etc/nginx/conf.d/plasma-blocklist.conf",
           "test_cmd": ["nginx", "-t"],
           "reload_cmd": ["nginx", "-s", "reload"]},
          {"name": "edge-haproxy", "type": "haproxy",
           "path": "/etc/haproxy/plasma-blocklist.lst"},
          {"name": "haproxy-live", "type": "haproxy_runtime",
           "socket": "/var/run/haproxy/admin.sock",
           "map": "/etc/haproxy/plasma-blocklist.map"},
          {"name": "waf-modsec", "type": "modsecurity",
           "path": "/etc/nginx/modsec/plasma-blocklist.conf",
           "test_cmd": ["nginx", "-t"],
           "reload_cmd": ["nginx", "-s", "reload"]},
          {"name": "host-fw", "type": "windows_firewall",
           "rule": "PlasmaBlocklist"},
          {"name": "iis", "type": "iis"},
          {"name": "crowdsec", "type": "crowdsec",
           "path": "C:\\ProgramData\\Plasma\\crowdsec-decisions.csv"},
          {"name": "crowdsec-lapi", "type": "crowdsec_lapi",
           "url": "http://127.0.0.1:8080",
           "api_key_env": "PLASMA_CROWDSEC_API_KEY"},
          {"name": "cf-list", "type": "cloudflare",
           "account_id": "...", "list_id": "...",
           "api_token_env": "PLASMA_CLOUDFLARE_API_TOKEN"},
          {"name": "aws-waf", "type": "aws_waf",
           "region": "us-east-1", "ipset_name": "...", "ipset_id": "..."}
        ]
      }
    }
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.parse
from pathlib import Path

from . import agentstate, blocklist, edgeapi

SCHEMA = 1
STATE_FILE = "edgepush-state.json"
JOURNAL_FILE = "edgepush-journal.jsonl"
BACKUP_DIR = "edgepush-backups"
TARGET_TYPES = ("windows_firewall", "nginx", "haproxy", "haproxy_runtime",
                "modsecurity", "iis", "crowdsec", "crowdsec_lapi",
                "cloudflare", "aws_waf")
FILE_RENDERERS = ("nginx", "haproxy", "crowdsec", "modsecurity")
REMOTE_TARGETS = ("haproxy_runtime", "crowdsec_lapi", "cloudflare", "aws_waf")
DEFAULT_RULE = "PlasmaBlocklist"
DEFAULT_CHUNK = 100
DEFAULT_TIMEOUT = 30


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _hash(text: str) -> str:
    import hashlib
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------

def _config(root) -> dict:
    path = Path(root) / "config.json"
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _expand_cmd(value):
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        cmd = [str(x) for x in value if str(x) != ""]
        return cmd or None
    text = str(value).strip()
    if not text:
        return None
    try:
        cmd = shlex.split(text, posix=(os.name != "nt"))
    except ValueError:
        cmd = [text]
    return cmd or None


def _default_test_cmd(ttype: str):
    if ttype == "nginx":
        return ["nginx", "-t"]
    return None


def _default_reload_cmd(ttype: str, target: dict):
    if ttype == "nginx":
        return ["nginx", "-s", "reload"]
    if ttype == "haproxy":
        return ["systemctl", "reload", "haproxy"]
    if ttype == "crowdsec":
        return ["cscli", "decisions", "import", "-i", str(target.get("path") or "")]
    return None


def configured_targets(root):
    """Return ``(targets, errors)`` from ``config.json``'s blocklist.targets.

    Invalid entries are reported in ``errors`` instead of silently ignored.
    Disabled targets (``"enabled": false``) are skipped.
    """
    cfg = _config(root)
    block = cfg.get("blocklist") if isinstance(cfg.get("blocklist"), dict) else {}
    raw = block.get("targets")
    targets: list[dict] = []
    errors: list[str] = []
    if raw is None:
        return targets, errors
    if not isinstance(raw, list):
        return [], ["blocklist.targets must be a list"]
    seen: set[str] = set()
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            errors.append(f"target #{idx + 1}: not an object")
            continue
        if item.get("enabled") is False:
            continue
        ttype = str(item.get("type") or "").strip().lower()
        name = str(item.get("name") or f"{ttype or 'target'}-{idx + 1}").strip()
        if ttype not in TARGET_TYPES:
            errors.append(
                f"{name}: unknown type {ttype!r} (use {', '.join(TARGET_TYPES)})")
            continue
        if name in seen:
            errors.append(f"{name}: duplicate target name")
            continue
        if ttype in FILE_RENDERERS and not str(item.get("path") or "").strip():
            errors.append(f"{name}: {ttype} target needs 'path'")
            continue
        if ttype == "haproxy_runtime" and (
                not str(item.get("socket") or "").strip()
                or not str(item.get("map") or "").strip()):
            errors.append(f"{name}: haproxy_runtime target needs 'socket' and 'map'")
            continue
        if ttype == "crowdsec_lapi":
            url = str(item.get("url") or "").strip()
            parsed = urllib.parse.urlsplit(url) if url else None
            if (not parsed or parsed.scheme not in ("http", "https")
                    or not parsed.netloc):
                errors.append(f"{name}: crowdsec_lapi target needs http(s) 'url'")
                continue
        if ttype == "cloudflare" and (
                not str(item.get("account_id") or "").strip()
                or not str(item.get("list_id") or "").strip()):
            errors.append(
                f"{name}: cloudflare target needs 'account_id' and 'list_id'")
            continue
        if ttype == "aws_waf":
            if (not str(item.get("ipset_name") or "").strip()
                    or not str(item.get("ipset_id") or "").strip()
                    or not str(item.get("region") or "").strip()):
                errors.append(
                    f"{name}: aws_waf target needs 'region', 'ipset_name' and 'ipset_id'")
                continue
            scope = str(item.get("scope") or "REGIONAL").strip().upper()
            if scope not in ("REGIONAL", "CLOUDFRONT"):
                errors.append(f"{name}: aws_waf scope must be REGIONAL or CLOUDFRONT")
                continue
        target = dict(item)
        target["type"] = ttype
        target["name"] = name
        try:
            timeout = int(item.get("timeout") or DEFAULT_TIMEOUT)
        except (TypeError, ValueError):
            timeout = DEFAULT_TIMEOUT
        target["timeout"] = max(1, min(timeout, 600))
        try:
            chunk = int(item.get("chunk_size") or DEFAULT_CHUNK)
        except (TypeError, ValueError):
            chunk = DEFAULT_CHUNK
        target["chunk_size"] = max(1, min(chunk, 1000))
        target["rule"] = str(item.get("rule") or DEFAULT_RULE).strip()[:80] or DEFAULT_RULE
        target["test_cmd"] = (_expand_cmd(item["test_cmd"])
                              if "test_cmd" in item
                              else _default_test_cmd(ttype))
        target["reload_cmd"] = (_expand_cmd(item["reload_cmd"])
                                if "reload_cmd" in item
                                else _default_reload_cmd(ttype, target))
        if ttype == "cloudflare":
            target["comment_prefix"] = str(
                item.get("comment_prefix") or "plasma")[:40] or "plasma"
        if ttype == "crowdsec_lapi":
            target["scenario"] = str(
                item.get("scenario") or "plasma/edge/blocklist")[:120]
            target["origin"] = str(item.get("origin") or "plasma")[:80]
        if ttype == "aws_waf":
            target["scope"] = str(item.get("scope") or "REGIONAL").strip().upper()
        seen.add(name)
        targets.append(target)
    return targets, errors


def _select(targets: list[dict], names) -> list[dict]:
    if names is None or names == "" or names == []:
        return list(targets)
    if isinstance(names, str):
        wanted = {part.strip() for part in names.split(",") if part.strip()}
    else:
        wanted = {str(part).strip() for part in names if str(part).strip()}
    return [t for t in targets if t["name"] in wanted]


# ---------------------------------------------------------------------------
# state + journal
# ---------------------------------------------------------------------------

def state_path(root) -> Path:
    return Path(root) / STATE_FILE


def journal_path(root) -> Path:
    return Path(root) / JOURNAL_FILE


def _load_state(root) -> dict:
    data = agentstate.read_json(state_path(root), {}) or {}
    if not isinstance(data, dict) or not isinstance(data.get("targets"), dict):
        return {"schema": SCHEMA, "targets": {}}
    return data


def _save_state(root, data: dict) -> None:
    data["schema"] = SCHEMA
    agentstate.write_json(state_path(root), data)


def _update_state(root, name: str, record: dict) -> None:
    lock = state_path(root).with_suffix(".lock")
    with agentstate.lock(lock, stale=60):
        state = _load_state(root)
        state["targets"][name] = record
        state["targets"] = dict(sorted(state["targets"].items()))
        _save_state(root, state)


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


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------

def render(target: dict, entries: list[dict]) -> str:
    """Deterministic target content for file targets (no timestamps)."""
    ttype = target["type"]
    values = [str(e["value"]) for e in entries]
    if ttype == "nginx":
        lines = [(f"# plasma blocklist - managed by plasma edge blocklist push "
                  f"({len(values)} entries; do not edit)")]
        lines.extend(f"deny {value};" for value in values)
        return "\n".join(lines) + "\n"
    if ttype == "haproxy":
        # one IP/CIDR per line for: http-request deny if { src -f <file> }
        return "".join(f"{value}\n" for value in values)
    if ttype == "crowdsec":
        return blocklist.crowdsec_csv(entries)
    if ttype == "modsecurity":
        lines = [(f"# plasma blocklist - managed by plasma edge blocklist push "
                  f"({len(values)} entries; do not edit)")]
        chunk = max(1, int(target.get("chunk_size") or DEFAULT_CHUNK))
        for index in range(0, len(values), chunk):
            group = values[index:index + chunk]
            rule_id = 9001001 + index // chunk
            lines.append(
                'SecRule REMOTE_ADDR "@ipMatch ' + ",".join(group) + '" '
                f'\"id:{rule_id},phase:1,deny,status:403,log,'
                "msg:'Plasma blocklist'\"")
        return "\n".join(lines) + "\n"
    return ""


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def _default_runner(argv, timeout: int = DEFAULT_TIMEOUT) -> dict:
    try:
        proc = subprocess.run(
            [str(part) for part in argv], capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout, check=False)
        return {"rc": proc.returncode, "stdout": proc.stdout or "",
                "stderr": proc.stderr or ""}
    except subprocess.TimeoutExpired:
        return {"rc": 124, "stdout": "", "stderr": "command timed out",
                "error": "timeout"}
    except OSError as exc:
        return {"rc": 127, "stdout": "", "stderr": str(exc), "error": str(exc)}


def _rc(result) -> int:
    if not isinstance(result, dict):
        return 1
    try:
        return int(result.get("rc") if result.get("rc") is not None else 1)
    except (TypeError, ValueError):
        return 1


def _ok_result(result) -> bool:
    return (isinstance(result, dict) and not result.get("error")
            and _rc(result) == 0)


def _detail(result, limit: int = 240) -> str:
    if not isinstance(result, dict):
        return "no result"
    text = str(result.get("stderr") or result.get("error") or
               result.get("stdout") or "")
    return text.strip()[:limit]


def _powershell_argv(script: str) -> list[str]:
    exe = shutil.which("powershell.exe") or shutil.which("pwsh") or "powershell.exe"
    return [exe, "-NoProfile", "-NonInteractive", "-Command", script]


def _ps_quote(value) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _resolve_secret(target: dict, field: str, env_field: str,
                    file_field: str, default_env: str) -> str:
    literal = str(target.get(field) or "").strip()
    if literal:
        return literal
    file_path = str(target.get(file_field) or "").strip()
    if file_path:
        try:
            value = Path(file_path).read_text(encoding="utf-8-sig").strip()
            if value:
                return value
        except OSError:
            pass
    env_name = str(target.get(env_field) or default_env).strip() or default_env
    return str(os.environ.get(env_name) or "").strip()


def _client_for(target: dict, clients=None):
    if isinstance(clients, dict) and target["name"] in clients:
        return clients[target["name"]]
    ttype = target["type"]
    if ttype == "haproxy_runtime":
        return edgeapi.HaproxyRuntime(
            target["socket"], target["map"], target["timeout"])
    if ttype == "crowdsec_lapi":
        key = _resolve_secret(target, "api_key", "api_key_env",
                              "api_key_file", "PLASMA_CROWDSEC_API_KEY")
        if not key:
            raise edgeapi.EdgeApiError(
                "CrowdSec API key not configured (set api_key, api_key_file "
                "or PLASMA_CROWDSEC_API_KEY)")
        return edgeapi.CrowdSecLapi(
            target["url"], key, target.get("scenario") or
            "plasma/edge/blocklist", timeout=target["timeout"],
            origin=target.get("origin") or "plasma")
    if ttype == "cloudflare":
        token = _resolve_secret(target, "api_token", "api_token_env",
                                "api_token_file",
                                "PLASMA_CLOUDFLARE_API_TOKEN")
        if not token:
            raise edgeapi.EdgeApiError(
                "Cloudflare API token not configured (set api_token, "
                "api_token_file or PLASMA_CLOUDFLARE_API_TOKEN)")
        return edgeapi.CloudflareList(
            target["account_id"], target["list_id"], token,
            base_url=target.get("base_url") or
            "https://api.cloudflare.com/client/v4",
            timeout=target["timeout"],
            comment_prefix=target.get("comment_prefix") or "plasma")
    if ttype == "aws_waf":
        return edgeapi.AwsWafIpSet(
            target["ipset_name"], target["ipset_id"], target["region"],
            scope=target.get("scope") or "REGIONAL",
            endpoint=target.get("endpoint"), timeout=target["timeout"])
    raise edgeapi.EdgeApiError(f"no remote client for target type {ttype}")


def _haproxy_exact(values) -> tuple[list[str], list[str]]:
    exact, skipped = [], []
    for value in values:
        text = str(value)
        if "/" in text:
            skipped.append(text)
        elif text not in exact:
            exact.append(text)
    return exact, skipped


def _decision_query_ip(value: str) -> str:
    text = str(value or "").strip()
    if "/" in text:
        try:
            return str(ipaddress.ip_network(text, strict=False).network_address)
        except ValueError:
            return text
    return text


def _decision_matches(row: dict, value: str) -> bool:
    raw = str(row.get("value") or "").strip()
    if not raw:
        return False
    try:
        row_net = ipaddress.ip_network(raw, strict=False)
        want_net = ipaddress.ip_network(str(value), strict=False)
    except ValueError:
        return raw == str(value)
    if row_net.version != want_net.version:
        return False
    if str(row.get("scope") or "").lower() == "ip" and "/" not in str(value):
        return row_net.network_address == want_net.network_address
    return want_net.subnet_of(row_net)


def _entry_ids(row: dict):
    return row.get("id") if row.get("id") not in (None, "") else row.get("ID")


# ---------------------------------------------------------------------------
# file targets
# ---------------------------------------------------------------------------

def _read_target(path) -> tuple[str | None, bool]:
    p = Path(path)
    if not p.exists():
        return None, False
    return p.read_text(encoding="utf-8", errors="replace"), True


def _atomic_write(path, content: str) -> None:
    p = Path(path)
    if not p.parent.exists():
        raise OSError(f"parent directory does not exist: {p.parent}")
    fd, tmp = tempfile.mkstemp(prefix=p.name + ".", suffix=".tmp",
                               dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _restore_file(path, existing, existed: bool) -> None:
    p = Path(path)
    if existed:
        _atomic_write(p, existing if existing is not None else "")
    else:
        try:
            p.unlink()
        except FileNotFoundError:
            pass


def _write_backup(root, name: str, existing) -> str | None:
    if existing is None:
        return None
    backup_dir = Path(root) / BACKUP_DIR
    backup_dir.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", name)[:60] or "target"
    fd, path = tempfile.mkstemp(prefix=f"{safe}-", suffix=".bak",
                                dir=str(backup_dir))
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(existing)
    return path


# ---------------------------------------------------------------------------
# Windows firewall target
# ---------------------------------------------------------------------------

def _firewall_chunks(values: list[str], chunk: int) -> list[list[str]]:
    return [values[i:i + chunk] for i in range(0, len(values), chunk)]


def firewall_apply_script(base: str, values: list[str],
                          chunk: int = DEFAULT_CHUNK) -> str:
    """PowerShell that reconciles ``<base>*`` inbound block rules to values."""
    chunks = _firewall_chunks(list(values), chunk)
    lines = ["$ErrorActionPreference='Stop'", f"$prefix = {_ps_quote(base)}"]
    if not chunks:
        lines.append("Get-NetFirewallRule -DisplayName ($prefix + '*') "
                     "-ErrorAction SilentlyContinue | Remove-NetFirewallRule")
    else:
        lines.append("$rules = @{}")
        for index, group in enumerate(chunks):
            rule_name = base if index == 0 else f"{base}-{index + 1}"
            ips = ",".join(_ps_quote(v) for v in group)
            lines.append(f"$rules[{_ps_quote(rule_name)}] = @({ips})")
        lines.append(
            "Get-NetFirewallRule -DisplayName ($prefix + '*') "
            "-ErrorAction SilentlyContinue | Where-Object "
            "{ -not $rules.ContainsKey($_.DisplayName) } | Remove-NetFirewallRule")
        lines.append(
            "foreach ($name in @($rules.Keys)) { $ips = $rules[$name]; "
            "if (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue) "
            "{ Get-NetFirewallRule -DisplayName $name -ErrorAction Stop | "
            "Get-NetFirewallAddressFilter | Set-NetFirewallAddressFilter "
            "-RemoteAddress $ips -ErrorAction Stop | Out-Null } "
            "else { New-NetFirewallRule -DisplayName $name -Direction Inbound "
            "-Action Block -RemoteAddress $ips -Profile Any -ErrorAction Stop "
            "| Out-Null } }")
    lines.append("'ok'")
    return "; ".join(lines)


def firewall_query_script(base: str) -> str:
    return (
        "$ErrorActionPreference='Stop'; "
        f"$prefix = {_ps_quote(base)}; $addrs = @(); "
        "foreach ($r in @(Get-NetFirewallRule -DisplayName ($prefix + '*') "
        "-ErrorAction SilentlyContinue)) { "
        "$f = Get-NetFirewallRule -DisplayName $r.DisplayName | "
        "Get-NetFirewallAddressFilter; "
        "foreach ($a in @($f.RemoteAddress)) { if ($a) { $addrs += [string]$a } } }; "
        "$addrs | Sort-Object -Unique")


def _norm_addr(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        if "," in text:
            ip_part, mask = [p.strip() for p in text.split(",", 1)]
            net = ipaddress.ip_network(f"{ip_part}/{mask}", strict=False)
            if net.prefixlen == 32:
                return str(net.network_address)
            return f"{net.network_address}/{net.netmask}"
        if "/" in text:
            net = ipaddress.ip_network(text, strict=False)
            if net.version == 4:
                if net.prefixlen == 32:
                    return str(net.network_address)
                return f"{net.network_address}/{net.netmask}"
            if net.prefixlen == 128:
                return str(net.network_address)
            return str(net)
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text.lower()


def _parse_addr_lines(stdout: str) -> set[str]:
    out = set()
    for line in str(stdout or "").splitlines():
        for token in line.replace(",", " ").split():
            normalized = _norm_addr(token)
            if normalized:
                out.add(normalized)
    return out


# ---------------------------------------------------------------------------
# IIS ipSecurity target (appcmd)
# ---------------------------------------------------------------------------

def _iis_value(value: str) -> str:
    """ipSecurity spelling: CIDR v4 becomes 'network,mask'; others pass."""
    text = str(value or "").strip()
    if "/" in text:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return text
        if net.version == 4:
            return f"{net.network_address},{net.netmask}"
    return text


def iis_apply_script(add_values: list[str], remove_values: list[str]) -> str:
    lines = [
        "$ErrorActionPreference='Stop'",
        "$appcmd = Join-Path $env:windir 'system32\\inetsrv\\appcmd.exe'",
        "if (-not (Test-Path $appcmd)) { throw 'appcmd.exe not found (IIS not installed)' }",
    ]
    for value in remove_values:
        ip = _iis_value(value)
        lines.append(
            f"& $appcmd set config -section:system.webServer/security/ipSecurity "
            f"\"/-[ipAddress='{ip}']\" /commit:apphost | Out-Null; "
            f"if ($LASTEXITCODE -ne 0) {{ throw 'appcmd remove failed for {ip}' }}")
    for value in add_values:
        ip = _iis_value(value)
        lines.append(
            f"& $appcmd set config -section:system.webServer/security/ipSecurity "
            f"\"/+[ipAddress='{ip}',allowed='false']\" /commit:apphost | Out-Null; "
            f"if ($LASTEXITCODE -ne 0) {{ throw 'appcmd add failed for {ip}' }}")
    lines.append("'ok'")
    return "; ".join(lines)


def iis_query_script() -> str:
    return (
        "$ErrorActionPreference='Stop'; "
        "$appcmd = Join-Path $env:windir 'system32\\inetsrv\\appcmd.exe'; "
        "if (-not (Test-Path $appcmd)) { throw 'appcmd.exe not found (IIS not installed)' }; "
        "& $appcmd list config -section:system.webServer/security/ipSecurity /config:apphost")


def _parse_iis_addresses(stdout: str) -> set[str]:
    out = set()
    text = str(stdout or "")
    for match in re.finditer(r"""ipAddress=["']([^"']+)["']""", text, re.IGNORECASE):
        value = match.group(1).strip()
        if value:
            out.add(value.lower())
    return out


# ---------------------------------------------------------------------------
# kill switch
# ---------------------------------------------------------------------------

def _killswitch_engaged(root) -> bool:
    try:
        from . import killswitch
        return bool(killswitch.blocked(root, host=socket.gethostname(),
                                       risk="medium"))
    except Exception:  # noqa: BLE001 - fail closed? status() handles corrupt
        return True


# ---------------------------------------------------------------------------
# verification (read-only drift check)
# ---------------------------------------------------------------------------

def _entries(root) -> list[dict]:
    return blocklist.list_entries(root)["entries"]


def _verify_api(target: dict, run, desired: list[str], prev_state: dict,
                clients=None) -> dict:
    ttype = target["type"]
    timeout = target["timeout"]
    if ttype == "windows_firewall":
        if run is _default_runner and os.name != "nt":
            return {"state": "unknown",
                    "detail": "Windows Firewall query requires Windows"}
        res = run(_powershell_argv(firewall_query_script(target["rule"])), timeout)
        if not _ok_result(res):
            return {"state": "error", "detail": _detail(res)}
        actual = _parse_addr_lines(res.get("stdout") or "")
        wanted = {_norm_addr(v) for v in desired}
        if actual == wanted:
            return {"state": "in_sync", "actual": len(actual)}
        return {"state": "drifted", "actual": len(actual),
                "missing": sorted(wanted - actual)[:10],
                "extra": sorted(actual - wanted)[:10]}
    if ttype == "iis":
        if run is _default_runner and os.name != "nt":
            return {"state": "unknown",
                    "detail": "IIS appcmd query requires Windows"}
        res = run(_powershell_argv(iis_query_script()), timeout)
        if not _ok_result(res):
            return {"state": "error", "detail": _detail(res)}
        actual = _parse_iis_addresses(res.get("stdout") or "")
        wanted = {_iis_value(v).lower() for v in desired}
        applied = prev_state.get("applied") or []
        if not isinstance(applied, list):
            applied = []
        stale = {_iis_value(v).lower() for v in applied if v not in desired}
        missing = sorted(wanted - actual)
        lingering = sorted(stale & actual)
        if missing or lingering:
            return {"state": "drifted", "actual": len(actual),
                    "missing": missing[:10], "extra": lingering[:10]}
        return {"state": "in_sync", "actual": len(actual)}
    try:
        client = _client_for(target, clients)
        if ttype == "haproxy_runtime":
            exact, skipped = _haproxy_exact(desired)
            actual = set(client.show_map().keys())
            wanted = set(exact)
            prev_exact, _ = _haproxy_exact(
                prev_state.get("applied") if isinstance(
                    prev_state.get("applied"), list) else [])
            missing = sorted(wanted - actual)
            lingering = sorted((set(prev_exact) - wanted) & actual)
            base = {"actual": len(actual), "skipped_cidrs": len(skipped)}
            if missing or lingering:
                return {"state": "drifted", "missing": missing[:10],
                        "extra": lingering[:10], **base}
            return {"state": "in_sync", **base}
        if ttype == "crowdsec_lapi":
            managed_desired = 0
            missing = []
            for value in desired:
                rows = [row for row in client.managed_decisions(
                            _decision_query_ip(value))
                        if _decision_matches(row, value)]
                if rows:
                    managed_desired += 1
                else:
                    missing.append(value)
            applied = prev_state.get("applied") if isinstance(
                prev_state.get("applied"), list) else []
            lingering = []
            for value in applied:
                if value in desired:
                    continue
                rows = [row for row in client.managed_decisions(
                            _decision_query_ip(value))
                        if _decision_matches(row, value)]
                if rows:
                    lingering.append(value)
            if missing or lingering:
                return {"state": "drifted", "actual": managed_desired,
                        "missing": missing[:10], "extra": lingering[:10]}
            return {"state": "in_sync", "actual": managed_desired}
        if ttype == "cloudflare":
            summary = client.summary(
                [{"value": value} for value in desired])
            if summary["missing"] or summary["extra"]:
                return {"state": "drifted", "actual": summary["actual"],
                        "missing": summary["missing"][:10],
                        "extra": summary["extra"][:10]}
            return {"state": "in_sync", "actual": summary["actual"]}
        if ttype == "aws_waf":
            summary = client.summary(desired)
            if summary["missing"] or summary["extra"]:
                return {"state": "drifted", "actual": summary["actual"],
                        "missing": summary["missing"][:10],
                        "extra": summary["extra"][:10]}
            return {"state": "in_sync", "actual": summary["actual"]}
    except edgeapi.EdgeApiError as exc:
        return {"state": "error", "detail": str(exc)[:240]}
    return {"state": "unknown", "detail": f"no verifier for {ttype}"}


def verify(root, targets=None, runner=None, clients=None) -> dict:
    """Compare each configured target with the current active blocklist."""
    root = Path(root)
    configured, errors = configured_targets(root)
    selected = _select(configured, targets)
    state = _load_state(root)
    run = runner or _default_runner
    results = []
    for target in selected:
        entries = _entries(root)
        desired = [str(e["value"]) for e in entries]
        ttype = target["type"]
        prev = state["targets"].get(target["name"]) or {}
        item = {"name": target["name"], "type": ttype, "desired": len(desired)}
        if ttype in FILE_RENDERERS:
            content = render(target, entries)
            try:
                actual, exists = _read_target(target["path"])
            except OSError as exc:
                item.update({"state": "error", "error": str(exc)})
                results.append(item)
                continue
            if not exists:
                item.update({"state": "missing", "path": target["path"]})
            elif actual == content:
                item.update({"state": "in_sync", "path": target["path"]})
            else:
                item.update({"state": "drifted", "path": target["path"],
                             "desired_hash": _hash(content)[:16],
                             "actual_hash": _hash(actual or "")[:16]})
        else:
            check = _verify_api(target, run, desired, prev, clients=clients)
            item.update(check)
        results.append(item)
    ok = (not errors) and all(item.get("state") == "in_sync" for item in results)
    return {"ok": ok, "count": len(results), "results": results,
            "errors": errors}


# ---------------------------------------------------------------------------
# push (reconcile targets)
# ---------------------------------------------------------------------------

def _diff_values(desired: list[str], applied) -> tuple[list[str], list[str]]:
    if not isinstance(applied, list):
        applied = []
    applied_set = {str(v) for v in applied}
    desired_set = {str(v) for v in desired}
    added = [v for v in desired if v not in applied_set]
    removed = [str(v) for v in applied if str(v) not in desired_set]
    removed = list(dict.fromkeys(removed))
    return added, removed


def _record_from(target: dict, prev: dict) -> dict:
    record = {
        "type": target["type"],
        "ok": prev.get("ok"),
        "error": prev.get("error"),
        "applied": prev.get("applied") if isinstance(prev.get("applied"), list) else [],
        "previous_applied": prev.get("previous_applied"),
        "entries": prev.get("entries"),
        "applied_at": prev.get("applied_at"),
        "backup": prev.get("backup"),
        "backup_existed": prev.get("backup_existed"),
    }
    _identify_target(record, target)
    return record


def _safe_url(url) -> str:
    try:
        parsed = urllib.parse.urlsplit(str(url or ""))
        host = parsed.hostname or ""
        if parsed.port:
            host = f"{host}:{parsed.port}"
        return f"{parsed.scheme}://{host}" if parsed.scheme and host else ""
    except ValueError:
        return ""


def _identify_target(record: dict, target: dict) -> None:
    ttype = target["type"]
    if ttype in FILE_RENDERERS:
        record["path"] = target["path"]
    elif ttype == "windows_firewall":
        record["rule"] = target["rule"]
    elif ttype == "haproxy_runtime":
        record["socket"] = target["socket"]
        record["map"] = target["map"]
    elif ttype == "crowdsec_lapi":
        record["url"] = _safe_url(target["url"])
    elif ttype == "cloudflare":
        record["account_id"] = target["account_id"]
        record["list_id"] = target["list_id"]
    elif ttype == "aws_waf":
        record["region"] = target["region"]
        record["ipset_name"] = target["ipset_name"]
        record["ipset_id"] = target["ipset_id"]
        record["scope"] = target.get("scope") or "REGIONAL"


def _push_file(root, target, entries, desired, prev_state, run, apply, reason,
               trigger):
    name = target["name"]
    ttype = target["type"]
    path = target["path"]
    content = render(target, entries)
    content_hash = _hash(content)
    prev_applied = (prev_state.get("applied")
                    if isinstance(prev_state.get("applied"), list) else [])
    added, removed = _diff_values(desired, prev_applied)
    base_item = {"name": name, "type": ttype, "path": path,
                 "entries": len(desired), "added_count": len(added),
                 "removed_count": len(removed), "added": added[:50],
                 "removed": removed[:50]}
    try:
        existing, existed = _read_target(path)
    except OSError as exc:
        error = str(exc)
        if apply:
            record = _record_from(target, prev_state)
            record.update({"ok": False, "error": error, "last_attempt_at": _now()})
            _update_state(root, name, record)
            _append_journal(root, {"target": name, "type": ttype,
                                   "action": "apply", "ok": False,
                                   "error": error, "reason": reason,
                                   "trigger": trigger})
        return {"ok": False, "status": "error", "error": error, **base_item}
    in_sync = bool(existed and existing == content)
    commands = [cmd for cmd in (target.get("test_cmd"), target.get("reload_cmd"))
                if cmd]
    if not apply:
        return {"ok": True, "status": "dry-run", "changed": not in_sync,
                "in_sync": in_sync, "content_hash": content_hash[:16],
                "commands": commands, **base_item}
    if in_sync:
        record = _record_from(target, prev_state)
        record.update({"ok": True, "error": None, "in_sync": True,
                       "entries": len(desired), "applied": desired,
                       "content_hash": content_hash,
                       "checked_at": _now()})
        _update_state(root, name, record)
        return {"ok": True, "status": "in_sync", "changed": False,
                "in_sync": True, "content_hash": content_hash[:16], **base_item}

    backup = _write_backup(root, name, existing if existed else None)
    try:
        _atomic_write(path, content)
    except OSError as exc:
        error = str(exc)
        record = _record_from(target, prev_state)
        record.update({"ok": False, "error": error, "last_attempt_at": _now()})
        _update_state(root, name, record)
        _append_journal(root, {"target": name, "type": ttype,
                               "action": "apply", "ok": False,
                               "error": error, "reason": reason,
                               "trigger": trigger})
        return {"ok": False, "status": "error", "error": error, **base_item}

    steps = []
    failure = None
    test_cmd = target.get("test_cmd")
    reload_cmd = target.get("reload_cmd")
    if test_cmd:
        res = run(test_cmd, target["timeout"])
        steps.append({"cmd": test_cmd, "rc": _rc(res), "ok": _ok_result(res)})
        if not _ok_result(res):
            failure = f"test command failed (rc {_rc(res)}): {_detail(res)}"
    reload_ok = False
    if failure is None and reload_cmd:
        res = run(reload_cmd, target["timeout"])
        reload_ok = _ok_result(res)
        steps.append({"cmd": reload_cmd, "rc": _rc(res), "ok": reload_ok})
        if not reload_ok:
            failure = f"reload command failed (rc {_rc(res)}): {_detail(res)}"
    if failure:
        _restore_file(path, existing, existed)
        rollback_ok = True
        if reload_ok and reload_cmd:
            res = run(reload_cmd, target["timeout"])
            rollback_ok = _ok_result(res)
            steps.append({"cmd": reload_cmd, "rc": _rc(res),
                          "ok": rollback_ok, "rollback": True})
        error = failure + "; file rolled back" + (
            "" if rollback_ok or not reload_ok else "; rollback reload failed")
        record = _record_from(target, prev_state)
        record.update({"ok": False, "error": error, "last_attempt_at": _now(),
                       "backup": backup, "backup_existed": existed,
                       "steps": steps})
        _update_state(root, name, record)
        _append_journal(root, {"target": name, "type": ttype,
                               "action": "apply", "ok": False, "error": error,
                               "backup": backup, "reason": reason,
                               "trigger": trigger, "steps": steps})
        return {"ok": False, "status": "failed", "error": error,
                "backup": backup, "steps": steps, **base_item}

    test_rc = steps[0]["rc"] if steps and steps[0].get("cmd") == test_cmd else None
    reload_rc = None
    for step in steps:
        if step.get("cmd") == reload_cmd and not step.get("rollback"):
            reload_rc = step.get("rc")
    record = {
        "type": ttype, "path": path, "ok": True, "error": None,
        "in_sync": True, "entries": len(desired), "applied": desired,
        "previous_applied": prev_applied, "content_hash": content_hash,
        "backup": backup, "backup_existed": existed,
        "applied_at": _now(), "test_rc": test_rc, "reload_rc": reload_rc,
        "steps": steps,
    }
    _update_state(root, name, record)
    _append_journal(root, {"target": name, "type": ttype, "action": "apply",
                           "ok": True, "added": added[:50],
                           "added_count": len(added), "removed": removed[:50],
                           "removed_count": len(removed),
                           "entries": len(desired), "backup": backup,
                           "content_hash": content_hash, "reason": reason,
                           "trigger": trigger})
    return {"ok": True, "status": "applied", "changed": True,
            "in_sync": True, "backup": backup, "steps": steps,
            "content_hash": content_hash[:16], **base_item}


def _remote_fail(root, target, prev_state, error, reason, trigger, base_item,
                 action="apply", steps=None):
    name = target["name"]
    ttype = target["type"]
    record = _record_from(target, prev_state)
    record.update({"ok": False, "error": error, "last_attempt_at": _now()})
    if steps:
        record["steps"] = steps
    _update_state(root, name, record)
    jrow = {"target": name, "type": ttype, "action": action, "ok": False,
            "error": error, "reason": reason, "trigger": trigger}
    if steps:
        jrow["steps"] = steps
    _append_journal(root, jrow)
    out = {"ok": False, "status": "failed", "error": error, **base_item}
    if steps:
        out["steps"] = steps
    return out


def _push_remote(root, target, entries, desired, prev_state, apply, reason,
                 trigger, clients=None):
    name = target["name"]
    ttype = target["type"]
    prev_applied = (prev_state.get("applied")
                    if isinstance(prev_state.get("applied"), list) else [])
    added, removed = _diff_values(desired, prev_applied)
    base_item = {"name": name, "type": ttype, "entries": len(desired),
                 "added_count": len(added), "removed_count": len(removed),
                 "added": added[:50], "removed": removed[:50]}
    if ttype == "haproxy_runtime":
        _, skipped = _haproxy_exact(desired)
        if skipped:
            base_item["skipped_cidrs"] = len(skipped)
    if not apply:
        # Dry-run is state-only: no network call, no secret required.
        return {"ok": True, "status": "dry-run",
                "changed": bool(added or removed),
                "in_sync": not added and not removed,
                "plan": {"add": added[:50], "remove": removed[:50]},
                "commands": [], **base_item}
    try:
        client = _client_for(target, clients)
    except edgeapi.EdgeApiError as exc:
        return _remote_fail(root, target, prev_state, str(exc), reason,
                            trigger, base_item)
    steps = []
    try:
        if ttype == "haproxy_runtime":
            exact, skipped = _haproxy_exact(desired)
            actual = set(client.show_map().keys())
            wanted = set(exact)
            prev_exact, _ = _haproxy_exact(prev_applied)
            missing = [v for v in exact if v not in actual]
            stale = [v for v in prev_exact if v not in wanted and v in actual]
            for value in missing:
                client.add(value, "1")
                steps.append({"op": "add", "key": value, "ok": True})
            for value in stale:
                client.delete(value)
                steps.append({"op": "del", "key": value, "ok": True})
            changed = bool(missing or stale)
            applied_values = exact
            if skipped:
                base_item["skipped_cidrs"] = len(skipped)
        elif ttype == "cloudflare":
            summary = client.sync(entries)
            steps.append({"op": "sync", "created": summary["created"],
                          "deleted": summary["deleted"]})
            if summary["missing"] or summary["extra"]:
                raise edgeapi.EdgeApiError(
                    "Cloudflare verification failed: "
                    f"missing={len(summary['missing'])} "
                    f"extra={len(summary['extra'])}")
            changed = bool(summary["created"] or summary["deleted"])
            applied_values = desired
        elif ttype == "crowdsec_lapi":
            created = deleted = 0
            desired_set = [str(v) for v in desired]
            for entry in entries:
                value = str(entry.get("value") or "")
                rows = [row for row in client.managed_decisions(
                            _decision_query_ip(value))
                        if _decision_matches(row, value)]
                if not rows:
                    client.create_alert(entry)
                    created += 1
            for value in prev_applied:
                value = str(value)
                if value in desired_set:
                    continue
                rows = [row for row in client.managed_decisions(
                            _decision_query_ip(value))
                        if _decision_matches(row, value)]
                for row in rows:
                    if client.delete_decision(_entry_ids(row)):
                        deleted += 1
            steps.append({"op": "sync", "created": created,
                          "deleted": deleted})
            changed = bool(created or deleted)
            applied_values = desired
        elif ttype == "aws_waf":
            current = client.get()
            before = sorted(str(a) for a in current.get("addresses") or [])
            wanted = client.desired(desired)
            changed = before != wanted
            if changed:
                result = client.sync(desired, current=current)
                steps.append({"op": "update", "changed": True,
                              "addresses": len(wanted)})
                _ = result
            else:
                steps.append({"op": "update", "changed": False,
                              "addresses": len(wanted)})
            applied_values = desired
        else:
            raise edgeapi.EdgeApiError(f"unsupported remote target {ttype}")
        check = _verify_api(target, None, desired,
                            {"applied": applied_values},
                            clients={target["name"]: client})
        if check.get("state") != "in_sync":
            error = ("verification failed: " + json.dumps(
                {k: v for k, v in check.items() if k != "state"}))
            return _remote_fail(root, target, prev_state, error, reason,
                                trigger, base_item, steps=steps)
        if not changed and prev_state.get("ok") and prev_applied == applied_values:
            record = _record_from(target, prev_state)
            record.update({"ok": True, "error": None, "in_sync": True,
                           "entries": len(desired), "applied": applied_values,
                           "checked_at": _now(), "steps": steps})
            if base_item.get("skipped_cidrs"):
                record["skipped_cidrs"] = base_item["skipped_cidrs"]
            _update_state(root, name, record)
            return {"ok": True, "status": "in_sync", "changed": False,
                    "in_sync": True, "steps": steps, **base_item}
        record = {
            "type": ttype, "ok": True, "error": None, "in_sync": True,
            "entries": len(desired), "applied": applied_values,
            "previous_applied": prev_applied,
            "content_hash": _hash("\n".join(applied_values)),
            "backup": None, "backup_existed": False,
            "applied_at": _now(), "steps": steps,
        }
        if base_item.get("skipped_cidrs"):
            record["skipped_cidrs"] = base_item["skipped_cidrs"]
        _identify_target(record, target)
        _update_state(root, name, record)
        _append_journal(root, {
            "target": name, "type": ttype, "action": "apply", "ok": True,
            "added": added[:50], "added_count": len(added),
            "removed": removed[:50], "removed_count": len(removed),
            "entries": len(desired), "reason": reason, "trigger": trigger,
            "steps": steps})
        return {"ok": True, "status": "applied", "changed": True,
                "in_sync": True, "steps": steps, **base_item}
    except edgeapi.EdgeApiError as exc:
        return _remote_fail(root, target, prev_state, str(exc)[:400], reason,
                            trigger, base_item, steps=steps)


def _push_api(root, target, desired, prev_state, run, apply, reason, trigger):
    name = target["name"]
    ttype = target["type"]
    prev_applied = (prev_state.get("applied")
                    if isinstance(prev_state.get("applied"), list) else [])
    added, removed = _diff_values(desired, prev_applied)
    base_item = {"name": name, "type": ttype, "entries": len(desired),
                 "added_count": len(added), "removed_count": len(removed),
                 "added": added[:50], "removed": removed[:50]}
    if ttype == "windows_firewall":
        base_item["rule"] = target["rule"]
        script = firewall_apply_script(target["rule"], desired,
                                       target["chunk_size"])
        unchanged = bool(prev_state.get("ok") and prev_applied == desired)
    else:
        script = iis_apply_script(added, removed) if (added or removed) else ""
        unchanged = bool(prev_state.get("ok") and not added and not removed)
    if not apply:
        return {"ok": True, "status": "dry-run", "changed": not unchanged,
                "in_sync": unchanged, "script": script,
                "commands": ([_powershell_argv(script)] if script else []),
                **base_item}
    if unchanged:
        record = _record_from(target, prev_state)
        record.update({"ok": True, "error": None, "in_sync": True,
                       "entries": len(desired), "applied": desired,
                       "checked_at": _now()})
        _update_state(root, name, record)
        return {"ok": True, "status": "in_sync", "changed": False,
                "in_sync": True, **base_item}
    if not script:
        # IIS with nothing to add/remove and no prior state: nothing to do
        record = {
            "type": ttype, "ok": True, "error": None, "in_sync": True,
            "entries": len(desired), "applied": desired,
            "previous_applied": prev_applied, "applied_at": _now(),
        }
        _update_state(root, name, record)
        return {"ok": True, "status": "in_sync", "changed": False,
                "in_sync": True, **base_item}
    res = run(_powershell_argv(script), target["timeout"])
    if not _ok_result(res):
        error = f"apply command failed (rc {_rc(res)}): {_detail(res)}"
        record = _record_from(target, prev_state)
        record.update({"ok": False, "error": error, "last_attempt_at": _now()})
        _update_state(root, name, record)
        _append_journal(root, {"target": name, "type": ttype,
                               "action": "apply", "ok": False, "error": error,
                               "reason": reason, "trigger": trigger})
        return {"ok": False, "status": "failed", "error": error, **base_item}
    check = _verify_api(target, run, desired, {
        "applied": desired if ttype == "windows_firewall" else prev_applied})
    if check.get("state") != "in_sync":
        error = ("verification failed: " + json.dumps(
            {k: v for k, v in check.items() if k != "state"}))
        record = _record_from(target, prev_state)
        record.update({"ok": False, "error": error, "last_attempt_at": _now()})
        _update_state(root, name, record)
        _append_journal(root, {"target": name, "type": ttype,
                               "action": "apply", "ok": False, "error": error,
                               "reason": reason, "trigger": trigger})
        return {"ok": False, "status": "failed", "error": error, **base_item}
    record = {
        "type": ttype, "ok": True, "error": None, "in_sync": True,
        "entries": len(desired), "applied": desired,
        "previous_applied": prev_applied,
        "content_hash": _hash("\n".join(desired)),
        "backup": None, "backup_existed": False, "applied_at": _now(),
    }
    if ttype == "windows_firewall":
        record["rule"] = target["rule"]
    _update_state(root, name, record)
    _append_journal(root, {"target": name, "type": ttype, "action": "apply",
                           "ok": True, "added": added[:50],
                           "added_count": len(added), "removed": removed[:50],
                           "removed_count": len(removed),
                           "entries": len(desired), "reason": reason,
                           "trigger": trigger})
    return {"ok": True, "status": "applied", "changed": True,
            "in_sync": True, **base_item}


def push(root, apply: bool = False, targets=None, runner=None, reason: str = "",
         trigger: str = "manual", clients=None) -> dict:
    """Reconcile configured blocklist targets (dry-run unless ``apply``)."""
    root = Path(root)
    configured, errors = configured_targets(root)
    if not configured and not errors:
        return {"ok": False, "error": "no blocklist targets configured",
                "types": list(TARGET_TYPES),
                "hint": ("add blocklist.targets to config.json — see "
                         "plasma edge blocklist push --help")}
    selected = _select(configured, targets)
    if targets and not selected:
        return {"ok": False,
                "error": f"no configured target matches {targets!r}",
                "configured": [t["name"] for t in configured],
                "errors": errors}
    if apply and _killswitch_engaged(root):
        return {"ok": False, "error": "kill switch is engaged — apply blocked",
                "killswitch": True, "results": []}
    run = runner or _default_runner
    entries = _entries(root)
    desired = [str(e["value"]) for e in entries]
    state = _load_state(root)
    results = []
    for target in selected:
        prev_state = state["targets"].get(target["name"]) or {}
        if target["type"] in FILE_RENDERERS:
            item = _push_file(root, target, entries, desired, prev_state,
                              run, apply, reason, trigger)
        elif target["type"] in ("windows_firewall", "iis"):
            item = _push_api(root, target, desired, prev_state, run, apply,
                             reason, trigger)
        else:
            item = _push_remote(root, target, entries, desired, prev_state,
                                apply, reason, trigger, clients=clients)
        results.append(item)
        if apply:
            state = _load_state(root)
    ok = (not errors) and all(item.get("ok") for item in results)
    return {"ok": ok, "mode": "apply" if apply else "dry-run",
            "at": _now(), "applied": sum(1 for r in results
                                         if r.get("status") == "applied"),
            "in_sync": sum(1 for r in results
                           if r.get("status") == "in_sync"),
            "failed": sum(1 for r in results if not r.get("ok")),
            "results": results, "errors": errors, "targets": len(results)}


def auto_sync(root, reason: str = "auto", runner=None, clients=None) -> dict:
    """Push automatically when targets are configured (used by enforce).

    Returns ``skipped: True`` when no targets exist so callers never fail on
    a host that has not opted into edge automation.
    """
    configured, errors = configured_targets(root)
    if not configured and not errors:
        return {"ok": True, "skipped": True, "configured": 0,
                "reason": "no blocklist targets configured"}
    result = push(root, apply=True, runner=runner, reason=reason,
                  trigger="auto", clients=clients)
    result["skipped"] = False
    return result


def _restore_remote(root, target, previous, current, clients=None):
    """Restore a remote/socket target to its previous applied value list."""
    entries = []
    ttl = max(1, int(target.get("restore_ttl_minutes") or 60))
    expires = time.time() + ttl * 60
    for value in previous:
        entries.append({"value": str(value), "reason": "restored",
                        "expires_epoch": expires})
    prev_state = {"applied": current if isinstance(current, list) else [],
                  "ok": True, "type": target["type"]}
    result = _push_remote(root, target, entries, [str(v) for v in previous],
                          prev_state, True, "restore", "restore",
                          clients=clients)
    if not result.get("ok"):
        return result
    name = target["name"]
    state = _load_state(root)
    record = state["targets"].get(name)
    if not isinstance(record, dict):
        record = {}
    record = dict(record)
    applied = record.get("applied") if isinstance(record.get("applied"), list) else list(previous)
    record.update({
        "ok": True, "error": None, "restored_at": _now(),
        "applied": applied, "previous_applied": current,
        "entries": len(applied),
    })
    _identify_target(record, target)
    _update_state(root, name, record)
    _append_journal(root, {"target": name, "type": target["type"],
                           "action": "restore", "ok": True,
                           "entries": len(applied), "trigger": "restore"})
    result["status"] = "restored"
    return result


# ---------------------------------------------------------------------------
# restore
# ---------------------------------------------------------------------------

def restore(root, target=None, apply: bool = False, runner=None, clients=None) -> dict:
    """Put the previous applied state back (file backup or previous list)."""
    root = Path(root)
    configured, errors = configured_targets(root)
    selected = _select(configured, target)
    if target and not selected:
        return {"ok": False, "error": f"no configured target matches {target!r}",
                "configured": [t["name"] for t in configured]}
    if not selected:
        return {"ok": False, "error": "no blocklist targets configured"}
    if apply and _killswitch_engaged(root):
        return {"ok": False, "error": "kill switch is engaged — restore blocked",
                "killswitch": True, "results": []}
    run = runner or _default_runner
    state = _load_state(root)
    results = []
    for item in selected:
        name = item["name"]
        ttype = item["type"]
        prev = state["targets"].get(name)
        if not isinstance(prev, dict) or not prev:
            results.append({"name": name, "type": ttype, "ok": False,
                            "error": "no previous state recorded for target"})
            continue
        if not apply:
            plan = {"name": name, "type": ttype, "status": "dry-run",
                    "ok": True, "would": "restore previous applied state"}
            if ttype in FILE_RENDERERS:
                plan["backup"] = prev.get("backup")
                plan["would_remove_file"] = bool(
                    prev.get("backup") is None and prev.get("backup_existed") is False)
            else:
                plan["previous_applied"] = prev.get("previous_applied") or []
            results.append(plan)
            continue
        if ttype in FILE_RENDERERS:
            path = item["path"]
            backup = prev.get("backup")
            try:
                current, current_exists = _read_target(path)
            except OSError as exc:
                current, current_exists = None, False
                _ = exc
            if backup:
                backup_path = Path(backup)
                if not backup_path.exists():
                    results.append({"name": name, "type": ttype, "ok": False,
                                    "error": f"backup missing: {backup}"})
                    continue
                restore_content = backup_path.read_text(encoding="utf-8",
                                                        errors="replace")
                restore_existed = True
            elif prev.get("backup_existed") is False:
                restore_content, restore_existed = None, False
            else:
                results.append({"name": name, "type": ttype, "ok": False,
                                "error": "no backup recorded to restore"})
                continue
            failure = None
            steps = []
            try:
                if restore_existed:
                    _atomic_write(path, restore_content or "")
                else:
                    try:
                        Path(path).unlink()
                    except FileNotFoundError:
                        pass
            except OSError as exc:
                failure = str(exc)
            if failure is None and item.get("test_cmd"):
                res = run(item["test_cmd"], item["timeout"])
                steps.append({"cmd": item["test_cmd"], "rc": _rc(res),
                              "ok": _ok_result(res)})
                if not _ok_result(res):
                    failure = f"test command failed (rc {_rc(res)}): {_detail(res)}"
            reload_ok = False
            if failure is None and item.get("reload_cmd"):
                res = run(item["reload_cmd"], item["timeout"])
                reload_ok = _ok_result(res)
                steps.append({"cmd": item["reload_cmd"], "rc": _rc(res),
                              "ok": reload_ok})
                if not reload_ok:
                    failure = f"reload command failed (rc {_rc(res)}): {_detail(res)}"
            if failure:
                # put the pre-restore content back and reload if needed
                try:
                    _restore_file(path, current, current_exists)
                    if reload_ok and item.get("reload_cmd"):
                        run(item["reload_cmd"], item["timeout"])
                except OSError:
                    pass
                results.append({"name": name, "type": ttype, "ok": False,
                                "error": failure, "steps": steps})
                _append_journal(root, {"target": name, "type": ttype,
                                       "action": "restore", "ok": False,
                                       "error": failure})
                continue
            record = dict(prev)
            record.update({
                "ok": True, "error": None, "restored_at": _now(),
                "applied": prev.get("previous_applied") or [],
                "previous_applied": prev.get("applied") or [],
                "backup": None, "backup_existed": None,
                "steps": steps,
            })
            if item["type"] == "windows_firewall":
                record["rule"] = item["rule"]
            _update_state(root, name, record)
            _append_journal(root, {"target": name, "type": ttype,
                                   "action": "restore", "ok": True,
                                   "restored_from": backup,
                                   "entries": len(record["applied"])})
            results.append({"name": name, "type": ttype, "ok": True,
                            "status": "restored", "steps": steps,
                            "backup": backup})
            continue
        # API targets: re-apply previous_applied
        previous = prev.get("previous_applied")
        if not isinstance(previous, list):
            previous = []
        current = prev.get("applied") if isinstance(prev.get("applied"), list) else []
        if ttype in REMOTE_TARGETS:
            restored = _restore_remote(root, item, previous, current,
                                       clients=clients)
            restored.setdefault("name", name)
            restored.setdefault("type", ttype)
            results.append(restored)
            continue
        if ttype == "windows_firewall":
            script = firewall_apply_script(item["rule"], previous,
                                           item["chunk_size"])
        else:
            added, removed = _diff_values(previous, current)
            script = iis_apply_script(added, removed) if (added or removed) else ""
        if not script:
            results.append({"name": name, "type": ttype, "ok": True,
                            "status": "in_sync", "changed": False})
            continue
        res = run(_powershell_argv(script), item["timeout"])
        if not _ok_result(res):
            error = f"restore command failed (rc {_rc(res)}): {_detail(res)}"
            _append_journal(root, {"target": name, "type": ttype,
                                   "action": "restore", "ok": False,
                                   "error": error})
            results.append({"name": name, "type": ttype, "ok": False,
                            "error": error})
            continue
        check = _verify_api(item, run, previous, {"applied": previous})
        if check.get("state") != "in_sync":
            error = ("verification failed: " + json.dumps(
                {k: v for k, v in check.items() if k != "state"}))
            _append_journal(root, {"target": name, "type": ttype,
                                   "action": "restore", "ok": False,
                                   "error": error})
            results.append({"name": name, "type": ttype, "ok": False,
                            "error": error})
            continue
        record = dict(prev)
        record.update({"ok": True, "error": None, "restored_at": _now(),
                       "applied": previous, "previous_applied": current,
                       "entries": len(previous)})
        if ttype == "windows_firewall":
            record["rule"] = item["rule"]
        _update_state(root, name, record)
        _append_journal(root, {"target": name, "type": ttype,
                               "action": "restore", "ok": True,
                               "entries": len(previous)})
        results.append({"name": name, "type": ttype, "ok": True,
                        "status": "restored"})
    ok = (not errors) and all(r.get("ok") for r in results)
    return {"ok": ok, "mode": "apply" if apply else "dry-run",
            "at": _now(), "applied": sum(1 for r in results
                                         if r.get("status") == "restored"),
            "failed": sum(1 for r in results if not r.get("ok")),
            "results": results, "errors": errors}


# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------

def targets_status(root) -> dict:
    """Configured targets plus the last recorded reconcile state."""
    configured, errors = configured_targets(root)
    state = _load_state(root)
    entries = _entries(root)
    items = []
    for target in configured:
        record = state["targets"].get(target["name"]) or {}
        item = {
            "name": target["name"], "type": target["type"],
            "desired": len(entries),
            "ok": record.get("ok"),
            "in_sync": record.get("in_sync"),
            "error": record.get("error"),
            "applied_at": record.get("applied_at"),
            "applied_count": len(record.get("applied") or [])
            if isinstance(record.get("applied"), list) else 0,
            "backup": record.get("backup"),
        }
        _identify_target(item, target)
        items.append(item)
    return {"ok": not errors, "count": len(items), "targets": items,
            "errors": errors}
