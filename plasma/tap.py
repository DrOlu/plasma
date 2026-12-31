# ruff: noqa: ISC004
"""Plasma ETW tap control plane (Python side of plasma-tap.exe).

The C++ tap (tap/plasma-tap.cpp, krabsetw) streams gap providers, scores
in memory and emits MATCHES ONLY as JSONL. This module is everything that
must remain portable and testable:

* load + validate the canonical rules (sensors/plasma-tap-rules.json);
* render the pipe-format rules file the tap consumes;
* run the tap binary for a bounded window and parse its summary;
* normalize matched events into the strict PlasmaEvent contract and
  collect them into the events store with dedupe.

Lake-less guarantees mirrored from the C++ side: no raw streams are ever
handled here, only capped match records.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

from .redact import redact_text

TAP_PROVIDER_ALIASES = {
    "powershell": "Microsoft-Windows-PowerShell",
    "wmi": "Microsoft-Windows-WMI-Activity",
    "dns": "Microsoft-Windows-DNS-Client",
    "dotnet": "Microsoft-Windows-DotNETRuntime",
    "schannel": "Microsoft-Windows-Schannel",
    "security": "Microsoft-Windows-Security-Auditing",
    # Kernel-sourced manifest providers consumable from an elevated
    # user-mode trace session (no driver): authoritative process/image,
    # per-process network, registry writes and file create/delete.
    "kernel-process": "Microsoft-Windows-Kernel-Process",
    "kernel-network": "Microsoft-Windows-Kernel-Network",
    "kernel-registry": "Microsoft-Windows-Kernel-Registry",
    "kernel-file": "Microsoft-Windows-Kernel-File",
    # Microsoft-Windows-Threat-Intelligence is the kernel ETW-TI provider.
    # Subscribing needs an ELAM-signed antimalware PPL consumer; the alias
    # is accepted so a PPL-wrapped tap (research) can consume it, and
    # `plasma tap etwti` reports honestly whether this host is eligible.
    "etwti": "Microsoft-Windows-Threat-Intelligence",
}
KERNEL_PROVIDERS = ("kernel-process", "kernel-network", "kernel-registry",
                    "kernel-file")
TAP_PROVIDER_GROUPS = {
    "gap": ["powershell", "wmi", "dns"],
    # Live-calibrated on Windows Server 2022: Kernel-Process, Kernel-File and
    # Kernel-Registry deliver events from an elevated user-mode session.
    # Kernel-Network is kept as an explicit opt-in alias: on Server 2022 a
    # user trace received zero events even with all keywords, so the default
    # kernel group does not promise it.
    "kernel": ["kernel-process", "kernel-file", "kernel-registry"],
}
ETWTI_PROVIDER = "Microsoft-Windows-Threat-Intelligence"
SEVERITY_SCORE = {"info": 0.1, "low": 0.3, "medium": 0.5, "high": 0.8, "critical": 1.0}
_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
_DURATION = re.compile(r"^(\d+)([smh]?)$")
_SECONDS = {"s": 1, "m": 60, "h": 3600, "": 1}


# ---------------------------------------------------------------------------
# rules
# ---------------------------------------------------------------------------

def load_rules(path) -> list[dict]:
    # utf-8-sig: PowerShell 5's default Set-Content -Encoding UTF8 writes a
    # BOM; a hand-written rules file must not fail to parse because of it.
    blob = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    rules = blob.get("rules")
    if not isinstance(rules, list):
        raise TypeError("rules file has no 'rules' array")
    seen = set()
    for r in rules:
        name = r.get("name", "")
        if not name or name in seen:
            raise ValueError(f"rule name missing or duplicated: {name!r}")
        seen.add(name)
        if "|" in name or "\n" in name:
            raise ValueError(f"{name}: rule name may not contain '|' or newlines")
        if r.get("provider", "") not in TAP_PROVIDER_ALIASES and r.get("provider") != "*":
            raise ValueError(f"{name}: unknown provider {r.get('provider')!r}")
        eid = r.get("event_id", 0)
        if not isinstance(eid, int) or eid < 0 or eid > 99999:
            raise ValueError(f"{name}: bad event_id {eid!r}")
        if r.get("severity") not in SEVERITY_SCORE:
            raise ValueError(f"{name}: bad severity {r.get('severity')!r}")
        if not _TECHNIQUE.match(r.get("technique", "")):
            raise ValueError(f"{name}: bad technique {r.get('technique')!r}")
        for field in ("substr", "field", "name"):
            v = r.get(field, "")
            if "|" in v or "\n" in v:
                raise ValueError(f"{name}: {field} may not contain '|' or newlines")
        excludes = r.get("exclude")
        if excludes is None:
            excludes = []
        elif isinstance(excludes, str):
            excludes = [excludes]
        if not isinstance(excludes, list):
            raise ValueError(f"{name}: exclude must be a string or list")  # noqa: TRY004
        for item in excludes:
            if not isinstance(item, str) or not item:
                raise ValueError(f"{name}: exclude entries must be non-empty strings")
            if any(ch in item for ch in ("|", ";", "\n")):
                raise ValueError(f"{name}: exclude may not contain '|', ';' or newlines")
    return rules


def build_rules_txt(rules: list[dict], out_path) -> int:
    """Render the 7-field pipe format plasma-tap.cpp parses."""
    lines = ["# generated from plasma-tap-rules.json — do not edit by hand"]
    for r in rules:
        fields = [
            r["name"], r["provider"], str(r["event_id"]),
            r.get("field", ""), r.get("substr", ""), r["severity"], r["technique"],
        ]
        excludes = r.get("exclude")
        if isinstance(excludes, str):
            excludes = [excludes]
        if excludes:
            fields.append(";".join(str(item) for item in excludes))
        lines.append("|".join(fields))
    Path(out_path).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(rules)


def parse_duration(text: str) -> int:
    m = _DURATION.match(text.strip())
    if not m:
        raise ValueError(f"bad duration {text!r} (use e.g. 90s, 5m, 1h)")
    return int(m.group(1)) * _SECONDS[m.group(2)]


# ---------------------------------------------------------------------------
# running the tap binary
# ---------------------------------------------------------------------------

def selftest(tap_exe, rules_txt: Path) -> dict:
    try:
        proc = subprocess.run([str(tap_exe), "--rules", str(rules_txt), "--selftest"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": f"tap selftest failed to run: {exc}"}
    try:
        result = json.loads((proc.stdout or "").strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError):
        return {"ok": False, "error": "tap selftest did not emit JSON",
                "rc": proc.returncode}
    result["rc"] = proc.returncode
    return result


def run(tap_exe, providers, seconds: int, out_path, rules_txt: Path,
        max_matches: int = 500) -> dict:
    """Run the tap for a bounded window. Never raises for tap-side failures."""
    try:
        proc = subprocess.run([str(tap_exe),
             "--rules", str(rules_txt),
             "--out", str(out_path),
             "--providers", ",".join(providers),
             "--for", str(int(seconds)),
             "--max-matches", str(int(max_matches))],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=seconds + 30, check=False)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "tap exceeded its window + grace period"}
    except OSError as exc:
        return {"ok": False, "error": f"cannot execute tap binary: {exc}"}
    try:
        summary = json.loads((proc.stdout or "").strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError):
        return {"ok": False, "error": "tap produced no JSON summary",
                "rc": proc.returncode,
                "stderr": (proc.stderr or "")[-500:]}
    summary["rc"] = proc.returncode
    summary["matches_file"] = str(out_path)
    if (proc.stderr or "").strip():
        summary["stderr_tail"] = (proc.stderr or "")[-1000:]
    return summary


# ---------------------------------------------------------------------------
# normalization into the PlasmaEvent contract (source="tap")
# ---------------------------------------------------------------------------

def _clip(value, limit):
    if value is None:
        return None
    text = str(value)
    return text[:limit] if len(text) > limit else text


_ALIAS_BY_PROVIDER = {full.lower(): alias for alias, full in TAP_PROVIDER_ALIASES.items()}
_IP_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:%-]{1,63}$")


def _provider_alias(provider) -> str:
    name = str(provider or "").strip()
    return _ALIAS_BY_PROVIDER.get(name.lower(), name.lower())


def _kind_for(alias: str, event_id: int) -> str:
    if alias == "kernel-process":
        if event_id in (1, 2):
            return "process"
        if event_id in (5, 6):
            return "image_load"
        return "alert"
    if alias == "kernel-network":
        return "network"
    if alias == "kernel-registry":
        return "registry"
    if alias == "kernel-file":
        return "file"
    return "alert"


def _safe_int(value, maximum: int = 2_147_483_647):
    text = str(value if value is not None else "").strip()
    if not text or not text.isdigit():
        return None
    number = int(text)
    return number if number <= maximum else None


def _basename(path):
    text = str(path or "").replace("/", "\\")
    name = text.rsplit("\\", 1)[-1].strip()
    return name[:260] if name else None


def normalize_match(row: dict, host: str = "localhost") -> dict:
    """Map one tap match JSON row to a strict PlasmaEvent dict.

    Gap-provider matches normalise to ``kind="alert"``. Kernel provider
    matches (Kernel-Process/File/Registry/Network) carry their telemetry
    kind (process, image_load, file, registry, network) with the mapped
    identity fields, so the same detectors can consume kernel-sourced
    rows without a driver. ETW-TI matches stay alerts with the calling /
    target process ids in the description.
    """
    props = row.get("props") or {}
    if not isinstance(props, dict):
        props = {}
    severity = row.get("severity") if row.get("severity") in SEVERITY_SCORE else "low"
    try:
        event_id = max(int(row.get("event_id") or 0), 1)
    except (TypeError, ValueError):
        event_id = 1
    alias = _provider_alias(row.get("provider"))
    kind = _kind_for(alias, event_id)
    alert_id = _clip("tap:" + str(row.get("rule", "unknown")), 64)
    cmdline = props.get("ScriptBlockText") or props.get("CommandLine")
    if cmdline is not None:
        cmdline = redact_text(str(cmdline))
    technique = row.get("technique")
    if not technique or not _TECHNIQUE.match(technique):
        technique = None
    snippet = row.get("snippet")
    if snippet is not None:
        snippet = redact_text(str(snippet))
    description_parts = [
        f"tap match {row.get('rule')} on {row.get('provider')}"
        f"/{row.get('event_name') or event_id} ({row.get('field')})",
        _clip(snippet, 300),
    ]
    description = _clip(" - ".join(p for p in description_parts if p), 2048)
    if alias == "etwti":
        ids = []
        if props.get("CallingProcessId") not in (None, ""):
            ids.append(f"calling={props.get('CallingProcessId')}")
        if props.get("TargetProcessId") not in (None, ""):
            ids.append(f"target={props.get('TargetProcessId')}")
        if props.get("CallingThreadId") not in (None, ""):
            ids.append(f"thread={props.get('CallingThreadId')}")
        if ids:
            description = _clip(f"{description} [{' '.join(ids)}]", 2048)

    image_name = props.get("ImageName")
    if image_name is not None:
        image_name = redact_text(str(image_name))
    process_name = _clip(props.get("ProcessName"), 260)
    image = None
    pid = _safe_int(row.get("pid"))
    ppid = None
    if alias == "kernel-process":
        pid = _safe_int(props.get("ProcessID")) or pid
        ppid = _safe_int(props.get("ParentProcessID"))
        image = _clip(image_name, 4096)
        process_name = _basename(image)
    elif alias == "kernel-network":
        pid = _safe_int(props.get("PID")) or pid
    elif alias == "etwti":
        pid = _safe_int(props.get("CallingProcessId")) or pid

    dest_ip = None
    dest_port = None
    registry_path = None
    if alias == "kernel-network":
        candidate = str(props.get("daddr") or "").strip()
        if _IP_PATTERN.match(candidate):
            dest_ip = candidate
        dest_port = _safe_int(props.get("dport"), 65535)
    elif alias == "kernel-registry":
        key = str(props.get("KeyName") or props.get("RelativeName") or "").strip()
        value = str(props.get("ValueName") or "").strip()
        if key and value:
            registry_path = _clip(f"{key}\\{value}", 4096)
        elif key or value:
            registry_path = _clip(key or value, 4096)

    file_source = props.get("Path") or props.get("FileName")
    file_path = (_clip(redact_text(str(file_source)), 4096)
                 if file_source else None)
    # ASCII-only joiner: event JSONL travels through Windows pipes (WinRM,
    # console codepages) where smart punctuation gets mangled into quote
    # bytes that break line-JSON parsers on the far side.
    event = {
        "ts": row.get("ts"),
        "host": host,
        "source": "tap",
        "kind": kind,
        "event_id": event_id,
        "severity": severity,
        "score": SEVERITY_SCORE[severity],
        "action": "logged" if kind == "alert" else "observed",
        "technique": technique,
        "alert_id": alert_id,
        "description": description,
        "pid": pid,
        "ppid": ppid,
        "process": process_name,
        "image": image,
        "user": _clip(props.get("TargetUserName") or props.get("SubjectUserName"), 128),
        "cmdline": _clip(cmdline, 8192),
        "dns_query": _clip(props.get("QueryName"), 253),
        "file_path": file_path,
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "registry_path": registry_path,
    }
    return {k: v for k, v in event.items() if v is not None}


# ---------------------------------------------------------------------------
# providers + ETW-TI readiness
# ---------------------------------------------------------------------------

def expand_providers(values) -> tuple[list[str], list[str]]:
    """Expand a comma list / list of provider names and group names.

    Returns ``(providers, unknown)`` preserving order without duplicates.
    Groups: ``gap`` (PowerShell/WMI/DNS), ``kernel`` (the four kernel
    manifest providers). Aliases are the keys of TAP_PROVIDER_ALIASES.
    """
    if isinstance(values, str):
        tokens = [part.strip() for part in values.split(",") if part.strip()]
    else:
        tokens = [str(part).strip() for part in (values or [])
                  if str(part).strip()]
    expanded: list[str] = []
    unknown: list[str] = []
    for token in tokens:
        if token in TAP_PROVIDER_GROUPS:
            for item in TAP_PROVIDER_GROUPS[token]:
                if item not in expanded:
                    expanded.append(item)
        elif token in TAP_PROVIDER_ALIASES:
            if token not in expanded:
                expanded.append(token)
        else:
            unknown.append(token)
    return expanded, unknown


_PROTECTION_SIGNERS = {
    0: "none", 1: "authenticode", 2: "codegen", 3: "antimalware",
    4: "lsa", 5: "windows", 6: "winTcb", 7: "winSystem", 8: "app",
}
_PROTECTION_TYPES = {0: "none", 1: "light", 2: "protected"}
ETWTI_REQUIRES = ("ELAM-signed antimalware PPL consumer "
                  "(Microsoft ELAM certificate); Plasma ships no kernel driver")
ETWTI_HINT = ("ETW-TI is gated behind an ELAM-signed antimalware PPL process. "
              "Without one, use the user-mode kernel providers "
              "(kernel-process, kernel-network, kernel-registry, kernel-file).")


def _default_probe_runner(cmd, timeout=15):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              encoding="utf-8", errors="replace",
                              timeout=timeout, check=False)
        return {"rc": proc.returncode, "stdout": proc.stdout or "",
                "stderr": proc.stderr or ""}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"rc": 127, "stdout": "", "stderr": str(exc)}


def _is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001 - readiness probe must never raise
        return False


def _process_protection_level():
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes
        ntdll = ctypes.WinDLL("ntdll")
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        ntdll.NtQueryInformationProcess.argtypes = [
            wintypes.HANDLE, ctypes.c_ulong, ctypes.c_void_p,
            ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
        ntdll.NtQueryInformationProcess.restype = ctypes.c_long
        level = ctypes.c_ubyte(0)
        returned = ctypes.c_ulong(0)
        status = ntdll.NtQueryInformationProcess(
            kernel32.GetCurrentProcess(), 61, ctypes.byref(level), 1,
            ctypes.byref(returned))
        return int(level.value) if status == 0 else None
    except Exception:  # noqa: BLE001
        return None


def etwti_status(runner=None, platform=None, protection_fn=None,
                 admin_fn=None) -> dict:
    """Report whether this host can subscribe to ETW-TI (read-only).

    ``ProcessProtectionInformation`` (class 61) tells us whether the
    current process is an ELAM-signed antimalware PPL consumer; the
    provider is registered by ntoskrnl on modern Windows. Never opens a
    trace here — ``plasma tap etwti --probe`` does that explicitly.
    """
    plat = sys.platform if platform is None else platform
    probe = runner or _default_probe_runner
    detect_protection = protection_fn or _process_protection_level
    detect_admin = admin_fn or _is_admin
    status = {
        "ok": True,
        "provider": ETWTI_PROVIDER,
        "supported": plat == "win32",
        "provider_present": False,
        "admin": False,
        "protection_level": None,
        "protection": "unknown",
        "eligible": False,
        "requires": ETWTI_REQUIRES,
        "hint": ETWTI_HINT,
        "detail": "ETW-TI is a Windows kernel provider; this host is not Windows",
    }
    if plat != "win32":
        return status
    result = probe(["logman", "query", "providers", ETWTI_PROVIDER], 15) or {}
    stdout = str(result.get("stdout") or "")
    status["provider_present"] = bool(
        result.get("rc") == 0 and ETWTI_PROVIDER.lower() in stdout.lower())
    status["admin"] = bool(detect_admin())
    level = detect_protection()
    if level is not None:
        status["protection_level"] = level
        signer = _PROTECTION_SIGNERS.get((level >> 4) & 0xF,
                                         f"signer{(level >> 4) & 0xF}")
        ptype = _PROTECTION_TYPES.get(level & 0xF, f"type{level & 0xF}")
        status["protection"] = "none" if level == 0 else f"{signer}-{ptype}"
    eligible = bool(
        status["provider_present"] and level is not None
        and ((level >> 4) & 0xF) == 3 and (level & 0xF) in (1, 2))
    status["eligible"] = eligible
    if eligible:
        status["detail"] = ("antimalware PPL process detected and the ETW-TI "
                            "provider is registered — run `plasma tap run "
                            "--providers etwti`")
    elif not status["provider_present"]:
        status["detail"] = ("Microsoft-Windows-Threat-Intelligence provider "
                            "is not registered on this build")
    elif level is None:
        status["detail"] = ("could not read process protection level; ETW-TI "
                            "requires an ELAM-signed antimalware PPL consumer")
    elif level == 0:
        status["detail"] = ("user-mode process is not protected; ETW-TI "
                            "requires an ELAM-signed antimalware PPL consumer "
                            "(no kernel driver shipped)")
    else:
        status["detail"] = ("process protection signer is not antimalware; "
                            "ETW-TI requires an ELAM-signed antimalware PPL "
                            "consumer")
    return status


ELAM_EKU_HINT = "1.3.6.1.4.1.311.61.1.1"


def _ps_quote(value) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def verify_broker_binary(path, runner=None, platform=None) -> dict:
    """Inspect a candidate ETW-TI broker executable (read-only).

    Checks existence, SHA-256, Authenticode status and Extended Key Usage
    OIDs on Windows. An ELAM EKU is only a *candidate* signal: Windows
    grants PsProtectedSignerAntimalware at load time to binaries signed by
    Microsoft's ELAM programme; confirm with ``plasma tap etwti`` while the
    broker runs as a protected service.
    """
    plat = sys.platform if platform is None else platform
    p = Path(path) if path else None
    info = {
        "ok": False, "path": str(p) if p else None,
        "exists": bool(p and p.is_file()), "platform": plat,
        "sha256": None, "signature_known": False, "signed": False,
        "signature_status": "unknown", "subject": "", "thumbprint": "",
        "not_after": "", "eku_oids": [], "elam_candidate": False,
        "requires": ETWTI_REQUIRES, "hint": ETWTI_HINT,
    }
    if not p or not p.is_file():
        info["error"] = "broker binary not found"
        return info
    digest = hashlib.sha256()
    try:
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        info["sha256"] = digest.hexdigest()
    except OSError as exc:
        info["error"] = f"cannot read broker binary: {exc}"
        return info
    info["ok"] = True
    if plat != "win32":
        info["signature_detail"] = "Authenticode check applies on Windows only"
        return info
    probe = runner or _default_probe_runner
    script = (
        "$ErrorActionPreference='Stop'; "
        f"$p = {_ps_quote(p)}; "
        "$s = Get-AuthenticodeSignature -LiteralPath $p; "
        "$ekus = @(); if ($s.SignerCertificate) { "
        "$ekus = @($s.SignerCertificate.EnhancedKeyUsageList | "
        "ForEach-Object { [string]$_.ObjectId }) }; "
        "@{exists=$true; status=[string]$s.Status; "
        "message=[string]$s.StatusMessage; "
        "subject=if ($s.SignerCertificate) { [string]$s.SignerCertificate.Subject } else { '' }; "
        "thumbprint=if ($s.SignerCertificate) { [string]$s.SignerCertificate.Thumbprint } else { '' }; "
        "not_after=if ($s.SignerCertificate) { $s.SignerCertificate.NotAfter.ToString('o') } else { '' }; "
        "eku_oids=$ekus} | ConvertTo-Json -Compress -Depth 4"
    )
    res = probe(["powershell.exe", "-NoProfile", "-NonInteractive",
                 "-Command", script], 30) or {}
    stdout = str(res.get("stdout") or "").strip()
    parsed = None
    try:
        parsed = json.loads(stdout)
    except json.JSONDecodeError:
        for line in reversed(stdout.splitlines()):
            try:
                parsed = json.loads(line.strip())
                break
            except json.JSONDecodeError:
                continue
    if int(res.get("rc") if res.get("rc") is not None else 1) != 0 or not isinstance(parsed, dict):
        info["signature_detail"] = (
            str(res.get("stderr") or "").strip()[:200]
            or "signature check produced no JSON")
        return info
    info["signature_known"] = True
    info["signature_status"] = str(parsed.get("status") or "unknown")
    info["signed"] = info["signature_status"].lower() == "valid"
    info["signature_detail"] = str(parsed.get("message") or "")[:240]
    info["subject"] = str(parsed.get("subject") or "")
    info["thumbprint"] = str(parsed.get("thumbprint") or "")
    info["not_after"] = str(parsed.get("not_after") or "")
    ekus = parsed.get("eku_oids")
    if isinstance(ekus, str):
        ekus = [ekus]
    info["eku_oids"] = [str(oid) for oid in (ekus or []) if oid]
    info["elam_candidate"] = bool(info["signed"] and ELAM_EKU_HINT in info["eku_oids"])
    if not info["signed"]:
        info["hint"] = ("binary is not validly Authenticode-signed; ETW-TI "
                        "requires an ELAM-signed antimalware PPL consumer")
    elif info["elam_candidate"]:
        info["hint"] = ("signed with the ELAM EKU candidate — register it as "
                        "a protected service and confirm with `plasma tap "
                        "etwti` while running")
    else:
        info["hint"] = ("binary is signed but lacks the ELAM EKU; ETW-TI "
                        "still requires Microsoft ELAM signing and PPL")
    return info


def ingest_etwti(broker_path, events_path, host: str = "localhost",
                 max_rows: int = 5000) -> dict:
    """Validate and normalize ETW-TI match rows from an external broker.

    The broker contract is the tap match JSONL schema with provider
    ``Microsoft-Windows-Threat-Intelligence`` (or alias ``etwti``). Rows
    from other providers, malformed JSON and rows without a rule name are
    rejected; output is the normal PlasmaEvent JSONL with content dedupe.
    """
    matches = Path(broker_path)
    if not matches.exists():
        return {"ok": False, "error": f"no broker file: {matches}"}
    events = Path(events_path)
    max_rows = max(1, int(max_rows))

    def _digest(payload: str) -> str:
        return hashlib.sha256(payload.encode()).hexdigest()

    existing = set()
    if events.exists():
        for ln in events.read_text(encoding="utf-8-sig",
                                   errors="replace").splitlines():
            if not ln.strip():
                continue
            try:
                row = json.loads(ln)
                existing.add(_digest(json.dumps(row, ensure_ascii=False,
                                                sort_keys=True)))
            except json.JSONDecodeError:
                existing.add(_digest(ln.strip()))
    written = already = rejected = unparsable = accepted = 0
    truncated = False
    events.parent.mkdir(parents=True, exist_ok=True)
    from . import agentstate
    agentstate.ensure_trailing_newline(events)
    with events.open("a", encoding="utf-8") as out, matches.open(
            "r", encoding="utf-8-sig", errors="replace") as fh:
        for index, raw in enumerate(fh):
                if index >= max_rows:
                    truncated = True
                    break
                if len(raw) > 1_000_000:
                    unparsable += 1
                    continue
                if not raw.strip():
                    continue
                try:
                    row = json.loads(raw)
                except json.JSONDecodeError:
                    unparsable += 1
                    continue
                if not isinstance(row, dict):
                    unparsable += 1
                    continue
                alias = _provider_alias(row.get("provider"))
                rule = str(row.get("rule") or "").strip()
                props = row.get("props")
                if alias != "etwti" or not rule or (
                        props is not None and not isinstance(props, dict)):
                    rejected += 1
                    continue
                try:
                    event_id = int(row.get("event_id") or 0)
                except (TypeError, ValueError):
                    rejected += 1
                    continue
                if event_id <= 0:
                    rejected += 1
                    continue
                if props is None:
                    row = dict(row, props={})
                accepted += 1
                event = normalize_match(row, host=host)
                payload = json.dumps(event, ensure_ascii=False, sort_keys=True)
                digest = _digest(payload)
                if digest in existing:
                    already += 1
                    continue
                out.write(payload + "\n")
                existing.add(digest)
                written += 1
    return {
        "ok": bool(accepted > 0 or written + already > 0),
        "broker": "etwti", "provider": ETWTI_PROVIDER,
        "accepted": accepted, "rejected": rejected,
        "unparsable": unparsable, "written": written,
        "already_present": already, "truncated": truncated,
        "events": str(events),
    }


def collect(matches_path, events_path, host: str = "localhost") -> dict:
    """Normalize tap matches into the events store with content dedupe.

    Dedupe is on the normalized payload (sort_keys JSON), so re-collecting
    the same matches never duplicates rows regardless of raw-line spacing.
    """
    matches = Path(matches_path)
    if not matches.exists():
        return {"error": f"no matches file: {matches}"}
    events = Path(events_path)

    def _digest(payload: str) -> str:
        return hashlib.sha256(payload.encode()).hexdigest()

    existing = set()
    if events.exists():
        for ln in events.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            if not ln.strip():
                continue
            try:
                row = json.loads(ln)
                existing.add(_digest(json.dumps(row, ensure_ascii=False, sort_keys=True)))
            except json.JSONDecodeError:
                existing.add(_digest(ln.strip()))

    written = already = skipped = 0
    events.parent.mkdir(parents=True, exist_ok=True)
    from . import agentstate
    agentstate.ensure_trailing_newline(events)
    with events.open("a", encoding="utf-8") as out:
        for ln in matches.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            if not ln.strip():
                continue
            try:
                row = json.loads(ln)
            except json.JSONDecodeError:
                skipped += 1
                continue
            event = normalize_match(row, host=host)
            payload = json.dumps(event, ensure_ascii=False, sort_keys=True)
            digest = _digest(payload)
            if digest in existing:
                already += 1
                continue
            out.write(payload + "\n")
            existing.add(digest)
            written += 1
    return {"matches_read": written + already + skipped, "written": written,
            "already_present": already, "unparsable": skipped}
