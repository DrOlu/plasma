"""User-mode Linux/macOS host collectors.

These are lightweight process-snapshot sensors designed to run from a systemd
timer, launchd job or cron without a kernel extension.  They emit new
process events into the bounded Plasma store; they are not a replacement for
a kernel/eBPF or Endpoint Security sensor.
"""

from __future__ import annotations

import hashlib
import json
import platform as _platform
import subprocess
import time
from pathlib import Path

from . import agentstate

PS_ARGS = ["ps", "-eo", "pid=,ppid=,user=,comm=,args="]
MAX_ROWS = 500
MAX_STATE = 5000
SUSPICIOUS = (
    "/tmp/", "/dev/shm/",  # nosec B108 - command-line pattern, not a path write
    "curl | sh", "curl|sh", "wget | sh", "wget|sh",
    "base64 -d", "base64 --decode", "nc -e", "ncat -e", "socat exec:",
    "python -c", "perl -e", "bash -i", "sh -i", "chmod 777 /tmp",
    "| sh", "| bash",
)


def collect_processes(runner=None) -> dict:
    if runner is None:
        if _platform.system() not in ("Linux", "Darwin"):
            return {"ok": False, "error": "native process snapshot supports "
                                          "Linux and macOS"}
        try:
            proc = subprocess.run(PS_ARGS, capture_output=True, text=True,
                                  timeout=15, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"ok": False, "error": str(exc)[:200]}
        text = proc.stdout or ""
    else:
        text = runner(PS_ARGS)
    rows = parse_ps(text)
    return {"ok": True, "rows": rows, "count": len(rows)}


def parse_ps(text: str, host: str | None = None) -> list[dict]:
    host = host or _platform.node() or "host"
    rows = []
    for line in str(text or "").splitlines()[:5000]:
        parts = line.strip().split(None, 4)
        if len(parts) < 4:
            continue
        pid_raw, ppid_raw, user, comm = parts[:4]
        args = parts[4] if len(parts) > 4 else comm
        if not pid_raw.isdigit():
            continue
        ppid = ppid_raw if ppid_raw.isdigit() else ""
        rows.append({
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "host": host, "kind": "process", "event_id": 1,
            "source": "native-ps",
            "pid": int(pid_raw), "ppid": int(ppid) if ppid else None,
            "user": user, "process": Path(comm).name[:120],
            "image_path": comm, "cmdline": args[:2000],
        })
    return rows


def _key(row: dict) -> str:
    body = f"{row.get('pid')}|{row.get('process')}|{row.get('cmdline')}"
    return hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()[:32]


def findings(rows: list[dict]) -> list[dict]:
    out = []
    for row in rows or []:
        text = f"{row.get('process', '')} {row.get('cmdline', '')}".lower()
        if any(term in text for term in SUSPICIOUS):
            out.append({
                "type": "native_suspicious_process",
                "key": f"native:{_key(row)}",
                "score": 7,
                "host": row.get("host"), "pid": row.get("pid"),
                "process": row.get("process"),
                "detail": (f"new process matches suspicious pattern: "
                           f"{row.get('cmdline', '')[:180]}"),
            })
    return out


def state_path(root, host: str | None = None) -> Path:
    safe = "".join(ch for ch in (host or _platform.node() or "host")
                   if ch.isalnum() or ch in "-_")[:80]
    return agentstate.base(root) / f"native-state-{safe}.json"


def collect(root, events_path=None, runner=None, apply: bool = False,
            host: str | None = None) -> dict:
    collected = collect_processes(runner=runner)
    if not collected.get("ok"):
        return collected
    rows = collected["rows"][:MAX_ROWS]
    path = state_path(root, host)
    previous = agentstate.read_json(path, {}) or {}
    seen = set(previous.get("seen") or []) if isinstance(previous, dict) else set()
    fresh = [row for row in rows if _key(row) not in seen]
    new_findings = findings(fresh)
    if apply:
        if fresh:
            target = Path(events_path) if events_path else (
                agentstate.base(root) / "data" / "events.jsonl")
            target.parent.mkdir(parents=True, exist_ok=True)
            with agentstate.lock(target.parent / ".native.lock", stale=60):
                agentstate.ensure_trailing_newline(target)
                with target.open("a", encoding="utf-8") as handle:
                    for row in fresh:
                        handle.write(json.dumps(row, sort_keys=True) + "\n")
        kept = list(seen)
        for row in rows:
            key = _key(row)
            if key not in kept:
                kept.append(key)
        agentstate.write_json(path, {"seen": kept[-MAX_STATE:],
                                     "updated_at": time.strftime(
                                         "%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    return {"ok": True, "scanned": len(rows), "new": len(fresh),
            "written": len(fresh) if apply else 0,
            "findings": new_findings, "rows": fresh[:100],
            "dry_run": not apply}
