"""Durable fleet job orchestration for bounded, auditable operations.

Jobs are small JSON records under ``jobs/``.  A worker claims one due job at
a time, executes an allowlisted local command (or an injected executor for
tests/deployments), records bounded per-target results and uses exponential
backoff on failure.  Idempotency keys, grouping, maintenance windows,
cancellation and retry are first-class.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import agentstate

MAX_JOBS = 1000
MAX_TARGETS = 256
MAX_RESULTS = 256
MAX_OUTPUT = 2000
MAX_ATTEMPTS = 10
BASE_BACKOFF = 30

ALLOWED_COMMANDS = {
    ("health",), ("status",), ("posture",), ("watch", "once"),
    ("estate", "build"), ("estate", "findings"), ("policy", "status"),
    ("compliance", "controls"), ("k8s", "policy-show"),
}


def _now(ts: float | None = None) -> str:
    stamp = datetime.fromtimestamp(ts if ts is not None else time.time(),
                                   timezone.utc)
    return stamp.isoformat().replace("+00:00", "Z")


def _parse(value) -> float | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")
                                      ).timestamp()
    except ValueError:
        return None


def _owner() -> str:
    return f"{socket.gethostname()}:{os.getpid()}:{secrets.token_hex(4)}"


def jobs_dir(root) -> Path:
    return agentstate.base(root) / "jobs"


def _job_path(root, job_id: str) -> Path:
    safe = "".join(ch for ch in str(job_id) if ch.isalnum() or ch in "-_")
    return jobs_dir(root) / f"{safe}.json"


def _load(root, job_id: str) -> dict | None:
    path = _job_path(root, job_id)
    if not path.exists():
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return None
    return doc if isinstance(doc, dict) else None


def _save(root, job: dict) -> None:
    directory = jobs_dir(root)
    directory.mkdir(parents=True, exist_ok=True)
    target = _job_path(root, job["id"])
    tmp = target.with_name(f"{target.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(job, indent=1, sort_keys=True,
                              default=str) + "\n", encoding="utf-8")
    os.replace(tmp, target)


def _all(root) -> list[dict]:
    directory = jobs_dir(root)
    if not directory.exists():
        return []
    jobs = []
    for path in sorted(directory.glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(doc, dict) and doc.get("id"):
            jobs.append(doc)
    jobs.sort(key=lambda item: (str(item.get("created_at") or ""),
                                item.get("id", "")))
    return jobs


def _prune(root) -> None:
    jobs = _all(root)
    if len(jobs) <= MAX_JOBS:
        return
    finished = [job for job in jobs if job.get("status") in (
        "succeeded", "failed", "cancelled", "partial")]
    for job in finished[:len(jobs) - MAX_JOBS]:
        try:
            _job_path(root, job["id"]).unlink()
        except OSError:
            pass


def _allowed_command(argv) -> bool:
    if not isinstance(argv, list) or not argv:
        return False
    if any(not isinstance(part, str) for part in argv):
        return False
    return tuple(argv[:2]) in ALLOWED_COMMANDS or (argv[0],) in ALLOWED_COMMANDS


def submit(root, kind: str = "local", command: list[str] | None = None,
           inventory: str | None = None, targets: list[str] | None = None,
           group: str | None = None, idempotency_key: str | None = None,
           max_attempts: int = 3, timeout: int = 300,
           maintenance_window: dict | None = None,
           tags: list[str] | None = None) -> dict:
    directory = jobs_dir(root)
    directory.mkdir(parents=True, exist_ok=True)
    if idempotency_key:
        for existing in _all(root):
            if existing.get("idempotency_key") == idempotency_key:
                return {"ok": True, "deduplicated": True,
                        "job": existing}
    command = [str(part) for part in (command or [])]
    if kind == "local" and not _allowed_command(command):
        return {"ok": False, "error": "command is not in the fleet allowlist",
                "allowed": sorted(" ".join(item) for item in ALLOWED_COMMANDS)}
    if kind == "estate_sync" and not (inventory or command):
        return {"ok": False, "error": "estate_sync needs inventory or command"}
    clean_targets = []
    for target in targets or []:
        text = str(target).strip()[:200]
        if text and text not in clean_targets:
            clean_targets.append(text)
    if len(clean_targets) > MAX_TARGETS:
        return {"ok": False, "error": f"too many targets (max {MAX_TARGETS})"}
    try:
        attempts = max(1, min(MAX_ATTEMPTS, int(max_attempts)))
        timeout = max(5, min(3600, int(timeout)))
    except (TypeError, ValueError):
        return {"ok": False, "error": "max_attempts/timeout must be integers"}
    if maintenance_window is not None and not isinstance(
            maintenance_window, dict):
        return {"ok": False, "error": "maintenance_window must be an object"}
    job_id = "job-" + time.strftime("%Y%m%d%H%M%S", time.gmtime()) + "-" + \
        secrets.token_hex(3)
    job = {
        "id": job_id, "kind": str(kind), "command": command,
        "inventory": inventory, "targets": clean_targets,
        "group": group, "tags": [str(tag)[:60] for tag in (tags or [])],
        "idempotency_key": idempotency_key,
        "max_attempts": attempts, "attempts": 0, "timeout": timeout,
        "maintenance_window": maintenance_window,
        "status": "queued", "results": [], "created_at": _now(),
        "updated_at": _now(), "next_run_at": _now(),
        "last_error": None, "cancel_requested": False,
    }
    _save(root, job)
    _prune(root)
    return {"ok": True, "job": job}


def _within_window(window, now_ts: float | None = None) -> bool:
    if not window:
        return True
    try:
        hour = datetime.fromtimestamp(
            now_ts if now_ts is not None else time.time(),
            timezone.utc).hour
        start = int(window.get("start_hour", 0)) % 24
        end = int(window.get("end_hour", 24)) % 24
    except (TypeError, ValueError):
        return True
    if start == end:
        return True
    if start < end:
        return start <= hour < end
    return hour >= start or hour < end


def _default_executor(job: dict, target: str | None, timeout: int) -> dict:
    if job.get("kind") == "estate_sync":
        argv = job.get("command") or ["estate", "sync", "--inventory",
                                      job.get("inventory") or "",
                                      "--out-dir", "estate"]
    else:
        argv = job.get("command") or []
    if not argv or (argv[0] not in ("estate", "health", "status", "posture",
                                    "watch", "policy", "compliance", "k8s")):
        return {"ok": False, "exit_code": 2, "error": "command not allowed"}
    code = ("import sys; from plasma.cli import main; "
            "sys.exit(main(sys.argv[1:]))")
    # A frozen PyInstaller executable is already the Plasma CLI and does not
    # accept Python's -c flag; invoke it directly.  Source checkouts use the
    # interpreter with the tiny -c launcher.
    launch = ([sys.executable, *argv] if getattr(sys, "frozen", False)
              else [sys.executable, "-c", code, *argv])
    started = time.time()
    try:
        proc = subprocess.run(launch,
                              capture_output=True, text=True, timeout=timeout,
                              check=False, env={**os.environ,
                                               "PLASMA_TARGET":
                                                   str(target or "")})
    except subprocess.TimeoutExpired:
        return {"ok": False, "exit_code": 124,
                "error": f"timeout after {timeout}s", "target": target}
    except OSError as exc:
        return {"ok": False, "exit_code": 2, "error": str(exc)[:200],
                "target": target}
    return {"ok": proc.returncode == 0, "exit_code": proc.returncode,
            "stdout": (proc.stdout or "")[-MAX_OUTPUT:],
            "stderr": (proc.stderr or "")[-500:],
            "elapsed_ms": round((time.time() - started) * 1000, 1),
            "target": target}


def _claim_due(root, wanted: set[str], now: float,
               worker_id: str | None = None) -> dict | None:
    """Atomically pick and mark one due job running."""
    directory = jobs_dir(root)
    directory.mkdir(parents=True, exist_ok=True)
    with agentstate.lock(directory / ".claim.lock", timeout=10, stale=60):
        candidates = []
        for job in _all(root):
            status_name = job.get("status")
            expired_lease = (status_name == "running" and
                             (_parse(job.get("lease_expires_at")) or 0) < now)
            if status_name not in ("queued", "retry") and not expired_lease:
                continue
            if wanted and not wanted.intersection(job.get("tags") or []):
                continue
            if status_name != "running" and (
                    _parse(job.get("next_run_at")) or 0) > now:
                continue
            if not _within_window(job.get("maintenance_window"), now):
                continue
            if expired_lease:
                job["reclaimed_from"] = job.get("lease_owner")
            candidates.append(job)
        if not candidates:
            return None
        job = candidates[0]
        if job.get("cancel_requested"):
            job["status"] = "cancelled"
            job["updated_at"] = _now(now)
            _save(root, job)
            return {"_cancelled": True, **job}
        job["status"] = "running"
        job["attempts"] = int(job.get("attempts") or 0) + 1
        job["lease_owner"] = worker_id or _owner()
        job["heartbeat_at"] = _now(now)
        lease = int(job.get("timeout") or 300) + 60
        job["lease_expires_at"] = _now(now + lease)
        job["updated_at"] = _now(now)
        _save(root, job)
        return job


def run_next(root, executor=None, tags: list[str] | None = None,
             now_ts: float | None = None, worker_id: str | None = None) -> dict:
    now = now_ts if now_ts is not None else time.time()
    wanted = {str(tag) for tag in (tags or [])}
    job = _claim_due(root, wanted, now, worker_id=worker_id)
    if job is None:
        return {"ok": True, "ran": False, "reason": "no due jobs"}
    if job.get("_cancelled"):
        return {"ok": True, "ran": False, "job_id": job["id"],
                "status": "cancelled"}
    targets = job.get("targets") or [None]
    results = []
    runner = executor or _default_executor
    for target in targets[:MAX_TARGETS]:
        try:
            outcome = runner(job, target, job.get("timeout", 300))
            if not isinstance(outcome, dict):
                outcome = {"ok": bool(outcome)}
        except Exception as exc:  # noqa: BLE001 - one target failure isolated
            outcome = {"ok": False, "exit_code": 1,
                       "error": f"{type(exc).__name__}: {exc}"[:300]}
        outcome.setdefault("target", target)
        if "stdout" in outcome and len(str(outcome["stdout"])) > MAX_OUTPUT:
            outcome["stdout"] = str(outcome["stdout"])[-MAX_OUTPUT:]
        results.append(outcome)
    failed = [item for item in results if not item.get("ok")]
    job["results"] = results[-MAX_RESULTS:]
    if not failed:
        job["status"] = "succeeded"
    elif job["attempts"] < int(job.get("max_attempts") or 1):
        job["status"] = "retry"
        delay = min(300, BASE_BACKOFF * (2 ** (job["attempts"] - 1)))
        job["next_run_at"] = _now(now + delay)
        job["last_error"] = str(failed[0].get("error") or "target failed")[:300]
    elif len(failed) < len(results):
        job["status"] = "partial"
        job["last_error"] = str(failed[0].get("error") or "target failed")[:300]
    else:
        job["status"] = "failed"
        job["last_error"] = str(failed[0].get("error") or "target failed")[:300]
    job["updated_at"] = _now(now)
    job.pop("lease_owner", None)
    job.pop("lease_expires_at", None)
    job.pop("heartbeat_at", None)
    _save(root, job)
    return {"ok": True, "ran": True, "job_id": job["id"],
            "status": job["status"], "attempts": job["attempts"],
            "results": results}


def heartbeat(root, job_id: str, worker_id: str,
              seconds: int = 120, now_ts: float | None = None) -> dict:
    """Extend a running job's lease if this worker still owns it."""
    job = _load(root, job_id)
    if not job:
        return {"ok": False, "error": "job not found"}
    if job.get("status") != "running":
        return {"ok": False, "error": f"job is {job.get('status')}, not running"}
    if job.get("lease_owner") != worker_id:
        return {"ok": False, "error": "lease owner mismatch"}
    now = now_ts if now_ts is not None else time.time()
    job["heartbeat_at"] = _now(now)
    job["lease_expires_at"] = _now(now + max(10, int(seconds)))
    job["updated_at"] = _now(now)
    _save(root, job)
    return {"ok": True, "job_id": job_id,
            "lease_expires_at": job["lease_expires_at"]}


def run_until_empty(root, executor=None, max_jobs: int = 20,
                    tags: list[str] | None = None) -> dict:
    ran = []
    for _ in range(max(1, min(int(max_jobs), 100))):
        step = run_next(root, executor=executor, tags=tags)
        if not step.get("ran"):
            break
        ran.append(step)
    return {"ok": True, "ran": len(ran), "steps": ran}


def status(root, job_id: str) -> dict:
    job = _load(root, job_id)
    if not job:
        return {"ok": False, "error": "job not found"}
    return {"ok": True, "job": job}


def list_jobs(root, status_filter: str | None = None,
              limit: int = 100) -> dict:
    jobs = _all(root)
    if status_filter:
        jobs = [job for job in jobs if job.get("status") == status_filter]
    jobs = jobs[-max(1, min(int(limit), 500)):]
    return {"ok": True, "jobs": jobs, "count": len(jobs)}


def cancel(root, job_id: str) -> dict:
    job = _load(root, job_id)
    if not job:
        return {"ok": False, "error": "job not found"}
    if job.get("status") in ("succeeded", "failed", "cancelled", "partial"):
        return {"ok": False, "error": f"job is already {job.get('status')}"}
    job["cancel_requested"] = True
    if job.get("status") in ("queued", "retry"):
        job["status"] = "cancelled"
    job["updated_at"] = _now()
    _save(root, job)
    return {"ok": True, "job_id": job_id, "status": job["status"]}


def retry(root, job_id: str) -> dict:
    job = _load(root, job_id)
    if not job:
        return {"ok": False, "error": "job not found"}
    if job.get("status") not in ("failed", "partial", "cancelled"):
        return {"ok": False, "error": "only failed/partial/cancelled jobs retry"}
    job["status"] = "queued"
    job["cancel_requested"] = False
    job["attempts"] = 0
    job["next_run_at"] = _now()
    job["last_error"] = None
    job["updated_at"] = _now()
    _save(root, job)
    return {"ok": True, "job_id": job_id, "status": "queued"}


def stats(root) -> dict:
    counts: dict[str, int] = {}
    for job in _all(root):
        status_name = str(job.get("status") or "unknown")
        counts[status_name] = counts.get(status_name, 0) + 1
    return {"ok": True, "total": sum(counts.values()), "by_status": counts}
