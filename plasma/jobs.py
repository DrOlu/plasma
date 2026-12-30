"""Asynchronous jobs for agentic loops.

Long-running commands (fleet pull, estate sync, plugin runs, ...) can be
submitted as jobs instead of blocking a tool call. ``argv`` is a plasma CLI
command (for example ``["estate", "sync", "--inventory", ...]``), run
through the same plasma executable/interpreter that submitted the job.
Jobs are stored in ``<root>/jobs/jobs.json``; a detached child process runs
the command and writes its output to ``<root>/jobs/<id>.out`` / ``.err``.

An optional ``idempotency_key`` makes a retried submission return the
existing job instead of running again.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import agentstate, flock

SCHEMA = 1
TERMINAL = ("succeeded", "failed", "cancelled", "lost")


def _epoch(value):
    import calendar
    try:
        return calendar.timegm(time.strptime(str(value),
                                             "%Y-%m-%dT%H:%M:%SZ"))
    except (TypeError, ValueError):
        return None
PREVIEW_BYTES = 4000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def jobs_dir(root) -> Path:
    return Path(root) / "jobs"


def _index(root) -> Path:
    return jobs_dir(root) / "jobs.json"


def _load(root) -> dict:
    path = _index(root)
    if not path.exists():
        return {"schema": SCHEMA, "next": 1, "jobs": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        agentstate.preserve_corrupt(path)
        return {"schema": SCHEMA, "next": 1, "jobs": {}}
    if not isinstance(data, dict) or not isinstance(data.get("jobs"), dict):
        agentstate.preserve_corrupt(path)
        return {"schema": SCHEMA, "next": 1, "jobs": {}}
    highest = 0
    for jid in data["jobs"]:
        text = str(jid)
        if text.startswith("job-") and text[4:].isdigit():
            highest = max(highest, int(text[4:]))
    try:
        next_id = int(data.get("next") or 0)
    except (TypeError, ValueError):
        next_id = 0
    data["next"] = max(next_id, highest + 1, len(data["jobs"]) + 1)
    return data


def _save(root, data: dict) -> None:
    path = _index(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _child_prefix() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable]
    return [sys.executable, "-m", "plasma.cli"]


def _pid_alive(pid) -> bool:
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if os.name == "nt":
        # os.kill(pid, 0) on Windows calls TerminateProcess(pid, 0) — it
        # would kill the job we are asking about. Query the exit code
        # through the Win32 API instead.
        try:
            import ctypes
            from ctypes import wintypes
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.argtypes = [
                wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.GetExitCodeProcess.argtypes = [
                wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            kernel32.GetExitCodeProcess.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            handle = kernel32.OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return False
            try:
                code = wintypes.DWORD()
                if not kernel32.GetExitCodeProcess(handle,
                                                   ctypes.byref(code)):
                    return False
                return code.value == STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except Exception:  # noqa: BLE001 - never let a probe crash a job
            return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _finalize(root: Path, jid: str, state: str, exit_code=None,
              error: str | None = None) -> dict:
    with flock.locked(_index(root)):
        data = _load(root)
        job = data["jobs"].get(jid)
        if job is None:
            return {"ok": False, "error": f"no such job: {jid}"}
        if job.get("state") in TERMINAL:
            # Cancelled/lost/finished is final; a late worker racing in must
            # not overwrite it.
            return {"ok": True, "job": _public(job), "unchanged": True}
        job["state"] = state
        job["finished_at"] = _now()
        job["exit_code"] = exit_code
        if error:
            job["error"] = str(error)[:500]
        _save(root, data)
        return {"ok": True, "job": _public(job)}


def _public(job: dict, root=None, preview: bool = True) -> dict:
    out = {k: v for k, v in job.items() if k not in ("pid",)}
    if preview and root is not None:
        for key, name in (("stdout_preview", "stdout_path"),
                          ("stderr_preview", "stderr_path")):
            path = job.get(name)
            if path:
                try:
                    blob = Path(root, path).read_bytes()
                    out[key] = blob[-PREVIEW_BYTES:].decode("utf-8", "replace")
                except OSError:
                    out[key] = ""
    return out


def submit(root, argv: list[str], idempotency_key: str | None = None,
           timeout_seconds: int | None = None, wait: bool = False,
           runner=None) -> dict:
    """Create a job and start it. `runner` is a test hook:
    ``callable(argv) -> (exit_code, stdout, stderr)``."""
    root = Path(root)
    argv = [str(a) for a in (argv or [])]
    if not argv:
        return {"ok": False, "error": "empty job argv"}
    key = str(idempotency_key)[:200] if idempotency_key else None
    with flock.locked(_index(root)):
        data = _load(root)
        if key:
            for job in data["jobs"].values():
                if job.get("idempotency_key") == key and \
                        job.get("state") not in ("failed", "cancelled", "lost"):
                    job["deduplicated"] = True
                    return {"ok": True, "deduplicated": True,
                            "job": _public(job, root)}
        jid = f"job-{int(data['next']):04d}"
        data["next"] = int(data["next"]) + 1
        out_path = jobs_dir(root) / f"{jid}.out"
        err_path = jobs_dir(root) / f"{jid}.err"
        job = {
            "id": jid,
            "argv": argv,
            "idempotency_key": key,
            "state": "queued",
            "created_at": _now(),
            "started_at": None,
            "finished_at": None,
            "exit_code": None,
            "timeout_seconds": int(timeout_seconds) if timeout_seconds else None,
            "pid": None,
            # Paths are recorded in the same locked write as the job so a
            # fast child worker never sees a null stdout_path.
            "stdout_path": str(out_path.relative_to(root)),
            "stderr_path": str(err_path.relative_to(root)),
            "error": None,
        }
        data["jobs"][jid] = job
        _save(root, data)

    out_path = jobs_dir(root) / f"{jid}.out"
    err_path = jobs_dir(root) / f"{jid}.err"

    if runner is not None:
        try:
            exit_code, stdout, stderr = runner(argv)
        except Exception as exc:  # noqa: BLE001 - a test runner failing is data
            exit_code, stdout, stderr = 1, "", str(exc)
        out_path.write_text(stdout or "", encoding="utf-8")
        err_path.write_text(stderr or "", encoding="utf-8")
        state = "succeeded" if exit_code == 0 else "failed"
        res = _finalize(root, jid, state, exit_code=exit_code)
        job = res.get("job") or {}
        job["stdout_preview"] = (stdout or "")[-PREVIEW_BYTES:]
        job["stderr_preview"] = (stderr or "")[-PREVIEW_BYTES:]
        return {"ok": True, "deduplicated": False, "job": job}

    cmd = _child_prefix() + ["job", "_run", "--root", str(root), "--id", jid]
    flags = 0
    if os.name == "nt":
        flags = getattr(subprocess, "DETACHED_PROCESS", 0) | \
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    try:
        proc = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, creationflags=flags,
            start_new_session=(os.name != "nt"))
    except OSError as exc:
        _finalize(root, jid, "failed", error=f"cannot start job: {exc}")
        return {"ok": False, "error": f"cannot start job: {exc}", "job": {"id": jid}}
    with flock.locked(_index(root)):
        data = _load(root)
        pipeline = data["jobs"].get(jid)
        # A very fast job may already have finished in the worker; never
        # overwrite a terminal state with "running".
        if pipeline is not None and pipeline.get("state") not in TERMINAL:
            pipeline["pid"] = proc.pid
            pipeline["state"] = "running"
            pipeline["started_at"] = pipeline.get("started_at") or _now()
            _save(root, data)
    if wait:
        outcome = _wait_job(root, jid, timeout=timeout_seconds or 300)
        if "state" in outcome:
            return {"ok": outcome.get("state") == "succeeded",
                    "deduplicated": False, "job": outcome}
        return {"ok": False, "deduplicated": False,
                "error": outcome.get("error"), "code": outcome.get("code"),
                "job": _public(_load(root)["jobs"][jid], root)}
    with flock.locked(_index(root)):
        data = _load(root)
        return {"ok": True, "deduplicated": False,
                "job": _public(data["jobs"][jid], root)}


def _run_child(root, jid: str) -> int:
    """Worker entry point: run the job command and record its result."""
    root = Path(root)
    with flock.locked(_index(root)):
        data = _load(root)
        job = data["jobs"].get(jid)
        if job is None:
            return 2
        job["state"] = "running"
        job["pid"] = os.getpid()
        job["started_at"] = job.get("started_at") or _now()
        argv = list(job["argv"])
        timeout = job.get("timeout_seconds")
        out_path = root / job["stdout_path"]
        err_path = root / job["stderr_path"]
        _save(root, data)
    exit_code, stdout, stderr = 1, b"", b""
    error = None
    try:
        # Job argv is a plasma CLI command ("inbox stats ..."), so run it
        # through the same interpreter/executable that owns this job.
        proc = subprocess.run(_child_prefix() + argv, capture_output=True,
                              timeout=timeout if timeout else None,
                              check=False)
        exit_code, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        exit_code = 124
        error = f"timeout after {exc.timeout}s"
        stdout = exc.stdout or b""
        stderr = exc.stderr or b""
    except OSError as exc:
        error = f"cannot run: {exc}"
    out_path.write_bytes(stdout or b"")
    err_path.write_bytes(stderr or b"")
    state = "succeeded" if exit_code == 0 and not error else "failed"
    _finalize(root, jid, state, exit_code=exit_code, error=error)
    return 0 if state == "succeeded" else 1


def status(root, jid: str) -> dict:
    root = Path(root)
    data = _load(root)
    job = data["jobs"].get(jid)
    if job is None:
        return {"ok": False, "error": f"no such job: {jid}", "code": "NOT_FOUND"}
    if job.get("state") == "running" and job.get("pid") and \
            not _pid_alive(job.get("pid")):
        # The worker vanished without recording a result. Wait a short
        # grace period after start so one transient pid-probe hiccup cannot
        # mark a live job lost.
        started = _epoch(job.get("started_at"))
        if started is None or time.time() - started >= 2.0:
            _finalize(root, jid, "lost", error="worker exited without a result")
            job = _load(root)["jobs"].get(jid, job)
    return {"ok": True, "job": _public(job, root)}


def _wait_job(root, jid: str, timeout: float = 300.0) -> dict:
    deadline = time.monotonic() + max(0.1, float(timeout))
    while True:
        res = status(root, jid)
        if not res.get("ok"):
            return res
        if res["job"].get("state") in TERMINAL:
            return res["job"]
        if time.monotonic() > deadline:
            return {"ok": False, "error": f"job {jid} still running after "
                                           f"{timeout}s", "code": "TIMEOUT",
                    "job": res["job"]}
        time.sleep(0.05)


def wait(root, jid: str, timeout: float = 300.0) -> dict:
    return _wait_job(root, jid, timeout=timeout)


def cancel(root, jid: str) -> dict:
    root = Path(root)
    data = _load(root)
    job = data["jobs"].get(jid)
    if job is None:
        return {"ok": False, "error": f"no such job: {jid}"}
    if job.get("state") in TERMINAL:
        return {"ok": True, "job": _public(job, root), "cancelled": False}
    pid = job.get("pid")
    if pid:
        try:
            os.kill(int(pid), 15)
        except OSError as exc:
            if _pid_alive(pid):
                return {"ok": False,
                        "error": f"cannot signal job pid {pid}: {exc}",
                        "job": _public(job, root)}
    _finalize(root, jid, "cancelled", error="cancelled by request")
    return {"ok": True, "cancelled": True,
            "job": _public(_load(root)["jobs"][jid], root)}


def list_jobs(root, limit: int = 50) -> dict:
    data = _load(root)
    jobs = sorted(data["jobs"].values(),
                  key=lambda j: str(j.get("created_at") or ""), reverse=True)
    jobs = jobs[:max(1, min(int(limit), 200))]
    return {"ok": True, "count": len(jobs), "jobs": jobs}
