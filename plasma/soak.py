"""Deterministic bounded soak test for the lake-less event pipeline.

Generates a synthetic JSONL event store of a chosen size, then runs repeated
bounded-tail read + detector + incremental-window rounds while recording
wall time, tracemalloc peak and window/state sizes. The test asserts that
reads stay capped (<= 5000 rows) and the incremental window stays bounded,
so a large store never turns into a lake or unbounded memory growth.
"""

from __future__ import annotations

import datetime as _dt
import json
import random
import tempfile
import time
import tracemalloc
from pathlib import Path

from . import chain, edge, query, swarm, watch

PROCESSES = ("explorer.exe", "svchost.exe", "cmd.exe", "powershell.exe",
             "notepad.exe", "chrome.exe", "python.exe", "msedge.exe")
USERS = ("CORP\\analyst", "CORP\\admin", "CORP\\svc-app", "CORP\\dev")


def _iso(epoch: float) -> str:
    return _dt.datetime.fromtimestamp(
        epoch, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def generate(path, count: int = 20000, seed: int = 1337,
             now: float | None = None) -> dict:
    """Write ``count`` deterministic valid event rows to ``path``."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    count = max(1, int(count))
    rng = random.Random(int(seed))
    end = time.time() if now is None else float(now)
    start = end - 1800.0
    began = time.perf_counter()
    total = 0
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for index in range(count):
            ts = _iso(start + (end - start) * (index / max(1, count - 1)))
            bucket = index % 100
            user = USERS[index % len(USERS)]
            if bucket < 55:
                proc = PROCESSES[index % len(PROCESSES)]
                row = {
                    "ts": ts, "host": "SOAK", "source": "soak",
                    "kind": "process", "event_id": 1, "severity": "low",
                    "score": 0.1, "action": "observed",
                    "process": proc, "parent": "explorer.exe",
                    "pid": 1000 + index % 700, "ppid": 1000,
                    "user": user,
                    "cmdline": f"{proc} --worker {index % 97}",
                }
            elif bucket < 70:
                row = {
                    "ts": ts, "host": "SOAK", "source": "soak",
                    "kind": "network", "event_id": 12, "severity": "low",
                    "score": 0.1, "action": "observed",
                    "process": "chrome.exe", "pid": 2000 + index % 300,
                    "user": user, "dest_ip": f"198.51.100.{1 + index % 180}",
                    "dest_port": 443 if index % 2 else 80,
                }
            elif bucket < 80:
                event_id = 4625 if index % 20 == 0 else 4624
                row = {
                    "ts": ts, "host": "SOAK", "source": "soak",
                    "kind": "auth", "event_id": event_id,
                    "severity": "medium" if event_id == 4625 else "info",
                    "score": 0.5 if event_id == 4625 else 0.1,
                    "action": "logged", "user": user,
                    "description": "logon failed" if event_id == 4625 else "logon ok",
                }
            elif bucket < 90:
                if index % 2:
                    row = {
                        "ts": ts, "host": "SOAK", "source": "soak",
                        "kind": "file", "event_id": 30, "severity": "low",
                        "score": 0.1, "action": "observed",
                        "process": "notepad.exe", "pid": 3000 + index % 100,
                        "file_path": f"C:\\Users\\SOAK\\Documents\\note-{index % 400}.txt",
                    }
                else:
                    row = {
                        "ts": ts, "host": "SOAK", "source": "soak",
                        "kind": "registry", "event_id": 5, "severity": "low",
                        "score": 0.1, "action": "observed",
                        "process": "svchost.exe", "pid": 3100 + index % 100,
                        "registry_path": "HKLM\\SOFTWARE\\Contoso\\Settings\\Value"
                                         f"{index % 50}",
                    }
            else:
                row = {
                    "ts": ts, "host": "SOAK", "source": "soak",
                    "kind": "http", "event_id": 1, "severity": "info",
                    "score": 0.1, "action": "observe",
                    "src_ip": f"203.0.113.{1 + index % 200}",
                    "method": "GET", "path": f"/static/app-{index % 120}.js",
                    "status": 200 if index % 17 else 404,
                    "user_agent": rng.choice(("Mozilla/5.0", "curl/8.4")),
                }
            line = json.dumps(row, ensure_ascii=False, sort_keys=True)
            fh.write(line + "\n")
            total += len(line) + 1
    elapsed = time.perf_counter() - began
    return {
        "events": count, "bytes": total, "seconds": round(elapsed, 4),
        "events_per_second": int(count / elapsed) if elapsed > 0 else count,
        "path": str(path),
    }


def _state_bytes(path: Path) -> int:
    try:
        return path.stat().st_size if path.exists() else 0
    except OSError:
        return 0


def run(count: int = 20000, rounds: int = 3, seed: int = 1337,
        keep_dir=None, max_rows: int = 5000) -> dict:
    rounds = max(1, int(rounds))
    temp_ctx = None
    if keep_dir:
        root = Path(keep_dir)
        root.mkdir(parents=True, exist_ok=True)
    else:
        temp_ctx = tempfile.TemporaryDirectory(prefix="plasma-soak-")
        root = Path(temp_ctx.name)
    try:
        store = root / "data" / "events.jsonl"
        generated = generate(store, count=count, seed=seed)
        tracemalloc.start()
        round_results = []
        last_findings = {"chain": 0, "swarm": 0, "edge": 0}
        max_peak = 0
        try:
            for number in range(1, rounds + 1):
                began = time.perf_counter()
                rows = query._load_rows(store, max_rows=max_rows)
                chain_res = chain.scan(rows)
                chain_findings = (chain_res.get("findings")
                                  if isinstance(chain_res, dict) else [])
                swarm_findings = swarm.scan_rows(rows)
                edge_res = edge.scan_store(store, max_rows=max_rows)
                edge_findings = edge_res.get("findings") or []
                window_rows = watch._incremental_rows(root, store,
                                                      seed_rows=rows)
                elapsed = time.perf_counter() - began
                _cur, peak = tracemalloc.get_traced_memory()
                max_peak = max(max_peak, peak)
                state_bytes = _state_bytes(root / watch.SWARM_WINDOW_FILE)
                last_findings = {
                    "chain": len(chain_findings),
                    "swarm": len(swarm_findings),
                    "edge": len(edge_findings),
                }
                round_results.append({
                    "round": number,
                    "seconds": round(elapsed, 4),
                    "loaded_rows": len(rows),
                    "window_rows": len(window_rows),
                    "window_state_bytes": state_bytes,
                    "findings": dict(last_findings),
                    "peak_memory_mb": round(peak / (1024 * 1024), 2),
                })
        finally:
            tracemalloc.stop()
        max_loaded = max(r["loaded_rows"] for r in round_results)
        max_window = max(r["window_rows"] for r in round_results)
        bounded = bool(max_loaded <= max_rows and max_window <= max_rows)
        result = {
            "ok": bounded,
            "events": generated["events"],
            "rounds": rounds,
            "store_bytes": generated["bytes"],
            "store_mb": round(generated["bytes"] / (1024 * 1024), 2),
            "write_seconds": generated["seconds"],
            "events_per_second": generated["events_per_second"],
            "load_cap": max_rows,
            "max_loaded_rows": max_loaded,
            "max_window_rows": max_window,
            "bounded": bounded,
            "max_round_seconds": max(r["seconds"] for r in round_results),
            "peak_memory_mb": round(max_peak / (1024 * 1024), 2),
            "findings": last_findings,
            "round_results": round_results,
            "workdir": str(root) if keep_dir else None,
        }
        return result
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()
