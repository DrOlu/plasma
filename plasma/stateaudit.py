"""Inventory and read-only audit of explicit and implicit state machines.

Every workflow in Plasma has an explicit machine in ``plasma.statemachine``
(persisted) or ``plasma.lifecycle`` (classifiers over journals and state
files). This module lists them and inspects the state actually on disk under
``--root``: unknown states, malformed rows, a broken heartbeat chain or a
corrupt state file are reported as issues without mutating anything.
"""

from __future__ import annotations

import json
import time
from collections import Counter
from pathlib import Path

from . import lifecycle, statemachine


def machines() -> list[dict]:
    catalog = lifecycle.machine_catalog()
    update = statemachine.UPDATE_MACHINE
    catalog.append({
        "name": update.name,
        "states": list(update.states),
        "initial": update.initial,
        "terminal": list(update.terminal),
        "transitions": {state: list(targets)
                        for state, targets in update.transitions.items()},
        "persisted": "state/update.json",
    })
    return catalog


def _read_json_file(path: Path):
    """Return (data, error) without mutating the file."""
    if not path.exists():
        return None, None
    try:
        return json.loads(path.read_text(encoding="utf-8-sig")), None
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"{path.name}: unreadable ({exc})"


def _read_jsonl(path: Path):
    rows: list[dict] = []
    errors: list[str] = []
    if not path.exists():
        return rows, errors
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return [], [f"{path.name}: unreadable ({exc})"]
    for idx, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            errors.append(f"{path.name}:{idx}: invalid JSON")
            continue
        if isinstance(row, dict):
            rows.append(row)
        else:
            errors.append(f"{path.name}:{idx}: not an object")
    return rows, errors


def audit(root) -> dict:
    root = Path(root)
    issues: list[str] = []
    observations: dict = {}

    # persisted update machine
    update_path = statemachine.state_path(root,
                                           statemachine.UPDATE_MACHINE.name)
    update_info = {"exists": update_path.exists(), "state": None}
    if update_path.exists():
        data, error = _read_json_file(update_path)
        if error:
            issues.append(error)
        elif not isinstance(data, dict) or data.get("state") not in (
                statemachine.UPDATE_MACHINE.states):
            state_value = data.get("state") if isinstance(data, dict) else data
            issues.append(f"state/update.json: unknown state {state_value!r}")
        else:
            update_info["state"] = data["state"]
    observations["update"] = update_info

    # enforce journal rows
    enforce_rows, enforce_errors = _read_jsonl(root / "enforce-journal.jsonl")
    issues.extend(enforce_errors)
    enforce_counts: Counter = Counter()
    for idx, row in enumerate(enforce_rows, 1):
        status = str(row.get("status") or "")
        if status not in lifecycle.ENFORCE.states:
            issues.append(
                f"enforce row {row.get('id', idx)}: unknown status {status!r}")
            enforce_counts["failed"] += 1
        else:
            enforce_counts[status] += 1
    observations["enforce_rows"] = dict(enforce_counts)

    # blocklist entries
    block_data, block_error = _read_json_file(root / "blocklist.json")
    block_counts: Counter = Counter()
    if block_error:
        issues.append(block_error)
    elif isinstance(block_data, dict) and isinstance(block_data.get("entries"), list):
        now = time.time()
        for entry in block_data["entries"]:
            if not isinstance(entry, dict):
                issues.append("blocklist.json: entry is not an object")
                continue
            block_counts[lifecycle.blocklist_state(entry, now=now)] += 1
    elif block_data is not None:
        issues.append("blocklist.json: entries is not a list")
    observations["blocklist"] = dict(block_counts)

    # inbox rows
    inbox_data, inbox_error = _read_json_file(root / "inbox.json")
    inbox_counts: Counter = Counter()
    if inbox_error:
        issues.append(inbox_error)
    elif isinstance(inbox_data, dict) and isinstance(inbox_data.get("rows"), list):
        now = time.time()
        for row in inbox_data["rows"]:
            if not isinstance(row, dict):
                issues.append("inbox.json: row is not an object")
                continue
            inbox_counts[lifecycle.inbox_state(row, now=now)] += 1
    elif inbox_data is not None:
        issues.append("inbox.json: rows is not a list")
    observations["inbox"] = dict(inbox_counts)

    # jobs
    jobs_data, jobs_error = _read_json_file(root / "jobs" / "jobs.json")
    job_counts: Counter = Counter()
    if jobs_error:
        issues.append(jobs_error)
    elif isinstance(jobs_data, dict) and isinstance(jobs_data.get("jobs"), dict):
        for jid, job in jobs_data["jobs"].items():
            if not isinstance(job, dict) or str(
                    job.get("state") or "") not in lifecycle.JOB.states:
                state_value = job.get("state") if isinstance(job, dict) else job
                issues.append(f"jobs/{jid}: unknown state {state_value!r}")
                job_counts["failed"] += 1
                continue
            job_counts[lifecycle.job_state(job)] += 1
    elif jobs_data is not None:
        issues.append("jobs/jobs.json: jobs is not an object")
    observations["jobs"] = dict(job_counts)

    # edge follow state
    follow_data, follow_error = _read_json_file(root / "edge-follow-state.json")
    follow_info: dict = {}
    if follow_error:
        issues.append(follow_error)
    elif isinstance(follow_data, dict) and isinstance(follow_data.get("logs"), dict):
        for log_key, entry in follow_data["logs"].items():
            if not isinstance(entry, dict):
                issues.append(f"edge follow state for {log_key}: not an object")
                follow_info[log_key] = "error"
                continue
            try:
                offset = int(entry.get("offset") or 0)
            except (TypeError, ValueError):
                offset = -1
            rotated = False
            try:
                path_obj = Path(str(log_key))
                if (offset >= 0 and path_obj.exists()
                        and path_obj.stat().st_size < offset):
                    rotated = True
            except OSError:
                pass
            if offset < 0:
                issues.append(f"edge follow state for {log_key}: invalid offset")
                follow_info[log_key] = "error"
            else:
                follow_info[log_key] = lifecycle.edge_follow_state(
                    entry, rotated=rotated)
    elif follow_data is not None:
        issues.append("edge-follow-state.json: logs is not an object")
    observations["edge_follow"] = follow_info

    # watch heartbeat
    from . import watch
    heartbeat = watch.verify_heartbeat(root)
    observations["heartbeat"] = lifecycle.heartbeat_state(heartbeat)
    if observations["heartbeat"] == "tampered":
        issues.append("watch-heartbeat.json: digest chain is broken")

    # edge push target state
    push_data, push_error = _read_json_file(root / "edgepush-state.json")
    push_info: dict = {}
    if push_error:
        issues.append(push_error)
    elif isinstance(push_data, dict) and isinstance(push_data.get("targets"), dict):
        for name, record in push_data["targets"].items():
            if not isinstance(record, dict):
                issues.append(f"edgepush target {name}: not an object")
                push_info[name] = "failed"
                continue
            push_info[name] = lifecycle.edge_push_state(record)
    elif push_data is not None:
        issues.append("edgepush-state.json: targets is not an object")
    observations["edge_push_targets"] = push_info

    # self-protection (tamper hardening) state
    sp_data, sp_error = _read_json_file(root / "selfprotect-state.json")
    if sp_error:
        issues.append(sp_error)
    elif sp_data is None:
        observations["self_protect"] = "unhardened"
    elif not isinstance(sp_data, dict):
        issues.append("selfprotect-state.json: not an object")
        observations["self_protect"] = "failed"
    else:
        if "acl_backup" in sp_data and not isinstance(sp_data.get("acl_backup"), list):
            issues.append("selfprotect-state.json: acl_backup is not a list")
        observations["self_protect"] = lifecycle.selfprotect_state(sp_data)

    # indicator bundle, when present at the state root
    indicators_data, ind_error = _read_json_file(root / "indicators.json")
    if ind_error:
        issues.append(ind_error)
    if indicators_data is not None:
        observations["indicators"] = lifecycle.indicator_bundle_state(
            indicators_data)

    return {
        "ok": not issues,
        "machines": len(machines()),
        "observations": observations,
        "issues": issues,
    }
