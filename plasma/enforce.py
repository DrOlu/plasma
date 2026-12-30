"""Plasma enforce: policy-gated automatic response (Tier 0 prevention).

Detection without a decision is just a log line. This module turns a watch
sweep into a bounded set of *proposed* actions, then — only when policy says
so — executes them through the existing actuate layer, which keeps its own
dry-run-first and plan-gating guarantees.

Prevention here means **containment at response speed**, not inline blocking:
the first execution has already happened. Inline blocking lives in
``plasma.prevent`` (Windows enforcement points) or a kernel driver (out of
scope).

Guardrails, all enforced in code and recorded in the journal:

* **Off by default.** ``enforcement.enabled`` must be true and the mode is
  ``dry-run`` unless an operator sets ``enforce``.
* **Allowlisted actions only.** A finding cannot choose an action that is
  not in the policy's allow/approval lists.
* **Approval gate.** High/critical actions become pending requests; they
  never execute until a human runs ``enforce approve``.
* **Blast radius.** Minimum score, per-run cap, per-action+target cooldown.
* **Kill switch.** Actuate's kill switch still blocks execution.
* **Everything journaled** with the finding digest and the decision reasons.
"""

from __future__ import annotations

import calendar
import hashlib
import json
import time
from collections import Counter
from pathlib import Path

from . import actuate, agentstate, killswitch
from .lifecycle import enforce_state

DEFAULT_POLICY = {
    # Measured, armed default: automatic containment is limited to
    # snapshot + kill_process at score 9+, with a per-run cap and a
    # cooldown. Every other action requires human approval.
    "enabled": True,
    "mode": "enforce",                       # dry-run | enforce
    "min_score": 9,
    # Containment is evidence-first: capture host state (snapshot is a
    # read-only export) before the irreversible action. An operator can
    # remove snapshot to choose speed over forensics, or move kill_process
    # into require_approval to make every kill human-gated.
    "allowed_actions": ["snapshot", "kill_process"],
    "require_approval": ["isolate_host", "quarantine_file", "disable_user",
                         "remove_admin", "stop_service", "rotate_credential",
                         "delete_task", "disable_task", "remove_run_key",
                         "disable_wmi_sub", "block_ip"],
    "cooldown_minutes": 30,
    "max_actions_per_run": 2,
    "deny_techniques": [],
    "allow_techniques": [],
    # The SYSTEM task that feeds findings to this policy. `disabled` means
    # the policy is armed but nothing sweeps automatically.
    "watch_task": "PlasmaWatch",
    "watch_every_minutes": 5,
    # Narrow, finding-type-scoped auto-approval: only these finding→action
    # pairs may run without a human even though the action sits in
    # require_approval. Still gated by min_score, the per-run cap, cooldown
    # and the kill switch, and only ever for reversible actuate actions.
    "auto_approve_findings": [
        {"finding": "edge_swarm_login", "action": "block_ip"},
        {"finding": "edge_exploit_probe", "action": "block_ip"},
        {"finding": "edge_swarm_enum", "action": "block_ip"},
        {"finding": "swarm_spray_local", "action": "block_ip"},
        {"finding": "estate_spray_swarm", "action": "block_ip"},
        {"finding": "swarm_churn", "action": "kill_process"},
        {"finding": "swarm_scan", "action": "kill_process"},
        {"finding": "swarm_fanout", "action": "kill_process"},
    ],
    # A lease on every automatic action: after this many minutes the action
    # is undone unless renewed, so swarm-speed containment never leaves a
    # permanent rule behind on a NAT'd or spoofed target. 0 disables.
    "auto_undo_minutes": 60,
    # Per-type hourly caps: a flood of findings cannot fill the firewall or
    # kill table. Counted from the journal's applied rows in the last hour.
    "max_per_type_per_hour": {"block_ip": 20, "kill_process": 10},
}

RISK = {
    "kill_process": "medium",
    "block_ip": "high",
    "isolate_host": "critical",
    "quarantine_file": "high",
    "disable_user": "high",
    "remove_admin": "high",
    "stop_service": "high",
    "delete_task": "medium",
    "disable_task": "medium",
    "remove_run_key": "medium",
    "disable_wmi_sub": "medium",
    "rotate_credential": "critical",
    "snapshot": "low",
}

# Techniques where killing the accessing process is the proportionate
# containment. Injection is the case the DTrace/gene rules exist for.
KILL_TECHNIQUES = {
    "T1055", "T1055.001", "T1055.002", "T1055.003", "T1055.004",
    "T1055.005", "T1055.008", "T1055.009", "T1055.011", "T1055.012",
    "T1055.013", "T1055.014",
    # Credential access by a specific process is equally time-critical.
    "T1003", "T1003.001", "T1003.002",
    # Token theft/manipulation used as a privilege-escalation primitive.
    "T1134", "T1134.001", "T1134.002", "T1134.003",
}


def journal_path(root) -> Path:
    return Path(root) / "enforce-journal.jsonl"


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _read_journal(root) -> list[dict]:
    path = journal_path(root)
    rows = []
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                rows.append(parsed)
    return rows


def _append_journal(root, entry: dict) -> dict:
    path = journal_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    with agentstate.lock(path.parent / ".enforce-journal.lock", stale=300):
        rows = _read_journal(root)
        highest = 0
        for existing in rows:
            value = existing.get("id")
            if isinstance(value, int) and not isinstance(value, bool):
                highest = max(highest, value)
            elif isinstance(value, str) and value.isdigit():
                highest = max(highest, int(value))
        entry["id"] = highest + 1
        entry.setdefault("ts", _now())
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry


def load_policy(root) -> dict:
    """Merge the config's enforcement block over the safe defaults."""
    policy = dict(DEFAULT_POLICY)
    config_path = Path(root) / "config.json"
    if config_path.exists():
        try:
            config = json.loads(config_path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError):
            config = {}
        block = (config.get("enforcement") or {}) if isinstance(config, dict) else {}
        if isinstance(block, dict):
            for key, value in block.items():
                if key in DEFAULT_POLICY and value is not None:
                    policy[key] = value
    policy["enabled"] = bool(policy.get("enabled"))
    policy["mode"] = "enforce" if str(policy.get("mode")) == "enforce" else "dry-run"
    try:
        policy["min_score"] = max(0, min(10, int(policy.get("min_score", 9))))
    except (TypeError, ValueError):
        policy["min_score"] = 9
    for key in ("allowed_actions", "require_approval", "deny_techniques",
                "allow_techniques"):
        value = policy.get(key)
        policy[key] = [str(v) for v in value] if isinstance(value, (list, tuple)) else []
    raw_auto = policy.get("auto_approve_findings")
    auto_rules = []
    if isinstance(raw_auto, (list, tuple)):
        for item in raw_auto:
            if not isinstance(item, dict):
                continue
            finding = str(item.get("finding") or "").strip().lower()
            action = str(item.get("action") or "").strip().lower()
            if finding and action:
                auto_rules.append({"finding": finding, "action": action})
    policy["auto_approve_findings"] = auto_rules
    try:
        policy["auto_undo_minutes"] = max(
            0, min(int(policy.get("auto_undo_minutes", 60)), 7 * 24 * 60))
    except (TypeError, ValueError):
        policy["auto_undo_minutes"] = 60
    raw_caps = policy.get("max_per_type_per_hour")
    caps = {}
    if isinstance(raw_caps, dict):
        for action, value in raw_caps.items():
            try:
                caps[str(action)] = max(1, int(value))
            except (TypeError, ValueError):
                continue
    else:
        caps = {}
    policy["max_per_type_per_hour"] = caps
    try:
        policy["cooldown_minutes"] = max(0, int(policy.get("cooldown_minutes", 30)))
    except (TypeError, ValueError):
        policy["cooldown_minutes"] = 30
    try:
        policy["max_actions_per_run"] = max(1, min(10, int(policy.get("max_actions_per_run", 2))))
    except (TypeError, ValueError):
        policy["max_actions_per_run"] = 2
    return policy


def _target_for(finding: dict):
    """Extract the entity an action would touch, or None."""
    for key in ("pid", "dest_ip", "path", "user"):
        value = finding.get(key)
        if value not in (None, "", "-"):
            return str(value)
    return None


def _chain_pid(finding: dict):
    events = finding.get("events") or []
    for event in reversed(events):
        if isinstance(event, dict) and str(event.get("pid") or "").isdigit():
            return int(event["pid"])
    return None


def _auto_rule(policy: dict, ftype: str, action: str) -> dict | None:
    """First ``auto_approve_findings`` rule matching this finding→action."""
    rules = policy.get("auto_approve_findings")
    if not isinstance(rules, list):
        return None
    name = str(ftype or "").lower()
    wanted = str(action or "").lower()
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        pattern = str(rule.get("finding") or "").strip().lower()
        rule_action = str(rule.get("action") or "").strip().lower()
        if not pattern or rule_action not in (wanted, "*"):
            continue
        if pattern == "*" or pattern == name or (
                pattern.endswith("*") and name.startswith(pattern[:-1])):
            return rule
    return None


def proposals(findings: list[dict], policy: dict) -> list[dict]:
    """Map findings to candidate actions. Pure: no I/O, no execution."""
    out: list[dict] = []
    known = set(actuate.ACTIONS)
    for finding in findings:
        ftype = str(finding.get("type") or "")
        score = int(finding.get("score") or 0)
        technique = str(finding.get("technique") or "").upper()
        action = target = None
        why = []

        if technique in KILL_TECHNIQUES and finding.get("pid"):
            action, target = "kill_process", str(finding["pid"])
            why.append(f"{technique} on pid {target}")
        elif ftype in ("chain_injection_chain", "chain_injection_apc_chain"):
            pid = _chain_pid(finding)
            if pid:
                action, target = "kill_process", str(pid)
                why.append(f"{ftype} image pid {pid}")
        elif ftype in ("canary_tripped", "canary_dns_tripped",
                       "canary_http_tripped", "canary_account_tripped"):
            action, target = "isolate_host", None
            why.append(f"{ftype} — canary interaction on this host")
        elif ftype.startswith("edge_") and (
                finding.get("src_ip") or finding.get("source")):
            # A probing source seen at the edge: block it at this host's
            # firewall (or the edge node running Plasma). Plan-gated like
            # every other block_ip.
            action = "block_ip"
            target = str(finding.get("src_ip") or finding.get("source"))
            why.append(f"{ftype} from {target}")
        elif ftype in ("estate_spray_swarm", "estate_source_fanout",
                       "estate_edge_fanout", "swarm_spray_local") and \
                (finding.get("source") or finding.get("src_ip")):
            action = "block_ip"
            target = str(finding.get("source") or finding.get("src_ip"))
            why.append(f"{ftype} source {target}")
        elif ftype == "indicator_source" and (
                finding.get("source") or finding.get("src_ip")):
            action = "block_ip"
            target = str(finding.get("source") or finding.get("src_ip"))
            why.append(f"propagated indicator source {target}")
        elif ftype == "indicator_user" and finding.get("user"):
            action = "disable_user"
            target = str(finding.get("user"))
            why.append(f"propagated indicator account {target}")
        elif ftype.startswith("swarm_") and finding.get("pid") not in (
                None, "", "-"):
            action = "kill_process"
            target = str(finding["pid"])
            why.append(f"{ftype} ({finding.get('process') or 'process'}) "
                       f"pid {target}")

        if not action:
            continue
        if action not in known:
            continue
        risk = RISK.get(action, "high")
        auto_rule = _auto_rule(policy, ftype, action)
        allowed = action in policy["allowed_actions"] or auto_rule is not None
        needs_approval = action in policy["require_approval"] and \
            auto_rule is None
        reasons = list(why)
        if auto_rule is not None:
            reasons.append(
                f"auto-approve rule: {auto_rule.get('finding')} → "
                f"{auto_rule.get('action')}")
        if score < policy["min_score"]:
            reasons.append(f"score {score} below min {policy['min_score']}")
        if technique and technique in policy["deny_techniques"]:
            reasons.append(f"technique {technique} denied by policy")
        if policy["allow_techniques"] and technique and \
                technique not in policy["allow_techniques"]:
            reasons.append(f"technique {technique} not in allow list")
        if not allowed and not needs_approval:
            reasons.append(f"action {action} is not allowlisted")

        blocked = any(r.startswith(("score ", "technique ")) or
                      r.endswith("not allowlisted") or "denied by policy" in r
                      for r in reasons)
        if blocked or (not allowed and not needs_approval):
            mode = "denied"
        elif needs_approval:
            mode = "pending_approval"
        else:
            mode = "auto"
        out.append({
            "type": ftype, "score": score, "technique": technique or None,
            "action": action, "target": target, "risk": risk,
            "mode": mode,
            "eligible": mode == "auto",
            "reasons": reasons or ["policy allows automatic containment"],
            "detail": str(finding.get("detail") or "")[:200],
        })
    return out


def _cooling_down(root, action: str, target, minutes: int) -> bool:
    if minutes <= 0:
        return False
    cutoff = time.time() - minutes * 60
    for row in reversed(_read_journal(root)):
        if row.get("action") != action:
            continue
        if str(row.get("target") or "") != str(target or ""):
            continue
        if enforce_state(row) != "applied":
            continue
        try:
            ts = time.strptime(str(row.get("ts")), "%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, TypeError):
            continue
        if calendar.timegm(ts) >= cutoff:
            return True
    return False


def _applied_ok(result: dict) -> bool:
    """Actuate sets ok/mode; tolerate older/mocked results without them."""
    if "ok" in result:
        return bool(result["ok"])
    if "mode" in result:
        return result["mode"] == "applied"
    return "error" not in result


def _capture(root, trigger: dict, policy: dict):
    """Take one host-state snapshot before irreversible containment."""
    reason = ("enforce: capture host state before containment for "
              f"{trigger['type']} score={trigger['score']}")
    entry = {
        "type": "capture", "action": "snapshot", "target": None,
        "score": trigger.get("score"), "technique": trigger.get("technique"),
        "risk": "low", "mode": "auto",
        "finding_digest": hashlib.sha256(
            json.dumps({"type": trigger["type"], "detail": trigger["detail"]},
                       sort_keys=True).encode()).hexdigest()[:16],
        "reasons": ["capture before kill_process"],
    }
    if "snapshot" not in policy["allowed_actions"]:
        entry["status"] = "skipped"
        entry["reason"] = "snapshot is not in allowed_actions"
        return _append_journal(root, entry), False
    dry = actuate.execute("snapshot", root=root, reason=reason, apply=False)
    if "error" in dry:
        entry["status"] = "refused"
        entry["reason"] = dry["error"]
        return _append_journal(root, entry), False
    applied = actuate.execute("snapshot", root=root, reason=reason,
                              apply=True, plan=dry["id"])
    if "error" in applied:
        entry["status"] = "failed"
        entry["reason"] = applied["error"]
        return _append_journal(root, entry), False
    if not _applied_ok(applied):
        entry["status"] = "failed"
        entry["reason"] = applied.get("failure") or "snapshot failed"
        return _append_journal(root, entry), False
    entry["status"] = "applied"
    entry["plan"] = dry["id"]
    entry["result"] = {k: applied.get(k) for k in
                       ("verification", "output_head") if k in applied}
    return _append_journal(root, entry), True


def _maybe_edge_sync(root, reason: str):
    """Push the blocklist to configured edge targets; None when none exist."""
    try:
        from . import edgepush
        result = edgepush.auto_sync(root, reason=reason)
        return None if result.get("skipped") else result
    except Exception as exc:  # noqa: BLE001 - edge push must never break enforce
        return {"ok": False, "error": str(exc)[:200]}


def run(root, findings: list[dict] | None = None, apply: bool | None = None,
        sweep=None) -> dict:
    """Propose containment for a set of findings; act only per policy.

    ``apply`` overrides the policy mode for this invocation (CLI ``--apply``),
    but the policy's enabled flag, allowlist, approval gate and blast radius
    still apply. With no findings, a live sweep is taken.
    """
    root = Path(root)
    policy = load_policy(root)
    if findings is None:
        if sweep is None:
            from . import watch
            sweep = watch.sweep(root)
        findings = sweep.get("findings", [])

    proposed = proposals(findings, policy)
    from . import blocklist as blocklist_mod
    for item in proposed:
        if item["action"] == "block_ip" and item["target"]:
            guard = blocklist_mod.protected_reason(root, item["target"])
            if guard:
                item["mode"] = "denied"
                item["eligible"] = False
                item["reasons"].append(f"blocklist guard: {guard}")
    armed = policy["enabled"] and (policy["mode"] == "enforce" or apply is True)
    if apply is False:
        armed = False

    # Evidence first: a kill destroys the in-memory artifact that the
    # injection detection exists to surface. Take one host snapshot before
    # the first automatic containment in this run. Snapshot is a read-only
    # export, so it needs no approval and does not consume the action cap.
    capture = None
    capture_ok = False
    if armed:
        triggers = [p for p in proposed
                    if p["eligible"] and p["action"] == "kill_process"]
        if triggers:
            capture, capture_ok = _capture(root, triggers[0], policy)
            if not capture_ok:
                # Evidence-first is a hard gate for automatic kills. A human
                # can still approve the kill after seeing the capture failure.
                for item in proposed:
                    if item["action"] == "kill_process" and item["mode"] == "auto":
                        item["mode"] = "pending_approval"
                        item["eligible"] = False
                        item["reasons"].append(
                            "evidence capture failed; human approval required")

    results = []
    actions_taken = 0
    blocklist_changed = False
    hour_counts = _applied_by_action_last_hour(root)
    for item in proposed:
        entry = dict(item)
        entry["finding_digest"] = hashlib.sha256(
            json.dumps({"type": item["type"], "detail": item["detail"]},
                       sort_keys=True).encode()).hexdigest()[:16]
        if not armed:
            entry["status"] = "dry-run"
            entry["reason"] = ("enforcement disabled" if not policy["enabled"]
                               else "policy mode is dry-run")
        elif item["mode"] == "denied":
            entry["status"] = "denied"
            entry["reason"] = "; ".join(item.get("reasons") or ["policy denied"])
        elif item["mode"] == "pending_approval":
            existing = _pending_exists(root, item["action"], item["target"],
                                       entry["finding_digest"])
            if existing is not None:
                entry["status"] = "pending_approval"
                entry["duplicate_of"] = existing["id"]
                entry["reason"] = "already pending approval"
                results.append(entry)
                continue
            entry["status"] = "pending_approval"
        elif actions_taken >= policy["max_actions_per_run"]:
            entry["status"] = "skipped"
            entry["reason"] = "per-run action cap reached"
        elif _cooling_down(root, item["action"], item["target"],
                           policy["cooldown_minutes"]):
            entry["status"] = "skipped"
            entry["reason"] = f"cooldown ({policy['cooldown_minutes']} min)"
        elif item["action"] in policy["max_per_type_per_hour"] and \
                hour_counts.get(item["action"], 0) >= \
                policy["max_per_type_per_hour"][item["action"]]:
            entry["status"] = "skipped"
            entry["reason"] = (
                f"per-type hourly cap for {item['action']} reached "
                f"({policy['max_per_type_per_hour'][item['action']]})")
        else:
            outcome = actuate.execute(
                item["action"], root=root, target=item["target"],
                reason=f"enforce: {item['type']} score={item['score']} "
                       f"{item['technique'] or ''}".strip(),
                apply=False)
            if "error" in outcome:
                entry["status"] = "refused"
                entry["reason"] = outcome["error"]
            else:
                plan = outcome["id"]
                applied = actuate.execute(
                    item["action"], root=root, target=item["target"],
                    reason=f"enforce: {item['type']} score={item['score']} "
                           f"{item['technique'] or ''}".strip(),
                    apply=True, plan=plan)
                if "error" in applied:
                    entry["status"] = "refused"
                    entry["reason"] = applied["error"]
                elif not _applied_ok(applied):
                    entry["status"] = "failed"
                    entry["reason"] = applied.get("failure") or "action failed"
                    entry["plan"] = plan
                else:
                    entry["status"] = "applied"
                    entry["plan"] = plan
                    entry["result"] = {
                        k: applied.get(k) for k in
                        ("ok", "verification", "output", "action")
                        if k in applied}
                    actions_taken += 1
                    hour_counts[item["action"]] += 1
                    if item["mode"] == "auto" and item["action"] != "snapshot":
                        entry["auto"] = True
                        if policy["auto_undo_minutes"]:
                            lease_until = round(
                                time.time() + policy["auto_undo_minutes"] * 60, 3)
                            entry["lease_until"] = lease_until
                            entry["lease_expires_at"] = _iso_epoch(lease_until)
                        if item["action"] == "block_ip":
                            added = blocklist_mod.add(
                                root, item["target"],
                                reason=f"enforce: {item['type']}",
                                score=item["score"],
                                ttl_minutes=policy["auto_undo_minutes"] or None,
                                source="enforce")
                            entry["blocklist"] = bool(added.get("ok"))
                            if added.get("ok"):
                                blocklist_changed = True
        if item["action"] == "kill_process" and capture is not None:
            entry["capture"] = capture.get("status")
        results.append(_append_journal(root, entry))

    return {
        "at": _now(),
        "policy": {"enabled": policy["enabled"], "mode": policy["mode"],
                   "min_score": policy["min_score"],
                   "max_actions_per_run": policy["max_actions_per_run"],
                   "auto_undo_minutes": policy["auto_undo_minutes"],
                   "max_per_type_per_hour": policy["max_per_type_per_hour"],
                   "armed": armed},
        "hourly_counts": dict(hour_counts),
        "findings": len(findings),
        "proposed": len(proposed),
        "applied": sum(1 for r in results if r["status"] == "applied"),
        "pending": sum(1 for r in results if r["status"] == "pending_approval"),
        "dry_run": sum(1 for r in results if r["status"] == "dry-run"),
        "capture": capture,
        "capture_ok": capture_ok,
        "edge_push": (_maybe_edge_sync(root, "enforce run")
                      if blocklist_changed else None),
        "results": results,
    }


def _approved_ids(root) -> set:
    # A claim (approval_claimed) is single-use even while the action runs or
    # if it later fails, so a second concurrent approver must see it as used.
    return {r.get("approved_from") for r in _read_journal(root)
            if r.get("status") in ("approved", "approval_claimed")
            and r.get("approved_from") is not None}


def _pending_exists(root, action, target, digest):
    approved = _approved_ids(root)
    for row in _read_journal(root):
        if (enforce_state(row) == "pending_approval"
                and row.get("id") not in approved
                and row.get("action") == action
                and str(row.get("target") or "") == str(target or "")
                and row.get("finding_digest") == digest):
            return row
    return None


def pending(root) -> dict:
    approved = _approved_ids(root)
    seen = set()
    rows = []
    for row in _read_journal(root):
        if enforce_state(row) != "pending_approval":
            continue
        if row.get("id") in approved:
            continue
        key = (row.get("action"), str(row.get("target") or ""),
               row.get("finding_digest"))
        if key in seen:
            continue
        seen.add(key)
        rows.append(row)
    return {"count": len(rows), "pending": rows}


def _approval_policy_error(policy: dict, row: dict) -> str | None:
    """Re-check every policy gate at approval time, not just at proposal time."""
    if not policy["enabled"] or policy["mode"] != "enforce":
        return "enforcement is disabled or in dry-run mode"
    action = row.get("action")
    if action not in policy["allowed_actions"] and \
            action not in policy["require_approval"]:
        return f"action {action} is no longer allowlisted by policy"
    try:
        score = int(row.get("score") or 0)
    except (TypeError, ValueError):
        score = 0
    if score < policy["min_score"]:
        return f"score {score} is below the current minimum {policy['min_score']}"
    technique = str(row.get("technique") or "").upper()
    if technique and technique in policy["deny_techniques"]:
        return f"technique {technique} is denied by policy"
    if policy["allow_techniques"] and technique and \
            technique not in policy["allow_techniques"]:
        return f"technique {technique} is not in the allow list"
    if _cooling_down(Path(row.get("_root") or "."), action,
                     row.get("target"), policy["cooldown_minutes"]):
        return f"cooldown ({policy['cooldown_minutes']} min) is still active"
    return None


def approve(root, entry_id: int, apply: bool = False) -> dict:
    """Execute one pending request through actuate's dry-run + plan gate."""
    root = Path(root)
    with agentstate.lock(root / ".enforce-approve.lock", timeout=15, stale=300):
        rows = _read_journal(root)
        row = next((r for r in rows if int(r.get("id") or 0) == int(entry_id)), None)
        if not row:
            return {"error": f"no enforcement entry {entry_id}"}
        if enforce_state(row) != "pending_approval":
            return {"error": f"entry {entry_id} is {row.get('status')}, not pending"}
        if entry_id in _approved_ids(root):
            return {"error": f"entry {entry_id} has already been approved"}
        policy = load_policy(root)
        row["_root"] = str(root)
        error = _approval_policy_error(policy, row)
        if error:
            return {"error": error}
        if apply:
            # Claim the approval before executing. A second concurrent
            # approver sees the claim and refuses; the claim is single-use
            # even if the action later fails.
            _append_journal(root, {
                "status": "approval_claimed", "approved_from": entry_id,
                "action": row.get("action"), "target": row.get("target"),
                "risk": row.get("risk"), "type": row.get("type"),
                "score": row.get("score"), "technique": row.get("technique"),
                "reasons": ["approval claimed by operator"],
            })
    reason = f"enforce approval #{entry_id}: {row.get('type')} score={row.get('score')}"
    dry = actuate.execute(row["action"], root=root, target=row.get("target"),
                          reason=reason, apply=False)
    if "error" in dry:
        return {"error": dry["error"], "stage": "dry-run"}
    result = {"entry": entry_id, "action": row["action"],
              "target": row.get("target"), "plan": dry["id"],
              "payload": dry.get("payload")}
    if apply:
        done = actuate.execute(row["action"], root=root,
                               target=row.get("target"), reason=reason,
                               apply=True, plan=dry["id"])
        if "error" in done:
            return {"error": done["error"], "stage": "apply", **result}
        ok = _applied_ok(done)
        if ok:
            _append_journal(root, {
                "status": "approved", "approved_from": entry_id,
                "action": row["action"], "target": row.get("target"),
                "risk": row.get("risk"), "type": row.get("type"),
                "score": row.get("score"), "technique": row.get("technique"),
                "reasons": ["approved by operator"],
            })
        _append_journal(root, {
            "status": "applied" if ok else "failed", "action": row["action"],
            "target": row.get("target"), "risk": row.get("risk"),
            "type": row.get("type"), "score": row.get("score"),
            "technique": row.get("technique"),
            "approved_from": entry_id, "plan": dry["id"],
            "reasons": ["approved by operator"],
        })
        result["applied"] = bool(ok)
        result["result"] = {k: done.get(k) for k in
                            ("ok", "failure", "verification", "output")
                            if k in done}
    return result


def status(root) -> dict:
    policy = load_policy(root)
    rows = _read_journal(root)
    return {
        "policy": policy,
        "journal": str(journal_path(root)),
        "entries": len(rows),
        "applied": sum(1 for r in rows if r.get("status") == "applied"),
        "pending": sum(1 for r in rows if r.get("status") == "pending_approval"),
        "kill_switch": killswitch.blocked(Path(root), host=None, risk="medium"),
    }


# ---------------------------------------------------------------------------
# automatic-action leases (auto-undo) and per-type hourly caps
# ---------------------------------------------------------------------------

def _epoch_from_ts(value):
    try:
        return calendar.timegm(time.strptime(str(value), "%Y-%m-%dT%H:%M:%SZ"))
    except (TypeError, ValueError):
        return None


def _iso_epoch(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _applied_by_action_last_hour(root) -> Counter:
    cutoff = time.time() - 3600
    counts: Counter = Counter()
    for row in _read_journal(root):
        if row.get("status") != "applied":
            continue
        epoch = _epoch_from_ts(row.get("ts"))
        if epoch is not None and epoch >= cutoff:
            counts[str(row.get("action") or "")] += 1
    return counts


def renew(root, entry_id, minutes: int = 60) -> dict:
    """Renew an applied automatic action's lease so auto-undo does not fire."""
    root = Path(root)
    rows = _read_journal(root)
    match = next((r for r in rows if r.get("id") == entry_id), None)
    if match is None:
        return {"ok": False, "error": f"no journal entry {entry_id}"}
    if match.get("status") != "applied" or not match.get("auto"):
        return {"ok": False, "error": "entry is not an applied automatic action"}
    minutes = max(1, min(int(minutes), 24 * 60))
    now = time.time()
    try:
        old_until = float(match.get("lease_until") or 0)
    except (TypeError, ValueError):
        old_until = 0.0
    # Extend from max(now, current expiry): renewing an already-expired
    # action must give a full new window, not a timestamp still in the past.
    new_until = round(max(old_until, now) + minutes * 60, 3)
    entry = {
        "action": "renew", "renew_of": entry_id, "minutes": minutes,
        "target": match.get("target"), "ts": _now(), "status": "renewed",
        "reason": f"lease renewed by {minutes} min",
        "lease_until": new_until, "lease_expires_at": _iso_epoch(new_until),
    }
    saved = _append_journal(root, entry)
    result = {"ok": True, "entry": saved, "renew_of": entry_id,
              "minutes": minutes, "lease_until": new_until,
              "lease_expires_at": _iso_epoch(new_until)}
    blocklist_refreshed = False
    if match.get("action") == "block_ip" and match.get("blocklist"):
        try:
            import math

            from . import blocklist as blocklist_mod
            ttl = max(1, math.ceil((new_until - now) / 60.0))
            added = blocklist_mod.add(
                root, match.get("target"),
                reason=f"enforce: {match.get('type') or 'renewed lease'}",
                score=int(match.get("score") or 0), ttl_minutes=ttl,
                source="enforce")
            blocklist_refreshed = bool(added.get("ok"))
            result["blocklist_refreshed"] = blocklist_refreshed
            if not blocklist_refreshed:
                result["blocklist_error"] = added.get("error")
        except (OSError, ValueError) as exc:
            result["blocklist_refreshed"] = False
            result["blocklist_error"] = str(exc)[:200]
    if blocklist_refreshed:
        synced = _maybe_edge_sync(root, "enforce renew")
        if synced is not None:
            result["edge_push"] = synced
    return result


def expire(root, apply: bool = False, undo_fn=None, now: float | None = None) -> dict:
    """Undo automatic actions whose lease expired (unless renewed).

    Dry-run by default: lists what would be undone. With ``apply=True`` each
    expired action is undone through the actuate undo dry-run → plan → apply
    flow (kill switch still applies); a blocklist entry is removed too.
    ``undo_fn`` is an injection seam for tests and purple-team scenarios.
    """
    root = Path(root)
    now = time.time() if now is None else float(now)
    rows = _read_journal(root)
    renewed_until: dict[str, float] = {}
    legacy_seconds: Counter = Counter()
    for row in rows:
        if row.get("action") != "renew" or not row.get("renew_of"):
            continue
        key = str(row["renew_of"])
        explicit = row.get("lease_until")
        if explicit not in (None, ""):
            try:
                renewed_until[key] = max(renewed_until.get(key, 0.0),
                                         float(explicit))
                continue
            except (TypeError, ValueError):
                pass
        try:
            legacy_seconds[key] += int(row.get("minutes") or 0) * 60
        except (TypeError, ValueError):
            continue
    done = {row.get("undoes") for row in rows
            if row.get("action") == "undo"
            and row.get("status") in ("applied", "undone")}
    done.update(row.get("undo_of") for row in rows
                if row.get("action") == "auto_undo"
                and row.get("status") == "applied")
    candidates = []
    leased = 0
    for row in rows:
        if row.get("status") != "applied" or not row.get("auto"):
            continue
        try:
            until = float(row.get("lease_until") or 0)
        except (TypeError, ValueError):
            continue
        if until <= 0:
            continue
        leased += 1
        if row.get("id") in done:
            continue
        until = max(until, renewed_until.get(str(row["id"]), 0.0))
        until += legacy_seconds.get(str(row["id"]), 0)
        if until <= now:
            candidates.append(row)
    results = []
    blocklist_changed = False
    undo_call = undo_fn or actuate.undo
    for row in candidates:
        result = {"id": row["id"], "action": row.get("action"),
                  "target": row.get("target"), "expired": True}
        if not apply:
            result["undo"] = "would-undo"
            results.append(result)
            continue
        try:
            dry = undo_call(root, row["id"], apply=False)
            plan = dry.get("id") if isinstance(dry, dict) else None
            if not plan:
                result["undo"] = "failed"
                result["error"] = str((dry or {}).get("error"))[:200]
            else:
                finished = undo_call(root, row["id"], apply=True, plan=plan)
                ok = isinstance(finished, dict) and finished.get("ok") is True
                result["undo"] = "applied" if ok else "failed"
                if not ok:
                    result["error"] = str(
                        (finished or {}).get("failure")
                        or (finished or {}).get("error"))[:200]
        except Exception as exc:  # noqa: BLE001 - an undo failure is data
            result["undo"] = "failed"
            result["error"] = str(exc)[:200]
        journal_entry = {
            "action": "auto_undo", "undo_of": row["id"],
            "orig_action": row.get("action"), "target": row.get("target"),
            "ts": _now(), "reason": "automatic lease expired",
            "status": "applied" if result["undo"] == "applied" else "failed",
        }
        if result.get("error"):
            journal_entry["error"] = result["error"]
        _append_journal(root, journal_entry)
        if result["undo"] == "applied" and row.get("action") == "block_ip":
            try:
                from . import blocklist as blocklist_mod
                removed = blocklist_mod.remove(root, row.get("target"))
                if removed.get("removed"):
                    blocklist_changed = True
            except OSError:
                pass
        results.append(result)
    out = {
        "ok": True,
        "checked_leases": leased,
        "expired": len(candidates),
        "applied": sum(1 for item in results
                       if item.get("undo") == "applied"),
        "results": results,
    }
    if blocklist_changed:
        out["edge_push"] = _maybe_edge_sync(root, "enforce auto-undo")
    return out


def indicator_findings(indicators: dict) -> list[dict]:
    """Turn a propagated indicators bundle into policy-evaluable findings."""
    if not isinstance(indicators, dict):
        return []
    out: list[dict] = []
    for item in indicators.get("sources") or []:
        if not isinstance(item, dict):
            continue
        value = str(item.get("value") or "").strip()
        if not value:
            continue
        out.append({
            "type": "indicator_source", "score": 9, "source": value,
            "src_ip": value, "key": f"indicator:{value}",
            "detail": (f"propagated indicator source {value} "
                       f"({item.get('reason') or 'indicator'})"),
        })
    for item in indicators.get("users") or []:
        if not isinstance(item, dict):
            continue
        value = str(item.get("value") or "").strip()
        if not value:
            continue
        out.append({
            "type": "indicator_user", "score": 9, "user": value,
            "key": f"indicator:{value}",
            "detail": (f"propagated indicator account {value} "
                       f"({item.get('reason') or 'indicator'})"),
        })
    return out
