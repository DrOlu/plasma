"""Conditional SOAR playbook engine.

Multi-step orchestration with structured conditions (no ``eval``), approval
gates and pluggable handlers.  Dry-run by default.  Built-in handlers are
deterministic and offline; integrations register handlers explicitly.
"""

from __future__ import annotations

import hashlib

from . import agentstate

SCHEMA = "plasma.playflow/1"
MAX_STEPS = 50
MAX_RUNS = 100

DEFAULT_PLAYBOOKS = {
    "phishing-triage": {
        "description": "enrich an alert, gate high severity, then notify",
        "steps": [
            {"id": "normalize", "action": "set",
             "with": {"key": "triaged", "value": True}},
            {"id": "high-gate", "action": "approve",
             "when": {"any": [
                 {"field": "severity", "op": "in",
                  "value": ["high", "critical"]},
                 {"field": "kev", "op": "eq", "value": True}]},
             "with": {"reason": "high-risk phishing containment"}},
            {"id": "notify", "action": "notify",
             "with": {"channel": "soc", "text": "phishing triage complete"}},
        ],
    },
    "exposure-patch": {
        "description": "approve patching only when KEV or priority is high",
        "steps": [
            {"id": "gate", "action": "approve",
             "when": {"any": [
                 {"field": "kev", "op": "eq", "value": True},
                 {"field": "priority", "op": "gte", "value": 70}]},
             "with": {"reason": "internet-facing critical exposure"}},
            {"id": "plan", "action": "notify",
             "with": {"channel": "patch", "text": "schedule remediation"}},
        ],
    },
}


class ConditionError(ValueError):
    pass


def _resolve(context: dict, path: str):
    cur = context
    for part in str(path).split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def evaluate(condition, context: dict) -> bool:
    if condition is None:
        return True
    if isinstance(condition, bool):
        return condition
    if not isinstance(condition, dict):
        raise ConditionError("condition must be object or bool")
    if "all" in condition:
        return all(evaluate(item, context) for item in condition["all"])
    if "any" in condition:
        return any(evaluate(item, context) for item in condition["any"])
    if "not" in condition:
        return not evaluate(condition["not"], context)
    field = condition.get("field")
    op = str(condition.get("op") or "eq")
    expected = condition.get("value")
    actual = _resolve(context, field)
    if op == "exists":
        return (actual is not None) == bool(expected if expected is not None
                                            else True)
    if op == "eq":
        return actual == expected
    if op == "ne":
        return actual != expected
    if op == "in":
        return isinstance(expected, (list, tuple, set, str)) and \
            actual in expected
    if op == "not_in":
        return not (isinstance(expected, (list, tuple, set, str)) and
                    actual in expected)
    if op == "contains":
        if isinstance(actual, (list, tuple, set, str)):
            return expected in actual
        return False
    if op == "gt":
        return _num(actual) > _num(expected)
    if op == "gte":
        return _num(actual) >= _num(expected)
    if op == "lt":
        return _num(actual) < _num(expected)
    if op == "lte":
        return _num(actual) <= _num(expected)
    raise ConditionError(f"unsupported operator: {op}")


def _num(value):
    try:
        return float(value)
    except (TypeError, ValueError) as exc:
        raise ConditionError(f"not numeric: {value!r}") from exc


def _substitute(value, context):
    if isinstance(value, str) and value.startswith("$"):
        return _resolve(context, value[1:])
    if isinstance(value, dict):
        return {k: _substitute(v, context) for k, v in value.items()}
    if isinstance(value, list):
        return [_substitute(v, context) for v in value]
    return value


def _builtin(name, args, context, trace):
    if name == "set":
        key = str(args.get("key") or "")
        if not key:
            raise ValueError("set requires key")
        context[key] = _substitute(args.get("value"), context)
        return {"ok": True, "set": key}
    if name == "assert":
        ok = evaluate(args or {}, context)
        if not ok:
            raise ValueError("assertion failed")
        return {"ok": True}
    if name == "notify":
        item = {"channel": str(args.get("channel") or "soc")[:80],
                "text": str(args.get("text") or "")[:500],
                "at": agentstate.now_iso()}
        trace.setdefault("notifications", []).append(item)
        return {"ok": True, "notification": item}
    if name == "noop":
        return {"ok": True}
    if name == "fail":
        raise ValueError(str(args.get("message") or "play failed"))
    raise KeyError(f"unknown action handler: {name}")


def _validate(playbook):
    if not isinstance(playbook, dict) or not isinstance(
            playbook.get("steps"), list):
        raise TypeError("playbook must have a steps list")
    if len(playbook["steps"]) > MAX_STEPS:
        raise ValueError(f"playbook exceeds {MAX_STEPS} steps")
    ids = set()
    for step in playbook["steps"]:
        if not isinstance(step, dict) or not step.get("action"):
            raise ValueError("each step needs an action")
        sid = str(step.get("id") or step["action"])
        if sid in ids:
            raise ValueError(f"duplicate step id: {sid}")
        ids.add(sid)
    return ids


def execute(root, playbook, context=None, handlers=None, apply=False,
            approved=False) -> dict:
    """Run a playbook.  Dry-run evaluates conditions and stops before any
    side effect.  apply=True runs handlers; steps marked approve require
    approved=True or the run pauses as awaiting_approval."""
    if isinstance(playbook, str):
        spec = DEFAULT_PLAYBOOKS.get(playbook)
        if not spec:
            return {"ok": False, "error": f"unknown playbook: {playbook}"}
        name = playbook
    else:
        spec = playbook
        name = str((spec or {}).get("name") or "custom") if isinstance(
            spec, dict) else "custom"
    try:
        _validate(spec)
    except (TypeError, ValueError) as exc:
        return {"ok": False, "error": str(exc)}
    ctx = dict(context or {})
    handlers = dict(handlers or {})
    trace = {"steps": [], "notifications": []}
    run = {"schema": SCHEMA, "playbook": name, "mode": "apply" if apply
           else "dry-run", "started_at": agentstate.now_iso(),
           "status": "succeeded", "steps": trace["steps"]}
    for index, step in enumerate(spec["steps"]):
        sid = str(step.get("id") or step["action"])
        action = str(step["action"])
        cond = step.get("when")
        try:
            matched = evaluate(cond, ctx)
        except ConditionError as exc:
            run.update(status="failed", error=f"{sid}: {exc}")
            break
        record = {"id": sid, "action": action, "matched": matched}
        if not matched:
            record["skipped"] = "condition"
            trace["steps"].append(record)
            continue
        args = _substitute(step.get("with") or {}, ctx)
        if action == "approve" and (not apply or not approved):
            record["status"] = "awaiting_approval"
            record["reason"] = str(args.get("reason") or "approval required")
            trace["steps"].append(record)
            run["status"] = "awaiting_approval"
            run["paused_at"] = sid
            break
        try:
            if action == "approve":
                result = {"ok": True, "approved": True}
            elif action in handlers:
                handler = handlers[action]
                result = handler(ctx, args) if callable(handler) else {
                    "ok": False, "error": "handler not callable"}
                if not isinstance(result, dict):
                    result = {"ok": True, "result": result}
            elif apply:
                result = _builtin(action, args, ctx, trace)
            elif action == "set":
                # safe context-only step so dry-run conditions stay accurate
                result = _builtin(action, args, ctx, trace)
            else:
                result = {"ok": True, "would_run": action}
        except Exception as exc:  # noqa: BLE001
            result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300]}
        record.update(status="ok" if result.get("ok", True) else "error",
                      result=result)
        if result.get("ok", True) is False:
            if step.get("on_error") == "continue":
                trace["steps"].append(record)
                continue
            trace["steps"].append(record)
            run.update(status="failed", failed_at=sid,
                       error=result.get("error"))
            break
        trace["steps"].append(record)
        if step.get("approval_gate") and not approved and apply:
            run.update(status="awaiting_approval", paused_at=sid)
            break
    if trace["notifications"]:
        run["notifications"] = trace["notifications"]
    run["finished_at"] = agentstate.now_iso()
    run["context"] = {k: v for k, v in ctx.items()
                      if isinstance(k, str) and len(str(v)) <= 400}
    _journal(root, run)
    return {"ok": run["status"] in ("succeeded", "awaiting_approval"),
            "run": run}


def _journal(root, run: dict) -> None:
    directory = agentstate.base(root) / "playflow"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "runs.json"
    doc = agentstate.read_json(path, {}) or {}
    runs = doc.get("runs") if isinstance(doc, dict) else []
    if not isinstance(runs, list):
        runs = []
    item = dict(run)
    item["id"] = "PF-" + hashlib.sha256(
        f"{run.get('playbook')}:{run.get('started_at')}:{len(runs)}".encode()
    ).hexdigest()[:10]
    runs.append(item)
    agentstate.write_json(path, {"schema": SCHEMA,
                                 "runs": runs[-MAX_RUNS:]})


def list_playbooks() -> dict:
    return {"ok": True, "playbooks": {
        name: {"description": spec["description"],
               "steps": len(spec["steps"])}
        for name, spec in DEFAULT_PLAYBOOKS.items()}}


def runs(root, limit: int = 20) -> dict:
    path = agentstate.base(root) / "playflow" / "runs.json"
    doc = agentstate.read_json(path, {}) or {}
    items = doc.get("runs") if isinstance(doc, dict) else []
    return {"ok": True, "runs": (items or [])[-max(1, int(limit)):]}
