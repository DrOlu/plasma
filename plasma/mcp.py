"""Harness-agnostic MCP server for Plasma.

JSON-RPC over stdio. The harness lists the typed tools, calls one, and gets
back a schema-validated result or a structured refusal/approval request.
Policy, kill switch and provenance are enforced here, not in the model.

Mutating tools are dry-run-only in this surface: the agent gets a plan and
an approval reference. Execution stays behind the CLI gate.
"""

from __future__ import annotations

import json
import os
import socket
import sys
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from . import (
    __version__,
    agent_tokens,
    agentstate,
    health,
    intercept,
    killswitch,
    ledger,
    policy,
    prevent,
    tenants,
    tools,
)
from . import (
    case as case_mod,
)
from . import (
    coverage as coverage_mod,
)
from . import (
    query as query_mod,
)
from . import (
    summarize as summarize_mod,
)

PROTOCOL_VERSION = "2024-11-05"
MAX_REQUEST_BYTES = 1 << 20


def _event_path(root) -> Path:
    return agentstate.base(root) / "data" / "events.jsonl"


def _read_rows(root, max_rows: int = 10000) -> list[dict]:
    """Bounded tail of the event store (the MCP surface is not a lake)."""
    path = _event_path(root)
    if not path.exists():
        return []
    rows = deque(maxlen=max(1, int(max_rows)))
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                rows.append(row)
    return list(rows)


def _local_host() -> str:
    return socket.gethostname()


def _tenant_rows(root, rows, tenant):
    if not tenant:
        return rows
    return [r for r in rows
            if tenants.resolve(root, str(r.get("host") or "")) == tenant]


def _tenant_owns_local(root, tenant) -> bool:
    return not tenant or tenants.allows(root, tenant, _local_host())


def _since(row: dict, minutes: int) -> bool:
    ts = row.get("ts")
    if not ts:
        return False
    try:
        stamp = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return False
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - stamp).total_seconds() <= minutes * 60


def _handler_read_events(root, args, context):
    limit = int(args.get("limit", 100))
    rows = _tenant_rows(root, _read_rows(root), context.get("tenant"))
    if args.get("since_minutes"):
        rows = [r for r in rows if _since(r, int(args["since_minutes"]))]
    if args.get("kind"):
        rows = [r for r in rows if str(r.get("kind")) == args["kind"]]
    return {"ok": True, "count": len(rows[-limit:]), "events": rows[-limit:]}


def _handler_list_findings(root, args, context):
    minimum = float(args.get("min_score", 0.7))
    limit = int(args.get("limit", 100))
    rows = [r for r in _tenant_rows(root, _read_rows(root), context.get("tenant"))
            if isinstance(r.get("score"), (int, float)) and float(r["score"]) >= minimum]
    rows.sort(key=lambda r: float(r.get("score", 0)), reverse=True)
    return {"ok": True, "count": len(rows[:limit]), "findings": rows[:limit]}


def _handler_health(root, args, context):
    if not _tenant_owns_local(root, context.get("tenant")):
        return {"ok": False, "code": "DENIED",
                "error": "this tenant does not own the local host"}
    return {"ok": True, "health": health.verdict(root)}


def _handler_policy(root, args, context):
    ks = killswitch.status(root)
    tenant = context.get("tenant")
    if tenant:
        ks = dict(ks)
        ks["hosts"] = {h: v for h, v in (ks.get("hosts") or {}).items()
                       if tenants.resolve(root, h) == tenant}
    return {"ok": True, "policy": policy.load(root), "killswitch": ks}


def _handler_approvals(root, args, context):
    return {"ok": True, "approvals": ledger.pending_approvals(
        root, limit=int(args.get("limit", 100)),
        tenant=context.get("tenant"))}


def _handler_audit(root, args, context):
    return {"ok": True, "ledger_ok": ledger.verify(root),
            "rows": ledger.tail(root, int(args.get("limit", 50)),
                                tenant=context.get("tenant"))}


def _plan(tool, args, steps, note):
    return {"ok": True, "dry_run": True, "tool": tool, "arguments": args,
            "plan": steps, "note": note,
            "execute_with": "plasma actuate dry-run, then --apply --plan <id>"}


def _handler_canary(root, args, context):
    return _plan("deploy_canary", args,
                 ["create six decoy documents", "hash and record the manifest",
                  "verify on every watch sweep"],
                 "No file was written. Run plasma canary deploy to apply.")


def _handler_contain(root, args, context):
    user = str(args.get("user", ""))
    protected = user.lower() in {"administrator", "system", "local service",
                                 "network service"}
    return _plan("contain_user", args,
                 ["snapshot host state", "disable the local account"],
                 "Protected account refused." if protected else
                 "No account was changed. Destroy the approval to execute.") | {
                     "refused": protected}


def _handler_isolate(root, args, context):
    return _plan("isolate_host", args,
                 ["apply inbound/outbound isolation rules",
                  "keep RDP 3389 and WinRM 5985 open"],
                 "No firewall rule was changed. Management access stays available.")


def _handler_quarantine(root, args, context):
    return _plan("quarantine_file", args,
                 ["hash the file", "move it to the quarantine directory",
                  "journal the original path"],
                 "No file was moved.")


def _handler_kill(root, args, context):
    return _plan("kill_process", args,
                 ["capture process identity and command line",
                  "terminate the process"],
                 "No process was killed; this action is not reversible.")



def _query_spec(args):
    spec = {}
    for key in ("host", "user", "process", "parent", "kind", "source",
                "technique", "contains", "since", "until", "count_by",
                "event_id", "min_score", "max_score", "pid", "order",
                "limit"):
        if args.get(key) is not None:
            spec[key] = args[key]
    return spec


def _handler_query_events(root, args, context):
    spec = _query_spec(args)
    if args.get("spec"):
        if isinstance(args["spec"], dict):
            spec = {**args["spec"], **spec}
        else:
            return {"ok": False, "code": "BAD_SPEC",
                    "error": "spec must be an object"}
    spec.setdefault("limit", int(args.get("limit", 100)))
    try:
        result = query_mod.query(_event_path(root), spec)
    except query_mod.QueryError as exc:
        return {"ok": False, "code": "BAD_QUERY", "error": str(exc)[:300]}
    tenant = context.get("tenant")
    if tenant:
        rows = _tenant_rows(root, result.get("events") or [], tenant)
        result["events"] = rows
        result["returned"] = len(rows)
        result["tenant_scoped"] = True
    return result


def _handler_process_tree(root, args, context):
    try:
        result = query_mod.tree(
            _event_path(root), pid=args.get("pid"),
            process_name=args.get("process"), depth=int(args.get("depth", 3)))
    except query_mod.QueryError as exc:
        return {"ok": False, "code": "BAD_QUERY", "error": str(exc)[:300]}
    tenant = context.get("tenant")
    if tenant:
        nodes = _tenant_rows(root, result.get("nodes") or [], tenant)
        result["nodes"] = nodes
        result["tenant_scoped"] = True
    return result


def _handler_summary(root, args, context):
    result = summarize_mod.summarize(
        _event_path(root), since=args.get("since"),
        max_rows=int(args.get("max_rows", 5000)),
        limit=int(args.get("limit", 20)))
    tenant = context.get("tenant")
    if tenant:
        keep = {r.get("host") for r in
                _tenant_rows(root, _read_rows(root), tenant)}
        result["hosts"] = [row for row in result.get("hosts") or []
                           if row.get("host") in keep]
        result["tenant_scoped"] = True
    return result


def _handler_enforcement_posture(root, args, context):
    if not _tenant_owns_local(root, context.get("tenant")):
        return {"ok": False, "code": "DENIED",
                "error": "this tenant does not own the local host"}
    return prevent.posture()


def _handler_coverage(root, args, context):
    return {"ok": True, **coverage_mod.coverage()}


def _handler_blind_spots(root, args, context):
    if not _tenant_owns_local(root, context.get("tenant")):
        return {"ok": False, "code": "DENIED",
                "error": "this tenant does not own the local host"}
    hv = health.verdict(root)
    return {"ok": True, "status": hv.get("status"),
            "blind_spots": hv.get("blind_spots") or [],
            "failed": hv.get("failed") or []}


def _handler_case(root, args, context):
    if not _tenant_owns_local(root, context.get("tenant")):
        return {"ok": False, "code": "DENIED",
                "error": "this tenant does not own the local host"}
    name = args["name"]
    try:
        if args.get("timeline"):
            return {"ok": True, **case_mod.timeline(root, name)}
        report = case_mod.report(root, name, write=False)
        meta = case_mod.list_cases(root)
        return {"ok": True, "case": report.get("case"),
                "path": report.get("path"),
                "summary": report.get("summary"),
                "markdown": report.get("markdown"),
                "cases": meta.get("count")}
    except case_mod.CaseError as exc:
        return {"ok": False, "code": "NO_CASE", "error": str(exc)[:300]}


def _handler_scan_memory(root, args, context):
    return _plan(
        "scan_memory", args,
        ["verify the pinned HollowsHunter hash",
         "scan the explicitly selected process(es)",
         "normalize findings into the local event store"],
        "No process was scanned. Run plasma memory scan on the endpoint.")


def _handler_simulate_policy(root, args, context):
    scopes = args.get("scopes")
    sim_context = {"scopes": scopes} if scopes else {}
    result = policy.simulate(
        args["tool"], args.get("arguments") or {}, context=sim_context,
        policy=policy.load(root),
        recent_actions=int(args.get("recent_actions", 0)),
        killswitch_blocked=bool(args.get("killswitch_blocked", False)))
    return result


def _handler_inbox_pull(root, args, context):
    from . import inbox
    return inbox.pull(root, consumer=str(args.get("consumer") or "agent"),
                      cursor=int(args.get("cursor") or 0),
                      limit=int(args.get("limit") or 50),
                      lease_seconds=int(args.get("lease") or 60))


def _handler_inbox_ack(root, args, context):
    from . import inbox
    return inbox.ack(root, args.get("ids") or [],
                     consumer=str(args.get("consumer") or "agent"))


def _handler_explain(root, args, context):
    from . import explain as explain_mod
    return explain_mod.explain(root, str(args.get("finding_id") or ""),
                               window_minutes=int(args.get("window") or 5),
                               limit=int(args.get("limit") or 20))


def _handler_job_submit(root, args, context):
    from . import jobs
    return jobs.submit(root, list(args.get("argv") or []),
                       idempotency_key=args.get("idempotency_key"),
                       timeout_seconds=args.get("timeout_seconds"))


def _handler_job_status(root, args, context):
    from . import jobs
    return jobs.status(root, str(args.get("id") or ""))


def _handler_capabilities(root, args, context):
    from . import capabilities
    return capabilities.manifest()


HANDLERS = {
    "read_events": _handler_read_events,
    "list_findings": _handler_list_findings,
    "get_health": _handler_health,
    "read_policy": _handler_policy,
    "list_approvals": _handler_approvals,
    "audit_tail": _handler_audit,
    "deploy_canary": _handler_canary,
    "contain_user": _handler_contain,
    "isolate_host": _handler_isolate,
    "quarantine_file": _handler_quarantine,
    "kill_process": _handler_kill,
    "query_events": _handler_query_events,
    "get_process_tree": _handler_process_tree,
    "get_summary": _handler_summary,
    "get_enforcement_posture": _handler_enforcement_posture,
    "get_coverage": _handler_coverage,
    "get_blind_spots": _handler_blind_spots,
    "get_case": _handler_case,
    "scan_memory": _handler_scan_memory,
    "simulate_policy": _handler_simulate_policy,
    "inbox_pull": _handler_inbox_pull,
    "inbox_ack": _handler_inbox_ack,
    "explain_finding": _handler_explain,
    "job_submit": _handler_job_submit,
    "job_status": _handler_job_status,
    "capabilities": _handler_capabilities,
}


def _context(params: dict) -> dict:
    meta = params.get("_meta") or {}
    if not isinstance(meta, dict):
        meta = {}
    # _meta is supplied by the connecting harness and is therefore NOT
    # authoritative for authorization. Tenant and scopes come from the
    # server environment. An operator may explicitly trust client claims
    # for a controlled harness by setting PLASMA_TRUST_CLIENT_META=1.
    trust_meta = os.environ.get("PLASMA_TRUST_CLIENT_META", "0") == "1"
    env_scopes = [s.strip() for s in
                  os.environ.get("PLASMA_SCOPES", "").split(",") if s.strip()]
    tenant = os.environ.get("PLASMA_TENANT", "default")
    # Least privilege by default: a harness that does not declare scopes
    # gets read-only access, not the wildcard.
    scopes = env_scopes or ["events:read", "health:read", "policy:read",
                            "approvals:read", "audit:read", "inbox:read",
                            "job:read", "meta:read"]
    if trust_meta:
        tenant = meta.get("tenant") or tenant
        scopes = meta.get("scopes") or scopes
    agent = os.environ.get("PLASMA_AGENT", "mcp")
    model = os.environ.get("PLASMA_MODEL")
    prompt_sha = os.environ.get("PLASMA_PROMPT_SHA256")
    if trust_meta:
        # Audit attribution may also be claimed only by a trusted harness.
        agent = meta.get("agent") or agent
        model = meta.get("model") or model
        prompt_sha = meta.get("prompt_sha256") or prompt_sha
    return {
        "agent": agent,
        "model": model,
        "prompt_sha256": prompt_sha,
        "tenant": tenant,
        "scopes": scopes,
        "host": meta.get("host") if trust_meta else None,
    }


def _text_result(payload: dict, error: bool = False) -> dict:
    return {"content": [{"type": "text",
                         "text": json.dumps(payload, default=str)}],
            "isError": error}


def handle(request: dict, root=None) -> dict | None:
    method = request.get("method")
    req_id = request.get("id")
    params = request.get("params") or {}
    if not isinstance(params, dict):
        return {"jsonrpc": "2.0", "id": req_id,
                "error": {"code": -32600, "message": "params must be an object"}}

    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "plasma", "version": __version__},
        }}
    if method in ("notifications/initialized", "initialized"):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {
            "tools": [t.to_mcp() for t in tools.list_tools()]}}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": []}}
    if method != "tools/call":
        return {"jsonrpc": "2.0", "id": req_id,
                "error": {"code": -32601, "message": f"unknown method {method!r}"}}

    name = params.get("name")
    args = params.get("arguments") or {}
    context = _context(params)
    try:
        spec = tools.get(name)
        tools.validate_args(name, args)
    except tools.ToolError as exc:
        return {"jsonrpc": "2.0", "id": req_id,
                "result": _text_result({"ok": False, "code": "INVALID_ARGS",
                                        "error": str(exc)}, error=True)}

    agent_token = os.environ.get("PLASMA_AGENT_TOKEN", "").strip()
    if agent_token:
        verdict = agent_tokens.verify(root, agent_token, name=name)
        if not verdict.get("ok"):
            return {"jsonrpc": "2.0", "id": req_id,
                    "result": _text_result({
                        "ok": False, "code": verdict.get("code", "NOT_ALLOWED"),
                        "error": verdict.get("error", "token refused")},
                        error=True)}
        charged = agent_tokens.consume(root, verdict["id"],
                                       action=spec.risk != "read")
        if not charged.get("ok"):
            return {"jsonrpc": "2.0", "id": req_id,
                    "result": _text_result({
                        "ok": False, "code": charged.get("code", "BUDGET"),
                        "error": charged.get("error", "budget exceeded")},
                        error=True)}
        context["session"] = verdict["id"]

    # Phase 2: the agent tool-call gateway sees the call before any handler
    # or policy mutation. A shadow rule is recorded but does not block.
    gate = intercept.evaluate_agent_call(root, name, args, context)
    if gate.get("rule"):
        gate_decision = {
            "allowed": bool(gate.get("allowed")),
            "approval_required": bool(gate.get("approval_required")),
            "code": "intercepted" if not gate.get("allowed") else "shadow",
            "risk": spec.risk,
            "autonomy": policy.load(root).get("autonomy"),
            "reasons": [str(gate.get("reason") or "intercept rule")],
            "policy_sha256": agentstate.sha256_obj(policy.load(root)),
        }
        if not gate.get("allowed"):
            row = ledger.record(root, tool=name, args=args,
                                decision=gate_decision, context=context,
                                outcome="intercepted")
            return {"jsonrpc": "2.0", "id": req_id, "result": _text_result({
                "ok": False, "code": "INTERCEPTED",
                "audit_id": row["seq"], "rule": gate.get("rule"),
                "point": gate.get("point"),
                "reasons": gate_decision["reasons"]}, error=True)}
        if gate.get("would_block"):
            ledger.record(root, tool=name, args=args,
                          decision=gate_decision, context=context,
                          outcome="intercept_shadow")

    local_tools = {"contain_user", "deploy_canary", "quarantine_file",
                   "kill_process", "isolate_host"}
    host = args.get("host") or context.get("host")
    if name in local_tools:
        # These handlers act on the local node. Never let a caller claim a
        # different host to dodge a per-host kill switch or tenant check.
        if name == "isolate_host" and host and \
                str(host).lower() != _local_host().lower():
            return {"jsonrpc": "2.0", "id": req_id, "result": _text_result({
                "ok": False, "code": "REMOTE_NOT_SUPPORTED",
                "error": "isolate_host is local-only; run Plasma on the target"},
                error=True)}
        host = _local_host()
    elif not host and spec.risk != "read":
        host = _local_host()
    context_tenant = context.get("tenant")
    if context_tenant and host and not tenants.allows(root, context_tenant, host):
        decision = {"allowed": False, "approval_required": False, "code": "denied",
                    "risk": spec.risk, "autonomy": policy.load(root).get("autonomy"),
                    "reasons": [f"tenant {context_tenant!r} does not own host {host!r}"],
                    "policy_sha256": agentstate.sha256_obj(policy.load(root))}
        row = ledger.record(root, tool=name, args=args, decision=decision,
                            context=context, outcome="denied")
        return {"jsonrpc": "2.0", "id": req_id, "result": _text_result({
            "ok": False, "code": "DENIED", "audit_id": row["seq"],
            "reasons": decision["reasons"]})}
    blocked = killswitch.blocked(root, host=host, risk=spec.risk)
    recent = ledger.count_recent(root, 60, mutating_only=True)
    active_policy = policy.load(root)
    decision = policy.evaluate(name, args, context=context, policy=active_policy,
                               recent_actions=recent, killswitch_blocked=blocked)

    requested_approval = params.get("approval_id")
    if requested_approval is not None:
        try:
            requested_approval = int(requested_approval)
        except (TypeError, ValueError):
            return {"jsonrpc": "2.0", "id": req_id, "result": _text_result({
                "ok": False, "code": "APPROVAL_INVALID",
                "error": "approval_id must be an integer"}, error=True)}
    used_approval = None
    if decision["approval_required"] and requested_approval is not None:
        args_sha = agentstate.sha256_obj({"tool": name, "args": args})
        approval = ledger.consume_approval(
            root, int(requested_approval), name, args_sha,
            tenant=context.get("tenant", "default"),
            agent=context.get("agent"))
        if approval:
            used_approval = requested_approval
            decision = dict(decision, allowed=True, approval_required=False,
                            code="allow",
                            reasons=decision["reasons"]
                            + [f"approved by {approval.get('approver', 'operator')}"])
        else:
            row = ledger.record(root, tool=name, args=args, decision=decision,
                                context=context, outcome="approval_invalid")
            return {"jsonrpc": "2.0", "id": req_id, "result": _text_result({
                "ok": False, "code": "APPROVAL_INVALID", "audit_id": row["seq"],
                "error": "approval is missing, denied, bound to another action, or already used",
            }, error=True)}

    if decision["code"] == "denied":
        row = ledger.record(root, tool=name, args=args, decision=decision,
                            context=context, outcome="denied")
        return {"jsonrpc": "2.0", "id": req_id, "result": _text_result({
            "ok": False, "code": "DENIED", "audit_id": row["seq"],
            "risk": decision["risk"], "reasons": decision["reasons"]})}

    if decision["approval_required"]:
        row = ledger.record(root, tool=name, args=args, decision=decision,
                            context=context, outcome="approval_required")
        return {"jsonrpc": "2.0", "id": req_id, "result": _text_result({
            "ok": False, "code": "APPROVAL_REQUIRED", "audit_id": row["seq"],
            "approval_id": row["seq"], "tool": name,
            "args_sha256": row["args_sha256"], "risk": decision["risk"],
            "reasons": decision["reasons"],
            "next": "approve with: plasma control approvals approve <id>"})}

    if not decision["allowed"]:
        row = ledger.record(root, tool=name, args=args, decision=decision,
                            context=context, outcome="denied")
        return {"jsonrpc": "2.0", "id": req_id, "result": _text_result({
            "ok": False, "code": "DENIED", "audit_id": row["seq"],
            "risk": decision["risk"], "reasons": decision["reasons"]})}

    handler = HANDLERS.get(name)
    if handler is None:
        return {"jsonrpc": "2.0", "id": req_id,
                "result": _text_result({"ok": False, "code": "NO_HANDLER",
                                        "error": f"no handler for {name}"}, error=True)}
    try:
        result = handler(root, args, context)
    except Exception as exc:  # noqa: BLE001 — surface the error as data
        row = ledger.record(root, tool=name, args=args, decision=decision,
                            context=context, outcome="error",
                            detail=str(exc)[:300])
        return {"jsonrpc": "2.0", "id": req_id, "result": _text_result({
            "ok": False, "code": "TOOL_ERROR", "audit_id": row["seq"],
            "error": str(exc)[:300]}, error=True)}

    outcome = "dry_run" if spec.dry_run_only else "ok"
    row = ledger.record(root, tool=name, args=args, decision=decision,
                        context=context, outcome=outcome,
                        approval_id=used_approval)
    result = dict(result, audit_id=row["seq"])
    return {"jsonrpc": "2.0", "id": req_id, "result": _text_result(result)}


def serve(root=None, stdin=None, stdout=None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for stream in (stdin, stdout):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        if len(line.encode("utf-8")) > MAX_REQUEST_BYTES:
            response = {"jsonrpc": "2.0", "id": None,
                        "error": {"code": -32600,
                                  "message": "request exceeds size limit"}}
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            response = {"jsonrpc": "2.0", "id": None,
                        "error": {"code": -32700, "message": "parse error"}}
        else:
            if not isinstance(request, dict):
                response = {"jsonrpc": "2.0", "id": None,
                            "error": {"code": -32600, "message": "invalid request"}}
            else:
                try:
                    response = handle(request, root)
                except Exception as exc:  # noqa: BLE001 — keep the server alive
                    response = {"jsonrpc": "2.0", "id": request.get("id"),
                                "error": {"code": -32603,
                                          "message": str(exc)[:200]}}
        if response is not None:
            stdout.write(json.dumps(response, default=str) + "\n")
            stdout.flush()
    return 0