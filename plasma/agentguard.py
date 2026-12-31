"""Agent intent and taint monitoring for the tool-call boundary.

A prompt-injected or hijacked agent often looks normal one call at a time
but abnormal across a sequence: it reads untrusted material and then calls
a mutating or outbound tool, or jumps from its usual tool set into an
unexpected action.  This module scores that sequence from the existing
hash-chained agent ledger.  It is observational by default and never
executes anything.
"""

from __future__ import annotations

import time
from collections import Counter

MIN_HISTORY = 8
TAINT_WINDOW = 4
MAX_ROWS = 1000

SOURCE_HINTS = (
    "fetch", "search", "read", "get", "list", "explain", "inbox",
    "pull", "show", "status", "email", "document", "web",
)
SINK_HINTS = (
    "contain", "contain_user", "block", "quarantine", "kill", "isolate",
    "disable", "delete", "remove", "write", "send", "upload", "apply",
    "execute", "exec", "shell", "bash", "actuate", "rotate", "revoke",
)

# Read-only Plasma tools whose names contain a sink-looking word but which
# cannot change state.
READ_ONLY = {
    "get", "list", "show", "status", "explain", "read_file", "inbox_pull",
    "case_list", "help", "health", "posture", "policy_show",
}


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _tool_name(row: dict) -> str:
    return str(row.get("tool") or "").strip().lower()


def _base_tool(tool: str) -> str:
    return tool.rsplit(".", 1)[-1].lower()


def is_source(tool: str) -> bool:
    base = _base_tool(tool)
    if base in READ_ONLY:
        return False
    return any(hint in base for hint in SOURCE_HINTS)


def is_sink(tool: str) -> bool:
    base = _base_tool(tool)
    if base in READ_ONLY:
        return False
    return any(hint in base for hint in SINK_HINTS)


def _agent(row: dict) -> str:
    context = row.get("context") if isinstance(row.get("context"), dict) else {}
    return str(row.get("agent") or context.get("agent") or "agent")


def _call_rows(rows) -> list[dict]:
    out = []
    for row in rows or []:
        if not isinstance(row, dict) or not row.get("tool"):
            continue
        out.append(row)
    return out


def assess_rows(rows: list[dict]) -> list[dict]:
    """Find sequence-level intent anomalies in ledger rows."""
    calls = _call_rows(rows)
    if not calls:
        return []
    by_agent: dict[str, list[tuple[int, dict]]] = {}
    for index, row in enumerate(calls):
        by_agent.setdefault(_agent(row), []).append((index, row))
    findings: list[dict] = []
    for agent, items in by_agent.items():
        seen_tools: Counter = Counter()
        seen_pairs: Counter = Counter()
        previous = None
        for history, (_index, row) in enumerate(items):
            tool = _tool_name(row)
            base = _base_tool(tool)
            recent = []
            for _prev_index, prev in items:
                if prev.get("seq") == row.get("seq"):
                    break
                recent.append(_tool_name(prev))
            recent = recent[-TAINT_WINDOW:]
            tainted = bool(is_sink(base) and any(is_source(t) for t in recent))
            drift = bool(history >= MIN_HISTORY and (
                seen_tools[tool] == 0 or
                (previous is not None and seen_pairs[(previous, tool)] == 0)))
            components = []
            score = 0.0
            if tainted:
                score += 6.0
                components.append("untrusted_source_to_sink")
            if drift:
                score += 3.0 if seen_tools[tool] else 2.0
                components.append("tool_sequence_drift")
            if tainted and drift:
                score += 1.0
                components.append("compound_intent_drift")
            if score >= 5.0:
                findings.append({
                    "type": "agent_intent_anomaly",
                    "key": f"agent:{agent}:{row.get('seq')}",
                    "score": min(10.0, round(score, 2)),
                    "agent": agent,
                    "tool": tool,
                    "seq": row.get("seq"),
                    "ts": row.get("ts"),
                    "components": components,
                    "recent_tools": recent,
                    "detail": (f"agent {agent!r} called {tool!r} after "
                               f"{'untrusted source tools' if tainted else 'unfamiliar history'}"),
                })
            seen_tools[tool] += 1
            if previous is not None:
                seen_pairs[(previous, tool)] += 1
            previous = tool
    return findings[-MAX_ROWS:]


def assess_call(rows: list[dict], tool: str, context: dict | None = None) -> dict:
    """Assess one prospective call without recording a new ledger row."""
    calls = _call_rows(rows)
    agent = str((context or {}).get("agent") or "agent")
    base = _base_tool(tool)
    mine = [r for r in calls if _agent(r) == agent]
    recent = [_tool_name(r) for r in mine[-TAINT_WINDOW:]]
    seen = {_tool_name(r) for r in mine}
    pairs = {
        (_tool_name(mine[i - 1]), _tool_name(mine[i]))
        for i in range(1, len(mine))
    }
    tainted = bool(is_sink(base) and any(is_source(t) for t in recent))
    drift = bool(len(mine) >= MIN_HISTORY and (
        tool.lower() not in seen or
        (mine and (mine[-1].get("tool", "").lower(), tool.lower()) not in pairs)))
    score = (6.0 if tainted else 0) + (3.0 if drift else 0) + (
        1.0 if tainted and drift else 0)
    return {
        "ok": True,
        "score": min(10.0, score),
        "tainted": tainted,
        "intent_drift": drift,
        "recent_tools": recent,
        "tool": tool,
        "agent": agent,
    }


def analyze(root) -> dict:
    """Analyse the bounded tail of the existing agent ledger."""
    from . import ledger
    try:
        rows = ledger.read(root)
    except Exception as exc:  # noqa: BLE001 - monitoring must not break ops
        return {"ok": False, "error": f"ledger unavailable: {exc}",
                "findings": []}
    return {
        "ok": True,
        "generated_at": _now(),
        "calls": len(rows),
        "findings": assess_rows(rows[-MAX_ROWS:]),
    }
