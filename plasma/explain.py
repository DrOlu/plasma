"""One-call finding triage for agents: `plasma explain <finding_id>`.

Given an inbox finding id, return the finding, nearby evidence rows from
the store, and suggested next commands (dry-run previews only — nothing is
executed). Collapses the usual 5-6 tool-call triage loop into one call.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import inbox, query


def _parse(ts):
    text = str(ts or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso(stamp: datetime) -> str:
    return stamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def explain(root, finding_id: str, events_path=None,
            window_minutes: int = 5, limit: int = 20) -> dict:
    row = inbox.get(root, finding_id)
    if row is None:
        return {"ok": False, "code": "NOT_FOUND",
                "error": f"finding {finding_id!r} is not in the inbox"}
    finding = row.get("finding") or {}
    events = finding.get("events") or []
    first_ts = None
    if isinstance(events, list) and events and isinstance(events[0], dict):
        first_ts = events[0].get("ts")
    first_ts = first_ts or finding.get("ts")
    stamp = _parse(first_ts)
    host = finding.get("host")
    host = host or (events[0].get("host")
                    if isinstance(events, list) and events
                    and isinstance(events[0], dict) else None)
    evidence = []
    evidence_error = None
    store = Path(events_path) if events_path else (
        Path(root) / "data" / "events.jsonl")
    if stamp is not None and store.exists():
        window = max(1, int(window_minutes))
        spec = {
            "since": _iso(stamp - timedelta(minutes=window)),
            "until": _iso(stamp + timedelta(minutes=window)),
            "limit": max(1, min(int(limit), 100)),
        }
        if host:
            spec["host"] = str(host)
        try:
            result = query.query(store, spec)
            evidence = result.get("events") or result.get("rows") or []
        except (query.QueryError, OSError) as exc:
            evidence_error = str(exc)[:200]
    suggestions = [
        f"plasma explain {finding_id}  # repeat for the same structured view",
        "plasma query --events <store> --since <ts> --host <host>",
    ]
    if finding.get("type", "").startswith("chain_") or \
            finding.get("users"):
        suggestions.append(
            "plasma actuate apply isolate_host --target <host> --reason <why>"
            "  (dry-run; then --apply --plan <id>)")
    return {
        "ok": True,
        "finding_id": finding_id,
        "finding": finding,
        "evidence": evidence,
        "evidence_count": len(evidence),
        "evidence_error": evidence_error,
        "suggested_next": suggestions,
        "inbox": {"seq": row.get("seq"), "source": row.get("source"),
                  "acked": bool(row.get("acked"))},
    }
