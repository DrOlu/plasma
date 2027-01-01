"""Explicit lifecycle machines for workflows that were previously implicit.

The modules in Plasma already carry status strings in journals, ledgers and
state files. This module names those states, names the legal transitions,
and provides pure classifiers so call sites stop re-implementing the same
``if status == ...`` rules in slightly different ways.

Nothing here writes to disk. Persisted machines (update, serve request) use
``plasma.statemachine``; the classifiers are for rows that already exist.
"""

from __future__ import annotations

from .statemachine import Machine, StateError

# ---------------------------------------------------------------------------
# Machines
# ---------------------------------------------------------------------------

SERVE_REQUEST = Machine(
    name="serve_request",
    states=("received", "validated", "rejected", "running", "completed",
            "timed_out", "failed"),
    initial="received",
    terminal=("rejected", "completed", "timed_out", "failed"),
    transitions={
        "received": ("validated", "rejected"),
        "validated": ("running", "rejected"),
        "running": ("completed", "timed_out", "failed"),
        "rejected": (),
        "completed": (),
        "timed_out": (),
        "failed": (),
    },
)

PLAN = Machine(
    name="plan",
    states=("proposed", "applied", "undone", "failed"),
    initial="proposed",
    terminal=("undone", "failed"),
    transitions={
        "proposed": ("applied", "failed"),
        "applied": ("undone", "failed"),
        "undone": (),
        "failed": (),
    },
)

APPROVAL = Machine(
    name="approval",
    states=("pending", "approved", "denied", "used", "expired", "invalid"),
    initial="pending",
    terminal=("denied", "used", "expired", "invalid"),
    transitions={
        "pending": ("approved", "denied", "expired", "invalid"),
        "approved": ("used", "expired", "invalid"),
        "denied": (),
        "used": (),
        "expired": (),
        "invalid": (),
    },
)

ENFORCE = Machine(
    name="enforce",
    states=("dry-run", "pending_approval", "denied", "approval_claimed",
            "approved", "applied", "renewed", "auto_undo", "refused",
            "failed", "skipped"),
    initial="dry-run",
    terminal=("denied", "refused", "failed", "skipped", "auto_undo"),
    transitions={
        "dry-run": ("pending_approval", "denied", "applied", "refused",
                    "failed", "skipped"),
        "pending_approval": ("approval_claimed", "approved", "applied",
                             "denied", "refused", "failed", "skipped"),
        "approval_claimed": ("approved", "applied", "failed", "refused"),
        "approved": ("applied", "failed", "refused"),
        "denied": (),
        "applied": ("renewed", "auto_undo"),
        "renewed": ("renewed", "auto_undo"),
        "auto_undo": (),
        "refused": (),
        "failed": (),
        "skipped": (),
    },
)

# ---------------------------------------------------------------------------
# Implicit state machines (previously status fields / state files only)
# ---------------------------------------------------------------------------

BLOCKLIST_ENTRY = Machine(
    name="blocklist_entry",
    states=("active", "expired", "removed"),
    initial="active",
    terminal=("expired", "removed"),
    transitions={
        "active": ("expired", "removed"),
        "expired": ("removed",),
        "removed": (),
    },
)

EDGE_FOLLOW_LOG = Machine(
    name="edge_follow_log",
    states=("new", "streaming", "rotated", "reset", "error"),
    initial="new",
    terminal=("error",),
    transitions={
        "new": ("streaming", "reset", "error"),
        "streaming": ("streaming", "rotated", "reset", "error"),
        "rotated": ("reset", "streaming"),
        "reset": ("streaming", "error"),
        "error": (),
    },
)

HEARTBEAT_CHAIN = Machine(
    name="heartbeat_chain",
    states=("missing", "genesis", "chained", "stale", "tampered", "future"),
    initial="missing",
    transitions={
        "missing": ("genesis", "stale"),
        "genesis": ("chained", "stale", "tampered", "future"),
        "chained": ("chained", "stale", "tampered", "future"),
        "stale": ("chained", "tampered", "future"),
        "tampered": (),
        "future": ("chained", "stale", "tampered"),
    },
)

INBOX_ROW = Machine(
    name="inbox_row",
    states=("new", "claimed", "released", "acked", "parked"),
    initial="new",
    terminal=("acked", "parked"),
    transitions={
        "new": ("claimed", "parked", "acked"),
        "claimed": ("acked", "released", "parked"),
        "released": ("claimed", "parked", "acked"),
        "acked": (),
        "parked": (),
    },
)

JOB = Machine(
    name="job",
    states=("queued", "running", "succeeded", "failed", "cancelled", "lost"),
    initial="queued",
    terminal=("succeeded", "failed", "cancelled", "lost"),
    transitions={
        "queued": ("running", "failed", "cancelled"),
        "running": ("succeeded", "failed", "cancelled", "lost"),
        "succeeded": (),
        "failed": (),
        "cancelled": (),
        "lost": (),
    },
)

EDGE_PUSH_TARGET = Machine(
    name="edge_push_target",
    states=("new", "applied", "in_sync", "drifted", "failed", "restored"),
    initial="new",
    transitions={
        "new": ("applied", "in_sync", "failed"),
        "applied": ("applied", "in_sync", "drifted", "failed", "restored"),
        "in_sync": ("applied", "in_sync", "drifted", "failed", "restored"),
        "drifted": ("applied", "in_sync", "failed", "restored"),
        "failed": ("applied", "in_sync", "failed", "restored"),
        "restored": ("applied", "in_sync", "drifted", "failed"),
    },
)

SELF_PROTECT = Machine(
    name="self_protect",
    states=("unhardened", "hardened", "restoring", "failed"),
    initial="unhardened",
    transitions={
        "unhardened": ("hardened", "failed"),
        "hardened": ("hardened", "restoring", "failed"),
        "restoring": ("unhardened", "hardened", "failed"),
        "failed": ("unhardened", "hardened", "restoring"),
    },
)

INDICATOR_BUNDLE = Machine(
    name="indicator_bundle",
    states=("unsigned", "signed", "verified", "tampered"),
    initial="unsigned",
    transitions={
        "unsigned": ("signed",),
        "signed": ("verified", "tampered"),
        "verified": ("tampered",),
        "tampered": (),
    },
)

PREVENT = Machine(
    name="prevent",
    states=("dry-run", "applied", "rolled_back", "failed"),
    initial="dry-run",
    terminal=("rolled_back", "failed"),
    transitions={
        "dry-run": ("applied", "failed"),
        "applied": ("rolled_back", "failed"),
        "rolled_back": (),
        "failed": (),
    },
)

WHIDS = Machine(
    name="whids",
    states=("Absent", "StartPending", "Running", "Stopped", "Stopping",
            "Unknown"),
    initial="Absent",
    transitions={
        "Absent": ("StartPending", "Running", "Stopped", "Unknown"),
        "StartPending": ("Running", "Stopped", "Unknown"),
        "Running": ("Stopping", "Stopped", "Unknown"),
        "Stopping": ("Stopped", "Unknown"),
        "Stopped": ("StartPending", "Running", "Unknown"),
        "Unknown": ("Absent", "StartPending", "Running", "Stopped"),
    },
)

FIM = Machine(
    name="fim",
    states=("unbaselined", "baselined", "intact", "drifted"),
    initial="unbaselined",
    transitions={
        "unbaselined": ("baselined",),
        "baselined": ("intact", "drifted"),
        "intact": ("drifted", "baselined"),
        "drifted": ("intact", "baselined"),
    },
)

CANARY = Machine(
    name="canary",
    states=("undeployed", "deployed", "intact", "tripped"),
    initial="undeployed",
    transitions={
        "undeployed": ("deployed",),
        "deployed": ("intact", "tripped"),
        "intact": ("tripped", "deployed"),
        "tripped": ("intact", "deployed"),
    },
)

DRIFT = Machine(
    name="drift",
    states=("unbaselined", "baselined", "scored"),
    initial="unbaselined",
    transitions={
        "unbaselined": ("baselined",),
        "baselined": ("scored", "baselined"),
        "scored": ("baselined", "scored"),
    },
)

IDENTITY_SCHEDULE = Machine(
    name="identity_schedule",
    states=("unscheduled", "scheduled", "running", "failed"),
    initial="unscheduled",
    transitions={
        "unscheduled": ("scheduled",),
        "scheduled": ("running", "failed", "unscheduled"),
        "running": ("scheduled", "failed"),
        "failed": ("scheduled", "unscheduled"),
    },
)

CAPTURE = Machine(
    name="capture",
    states=("idle", "running", "collected", "failed"),
    initial="idle",
    transitions={
        "idle": ("running",),
        "running": ("collected", "failed"),
        "collected": ("idle", "running"),
        "failed": ("idle", "running"),
    },
)

FLEET = Machine(
    name="fleet",
    states=("idle", "pulled", "correlated", "reported", "failed"),
    initial="idle",
    transitions={
        "idle": ("pulled", "failed"),
        "pulled": ("correlated", "failed"),
        "correlated": ("reported", "failed"),
        "reported": ("idle", "pulled"),
        "failed": ("idle", "pulled"),
    },
)

KILLSWITCH = Machine(
    name="killswitch",
    states=("off", "on"),
    initial="off",
    transitions={"off": ("on",), "on": ("off",)},
)

TENANT = Machine(
    name="tenant",
    states=("absent", "present"),
    initial="absent",
    transitions={"absent": ("present",), "present": ("absent",)},
)

RING = Machine(
    name="ring",
    states=("unassigned", "canary", "broad", "rollback"),
    initial="unassigned",
    transitions={
        "unassigned": ("canary", "broad", "rollback"),
        "canary": ("broad", "rollback"),
        "broad": ("rollback", "canary"),
        "rollback": ("canary", "broad"),
    },
)


# ---------------------------------------------------------------------------
# Classifiers for existing rows
# ---------------------------------------------------------------------------

def plan_state(row: dict) -> str:
    """Classify an actuate/playbook journal row."""
    if not isinstance(row, dict):
        return "failed"
    if row.get("action") == "undo":
        if row.get("mode") == "dry-run":
            return "proposed"
        if row.get("mode") == "applied" and row.get("ok") is not False:
            return "undone"
        return "failed"
    if row.get("mode") == "applied":
        return "applied" if row.get("ok") is not False else "failed"
    if row.get("mode") == "failed":
        return "failed"
    return "proposed"


def approval_state(row: dict) -> str:
    """Classify a ledger row in the approval lifecycle."""
    if not isinstance(row, dict):
        return "invalid"
    outcome = row.get("outcome")
    if outcome == "denied":
        return "denied"
    if outcome == "expired":
        return "expired"
    if outcome == "approval_invalid":
        return "invalid"
    if row.get("kind") == "approval_use":
        return "used"
    if row.get("kind") == "approval":
        return "approved" if row.get("approved") is True else "denied"
    if row.get("kind") == "action" and row.get("decision") == "approval_required":
        return "pending"
    return "invalid"


def enforce_state(row: dict) -> str:
    status = str((row or {}).get("status") or "")
    return status if status in ENFORCE.states else "failed"


def prevent_state(row: dict) -> str:
    status = str((row or {}).get("status") or "")
    return status if status in PREVENT.states else "failed"


def whids_state(state: str | None) -> str:
    value = str(state or "").strip()
    return value if value in WHIDS.states else "Unknown"


def fim_state(baselined: bool, findings: int = 0) -> str:
    if not baselined:
        return "unbaselined"
    return "drifted" if int(findings or 0) > 0 else "intact"


def canary_state(deployed: bool, tripped: bool = False) -> str:
    if not deployed:
        return "undeployed"
    return "tripped" if tripped else "intact"


def drift_state(baselined: bool, scored: bool = False) -> str:
    if not baselined:
        return "unbaselined"
    return "scored" if scored else "baselined"


def identity_schedule_state(installed: bool, running: bool = False,
                            failed: bool = False) -> str:
    if not installed:
        return "unscheduled"
    if failed:
        return "failed"
    return "running" if running else "scheduled"


def capture_state(status: str | None) -> str:
    value = str(status or "").strip().lower()
    if value in ("running", "started", "active"):
        return "running"
    if value in ("collected", "complete", "completed", "done"):
        return "collected"
    if value in ("failed", "error"):
        return "failed"
    return "idle"


def fleet_state(status: str | None) -> str:
    value = str(status or "").strip().lower()
    if value in ("pulled", "pull"):
        return "pulled"
    if value in ("correlated", "correlate"):
        return "correlated"
    if value in ("reported", "report"):
        return "reported"
    if value in ("failed", "error"):
        return "failed"
    return "idle"


def killswitch_state(on: bool) -> str:
    return "on" if on else "off"


def tenant_state(present: bool) -> str:
    return "present" if present else "absent"


def ring_state(ring: str | None) -> str:
    value = str(ring or "").strip().lower()
    return value if value in RING.states else "unassigned"


def blocklist_state(entry: dict, now: float | None = None) -> str:
    import time as _time
    if not isinstance(entry, dict):
        return "removed"
    try:
        expires = float(entry.get("expires_epoch") or 0)
    except (TypeError, ValueError):
        return "expired"
    return "expired" if expires <= (_time.time() if now is None else now) else "active"


def inbox_state(row: dict, consumer: str | None = None,
                now: float | None = None) -> str:
    import time as _time
    if not isinstance(row, dict):
        return "new"
    now = _time.time() if now is None else now
    acked = row.get("acked") if isinstance(row.get("acked"), dict) else {}
    nacks = row.get("nacks") if isinstance(row.get("nacks"), dict) else {}
    if consumer is not None and consumer in acked:
        return "parked" if int(nacks.get(consumer) or 0) >= 3 else "acked"
    if consumer is None and acked:
        if any(int(value or 0) >= 3 for value in nacks.values()):
            return "parked"
        return "acked"
    claims = row.get("claims") if isinstance(row.get("claims"), dict) else {}
    for holder, claim in claims.items():
        if consumer is not None and holder != consumer:
            continue
        try:
            until = float((claim or {}).get("until") or 0)
        except (TypeError, ValueError):
            until = 0
        if until > now:
            return "claimed"
    if nacks:
        return "released"
    return "new"


def job_state(row: dict) -> str:
    if not isinstance(row, dict):
        return "failed"
    status = str(row.get("state") or "")
    return status if status in JOB.states else "failed"


def edge_follow_state(previous: dict | None, rotated: bool = False,
                      error: bool = False) -> str:
    if error:
        return "error"
    if not isinstance(previous, dict) or not previous:
        return "new"
    if rotated:
        return "reset"
    return "streaming"


def heartbeat_state(report: dict) -> str:
    if not isinstance(report, dict):
        return "missing"
    if not report.get("exists"):
        return "missing"
    if not report.get("chain_ok"):
        return "tampered"
    if report.get("future"):
        return "future"
    if not report.get("fresh"):
        return "stale"
    try:
        seq = int(report.get("seq") or 0)
    except (TypeError, ValueError):
        seq = 0
    return "chained" if seq > 1 else "genesis"


def edge_push_state(record: dict | None, verify_state: str | None = None) -> str:
    if verify_state:
        mapping = {"in_sync": "in_sync", "missing": "drifted",
                   "drifted": "drifted", "error": "failed",
                   "unknown": "drifted"}
        if verify_state in mapping:
            return mapping[verify_state]
    if not isinstance(record, dict) or not record:
        return "new"
    if record.get("restored_at"):
        return "restored"
    if record.get("ok") is False:
        return "failed"
    if record.get("in_sync") is False:
        return "drifted"
    if record.get("ok") is True:
        if record.get("checked_at") and record.get("checked_at") != record.get(
                "applied_at"):
            return "in_sync"
        return "applied"
    return "new"


def selfprotect_state(record: dict | None, hardened: bool | None = None) -> str:
    """Classify tamper-protection state from live status or state record."""
    if hardened is True:
        return "hardened"
    if hardened is False:
        if isinstance(record, dict) and record.get("restored_at"):
            return "unhardened"
        if isinstance(record, dict) and record.get("error"):
            return "failed"
        return "unhardened"
    if not isinstance(record, dict) or not record:
        return "unhardened"
    if record.get("error") and not record.get("hardened"):
        return "failed"
    if record.get("hardened") is True:
        return "hardened"
    if record.get("restored_at"):
        return "unhardened"
    return "unhardened"


def indicator_bundle_state(bundle: dict, verified: bool | None = None) -> str:
    if not isinstance(bundle, dict) or not bundle.get("signature"):
        return "unsigned"
    if verified is True:
        return "verified"
    if verified is False:
        return "tampered"
    return "signed"


FLEET_JOB = Machine(
    name="fleet_job",
    states=("queued", "running", "retry", "succeeded", "partial", "failed",
            "cancelled"),
    initial="queued",
    terminal=("succeeded", "failed", "cancelled"),
    transitions={
        "queued": ("running", "cancelled"),
        "running": ("succeeded", "partial", "failed", "retry", "cancelled"),
        "retry": ("running", "retry", "cancelled"),
        "partial": ("queued",),
        "failed": ("queued",),
        "cancelled": ("queued",),
        "succeeded": (),
    },
)

QUARANTINE_ITEM = Machine(
    name="quarantine_item",
    states=("quarantined", "restored"),
    initial="quarantined",
    terminal=("restored",),
    transitions={"quarantined": ("restored",), "restored": ()},
)

POLICY_BUNDLE = Machine(
    name="policy_bundle",
    states=("untracked", "applied", "drifted", "rolled_back"),
    initial="untracked",
    transitions={
        "untracked": ("applied", "drifted"),
        "applied": ("applied", "drifted", "rolled_back"),
        "drifted": ("applied", "rolled_back"),
        "rolled_back": ("applied",),
    },
)

WORM_CHAIN = Machine(
    name="worm_chain",
    states=("empty", "sealed", "tampered", "rewritten"),
    initial="empty",
    transitions={
        "empty": ("sealed",),
        "sealed": ("sealed", "tampered", "rewritten"),
        "tampered": ("rewritten",),
        "rewritten": ("sealed", "rewritten"),
    },
)

MACHINES = (
    SERVE_REQUEST, PLAN, APPROVAL, ENFORCE, PREVENT, WHIDS, FIM, CANARY,
    DRIFT, IDENTITY_SCHEDULE, CAPTURE, FLEET, KILLSWITCH, TENANT, RING,
    BLOCKLIST_ENTRY, EDGE_FOLLOW_LOG, HEARTBEAT_CHAIN, INBOX_ROW, JOB,
    EDGE_PUSH_TARGET, INDICATOR_BUNDLE, SELF_PROTECT, FLEET_JOB,
    QUARANTINE_ITEM, POLICY_BUNDLE, WORM_CHAIN,
)


def machine_catalog() -> list[dict]:
    """Serialisable inventory of every named workflow state machine."""
    return [{
        "name": machine.name,
        "states": list(machine.states),
        "initial": machine.initial,
        "terminal": list(machine.terminal),
        "transitions": {state: list(targets)
                        for state, targets in machine.transitions.items()},
    } for machine in MACHINES]


def require(machine: Machine, current: str, target: str) -> None:
    """Raise StateError when a transition is not legal."""
    if not machine.allows(current, target):
        raise StateError(
            f"{machine.name}: illegal transition {current!r} -> {target!r}")
