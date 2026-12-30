"""Status-aware classification of Windows authentication events.

Event id alone is not enough: 4776 is emitted for both successful and failed
NTLM validations and 4768 is emitted for both successful and failed Kerberos
TGT requests. Treating the id as a failure (or success) turned normal
successful logons into spray evidence. These helpers read the row's
``status`` when present, then the description that identity.py writes, and
finally the severity that identity.py assigns (medium = failed).
"""

from __future__ import annotations

SUCCESS_STATUS = frozenset({"0x0", "0", "-"})
FAILURE_IDS = frozenset({4625, 4768, 4771, 4776})
SUCCESS_IDS = frozenset({4624, 4768})


def _event_id(row: dict) -> int:
    try:
        return int(row.get("event_id") or 0)
    except (TypeError, ValueError):
        return 0


def _status(row: dict):
    value = row.get("status")
    if value in (None, ""):
        return None
    return str(value).strip().lower()


def _description(row: dict) -> str:
    return str(row.get("description") or "").lower()


def is_failure(row: dict) -> bool:
    """True when this auth row represents a failed logon/validation."""
    eid = _event_id(row)
    if eid == 4625:
        return True
    if eid not in FAILURE_IDS:
        return False
    status = _status(row)
    if status is not None:
        return status not in SUCCESS_STATUS
    desc = _description(row)
    if "failed" in desc or "failure" in desc:
        return True
    if "success" in desc:
        return False
    if eid == 4771:
        return True
    severity = str(row.get("severity") or "").strip().lower()
    if severity == "medium":
        return True
    if severity in ("info", "low"):
        return False
    # Legacy bare rows without any status context keep the historical
    # failure-id behaviour for 4776; any other id is not a failure.
    return eid == 4776


def is_success(row: dict) -> bool:
    """True when this auth row represents a successful logon/validation."""
    eid = _event_id(row)
    if eid == 4624:
        return True
    if eid != 4768:
        return False
    status = _status(row)
    if status is not None:
        return status in SUCCESS_STATUS
    desc = _description(row)
    return not ("failed" in desc or "failure" in desc)
