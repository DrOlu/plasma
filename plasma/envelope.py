"""Stable JSON envelope for agent-facing command output.

Every agent-facing command can be run with the global ``--json`` /
``--envelope`` flag (or ``PLASMA_ENVELOPE=1``) to receive one shape:

    {"ok": true, "data": {...}, "error": null, "warnings": [], "next": []}

and on failure:

    {"ok": false, "data": null,
     "error": {"code": "NOT_FOUND", "message": "...", "retryable": false,
               "details": {...}},
     "warnings": [], "next": []}

Exit codes are stable across commands:

    0  ok
    1  error (the command failed)
    2  usage / invalid arguments
    3  refused (policy, auth, kill switch, plan gate)
    4  retryable (timeout, lock, busy)
"""

from __future__ import annotations

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_REFUSED = 3
EXIT_RETRYABLE = 4

EXIT_CODES = {
    "ok": EXIT_OK,
    "error": EXIT_ERROR,
    "usage": EXIT_USAGE,
    "refused": EXIT_REFUSED,
    "retryable": EXIT_RETRYABLE,
}

SCHEMA_VERSION = 1


def ok(data=None, warnings=None, next_actions=None) -> dict:
    return {
        "ok": True,
        "data": data,
        "error": None,
        "warnings": list(warnings or []),
        "next": list(next_actions or []),
    }


def error(code: str, message: str, retryable: bool = False,
          details=None, warnings=None, next_actions=None) -> dict:
    return {
        "ok": False,
        "data": None,
        "error": {
            "code": str(code),
            "message": str(message)[:1000],
            "retryable": bool(retryable),
            "details": details,
        },
        "warnings": list(warnings or []),
        "next": list(next_actions or []),
    }


def _looks_like_plain_error(payload: dict) -> dict | None:
    """Map a legacy ``{"ok": false, "error": "..."}`` to the envelope."""
    if payload.get("ok") is not False:
        return None
    raw = payload.get("error")
    if isinstance(raw, dict):
        return error(raw.get("code", "ERROR"), raw.get("message", "failed"),
                     retryable=bool(raw.get("retryable")))
    code = str(payload.get("code") or "ERROR")
    return error(code, str(raw or "command failed")[:1000])


def wrap(payload) -> dict:
    """Wrap any command payload in the standard envelope.

    A payload that is already an envelope is returned unchanged. Legacy
    ``{"ok": false, "error": ...}`` dicts are converted to the error shape.
    Anything else becomes ``data`` of a successful envelope.
    """
    if isinstance(payload, dict):
        if {"ok", "data", "error"} <= set(payload) and \
                isinstance(payload.get("ok"), bool):
            return payload
        translated = _looks_like_plain_error(payload)
        if translated is not None:
            details = {k: v for k, v in payload.items()
                       if k not in ("ok", "error", "code")}
            if details:
                translated["error"]["details"] = details
            return translated
    return ok(payload)
