"""Tolerant ISO-8601 parsing shared by detectors and ledgers.

Python 3.9/3.10's ``datetime.fromisoformat`` rejects 7-digit fractional
seconds (WHIDS SystemTime) and ``+0000`` offsets without a colon, which made
whole sensor feeds silently disappear from windows on the declared support
floor. Normalise those spellings first, then parse.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

_TICKS = re.compile(r"(\.\d{6})\d+")
_OFFSET_NO_COLON = re.compile(r"([+-]\d{2})(\d{2})$")


def parse_iso_datetime(value):
    """Return an aware UTC datetime, or None when unparseable."""
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    text = _TICKS.sub(r"\1", text)
    text = _OFFSET_NO_COLON.sub(r"\1:\2", text)
    try:
        stamp = datetime.fromisoformat(text)
    except ValueError:
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp
