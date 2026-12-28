"""Policy-driven auto-approval for reversible response actions.

Config lives in ``<root>/config.json`` under ``auto_approve``::

    "auto_approve": [
        {"action": "isolate_host", "targets": ["WS2"], "reason": "containment drill"},
        {"action": "block_ip", "targets": ["203.0.113.9"]}
    ]

A rule matches when the action name matches (exact or ``*``) and the target
is listed (exact or ``*``). Auto-approval only ever applies to actions the
actuate layer marks reversible (``undoable``), only while the kill switch
is not engaged, and the plan gate is still honoured: the dry-run entry is
created first and consumed exactly like a human-approved plan.
"""

from __future__ import annotations

import json
from pathlib import Path


def _config(root) -> dict:
    path = Path(root) / "config.json"
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def rules(root) -> list[dict]:
    raw = _config(root).get("auto_approve")
    if not isinstance(raw, list):
        return []
    out = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        action = str(item.get("action") or "").strip().lower()
        if not action:
            continue
        targets = item.get("targets")
        if targets is None:
            targets = ["*"]
        if isinstance(targets, str):
            targets = [targets]
        out.append({
            "action": action,
            "targets": [str(t).strip() for t in targets if str(t).strip()] or ["*"],
            "reason": str(item.get("reason") or "")[:200],
        })
    return out


def match(root, action: str, target: str | None) -> dict | None:
    """Return the first matching rule, or None."""
    action = str(action or "").strip().lower()
    target = str(target or "")
    for rule in rules(root):
        if rule["action"] not in ("*", action):
            continue
        for pattern in rule["targets"]:
            if pattern == "*" or pattern == target:
                return rule
    return None
