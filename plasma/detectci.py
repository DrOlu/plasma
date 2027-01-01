"""Detection-as-code CI: rule validation, shadow evaluation, purple tests.

Validates Sigma and tap rule files, evaluates rules against bounded event
rows in shadow mode (never applies), and runs positive/negative fixtures.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from . import coverage, sigma, tap

SUPPORTED_SEVERITIES = {"info", "low", "medium", "high", "critical"}


def validate_sigma(path) -> dict:
    try:
        result = sigma.convert_path(path)
    except (FileNotFoundError, sigma.SigmaError, ValueError) as exc:
        return {"ok": False, "error": str(exc)[:400], "rules": 0}
    rules = result.get("rules") or []
    errors = result.get("errors") or []
    return {"ok": bool(rules) and not errors, "rules": len(rules),
            "errors": errors[:50], "sources": result.get("sources")}


def validate_tap_rules(path) -> dict:
    try:
        rules = tap.load_rules(path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": str(exc)[:400], "rules": 0}
    issues = []
    names = set()
    for index, rule in enumerate(rules):
        name = str(rule.get("name") or "")
        if name in names:
            issues.append(f"duplicate rule name: {name}")
        names.add(name)
        severity = str(rule.get("severity") or "").lower()
        if severity not in SUPPORTED_SEVERITIES:
            issues.append(f"{name}: bad severity {severity!r}")
        technique = str(rule.get("technique") or "")
        if not technique.startswith("T"):
            issues.append(f"{name}: missing ATT&CK technique")
    return {"ok": not issues, "rules": len(rules), "issues": issues[:100],
            "unique_rules": len(names)}


def _value_for(row: dict, field: str) -> str:
    if field == "*":
        return " ".join(str(value) for value in row.values())
    if field in row:
        return str(row.get(field) or "")
    low = field.lower()
    for key, value in row.items():
        if key.lower() == low:
            return str(value or "")
    return ""


def match_rule(rule: dict, row: dict) -> bool:
    if not isinstance(row, dict):
        return False
    if rule.get("event_id") is not None:
        try:
            if int(row.get("event_id") or 0) != int(rule["event_id"]):
                return False
        except (TypeError, ValueError):
            return False
    value = _value_for(row, str(rule.get("field") or "*")).lower()
    if any(str(ex).lower() in value for ex in (rule.get("exclude") or [])):
        return False
    needle = str(rule.get("substr") or "").lower()
    return needle in value


def shadow(rows: list[dict], rules_path) -> dict:
    try:
        rules = tap.load_rules(rules_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": str(exc)[:400]}
    matches = []
    for index, row in enumerate(rows or []):
        for rule in rules:
            if match_rule(rule, row):
                matches.append({
                    "row_index": index, "rule": rule.get("name"),
                    "severity": rule.get("severity"),
                    "technique": rule.get("technique"),
                    "field": rule.get("field"),
                    "would_alert": True,
                    "shadow": True,
                })
    return {"ok": True, "rules": len(rules), "rows": len(rows or []),
            "matches": len(matches), "shadow": True,
            "by_rule": sorted({m["rule"] for m in matches}),
            "findings": matches[:200]}


def run_fixture(rule: dict, positive: list[dict],
                negative: list[dict]) -> dict:
    pos = [row for row in positive or [] if match_rule(rule, row)]
    neg = [row for row in negative or [] if match_rule(rule, row)]
    return {"ok": bool(pos) and not neg, "positive_hits": len(pos),
            "negative_hits": len(neg),
            "rule": rule.get("name")}


def test_file(path, fixtures_path) -> dict:
    try:
        rules = tap.load_rules(path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": str(exc)[:300]}
    fixtures = json.loads(Path(fixtures_path).read_text(encoding="utf-8-sig"))
    by_name = {str(rule.get("name")): rule for rule in rules}
    results = []
    for fixture in fixtures if isinstance(fixtures, list) else \
            fixtures.get("fixtures", []):
        rule = by_name.get(str(fixture.get("rule")))
        if not rule:
            results.append({"ok": False, "rule": fixture.get("rule"),
                            "error": "rule not found"})
            continue
        results.append(run_fixture(rule, fixture.get("positive") or [],
                                   fixture.get("negative") or []))
    return {"ok": bool(results) and all(item["ok"] for item in results),
            "tests": len(results), "results": results}


def coverage_report() -> dict:
    try:
        report = coverage.coverage()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)[:300]}
    return {"ok": True, "generated_at": time.strftime(
        "%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "coverage": report.get("summary") or report.get("techniques") or
        report}
