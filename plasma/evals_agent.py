"""Agent scenario eval harness.

Run a JSON file of scenarios against the real CLI in-process and assert on
the structured output. A scenario is::

    {"name": "watch flags a phish chain",
     "argv": ["watch", "--root", "{root}"],
     "expect": {"exit_code": 0,
                "contains": ["chain_phish_spawn_chain"],
                "json": {"findings.0.score": 9}}}

Checks:
* ``exit_code``  — exact integer
* ``contains``   — every string appears in stdout
* ``not_contains`` — none of the strings appear
* ``json``       — dotted paths into the parsed JSON equal the value
"""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path


def _dotted(payload, path: str):
    cur = payload
    for part in str(path).split("."):
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None, False
        elif isinstance(cur, dict):
            if part not in cur:
                return None, False
            cur = cur[part]
        else:
            return None, False
    return cur, True


def _parse_stdout(text: str):
    text = (text or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Some commands print a prefix line before the JSON object.
        brace = text.find("{")
        if brace > 0:
            try:
                return json.loads(text[brace:])
            except json.JSONDecodeError:
                return None
        return None


def evaluate(scenario: dict, output: dict) -> list[str]:
    failures = []
    expect = scenario.get("expect") or {}
    stdout = output.get("stdout") or ""
    if "exit_code" in expect and output.get("exit_code") != expect["exit_code"]:
        failures.append(f"exit_code {output.get('exit_code')} != {expect['exit_code']}")
    for needle in expect.get("contains") or []:
        if str(needle) not in stdout:
            failures.append(f"missing substring {needle!r}")
    for needle in expect.get("not_contains") or []:
        if str(needle) in stdout:
            failures.append(f"unexpected substring {needle!r}")
    parsed = _parse_stdout(stdout)
    for path, wanted in (expect.get("json") or {}).items():
        if parsed is None:
            failures.append(f"output is not JSON (wanted {path}={wanted!r})")
            break
        got, found = _dotted(parsed, path)
        if not found:
            failures.append(f"missing JSON path {path}")
        elif got != wanted:
            failures.append(f"{path}: {got!r} != {wanted!r}")
    return failures


def run_scenarios(scenarios: list[dict], root: str | None = None,
                  runner=None) -> dict:
    """Run scenarios. `runner(argv) -> (exit_code, stdout, stderr)` is
    injectable; by default the real CLI `main` runs in-process."""
    results = []
    for index, scenario in enumerate(scenarios, 1):
        if not isinstance(scenario, dict):
            results.append({"name": f"scenario-{index}", "passed": False,
                            "failures": ["scenario is not an object"]})
            continue
        name = str(scenario.get("name") or f"scenario-{index}")
        argv = list(scenario.get("argv") or [])
        if root is not None:
            argv = [str(a).replace("{root}", str(root))
                    .replace("{python}", "python") for a in argv]
        if not argv:
            results.append({"name": name, "passed": False,
                            "failures": ["scenario has no argv"]})
            continue
        if runner is not None:
            exit_code, stdout, stderr = runner(argv)
        else:
            from . import cli as cli_mod
            buf_out, buf_err = io.StringIO(), io.StringIO()
            code = 0
            try:
                with contextlib.redirect_stdout(buf_out), \
                        contextlib.redirect_stderr(buf_err):
                    code = int(cli_mod.main(argv) or 0)
            except SystemExit as exc:
                code = int(exc.code or 0) if str(exc.code).lstrip("-").isdigit() else 2
            except Exception as exc:  # noqa: BLE001 - a crash is a failure
                code = 1
                buf_err.write(f"exception: {exc}")
            exit_code, stdout, stderr = code, buf_out.getvalue(), buf_err.getvalue()
        failures = evaluate(scenario, {"exit_code": exit_code,
                                       "stdout": stdout, "stderr": stderr})
        results.append({"name": name, "passed": not failures,
                        "failures": failures,
                        "exit_code": exit_code,
                        "output_tail": (stdout or stderr)[-600:]})
    failed = [r for r in results if not r["passed"]]
    return {"ok": not failed, "scenarios": len(results),
            "passed": len(results) - len(failed), "failed": failed,
            "results": results}


def run_file(path, root: str | None = None) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if isinstance(data, dict):
        data = data.get("scenarios") or []
    if not isinstance(data, list):
        return {"ok": False, "error": "scenario file must be a list or {scenarios: [...]}"}
    return run_scenarios(data, root=root)
