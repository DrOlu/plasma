"""Capabilities manifest for agents.

`plasma capabilities` returns a machine-readable index of the whole command
surface and the MCP tools: path, help, flags, side-effect class and whether
the command is read-only, dry-run gated, or a direct write. An agent can
discover what it may call without scraping `--help`.
"""

from __future__ import annotations

import argparse

from . import __version__, envelope

READ_WORDS = {
    "show", "list", "status", "get", "query", "health", "summary", "verify",
    "validate", "diff", "explain", "capabilities", "help", "probe", "ask",
    "coverage", "journal", "trace", "score", "rank", "check", "stats",
    "inspect", "version", "tree", "tail", "simulate", "eval", "preview",
    "actions", "list-tokens", "inventory",
}


def _flags(parser: argparse.ArgumentParser) -> list[str]:
    out = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            continue
        for opt in action.option_strings:
            if opt not in ("-h", "--help"):
                out.append(opt)
    return sorted(set(out))


def _classify(path: list[str], flags: list[str]) -> str:
    words = set(path)
    if "--apply" in flags or "--plan" in flags:
        return "plan_gated"
    if words & READ_WORDS or path[-1] in READ_WORDS:
        return "read"
    return "write"


def _walk(parser, path, out):
    subs = [a for a in parser._actions
            if isinstance(a, argparse._SubParsersAction)]
    if not subs:
        out.append({
            "path": list(path),
            "command": " ".join(path),
            "help": (parser.description or "").strip().splitlines()[0][:160]
            if parser.description else "",
            "flags": _flags(parser),
            "side_effect": _classify(path, _flags(parser)),
        })
        return
    for name, sub in subs[0].choices.items():
        _walk(sub, path + [name], out)


def command_manifest(parser=None) -> list[dict]:
    if parser is None:
        from . import cli as cli_mod
        parser = cli_mod.build_parser()
    out: list[dict] = []
    _walk(parser, [], out)
    out.sort(key=lambda item: item["command"])
    return out


def tool_manifest() -> list[dict]:
    from . import tools
    out = []
    for spec in tools.list_tools():
        mcp = spec.to_mcp()
        out.append({
            "name": spec.name,
            "description": getattr(spec, "description", ""),
            "risk": getattr(spec, "risk", None),
            "side_effect": "read" if getattr(spec, "risk", "") == "read"
            else "plan_gated",
            "input_schema": mcp.get("inputSchema"),
        })
    return out


def manifest() -> dict:
    commands = command_manifest()
    return {
        "schema_version": envelope.SCHEMA_VERSION,
        "plasma": __version__,
        "envelope": {
            "shape": {"ok": "bool", "data": "any", "error": "object|null",
                      "warnings": "list", "next": "list"},
            "flag": "--json",
            "env": "PLASMA_ENVELOPE=1",
        },
        "exit_codes": envelope.EXIT_CODES,
        "counts": {
            "commands": len(commands),
            "tools": len(tool_manifest()),
        },
        "commands": commands,
        "tools": tool_manifest(),
    }
