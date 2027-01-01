"""CLI dispatcher for `plasma assess`."""

from __future__ import annotations

import json
from pathlib import Path

from . import assess


def _load_inventory(args):
    if getattr(args, "inventory", None):
        doc = json.loads(Path(args.inventory).read_text(encoding="utf-8-sig"))
        return assess.normalize_inventory(doc)
    inv = assess.load_inventory(args.root, public_key=args.public_key)
    if inv is None:
        raise ValueError("no saved inventory; run `plasma assess inventory --apply`")
    return inv


def _parse_ports(value):
    if not value:
        return None
    out = []
    for part in str(value).split(","):
        part = part.strip()
        if "-" in part:
            low, _, high = part.partition("-")
            if low.isdigit() and high.isdigit():
                out.extend(range(int(low), min(int(high), int(low) + 64) + 1))
        elif part.isdigit():
            out.append(int(part))
    return out


def run(args, emit):
    action = args.assess_command
    try:
        if action == "inventory":
            if args.file:
                doc = json.loads(Path(args.file).read_text(encoding="utf-8-sig"))
                inv = assess.normalize_inventory(doc)
                source = "file"
            else:
                inv = assess.collect_inventory(platform=args.platform)
                source = "collector"
            if args.apply:
                saved = assess.save_inventory(args.root, inv,
                                              private_key=args.private_key)
                emit({"ok": True, "source": source, "saved": saved,
                      "summary": assess.build_report(inv)["inventory_summary"]})
            else:
                emit({"ok": True, "source": source, "inventory": inv,
                      "note": "not saved; pass --apply to store under assess/"})
            return 0
        if action == "config":
            inv = _load_inventory(args)
            findings = assess.config_findings(inv)
            emit({"ok": True, "host": inv.get("host"),
                  "count": len(findings), "findings": findings})
            return 0
        if action == "exposure":
            inv = _load_inventory(args)
            if not args.feed:
                return _err(emit, "pass --feed FEED.json")
            feed = assess.load_feed(args.feed, public_key=args.public_key)
            findings = assess.exposure_findings(inv, feed)
            emit({"ok": True, "host": inv.get("host"),
                  "vulnerabilities": len(feed.get("vulnerabilities") or []),
                  "count": len(findings), "findings": findings})
            return 0
        if action == "paths":
            inv = _load_inventory(args)
            result = assess.attack_paths(inv)
            if not args.graph:
                result = {key: value for key, value in result.items()
                          if key != "graph"}
            emit(result)
            return 0
        if action == "active":
            inv = _load_inventory(args)
            ports = _parse_ports(args.ports)
            tls_ports = _parse_ports(args.tls_ports)
            allowlist = [p.strip() for p in (args.allowlist or "").split(",")
                         if p.strip()]
            result = assess.active_scan(
                inv, target=args.target or "127.0.0.1", ports=ports,
                apply=bool(args.apply), timeout=float(args.timeout or 1.0),
                allowlist=allowlist, tls_ports=tls_ports)
            emit(result)
            return 0 if result.get("ok") else 1
        if action == "report":
            inv = _load_inventory(args)
            feed = assess.load_feed(args.feed, public_key=args.public_key) \
                if args.feed else None
            active = None
            if args.active:
                allowlist = [p.strip() for p in (args.allowlist or "").split(",")
                             if p.strip()]
                active = assess.active_scan(
                    inv, target=args.target or "127.0.0.1",
                    ports=_parse_ports(args.ports), apply=True,
                    timeout=float(args.timeout or 1.0), allowlist=allowlist,
                    tls_ports=_parse_ports(args.tls_ports))
                if not active.get("ok"):
                    emit(active)
                    return 1
            report = assess.build_report(inv, feed=feed, active=active)
            if args.apply:
                saved = assess.save_report(args.root, report,
                                           private_key=args.private_key)
                emit({"ok": True, "saved": saved, "report": report})
            else:
                emit({"ok": True, "report": report})
            return 0
        if action == "status":
            emit(assess.status(args.root, public_key=args.public_key))
            return 0
        return _err(emit, f"unknown assess action: {action}")
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        return _err(emit, f"{type(exc).__name__}: {exc}"[:400])


def _err(emit, message):
    emit({"ok": False, "error": message})
    return 1
