"""Swarm-defence posture: a read-only readiness check across four layers.

Plasma's answer to agentic attack tools is not one control but four layers,
all lake-less:

* **detect**  — the event store is feeding the swarm and edge detectors;
* **deceive** — canary files, DNS/HTTP/credential tokens, canary accounts;
* **contain** — enforcement policy (incl. narrow ``auto_approve_findings``)
  and the kill switch;
* **treat**   — Windows enforcement points (WDAC, CFA, Network Protection,
  ASR, driver blocklist) read through ``prevent.posture()``.

Nothing here changes a setting: it reports state, names every gap, and gives
the exact command that closes it.
"""

from __future__ import annotations

import time
from pathlib import Path

DEFAULT_MAX_STORE_AGE_HOURS = 24


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _store_state(root: Path):
    """(exists_and_nonempty, age_minutes_or_None) for the configured store."""
    from .profile import _row_time
    from .query import _load_rows
    from .watch import _events_path

    store = Path(_events_path(root))
    try:
        if not store.exists() or store.stat().st_size <= 0:
            return store, False, None
    except OSError:
        return store, False, None
    newest = None
    for row in _load_rows(store, max_rows=200):
        stamp = _row_time(row)
        if stamp is not None and (newest is None or stamp > newest):
            newest = stamp
    if newest is None:
        return store, True, None
    from datetime import datetime, timezone
    age = max(0.0, (datetime.now(timezone.utc) - newest).total_seconds() / 60.0)
    return store, True, round(age, 1)


def assess(root, host_posture=None, skip_host: bool = False,
           max_store_age_hours: float = DEFAULT_MAX_STORE_AGE_HOURS) -> dict:
    """Assess swarm-defence readiness. Pure read-only; never mutates state."""
    root = Path(root)
    controls: list[dict] = []
    gaps: list[str] = []
    recommendations: list[str] = []

    # --- detect -----------------------------------------------------------
    store, has_rows, age = _store_state(root)
    fresh = bool(has_rows and age is not None and
                 age <= max(1.0, float(max_store_age_hours)) * 60)
    controls.append({
        "control": "event_store",
        "state": "fresh" if fresh else ("stale" if has_rows else "empty"),
        "detail": str(store) + (
            f" (newest row {age:.0f} min ago)" if age is not None else ""),
    })
    if not fresh:
        gaps.append("event store is empty or stale — swarm detectors have "
                    "nothing recent to scan")
        recommendations.append("plasma watch once   # confirm sensors are "
                               "feeding the store")
    from . import watch as watch_mod
    heartbeat = watch_mod.verify_heartbeat(
        root, max_age_minutes=max(1.0, float(max_store_age_hours)) * 60)
    controls.append({
        "control": "watch_heartbeat",
        "state": ("fresh" if heartbeat.get("ok") else
                  "tampered" if heartbeat.get("exists")
                  and not heartbeat.get("chain_ok") else
                  "stale" if heartbeat.get("exists") else "missing"),
        "detail": (f"seq={heartbeat.get('seq')} "
                   f"age={heartbeat.get('age_minutes')} min"),
    })
    if not heartbeat.get("ok"):
        gaps.append("watch heartbeat is missing, stale or broken — the "
                    "watcher may not be running")
        recommendations.append("plasma watch once   # refresh the sweep "
                               "heartbeat")
    controls.append({
        "control": "swarm_detectors",
        "state": "ready",
        "detail": ("host: churn, fanout, scan, branching, spray; estate: "
                   "burst, breadth, spray, edge fanout; edge: enum, login, "
                   "exploit, distributed"),
    })
    try:
        from . import coverage as coverage_mod
        from . import tap as tap_mod
        try:
            sensors_dir = coverage_mod._repo_sensors()
        except FileNotFoundError:
            sensors_dir = None
        rules = (tap_mod.load_rules(sensors_dir / "plasma-tap-rules.json")
                 if sensors_dir else [])
        etwti = tap_mod.etwti_status()
        kernel_rules = sum(1 for r in rules
                           if str(r.get("provider", "")).startswith("kernel-"))
        etwti_rules = sum(1 for r in rules if r.get("provider") == "etwti")
        controls.append({
            "control": "telemetry_depth",
            "state": "kernel-ready" if kernel_rules else "gap-only",
            "detail": (f"tap rules={len(rules)} kernel={kernel_rules} "
                       f"etwti={etwti_rules}; ETW-TI: "
                       f"{'eligible' if etwti.get('eligible') else 'gated'} "
                       f"({etwti.get('protection')})"),
        })
        if not etwti.get("eligible"):
            recommendations.append(
                "ETW-TI needs an ELAM-signed antimalware PPL consumer; use "
                "`plasma tap run --providers kernel` for driverless kernel "
                "telemetry")
    except (OSError, ValueError, ImportError) as exc:
        controls.append({"control": "telemetry_depth", "state": "unknown",
                         "detail": str(exc)[:120]})

    # --- deceive ----------------------------------------------------------
    canaries = 0
    tokens = 0
    credentials = 0
    accounts: list[str] = []
    try:
        from . import canary, canary_tokens
        cstatus = canary.status(root)
        canaries = int(cstatus.get("canaries") or 0) if cstatus.get(
            "deployed") else 0
        controls.append({
            "control": "canary_files",
            "state": "deployed" if canaries else "absent",
            "detail": f"{canaries} decoy file(s)",
        })
        if not canaries:
            gaps.append("no canary files deployed")
            recommendations.append("plasma canary deploy --root <root>")
        tstatus = canary_tokens.status(root)
        tokens = int(tstatus.get("tokens") or 0)
        by_kind = tstatus.get("by_kind") or {}
        listed = canary_tokens.list_tokens(root).get("tokens") or []
        credentials = sum(1 for token in listed
                          if token.get("category") == "credential")
        controls.append({
            "control": "canary_tokens",
            "state": "deployed" if tokens else "absent",
            "detail": (f"{tokens} token(s): dns={int(by_kind.get('dns') or 0)} "
                       f"http={int(by_kind.get('http') or 0)} "
                       f"credential={credentials}"),
        })
        if not tokens:
            gaps.append("no canary tokens deployed")
            recommendations.append(
                "plasma canary token create --kind credential "
                "--base-url http://<collector>:8088 --name .env")
        elif not credentials:
            recommendations.append(
                "plasma canary token create --kind credential "
                "--base-url http://<collector>:8088   # trap credential "
                "harvesting")
    except (OSError, ValueError) as exc:
        controls.append({"control": "canary", "state": "unknown",
                         "detail": str(exc)[:120]})
    try:
        from .watch import _configured_canary_accounts
        accounts = _configured_canary_accounts(root)
    except (OSError, ValueError):
        accounts = []
    controls.append({
        "control": "canary_accounts",
        "state": "configured" if accounts else "none",
        "detail": f"{len(accounts)} account(s)",
    })
    if not accounts:
        gaps.append("no canary accounts configured")
        recommendations.append('add "canary": {"accounts": ["svc-<decoy>"]} '
                               "to config.json")

    # --- contain ----------------------------------------------------------
    from . import autoapprove, enforce, killswitch
    policy = enforce.load_policy(root)
    armed = bool(policy.get("enabled")) and policy.get("mode") == "enforce"
    controls.append({
        "control": "enforcement",
        "state": ("armed" if armed else
                  "dry-run" if policy.get("enabled") else "disabled"),
        "detail": (f"mode={policy.get('mode')} "
                   f"min_score={policy.get('min_score')} "
                   f"allowed={','.join(policy.get('allowed_actions') or [])}"),
    })
    if not armed:
        gaps.append("automatic containment is not armed (enforcement "
                    "disabled or in dry-run)")
        recommendations.append(
            "set enforcement.enabled=true and enforcement.mode=enforce in "
            "config.json, then: plasma enforce run")
    auto_findings = policy.get("auto_approve_findings") or []
    controls.append({
        "control": "auto_approve_findings",
        "state": "configured" if auto_findings else "none",
        "detail": f"{len(auto_findings)} finding→action rule(s)",
    })
    if not auto_findings:
        gaps.append("no narrow auto-approval rules for swarm/edge findings")
        recommendations.append(
            'add "auto_approve_findings": [{"finding": "edge_swarm_login", '
            '"action": "block_ip"}] to the enforcement block')
    rules = autoapprove.rules(root)
    controls.append({
        "control": "auto_approve_actuate",
        "state": "configured" if rules else "none",
        "detail": f"{len(rules)} target-specific actuate rule(s)",
    })
    ks = killswitch.status(root)
    engaged = bool(ks.get("global")) or any(
        bool(value) for value in (ks.get("hosts") or {}).values())
    controls.append({
        "control": "kill_switch",
        "state": "engaged" if engaged else "released",
        "detail": str(ks.get("reason") or ""),
    })
    if engaged:
        gaps.append("kill switch is engaged — automated actions are blocked")
        recommendations.append(
            "plasma control killswitch status   # release when the incident "
            "is over")
    try:
        from . import edgepush
        targets, cfg_errors = edgepush.configured_targets(root)
        push_state = edgepush._load_state(root).get("targets", {})
        failing = []
        for target in targets:
            record = push_state.get(target["name"]) or {}
            if record.get("ok") is False or record.get("in_sync") is False:
                failing.append(target["name"])
        ctrl_state = ("configured" if targets and not failing and not cfg_errors
                      else "attention" if targets else "none")
        detail = f"{len(targets)} target(s)"
        if failing:
            detail += f", failing: {','.join(failing)}"
        if cfg_errors:
            detail += f", config errors: {len(cfg_errors)}"
        controls.append({"control": "blocklist_push", "state": ctrl_state,
                         "detail": detail})
        if not targets:
            recommendations.append(
                "configure blocklist.targets (nginx/modsecurity/haproxy/"
                "haproxy_runtime/iis/windows_firewall/crowdsec/"
                "crowdsec_lapi/cloudflare/aws_waf) so blocklist changes "
                "reach the edge automatically")
        elif failing or cfg_errors:
            gaps.append("blocklist push has failing targets or config errors")
            recommendations.append("plasma edge blocklist push --apply")
    except (OSError, ValueError, ImportError) as exc:
        controls.append({"control": "blocklist_push", "state": "unknown",
                         "detail": str(exc)[:120]})
    try:
        from . import selfprotect
        tamper = selfprotect.status(root, include_binary=False)
        hardened = bool(tamper.get("hardened"))
        controls.append({
            "control": "tamper_protection",
            "state": "hardened" if hardened else "soft",
            "detail": ("state root restricted to SYSTEM/Administrators"
                       if hardened else
                       "state root allows non-admin writes" if tamper.get("acl", {}).get("non_admin_write")
                       else "state root ACL not hardened"),
        })
        if not hardened:
            recommendations.append(
                "plasma selfprotect apply --apply --root <root>   # restrict "
                "state/config files to SYSTEM/Administrators (reversible)")
    except (OSError, ValueError, ImportError) as exc:
        controls.append({"control": "tamper_protection", "state": "unknown",
                         "detail": str(exc)[:120]})

    # --- treat ------------------------------------------------------------
    host = host_posture
    if skip_host:
        host = {"ok": False, "supported": False, "skipped": True,
                "error": "host enforcement probe skipped",
                "controls": [], "gaps": [], "recommendations": []}
    elif host is None:
        try:
            from . import prevent
            host = prevent.posture()
        except Exception as exc:  # noqa: BLE001 - posture must never fail
            host = {"ok": False, "supported": False, "error": str(exc)[:200],
                    "controls": [], "gaps": [], "recommendations": []}
    treat_ready = False
    if isinstance(host, dict) and host.get("supported"):
        for item in host.get("controls") or []:
            if not isinstance(item, dict):
                continue
            controls.append({
                "control": f"host_{item.get('control')}",
                "state": item.get("state"),
                "detail": item.get("detail"),
            })
        host_gaps = [str(g) for g in (host.get("gaps") or []) if g]
        gaps.extend(host_gaps)
        recommendations.extend(
            str(r) for r in (host.get("recommendations") or []) if r)
        treat_ready = not host_gaps
    else:
        detail = str((host or {}).get("error") or "unavailable")
        skipped = bool((host or {}).get("skipped"))
        controls.append({
            "control": "host_enforcement",
            "state": "skipped" if skipped else "unknown",
            "detail": detail[:200],
        })
        if not skipped:
            gaps.append(f"host enforcement posture unavailable: "
                        f"{detail[:120]}")

    try:
        from .watch import _configured_canary_spns
        spns = _configured_canary_spns(root)
    except (OSError, ValueError):
        spns = []
    controls.append({
        "control": "canary_spns",
        "state": "configured" if spns else "none",
        "detail": f"{len(spns)} canary SPN(s)",
    })
    if not spns:
        gaps.append("no canary SPNs configured")
        recommendations.append(
            'add "canary": {"spns": ["MSSQLSvc/svc-sql.corp.local:1433"]} '
            "to config.json   # Kerberoasting honeytoken")

    layers = {
        "detect": bool(fresh and heartbeat.get("ok")),
        "deceive": bool(canaries > 0 and tokens > 0),
        "contain": bool(armed and not engaged and auto_findings),
        "treat": treat_ready,
    }
    score = round(100 * sum(1 for ready in layers.values() if ready) / 4)
    return {
        "ok": True,
        "at": _now(),
        "score": score,
        "layers": layers,
        "controls": controls,
        "gaps": gaps,
        "recommendations": recommendations,
    }
