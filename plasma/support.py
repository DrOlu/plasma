"""Supportability: Prometheus metrics, diagnostics bundles, preflight and SLOs.

All output is metadata or redacted state.  No raw event rows are included in
diagnostics bundles.
"""

from __future__ import annotations

import json
import platform
import time
import zipfile
from pathlib import Path

from . import __version__, agentstate

MAX_DIAG_FILES = 20
MAX_DIAG_BYTES = 2 * 1024 * 1024


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _safe(fn, default=None):
    try:
        return fn()
    except Exception:  # noqa: BLE001
        return default


def metrics(root) -> dict:
    from . import compliance_ext, fleetjobs, health, inbox, ledger, watch
    verdict = _safe(lambda: health.verdict(root), {}) or {}
    store = agentstate.base(root) / "data" / "events.jsonl"
    size = store.stat().st_size if store.exists() else 0
    inbox_stats = _safe(lambda: inbox.stats(root), {}) or {}
    led = _safe(lambda: ledger.verify(root), {}) or {}
    heart = _safe(lambda: watch.verify_heartbeat(root), {}) or {}
    jobs = _safe(lambda: fleetjobs.stats(root), {}) or {}
    ctrl = _safe(lambda: compliance_ext.controls(root), {}) or {}
    status = str(verdict.get("status") or "unknown")
    lines = [
        "# HELP plasma_info Plasma build information",
        "# TYPE plasma_info gauge",
        f'plasma_info{{version="{__version__}",platform="{platform.system()}"}} 1',
        "# HELP plasma_health_status 0=down 1=degraded 2=ok",
        "# TYPE plasma_health_status gauge",
        f"plasma_health_status {2 if status == 'ok' else 1 if status == 'degraded' else 0}",
        "# HELP plasma_event_store_bytes Local bounded event store size",
        "# TYPE plasma_event_store_bytes gauge",
        f"plasma_event_store_bytes {size}",
        "# HELP plasma_inbox_total Findings in durable inbox",
        "# TYPE plasma_inbox_total gauge",
        f"plasma_inbox_total {int(inbox_stats.get('total') or inbox_stats.get('count') or 0)}",
        "# HELP plasma_ledger_ok 1 if hash chain verifies",
        "# TYPE plasma_ledger_ok gauge",
        f"plasma_ledger_ok {1 if led.get('ok') else 0}",
        "# HELP plasma_heartbeat_age_minutes Age of last watch heartbeat",
        "# TYPE plasma_heartbeat_age_minutes gauge",
        f"plasma_heartbeat_age_minutes {float(heart.get('age_minutes') or -1):.1f}",
        "# HELP plasma_jobs_total Durable fleet jobs by status",
        "# TYPE plasma_jobs_total gauge",
    ]
    for name, count in (jobs.get("by_status") or {}).items():
        lines.append(f'plasma_jobs_total{{status="{name}"}} {int(count)}')
    lines += [
        "# HELP plasma_controls_total Continuous compliance controls by status",
        "# TYPE plasma_controls_total gauge",
    ]
    for name, count in (ctrl.get("summary") or {}).items():
        lines.append(f'plasma_controls_total{{status="{name}"}} {int(count)}')
    lines.append(f"plasma_compliance_controls_ok {1 if ctrl.get('ok') else 0}")
    return {"ok": True, "format": "text/plain; version=0.0.4",
            "metrics": "\n".join(lines) + "\n"}


def slo(root, max_age_minutes: float = 60.0) -> dict:
    from . import health, watch
    verdict = _safe(lambda: health.verdict(root), {}) or {}
    heart = _safe(lambda: watch.verify_heartbeat(
        root, max_age_minutes=max_age_minutes), {}) or {}
    verdict_ok = str(verdict.get("status")) in ("ok", "degraded")
    return {"ok": bool(verdict_ok and heart.get("ok")),
            "health": verdict.get("status"),
            "heartbeat_age_minutes": heart.get("age_minutes"),
            "heartbeat_max_age_minutes": max_age_minutes,
            "heartbeat_ok": bool(heart.get("ok")),
            "objectives": {"availability": "watch completes each interval",
                           "freshness": f"heartbeat <= {max_age_minutes} min",
                           "integrity": "ledger and heartbeat hash chains verify"}}


def diagnostics(root, out=None) -> dict:
    import tempfile
    base = agentstate.base(root)
    files = [
        "config.json", "notify.json", "rbac.json", "policy-bundle.json",
        "policies/active.json", "zeroday-state.json", "selfprotect-state.json",
        "watch-heartbeat.json", "edgepush-state.json", "k8s-policy.json",
        "state-machines.json",
    ]
    summary = {
        "generated_at": _now(), "version": __version__,
        "platform": platform.platform(), "python": platform.python_version(),
        "root": str(base),
    }
    from . import health, ledger, posture, selfprotect, stateaudit
    summary["health"] = _safe(lambda: health.verdict(root))
    summary["posture"] = _safe(lambda: posture.assess(root, skip_host=True))
    summary["ledger"] = _safe(lambda: ledger.verify(root))
    summary["selfprotect"] = _safe(
        lambda: selfprotect.status(root, include_binary=False))
    summary["state_audit"] = _safe(lambda: stateaudit.audit(root))
    def scrub(value):
        sensitive = ("token", "secret", "password", "api_key", "private_key",
                     "routing_key", "credential")
        if isinstance(value, dict):
            return {key: ("[REDACTED]" if any(word in str(key).lower()
                                              for word in sensitive)
                          else scrub(item)) for key, item in value.items()}
        if isinstance(value, list):
            return [scrub(item) for item in value]
        return value

    included = []
    if out is None:
        out = Path(tempfile.gettempdir()) / (
            f"plasma-diagnostics-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.zip")
    target = Path(out)
    target.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("summary.json", json.dumps(
            summary, indent=2, sort_keys=True, default=str))
        total = 0
        for relative in files[:MAX_DIAG_FILES]:
            path = base / relative
            if not path.exists() or not path.is_file():
                continue
            if path.stat().st_size > MAX_DIAG_BYTES:
                continue
            raw = path.read_bytes()
            if len(raw) > MAX_DIAG_BYTES:
                continue
            if relative.endswith((".json", ".jsonl")):
                try:
                    if relative.endswith(".jsonl"):
                        rows = [scrub(json.loads(line)) for line in
                                raw.decode("utf-8", "replace").splitlines()
                                if line.strip()]
                        data = ("\n".join(json.dumps(row, sort_keys=True)
                                           for row in rows) + "\n").encode()
                    else:
                        data = json.dumps(scrub(json.loads(
                            raw.decode("utf-8", "replace"))),
                            sort_keys=True, indent=1).encode()
                except (json.JSONDecodeError, UnicodeDecodeError):
                    data = b"[unreadable redaction skipped]\n"
            else:
                data = raw
            if total + len(data) > MAX_DIAG_BYTES:
                continue
            total += len(data)
            archive.writestr(f"state/{relative}", data)
            included.append(relative)
    return {"ok": True, "bundle": str(target),
            "files": included, "bytes": target.stat().st_size,
            "contains_raw_events": False}


def preflight(root) -> dict:
    import shutil as _shutil
    base = agentstate.base(root)
    checks = []

    def add(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": str(detail)[:200]})

    add("state_root_exists", base.exists(), base)
    if base.exists():
        probe = base / ".preflight-write-probe"
        try:
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            writable = True
        except OSError:
            writable = False
        add("state_root_writable", writable, base)
        free = _shutil.disk_usage(str(base)).free
        add("disk_free_100mb", free >= 100 * 1024 * 1024, f"{free} bytes free")
    cfg = agentstate.read_json(base / "config.json", None)
    add("config_json", isinstance(cfg, dict), "config.json parses")
    try:
        from . import health
        verdict = health.verdict(root)
        add("health", verdict.get("status") in ("ok", "degraded"),
            verdict.get("status"))
    except Exception as exc:  # noqa: BLE001
        add("health", False, str(exc))
    try:
        from . import policycode
        drift = policycode.drift(root)
        if drift.get("error"):
            add("policy_signature", True, "no policy configured")
        else:
            add("policy_signature", drift.get("signature_valid"),
                drift.get("bundle_sha256"))
    except Exception as exc:  # noqa: BLE001
        add("policy_signature", False, str(exc))
    try:
        from . import rbac
        stat = rbac.status(root)
        add("rbac", stat.get("initialized"), f"{stat.get('users')} users")
    except Exception as exc:  # noqa: BLE001
        add("rbac", False, str(exc))
    return {"ok": all(item["ok"] for item in checks), "checks": checks,
            "generated_at": _now()}
