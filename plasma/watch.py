"""Plasma watch: periodic self-check sweep with notifications.

Not a standing collector — a sweep the operator (or Task Scheduler) runs
on demand or on a cadence:  health verdict + drift score + canary +
new-WHIDS-alert count, delivered through notify channels when something
crosses a threshold. `--once` for cron, `--loop N` for long-running.
"""

from __future__ import annotations

import hashlib
import json
import re
import socket
import time
from pathlib import Path

from . import agentstate, health, notify, observatory

# WHIDS alert directory. A module constant so tests and alternate installs
# can point the sweep at the real location without patching Path.
ALERTS_DIR = Path(r"C:\Program Files\Whids\Logs\Alerts")
ALERT_OFFSETS_FILE = "watch-alert-offsets.json"
CANARY_ACCOUNT_STATE = "watch-canary-accounts-state.json"
SWARM_STATE_FILE = "watch-swarm-state.json"
SWARM_WINDOW_FILE = "watch-swarm-window.json"
SWARM_RETENTION_SECONDS = 1800
SWARM_WINDOW_MAX_ROWS = 5000
CANARY_SPN_STATE = "watch-canary-spns-state.json"
MAX_SWARM_STATE = 400
MAX_SWEEP_FINDINGS = 60
HEARTBEAT_FILE = "watch-heartbeat.json"
HEARTBEAT_MAX_AGE_MINUTES = 30
HIGH_CRITICALITY = 8.0
_ACCOUNT_RE = re.compile(
    r"^(?:[A-Za-z0-9][A-Za-z0-9._-]{0,63}\\)?"
    r"[A-Za-z0-9][A-Za-z0-9._@$-]{0,63}$")


def _events_path(root) -> Path:
    """Use the configured store, then the conventional root/data path."""
    cfg = agentstate.read_json(Path(root) / "config.json", {}) or {}
    configured = cfg.get("events_path") if isinstance(cfg, dict) else None
    return Path(configured) if configured else Path(root) / "data" / "events.jsonl"


def _configured_canary_accounts(root) -> list[str]:
    cfg = agentstate.read_json(Path(root) / "config.json", {}) or {}
    if not isinstance(cfg, dict):
        return []
    block = cfg.get("canary") if isinstance(cfg.get("canary"), dict) else {}
    values = block.get("accounts")
    if values is None:
        values = cfg.get("canary_accounts")
    if not isinstance(values, (list, tuple)):
        return []
    out = []
    for value in values:
        text = str(value).strip()
        if _ACCOUNT_RE.match(text) and text not in out:
            out.append(text)
    return out[:20]


def _canary_account_findings(root, accounts) -> list[dict]:
    """Query the Security channel for configured canary accounts.

    The query is bounded (observatory caps it at 500 rows / 7 days) and the
    result is deduplicated by event identity, so a five-minute watch loop
    does not re-alert the same logon forever.
    """
    accounts = [str(a) for a in (accounts or []) if _ACCOUNT_RE.match(str(a))]
    if not accounts:
        return []
    answer = observatory.run_question("canary", canaries=accounts)
    if not isinstance(answer, dict):
        return [{"type": "canary_account_scan_error", "score": 5,
                 "detail": "canary account collector returned no answer"}]
    if answer.get("error"):
        return [{"type": "canary_account_scan_error", "score": 5,
                 "detail": str(answer["error"])[:200]}]
    state_path = Path(root) / CANARY_ACCOUNT_STATE
    state = agentstate.read_json(state_path, {}) or {}
    seen_list = [str(item) for item in (state.get("seen") or [])] \
        if isinstance(state, dict) and isinstance(state.get("seen"), list) else []
    seen = set(seen_list)
    new_seen = set(seen)
    new_seen_order = list(seen_list)
    findings = []
    for hit in answer.get("hits") or []:
        if not isinstance(hit, dict):
            continue
        key = hashlib.sha256(json.dumps({
            "when": hit.get("when"), "id": hit.get("id"),
            "user": hit.get("user"), "source_ip": hit.get("source_ip"),
            "logon_type": hit.get("logon_type"),
        }, sort_keys=True).encode()).hexdigest()[:32]
        if key in new_seen:
            continue
        event_id = hit.get("id")
        source_ip = hit.get("source_ip")
        user = hit.get("user") or accounts[0]
        detail = (f"canary account '{user}' logon event {event_id}"
                  + (f" from {source_ip}" if source_ip not in (None, "", "-")
                     else ""))
        findings.append({
            "type": "canary_account_tripped", "score": 10,
            "detail": detail[:200], "user": user,
            "event_id": event_id,
            "dest_ip": None if source_ip in (None, "", "-") else source_ip,
            "ts": hit.get("when"),
        })
        new_seen.add(key)
        new_seen_order.append(key)
    agentstate.write_json(state_path, {"seen": new_seen_order[-2000:]})
    return findings


def _canary_token_findings(root) -> tuple[list[dict], list[str]]:
    """Collect DNS/HTTP token hits; return findings plus non-fatal info."""
    from . import canary_tokens

    findings: list[dict] = []
    info: list[str] = []
    store = _events_path(root)
    dns = canary_tokens.collect_dns_hits(root, store)
    for hit in dns.get("hits") or []:
        event = hit.get("event") or {}
        findings.append({
            "type": "canary_dns_tripped", "score": 8,
            "detail": str(event.get("description") or "canary DNS token hit")[:200],
            "pid": event.get("pid"), "process": event.get("process"),
            "user": event.get("user"), "dest_ip": event.get("dest_ip"),
            "dns_query": event.get("dns_query"),
            "alert_id": event.get("alert_id"), "ts": event.get("ts"),
        })
    if dns.get("error"):
        findings.append({"type": "canary_token_scan_error", "score": 5,
                         "detail": str(dns["error"])[:200]})
    elif dns.get("sysmon_error"):
        info.append("canary DNS: " + str(dns["sysmon_error"])[:160])

    http = canary_tokens.collect_http_hits(root, store)
    for hit in http.get("hits") or []:
        event = hit.get("event") or {}
        findings.append({
            "type": "canary_http_tripped", "score": 8,
            "detail": str(event.get("description") or "canary HTTP token hit")[:200],
            "dest_ip": event.get("dest_ip"),
            "alert_id": event.get("alert_id"), "ts": event.get("ts"),
        })
    if http.get("error"):
        findings.append({"type": "canary_token_scan_error", "score": 5,
                         "detail": str(http["error"])[:200]})
    return findings, info


def sweep(root, since_alerts: int = 25, drift_question: str = "attest",
          canary_accounts=None) -> dict:
    root = Path(root)
    findings = []
    info = []

    # 1. health verdict
    hv = health.verdict(root)
    if hv["status"] != "ok":
        findings.append({"type": "health", "score": (10 if hv["status"] == "down" else 6),
                         "detail": f"health {hv['status']}: {', '.join(hv['failed'])}"})

    # 2. drift on a live observatory answer (attest = witness blindness + sensors)
    from . import drift
    try:
        answer = observatory.run_question(drift_question)
        result = drift.score(root, drift_question, answer)
        drift_rows = result.get("drift", [])
        for d in drift_rows:
            findings.append({"type": f"drift_{d['type']}", "score": d.get("score", 5),
                             "detail": str(d.get("detail"))[:200]})
        if not drift_rows and "no baseline" in str(result.get("error", "")):
            info.append(f"no {drift_question} baseline yet — run: "
                        f"plasma drift record --question {drift_question}")
    except Exception as exc:  # noqa: BLE001 — collector failures are data
        findings.append({"type": "sweep_error", "score": 5,
                         "detail": str(exc)[:160]})

    # 3. NEW WHIDS alert rows sitting on disk since the last sweep
    #    (whids.pull never truncates rotated files, so comparing against the
    #    absolute row count would re-fire forever; only growth is a finding)
    alerts_dir = Path(ALERTS_DIR)
    alert_rows = 0
    if alerts_dir.is_dir():
        for f in alerts_dir.rglob("*"):
            if (f.is_file() and f.suffix != ".gz"
                    and ".old-" not in str(f)):
                alert_rows += sum(1 for ln in f.read_text(errors="replace").splitlines()
                                  if ln.strip().startswith("{"))
    alert_state_path = root / "watch-alerts-state.json"
    seen_alert_rows = 0
    if alert_state_path.exists():
        try:
            loaded_alert_state = json.loads(
                alert_state_path.read_text(encoding="utf-8-sig"))
            if isinstance(loaded_alert_state, dict):
                seen_alert_rows = int(
                    loaded_alert_state.get("seen_alert_rows") or 0)
        except (OSError, ValueError, TypeError):
            seen_alert_rows = 0
    new_alert_rows = max(0, alert_rows - seen_alert_rows)
    if new_alert_rows > since_alerts:
        findings.append({"type": "unpulled_whids_alerts", "score": 6,
                         "detail": f"{new_alert_rows} new alert rows since last sweep "
                                   f"— run: plasma whids pull"})
    try:
        alert_state_path.write_text(
            json.dumps({"seen_alert_rows": alert_rows}) + "\n", encoding="utf-8")
    except OSError:
        pass

    # 3b. Surface genuinely high-criticality WHIDS alerts immediately.
    # Counting rows is not enough: a single criticality-9 gene alert would
    # sit unseen until 25 more rows arrived. Read only bytes appended since
    # the last sweep (per-file offsets, reset on truncation/rotation).
    try:
        findings.extend(_new_high_alerts(root, alerts_dir))
    except Exception as exc:  # noqa: BLE001 — collector failures are data
        findings.append({"type": "alert_scan_error", "score": 5,
                         "detail": str(exc)[:160]})

    # 4. chain stories over the events tail (deterministic sequences —
    #    "this happened, then this": phish spawn, brute-force-success, ...)
    tail_rows = None
    chain_store = None
    try:
        from . import chain as chain_mod
        from .query import _load_rows
        store = root / "data" / "events.jsonl"
        if not store.exists():
            store = _events_path(root)
        if store.exists():
            chain_store = store
            # One full tail read per sweep: chain, swarm and edge all share
            # these rows (swarm/edge also keep an incremental window state).
            tail_rows = _load_rows(store, max_rows=chain_mod.DEFAULT_MAX_ROWS)
            cres = {"findings": chain_mod.scan(tail_rows)}
            # Chain findings are stateless over the event tail: without a
            # last-fired signature, watch re-reports the same story every
            # sweep until it ages out. Track one signature per chain type
            # (bounded by the chain count) next to the alert state.
            chain_state_path = root / "watch-chain-state.json"
            seen_sigs: dict = {}
            try:
                loaded = json.loads(chain_state_path.read_text(
                    encoding="utf-8-sig"))
                if isinstance(loaded, dict):
                    seen_sigs = loaded
            except (OSError, json.JSONDecodeError, ValueError):
                seen_sigs = {}
            # Keyed by chain type -> bounded list of recent signatures, so
            # two concurrent stories of the same type each alert once
            # instead of overwriting one slot and re-alerting forever.
            new_sigs: dict = {}
            for key, value in (seen_sigs or {}).items():
                if isinstance(value, list):
                    new_sigs[str(key)] = [str(v) for v in value][-20:]
                elif value:
                    new_sigs[str(key)] = [str(value)]
            for f in cres.get("findings", []):
                first = (f.get("events") or [{}])[0]
                sig = (f"{f.get('type')}:{first.get('ts')}:"
                       f"{','.join(f.get('users') or [])}")
                ftype = str(f.get("type"))
                bucket = new_sigs.setdefault(ftype, [])
                if sig in bucket:
                    continue
                bucket.append(sig)
                new_sigs[ftype] = bucket[-20:]
                findings.append({"type": f["type"], "score": f["score"],
                                 "detail": str(f["detail"])[:200],
                                 "users": f.get("users"),
                                 "events": f.get("events")})
            if new_sigs != seen_sigs:
                try:
                    chain_state_path.write_text(
                        json.dumps(new_sigs, sort_keys=True) + "\n",
                        encoding="utf-8")
                except OSError:
                    pass
    except Exception as exc:  # noqa: BLE001 — collector failures are data
        findings.append({"type": "chain_scan_error", "score": 5,
                         "detail": str(exc)[:160]})

    # 4b. swarm-shaped host behaviour (churn, fanout, scan, branching,
    #     local spray) and edge probing (enumeration, login, exploit).
    #     Incremental: only new store bytes are parsed each sweep, into a
    #     bounded rolling window seeded from the single tail read above.
    try:
        seed = None
        if tail_rows is not None and chain_store is not None and \
                Path(chain_store).resolve() == Path(_events_path(root)).resolve():
            seed = tail_rows
        findings.extend(_swarm_findings(root, seed_rows=seed))
    except Exception as exc:  # noqa: BLE001 — collector failures are data
        findings.append({"type": "swarm_scan_error", "score": 5,
                         "detail": str(exc)[:160]})

    # 4c. lake-less zero-day evidence ladder and honey bait.  Runs only
    # after the operator has learned a bounded causal baseline.
    try:
        findings.extend(_zeroday_findings(root, seed_rows=tail_rows))
    except Exception as exc:  # noqa: BLE001 — collector failures are data
        findings.append({"type": "zeroday_scan_error", "score": 5,
                         "detail": str(exc)[:160]})

    # 5. canary files — decoys whose only purpose is to be touched.
    #    A missing or modified canary is impact detection (T1486), score 10.
    try:
        from . import canary as canary_mod
        can = canary_mod.verify(root)
        for t in can.get("tripped", []):
            findings.append({
                "type": "canary_tripped", "score": 10,
                "detail": f"canary {t['reason']}: {t['path']}"[:200],
                "path": t.get("path"), "reason": t.get("reason")})
    except Exception as exc:  # noqa: BLE001 — collector failures are data
        findings.append({"type": "canary_scan_error", "score": 5,
                         "detail": str(exc)[:160]})

    # 5b. native canary tokens — DNS tripwires and local HTTP callbacks.
    try:
        token_findings, token_info = _canary_token_findings(root)
        findings.extend(token_findings)
        info.extend(token_info)
    except Exception as exc:  # noqa: BLE001 — collector failures are data
        findings.append({"type": "canary_token_scan_error", "score": 5,
                         "detail": str(exc)[:160]})

    # 5c. canary accounts — configured in config.json under canary.accounts.
    try:
        accounts = (canary_accounts if canary_accounts is not None
                    else _configured_canary_accounts(root))
        findings.extend(_canary_account_findings(root, accounts))
    except Exception as exc:  # noqa: BLE001 — collector failures are data
        findings.append({"type": "canary_account_scan_error", "score": 5,
                         "detail": str(exc)[:160]})

    # 5d. canary SPN honeytoken — a Kerberos service ticket (4769) for a
    #     configured canary SPN is a near-certain Kerberoasting harness.
    try:
        spns = _configured_canary_spns(root)
        if spns:
            findings.extend(_canary_spn_findings(root, spns, tail_rows))
    except Exception as exc:  # noqa: BLE001 — collector failures are data
        findings.append({"type": "canary_spn_scan_error", "score": 5,
                         "detail": str(exc)[:160]})

    # 6. critical-file integrity — configurable FIM baseline.
    try:
        from . import fim as fim_mod
        fres = fim_mod.verify(root)
        for f in fres.get("findings", []):
            findings.append({
                "type": f["type"], "score": f["score"],
                "detail": f"{f['path']}: {f['detail']}"[:200],
                "path": f.get("path")})
    except Exception as exc:  # noqa: BLE001 — collector failures are data
        findings.append({"type": "fim_scan_error", "score": 5,
                         "detail": str(exc)[:160]})

    findings = _cap_findings(findings)
    top = max((f["score"] for f in findings), default=0)
    # Findings also land in the durable inbox so an agent loop can pull
    # them with a cursor instead of re-scanning the store.
    try:
        from . import inbox as inbox_mod
        inbox_mod.ingest(root, findings, source="watch")
    except OSError:
        pass
    result = {"info": info, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "health": hv["status"], "findings": findings, "top_score": top,
              "verdict": ("clean" if top == 0 else
                          "investigate" if top < 8 else "act now")}
    try:
        write_heartbeat(root, result)
    except OSError:
        pass
    return result


def _cap_findings(findings: list[dict]) -> list[dict]:
    """Bound one sweep's findings under flood: priority items are kept first."""
    if len(findings) <= MAX_SWEEP_FINDINGS:
        return findings
    from .inbox import is_priority
    ordered = sorted(findings, key=lambda item: (
        -(item.get("score") or 0), str(item.get("type") or "")))
    priority = [item for item in ordered if is_priority(item)]
    rest = [item for item in ordered if not is_priority(item)]
    kept = priority[:MAX_SWEEP_FINDINGS]
    room = max(0, MAX_SWEEP_FINDINGS - len(kept))
    kept.extend(rest[:room])
    dropped = max(0, len(priority) - MAX_SWEEP_FINDINGS) + \
        max(0, len(rest) - room)
    if dropped:
        kept.append({"type": "sweep_truncated", "score": 4,
                     "detail": (f"{dropped} lower-score findings coalesced "
                                "by flood cap")})
    return kept


def _swarm_sig(finding: dict) -> str:
    parts = [
        finding.get("from"), finding.get("to"),
        finding.get("distinct_shapes"), finding.get("distinct_dests"),
        finding.get("distinct_ports"), finding.get("distinct_children"),
        finding.get("distinct_users"), finding.get("requests"),
        finding.get("failures"), finding.get("hits"),
        finding.get("rows"), finding.get("sources"),
    ]
    return "|".join(str(part) for part in parts if part is not None)


def _compact_event(row: dict) -> dict:
    """The fields swarm/edge detectors need, bounded (window state stays small)."""
    keep = ("ts", "host", "kind", "event_id", "process", "image", "parent",
            "user", "pid", "ppid", "dest_ip", "dest_port", "status", "src_ip",
            "path", "method", "user_agent", "suppressed", "registry_path",
            "file_path", "score", "dns_query")
    out = {key: row[key] for key in keep if key in row}
    if "cmdline" in row:
        out["cmdline"] = str(row.get("cmdline") or "")[:400]
    if "description" in row:
        out["description"] = str(row.get("description") or "")[:300]
    return out


def _incremental_rows(root, store, seed_rows=None) -> list[dict]:
    """Rolling swarm/edge window built from only the NEW bytes of the store.

    State lives in <root>/watch-swarm-window.json: byte offset, head hash
    and the compact rows inside SWARM_RETENTION_SECONDS. A truncated or
    rewritten store resets the window; a first sweep is seeded from the
    single tail read the sweep already made for chains.
    """
    from .profile import _row_time

    root = Path(root)
    store = Path(store)
    try:
        size = store.stat().st_size
    except OSError:
        return []
    state_path = root / SWARM_WINDOW_FILE
    try:
        state = json.loads(state_path.read_text(encoding="utf-8-sig"))
        if not isinstance(state, dict):
            state = {}
    except (OSError, json.JSONDecodeError, ValueError):
        state = {}
    offset_new = None
    head_new = ""
    changed = False
    rows: list[dict] = []
    valid = (state.get("store") == str(store)
             and isinstance(state.get("rows"), list)
             and isinstance(state.get("offset"), int))
    consumed = 0
    if valid:
        offset = int(state.get("offset") or 0)
        head_ok = bool(state.get("head")) and \
            state.get("head") == _head_token(store, min(offset, 512))
        if offset <= size and (head_ok or offset == 0):
            rows = [row for row in state["rows"] if isinstance(row, dict)]
            if size > offset:
                try:
                    with store.open("rb") as fh:
                        fh.seek(offset)
                        blob = fh.read(min(size - offset, 8 << 20))
                except OSError:
                    blob = b""
                cut = blob.rfind(b"\n")
                consumed = offset
                if cut >= 0:
                    consumed = offset + cut + 1
                    for line in blob[:cut + 1].decode(
                            "utf-8", "replace").splitlines():
                        line = line.strip()
                        if not line.startswith("{"):
                            continue
                        try:
                            obj = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(obj, dict):
                            rows.append(_compact_event(obj))
                offset_new = consumed
                head_new = _head_token(store, min(consumed, 512))
                changed = bool(consumed != offset)
            else:
                offset_new = offset
                head_new = state.get("head") or ""
        else:
            valid = False
    if not valid:
        if seed_rows is None:
            try:
                from .query import _load_rows
                seed_rows = _load_rows(store, max_rows=SWARM_WINDOW_MAX_ROWS)
            except Exception:  # noqa: BLE001 - fall back to empty seed
                seed_rows = []
        rows = [_compact_event(row) for row in (seed_rows or [])
                if isinstance(row, dict)]
        offset_new = size
        head_new = _head_token(store, min(size, 512))
        changed = True
    parsed = []
    for row in rows:
        stamp = _row_time(row)
        if stamp is not None:
            parsed.append((stamp, row))
    parsed.sort(key=lambda item: item[0])
    if parsed:
        newest = parsed[-1][0]
        cutoff = newest.timestamp() - SWARM_RETENTION_SECONDS
        kept = [row for stamp, row in parsed if stamp.timestamp() >= cutoff]
        kept = kept[-SWARM_WINDOW_MAX_ROWS:]
    else:
        kept = []
    if len(kept) != len(rows):
        changed = True
    if changed or offset_new is None:
        try:
            state_path.write_text(json.dumps({
                "schema": 1, "store": str(store),
                "offset": int(offset_new if offset_new is not None else size),
                "head": head_new or _head_token(store, min(size, 512)),
                "rows": kept,
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }, separators=(",", ":")) + "\n", encoding="utf-8")
        except OSError:
            pass
    return kept


def _swarm_findings(root, seed_rows=None) -> list[dict]:
    """Swarm-shaped host behaviour and edge probing over the window.

    Each finding is reported once per distinct peak window so a long burst
    does not re-alert every sweep; the dedupe table is bounded.
    """
    from . import edge as edge_mod
    from . import swarm as swarm_mod

    store = _events_path(root)
    if not Path(store).exists():
        return []
    rows = _incremental_rows(root, Path(store), seed_rows=seed_rows)
    http_rows = [row for row in rows
                 if str(row.get("kind") or "").lower() in ("http", "edge")]
    results = ({"findings": swarm_mod.scan_rows(rows)},
               {"findings": edge_mod.probe_findings(http_rows)})
    state_path = Path(root) / SWARM_STATE_FILE
    try:
        state = json.loads(state_path.read_text(encoding="utf-8-sig"))
        if not isinstance(state, dict):
            state = {}
    except (OSError, json.JSONDecodeError, ValueError):
        state = {}
    new_state = dict(state)
    out: list[dict] = []
    for result in results:
        for finding in result.get("findings") or []:
            key = f"{finding.get('type')}:{finding.get('key')}"
            sig = _swarm_sig(finding)
            if state.get(key) == sig:
                continue
            # Move refreshed keys to the end so bounded eviction drops the
            # least-recently-seen actor, not the oldest inserted one.
            new_state.pop(key, None)
            new_state[key] = sig
            entry = {
                "type": finding.get("type"), "score": finding.get("score"),
                "detail": str(finding.get("detail") or "")[:200],
                "key": finding.get("key"),
            }
            for field in ("host", "pid", "user", "process", "parent",
                          "src_ip", "source", "dest_ip", "dest_host",
                          "user_agent", "users", "window_minutes", "from", "to",
                          "subnet", "signature", "paths", "burst"):
                if finding.get(field) not in (None, "", []):
                    entry[field] = finding[field]
            out.append(entry)
    if new_state != state:
        if len(new_state) > MAX_SWARM_STATE:
            new_state = dict(list(new_state.items())[-MAX_SWARM_STATE:])
        try:
            state_path.write_text(json.dumps(new_state, sort_keys=True) + "\n",
                                  encoding="utf-8")
        except OSError:
            pass
    return out


def _zeroday_findings(root, seed_rows=None) -> list[dict]:
    """Evaluate the zero-day ladder when a causal baseline exists."""
    from . import honey, zeroday
    from .query import _load_rows

    sketch = zeroday.load_sketch(root)
    if sketch.total <= 0:
        return []
    store = _events_path(root)
    rows = seed_rows if seed_rows is not None else _load_rows(
        store, max_rows=zeroday.DEFAULT_MAX_ROWS)
    deception = honey.scan_rows(rows, root=root)
    ladder = zeroday.evidence_ladder(
        rows, sketch, deception_hits=deception, limit=25)
    state_path = Path(root) / "zeroday-watch-state.json"
    state = {}
    try:
        raw = json.loads(state_path.read_text(encoding="utf-8-sig"))
        if isinstance(raw, dict):
            state = raw
    except (OSError, json.JSONDecodeError, ValueError):
        pass
    out = []
    for item in ladder.get("findings") or []:
        sig = f"{item.get('score')}:{','.join(item.get('motifs') or [])}"
        if state.get(item.get("key")) == sig:
            continue
        state[item["key"]] = sig
        out.append({
            "type": "zeroday_chain",
            "score": item.get("score"),
            "key": item.get("key"),
            "pid": item.get("pid"),
            "process": item.get("image"),
            "detail": (f"zero-day candidate score {item.get('score')} for "
                       f"{item.get('image') or 'unknown'}: "
                       f"{', '.join(item.get('motifs') or []) or 'behavioural novelty'}")[:200],
        })
    if out:
        try:
            trimmed = dict(list(state.items())[-500:])
            state_path.write_text(json.dumps(trimmed, sort_keys=True) + "\n",
                                  encoding="utf-8")
        except OSError:
            pass
    return out


def _configured_canary_spns(root) -> list[str]:
    """Canary SPNs from config: canary.spns (list of service principal names)."""
    cfg = agentstate.read_json(Path(root) / "config.json", {}) or {}
    if not isinstance(cfg, dict):
        return []
    block = cfg.get("canary") if isinstance(cfg.get("canary"), dict) else {}
    values = block.get("spns")
    if values is None:
        values = cfg.get("canary_spns")
    if not isinstance(values, (list, tuple)):
        return []
    out: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if 3 <= len(text) <= 200 and text.lower() not in [
                item.lower() for item in out]:
            out.append(text)
    return out[:20]


def _canary_spn_findings(root, spns, rows=None) -> list[dict]:
    """Find 4769 service-ticket rows naming a configured canary SPN."""
    if rows is None:
        from .query import _load_rows
        rows = _load_rows(_events_path(root), max_rows=5000)
    lowered = [(spn, spn.lower()) for spn in spns]
    state_path = Path(root) / CANARY_SPN_STATE
    state = agentstate.read_json(state_path, {}) or {}
    seen_list = [str(item) for item in (state.get("seen") or [])] \
        if isinstance(state, dict) and isinstance(state.get("seen"), list) else []
    seen = set(seen_list)
    new_seen = set(seen)
    new_seen_order = list(seen_list)
    found: list[dict] = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        try:
            event_id = int(row.get("event_id") or 0)
        except (TypeError, ValueError):
            continue
        if event_id != 4769:
            continue
        haystack = (str(row.get("service") or "") + " " +
                    str(row.get("description") or "")).lower()
        for spn, needle in lowered:
            if needle not in haystack:
                continue
            key = hashlib.sha256(
                f"{row.get('ts')}|{spn}|{row.get('user')}".encode()
            ).hexdigest()[:32]
            if key in new_seen:
                break
            new_seen.add(key)
            new_seen_order.append(key)
            found.append({
                "type": "canary_spn_ticketed", "score": 10,
                "key": f"spn:{spn}", "service": spn,
                "user": row.get("user"),
                "dest_ip": row.get("dest_ip") or None,
                "ts": row.get("ts"),
                "detail": (f"canary SPN '{spn}' was ticketed (4769) for "
                           f"user {row.get('user') or 'unknown'} — "
                           "Kerberoasting harness"),
            })
            break
    if new_seen != seen:
        agentstate.write_json(state_path, {"seen": new_seen_order[-2000:]})
    return found


def write_heartbeat(root, result: dict | None = None) -> dict:
    """Write a hash-chained sweep heartbeat so a silent watcher is visible."""
    root = Path(root)
    path = root / HEARTBEAT_FILE
    previous = agentstate.read_json(path, {}) or {}
    if not isinstance(previous, dict):
        previous = {}
    prev_digest = str(previous.get("digest") or "")
    body = {
        "schema": 1,
        "seq": int(previous.get("seq") or 0) + 1,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": socket.gethostname(),
        "verdict": (result or {}).get("verdict"),
        "top_score": (result or {}).get("top_score"),
        "findings": len((result or {}).get("findings") or []),
        "prev": prev_digest,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    body["digest"] = hashlib.sha256(
        (prev_digest + "|" + canonical).encode("utf-8")).hexdigest()
    agentstate.write_json(path, body)
    return body


def verify_heartbeat(root, max_age_minutes: float = HEARTBEAT_MAX_AGE_MINUTES,
                     now: float | None = None) -> dict:
    """Check the sweep heartbeat is present, fresh and self-consistent."""
    path = Path(root) / HEARTBEAT_FILE
    if not path.exists():
        return {"ok": False, "exists": False, "fresh": False,
                "chain_ok": False, "age_minutes": None, "seq": None}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        data = None
    if not isinstance(data, dict):
        return {"ok": False, "exists": True, "fresh": False,
                "chain_ok": False, "age_minutes": None, "seq": None}
    stored = str(data.get("digest") or "")
    body = {key: value for key, value in data.items() if key != "digest"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    expected = hashlib.sha256(
        (str(data.get("prev") or "") + "|" + canonical).encode("utf-8")
    ).hexdigest()
    chain_ok = bool(stored) and stored == expected
    future = False
    try:
        stamp = time.strptime(str(data.get("ts") or ""),
                              "%Y-%m-%dT%H:%M:%SZ")
        import calendar
        epoch = calendar.timegm(stamp)
        now_epoch = time.time() if now is None else float(now)
        delta = now_epoch - epoch
        # A heartbeat timestamp far in the future (skewed/replayed clock)
        # must not look fresh forever.
        future = delta < -300
        age = max(0.0, delta / 60.0)
    except (ValueError, TypeError):
        age = None
    fresh = (age is not None and not future
             and age <= max(1.0, float(max_age_minutes)))
    return {"ok": bool(chain_ok and fresh), "exists": True,
            "fresh": fresh, "chain_ok": chain_ok, "future": future,
            "age_minutes": round(age, 1) if age is not None else None,
            "seq": data.get("seq"), "digest": stored[:16]}


def _head_token(path: Path, limit: int = 512) -> str:
    """Fingerprint of the first *limit* bytes, capped at 512.

    Hashing the whole current file would change on every append and look
    like a replaced file.  Hashing exactly the bytes already consumed keeps
    append-only growth stable while still detecting a rewrite.
    """
    limit = max(0, min(int(limit), 512))
    if not limit:
        return ""
    try:
        with path.open("rb") as fh:
            return hashlib.sha1(fh.read(limit), usedforsecurity=False).hexdigest()
    except OSError:
        return ""


def _new_high_alerts(root, alerts_dir: Path) -> list[dict]:
    """Parse alert bytes appended since the last sweep.

    Offsets advance only over complete lines. A rotated/truncated file is
    read from zero. Findings are capped so a burst cannot flood a sweep.
    """
    from . import agentstate, whids

    state_path = Path(root) / ALERT_OFFSETS_FILE
    state = agentstate.read_json(state_path, {}) or {}
    offsets = state.get("files") if isinstance(state, dict) else {}
    offsets = dict(offsets or {})
    out: list[dict] = []
    if not Path(alerts_dir).is_dir():
        return out

    for path in sorted(Path(alerts_dir).rglob("*")):
        if (not path.is_file() or path.suffix == ".gz"
                or ".old-" in str(path)):
            continue
        key = str(path)
        try:
            size = path.stat().st_size
        except OSError:
            continue
        previous = offsets.get(key) or {}
        if not previous:
            # First sight (fresh install or upgrade): start at the current
            # end. Re-alerting the entire alert history on the first sweep
            # would flood an operator; history is available via `whids pull`.
            offsets[key] = {"offset": size, "size": size,
                            "head": _head_token(path, min(size, 512))}
            continue
        start = int(previous.get("offset", 0) or 0)
        head = _head_token(path, min(start, 512))
        # A smaller file is truncated; a different prefix is a replaced
        # file. Either way, the old offset points into the wrong content.
        if size < start or (previous.get("head") and previous["head"] != head):
            start = 0
            head = ""
        if size == start:
            offsets[key] = {"offset": size, "size": size, "head": head}
            continue
        try:
            with path.open("rb") as fh:
                fh.seek(start)
                blob = fh.read(4 << 20)    # bounded per file per sweep
        except OSError:
            continue
        # Only consume complete lines; leave a partial tail for next sweep.
        cut = blob.rfind(b"\n")
        if cut < 0:
            offsets[key] = {"offset": start, "size": size, "head": head}
            continue
        consumed = start + cut + 1
        for line in blob[:cut + 1].splitlines():
            try:
                record = json.loads(line.decode("utf-8", "replace"))
                event = whids.normalize_alert(record)
            except (json.JSONDecodeError, UnicodeError, TypeError,
                    ValueError, KeyError):
                # One malformed alert must not abort the sweep or prevent
                # the offset from advancing. Otherwise the same line is
                # re-read forever and detection goes dark.
                continue
            if not event:
                continue
            try:
                criticality = float(event.get("score") or 0) * 10.0
            except (TypeError, ValueError):
                continue
            if criticality < HIGH_CRITICALITY:
                continue
            out.append({
                "type": "whids_high_criticality",
                "score": round(criticality),
                "detail": (f"{event.get('description') or 'WHIDS detection'}"
                           f" on {event.get('process') or 'unknown process'}"
                           f" ({event.get('technique') or 'no technique'})")[:200],
                # Structured entities so enforcement can act on the finding
                # instead of re-parsing its human-readable detail.
                "pid": event.get("pid"),
                "user": event.get("user"),
                "process": event.get("process"),
                "dest_ip": event.get("dest_ip"),
                "technique": event.get("technique"),
                "alert_id": event.get("alert_id"),
            })
        offsets[key] = {"offset": consumed, "size": size,
                        "head": _head_token(path, min(consumed, 512))}

    agentstate.write_json(state_path, {"files": offsets})
    # Collapse identical findings from a loop (same rule/process) so one
    # storm does not consume the whole ten-item budget.
    grouped: dict[tuple, dict] = {}
    for item in out:
        key = (item["type"], item["detail"])
        if key in grouped:
            grouped[key]["occurrences"] += 1
            grouped[key]["score"] = max(grouped[key]["score"], item["score"])
        else:
            grouped[key] = dict(item, occurrences=1)
    collapsed = list(grouped.values())
    for item in collapsed:
        if item["occurrences"] > 1:
            item["detail"] = f"{item['detail']} (x{item['occurrences']})"[:200]
    return collapsed[:10]


def watch_once(root, quiet_clean: bool = True, canary_accounts=None) -> dict:
    result = sweep(root, canary_accounts=canary_accounts)
    should_notify = (not quiet_clean) or result["top_score"] > 0
    delivered = None
    if should_notify:
        title = f"Plasma watch: {result['verdict']} ({result['top_score']}/10)"
        body = "\n".join(f"- [{f['score']}] {f['type']}: {f['detail']}"
                         for f in result["findings"]) or "clean"
        # throttle key = the loudest finding's type: at most one message per
        # finding-type per hour, even on a noisy day
        loudest = max(result["findings"], key=lambda f: f["score"], default=None)
        delivered = notify.notify_all(root, title, body,
                                      score=result["top_score"],
                                      throttle_key=loudest["type"] if loudest else None)
    result["notify"] = delivered
    state = Path(root) / "watch-state.json"
    state.write_text(json.dumps(result, indent=1, default=str) + "\n", encoding="utf-8")
    return result
