"""Regression tests for the 1.37.0 code-review / FP-FN fixes."""

import json
import os
import stat
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from plasma import (
    actuate,
    agent_tokens,
    autoupdate,
    blocklist,
    canary_tokens,
    edge,
    enforce,
    estate,
    inbox,
    jobs,
    lifecycle,
    stateaudit,
    statemachine,
    swarm,
    watch,
)


def _iso(delta_seconds=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=delta_seconds)
            ).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# auth status: 4776/4768 are emitted for both successes and failures
# ---------------------------------------------------------------------------

def _auth(ts_offset, event_id, user, desc, source="203.0.113.50", **kw):
    row = {"ts": _iso(ts_offset), "host": "WS1", "kind": "auth",
           "event_id": event_id, "user": f"CORP\\{user}",
           "dest_ip": source, "description": desc}
    row.update(kw)
    return row


def test_4776_successes_do_not_fire_spray_detectors(tmp_path):
    rows = []
    for index in range(12):
        rows.append(_auth(-(300 - index * 5), 4776, f"user{index % 6}",
                          "NTLM credential validation success "
                          "workstation=WS2 package=NTLM status=0x0",
                          severity="info", status="0x0"))
    findings = swarm.scan_rows(rows)
    assert "swarm_spray_local" not in {f["type"] for f in findings}
    events = tmp_path / "events.jsonl"
    events.write_text("".join(json.dumps(r) + "\n" for r in rows))
    ledger = estate.build(events, host="WS1", window_minutes=60)
    assert ledger["failures"]["count"] == 0
    assert ledger["failure_decay"]["sources"] == {}
    assert "estate_spray_swarm" not in {
        f["type"] for f in swarm.estate_findings(ledger)}
    assert "estate_spray_swarm_slow" not in {
        f["type"] for f in swarm.estate_findings(ledger)}


def test_4776_failures_still_count(tmp_path):
    rows = []
    for index in range(9):
        desc = ("NTLM credential validation FAILED workstation=WS2 "
                "package=NTLM status=0xC000006A")
        rows.append(_auth(-(300 - index * 5), 4776, f"user{index % 7}",
                          desc, severity="medium", status="0xC000006A"))
    findings = swarm.scan_rows(rows)
    assert "swarm_spray_local" in {f["type"] for f in findings}
    events = tmp_path / "events.jsonl"
    events.write_text("".join(json.dumps(r) + "\n" for r in rows))
    ledger = estate.build(events, host="WS1", window_minutes=60)
    assert ledger["failures"]["count"] == 9


def test_failed_4768_is_not_a_spray_success(tmp_path):
    rows = [
        {"ts": _iso(-400 + i * 10), "host": "WS1", "kind": "auth",
         "event_id": 4625, "user": "CORP\\alice", "dest_ip": "203.0.113.50"}
        for i in range(5)
    ]
    rows.append({"ts": _iso(-100), "host": "WS1", "kind": "auth",
                 "event_id": 4768, "user": "CORP\\bob",
                 "dest_ip": "203.0.113.50", "status": "0x18",
                 "description": "Kerberos TGT FAILED from=203.0.113.50 "
                                "status=0x18"})
    events = tmp_path / "events.jsonl"
    events.write_text("".join(json.dumps(r) + "\n" for r in rows))
    ledger = estate.build(events, host="WS1", window_minutes=60)
    assert ledger["successes"]["count"] == 0
    assert ledger["failures"]["by_source"]["203.0.113.50"]["count"] == 6
    assert "estate_spray_success" not in {
        f["type"] for f in swarm.estate_findings(ledger)}


def test_failed_4768_identity_event_is_medium():
    from plasma import identity
    row = {"event_id": 4768, "user": "olu@CORP.LOCAL", "domain": None,
           "source_ip": "172.31.20.10", "status": "0x18",
           "workstation": "WS2", "ts": _iso(-10)}
    event = identity.normalize_logon(row, host="WS1")
    assert event["severity"] == "medium"
    assert "FAILED" in event["description"]


def test_estate_spray_success_requires_success_after_failures(tmp_path):
    events = tmp_path / "events.jsonl"
    rows = [
        {"ts": _iso(-600), "host": "WS1", "kind": "auth", "event_id": 4624,
         "user": "CORP\\alice", "dest_ip": "203.0.113.50"},
        *[{"ts": _iso(-400 + i * 5), "host": "WS1", "kind": "auth",
           "event_id": 4625, "user": "CORP\\alice",
           "dest_ip": "203.0.113.50"} for i in range(5)],
    ]
    events.write_text("".join(json.dumps(r) + "\n" for r in rows))
    ledger = estate.build(events, host="WS1", window_minutes=60)
    source = ledger["successes"]["by_source"]["203.0.113.50"]
    assert source["count"] == 1
    fail = ledger["failures"]["by_source"]["203.0.113.50"]
    assert fail["first"] and fail["last"]
    # A synthetic ledger where success.last < failure.first is not a spray success.
    fake = {
        "failures": {"by_source": {"203.0.113.50": {
            "count": 5, "first": _iso(-100), "last": _iso(-50),
            "users": ["alice"]}}},
        "successes": {"by_source": {"203.0.113.50": {
            "count": 1, "first": _iso(-600), "last": _iso(-500),
            "users": ["alice"], "hosts": ["WS1"]}}},
    }
    assert "estate_spray_success" not in {
        f["type"] for f in swarm.estate_findings(fake)}
    ordered = {
        "failures": {"by_source": {"203.0.113.50": {
            "count": 5, "first": _iso(-600), "last": _iso(-400),
            "users": ["alice"]}}},
        "successes": {"by_source": {"203.0.113.50": {
            "count": 1, "first": _iso(-100), "last": _iso(-100),
            "users": ["alice"], "hosts": ["WS1"]}}},
    }
    assert "estate_spray_success" in {
        f["type"] for f in swarm.estate_findings(ordered)}


def test_estate_merge_preserves_failure_time_bounds(tmp_path):
    def ledger(host, ts, count):
        body = {"schema": estate.SCHEMA, "kind": "host-edge-ledger",
                "host": host, "role": "member", "generated_at": ts,
                "window": {"minutes": 60}, "n": 5, "users": {},
                "processes": {}, "hashes": {}, "truncated": {},
                "coverage": {},
                "activity": {"bucket_minutes": 5, "rows": {},
                             "identity_failures": {}},
                "failures": {"count": count, "by_user": {},
                             "by_source": {"203.0.113.50": {
                                 "count": count, "first": ts, "last": ts,
                                 "users": {"alice": count}}}},
                "edge": {"requests": 0, "errors": 0, "sources": {}}}
        return estate.sign_ledger(body)
    early = ledger("WS1", "2026-12-30T10:00:00Z", 2)
    late = ledger("WS2", "2026-12-30T10:05:00+00:00", 3)
    merged = estate.merge([early, late])
    source = merged["failures"]["by_source"]["203.0.113.50"]
    assert source["count"] == 5
    assert source["first"] == "2026-12-30T10:00:00Z"
    assert source["last"] == "2026-12-30T10:05:00+00:00"


def test_estate_merge_newest_ledger_compares_timestamps(tmp_path):
    # Mixed spellings: "Z" vs "+00:00"; 10:05+00:00 is newer than 10:00Z.
    def ledger(ts, name):
        body = {"schema": estate.SCHEMA, "kind": "host-edge-ledger",
                "host": "WS1", "role": "member", "generated_at": ts,
                "window": {"minutes": 60}, "n": 1,
                "users": {name: {"total": 1, "hosts": {"WS1": {
                    "count": 1, "first": ts, "last": ts}}}},
                "processes": {}, "hashes": {}, "truncated": {},
                "coverage": {}, "failures": {"count": 0, "by_user": {},
                                             "by_source": {}},
                "edge": {"requests": 0, "errors": 0, "sources": {}}}
        return estate.sign_ledger(body)
    # 12:00+02:00 is 10:00Z (older) yet sorts lexically AFTER 10:05Z.
    older = ledger("2026-12-30T12:00:00+02:00", "older")
    newer = ledger("2026-12-30T10:05:00Z", "newer")
    older_text = "2026-12-30T12:00:00+02:00"
    newer_text = "2026-12-30T10:05:00Z"
    assert older_text > newer_text
    merged = estate.merge([older, newer])
    assert merged["window_minutes"] == 60
    assert "newer" in merged["users"] and "older" not in merged["users"]


# ---------------------------------------------------------------------------
# edge XFF direction, Forwarded header, IPv6-mapped addresses
# ---------------------------------------------------------------------------

def test_xff_spoofed_leftmost_is_ignored():
    row = {"peer_ip": "10.0.0.5", "src_ip": "10.0.0.5",
           "xff": ["203.0.113.99", "198.51.100.7"]}
    trusted = ["10.0.0.0/8"]
    assert edge.effective_source(row, trusted) == "198.51.100.7"


def test_forwarded_header_parsed_and_cleaned():
    row = edge.parse_line(json.dumps({
        "ts": "2026-12-30T10:00:00Z", "remote_addr": "10.0.0.5",
        "path": "/api/login", "status": 401, "method": "POST",
        "forwarded": 'for=203.0.113.5;proto=https, '
                     'for="198.51.100.7:4711";proto=https'}),
        host="edge1")
    assert row["xff"] == ["203.0.113.5", "198.51.100.7"]
    assert edge.effective_source(row, ["10.0.0.0/8"]) == "198.51.100.7"


def test_xff_non_ip_garbage_is_ignored():
    row = {"peer_ip": "10.0.0.5", "src_ip": "10.0.0.5",
           "xff": ["unknown", "_hidden", "203.0.113.5"]}
    assert edge.effective_source(row, ["10.0.0.0/8"]) == "203.0.113.5"
    row2 = {"peer_ip": "10.0.0.5", "src_ip": "10.0.0.5", "xff": ["unknown"]}
    assert edge.effective_source(row2, ["10.0.0.0/8"]) == "10.0.0.5"


def test_ipv4_mapped_addresses_normalized_for_trust_and_subnet():
    row = edge.parse_line(json.dumps({
        "ts": "2026-12-30T10:00:00Z", "remote_addr": "::ffff:10.0.0.5",
        "path": "/x", "status": 404, "method": "GET",
        "x_forwarded_for": "::ffff:198.51.100.7"}), host="edge1")
    assert row["src_ip"] == "10.0.0.5"
    assert row["peer_ip"] == "10.0.0.5"
    assert row["xff"] == ["::ffff:198.51.100.7"]
    assert edge.effective_source(row, ["10.0.0.0/8"]) == "198.51.100.7"
    assert edge._net24("::ffff:198.51.100.20") == "198.51.100.0/24"


# ---------------------------------------------------------------------------
# detector window selection
# ---------------------------------------------------------------------------

def test_swarm_scan_second_wider_shallow_window_does_not_mask_first():
    base = datetime(2026, 12, 30, 10, 0, tzinfo=timezone.utc)
    rows = []
    # t=0..50s: 12 ports across 4 destinations (meets both floors)
    for index in range(12):
        rows.append({"ts": (base + timedelta(seconds=index * 4)).isoformat(),
                     "host": "WS1", "kind": "network", "process": "nmap.exe",
                     "dest_ip": f"10.0.0.{1 + index % 4}",
                     "dest_port": 1000 + index,
                     "cmdline": "nmap.exe -p- 10.0.0.0/24"})
    # 7 minutes later: 18 ports across only 3 destinations (wide/shallow)
    for index in range(18):
        rows.append({"ts": (base + timedelta(seconds=420 + index * 2)).isoformat(),
                     "host": "WS1", "kind": "network", "process": "nmap.exe",
                     "dest_ip": f"10.0.1.{1 + index % 3}",
                     "dest_port": 2000 + index,
                     "cmdline": "nmap.exe -p- 10.0.1.0/24"})
    findings = swarm.scan_rows(rows)
    assert "swarm_scan" in {f["type"] for f in findings}


def test_edge_enum_wide_shallow_window_does_not_mask_valid_window():
    base = datetime(2026, 12, 30, 10, 0, tzinfo=timezone.utc)
    rows = []
    # Window A: 20 distinct paths, 30 errors (meets both floors).
    for index in range(30):
        rows.append({"ts": (base + timedelta(seconds=index)).isoformat(),
                     "kind": "http", "src_ip": "203.0.113.7",
                     "path": f"/p{index % 20}", "status": 404,
                     "method": "GET", "host": "edge1"})
    # Window B 12 min later: 25 distinct paths but only 25 errors (fails count).
    for index in range(25):
        rows.append({"ts": (base + timedelta(seconds=720 + index)).isoformat(),
                     "kind": "http", "src_ip": "203.0.113.7",
                     "path": f"/q{index}", "status": 404,
                     "method": "GET", "host": "edge1"})
    findings = edge.probe_findings(rows, window_minutes=10)
    assert "edge_swarm_enum" in {f["type"] for f in findings}


# ---------------------------------------------------------------------------
# watch state fixes
# ---------------------------------------------------------------------------

def test_watch_chain_dedupe_keeps_multiple_stories_per_type(tmp_path,
                                                            monkeypatch):
    from plasma import chain
    store = tmp_path / "data" / "events.jsonl"
    store.parent.mkdir(parents=True)
    store.write_text(json.dumps({"ts": _iso(-60), "host": "WS1",
                                 "kind": "process", "process": "cmd.exe"}) + "\n")
    stories = [
        {"type": "chain_phish_spawn", "score": 9, "detail": "story A",
         "users": ["alice"],
         "events": [{"ts": "2026-12-30T09:00:00Z", "host": "WS1"}]},
        {"type": "chain_phish_spawn", "score": 9, "detail": "story B",
         "users": ["bob"],
         "events": [{"ts": "2026-12-30T09:05:00Z", "host": "WS1"}]},
    ]
    monkeypatch.setattr(chain, "scan", lambda rows: [dict(s) for s in stories])
    first = watch.sweep(tmp_path)
    first_chain = [f for f in first["findings"]
                   if str(f.get("type", "")).startswith("chain_")]
    assert len(first_chain) == 2
    second = watch.sweep(tmp_path)
    second_chain = [f for f in second["findings"]
                    if str(f.get("type", "")).startswith("chain_")]
    assert second_chain == []
    # A third distinct story still alerts.
    stories.append({"type": "chain_phish_spawn", "score": 9, "detail": "story C",
                    "users": ["carol"],
                    "events": [{"ts": "2026-12-30T09:09:00Z", "host": "WS1"}]})
    third = watch.sweep(tmp_path)
    third_chain = [f for f in third["findings"]
                   if str(f.get("type", "")).startswith("chain_")]
    assert len(third_chain) == 1 and third_chain[0]["detail"] == "story C"


def test_watch_alert_state_null_does_not_crash_sweep(tmp_path):
    (tmp_path / "watch-alerts-state.json").write_text("null\n")
    result = watch.sweep(tmp_path)
    assert isinstance(result, dict) and "findings" in result


def test_watch_window_retention_uses_parsed_time_not_string(tmp_path):
    store = tmp_path / "data" / "events.jsonl"
    store.parent.mkdir(parents=True)
    store.write_text("{}\n")
    # 08:00Z and 09:00Z; lexical sort puts "10:00:00+02:00" (08:00Z) after
    # "09:00:00Z", so the old string sort chose the wrong newest row.
    old = {"ts": "2026-12-30T10:00:00+02:00", "host": "WS1",
           "kind": "process", "process": "a.exe"}
    new = {"ts": "2026-12-30T09:00:00Z", "host": "WS1",
           "kind": "process", "process": "b.exe"}
    kept = watch._incremental_rows(tmp_path, store, seed_rows=[old, new])
    processes = [row.get("process") for row in kept]
    assert "b.exe" in processes and "a.exe" not in processes


def test_heartbeat_future_timestamp_is_not_fresh(tmp_path):
    future = time.strftime("%Y-%m-%dT%H:%M:%SZ",
                           time.gmtime(time.time() + 3600))
    body = {"schema": 1, "seq": 1, "ts": future, "host": "WS1",
            "verdict": "ok", "top_score": 0, "findings": 0, "prev": ""}
    import hashlib
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    body["digest"] = hashlib.sha256(
        ("" + "|" + canonical).encode()).hexdigest()
    (tmp_path / "watch-heartbeat.json").write_text(json.dumps(body))
    report = watch.verify_heartbeat(tmp_path)
    assert report["fresh"] is False and report["future"] is True
    assert report["ok"] is False


def test_canary_account_accepts_domain_qualified_name(tmp_path):
    (tmp_path / "config.json").write_text(json.dumps({"canary": {
        "accounts": ["CORP\\svc-canary", "bad value!", "svc-canary"]}}))
    assert watch._configured_canary_accounts(tmp_path) == [
        "CORP\\svc-canary", "svc-canary"]


# ---------------------------------------------------------------------------
# canary HTTP hit dedupe state carry-over
# ---------------------------------------------------------------------------

def test_canary_http_read_keeps_persisted_seen(tmp_path):
    hits = tmp_path / "canary-hits.jsonl"
    hits.write_text(json.dumps({"token_id": "x", "ts": _iso(-5)}) + "\n")
    (tmp_path / canary_tokens.HTTP_STATE).write_text(json.dumps({
        "offset": 0, "head": "", "seen": ["old-key"]}))
    rows, state, _ = canary_tokens._read_new_hit_rows(tmp_path)
    assert len(rows) == 1
    assert state["seen"] == ["old-key"]
    assert state["offset"] > 0


# ---------------------------------------------------------------------------
# enforce: claim, renewal, id robustness
# ---------------------------------------------------------------------------

def test_enforce_claim_is_single_use(tmp_path):
    journal = tmp_path / "enforce-journal.jsonl"
    rows = [
        {"id": 1, "ts": _iso(-30), "action": "block_ip", "target": "1.2.3.4",
         "status": "pending_approval", "type": "edge_swarm_login",
         "score": 9, "finding_digest": "abc"},
        {"id": 2, "ts": _iso(-10), "status": "approval_claimed",
         "approved_from": 1, "action": "block_ip", "target": "1.2.3.4"},
    ]
    journal.write_text("".join(json.dumps(r) + "\n" for r in rows))
    assert enforce.pending(tmp_path)["count"] == 0
    out = enforce.approve(tmp_path, 1, apply=True)
    assert "already been approved" in out.get("error", "")


def test_enforce_non_numeric_journal_id_does_not_crash(tmp_path):
    journal = tmp_path / "enforce-journal.jsonl"
    journal.write_text(json.dumps({"id": "abc", "status": "dry-run"}) + "\n")
    saved = enforce._append_journal(tmp_path, {"status": "dry-run",
                                               "action": "block_ip"})
    assert saved["id"] == 1


def test_enforce_renew_after_expiry_extends_from_now_and_refreshes_blocklist(
        tmp_path):
    now = time.time()
    enforce._append_journal(tmp_path, {
        "ts": _iso(-7200), "action": "block_ip", "target": "203.0.113.9",
        "status": "applied", "auto": True, "blocklist": True,
        "lease_until": now - 3600, "type": "edge_swarm_login", "score": 9})
    assert blocklist.add(tmp_path, "203.0.113.9", ttl_minutes=1)["ok"]
    row = enforce._read_journal(tmp_path)[0]
    assert enforce.expire(tmp_path, now=now)["expired"] == 1
    renewed = enforce.renew(tmp_path, row["id"], minutes=30)
    assert renewed["ok"] is True
    assert renewed["lease_until"] > now + 1700
    assert renewed["blocklist_refreshed"] is True
    assert enforce.expire(tmp_path, now=now)["expired"] == 0
    entries = blocklist.list_entries(tmp_path)["entries"]
    assert entries and entries[0]["ttl_minutes"] >= 29


def test_actuate_ip_validator_accepts_ipv6_and_cidr():
    actuate._v_ip("2001:db8::1")
    actuate._v_ip("198.51.100.0/24")
    actuate._v_ip("2001:db8::/48")
    for bad in ("127.0.0.1", "::1", "0.0.0.0", "10.0.0.0/4",
                "255.255.255.255", "not-an-ip"):
        with pytest.raises(ValueError):
            actuate._v_ip(bad)


# ---------------------------------------------------------------------------
# jobs / inbox / tokens / autoupdate / statemachine
# ---------------------------------------------------------------------------

def test_jobs_finalize_cannot_overwrite_terminal_state(tmp_path):
    out = jobs.submit(tmp_path, ["inbox", "stats", "--root", str(tmp_path)],
                      runner=lambda argv: (0, "ok", ""))
    jid = out["job"]["id"]
    assert out["job"]["stdout_path"] and out["job"]["stderr_path"]
    assert out["job"]["state"] == "succeeded"
    result = jobs._finalize(tmp_path, jid, "failed", error="late")
    assert result["job"]["state"] == "succeeded"
    assert result.get("unchanged") is True


def _write_inbox(root, data):
    (Path(root) / "inbox.json").write_text(json.dumps(data))


def test_inbox_load_reconciles_bad_seq_and_next_seq(tmp_path):
    _write_inbox(tmp_path, {"schema": 1, "next_seq": "x",
                            "rows": ["not-a-row",
                                     {"seq": "bad", "id": "b"},
                                     {"seq": 3, "id": "ok", "finding": {}}]})
    data = inbox._load(tmp_path)
    assert [row["id"] for row in data["rows"]] == ["ok"]
    assert data["next_seq"] == 4
    out = inbox.ingest(tmp_path, [{"type": "test_event", "score": 1,
                                   "detail": "d"}])
    assert out["ingested"] == 1
    seqs = sorted(row["seq"] for row in inbox._load(tmp_path)["rows"])
    assert seqs == [3, 4]


def test_inbox_nacked_row_is_claimable_after_cursor_advanced(tmp_path):
    inbox.ingest(tmp_path, [{"type": "a", "score": 1, "detail": "one"},
                            {"type": "b", "score": 1, "detail": "two"}])
    first = inbox.pull(tmp_path, consumer="agent", cursor=0, limit=2)
    assert first["count"] == 2
    ids = [item["id"] for item in first["items"]]
    assert inbox.nack(tmp_path, [ids[0]], consumer="agent")["released"] == [ids[0]]
    again = inbox.pull(tmp_path, consumer="agent", cursor=first["cursor"],
                       limit=10)
    assert again["count"] == 1
    assert again["items"][0]["id"] == ids[0]
    assert again["cursor"] >= first["cursor"]


def test_corrupt_inbox_is_preserved_before_overwrite(tmp_path):
    (tmp_path / "inbox.json").write_text("{not json")
    inbox.ingest(tmp_path, [{"type": "x", "score": 1, "detail": "d"}])
    corrupt = tmp_path / "inbox.json.corrupt"
    assert corrupt.exists() and corrupt.read_text() == "{not json"


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits")
def test_agent_token_file_is_0600_after_issue(tmp_path):
    out = agent_tokens.issue(tmp_path, label="t", allow=["query"])
    mode = stat.S_IMODE((tmp_path / "agent-tokens.json").stat().st_mode)
    assert mode == 0o600
    assert out["record"]["budget"]["calls_per_hour"] == 100
    capped = agent_tokens.issue(tmp_path, label="t2", allow=["query"],
                                calls_per_hour=999999)
    assert capped["record"]["budget"]["calls_per_hour"] == (
        agent_tokens.MAX_CALL_LOG)


def test_autoupdate_state_machine_records_progress(tmp_path):
    autoupdate._state(tmp_path, "staged", "v1")
    autoupdate._state(tmp_path, "verified", "sig")
    autoupdate._state(tmp_path, "installing")
    state = statemachine.load(tmp_path, statemachine.UPDATE_MACHINE)
    assert state["state"] == "installing"
    autoupdate._state(tmp_path, "failed", "boom")
    assert statemachine.load(tmp_path, statemachine.UPDATE_MACHINE)["state"] == "failed"
    autoupdate._state(tmp_path, "staged", "retry")
    assert statemachine.load(tmp_path, statemachine.UPDATE_MACHINE)["state"] == "staged"


def test_statemachine_load_tolerates_non_dict_state_file(tmp_path):
    path = statemachine.state_path(tmp_path, statemachine.UPDATE_MACHINE.name)
    path.parent.mkdir(parents=True)
    path.write_text("[]")
    data = statemachine.load(tmp_path, statemachine.UPDATE_MACHINE)
    assert data["state"] == "idle" and data["history"] == []
    reset = statemachine.reset(tmp_path, statemachine.UPDATE_MACHINE, "test")
    assert reset["state"] == "idle"


# ---------------------------------------------------------------------------
# implicit state machine catalog + audit + CLI
# ---------------------------------------------------------------------------

def test_lifecycle_machines_cover_implicit_workflows():
    names = {m["name"] for m in lifecycle.machine_catalog()}
    for expected in ("enforce", "blocklist_entry", "edge_follow_log",
                     "heartbeat_chain", "inbox_row", "job",
                     "edge_push_target", "indicator_bundle"):
        assert expected in names
    assert lifecycle.BLOCKLIST_ENTRY.allows("active", "expired")
    assert lifecycle.EDGE_FOLLOW_LOG.allows("streaming", "reset")
    assert lifecycle.HEARTBEAT_CHAIN.allows("genesis", "chained")
    assert lifecycle.INBOX_ROW.allows("claimed", "released")
    assert lifecycle.JOB.allows("running", "lost")
    assert lifecycle.EDGE_PUSH_TARGET.allows("drifted", "applied")
    assert lifecycle.INDICATOR_BUNDLE.allows("signed", "verified")


def test_lifecycle_implicit_classifiers():
    now = time.time()
    assert lifecycle.blocklist_state({"expires_epoch": now + 60}, now=now) == "active"
    assert lifecycle.blocklist_state({"expires_epoch": now - 1}, now=now) == "expired"
    assert lifecycle.inbox_state({}) == "new"
    assert lifecycle.inbox_state({"claims": {"a": {"until": now + 30}}},
                                 consumer="a", now=now) == "claimed"
    assert lifecycle.inbox_state({"nacks": {"a": 1}}, consumer="a",
                                 now=now) == "released"
    assert lifecycle.inbox_state({"acked": {"a": "t"}, "nacks": {"a": 3}},
                                 consumer="a", now=now) == "parked"
    assert lifecycle.inbox_state({"acked": {"a": "t"}}, consumer="a",
                                 now=now) == "acked"
    assert lifecycle.job_state({"state": "running"}) == "running"
    assert lifecycle.job_state({"state": "bogus"}) == "failed"
    assert lifecycle.edge_follow_state(None) == "new"
    assert lifecycle.edge_follow_state({"offset": 10}) == "streaming"
    assert lifecycle.edge_follow_state({"offset": 10}, rotated=True) == "reset"
    assert lifecycle.edge_follow_state({"offset": 10}, error=True) == "error"
    assert lifecycle.heartbeat_state({"exists": False}) == "missing"
    assert lifecycle.heartbeat_state({"exists": True, "chain_ok": False}) == "tampered"
    assert lifecycle.heartbeat_state({"exists": True, "chain_ok": True,
                                      "fresh": True, "seq": 1}) == "genesis"
    assert lifecycle.heartbeat_state({"exists": True, "chain_ok": True,
                                      "fresh": True, "seq": 2}) == "chained"
    assert lifecycle.heartbeat_state({"exists": True, "chain_ok": True,
                                      "fresh": False}) == "stale"
    assert lifecycle.heartbeat_state({"exists": True, "chain_ok": True,
                                      "fresh": False, "future": True}) == "future"
    assert lifecycle.edge_push_state(None) == "new"
    assert lifecycle.edge_push_state({"ok": False}) == "failed"
    assert lifecycle.edge_push_state({"ok": True, "in_sync": False}) == "drifted"
    assert lifecycle.edge_push_state({"ok": True, "applied_at": "a",
                                      "checked_at": "b"}) == "in_sync"
    assert lifecycle.edge_push_state({"ok": True, "applied_at": "a"}) == "applied"
    assert lifecycle.edge_push_state({"ok": True}, verify_state="drifted") == "drifted"
    assert lifecycle.indicator_bundle_state({}) == "unsigned"
    assert lifecycle.indicator_bundle_state({"signature": "x"}) == "signed"
    assert lifecycle.indicator_bundle_state({"signature": "x"},
                                            verified=True) == "verified"
    assert lifecycle.indicator_bundle_state({"signature": "x"},
                                            verified=False) == "tampered"


def test_state_audit_clean_and_dirty(tmp_path):
    clean = stateaudit.audit(tmp_path)
    assert clean["ok"] is True and clean["issues"] == []
    assert clean["machines"] >= 20
    # Write valid state then break several things; audit reports without fixing.
    path = statemachine.state_path(tmp_path, statemachine.UPDATE_MACHINE.name)
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"state": "bogus", "history": []}))
    (tmp_path / "enforce-journal.jsonl").write_text(json.dumps(
        {"id": 1, "status": "teleported"}) + "\n")
    (tmp_path / "blocklist.json").write_text(json.dumps({"entries": "no"}))
    (tmp_path / "inbox.json").write_text(json.dumps({"rows": [1, 2]}))
    (tmp_path / "jobs").mkdir()
    (tmp_path / "jobs" / "jobs.json").write_text(json.dumps(
        {"jobs": {"job-0001": {"state": "surprising"}}}))
    (tmp_path / "watch-heartbeat.json").write_text(json.dumps(
        {"ts": "2026-12-30T10:00:00Z", "digest": "bad", "prev": ""}))
    dirty = stateaudit.audit(tmp_path)
    assert dirty["ok"] is False
    joined = "\n".join(dirty["issues"])
    assert "unknown state" in joined
    assert "enforce row 1" in joined
    assert "blocklist.json" in joined
    assert "inbox.json" in joined
    assert "jobs/job-0001" in joined
    assert "heartbeat" in joined
    # files untouched by audit
    assert path.read_text().startswith('{"state": "bogus"')


def test_cli_state_machines_and_audit(tmp_path, capsys):
    from plasma import cli
    assert cli.main(["state", "machines"]) == 0
    out = json.loads(capsys.readouterr().out)
    names = {m["name"] for m in out["machines"]}
    assert {"update", "enforce", "inbox_row", "job"} <= names
    assert cli.main(["state", "audit", "--root", str(tmp_path)]) == 0
    clean = json.loads(capsys.readouterr().out)
    assert clean["ok"] is True
    (tmp_path / "blocklist.json").write_text("{bad")
    assert cli.main(["state", "audit", "--root", str(tmp_path)]) == 2
    dirty = json.loads(capsys.readouterr().out)
    assert dirty["ok"] is False


# ---------------------------------------------------------------------------
# RE2 validation, tolerant timestamps
# ---------------------------------------------------------------------------

def test_detect_validate_flags_re2_unsupported_regex(tmp_path):
    from plasma import detect
    assert detect.re2_incompatible("(?=abc)") == "lookahead"
    assert detect.re2_incompatible("(?<!x)y") == "lookbehind"
    assert detect.re2_incompatible("(a)\\1") == "backreference"
    assert detect.re2_incompatible(r"(a)\\1") is None
    assert detect.re2_incompatible(r"\\1") is None
    rules = tmp_path / "rules.gen"
    rules.write_text(json.dumps({
        "Name": "Bad Lookahead", "Meta": {"Schema": "1.0.0",
                                           "EventIDs": [1],
                                           "Criticality": 8},
        "Matches": ["$x: CommandLine ~= '(?=abc)'"],
        "Condition": "$x"}) + "\n")
    result = detect.validate(rules)
    assert result["ok"] is False
    assert any("lookahead" in e["error"] for e in result["errors"])
    shipped = detect.validate("sensors/plasma-baseline.gen")
    assert shipped["ok"] is True


def test_timeparse_accepts_7digit_fraction_and_compact_offset():
    from plasma.timeparse import parse_iso_datetime
    a = parse_iso_datetime("2026-11-20T10:12:34.5678901Z")
    b = parse_iso_datetime("2026-11-20T12:12:34.5678901+0200")
    assert a is not None and b is not None
    assert abs(a.timestamp() - b.timestamp()) < 0.000001
    assert parse_iso_datetime("not a time") is None
