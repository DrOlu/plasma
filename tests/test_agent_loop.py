"""Agentic-loop surface: envelope, inbox, jobs, tokens, capabilities,
explain, auto-approval, idempotency, digest query, eval harness, SSE & MCP."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import urllib.request

import pytest

from plasma import (
    agent_tokens,
    autoapprove,
    capabilities,
    cli,
    envelope,
    evals_agent,
    explain,
    idempotency,
    inbox,
    jobs,
    mcp,
    serve,
)


def _finding(type_="chain_phish_spawn_chain", detail="story", **kw):
    base = {"type": type_, "score": 9, "detail": detail,
            "events": [{"ts": "2026-11-20T10:00:00Z", "host": "WS1",
                        "user": "sam", "process": "winword.exe"}]}
    base.update(kw)
    return base


def _events(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    return path


# ---------------------------------------------------------------------------
# envelope
# ---------------------------------------------------------------------------

def test_envelope_shapes_and_wrap():
    assert envelope.ok({"a": 1}) == {"ok": True, "data": {"a": 1},
                                     "error": None, "warnings": [], "next": []}
    err = envelope.error("NOT_FOUND", "missing", retryable=False)
    assert err["ok"] is False and err["error"]["code"] == "NOT_FOUND"
    assert err["error"]["retryable"] is False
    legacy = envelope.wrap({"ok": False, "error": "boom", "code": "X"})
    assert legacy["ok"] is False and legacy["error"]["code"] == "X"
    wrapped = envelope.wrap({"rows": []})
    assert wrapped["ok"] is True and wrapped["data"] == {"rows": []}
    already = envelope.ok({"x": 1})
    assert envelope.wrap(already) is already


def test_cli_envelope_flag_wraps_output(capsys):
    assert cli.main(["--json", "inbox", "stats", "--root", ".nonexistent-root"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True and "pending" in payload["data"]


# ---------------------------------------------------------------------------
# inbox
# ---------------------------------------------------------------------------

def test_inbox_ingest_dedupes_and_assigns_ids(tmp_path):
    first = inbox.ingest(tmp_path, [_finding(), _finding()], source="watch")
    assert first["ingested"] == 1 and first["duplicates"] == 1
    second = inbox.ingest(tmp_path, [_finding()], source="watch")
    assert second["ingested"] == 0 and second["duplicates"] == 1
    assert inbox.stats(tmp_path)["total"] == 1


def test_inbox_pull_lease_ack_and_cursor(tmp_path):
    inbox.ingest(tmp_path, [_finding(detail="one"), _finding(detail="two")])
    pull = inbox.pull(tmp_path, consumer="agent", cursor=0, limit=10)
    assert pull["count"] == 2 and pull["cursor"] == 2
    # Another consumer cannot claim leased rows.
    other = inbox.pull(tmp_path, consumer="other", cursor=0, limit=10)
    assert other["count"] == 0
    ids = [i["id"] for i in pull["items"]]
    acked = inbox.ack(tmp_path, ids[:1], consumer="agent")
    assert acked["acked"] == ids[:1]
    # Acked row is excluded on the next pull for the same consumer.
    again = inbox.pull(tmp_path, consumer="agent", cursor=0, limit=10)
    assert [i["id"] for i in again["items"]] == ids[1:]


def test_inbox_nack_releases_and_parks_after_three(tmp_path):
    inbox.ingest(tmp_path, [_finding()])
    fid = inbox.list_items(tmp_path)["items"][0]["id"]
    inbox.pull(tmp_path, consumer="a", cursor=0)
    released = inbox.nack(tmp_path, [fid], consumer="a", reason="dup")
    assert released["released"] == [fid]
    pull2 = inbox.pull(tmp_path, consumer="a", cursor=0)
    assert pull2["count"] == 1
    for _ in range(2):
        inbox.nack(tmp_path, [fid], consumer="a")
        if inbox.pull(tmp_path, consumer="a", cursor=0)["count"]:
            pass
    assert inbox.pull(tmp_path, consumer="a", cursor=0)["count"] == 0


def test_inbox_prunes_to_max(tmp_path, monkeypatch):
    monkeypatch.setattr(inbox, "MAX_ROWS", 5)
    for i in range(8):
        inbox.ingest(tmp_path, [_finding(detail=f"item-{i}")])
    assert inbox.stats(tmp_path)["total"] <= 5


# ---------------------------------------------------------------------------
# jobs
# ---------------------------------------------------------------------------

def test_jobs_runner_success_and_idempotency(tmp_path):
    calls = []

    def runner(argv):
        calls.append(argv)
        return 0, "done\n", ""

    first = jobs.submit(tmp_path, ["estate", "sync"], runner=runner,
                        idempotency_key="k1")
    assert first["ok"] is True and first["job"]["state"] == "succeeded"
    assert first["job"]["exit_code"] == 0
    # idempotency key returns the existing job without re-running
    repeat = jobs.submit(tmp_path, ["estate", "sync"], runner=runner,
                         idempotency_key="k1")
    assert repeat["deduplicated"] is True
    assert repeat["job"]["id"] == first["job"]["id"]
    assert len(calls) == 1


def test_jobs_failure_status_list_and_wait(tmp_path):
    res = jobs.submit(tmp_path, ["x"], runner=lambda a: (2, "", "bad"))
    jid = res["job"]["id"]
    assert res["job"]["state"] == "failed"
    status = jobs.status(tmp_path, jid)
    assert status["ok"] is True and status["job"]["exit_code"] == 2
    assert jobs.status(tmp_path, "nope")["ok"] is False
    listed = jobs.list_jobs(tmp_path)
    assert listed["count"] == 1
    waited = jobs.wait(tmp_path, jid, timeout=1)
    assert waited["state"] == "failed"


def test_jobs_cancel_terminal_is_noop(tmp_path):
    res = jobs.submit(tmp_path, ["x"], runner=lambda a: (0, "ok", ""))
    out = jobs.cancel(tmp_path, res["job"]["id"])
    assert out["ok"] is True and out["cancelled"] is False


def test_jobs_detached_real_child_runs_plasma_command(tmp_path):
    # No runner: a real detached worker must execute the plasma subcommand.
    res = jobs.submit(tmp_path, ["inbox", "stats", "--root", str(tmp_path)],
                      wait=True, timeout_seconds=120)
    assert res["ok"] is True
    assert res["job"]["state"] == "succeeded"
    assert res["job"]["exit_code"] == 0
    assert '"ok": true' in (res["job"].get("stdout_preview") or "")
    assert (tmp_path / "jobs" / f"{res['job']['id']}.out").exists()
    again = jobs.status(tmp_path, res["job"]["id"])
    assert again["ok"] is True and again["job"]["state"] == "succeeded"


def test_jobs_detached_real_child_failure_is_recorded(tmp_path):
    res = jobs.submit(tmp_path, ["no-such-subcommand-xyz"], wait=True,
                      timeout_seconds=120)
    assert res["ok"] is False
    assert res["job"]["state"] == "failed"
    assert res["job"]["exit_code"] not in (0, None)


def test_jobs_submit_wait_timeout(monkeypatch, tmp_path):
    class _FakeProc:
        pid = 0

    monkeypatch.setattr(jobs.subprocess, "Popen", lambda *a, **k: _FakeProc())
    monkeypatch.setattr(jobs, "_wait_job", lambda root, jid, timeout=300: {
        "ok": False, "error": "still running", "code": "TIMEOUT",
        "job": {"id": jid, "state": "running"}})
    res = jobs.submit(tmp_path, ["inbox", "stats"], wait=True)
    assert res["ok"] is False and res["code"] == "TIMEOUT"
    assert res["job"]["id"] == "job-0001"


def test_jobs_pid_probe_is_read_only():
    # os.kill(pid, 0) on Windows terminates the process; the probe must not.
    proc = subprocess.Popen([sys.executable, "-c",
                             "import time; time.sleep(30)"])
    try:
        time.sleep(0.1)
        assert jobs._pid_alive(proc.pid) is True
        assert proc.poll() is None
    finally:
        proc.kill()
        proc.wait(timeout=10)
    assert jobs._pid_alive(proc.pid) is False


def test_cli_job_submit_remainder_wait(tmp_path, capsys):
    rc = cli.main(["job", "submit", "--root", str(tmp_path), "--wait", "--",
                   "inbox", "stats", "--root", str(tmp_path)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["ok"] is True and out["job"]["state"] == "succeeded"


# ---------------------------------------------------------------------------
# tokens
# ---------------------------------------------------------------------------

def test_token_issue_verify_allow_and_deny(tmp_path):
    issued = agent_tokens.issue(tmp_path, label="bot", allow=["query", "inbox"],
                                expires_minutes=30, calls_per_hour=5)
    token = issued["token"]
    assert token.startswith("pls_")
    ok = agent_tokens.verify(tmp_path, token, name="query")
    assert ok["ok"] is True and ok["id"] == issued["id"]
    denied = agent_tokens.verify(tmp_path, token, name="estate sync")
    assert denied["ok"] is False and denied["code"] == "NOT_ALLOWED"
    # prefix semantics: "inbox" covers "inbox pull"
    assert agent_tokens.verify(tmp_path, token, name="inbox pull")["ok"] is True
    bad = agent_tokens.verify(tmp_path, "pls_wrong", name="query")
    assert bad["code"] == "INVALID_TOKEN"


def test_token_budgets_and_revocation(tmp_path):
    issued = agent_tokens.issue(tmp_path, allow=["query"], calls_per_hour=2,
                                actions=1)
    tid = issued["id"]
    assert agent_tokens.consume(tmp_path, tid)["ok"] is True
    assert agent_tokens.consume(tmp_path, tid, action=True)["ok"] is True
    over = agent_tokens.consume(tmp_path, tid, action=True)
    assert over["ok"] is False and over["code"] == "ACTION_BUDGET"
    third = agent_tokens.consume(tmp_path, tid)
    assert third["ok"] is False and third["code"] == "CALL_BUDGET"
    agent_tokens.revoke(tmp_path, tid)
    assert agent_tokens.verify(tmp_path, issued["token"])["code"] == "REVOKED"
    listed = agent_tokens.list_tokens(tmp_path)
    assert listed["count"] == 1 and "hash" not in listed["tokens"][0]


def test_token_expiry(tmp_path, monkeypatch):
    issued = agent_tokens.issue(tmp_path, allow=["query"])
    data = json.loads((tmp_path / "agent-tokens.json").read_text())
    data["tokens"][issued["id"]]["expires_at"] = "2020-01-01T00:00:00Z"
    (tmp_path / "agent-tokens.json").write_text(json.dumps(data))
    assert agent_tokens.verify(tmp_path, issued["token"])["code"] == "EXPIRED"


# ---------------------------------------------------------------------------
# capabilities
# ---------------------------------------------------------------------------

def test_capabilities_manifest_lists_commands_and_tools():
    manifest = capabilities.manifest()
    assert "commands" in manifest
    assert manifest["schema_version"] == envelope.SCHEMA_VERSION
    assert manifest["exit_codes"]["refused"] == envelope.EXIT_REFUSED
    names = {c["command"] for c in manifest["commands"]}
    assert {"query", "watch once", "inbox pull", "job submit", "explain",
            "token issue", "capabilities"} <= names
    for item in manifest["commands"]:
        assert item["side_effect"] in ("read", "plan_gated", "write")
        assert item["command"]
    tool_names = {t["name"] for t in manifest["tools"]}
    assert {"inbox_pull", "job_submit", "explain_finding"} <= tool_names
    assert manifest["counts"]["commands"] == len(manifest["commands"])


# ---------------------------------------------------------------------------
# auto-approval
# ---------------------------------------------------------------------------

def test_autoapprove_policy_matching(tmp_path):
    (tmp_path / "config.json").write_text(json.dumps({
        "auto_approve": [
            {"action": "isolate_host", "targets": ["WS2"], "reason": "drill"},
            {"action": "block_ip", "targets": ["*"]},
            {"action": "kill_process", "targets": "serv-1"},
        ]}))
    assert autoapprove.match(tmp_path, "isolate_host", "WS2")["reason"] == "drill"
    assert autoapprove.match(tmp_path, "isolate_host", "WS1") is None
    assert autoapprove.match(tmp_path, "block_ip", "1.2.3.4") is not None
    assert autoapprove.match(tmp_path, "kill_process", "serv-1") is not None
    assert autoapprove.rules(tmp_path)[2]["targets"] == ["serv-1"]
    (tmp_path / "config.json").unlink()
    assert autoapprove.rules(tmp_path) == []


# ---------------------------------------------------------------------------
# idempotency
# ---------------------------------------------------------------------------

def test_idempotency_replay_and_fingerprint_mismatch(tmp_path):
    fp = idempotency.fingerprint({"argv": ["a"]})
    assert idempotency.lookup(tmp_path, "k", fp) is None
    idempotency.store(tmp_path, "k", fp, {"ok": True, "thing": 1})
    replay = idempotency.lookup(tmp_path, "k", fp)
    assert replay == {"ok": True, "thing": 1, "replayed": True}
    assert idempotency.lookup(tmp_path, "k", "different") is None
    assert idempotency.lookup(tmp_path, None, fp) is None


# ---------------------------------------------------------------------------
# explain
# ---------------------------------------------------------------------------

def test_explain_returns_evidence_from_the_store(tmp_path):
    _events(tmp_path / "data" / "events.jsonl", [
        {"ts": "2026-11-20T10:00:00Z", "host": "WS1", "kind": "process",
         "process": "winword.exe", "user": "CORP\\sam"},
        {"ts": "2026-11-20T10:02:00Z", "host": "WS1", "kind": "process",
         "process": "powershell.exe", "user": "CORP\\sam"},
        {"ts": "2026-11-20T12:00:00Z", "host": "WS1", "kind": "process",
         "process": "far-away.exe"},
    ])
    inbox.ingest(tmp_path, [_finding()], source="watch")
    fid = inbox.list_items(tmp_path)["items"][0]["id"]
    out = explain.explain(tmp_path, fid)
    assert out["ok"] is True and out["finding_id"] == fid
    assert out["evidence_count"] == 2  # window bounded to +/- 5 min
    assert explain.explain(tmp_path, "missing")["code"] == "NOT_FOUND"


# ---------------------------------------------------------------------------
# query digest / pagination
# ---------------------------------------------------------------------------

def test_query_fields_cursor_and_max_bytes(tmp_path, capsys):
    events = _events(tmp_path / "e.jsonl", [
        {"ts": f"2026-11-20T10:0{i}:00Z", "host": "WS1", "kind": "process",
         "process": f"p{i}.exe", "user": "u", "cmdline": "x" * 200}
        for i in range(5)])
    assert cli.main(["query", "--events", str(events), "--fields",
                     "process,user", "--cursor", "1", "--limit", "10",
                     "--order", "asc"]) == 0
    out = json.loads(capsys.readouterr().out)
    procs = [r["process"] for r in out["events"]]
    assert procs == ["p1.exe", "p2.exe", "p3.exe", "p4.exe"]
    assert all(set(r) <= {"process", "user"} for r in out["events"])

    assert cli.main(["query", "--events", str(events), "--max-bytes", "600"]) == 0
    capped = json.loads(capsys.readouterr().out)
    assert capped["truncated"] is True
    assert len(capped["events"]) < 5 and capped["next_cursor"] is not None


# ---------------------------------------------------------------------------
# eval harness
# ---------------------------------------------------------------------------

def test_eval_agent_runs_scenarios(tmp_path):
    scenario_file = tmp_path / "scenarios.json"
    scenario_file.write_text(json.dumps([
        {"name": "capabilities lists query",
         "argv": ["capabilities"],
         "expect": {"exit_code": 0, "contains": ["\"command\": \"query\""],
                    "json": {"counts.commands": len(capabilities.command_manifest())}}},
        {"name": "inbox stats on fresh root",
         "argv": ["inbox", "stats", "--root", "{root}"],
         "expect": {"exit_code": 0, "json": {"pending": 0}}},
    ]))
    out = evals_agent.run_file(scenario_file, root=tmp_path)
    assert out["ok"] is True and out["passed"] == 2


def test_eval_agent_catches_failures():
    result = evals_agent.run_scenarios(
        [{"name": "bad", "argv": ["x"], "expect": {"exit_code": 0,
                                                   "contains": ["nope"]}}],
        runner=lambda argv: (0, "hello", ""))
    assert result["ok"] is False and result["failed"][0]["name"] == "bad"


# ---------------------------------------------------------------------------
# serve: tokens, idempotency, SSE
# ---------------------------------------------------------------------------

def _serve(tmp_path):
    server, _key = serve.make_server(root=tmp_path, host="127.0.0.1", port=0,
                                    api_key="testkey", quiet=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    return server, base


def _post(base, payload, key=None, headers=None):
    req = urllib.request.Request(
        base + "/v1/exec", data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {key}"} if key else {}),
                 **(headers or {})}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def test_serve_accepts_scoped_token_and_enforces_allowlist(tmp_path):
    issued = agent_tokens.issue(tmp_path, label="bot", allow=["inbox"],
                                calls_per_hour=10)
    server, base = _serve(tmp_path)
    try:
        status, body = _post(base, {"argv": ["inbox", "stats", "--root", str(tmp_path)]},
                             key=issued["token"])
        assert status == 200 and body["ok"] is True
        status, body = _post(base, {"argv": ["query", "--events", "x"]},
                             key=issued["token"])
        assert status == 403 and body["code"] == "not_allowed"
        status, body = _post(base, {"argv": ["inbox", "stats", "--root", str(tmp_path)]},
                             key="pls_wrong")
        assert status == 401
    finally:
        server.shutdown()
        server.server_close()


def test_serve_idempotent_post_replays(tmp_path):
    server, base = _serve(tmp_path)
    try:
        payload = {"argv": ["inbox", "ack", "--root", str(tmp_path), "abc"],
                   "request_id": "req-1"}
        status, first = _post(base, payload, key="testkey")
        assert status == 200
        status2, second = _post(base, payload, key="testkey")
        assert status2 == 200 and second.get("replayed") is True
        assert second["result"] == first["result"] or \
            second.get("stdout") == first.get("stdout")
    finally:
        server.shutdown()
        server.server_close()


def test_serve_sse_stream_returns_new_findings(tmp_path):
    server, base = _serve(tmp_path)
    try:
        inbox.ingest(tmp_path, [_finding(detail="sse item")], source="watch")
        req = urllib.request.Request(
            base + "/v1/events/stream?once=1",
            headers={"Authorization": "Bearer testkey"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            text = resp.read().decode()
        assert "event: finding" in text and "sse item" in text
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# MCP tools
# ---------------------------------------------------------------------------

def _mcp_call(name, args, root):
    req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": name, "arguments": args}}
    return mcp.handle(req, root=root)


@pytest.fixture(autouse=True)
def _scopes(monkeypatch):
    monkeypatch.setenv("PLASMA_SCOPES", "*")


def test_mcp_inbox_and_capabilities_tools(tmp_path):
    inbox.ingest(tmp_path, [_finding()], source="watch")
    out = _mcp_call("inbox_pull", {"consumer": "a", "cursor": 0}, tmp_path)
    payload = json.loads(out["result"]["content"][0]["text"])
    assert payload["ok"] is True and payload["count"] == 1
    fid = payload["items"][0]["id"]
    ack = json.loads(_mcp_call("inbox_ack", {"ids": [fid], "consumer": "a"},
                               tmp_path)["result"]["content"][0]["text"])
    assert ack["acked"] == [fid]
    caps = json.loads(_mcp_call("capabilities", {}, tmp_path)["result"]
                      ["content"][0]["text"])
    assert caps["counts"]["commands"] > 0


def test_mcp_job_submit_and_status(tmp_path):
    out = _mcp_call("job_submit", {"argv": ["inbox", "stats", "--root",
                                            str(tmp_path)],
                                   "idempotency_key": "mcp-job-1"}, tmp_path)
    payload = json.loads(out["result"]["content"][0]["text"])
    jid = payload["job"]["id"]
    status = json.loads(_mcp_call("job_status", {"id": jid}, tmp_path)["result"]
                        ["content"][0]["text"])
    assert status["ok"] is True and status["job"]["id"] == jid


def test_mcp_explain_finding_tool(tmp_path):
    inbox.ingest(tmp_path, [_finding()], source="watch")
    fid = inbox.list_items(tmp_path)["items"][0]["id"]
    out = json.loads(_mcp_call("explain_finding", {"finding_id": fid},
                               tmp_path)["result"]["content"][0]["text"])
    assert out["ok"] is True and out["finding_id"] == fid


def test_mcp_token_blocks_disallowed_tool(tmp_path, monkeypatch):
    issued = agent_tokens.issue(tmp_path, label="bot", allow=["capabilities"])
    monkeypatch.setenv("PLASMA_AGENT_TOKEN", issued["token"])
    ok = _mcp_call("capabilities", {}, tmp_path)
    assert "commands" in ok["result"]["content"][0]["text"]
    denied = _mcp_call("inbox_pull", {}, tmp_path)
    body = json.loads(denied["result"]["content"][0]["text"])
    assert body["ok"] is False and body["code"] == "NOT_ALLOWED"
