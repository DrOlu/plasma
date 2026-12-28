# Agentic loops

Plasma is built to be driven by an agent that runs in a loop:
discover, pull, triage, plan, act, ack. This page covers the surface that
makes that loop durable, safe and cheap on context.

## One envelope, stable exit codes

Pass `--json` before any command (or set `PLASMA_ENVELOPE=1`) and every
command's output is wrapped in one shape:

```json
{"ok": true, "data": {...}, "error": null, "warnings": [], "next": []}
```

```json
{"ok": false, "data": null,
 "error": {"code": "NOT_FOUND", "message": "no such job: job-0001",
           "retryable": false, "details": null},
 "warnings": [], "next": []}
```

Exit codes are stable:

| Code | Meaning |
|---|---|
| 0 | ok |
| 1 | error — the command failed |
| 2 | usage / invalid arguments |
| 3 | refused — policy, auth, kill switch, plan gate |
| 4 | retryable — timeout, lock, busy |

`plasma capabilities` returns the whole command surface and MCP tool list
as a manifest — paths, flags, side-effect class (`read`, `plan_gated`,
`write`), envelope shape and exit codes — so an agent never has to scrape
`--help`.

## Durable findings inbox

`watch` and `estate sync` append findings to `<root>/inbox.json`. The
queue is bounded (5,000 rows), deduplicated by a stable finding id, and
processed exactly once per consumer via a cursor + lease:

```powershell
plasma inbox pull --consumer triage-bot --cursor 0 --limit 20 --lease 60
plasma inbox ack <finding-id> --consumer triage-bot
plasma inbox nack <finding-id> --consumer triage-bot --reason "duplicate"
plasma inbox stats
```

- `pull` claims unacked rows newer than the cursor for `--lease` seconds;
  another consumer cannot claim them until the lease expires.
- `nack` releases a claim; a row nacked three times by the same consumer is
  parked so it stops resurfacing.
- `plasma explain <finding-id>` is the one-call triage: the finding, nearby
  evidence from the store (±5 min, same host, capped) and suggested next
  commands (previews only — nothing is executed).

An SSE stream of new findings is available from `plasma serve`:

```text
GET /v1/events/stream?cursor=<last-seq>&consumer=<name>&seconds=30
```

Each row is sent as `event: finding` with the inbox row as JSON.

## Jobs for long-running commands

Anything that outlives a tool call (fleet pull, estate sync, plugin runs)
goes through `plasma job`:

```powershell
plasma job submit --idempotency-key sync-1 -- estate sync --inventory inv.json --out-dir estate
plasma job status --id job-0001
plasma job wait   --id job-0001 --timeout 120
plasma job cancel --id job-0001
```

A detached worker runs the argv and writes stdout/stderr to
`<root>/jobs/<id>.out` / `.err` (bounded preview in the status). A worker
that vanishes is marked `lost`. Submitting with the same `--idempotency-key`
returns the existing job instead of running again.

## Scoped agent tokens

Serve and MCP can be restricted per agent:

```powershell
plasma token issue --label triage-bot --allow query,inbox,explain,capabilities `
  --expires 60 --calls 100 --actions 5 --rows 5000 --bytes 1000000
```

- `--allow` is a comma prefix list over command paths (or MCP tool names);
  `--deny` removes prefixes.
- `--read-only` refuses every mutating command for that token.
- Budgets: calls per rolling hour, action count (mutating calls), and row /
  byte hints.
- Only a SHA-256 is stored. The plaintext is shown once at issue.
- The token id is the session id: `plasma audit --session tok-0001`
  reconstructs what that agent did from the serve audit log and ledger.
- MCP reads the token from `PLASMA_AGENT_TOKEN`.

## Policy-driven auto-approval

Reversible actions can be pre-approved in `<root>/config.json`:

```json
{"auto_approve": [
  {"action": "isolate_host", "targets": ["WS2"], "reason": "containment drill"},
  {"action": "block_ip", "targets": ["*"]}
]}
```

With a rule match, `plasma actuate apply isolate_host --target WS2 --reason auto --apply --auto`
creates the dry-run plan and consumes it in one call — still only for
actions the actuate layer marks reversible, still blocked by the kill
switch, still journaled and undoable. Everything else remains plan-gated.

## Idempotent apply

`serve` accepts `Idempotency-Key` / `X-Request-Id` headers (or
`request_id` in the JSON body), and `actuate apply` accepts `--request-id`.
The first successful result is stored for 24 hours; a retried call with the
same key and same fingerprint returns the stored result with
`"replayed": true` without running again.

## Digest-mode queries

`plasma query` for agents:

```powershell
plasma query --events store.jsonl --fields process,user,score --cursor 0 --limit 50
plasma query --events store.jsonl --max-bytes 20000
```

`--fields` projects only the named fields; `--cursor` offsets into the
results and `next_cursor` tells you where to resume; `--max-bytes` drops
trailing rows until the envelope fits and sets `truncated: true`.

## Eval harness

Agent prompts and policy configs are regression-tested like code:

```powershell
plasma eval agent --file scenarios.json --root .plasma
```

```json
[{"name": "watch finds the chain",
  "argv": ["watch", "once", "--root", "{root}"],
  "expect": {"exit_code": 0,
             "contains": ["chain_phish_spawn_chain"],
             "json": {"top_score": 9}}}]
```

## The full loop

```text
plasma capabilities                     # discover
plasma inbox pull --consumer bot        # claim
plasma explain <id>                     # triage (finding + evidence + next)
plasma job submit -- estate sync ...    # long work as a job
plasma actuate apply ... --apply --plan # plan-gated response
plasma inbox ack <id> --consumer bot    # finish
```

The MCP server exposes the same primitives as typed tools: `inbox_pull`,
`inbox_ack`, `explain_finding`, `job_submit`, `job_status`, `capabilities`
alongside the existing query/health/policy/response tools.
