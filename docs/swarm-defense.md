# Swarm defence

Autonomous attack frameworks — ARTEX, Strix and similar multi-agent tools —
do not invent new Windows primitives. They automate old ones at machine speed:
recon, enumeration, credential stuffing, exploitation, then the usual
post-exploitation. Plasma answers on four layers, all lake-less:

| Layer | What Plasma does | Commands |
|---|---|---|
| **Detect** | host swarm behaviour over the bounded store tail | `plasma swarm scan`, `watch` |
| **Detect (estate)** | breadth and bursts across the merged count ledger | `plasma estate sync`, `plasma swarm estate` |
| **Detect (edge)** | access-log probing: enum, login bursts, exploit payloads, distributed | `plasma edge ingest`, `plasma edge scan` |
| **Deceive** | canary files, DNS/HTTP/credential tokens, canary accounts | `plasma canary deploy`, `plasma canary token create --kind credential` |
| **Contain** | narrow auto-approval for swarm/edge findings; indicators for propagation | `plasma enforce run`, `plasma swarm indicators` |
| **Treat** | read-only posture across the layers + Windows enforcement points | `plasma posture`, `plasma prevent posture` |

Nothing here ships events. Findings carry entities (pid, source, account,
host, redacted shape labels) — never command lines or raw rows.

## Host detectors: `plasma swarm`

`plasma swarm scan --events <store>` slides a bounded window over the tail of
the local store. Each actor (image, parent, source) yields at most one peak
finding, so a long burst is one row, not a flood:

| Finding | Shape | Threshold (default) | Score |
|---|---|---|---|
| `swarm_churn` | one image, many distinct **command shapes** | ≥ 10 shapes, ≥ 10 rows in 10 min | 8 |
| `swarm_fanout` | one image contacting many distinct destinations | ≥ 15 dest IPs in 10 min | 8 |
| `swarm_scan` | one image touching many ports on many hosts | ≥ 12 ports on ≥ 4 dests in 5 min | 8 |
| `swarm_branching` | one parent spawning many distinct children | ≥ 12 distinct children in 5 min | 7 |
| `swarm_spray_local` | one source failing logons against many accounts | ≥ 6 accounts, ≥ 8 failures in 10 min | 8 |

Command shapes are the same redacted labels the profile/anomaly layer stores
(`powershell -command whoami /all`). Plasma's own binaries and suppressed
rows are excluded. `watch` runs both the host swarm scan and the edge scan on
every sweep, deduplicating by peak window (`watch-swarm-state.json`) so a
long-lived burst does not re-alert.

```powershell
plasma swarm scan --events C:\ProgramData\Plasma\data\events.jsonl
plasma watch once
```

## Estate detectors: bursts and breadth from counts only

Each host ledger (`plasma estate build`) now carries three compact,
mergeable blocks — still hash-sealed, still far below the size ceiling:

| Block | Contents |
|---|---|
| `activity` | 5-minute histogram of row counts for the window, zeros included, plus identity-failure counts |
| `failures` | failed logons (`4625`/`4771`/`4776`) by account and by source (source carries distinct users) |
| `edge` | access-log requests/errors and error counts per edge source |

`plasma estate merge` sums activity buckets across hosts, records how many
hosts were active per bucket and which hosts saw a burst above their own
norm (≥ 30 rows and ≥ 4× their median bucket). `estate findings` and
`plasma swarm estate --ledger estate/estate.json` then report:

| Finding | Meaning | Score |
|---|---|---|
| `estate_swarm_burst` | one 5-minute bucket far above the estate median (≥ 100 and ≥ 4×) | 8–9 |
| `estate_swarm_breadth` | ≥ 2 hosts each burst in the same bucket | 8 |
| `estate_spray_swarm` | one source failed ≥ 5 accounts (or on ≥ 3 hosts) across the estate | 9 |
| `estate_spray_slow` | one account failed on ≥ 3 hosts (low-and-slow probing) | 8 |
| `estate_edge_fanout` | one edge source erroring ≥ 25 times across ≥ 3 edge hosts | 8 |

These are exactly the shapes a swarm cannot hide: many attempts, many hosts,
same few minutes, same source.

## Edge telemetry: `plasma edge`

An EDR sees the host; autonomous pentesters spend most of their time on
internet-facing apps. Ingest reverse-proxy / WAF / IdP logs into the same
bounded store as `kind="http"` rows and detect the probing patterns there:

```text
plasma edge ingest access.log --events data/events.jsonl --host edge1
plasma edge scan --events data/events.jsonl --window 10
```

- **Formats.** nginx/apache combined (and common) lines, or JSON lines with
  the usual aliases (`ts`/`time`/`@timestamp`, `src_ip`/`remote_addr`/`client_ip`,
  `path`/`uri`/`url`/`request`, `status`/`status_code`, `user`/`username`,
  `user_agent`/`ua`, `vhost`/`site`).
- **Bounded.** Last 5,000 lines / 8 MB, deduplicated against the store tail.
- **Detectors.**
  - `edge_swarm_enum` — one source with ≥ 30 4xx responses across ≥ 20 distinct paths (score 8)
  - `edge_swarm_login` — one source with ≥ 10 failed login attempts (401/403/429) (score 9)
  - `edge_exploit_probe` — ≥ 3 requests with traversal / SQLi / XSS / JNDI / command-injection / sensitive-path payload shapes (score 8)
  - `edge_swarm_distributed` — ≥ 12 distinct sources producing ≥ 30 4xx errors in the window (score 8)

Edge rows also feed the estate `edge` block: the same source erroring on
several edge nodes is `estate_edge_fanout`.

## Deception: credential canaries

`plasma canary token create --kind credential` creates an HTTP canary token
and embeds its URL in a believable credential file — `.env`,
`cloud-credentials.txt`, `api-keys.txt`, `deploy-notes.txt`, `vpn-portal.txt`
or `service-account.txt` — planted where a credential-harvesting agent or
human looks. Any request to the URL is recorded as a canary hit and becomes a
score-8/10 finding on the next `watch`:

```powershell
plasma canary token create --kind credential --base-url http://collector:8088 --name .env --out C:\Shares\Ops\.env
plasma canary serve --bind 0.0.0.0 --port 8088 --allow-non-loopback
```

Together with canary files, DNS/HTTP tokens and canary accounts, this is the
cheap, high-signal tripwire layer against automated recon.

## Containment that travels

### Narrow auto-approval

`enforcement.auto_approve_findings` in `config.json` is a finding-type-scoped
allowlist that works even when the action sits in `require_approval`. The
default policy ships a narrow list:

```json
{"enforcement": {
  "auto_approve_findings": [
    {"finding": "edge_swarm_login", "action": "block_ip"},
    {"finding": "edge_exploit_probe", "action": "block_ip"},
    {"finding": "edge_swarm_enum", "action": "block_ip"},
    {"finding": "swarm_spray_local", "action": "block_ip"},
    {"finding": "estate_spray_swarm", "action": "block_ip"},
    {"finding": "swarm_churn", "action": "kill_process"},
    {"finding": "swarm_scan", "action": "kill_process"},
    {"finding": "swarm_fanout", "action": "kill_process"}
  ]}}
```

Every guard still applies: `min_score` (default 9, so at default policy the
score-9 `edge_swarm_login` and `estate_spray_swarm` may act while score-8
findings stay denied until an operator lowers the bar), the per-run action
cap, cooldown, the kill switch, and plan-gated reversible actuate actions
(both `block_ip` and `kill_process` are undoable). `plasma enforce run`
proposes for `edge_*` (block the source IP), `estate_spray_swarm` /
`estate_source_fanout` / `estate_edge_fanout` (block the source) and
`swarm_*` findings with a pid (kill the process).

### Indicators for propagation

`estate findings` now includes an `indicators` object, and `estate sync`
writes it next to `findings.json` as `indicators.json`:

```json
{"sources": [{"value": "203.0.113.50", "reason": "estate_spray_swarm",
              "score": 9, "hosts": ["WS1", "WS2"]}],
 "hashes": [], "users": [], "hosts": [],
 "suggested_actions": {"sources": ["block_ip"], "hashes": ["quarantine_file"],
                       "users": ["disable_user"], "hosts": ["isolate_host"]},
 "count": 1}
```

`plasma swarm indicators --findings estate/findings.json` re-derives the same
view from any findings file. That artefact is the propagation unit: a desk or
another host's control loop can act on the swarm's shared infrastructure
without any events leaving the estate.

## Treatment and posture: `plasma posture`

`plasma posture` is a read-only readiness check across the four layers, and
each gap comes with the command that closes it:

- **detect** — the event store is fresh, swarm/edge detectors ready;
- **deceive** — canary files, tokens (incl. credential), canary accounts;
- **contain** — enforcement armed, `auto_approve_findings` configured, kill switch released;
- **treat** — Windows enforcement points from `prevent posture` (WDAC, Controlled Folder Access, Network Protection, ASR, vulnerable driver blocklist).

```powershell
plasma posture              # full check (Windows host probe included)
plasma posture --offline    # skip the host probe
```

`score` is the percentage of the four layers that are ready (0–100).

## Purple-team yourself: `plasma eval swarm`

Ten deterministic, offline scenarios modelled on agentic kill chains:
clean-host quiet check, command churn, fan-out + port scan, orchestration
branching, local spray, a three-host estate burst + breadth + distributed
spray with indicators, an edge enum/login/exploit/distributed burst, an
access-log ingest round-trip, a credential canary trip and the policy layer's
containment proposals.

```powershell
plasma eval swarm
plasma eval swarm --name credential_canary
```

Exits 0 only when every scenario holds; runs in CI and on the estate.

## Mixed estates: Linux auth sensor

`examples/plugins/linux-auth-sensor` is a bounded sensor plugin that parses
`/var/log/auth.log` (sshd failures/acceptances, sudo) into the same
normalized events the Windows identity collector emits, so a Linux host feeds
`swarm_spray_local` and the estate ledger through the plugin host:

```sh
plasma plugin install examples/plugins/linux-auth-sensor --allow-unsigned
plasma plugin enable linux-auth-sensor
PLASMA_AUTH_LOG=/var/log/auth.log plasma plugin run linux-auth-sensor --events data/events.jsonl
```

## What stays out of scope

Plasma hardens and detects the host and edge side of an agentic intrusion; it
does not replace a WAF/ASM for the application layer, and a pentest tool
running entirely in its own sandbox against a target app never touches a
Plasma-instrumented host until it lands. Within that boundary the detectors,
deception, containment and posture above are all deterministic, on-device and
reversible — no lake, no cloud, no kernel driver.
