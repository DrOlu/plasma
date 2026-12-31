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

## Armies at scale (1.36.0)

### Edge: stream, signatures, trusted proxies, expiring blocklist

- **`plasma edge follow LOG --root <root>`** streams only new bytes appended to
  a log (byte offset + head hash in `edge-follow-state.json`) into a bounded
  rolling window (10 min, 10,000 rows; distinct sources estimated with a
  256-byte HyperLogLog sketch from `plasma/sketch.py`) and runs the full edge
  detector set over it. `--loop --interval` runs as a daemon; findings go to
  the inbox unless `--no-ingest`. A rotated/truncated log resets the window.
- **New army detectors** (also run by `edge scan` and `watch`):
  - `edge_army_signature` — ≥ 6 distinct sources follow the same 3-path
    sequence in the window (paths normalised: no query, digits → `#`), the
    shared tooling fingerprint of a bot army.
  - `edge_swarm_single_shot` — ≥ 25 distinct sources each making 1–2 4xx
    requests (top target path named): distributed one-shot probing.
  - `edge_swarm_subnet` — ≥ 10 distinct error sources inside one /24.
- **X-Forwarded-For with trusted proxies.** `X-Forwarded-For` (JSON records)
  is honoured only when the peer is in `edge.trusted_proxies` (config or
  `--trusted-proxy`); the effective client becomes `src_ip`, the proxy stays
  as `peer_ip`. A public caller cannot spoof its attribution, and a CDN peer
  is not blocked in place of the bot behind it.
- **Expiring blocklist — `plasma edge blocklist list|add|remove|export|expire`.**
  IP/CIDR entries with a TTL (default 60 min), refusing invalid values,
  prefixes wider than /8 and anything overlapping `blocklist.allowlist`.
  Exports `cidr`, `nginx` (`deny` lines), IIS `ipSecurity` XML or JSON.
  `enforce` adds automatic `block_ip` targets here and removes them when an
  auto-undo fires.

### Containment leases, caps and propagation

- **Auto-undo lease.** Automatic actions carry a lease
  (`enforcement.auto_undo_minutes`, default 60). `plasma enforce expire`
  (dry-run) lists expired leases; `--apply` undoes each through the actuate
  undo dry-run → plan → apply flow, removes its blocklist entry, and records
  `auto_undo` in the journal. `plasma enforce renew --id N --minutes M` extends
  a lease so an operator can keep containment longer. Kill switch still applies.
- **Per-type hourly caps.** `enforcement.max_per_type_per_hour` (defaults
  `block_ip: 20`, `kill_process: 10`) counts applied actions from the journal
  for the last hour; a flood of findings cannot fill the firewall or kill table.
  `block_ip` targets overlapping the blocklist allowlist are denied before
  execution.
- **Signed indicators.** `plasma swarm indicators --findings F --sign-key
  private.pem` signs the bundle with Ed25519; `--verify-key` verifies an input;
  `estate sync --sign-key` signs `indicators.json`.
  `plasma enforce run --indicators indicators.json --indicators-key pub.pem`
  verifies (signed bundles are refused without the key) and turns sources into
  `block_ip` and users into `disable_user` proposals under the local policy —
  approval-gated unless an `auto_approve_findings` rule allows them.

### Identity: slow spray, spray success, adaptive thresholds, SPN honeytoken

- **Decayed failure memory.** Each host ledger carries `failure_decay`: weights
  of failed logons over a 24-hour lookback, halving every 6 hours, top-K users
  and sources only (counts, no events). The merge reports
  `estate_spray_swarm_slow` when a source's decayed weight spans ≥ 5 accounts
  or ≥ 3 hosts — a low-and-slow spray spread over hours never captured by one
  60-minute window.
- **Spray success.** Ledgers carry `successes` by source; when a source with
  ≥ 4 in-window failures (or ≥ 4.0 decayed weight) also succeeds in the window,
  `estate_spray_success` fires at score 9.
- **Adaptive breadth.** From 36 hosts upward the breadth threshold scales to
  `max(threshold, ceil(sqrt(hosts)))`, so large estates keep the same
  false-positive budget.
- **Canary SPN.** Configure `canary.spns` (e.g. `MSSQLSvc/svc-sql.corp.local:1433`).
  Any 4769 service-ticket row naming that SPN fires `canary_spn_ticketed`
  (score 10, once per ticket) — a Kerberoasting honeytoken.

### On-host: agent toolchain footprints

Five additional detectors in `plasma swarm scan`:

| Finding | Shape | Threshold | Score |
|---|---|---|---|
| `swarm_spawn_rate` | one parent (ppid-aware) starting children | ≥ 20 starts in 60 s | 7 |
| `swarm_recon` | distinct recon verbs in command lines | ≥ 5 in 5 min | 7 |
| `swarm_lolbin_breadth` | distinct dual-use binaries by one user/host | ≥ 6 in 10 min | 8 |
| `swarm_beacon` | regular callbacks to one destination | ≥ 6 samples, cv ≤ 0.25, mean gap ≥ 5 s | 7 |
| `swarm_identity_burst` | account creations / privileged group adds | ≥ 3 × 4720 or ≥ 2 × 4728/4732/4756 in 10 min | 8 |

Service/COM containers, service/explorer parents and Plasma's own process tree
remain excluded; the live WS1/WS2 stores stayed clean.

### Defender resilience and performance

- **Flood priority.** Low-score findings (score < 8, non-priority types) coalesce
  into one inbox row with an `occurrences` count instead of filling the queue.
  Eviction drops low-priority acked rows, then low-priority unacked rows, before
  any priority row (score ≥ 8, canary, chain, swarm, edge-swarm, estate-spray).
  `watch` caps a sweep at 60 priority-first findings and adds `sweep_truncated`.
- **Heartbeat.** Every sweep writes a hash-chained `watch-heartbeat.json`;
  `plasma watch heartbeat [--write]` verifies presence, freshness (30 min
  default) and the digest chain, and `posture` reports it as a gap if missing,
  stale or tampered.
- **One tail read per sweep.** Chain, swarm and edge share the rows loaded
  once for the chain scan. Swarm/edge keep an incremental window
  (`watch-swarm-window.json`): only new bytes are parsed into a bounded
  retention window; a rotated/rewritten store resets it.
- **Sketch cardinality.** `plasma/sketch.py` provides a fixed-size
  HyperLogLog (p=8, 256 bytes, mergeable) for distinct counts that would
  otherwise grow with an attack.

### New purple-team scenarios

`plasma eval swarm` is now 17 deterministic offline scenarios, adding
`host_agent_toolkit`, `army_wave_edge`, `slow_spray`, `xff_and_blocklist`,
`auto_undo_lease`, `flood_priority` and `signed_indicators` to the original ten.

## 1.37.0 — telemetry depth, edge automation, state machines

### Telemetry depth: kernel ETW without a driver, honest ETW-TI path

- **Kernel manifest providers.** `plasma tap run --providers kernel` (or
  `kernel-process,kernel-registry,kernel-file`) consumes
  Microsoft-Windows-Kernel-Process (0x50: process + image), Kernel-Registry
  (0x5300: Set/Delete value + Create/Delete key only) and Kernel-File (0x480
  at 1.37; 0x1480 with CreateNewFile from 1.38.0) from an elevated user-mode
  trace session. No
  kernel driver is installed. `kernel-network` (0x30: IPv4/IPv6 TCP
  connect/transfer) stays an explicit opt-in alias: calibrated on Server
  2022, a user trace delivered zero events even with all keywords, so it is
  not in the default `kernel` group; the tap summary's per-provider
  `provider_events` counts expose any silent provider. Kernel matches
  normalise to `kind=process|image_load|network|registry|file` PlasmaEvents
  (pid, ppid, image, dest_ip, dest_port, registry_path, file_path) alongside
  the existing gap-provider alerts.
- **New rules and matching.** 25 new rules (56 total) cover process starts
  from Temp/AppData Temp/Public, image loads from Public/Downloads,
  startup-folder file create, shadow-copy delete, Run/IFEO/Winlogon key
  creation, `ImagePath` value writes, cloud metadata `169.254.169.254`
  connects and port 4444. Live calibration (Server 2022): `Kernel-Registry`
  event 5 carries `ValueName` but an empty `KeyName` (and event 3 DeleteKey
  has no `KeyName`), so key-path rules use `CreateKey` (`RelativeName`,
  0x1000) and the service rule uses `=ValueName|ImagePath`. A generic
  temp image-load rule was removed after it flagged Plasma's own PyInstaller
  runtime DLLs (`%TEMP%\_MEI...`). Rule fields prefixed with `=` match
  exactly (`=dport|4444`, `=ValueName|ImagePath`). The tap
  picks the highest-severity matching rule per event, and a storm keeps up to
  `--max-matches` matches buffered in memory and flushed in severity order —
  critical/high matches are never pushed out by first-arriving low matches.
- **ETW-TI.** `etwti` maps to Microsoft-Windows-Threat-Intelligence; 10
  match-all rules ship for a PPL-wrapped consumer (remote VM alloc/protect/
  map, remote APC, SetThreadContext, remote VM read/write, thread suspend,
  driver load/unload). `plasma tap etwti` reports honestly whether this host
  and process can subscribe (provider registered, admin, protection level via
  ProcessProtectionInformation, antimalware-PPL eligible). `--probe` opens a
  bounded trace. A normal user-mode Plasma process is reported ineligible —
  no fake depth.

### Edge automation: push the blocklist to the edge node

Configure `blocklist.targets` in `config.json`:

```json
{
  "blocklist": {
    "allowlist": ["10.0.0.0/8", "203.0.113.0/24"],
    "targets": [
      {"name": "edge-nginx", "type": "nginx",
       "path": "/etc/nginx/conf.d/plasma-blocklist.conf",
       "test_cmd": ["nginx", "-t"],
       "reload_cmd": ["nginx", "-s", "reload"]},
      {"name": "edge-haproxy", "type": "haproxy",
       "path": "/etc/haproxy/plasma-blocklist.lst"},
      {"name": "edge-crowdsec", "type": "crowdsec",
       "path": "C:\\ProgramData\\Plasma\\crowdsec-decisions.csv"},
      {"name": "host-fw", "type": "windows_firewall", "rule": "PlasmaBlocklist"},
      {"name": "iis", "type": "iis"}
    ]
  }
}
```

```powershell
plasma edge blocklist push                 # dry-run: diff/commands per target
plasma edge blocklist push --apply         # reconcile all configured targets
plasma edge blocklist verify               # drift check (exit 2 on drift)
plasma edge blocklist targets              # last state per target
plasma edge blocklist restore --target edge-nginx --apply
```

- **nginx** writes a deterministic `deny <ip>;` include (header has entry
  count, no timestamp), backs up the old file, writes atomically, runs
  `nginx -t` then `nginx -s reload`; any failure restores the file (and
  reloads the restored config when a reload had succeeded).
- **HAProxy** writes one IP/CIDR per line for `http-request deny if { src -f
  <file> }` and reloads (`systemctl reload haproxy` by default; override
  `test_cmd`/`reload_cmd` or set them `null`).
- **CrowdSec** writes decisions CSV (`duration,reason,scope,type,value`,
  scope `ip`/`range`) and runs `cscli decisions import -i <file>` by default.
- **Windows Firewall** reconciles `<rule>*` inbound block rules in chunks
  (`New-NetFirewallRule` / `Set-NetFirewallAddressFilter`), removes stale
  chunks and verifies the resulting address set with
  `Get-NetFirewallAddressFilter`.
- **IIS** computes the add/remove diff for `system.webServer/security/
  ipSecurity` (IPv4 CIDR becomes `network,netmask`), runs `appcmd set config
  ... /+[...]` / `/-[...]` with `/commit:apphost`, and verifies with
  `appcmd list config`.
- **Safety.** Dry-run unless `--apply`; kill switch blocks every apply;
  backups live under `<root>/edgepush-backups/`; state in
  `edgepush-state.json`; every apply/restore journaled in
  `edgepush-journal.jsonl`. `restore` swaps to the previous applied state.
- **Closed loop.** After an automatic `block_ip` (and on auto-undo and
  renewal) `enforce` calls `auto_sync`, which pushes the blocklist when
  targets are configured. A host with no targets skips silently.
- **Exports.** `plasma edge blocklist export --format` now also supports
  `haproxy`, `crowdsec`, `nftables` (table inet plasma_blocklist with
  `blocked4`/`blocked6` sets) and `ipset` (restore script).

### State machines, audit and review fixes

- `plasma state machines` lists every workflow machine; `plasma state audit
  --root` checks state on disk read-only (unknown states, malformed rows,
  broken heartbeat chain) and exits 2 on issues.
- **FP/FN and bug fixes** are listed in the changelog: status-aware 4776/4768
  classification, right-to-left XFF + RFC 7239 Forwarded + IPv4-mapped
  address normalisation, floor-aware sliding windows (`_peak_window`,
  `swarm_scan`), multi-story chain dedupe, tolerance for null alert state and
  mixed-offset timestamps, future-dated heartbeat rejection, canary HTTP
  dedupe carry-over, single-use approval claims, lease renewal from now with
  blocklist TTL refresh, IPv6/CIDR `block_ip` validation, locked blocklist
  with fail-closed config and allowlist lifting, job/inbox/token/autoupdate
  state fixes, `flock` token check, tolerant ISO parsing, and RE2-incompatible
  regex detection in `detect validate`.

## 1.38.0 — kernel calibration, API edge targets, adversary validation, tamper protection

### Detection calibration: zero-FP kernel baseline

- **Kernel-File CreateNewFile.** `Kernel-File` now subscribes `0x1000`
  (`0x1480` total); `kf-create-public` and `kf-create-startup` match event 30
  (`CreateNewFile`) instead of event 12, which also fires on file opens. The
  25-second WS1 baseline fell from 13 `kf-create-public` false matches to 0.
- **Rule excludes.** Rules accept an optional 8th pipe field (`exclude`,
  `;`-separated substrings) / JSON `exclude` list. `kp-process-from-temp`
  and `kp-process-from-appdata-temp` exclude `\_MEI`, removing PyInstaller
  self-process false positives. Live baselines: WS1 25 s (1,383 kernel
  events) → **0 matches**; WS2 15 s (3,487 events) → **0 matches**.
- **ETW-TI broker.** `plasma tap etwti --verify-broker PATH` reports
  SHA-256, Authenticode status, signer, EKU OIDs and ELAM-EKU candidacy
  (exit 2 when signature is known but invalid). `--ingest JSONL --events
  FILE` validates tap-format ETW-TI match rows from an external ELAM/PPL
  broker, rejects other providers/malformed rows, keeps calling/target/thread
  ids and dedupes into the event store. Live WS1 ingest verified.
- **Kernel-Network.** Still explicit opt-in and silent on Server 2022. A
  classic kernel-trace experiment (SystemIoProvider network keyword `0x200`,
  `EVENT_TRACE_FLAG_NETWORK_TCPIP`) delivered only ETW EventTrace/Config meta
  events on build 20348; the experimental code was removed. `provider_events`
  reports 0 honestly.

### Response breadth: L7/WAF and direct APIs

New `blocklist.targets` types (plus existing nginx/HAProxy/CrowdSec/IIS/
Windows Firewall): **`modsecurity`** (chunked `@ipMatch` SecRule file with
backup/test/reload rollback), **`haproxy_runtime`** (HAProxy Runtime API Unix
socket `show map`/`add map`/`del map`; exact IPs, CIDR entries reported
skipped, unmanaged entries preserved), **`crowdsec_lapi`** (`POST /v1/alerts`,
`GET /v1/decisions?ip=`, `DELETE /v1/decisions/{id}` with scenario filter),
**`cloudflare`** (Lists API pagination, comment-prefix managed sync/create/
delete) and **`aws_waf`** (WAFv2 GetIPSet/UpdateIPSet, pure-Python SigV4
cross-checked against botocore, optimistic-lock retry, CIDR normalisation).
Dry-run is state-only and secret-free; verify is read-only drift; restore
puts the previous applied state back; kill switch gates apply; secrets from
fields/`*_file`/env (`PLASMA_CROWDSEC_API_KEY`,
`PLASMA_CLOUDFLARE_API_TOKEN`, `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`)
are scrubbed from errors/state/journals. New exports: `modsecurity`,
`cloudflare`, `aws_waf`. Live WS1: ModSecurity push → verify in_sync →
remove/push diff → restore backup.

### Adversary validation and soak

`plasma eval adversary` stages 10 uniquely tagged `PlasmaAdversary-<run_id>`
reversible techniques, cleans them, and scores captured tap matches against
expected rules and a baseline. Live WS1 & WS2: baseline **0 FP**; **8/10**
techniques detected (9 kernel rules hit: `kp-process-from-temp`,
`kp-process-from-public`, `kp-image-load-public`, `kf-create-public`,
`kf-create-startup`, `kr-run-key-create`, `kr-ifeo-create`,
`kr-winlogon-create`, `kr-service-imagepath`), **0 unexpected rules**; the two
network techniques are the documented Kernel-Network gap on Server 2022.
`plasma eval soak` generates a deterministic store and runs bounded-tail
read/detect/window rounds: live WS1 100,000 events (26.42 MB), 52k events/s
generation, max round 2.88 s, 5,000-row load/window caps, 29.02 MB peak.

### Tamper protection

`plasma selfprotect status|apply|undo` restricts the state root and bounded
contents to SYSTEM/Administrators on Windows via SIDs (inheritance disabled,
DirectorySecurity/FileSecurity, saved SDDL backup, DACL-only restore with
icacls reset fallback) and to 0700/0600 on POSIX; `apply` records a binary
SHA-256 baseline, `status` detects hash drift and reports Authenticode status
honestly (self-signed untrusted root shows `UnknownError`). Dry-run by
default, journaled (`selfprotect-journal.jsonl`), state in
`selfprotect-state.json`. Live WS1 apply/undo verified: hardened ACL showed
only SYSTEM/Administrators, undo restored the exact original inherited ACL.
`posture` adds `tamper_protection`; `state machines` adds `self_protect`
(24 machines including persisted update); `state audit` checks the state file.
