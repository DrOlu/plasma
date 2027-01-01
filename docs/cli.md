# CLI reference

Every command prints JSON. Exit codes are part of the contract:
`0` success/clean, `1` data or input error, `2` refused/attention needed,
`3` execution or verification failure.

## Help and discovery

Every command has a detailed help page with a description, working examples,
notes, a safety classification and related commands. This is the surface an
orchestrating agent should use instead of guessing flags.

```powershell
plasma --help                      # root overview + agent workflow
plasma help                        # command map, grouped
plasma help control approvals approve
plasma prevent asr --help          # argparse syntax + examples
plasma help --json                 # complete machine-readable catalog
plasma help actuate apply --json   # one command as JSON
```

`plasma help --json` returns schema `plasma.help/1`: every command path,
summary, full description, usage, arguments (required, default, choices),
examples, safety class, output and related commands. The same help metadata
is included in `GET /v1/commands` on the HTTP API; an agent can also run
`POST /v1/exec {"argv": ["help", "--json"]}`.

### help

```text
plasma help [topic ...] [--json]
```

With no topic, prints the grouped command map and the dry-run → plan →
apply workflow. With a topic, prints the same detailed page as
`plasma <topic> --help`. `--json` returns the catalog, or one command when a
topic is supplied. An unknown topic exits 1 with a structured error.

## Zero-day evidence ladder

```text
plasma zeroday baseline --events PATH [--root DIR]
plasma zeroday status [--root DIR]
plasma zeroday scan --events PATH [--profile FILE] [--memory-scan FILE] [--deception]
plasma zeroday brief --events PATH [--profile FILE] [--memory-scan FILE]
plasma zeroday bait deploy|status|scan
plasma zeroday agent [--root DIR]
plasma zeroday vaccines --estate estate.json
```

Every component is bounded and local: the causal sketch stores behaviour
shapes, never raw commands or addresses; the estate vaccine carries only
64-bit SimHash/band fingerprints and counts. See [Zero-day evidence
ladder](zero-day.md) and `plasma help zeroday`.

## Enterprise platform

```text
plasma enterprise status
plasma enterprise console [--host 127.0.0.1 --port 8443 --cert CERT --tls-key KEY]
plasma enterprise rbac --action init|add-user|list-users|assign|disable|check|approve-check|login|verify|logout|sso-set|sso-status|scim|breakglass|audit-verify|status
plasma enterprise policy --action keygen|validate|sign|diff|resolve|apply|drift|rollback|status
plasma enterprise connector --action list|add|remove|render|test|send|export
plasma enterprise fleetjob --action submit|status|list|cancel|retry|run|stats
plasma enterprise live --action quarantine|restore|list|persistence|device|collect|verify-evidence
plasma enterprise intel --action import-stix|import-misp|import-plain|status|match|export-blocklist|fetch-taxii
plasma enterprise cloud --action ingest|normalize|summary
plasma enterprise compliance --action controls|worm-export|worm-verify|legalhold|retention
plasma enterprise crypto --action keygen|encrypt|decrypt|status|airgap-create|airgap-verify
plasma enterprise k8s --action policy-show|policy-set|validate|serve|runtime-ingest|verify-provenance|sign-provenance|manifest-digest
plasma enterprise support --action metrics|diagnostics|preflight|slo
plasma enterprise aigov --action register|list|revoke|evaluate|redteam
plasma enterprise platform --action parse|ingest
plasma enterprise bench --action cis|stig|exposure|backup
plasma enterprise detectci --action validate-sigma|validate-rules|shadow|test|coverage
```

All actions print JSON; use `plasma help enterprise <name>` for examples and
safety notes. See [Enterprise platform](enterprise-platform.md).

## Host security assessment

```text
plasma assess inventory [--file INVENTORY.json] [--platform OS] [--apply]
plasma assess config [--inventory FILE]
plasma assess exposure --feed FEED.json [--inventory FILE] [--public-key KEY.pub]
plasma assess paths [--graph] [--inventory FILE]
plasma assess active [--target 127.0.0.1] [--ports LIST] [--tls-ports LIST] [--allowlist CIDR] --apply
plasma assess report [--feed FILE] [--active] [--apply] [--private-key KEY]
plasma assess status [--public-key KEY.pub]
```

Passive-first host assessment: bounded inventory, configuration findings,
offline vulnerability matching, local attack-path graph, opt-in safe TCP/TLS
checks and sealed reports. See [Host security assessment](assess.md).

## Plugins, ingest and export

```text
plasma plugin list|install|verify|remove|enable|disable
plasma plugin run <name> [--events PATH] [--max-events N] [--timeout S]
plasma plugin health <name>
plasma plugin new <name> [--kind sensor|detector|responder] [--out DIR]
plasma plugin keygen --out DIR
plasma plugin sign --plugin DIR --key PRIVATE.pem
plasma plugin actions
plasma plugin act <name> [--args JSON | --args-file FILE] [--apply --plan ID --reason R]
plasma plugin undo <journal-id> --reason R
plasma ingest jsonl PATH --max-events N
plasma ingest evtx --channel NAME --since MINUTES --max-events N
plasma ingest webhook --port N [--secret | --secret-env NAME] [--once]
plasma export webhook --url URL [--since DUR] [--max-events N]
plasma export syslog --host HOST --port N --protocol udp|tcp
```

`plasma help plugin`, `plasma help ingest` and `plasma help export` return the
full agent-facing pages. See [Plugins](plugin-api.md) for the ABI.

### Agent loop surface

```text
plasma --json capabilities
plasma inbox pull|list|ack|nack|stats
plasma job submit|status|list|wait|cancel
plasma token issue|list|revoke|inspect
plasma explain <finding_id>
plasma audit [--session ID]
plasma eval agent --file scenarios.json
```

See [Agentic loops](agent-loops.md) for the envelope, inbox, jobs, tokens,
auto-approval and idempotency semantics.

## Endpoint commands

### install

```text
plasma install [--dry-run] [--force] [--root PATH] [--skip-whids]
              [--skip-sysmon-check] [--require-whids] [--rotate]
```

Intelligent installer: verifies the payload manifest, decides FULL/MINIMAL,
installs Sysmon when possible, provisions WHIDS, writes `config.json`, flips
the `current` junction, and reports the decision. `--require-whids` makes a
degraded decision fail with exit 3. `--rotate` (used by the MSI) swaps
`bin\plasma.exe` and restarts the registered tasks after staging, so the
running node matches the package; a failed rotation exits 4.

The installer registers `PlasmaWatch` and `PlasmaWhidsWatchdog` with both
an `AtStartup` trigger and `StartWhenAvailable`; `PlasmaCanaryShield` gets
the same pair when armed. A reboot or a missed timer run is picked up
immediately. `PlasmaUpdate` deliberately stays on its daily maintenance
window. `health` reports any present Plasma task that lacks an `AtStartup`
trigger.

### health / status / probe / ask

```text
plasma health [--root PATH]
plasma status [--events FILE]
plasma probe --tool NAME --events FILE [--root DIR] [--args JSON]
plasma ask --prompt "..." --events FILE [--root DIR]
```

`health` = checks + verdict, including whether present Plasma tasks carry
an `AtStartup` trigger. `status` = bundle identity + 18-probe menu.
`probe`/`ask` = run one named probe, or let the on-device model choose one.
Event probes use `--events`; the eight artifact probes (`plasma_assessment`,
`plasma_exposure`, `plasma_itdr`, `plasma_queue`, `plasma_playbooks`,
`plasma_supply`, `plasma_tenants`, `plasma_enterprise`) use `--root` or
`PLASMA_ROOT` and read only saved local state. See [Frozen probe menu](probes.md)
for the complete table, filters and integrity contract.
Refusals are structured, never guesses.

### identity

```text
plasma identity pull --events FILE [--host NAME] [--since MINUTES]
                     [--ids LIST] [--max-events N]
```

Reads the Security channel through the Event Log API, UTC-normalized,
deduped and bounded (`--max-events`, default 2000).

| Event | Kind | What it gives you |
|---|---|---|
| 4624 / 4625 | `auth` | logon success / failure, type, source, workstation |
| 4768 / 4769 / 4770 / 4771 | `auth` | Kerberos TGT, service ticket, renewal, pre-auth failure (KDC only — zero on a member server, reported as zero) |
| 4776 | `auth` | NTLM credential validation |
| 4688 | `process` | process creation with creator subject, parent image and command line (when audit policy records it) |

`--ids` takes a comma list from that set and is allowlisted: anything else is
rejected before PowerShell is invoked.

### whids

```text
plasma whids pull    --root DIR --out FILE
plasma whids push    --events FILE [--min-confidence N] [--max-indicators N] [--apply] [--reason TEXT]
plasma whids status  --root DIR --events FILE
plasma whids diagnose [--root DIR]
plasma whids ensure  [--root DIR] [--wait SECONDS]
```

`push` is dry-run by default; `--apply` replaces `plasma-iocs.gen`
atomically. Default confidence is 8 on the gene 0–10 scale.

`ensure` is the watchdog body: Running is a no-op; a hung `StartPending` is
force-stopped and restarted; a stopped service is started. Actions are
appended to `logs/whids-watchdog.log`. The installer registers
`PlasmaWhidsWatchdog` (SYSTEM, every 2 minutes) to run it.

### trace

```text
plasma trace list
plasma trace check
plasma trace selftest [--root DIR]
plasma trace run <script> --events FILE [--for 5s] [--max-rows N] [--out FILE]
plasma trace provision
```

Reviewed, bounded DTrace runs normalized into the event store.
`provision` installs the Microsoft package (direct MSI when winget is
absent), enables `bcdedit /set dtrace on`, and reports
`reboot_required: true`. Installed + enabled is ready; versions are not
chased. Scripts emit `tid` for estate portability.

### tap

```text
plasma tap list
plasma tap selftest [--rules FILE] [--tap-exe PATH]
plasma tap run [--providers LIST] [--for DURATION] [--max-matches N] [--out-dir DIR] [--events FILE]
plasma tap etwti [--probe] [--for DURATION] [--events FILE]
plasma tap etwti --verify-broker PATH
plasma tap etwti --ingest JSONL --events FILE [--max-rows N]
plasma tap collect --matches FILE --events FILE [--host H]
```

Bounded live ETW window. `--providers` accepts a comma list or group:
`gap` (powershell, wmi, dns), `kernel` (kernel-process, kernel-file,
kernel-registry), plus `dotnet`, `schannel`, `etwti`, explicit opt-in
`kernel-network` (silent on Server 2022 user traces) and full provider names.
The tap summary includes per-provider `provider_events` counts. Kernel providers are consumed from an elevated user-mode
session (no driver) with narrowed keywords; matches normalise to process /
image_load / network / registry / file events. Exit 3 = the session could
not start (no admin rights, or ETW-TI gated without an ELAM/PPL consumer).
`tap etwti` is a read-only eligibility report (provider present, admin,
process protection level, eligible); `--probe` opens a bounded ETW-TI trace.
`--verify-broker PATH` checks a candidate ELAM/PPL broker executable
(SHA-256, Authenticode, signer/EKU, ELAM-EKU candidacy; exit 2 when signed
state is known but not valid). `--ingest JSONL --events FILE` validates and
normalises tap-format ETW-TI match rows written by an external PPL broker
(other providers/malformed rows rejected, content dedupe). Rule files accept
an optional 8th `exclude` field (`;`-separated substrings) to suppress known
benign paths such as `\_MEI`; Kernel-File rules match CreateNewFile (event 30)
because event 12 also fires on opens. `kernel-network` remains opt-in and
silent on Server 2022 user/classic traces (only ETW meta events were delivered).

### state

```text
plasma state machines
plasma state audit [--root PATH]
```

`machines` prints every explicit and implicit workflow state machine (name,
states, initial/terminal states, transitions). `audit` is read-only: it
checks `state/update.json`, `enforce-journal.jsonl`, `blocklist.json`,
`inbox.json`, `jobs/jobs.json`, `edge-follow-state.json`,
`watch-heartbeat.json`, `edgepush-state.json`, `selfprotect-state.json` and
`indicators.json` under `--root` for unknown states, malformed rows and a
broken heartbeat digest chain; exit 2 when any issue is found.

### selfprotect

```text
plasma selfprotect status [--root PATH] [--binary PATH]
plasma selfprotect apply [--apply] [--root PATH] [--binary PATH] [--reason TEXT]
plasma selfprotect undo [--apply] [--root PATH] [--reason TEXT]
```

Tamper protection for Plasma's own state root and binary. On Windows `apply`
restricts the root and bounded contents to SYSTEM and BUILTIN\Administrators
via SIDs (DirectorySecurity/FileSecurity, inheritance disabled), saving the
previous SDDLs; `undo` restores the saved DACL (icacls `/reset` fallback).
On POSIX it enforces 0700/0600. `apply` records the executable SHA-256
baseline; `status` compares it, reports ACL non-admin writers and reads
Authenticode status (self-signed untrusted roots show `UnknownError`).
Dry-run by default, journaled in `selfprotect-journal.jsonl`, state in
`selfprotect-state.json`. `posture` reports a `tamper_protection` control and
`state machines` includes `self_protect`.

### deep

```text
plasma deep persistence [--json-out FILE] [--cap N]
```

One bounded pass over every auto-start location with Authenticode status.

### watch / notify

```text
plasma watch once [--canary-account ACCOUNT...]
plasma watch loop --every SECONDS [--canary-account ACCOUNT...]
plasma notify show [--root PATH]
plasma notify test [--root PATH] [--host NAME]
```

`watch` = health + drift + canaries + new alerts + chains → verdict; exits
non-zero when findings exist. Configured canary accounts live in
`config.json` under `canary.accounts`; `--canary-account` overrides them for
one invocation. `notify` validates and tests delivery channels.

### swarm / edge / posture

```text
plasma swarm scan --events FILE [--window N] [--short-window N] [--max-rows N] [--host H]
plasma swarm estate --ledger ESTATE.json
plasma swarm indicators --findings findings.json [--sign-key PEM] [--verify-key PEM]
plasma edge ingest LOG --events FILE [--host H] [--fmt auto|combined|json] [--max-lines N] [--trusted-proxy CIDR ...] [--root R]
plasma edge scan --events FILE [--window N] [--max-rows N]
plasma edge follow LOG [--root PATH] [--host H] [--fmt F] [--window N] [--trusted-proxy CIDR ...] [--loop --interval S] [--no-ingest]
plasma edge blocklist list|add VALUE [--reason R] [--score N] [--ttl MIN]|remove VALUE|expire [--root PATH]
plasma edge blocklist export [--format cidr|nginx|modsecurity|iis|haproxy|crowdsec|cloudflare|aws_waf|nftables|ipset|json] [--root PATH]
plasma edge blocklist push [--target NAME[,NAME]] [--apply] [--reason TEXT] [--root PATH]
plasma edge blocklist verify [--target NAME] [--root PATH]
plasma edge blocklist restore --target NAME [--apply] [--root PATH]
plasma edge blocklist targets [--root PATH]
plasma posture [--root PATH] [--offline]
plasma watch heartbeat [--root PATH] [--max-age MIN] [--write]
plasma enforce expire [--apply] | enforce renew --id N [--minutes M]
plasma enforce run ... [--indicators indicators.json --indicators-key PUB.pem]
plasma estate sync ... [--sign-key PRIVATE.pem]
plasma eval swarm [--name SCENARIO ...]
plasma eval adversary [--run-id ID] [--techniques LIST] [--apply] [--clean]
plasma eval adversary --score --matches FILE [--baseline FILE] [--techniques LIST]
plasma eval soak [--events N] [--rounds N] [--seed N] [--keep-dir DIR]
```

Swarm-shaped behaviour for autonomous attack tools: host detectors read the
bounded store tail; estate detectors read the merged hash-sealed count
ledger; edge detectors read ingested access-log rows. `blocklist push`
reconciles the active blocklist into `config.json` `blocklist.targets`
(nginx, modsecurity, haproxy, haproxy_runtime, crowdsec, crowdsec_lapi,
windows_firewall, iis, cloudflare, aws_waf): dry-run by default,
deterministic content, atomic write + backup + test/reload rollback for file
targets, diff + read-only verification for firewall/appcmd/runtime/API
targets, kill-switch gated, state in `edgepush-state.json`, journal in
`edgepush-journal.jsonl`. Remote/API targets send only deltas (secrets from
`api_key`/`api_token` fields, `*_file` or env vars; never in state/journal);
`modsecurity` writes chunked `@ipMatch` SecRules, `haproxy_runtime` maps
exact IPs over the Unix admin socket (CIDRs reported skipped, unmanaged
entries untouched), `crowdsec_lapi` uses alerts/decisions, `cloudflare`
manages comment-prefixed list items, `aws_waf` updates WAFv2 IPSets with
SigV4 and optimistic-lock retry. `eval adversary` stages reversible tagged
techniques and scores tap matches against expected rules/baseline; `eval
soak` runs bounded-tail synthetic soak rounds.
`verify` is a read-only drift check (exit 0 in sync, 2 drifted/missing, 1
config error); `restore --apply` puts the previous applied state back;
`enforce` auto-syncs configured targets after an automatic `block_ip`,
auto-undo and renewal. `posture` reports readiness across detect, deceive,
contain and treat (with `telemetry_depth` and `blocklist_push` controls). See
[Swarm defence](swarm-defense.md).

### canary

```text
plasma canary deploy [--dir PATH] [--randomize|--no-randomize] [--subdir NAME]
plasma canary verify
plasma canary status
plasma canary token create --kind dns --domain SUFFIX [--out PATH]
plasma canary token create --kind http --base-url URL [--out PATH] [--name NAME]
plasma canary token create --kind credential --base-url URL [--out PATH] [--name NAME]
plasma canary token list
plasma canary token remove ID [--delete-artifact]
plasma canary serve [--host 127.0.0.1] [--port 8088] [--max-requests N]
plasma canary collect [--since MINUTES] [--max-events N]
plasma canary hits [--last N]
plasma canary sysmon [--domain SUFFIX...] [--apply]
plasma canary registry deploy [--hive HKCU|HKLM] [--count N]
plasma canary registry list
plasma canary registry remove ID
plasma canary shield status
plasma canary shield install [--apply --plan ID --reason TEXT]
plasma canary shield uninstall [--apply --plan ID --reason TEXT]
plasma canary shield sweep [--since-minutes N] [--apply --reason TEXT] [--max-kills N]
plasma canary pipe deploy [--count N]
plasma canary pipe list
plasma canary pipe remove ID
plasma canary pipe serve [--apply --reason TEXT] [--max-kills N] [--max-connections N]
plasma canary pipe install [--apply --plan ID --reason TEXT]
plasma canary pipe uninstall [--apply --plan ID --reason TEXT]
plasma canary pipe status
```

File canaries are realistic decoys with randomized subdirectories and names
by default; the body never identifies itself. `verify` reports missing or
modified files at score 10. DNS tokens are unique hostnames matched from
Sysmon EID 22; `canary sysmon --apply` writes a narrow `DnsQuery` include
and hot-reloads it. HTTP tokens are `.url` shortcuts served by the local
collector; hits are written to `<root>/canary-hits.jsonl`. `watch` (or
`canary collect`) turns DNS/HTTP hits into `source="canary"` event-store
alerts, deduplicated across sweeps.

Registry canaries are decoy keys under `Software\PlasmaDecoy` in HKCU or
HKLM. `canary shield install` adds only the recorded canary basenames and
registry fragments to a narrow Sysmon `FileCreate`/`FileDelete`/
`RegistryEvent` include, then registers a one-minute SYSTEM task. The sweep
verifies the live PID/image, refuses protected/trusted processes, kills a
process that creates/deletes/registry-writes a canary, and journals the
decision. Reads do not trigger; a pure in-place overwrite is detected by
`canary verify` as a hash change without process attribution.

Named-pipe canaries are decoy pipes. `canary pipe install` registers a
SYSTEM listener at boot; a client that connects is identified by PID and
killed after the same protected/trusted checks. Enumeration alone is not a
connection and is not killed. Decisions are written to
`<root>/canary-pipe-journal.jsonl`; `canary pipe status` reports live
connection and kill counters while the task runs. The listener is user-mode,
not a driver.

### intercept

```text
plasma intercept status
plasma intercept rules list
plasma intercept rules add --file FILE
plasma intercept rules remove RULE_ID
plasma intercept evaluate [--events FILE] [--max-rows N] [--out FILE]
plasma intercept apply RULE_ID [--apply --plan ID --reason TEXT]
plasma intercept protect-canary [--prefix PATH] [--apply --plan ID --reason TEXT]
plasma intercept rollback --id ID [--apply --plan ID --reason TEXT]
```

Deterministic policy at native gates. `evaluate` is the shadow phase: it
reports `would_block` without changing the host. `protect-canary` adds an
NTFS deny/audit ACL to the canary manifest. `apply` brokers `acl` and
`firewall` rules. The MCP tool-call gateway evaluates `agent_tool_call`
rules before policy and handlers. Every apply is dry-run first, plan-gated,
payload-bound, journaled and reversible.

`acl` rollback restores the prior SDDL; `firewall` rollback removes the
named rule. AppLocker and ASR remain under `plasma prevent`.

### memory

```text
plasma memory scan --pid PID...
plasma memory scan --pname NAME...
plasma memory scan --all [--timeout SECONDS]
plasma memory scan ... [--deep] [--dump] [--scanner 64|32]
plasma memory triage [--since-minutes N] [--min-score S] [--max-targets N] [--no-deep]
plasma memory status
plasma memory list
```

Bounded, on-demand HollowsHunter/PE-sieve scan for hollowed or replaced
PEs, reflective DLLs, shellcode, code patches and IAT hooks. The scanner is
SHA-256 pinned and refuses a mismatched binary. Findings become
`source="memory"` alerts. `--dump` is explicit, local and refused with
`--all`; no dumps are produced by default. Managed .NET JIT shellcode
observations are suppressed from the alert stream. `triage` scans only PIDs
selected by injection- or credential-shaped alerts in the recent window.

Exit 0 = clean, 2 = findings, 1 = input/tool error.

### investigate

```text
plasma query [--spec JSON|FILE] [FILTERS] [--since 1h] [--count-by FIELD] [--out FILE]
plasma tree [--pid PID | --process NAME] [--depth N] [--max-rows N]
plasma summarize [--since 1h] [--limit N] [--rare-max N]

plasma case open NAME [--host H] [--title TEXT] [--note TEXT]
plasma case list
plasma case add NAME [FILTERS] [--spec JSON|FILE]
plasma case note NAME TEXT
plasma case timeline NAME
plasma case report NAME [--out FILE]
plasma case seal NAME
plasma case verify NAME

plasma detect validate --rules FILE
plasma detect test [--cases FILE]
plasma detect diff --old FILE --new FILE
plasma detect replay --events FILE [--rules FILE] [--max-rows N]
```

Typed, bounded investigation over the local JSONL store. `query` refuses
unknown fields; `tree` uses only explicit `pid`/`ppid` edges; `summarize`
returns a capped digest. A case collects selected rows and notes, renders a
report and seals every artifact with SHA-256. `detect` compiles rule regexes,
compares rule sets and replays chains over a capture. See
[Investigation](investigate.md).

### drift

```text
plasma drift record QUESTION [--root PATH] [--canary ACCOUNT...]
plasma drift score  QUESTION [--root PATH]
plasma drift list   [--root PATH]
```

`record` snapshots; `score` diffs (exit 2 on drift, 1 on collection error).

### chain / store / coverage

```text
plasma chain score --events FILE [--window SECONDS] [--max-rows N]
plasma store rotate  --events FILE [--max-mb N] [--keep N]
plasma store compact --events FILE [--out FILE]
plasma store stats   --events FILE
plasma coverage [--sensors DIR]
```

Chains scan the tail; store commands keep the diary bounded; coverage
reports ATT&CK coverage incl. blind spots.

### observe

```text
plasma observe attest|sketch|edges|explain|pslogs|attackmap|...
```

Read-only self-knowledge questions (identity surface, logon edges, network
edges, PowerShell logs, attack map). `attest` includes the blind check.

## Desk-side commands

### fleet

```text
plasma fleet pull      --inventory FILE --case NAME [--cap N] [--window SECONDS] [--canary ACCOUNT...]
plasma fleet correlate --case NAME [--window SECONDS]
plasma fleet report    --case NAME
```

Correlates lateral hops, shared indicators, canaries and blind hosts.

### estate

```text
plasma estate build    --events FILE [--out FILE] [--window MIN] [--max-rows N] [--host NAME] [--role ROLE]
plasma estate merge    (--ledgers FILE... | --dir DIR) --out FILE [--max-age MIN]
plasma estate findings --ledger FILE [--threshold N] [--baseline FILE] [--max-identity-age MIN]
plasma estate sync     --inventory FILE --out-dir DIR [--window MIN] [--workers N]
                       [--threshold N] [--max-age MIN] [--role ROLE]
                       [--baseline FILE] [--max-identity-age MIN] [--loop] [--interval SECONDS]
plasma estate status   --ledger FILE
```

The estate edge ledger: each host reduces its own store to a small hash-sealed
identity ledger, the desk merges the newest ledger per host and correlates
user/source/hash fan-out, stale hosts and new host edges. Coverage findings
(`estate_identity_blind`, `estate_identity_unverified`, `estate_no_telemetry`,
`estate_kerberos_blind`, `estate_identity_stale`) separate a quiet estate from
a blind or unverified identity feed, and `status` reports `coverage.unknown`
for hosts whose ledger predates coverage blocks. `--max-identity-age` defaults to 180
minutes. `sync` is the continuous form; `--loop` runs until stopped. See
[Estate edge ledger](estate-ledger.md).

### actuate / playbook

```text
plasma actuate apply <action> [--target T] --reason TEXT [--apply --plan ID]
plasma actuate undo  --id ID [--apply]
plasma actuate journal [--last N]
plasma actuate apply --list
plasma playbook list
plasma playbook apply <name> [--target T] --reason TEXT [--apply --plan ID]
plasma playbook undo  --id ID [--apply]
```

`--apply` requires `--plan` from a seen dry-run of the same action + target.

### enforce

```text
plasma enforce run [--root DIR] [--apply | --dry-run]
plasma enforce status
plasma enforce pending
plasma enforce approve --id ID [--apply]
```

Tier 0 prevention: findings become allowlisted, reversible containment.
Armed by default but narrow: `snapshot` + `kill_process` at score 9+, a
2-action per-run cap and a 30-minute cooldown; isolation and every other
action require approval. The policy still gates each action. The installer
registers `PlasmaWatch`, which runs `plasma watch once --enforce` at boot
and every 5 minutes.

### protect

```text
plasma protect status
plasma protect protected
plasma protect arm [--apply-prevention --reason TEXT]
plasma protect disarm [--reason TEXT]
```

Inspect or change the measured posture. `arm` writes the measured
enforcement block; `disarm` sets `enabled: false` and `mode: "dry-run"`.
`protected` lists the services, processes, accounts and paths the response
layer refuses to touch.

### prevent

```text
plasma prevent status
plasma prevent posture
plasma prevent cfa [--mode off|audit|block] [--apply --plan ID --reason TEXT]
plasma prevent network [--mode off|audit|block] [--apply --plan ID --reason TEXT]
plasma prevent driver-blocklist [--off] [--apply --plan ID --reason TEXT]
plasma prevent applocker [--mode audit|enforce] [--allow-path P]... [--apply --plan ID --reason TEXT]
plasma prevent egress --allow IP[:PORT]... [--apply --plan ID --reason TEXT]
plasma prevent asr --ids GUID[,GUID] [--action Audit|Enabled|Disabled] [--apply --plan ID --reason TEXT]
plasma prevent lsa [--off] [--apply --plan ID --reason TEXT]
plasma prevent rollback --id ID [--apply]
```

Tier 1 prevention through Windows enforcement points. Every control is
dry-run first, plan-gated, verified, journaled and undoable by id.
AppLocker defaults to audit; egress requires an explicit allowlist; ASR needs
Defender; LSA takes effect after a reboot. `posture` is read-only and reports
WDAC, Controlled Folder Access, Network Protection, the vulnerable driver
blocklist, ASR counts and tamper protection. `cfa`, `network` and
`driver-blocklist` are opt-in, plan-gated and rollbackable; WDAC stays
read-only.

### update

```text
plasma update check [--repo OWNER/NAME] [--token-env VAR]
plasma update apply [--bin PATH] [--root PATH] [--allow-unsigned]
plasma update auto [--root PATH] [--ring canary|broad|rollback]
                   [--check-only] [--force] [--allow-unsigned] [--no-notify]
```

Anonymous against the public repo; signature-pinned. `update auto` is the
measured self-update path: it respects the deployment ring, the 02:00–05:00
maintenance window, the 24-hour canary hold, the kill switch and one-at-a-
time locking. The installer registers `PlasmaUpdate` to run it daily;
`--no-autoupdate` disables it.

### control (agent trust layer)

```text
plasma control policy show|set
plasma control approvals list|approve|deny
plasma control audit tail|verify
plasma control killswitch status|on|off
plasma control tenants list|add|remove
```

`policy set` accepts `--autonomy assist|supervised|autonomous`, `--deny`,
`--allow`, `--max-actions`, `--max-hosts` and `--allow-critical`.
`audit verify` exits 2 if the hash chain is broken. Approvals are single-use
and bound to the tool and argument hash.

### mcp

```text
plasma mcp serve [--root PATH]
```

MCP over stdio. Twenty typed tools; mutating tools return a dry-run plan and
approval reference, never an execution. See
[Agent-native operation](agent-native.md).

### serve

```text
plasma serve [--host 127.0.0.1] [--port 9999] [--api-key KEY]
             [--api-key-file FILE] [--root PATH] [--read-only]
             [--tls-cert FILE --tls-key FILE] [--timeout SECONDS]
             [--max-body BYTES] [--max-output BYTES] [--no-audit] [--quiet]
```

The full CLI over an authenticated HTTP API. `POST /v1/exec` takes an argv
list and runs it through the real parser; `GET /v1/commands` returns the
command tree. The default bind is loopback; a non-loopback bind refuses the
known default key `plasmaplasma` unless `--allow-insecure-default-key` is set.
Use `--api-key-file` or
`PLASMA_SERVE_API_KEY` in production. `--read-only` refuses every mutating
command. Every call is written to `<root>/serve/audit.jsonl`. See
[HTTP API](serve.md).

### evidence

```text
plasma evidence export [--framework cbn ndpa pci iso27001] [--out FILE]
```

Writes a JSON control matrix and a Markdown companion.

### assurance

```text
plasma assurance sbom [--out FILE]
plasma assurance safety-case [--out FILE]
plasma assurance support-bundle [--out FILE]
plasma assurance notices
```

## Deployment rings

```text
plasma ring status
plasma ring assign HOST [--ring canary]
plasma ring promote RING
plasma rollback [--bin PATH]
```

### manifest / bundle

```text
plasma manifest create --dir DIR [--version X]
plasma manifest verify --dir DIR
plasma bundle build    [--out DIR] [--engines DIR] [--platform NAME]
```

Integrity tooling for the embedded payload.

## Common environment variables

| Variable | Used by |
|---|---|
| `PLASMA_GITHUB_TOKEN` | optional token for private forks |
| `PLASMA_SIGNER_THUMBPRINTS` | override the pinned update signers |
| `PLASMA_TG_TOKEN` | Telegram alert token (via `notify.json` `token_env`) |
| `WS1PW`, `WS2PW`, … | fleet inventory `password_env` values |

## Enterprise additions (2.3.0+)

```text
# ITDR: offline identity graph, privileged paths, response plans, sealed report
plasma enterprise itdr --action scan --path identity.json [--apply --private-key key.pem]
plasma enterprise itdr --action status [--public-key key.pem]

# SBOM: CycloneDX/SPDX/software list + offline feed + KEV/EPSS priority
plasma enterprise sbom --action scan --path sbom.json --file feed.json \
  [--kev kev.json] [--epss epss.csv] [--criticality 1.5] [--apply --private-key key.pem]
plasma enterprise sbom --action status [--public-key key.pem]

# HA SQLite queue: init, enqueue, claim, heartbeat, complete, cancel, stats, status, lease
plasma enterprise ha --action init
plasma enterprise ha --action enqueue --extra '{"job":"scan"}' [--idempotency-key KEY]
plasma enterprise ha --action claim --name worker-1 [--timeout 60]
plasma enterprise ha --action heartbeat --target JOB --name worker-1
plasma enterprise ha --action complete --target JOB --name worker-1 --value ok --extra '{"ok":true}'
plasma enterprise ha --action lease --target leader --name node-a

# Conditional SOAR playbooks (dry-run by default; approve steps pause until approved)
plasma enterprise playflow --action list
plasma enterprise playflow --action run --name phishing-triage --extra '{"severity":"high"}'
plasma enterprise playflow --action run --name phishing-triage --extra '{"severity":"critical"}' --apply --value approved
plasma enterprise playflow --action runs --limit 20

# Supply chain: in-toto/SLSA attestation, verification, CycloneDX SBOM
plasma enterprise supply --action attest --path ARTIFACT [--private-key key.pem] [--apply]
plasma enterprise supply --action verify --path supply/attestation.json [--public-key key.pem]
plasma enterprise supply --action sbom --path packages.json [--name plasma] [--value 2.4.0] [--apply]

# Ecosystem: Terraform/Ansible/Helm/Actions templates; signed local catalog
plasma enterprise ecosystem --action templates --out DIR [--name terraform|ansible|helm|github-actions]
plasma enterprise ecosystem --action publish --path package.json [--private-key key.pem]
plasma enterprise ecosystem --action catalog [--public-key key.pem]
plasma enterprise ecosystem --action install --name PKG [--value VERSION] [--out DIR] [--public-key key.pem]

# Multi-tenant/MSP isolation and quotas
plasma enterprise tenant --action create --name "Acme Corp" [--value plan] [--extra '{"max_bytes":52428800,"max_events":100000}']
plasma enterprise tenant --action list
plasma enterprise tenant --action token --target TENANT
plasma enterprise tenant --action auth --value TOKEN
plasma enterprise tenant --action suspend|resume --target TENANT
plasma enterprise tenant --action usage --target TENANT
plasma enterprise tenant --action summary
```
