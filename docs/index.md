<div class="raft-hero" markdown="0">
<p class="raft-eyebrow">Windows EDR &middot; v2.4.0</p>
<h1>No log lake.<br>No cloud.<br>No blind trust.</h1>
<p class="raft-lede">Plasma keeps the telemetry on the box, answers questions with a
121M on-device model, and makes every response named, journaled, and reversible.
The endpoint can explain itself &mdash; without shipping its diary anywhere.</p>
<div class="raft-actions">
<a class="raft-btn primary" href="getting-started/">Get started</a>
<a class="raft-btn" href="https://github.com/DrOlu/plasma/releases/latest">Download v2.4.0</a>
<a class="raft-btn" href="agent-native/">Agent-native operation</a>
</div>
<div class="raft-badges">
<span class="raft-badge">94.6% rollup coverage</span>
<span class="raft-badge">13 reversible actions</span>
<span class="raft-badge">25 baseline rules</span>
<span class="raft-badge">1437 tests</span>
<span class="raft-badge">Signed MSI + SHA256SUMS</span>
</div>
</div>

<div class="raft-grid">
<div class="raft-card"><div class="swatch yellow">SENSORS</div><div class="body">
<h3>Everything stays on the box</h3>
<p>Sysmon, WHIDS gene rules, identity Event Log API, a gap + kernel ETW tap, persistence probes, canaries and DTrace &mdash; normalised into one strict JSONL contract.</p>
</div></div>
<div class="raft-card"><div class="swatch cyan">ON-DEVICE</div><div class="body">
<h3>A 121M model that refuses</h3>
<p>Frozen neuralOS instance picks from a closed menu of probes and says <em>unknown</em> when it is &mdash; no cloud round-trip, no hallucinated answer.</p>
</div></div>
<div class="raft-card"><div class="swatch cyan">ORCHESTRATION</div><div class="body">
<h3>neuralOSd in front</h3>
<p>An optional local orchestrator with 20 typed probes, a refusal gate and a signed envelope. The model proposes; the operator applies. <a href="neuralosd/">Read the guide</a>.</p>
</div></div>
<div class="raft-card"><div class="swatch pink">RESPONSE</div><div class="body">
<h3>Reversible by construction</h3>
<p>Plan-gated actions with single-use approvals, a hash-chained provenance ledger, a kill switch and undo for every change.</p>
</div></div>
<div class="raft-card"><div class="swatch yellow">PREVENTION</div><div class="body">
<h3>Off until you arm it</h3>
<p><code>enforce</code> contains in seconds; <code>prevent</code> configures AppLocker, firewall egress, ASR, LSA, CFA, Network Protection and the driver blocklist. Dry-run first, journaled, rollbackable &mdash; no Plasma kernel driver.</p>
</div></div>
</div>

<div class="raft-strip">Detects always. Contains only when armed. Blocks only through Microsoft's own enforcement points.</div>

## Quick start

```powershell
# 1. download the current release binary
#    https://github.com/DrOlu/plasma/releases/latest

# 2. install (intelligent mode choice: FULL or MINIMAL)
.\plasma-2.4.0-windows-x64.exe install

# 3. verify
plasma health
plasma identity pull --events C:\ProgramData\Plasma\data\events.jsonl --since 60
plasma watch once

# 4. optional: see what prevention would do (nothing is applied)
plasma enforce run
plasma prevent status
plasma prevent posture
plasma query --kind alert --min-score 0.7 --since 24h
```

Every command prints JSON and uses meaningful exit codes, so it composes
with Task Scheduler, cron or another agent.

### Package managers

Scoop is live now:

```powershell
scoop bucket add plasma https://github.com/DrOlu/scoop-bucket
scoop install plasma/plasma
```

Winget package `DrOlu.Plasma` 2.4.0 has been submitted to
`microsoft/winget-pkgs` and is pending Microsoft review. Once accepted:

```powershell
winget install --id DrOlu.Plasma --exact
```

Chocolatey: the `plasma-edr` 2.4.0 package has been pushed to the
Chocolatey community repository and is pending moderation. Once approved:

```powershell
choco install plasma-edr -y
```

All three install the `plasma` CLI. Run `plasma install` from an elevated
PowerShell to provision sensors and services.

## Enterprise deployment

Planning an AD-domain rollout? Start with [Enterprise deployment](enterprise-deployment.md):
prerequisites, GPO/SCCM/Intune install, configuration, fleet desk, canary shield,
validation, operations and troubleshooting.

## PDF guides

The same material as printable, offline documents:

- [Plasma Product Guide (PDF, 20 pages)](Plasma_Product_Guide.pdf) — architecture,
  detection, the frozen 18-probe menu, agent-native control plane, enterprise
  platform, host assessment and the honest limits.
- [Plasma Operations Guide (PDF, 17 pages)](Plasma_Operations_Guide.pdf) —
  install and upgrade, daily operations, the frozen 18-probe menu, host
  assessment, enterprise operations, fleet, response runbooks, backup and
  air-gap, troubleshooting and verification.

Both are built for Plasma 2.4.0 and published in the site root.

## Why it's different

Commercial EDR ships every event to a central lake and asks you to trust the
vendor's console. SIEM does the same one layer up. Plasma starts from the
opposite question: **what can one machine answer about itself, honestly,
without sending its diary anywhere?**

| Every other EDR / SIEM | Plasma |
|---|---|
| Streams events to a vendor cloud | Normalizes them **on the box** into one local JSONL contract |
| Central lake required for correlation | A desk pulls bounded tails and correlates **only when asked** |
| Model in the cloud decides | A 121M **on-device** model picks from a **closed menu of probes** |
| Response is a vendor API call | Response is **named, allowlisted and dry-run first**; containment is policy-gated; prevention uses Windows enforcement points |
| "Trust us" | Manifest digests, SHA256SUMS, pinned signer thumbprints, and a refusal gate |

## The layers

```text
SENSORS            Sysmon · WHIDS gene rules · Security-log identity ·
                   ETW tap · deep persistence probe · canary tokens · memory scan
EXTENSIONS         plugin sensors · detectors · responders (signed process ABI)
        │
        ▼  one strict event contract (events.jsonl, on the box)
ON-DEVICE BRAIN    frozen neuralOS instance — 18 probes, refuse-if-unknown
        │
        ▼  optional: local model + refusal gate + 20-probe menu
ORCHESTRATOR       neuralOSd — plan/apply/undo over the same typed tools
        │
        ▼  pull-based answers over WinRM/SSM, never a standing server
DESK               status · ask · query · tree · summarize · case ·
                   drift · chains · coverage · fleet ·
                   watch + alerts · plan-gated response (actuate)
        │
        ▼  measured, policy-gated, journaled
PROTECTION         enforce (snapshot + kill at 9+, approval for the rest) ·
                   prevent (AppLocker, egress, ASR, LSA, CFA, Network Protection) ·
                   intercept (NTFS ACL, firewall, agent gateway)
```

## Estate-wide correlation

The estate edge ledger is the standing counterpart to fleet cases: hosts ship
hash-sealed counts, the desk merges and correlates them, and no event diary moves.

| Finding | Score | Rule |
|---|---|---|
| `estate_user_fanout` | 9 | one account on many hosts, with a source address shared across at least two |
| `estate_user_fanout` | 7 | same-name pattern without a shared source — verify |
| `estate_source_fanout` | 9 | one source address across many hosts |
| `estate_stale_host` | 8 | ledger older than `--max-age` |
| `estate_hash_fanout` | 8 | the same file hash on many hosts |
| `estate_new_host_edge` | 7 | user/host pair absent from the baseline |
| `estate_identity_blind` | 9 | identity pull failed, or the feed stopped inside the window |
| `estate_identity_unverified` | 7 | other telemetry flowed but there is no identity evidence |
| `estate_no_telemetry` | 8 | the host reported zero rows |

```powershell
plasma estate sync --inventory inventory.json --out-dir C:\PlasmaEstate --loop
plasma estate findings --ledger C:\PlasmaEstate\estate.json
```

See [Estate edge ledger](estate-ledger.md).

## Plugins

Plasma plugins are **bounded external processes with a signed manifest and an
NDJSON contract** — the same pattern already used for Sysmon, WHIDS, the ETW
tap and DTrace. They can be written in any language and installed without
rebuilding Plasma.

| Kind | What it contributes | Command |
|---|---|---|
| Sensor | PlasmaEvents from an app, log or agent | `plasma plugin run` |
| Detector | Findings over a bounded event tail | `plasma plugin run` |
| Responder | Named actions with preview/apply/rollback | `plasma plugin act` |
| Exporter | Reserved for plugin-driven outbound sinks | — |

The core validates every record, stamps the source, quarantines garbage and
keeps ownership of the event store and the response plan gate. Plugins never
write `events.jsonl` directly and never get a shell.

```powershell
plasma plugin new acme --kind sensor --out C:\build
plasma plugin keygen --out keys
plasma plugin sign --plugin C:\build\acme --key keys\plugin-private.pem
plasma plugin install C:\build\acme --pubkey keys\plugin-public.pem --enable
plasma plugin run acme --max-events 100
```

Inbound adapters bring other systems in: `plasma ingest jsonl|evtx|webhook`.
Outbound adapters push bounded batches: `plasma export webhook|syslog`.
See [Plugins](plugin-api.md) for the manifest, protocol, lifecycle, security
model and schemas.

## What's new in 2.4.0

- **18-probe frozen menu.** Eight read-only artifact probes now answer questions over saved assessment, SBOM/exposure, ITDR, fleet/HA queue, SOAR playbook, supply-chain, tenant and enterprise state — with the same frozen 121M weights and no new data lake.
- **Integrity and parity.** Sealed reports/attestations are verified with canonical JSON and report `integrity_valid`; missing state is `configured:false` with a hint; Python and PowerShell bridges return parity digests and never write to the state tree. HA queue mutations mirror a compact `state/ha-status.json` read model.
- **Selection quality.** Narrow model schemas plus exact triggers lift the golden selection matrix to 35/35 on the shipped needle3 engine, including grounded arguments; direct probe CLI accepts full validated filters via `--root`.
- **Tests.** 1437 collected, 1400 passed, 37 skipped by default (all 35 engine selection tests pass with weights); ruff clean; bandit 0 medium/high. 333 served commands.

## What's new in 2.3.0

- **ITDR and exposure.** `plasma enterprise itdr` builds a bounded identity graph from offline exports, finds privileged paths and MFA/stale/service-account risks with approval-gated response plans. `plasma enterprise sbom` parses CycloneDX/SPDX SBOMs, matches the offline vulnerability feed and ranks findings with KEV/EPSS and asset criticality.
- **HA, SOAR and supply chain.** WAL-mode SQLite queue with atomic claims/leases/retries (`enterprise ha`), conditional multi-step playbooks with approval gates (`enterprise playflow`), and in-toto/SLSA-style attestations plus CycloneDX SBOM generation and verification (`enterprise supply`).
- **Ecosystem and MSP.** Terraform/Ansible/Helm/GitHub Actions templates, a signed local package catalog with per-file digest verification, and multi-tenant scopes/tokens/quotas (`enterprise ecosystem`, `enterprise tenant`).
- **Boundaries.** Signed kernel/ELAM driver, third-party penetration test, SOC 2 Type II, FIPS validation, live vendor certification and real-cluster soak remain external work.
- **Tests.** 1408 collected, 1387 passed, 21 skipped; ruff clean; bandit 0 medium/high. 333 served commands.

## What's new in 2.2.0

- **Host security assessment.** New `plasma assess` group: bounded Windows/Linux/macOS inventory, configuration/misconfiguration findings, offline signed vulnerability-exposure matching, local attack-path graph, opt-in safe TCP/TLS checks and sealed risk reports with remediation.
- **No exploitation.** Passive-first, loopback-default active checks with allowlists; no payloads, credential guessing or LLM offensive agent.
- **Tests.** 1393 collected, 1372 passed, 21 skipped; ruff clean; bandit 0 medium/high. 326 served commands.

## What's new in 2.1.0

- **Identity and HA hardening.** Real OIDC authorization-code + PKCE login with JWKS verification, SCIM 2.0 Users endpoints, fleet worker leases/heartbeats/reclaim, connector retry spool, Linux/macOS process snapshot collector and hardened Kubernetes manifests.
- **Tests.** 1385 collected, 1364 passed, 21 skipped; ruff clean; bandit 0 medium/high.

## What's new in 2.0.0

- **Code and security review.** Four more implicit state machines (`fleet_job`, `quarantine_item`, `policy_bundle`, `worm_chain`), atomic fleet-job claims, policy rollback restoring config snapshots, fail-closed USB policy apply, bounded evidence reads, legal-hold-aware retention, diagnostics secret redaction, console security headers, safer Kubernetes defaults and input edge-case fixes.
- **Tests.** 1377 collected, 1356 passed, 21 skipped; ruff clean; bandit 0 medium/high. 318 served commands.

## What's new in 1.40.0

- **Enterprise platform.** New `plasma enterprise` group: RBAC/SSO metadata/SCIM/break-glass and web console, signed policy-as-code with drift/rollback, SIEM/SOAR/ITSM/chat connectors with OCSF/OTel rendering, durable fleet jobs, quarantine/evidence custody, STIX/MISP/TAXII threat intel, Entra/Okta/M365/AWS/GCP normalisation, compliance WORM/legal hold, AES-256-GCM state encryption and air-gap bundles.
- **Kubernetes.** Admission webhook for Pods, runtime audit sensor (`k8s_exec`, RBAC, secrets, anonymous writes) and signed SLSA-style image provenance with registry digest verification.
- **Governance and supportability.** CI/STIG-style baseline checks, patch exposure, detection CI (shadow/fixtures), Linux auditd and macOS unified-log ingestion, Prometheus metrics, redacted diagnostics, preflight/SLO and AI agent registry with prompt-injection red-team.
- **Tests.** 1369 collected, 1348 passed, 21 skipped; ruff clean. All enterprise paths are unit/CLI tested; no 1.40 live Windows estate run is claimed.

## What's new in 1.39.0

- **Zero-day evidence ladder.** New bounded causal sketch (fixed-size Count-Min/Bloom/motif state, SHA-256 sealed `zeroday-state.json`), surprise scoring, generic write→exec/credential/persistence motifs, score-gated memory proof, harmless honey bait, cross-host LSH behavioural vaccines in the estate ledger, strict edge URL-shape anomaly, agent source→sink taint monitoring and a deterministic analyst brief with optional advisory local-model explanation.
- **No self-poisoning.** `plasma zeroday baseline` learns explicitly; `watch once` scores only when a baseline exists and dedupes candidates. Cold baselines cap novelty at 4.0, pure novelty caps at 6.4, and high conviction requires independent proof.
- **Tests.** 1346 collected, 1325 passed, 21 skipped; ruff clean; bandit 0 medium/high. 300 served commands.

## What's new in 1.38.0

- **Kernel depth and calibration.** Kernel-File now subscribes CreateNewFile (0x1000) and `kf-create-public`/`kf-create-startup` match event 30 (event 12 fired on opens too). Rules gained an optional 8th `exclude` field; `kp-process-from-temp`/`kp-process-from-appdata-temp` exclude `\_MEI` to stop PyInstaller self-process FPs. Live baselines: WS1 25s (1,383 events) and WS2 15s (3,487 events) both produced **0 matches**. `plasma tap etwti --verify-broker PATH` checks Authenticode/EKU/SHA-256; `--ingest JSONL --events FILE` normalises ETW-TI rows from an external ELAM/PPL broker. Kernel-Network remains opt-in/silent on Server 2022 (classic kernel-trace experiment delivered only ETW meta events and was removed).
- **Response breadth.** New edge targets: **ModSecurity** (`@ipMatch` rules with backup/test/reload rollback), **HAProxy runtime socket** (`show map`/`add map`/`del map`), **CrowdSec LAPI** (direct alerts/decisions), **Cloudflare Lists** (managed comment-prefix sync) and **AWS WAFv2 IPSet** (pure-Python SigV4 verified against botocore, optimistic-lock retry). Exports add `modsecurity`, `cloudflare`, `aws_waf`; secrets stay in env/file and never reach state/journals. Live ModSecurity push/verify/restore verified on WS1.
- **Adversary validation and soak.** `plasma eval adversary` stages 10 reversible tagged techniques and scores against expected rules/baseline. Live WS1/WS2: **8/10** detected with **9 kernel rules** hit, **0 unexpected rules**, baseline clean; the two network techniques are the documented Kernel-Network gap. `plasma eval soak` ran 100,000 events (26.42 MB) on WS1 with a 5,000-row tail/window cap, 2.88 s max round and 29 MB peak.
- **Tamper protection.** `plasma selfprotect status|apply|undo` restricts the Windows state root (and bounded contents) to SYSTEM/Administrators via SIDs with saved SDDL/DACL restore, hardens POSIX to 0700/0600, records a binary SHA-256 baseline and reports Authenticode status honestly; live apply/undo verified exact ACL restoration. `posture` adds `tamper_protection`; `state machines` now **24** including `self_protect`.
- **Tests.** 1329 collected, 1308 passed, 21 skipped; ruff clean; bandit 0 medium/high. 289 served commands, 236 capability commands, 26 MCP tools.

## What's new in 1.37.2

- **Live calibration II (validating 1.37.1 on WS1).**
  - **Removed `kp-image-load-temp`.** A 16-second kernel window produced 53 false matches for Plasma's own PyInstaller DLLs extracted under `%TEMP%\_MEI...` (as any PyInstaller/installer app would). Process-start-from-temp/public/AppData-temp and image-load-from-public/downloads remain; 56 tap rules total.
  - **Removed `kr-service-create` and `kr-run-key-delete`.** `Kernel-Registry` CreateKey `RelativeName` for HKLM services is `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\...` (not `CurrentControlSet`; matching `\Services\` alone is noisy) and `DeleteKey` (event 3) has no `KeyName` on Server 2022. Live-verified registry rules: `kr-run-key-create` (`CreateKey` `RelativeName`), `kr-ifeo-create`, `kr-winlogon-create`, `kr-service-imagepath` (`SetValueKey` `=ValueName|ImagePath`).
  - **Live-verified on WS1/WS2 (1.37.1/1.37.2):** kernel ETW window `--providers kernel` enabled 3/3 providers (0 failures), `provider_events` `{Kernel-Process:1738, Kernel-File:37490, Kernel-Registry:2924}`; matches and normalised events for `kr-run-key-create`, `kr-service-imagepath`, `kf-create-public`, and `kp-process-from-temp` (ProcessStart event 1 under Temp). `tap etwti --probe` exits 3; `plasma tap etwti` reports provider present, admin, protection `none`, eligible false. Edge automation pushed/verified/restored a real Windows Firewall rule and nginx target file. WS2 upgraded; `capabilities` 231 commands / 26 tools, `eval swarm` green, `state machines` 23, `state audit` clean.
- **Tests.** 1303 collected, 1282 passed, 21 skipped; ruff clean; bandit 0 medium/high.

## What's new in 1.37.1

- **Live-estate calibration (validating 1.37.0 on WS1 / WS2).**
  - **Kernel-Registry rules match real events.** On Windows Server 2022 `Kernel-Registry` event 5 (`SetValueKey`) carries an empty `KeyName`, so rules keyed on `KeyName` at event 5 could never fire. Rules now use `CreateKey` (event 1, `RelativeName` — verified live) and `DeleteKey` (event 3, `KeyName`) for Run/IFEO/Winlogon/Service key creation and deletion, plus the live `=ValueName|ImagePath` rule; dormant event-5 `KeyName` rules were removed. 59 tap rules total.
  - **Kernel-Network made opt-in.** On Server 2022 a user trace delivered zero `Microsoft-Windows-Kernel-Network` events even with all keywords (confirmed with `logman` + `tracerpt`), so `kernel-network` left the default `kernel` group (`kernel` = kernel-process, kernel-file, kernel-registry); the alias and rules remain for hosts/builds where it emits. The tap summary now reports per-provider `provider_events` counts so an enabled-but-silent provider is visible.
  - **BOM-proof rules and honest exit codes.** `tap.load_rules` reads `utf-8-sig` (PowerShell 5 default UTF-8 writes a BOM); `tap etwti --probe` and `tap run` exit 3 when the ETW session cannot start.
  - **Verified live on WS1:** 4/4 kernel providers enabled (0 failures), `Kernel-Process` ProcessStart/ImageLoad, `Kernel-File` create and `Kernel-Registry` value-write captured and normalised; `tap etwti` reported provider present, admin, protection `none`, eligible false; `tap etwti --probe` exit 3; `edge blocklist push --apply` created a real Windows Firewall rule (`PlasmaBlocklistTest1370` → `203.0.113.9`), `verify` in sync, `restore` removed it and rolled back an nginx target; `state machines`, `state audit`, `capabilities` (231 commands / 26 tools) and `eval swarm` green.
- **Tests.** 1303 collected, 1282 passed, 21 skipped; ruff clean; bandit 0 medium/high.

## What's new in 1.37.0

- **Telemetry depth — driverless kernel ETW, honest ETW-TI path.**
  - **Kernel providers from user mode.** `plasma tap run --providers kernel` subscribes to `Microsoft-Windows-Kernel-Process`, `Kernel-Network`, `Kernel-Registry` and `Kernel-File` from an elevated user-mode session (no driver), with keywords narrowed to process+image, IPv4/IPv6, registry writes and file create/delete. Kernel matches normalise into `process` / `image_load` / `network` / `registry` / `file` PlasmaEvents with mapped pid, ppid, image, destination IP/port, registry path and file path.
  - **57 tap rules, exact field matching, severity priority.** 26 new rules cover execution/image loads from temp/public/downloads, startup-folder file create, shadow-copy delete, Run/IFEO/Winlogon/service value writes, cloud-metadata TCP connect and port 4444; `=field` rules match exactly (`=dport`, `=ValueName`). The tap picks the highest-severity matching rule per event and keeps matches in a bounded severity-prioritised buffer so a storm keeps critical/high matches rather than first arrivals. `--providers` accepts groups `gap` and `kernel`.
  - **ETW-TI readiness.** `etwti` provider alias + 10 match-all Threat-Intelligence rules (remote VM alloc/protect/map, APC, SetThreadContext, remote read/write, suspend, driver load/unload) ship for a PPL-wrapped consumer. `plasma tap etwti [--probe]` reports provider presence, elevation, process protection level (`ProcessProtectionInformation`) and ELAM/PPL eligibility honestly — Plasma ships no kernel driver, so a normal process is reported ineligible.
- **Edge automation — close the loop on the edge node.**
  - **`plasma edge blocklist push|verify|restore|targets`.** Reconciles active blocklist entries into configured `blocklist.targets`: **nginx** (`deny` include, `nginx -t`, reload), **HAProxy** (one value per line for `src -f`), **CrowdSec** (decisions CSV, `cscli decisions import`), **Windows Firewall** (`<rule>*` chunked inbound block rules, verified via `Get-NetFirewallAddressFilter`) and **IIS** (`ipSecurity` diff via `appcmd`, verified via `appcmd list config`). Dry-run by default; atomic writes, backups, test→reload with automatic rollback, kill-switch gate, state + journal. `verify` is a read-only drift check; `restore` rolls a target back.
  - **Closed loop.** `enforce` auto-syncs configured targets after an automatic `block_ip`, auto-undo and lease renewal. New exports: `haproxy`, `crowdsec`, `nftables`, `ipset` (alongside `cidr`, `nginx`, `iis`, `json`). `posture` adds `blocklist_push` and `telemetry_depth` controls.
- **Code review, FP/FN fixes.**
  - **Authentication status.** 4776/4768 successes are no longer counted as failures (or failures as spray success); `estate_spray_success` requires the success to follow failures (ledger failure `first`/`last`).
  - **Edge attribution.** X-Forwarded-For walks right-to-left past trusted proxies (spoofed left-most entries ignored); RFC 7239 `Forwarded: for=` cleaned; non-IP tokens dropped; IPv4-mapped IPv6 normalised; army signatures require at least one 4xx.
  - **Windows and watch.** `_peak_window` floor filtering and inline scan floors stop a wide-shallow window masking a valid one; chain dedupe tracks multiple stories per type; null alert state, mixed-offset window sorting and future heartbeats handled; canary HTTP dedupe survives rotation.
  - **Containment and stateful stores.** Single-use approval claims; lease renewal extends from now and refreshes the blocklist TTL; IPv6/CIDR `block_ip`; locked blocklist with wide allowlist support, fail-closed corrupt config and allowlist lifting; job path/terminal/lost fixes; inbox cursor-nack and validation; token `0600`/budget clamp; autoupdate state machine fixed; `flock` token check; tolerant 7-digit/compact-offset ISO parsing; RE2-incompatible regex validation.
- **Implicit state machines.** `lifecycle` adds `blocklist_entry`, `edge_follow_log`, `heartbeat_chain`, `inbox_row`, `job`, `edge_push_target`, `indicator_bundle` and extends `enforce` (denied/claim/approved/renewed/auto-undo) with classifiers; `plasma state machines` lists them and `plasma state audit --root` audits state on disk read-only (unknown states, malformed rows, broken heartbeat chain).
- **Tests.** 1302 collected, 1281 passed, 21 skipped; ruff clean; bandit 0 medium/high.

## What's new in 1.36.1

- **Live-estate calibration (found validating 1.36.0 on WS1/WS2).** `swarm_spawn_rate` excludes Plasma's own installers and cloud/install/service-wrapper launch agents (`ec2launch.exe`, `ec2launchv2.exe`, `ec2config.exe`, `cloudbase-init.exe`, `sysprep.exe`, `setup.exe`, `unattend.exe`, `nssm.exe`, `winsw.exe`); `swarm_lolbin_breadth` counts only named accounts (skips `-`, SYSTEM and machine accounts) and keys on the bare account. Real stores on WS1 and WS2 scan clean.
- **Journal robustness.** `enforce._read_journal` skips non-object lines, so a hand-edited JSON-array line no longer crashes `enforce expire` / `enforce renew` (or any other reader).
- **Windows PID probe hardened.** `jobs._pid_alive` declares explicit Win32 `argtypes`/`restype` (HANDLE-safe) so a large handle value cannot be truncated into a false "lost" job (the intermittent `windows-latest` py3.12 CI flake on `job submit --wait`).
- 1224 tests collected.

## What's new in 1.36.0

- **Armies at scale (lake-less).**
  - **Edge streaming and signatures.** `plasma edge follow` parses only new log bytes into a bounded rolling window with a 256-byte HyperLogLog distinct-source sketch. New detectors: `edge_army_signature` (many sources sharing a 3-path tooling sequence), `edge_swarm_single_shot` (25+ sources × 1–2 4xx) and `edge_swarm_subnet` (/24-sized army).
  - **Trusted proxies and expiring blocklist.** X-Forwarded-For is honoured only from `edge.trusted_proxies`; `peer_ip` and the effective `src_ip` are both kept. `plasma edge blocklist list|add|remove|export|expire` keeps TTL entries (allowlist + /8 guards) and exports nginx deny, IIS ipSecurity, CIDR or JSON.
  - **Leases, caps and signed propagation.** Auto-approved actions carry an `auto_undo_minutes` lease: `enforce expire [--apply]` undoes expired leases (undo dry-run → plan → apply) and removes their blocklist entries; `enforce renew` extends one. `max_per_type_per_hour` caps action floods; allowlisted block targets are denied. Ed25519-signed `indicators.json` (`--sign-key` / `--verify-key`, `estate sync --sign-key`) feed `enforce run --indicators --indicators-key`.
  - **Identity.** Ledgers carry a 24h / 6h-half-life `failure_decay` sketch → `estate_spray_swarm_slow`; `successes` by source → `estate_spray_success`; breadth thresholds scale with `sqrt(hosts)` above 36 hosts; canary SPNs (`canary.spns`) fire `canary_spn_ticketed` on 4769.
  - **On-host toolchain footprints.** `swarm_spawn_rate`, `swarm_recon`, `swarm_lolbin_breadth`, `swarm_beacon`, `swarm_identity_burst`.
  - **Resilience and performance.** Inbox coalescing + priority eviction under flood, 60-finding sweep cap, hash-chained `watch-heartbeat.json` and `plasma watch heartbeat`, one tail read per sweep shared by chain/swarm/edge, incremental swarm/edge window state, `plasma/sketch.py` HLL.
  - **Purple team.** `plasma eval swarm` is now 17 scenarios (adds host_agent_toolkit, army_wave_edge, slow_spray, xff_and_blocklist, auto_undo_lease, flood_priority, signed_indicators).
- **Tests.** 40 new tests in `tests/test_army.py` (1223 collected). Full suite, ruff and bandit (0 medium/high) pass.

## What's new in 1.35.1

- **Service-host false positives removed (found on the live estate).** `svchost.exe` (one image, many `-k`/`-s` service instances) no longer trips `swarm_churn`; `services.exe`, `svchost.exe`, `explorer.exe` and the other Windows service/COM hosts no longer trip `swarm_branching` (`cmd.exe`/`powershell.exe` still do). Real stores on WS1 and WS2 now scan clean.
- **Single-bucket estate bursts detected.** The estate merge now keeps the zero activity buckets from every host ledger, so a burst that lands in the only active 5-minute bucket (`estate_swarm_burst`) is reported instead of being dropped by a one-key median.
- **`eval swarm` burst scenario stabilised** against 5-minute bucket alignment (guaranteed ≥ 180 rows in the larger bucket). 1224 tests.

## What's new in 1.35.0

- **Swarm defence.** New deterministic detectors for agentic attack tools (ARTEX, Strix and similar swarms), all lake-less:
  - **Host swarm scan.** `plasma swarm scan` reports `swarm_churn` (one image, ≥10 distinct command shapes), `swarm_fanout` (≥15 destinations), `swarm_scan` (≥12 ports on ≥4 hosts), `swarm_branching` (≥12 distinct children from one parent) and `swarm_spray_local` (≥6 accounts failed in 10 min) over the bounded store tail; `watch` runs it every sweep with dedupe.
  - **Estate swarm intelligence.** Host ledgers carry a 5-minute `activity` histogram, `failures` by account/source and `edge` error counts; the merge finds `estate_swarm_burst`, `estate_swarm_breadth`, `estate_spray_swarm`, `estate_spray_slow` and `estate_edge_fanout`.
  - **Edge probing.** `plasma edge ingest` parses nginx/apache or JSON access logs into the local store; `plasma edge scan` detects `edge_swarm_enum`, `edge_swarm_login`, `edge_exploit_probe` and `edge_swarm_distributed`.
  - **Credential canaries.** `plasma canary token create --kind credential` plants a believable credential file (`.env`, cloud-credentials.txt, …) embedding a live HTTP token URL; any use is a hit.
  - **Containment that travels.** `enforcement.auto_approve_findings` — a narrow finding→action list (score 9 by default: edge login/exploit/enum and estate spray → `block_ip`; swarm churn/scan/fanout → `kill_process` when the policy score allows) under the existing caps, cooldown and kill switch. `estate findings`/`sync` produce `indicators.json` for propagation; `plasma swarm indicators` re-derives it.
  - **Posture + purple team.** `plasma posture` scores detect/deceive/contain/treat readiness with the command for every gap; `plasma eval swarm` runs ten offline swarm scenarios.
  - **Mixed estates.** `examples/plugins/linux-auth-sensor` parses Linux `auth.log` (sshd/sudo) into the same event shapes so Linux hosts feed `swarm_spray_local` and the estate ledger.
- **Tests.** 52 new tests (1180 collected). Full suite, ruff and bandit (0 medium/high) pass.

## What's new in 1.34.1

- **Detached jobs actually run on Windows and POSIX.** `plasma job submit` now executes its plasma subcommand through the same executable/interpreter that submitted it (previously the worker tried to exec `inbox`/`estate` directly and every job failed with "The system cannot find the file specified").
- **`job submit --wait` works.** The `wait` flag no longer shadows the wait helper (previously `TypeError: 'bool' object is not callable`).
- **Windows job liveness probe no longer kills the job.** `os.kill(pid, 0)` on Windows calls `TerminateProcess`, so `job status`/`job wait` could terminate a running job; the probe now uses `OpenProcess` + `GetExitCodeProcess`.
- **Fast-job race fixed.** The parent no longer overwrites a terminal state with `running` if the worker finished before the pid was recorded.
- **`job wait` timeout envelope** is returned cleanly instead of a nested error object. 1224 tests.

## What's new in 1.34.0

- **Agentic-loop surface (P0–P2).** Plasma now ships the loop mechanics an autonomous agent needs:
  - **Standard envelope + capabilities manifest.** `--json`/`--envelope` (or `PLASMA_ENVELOPE=1`) wraps every command as `{ok, data, error, warnings, next}` with stable exit codes; `plasma capabilities` lists every command and MCP tool with side-effect class.
  - **Durable findings inbox.** `plasma inbox pull|ack|nack|stats` with cursors, leases and stable finding ids; `watch` and `estate sync` produce into it; an SSE stream (`/v1/events/stream`) pushes new findings.
  - **Jobs.** `plasma job submit|status|wait|cancel` runs long commands detached with `--idempotency-key`.
  - **Scoped agent tokens.** `plasma token issue` mints short-lived tokens with allowlists and budgets (calls/hour, actions, rows, bytes); serve and MCP enforce them; `plasma audit --session` reconstructs an agent's activity.
  - **Policy-driven auto-approval.** `auto_approve` rules in config allow reversible actions to apply via `--auto` without a human plan; everything else stays plan-gated.
  - **Idempotent apply.** `request_id` / `Idempotency-Key` returns the first result on retries.
  - **Digest queries.** `query --fields --cursor --max-bytes` for bounded agent context.
  - **One-call triage.** `plasma explain <finding_id>` returns the finding, nearby evidence and suggested next steps.
  - **Agent eval harness.** `plasma eval agent --file scenarios.json` regression-tests CLI scenarios.
- **Bug fix.** `serve`'s audit helper returned `None`, making every mutating HTTP call fail with "cannot write the audit row"; now returns its result.

## What's new in 1.33.0

- **Independent detection audit applied** (chains, baseline rules, Sigma converter — every finding verified against the live engines before fixing).
- **Chains are host-bound.** No story is stitched from events on different machines; `CORP\olu` and `EVIL\olu` are different identities; `exclude_parent` matches basenames; brute-force detection floors at 4 failures (a spray that succeeds on the 5th attempt is no longer invisible).
- **Persistence chain hardened.** Step 1 accepts 4732/4728/4756 audit events; step 2 is action-shaped only (no more `run ?key` noun matches) and covers WMI/COM/`New-ScheduledTask`/run-key writes; rows WHIDS benign-downgraded to 0.2 cannot complete a story; the created account must appear in the group-add narrative.
- **Watch reports each chain story once** (`watch-chain-state.json`), ending per-sweep re-fire spam.
- **Baseline rules fixed.** SAM dump covers the SECURITY hive; quoted group names (`"Domain Admins"`) match; the pipe rule covers `\psexesvc` and `MSSE-*`; the masquerade rule fires on deep System32 paths (`spool\drivers\color\svchost.exe`) while allowing WinSxS nesting; PowerShell download covers `iwr`/`wget` with a URL anchor; service registry covers `ControlSet00\d` and anchors depth; certutil covers `/urlcache`/`/verifyctl`; user-path execution covers ProgramData/Roaming/Local; LSASS exempts WerFault/Defender callers.
- **Sigma converter repaired.** Value wildcards now translate (`*`→`.*`); the Sigma escape layer is honored; duplicate match variables no longer collapse (the gene engine kept only the last — 21 rules lost a criterion); `EventID` selections become metadata, not impossible EventData matches; unknown Windows services are refused instead of silently rerouted to Sysmon; `|re` keeps author flags. Corpus regenerated at the pinned upstream commit: 259 → 257 rules, 36 repaired, 2 channel-misrouted dead rules now honestly refused.
- **Engine honesty.** `detect validate` coerces string criticality (Sigma rules); `detect replay` validates the candidate rules and fails on errors; `coverage` reports PowerShell-channel rules as live and unsubscribed channels as unknown. The audit's headline claim (Sysmon registry telemetry off) was **refuted against the live estate**: an empty `onmatch="exclude"` filter passes everything, and EIDs 12/13 dominate WS1's channel.

## What's new in 1.32.0

- **Calibration pass on anomaly scoring** after an independent FP/FN audit. Identity novelty is capped at 0.85 and pure identity novelty caps at 8.9 — a benign first-run of software no longer scores exactly 10.0, and the critical band requires a content signal (shape/dest/registry/file) or a volume spike.
- **Volume scores spikes only.** A quiet hour no longer scores as maximum novelty (a single benign logon could hit 10.0); no-baseline hours never score, and constant baselines need a real step.
- **Service damping narrowed.** `services.exe`/`msiexec.exe` parents damp only familiar children; a first-seen child — where service-installed payloads run — keeps full weight instead of scoring 5.5.
- **Dilution and trace fixes.** One novel C2 destination on a familiar binary is no longer averaged into invisibility; trace scores are led by the rarest edge, so one malicious hop among ten familiar ones is visible.
- **Poison resistance.** Rarity trusts at most 50 occurrences per key; a single burst cannot permanently normalise a tool.
- **Profile merge dedupes repeated hosts**, and a single-host estate is no longer double-counted as corroboration.
- **Updater match is exact** — `plasma-updater.exe` no longer hides behind Plasma's own process tree.

## What's new in 1.31.0

- **Fewer false blinds.** A host whose last pull answered with events is `estate_identity_unverified` (7), not blind (9) — the feed is alive even when the correlation window holds no auth rows. Blind now means "the pull failed" or "the feed stopped **and** the last pull brought nothing".
- **Upgrade visibility.** `estate status` lists hosts whose ledger predates coverage blocks under `coverage.unknown`, instead of silently skipping their checks.
- **Attribution guard.** `estate sync` refuses a remote ledger that names another host or the wrong ledger kind; it becomes a recorded failure, never a merged row.
- **Concurrent-safe writes.** All atomic writes (estate, host ledgers, findings, identity marker) use per-process temp names, so two overlapping writers cannot interleave.
- **Cheaper dedupe.** `identity pull` hashes a bounded 64 MB tail instead of reading the whole store, which matters on hosts with large diaries.
- **Robust merges.** Malformed ledger sections are skipped instead of crashing merge or findings.

## What's new in 1.30.0

- **Quiet is not clean.** Every host ledger now carries a `coverage` block: rows seen, identity and Kerberos counts, last event times, event kinds and the result of the last identity pull.
- **Identity pull marker.** `plasma identity pull` writes `identity-pull.json` beside the store on every attempt, success or failure, so the desk can tell "the source answered with no events" from "the source could not answer".
- **Coverage findings.** `estate_identity_blind` (9) for a failed pull or an identity feed that stopped inside the window; `estate_identity_unverified` (7) when other telemetry flowed but there is no identity evidence; `estate_no_telemetry` (8) for zero rows; `estate_kerberos_blind` (8) on a declared DC; `estate_identity_stale` (8) when the pull marker is old.
- **Role-aware.** Member servers are not expected to produce 4768/4769; only hosts marked `--role dc` are checked for Kerberos coverage.
- **One more knob.** `--max-identity-age` (default 180 minutes) controls when a pull marker is stale.

## What's new in 1.29.1

- **Remote ledger integrity.** `estate sync` verifies the SHA-256 of every ledger returned by a host before accepting it; a corrupted reply becomes a recorded host failure, not a merged finding.
- **Atomic findings.** `findings.json` is replaced atomically, like `estate.json` and the per-host ledgers, so a reader never sees a half-written cycle.

## What's new in 1.29.0

- **Estate edge ledger.** Each host reduces its own store to a small hash-sealed count ledger — users, sources, `user>process` pairs and hashes, never command lines or file paths. The desk replaces the newest ledger per host, merges and correlates.
- **Continuous sync.** `plasma estate sync` pulls in parallel over WinRM or files, writes `estate.json` and `findings.json`, survives a failed host, and runs on a cadence with `--loop`.
- **Five cross-host findings.** User fan-out (9 when a shared source links the appearances, 7 for a same-name pattern), source fan-out, shared file hashes, stale hosts and new host edges against a baseline.
- **Bounded at scale.** 200 users and 256 KiB per host ledger; 5,000 identities on the desk. A 1,000-host, 10,000-identity estate merges and correlates in seconds. SHA-256 integrity on every ledger.

## What's new in 1.28.1

- **Responder arguments from a file.** `plasma plugin act --args-file` avoids Windows native-argument quoting when an action takes a path.

## What's new in 1.28.0

- **Plugin ABI.** Sensors, detectors, responders and exporters run as bounded external processes with signed manifests and an NDJSON contract. Validation, quarantine, dedupe and the store stay core-owned.
- **Plan-gated responders.** `plugin act` previews exact argv; apply needs the plan id and a reason, checks the kill switch and journals the rollback.
- **Two-way integration.** `ingest` covers JSONL, Event Log and HMAC webhooks; `export` covers webhook and syslog with a capped spool.
- **Signed and scaffolded.** Ed25519 keygen/sign/verify, pinned keys and `plugin new`.

## What's new in 1.27.7

- **TTPForge-driven coverage.** Masqueraded system binaries, PowerShell `WebClient`/`Invoke-WebRequest` downloads, WMI reconnaissance over 4104, and `wmic` query reconnaissance.
- **Query self-match fixed.** `plasma query --contains` no longer returns the query process itself.

## What's new in 1.27.1

- **Calibrated on a real estate.** Routine Windows servicing no longer reads as critical: children of signed service hosts are damped, and the critical band starts at 9.5.

## What's new in 1.27.0

- **Profiles, not a lake.** Each host keeps a compact behaviour baseline: counts and robust statistics, never event rows or full command lines. Profiles carry an integrity hash and merge into an estate baseline.
- **Explainable anomaly scores.** `plasma anomaly score` fuses rarity, first-seen keys, daily-volume z-scores and optional estate rarity; every result names the counts behind it. Cold profiles return no score.
- **Causal traces.** `plasma anomaly trace` rebuilds PID/PPID trees on one host and scores them by edge rarity. RDP/SMB hops start a new tree.
- **Estate pulls only profiles.** `plasma fleet profiles` builds on the endpoint and moves kilobytes, not telemetry.

## What's new in 1.26.6

- **Chain precision, again.** `schtasks /delete` (cleanup) no longer counts as persistence — only `/create` does — and events spawned by Plasma's own binaries are excluded from the persistence step.

## What's new in 1.26.5

- **One fewer chain false positive.** A read-only `Get-ScheduledTask` query no longer completes `persistence_after_privilege`; the step now requires `schtasks`.

## What's new in 1.26.4

- **Rules that actually reach the alert log.** The three new detection rules were raised to criticality 6 after estate testing showed WHIDS silently dropping anything at or below its forwarding threshold of 5.
- **Validation guard.** `plasma detect validate` now warns when a gene's criticality is at or below that threshold.

## What's new in 1.26.3

- **Encoded PowerShell coverage.** `Plasma Encoded Cmd` now covers the `-e` alias as well as `-enc`, `-ec` and `-encodedcommand`, with a base64 guard.
- **More Atomic-driven coverage.** New low/medium rules for sensitive-path deletion, `attrib +h`, and Explorer file-extension/hidden-file registry changes.
- **Less Sigma noise.** PowerShell's `__PSScriptPolicyTest` temp file is suppressed at info/0.2 instead of firing high-criticality public-folder/SharePoint rules.
- **Better chains.** `persistence_after_privilege` now recognises `sc.exe create` and `reg add ...\Run`, in addition to scheduled tasks and services.
- **Atomic smoke suite.** `sensors/atomic-smoke.json`, `tests/test_atomic_fixes.py` and `docs/atomic-smoke.md` add a six-case release-validation subset.

## What's new in 1.26.2

- **Boot-time enforcement.** `PlasmaWatch`, `PlasmaWhidsWatchdog` and `PlasmaCanaryShield` now carry both an `AtStartup` trigger and `StartWhenAvailable`. A reboot or missed timer run no longer waits for the next interval.
- **Bounded task runs.** Restart-on-failure, non-overlapping execution and execution time limits stop a hung sweep from wedging the schedule.
- **Health drift detection.** `plasma health` reports present Plasma tasks that lack an `AtStartup` trigger.

## What's new in 1.26.1

- **Architecture diagram polish.** Removed overlapping labels and rerouted the WinRM, optional API and SIEM links in the enterprise illustration; PDFs regenerated. No runtime behavior change.

## What's new in 1.26.0

- **Named-pipe canaries.** `canary pipe deploy|list|remove|serve|install|uninstall`
  adds decoy pipes. The SYSTEM listener gets the connecting client PID with
  `GetNamedPipeClientProcessId`, verifies it, refuses protected/trusted
  processes, and kills. Enumeration alone is not a connection.
- **Proper architecture diagram.** The enterprise deployment page now uses a
  real SVG illustration instead of ASCII art.
- **Enterprise guide expanded** with pipe-canary rollout, scanner caveats and
  disarm steps.
- **943 tests**, full suite and `-W error` pass.

## What's new in 1.25.0

- **Active canary shield.** File and registry canaries can now kill the
  process that writes or deletes them. A narrow Sysmon include feeds a
  one-minute SYSTEM sweep; the sweep verifies the live PID and image, refuses
  protected/trusted processes, then kills and journals.
- **No read false positives.** Merely opening or reading a canary does not
  trigger. Explorer, Plasma, Defender and common backup/system processes are
  skipped; the boundary is explicit.
- **Registry canaries.** `canary registry deploy|list|remove` adds decoy
  registry keys watched by the same narrow RegistryEvent include.
- **Enterprise deployment guide.** A new AD-domain installation,
  configuration, GPO/SCCM/Intune, fleet, canary-shield and operations guide.
- **933 tests**, full suite and `-W error` pass.

## What's new in 1.24.1

- **Structured refusal for ACL intercept.** `intercept apply` on an ACL rule
  with no matching canary now returns a JSON refusal instead of a traceback.
- **Structured refusal for bad summaries.** `summarize --since` with an
  invalid duration returns a JSON query error instead of a traceback.
- **921 tests**, full suite and `-W error` pass.

## What's new in 1.24.0

- **Opt-in Defender controls.** `prevent cfa`, `prevent network` and
  `prevent driver-blocklist` now preview, apply, verify and roll back with
  the same plan gate as AppLocker and ASR. WDAC stays read-only.
- **Rollback that proves itself.** The previous value is captured at apply
  time and rollback verifies the restored value, not just the command exit.
- **Detection regression suite.** `plasma detect test` runs deterministic
  hit/miss cases for phishing, brute force, Kerberos spray, privilege to
  persistence, account creation and injection.
- **Hardened network fetches.** Every download is HTTPS-only, with no
  embedded credentials or control characters.
- **True read-only MCP reads.** `get_case` renders in memory and no longer
  writes a report file.
- **919 tests**, full suite and `-W error` pass.

## What's new in 1.23.0

- **Typed investigation.** `plasma query` is a closed local query language;
  `plasma tree` follows explicit PID lineage; `plasma summarize` produces a
  bounded digest for agent context.
- **Case workspace.** `plasma case` collects selected events and findings,
  records operator notes, renders a report and seals the artifacts with a
  hash manifest. `case verify` detects later changes.
- **Triggered memory triage.** `plasma memory triage` scans only PIDs
  selected by injection- or credential-shaped alerts.
- **Identity coverage.** Account creation/enable/reset, group membership,
  explicit credentials, special privileges and directory access now
  normalize into the event contract, with parent PID retained on 4688.
- **Detection harness.** `plasma detect validate|diff|replay` compiles
  rule regexes, compares rule sets and replays chains over a capture.
- **Honest posture.** `health` now accounts for blind spots and canary
  tamper; `prevent posture` reads WDAC, Controlled Folder Access, Network
  Protection and the vulnerable driver blocklist.
- **Agent surface.** Eight new typed MCP tools, including `query_events`,
  `get_process_tree`, `get_summary`, `get_case` and `simulate_policy`.
- **900 tests**, full suite and `-W error` pass.

## What's new in 1.21.0

- **Interception phases 0-3.** `plasma intercept` adds shadow rule
  evaluation, NTFS canary protection, an MCP tool-call gateway and a native
  ACL/firewall policy broker.
- **Plan-gated and reversible.** Every apply is dry-run first, single-use,
  payload-bound, journaled and reversible. No kernel driver.
- **Estate-verified on WS1 and WS2:** canary write denial and rollback,
  firewall apply/rollback, shadow matches and an MCP `INTERCEPTED` response.
- **833 tests**, full suite and `-W error` pass.

## What's new in 1.20.1

- **Root help matches the feature set.** `plasma --help` now names canary
  files and native DNS/HTTP tokens in the intro, not just "canary decoys".
- No behavior change; this is a help/documentation patch on top of 1.20.0.

## What's new in 1.20.0

- **Native canary tokens.** File canaries now use randomized, believable
  documents; DNS tokens are observed through a narrow Sysmon EID 22 include;
  HTTP tokens use a loopback-first local collector. No Docker, no cloud.
- **One evidence path.** DNS/HTTP hits become `source="canary"` alerts,
  `watch` surfaces them, `fleet` correlates them, and enforcement maps them
  to approval-gated isolation.
- **Canary accounts are in the sweep.** Configure `canary.accounts` and
  every watch sweep checks 4624/4625/4771/4776 with deduplication.
- **Field-verified on WS1 and WS2:** file deploy/verify/tamper, a real
  Sysmon EID 22 query, an HTTP collector hit, watch findings, and a real
  4625 on a disabled canary account.
- **823 tests**, full suite and `-W error` pass, `ruff check` clean.

## What's new in 1.19.3

- **MSI upgrades converge the running node.** The package now runs
  `install --force --rotate`, which swaps `bin\plasma.exe` and restarts the
  registered tasks after staging the new version. Before this, an MSI
  upgrade updated the files and config but left the service on the old
  binary.
- **Rotation is all-or-nothing.** A failed canonical swap returns exit 4
  with the rotation detail instead of reporting a successful install.
- **Verified on WS2:** silent MSI install exits 0, `bin\plasma.exe
  --version` and `/healthz` both report 1.19.3.
- **788 tests**, full suite and `-W error` pass, `ruff check` clean.

## What's new in 1.19.2

- **The MSI is now Authenticode-signed** in the release workflow, using the
  same PFX and timestamp as the exe. `SHA256SUMS` covers the signed MSI.
- **The MSI is built with `-arch x64`**, so it installs under
  `C:\Program Files\Plasma` instead of `Program Files (x86)`.
- **Verified on WS2:** silent MSI install exits 0, the installed exe and
  `/healthz` report 1.19.2.
- **786 tests**, full suite and `-W error` pass, `ruff check` clean.

## What's new in 1.19.1

- **HTTP boundary hardened.** Parsed command paths replace text scanning,
  read-only covers every mutating command, the default key is loopback-only,
  TLS handshakes run in worker threads, request desync is blocked, output is
  read under a hard byte cap, and mutations fail closed when auditing fails.
- **Response and prevention hardened.** Kill switch covers undo and
  prevention, approvals re-check policy and are atomic, protected
  paths/processes/tasks are canonicalized, plans are identity- and
  time-bound, capture failure gates automatic kills, and prevention
  rollback is plan-gated and verified.
- **Collection and data hardened.** Tap/observatory redaction, identity
  failure reporting, malformed WHIDS/watch rows skipped, content-aware
  dedupe, trace/MSI validation, deep persistence parsing, BOM-safe stores,
  canary/fleet/health/Sigma/notify/FIM fixes.
- **Install/update hardened.** Dry-run is read-only, operator config is
  preserved, Sysmon and updates require valid signatures, ring/hold/promote
  logic is fixed, rotation/rollback/locking is robust, prerelease ordering
  is correct.
- **Agent trust hardened.** Policy type validation, fail-closed tenants,
  ledger truncation detection, terminal denials and single-use approvals.
- **785 tests**, full suite and `-W error` pass, `ruff check` clean.

## What's new in 1.19.0

- **Every command has a detailed help page.** `plasma <command> --help`
  includes a description, working examples, notes, safety, output and
  related commands. `-h` works everywhere.
- **`plasma help` is the discovery command.** No topic prints the grouped
  command map and the dry-run → plan → apply workflow; a topic prints one
  detailed page.
- **`plasma help --json` is the machine catalog.** Schema
  `plasma.help/1` lists every command path, usage, argument, default,
  choice, example, safety class and see-also. One topic narrows it.
- **The HTTP API carries the same metadata.** `/v1/commands` rows include
  summary, description, examples and safety; `help --json` is runnable
  through `/v1/exec`.

## What's new in 1.18.0

- **Measured self-update.** `plasma update auto` checks the latest release
  and applies it through the existing SHA256 + Authenticode + install +
  rotate path. Signed releases only.
- **`PlasmaUpdate` daily SYSTEM task** with a random minute inside the
  02:00–05:00 maintenance window. `--no-autoupdate` disables it.
- **Ring-aware:** `broad` waits 24 hours; `canary` updates immediately;
  `rollback` never auto-updates. The kill switch pauses updates.
- **Previous binary kept.** `plasma rollback` still restores it; the
  canonical `plasma.exe` is rotated and `PlasmaServe` is restarted after a
  successful update.
- **`update-journal.jsonl` and `update-state.json`** record every attempt.
- **731 tests**, full suite green, ruff clean.

## What's new in 1.17.1

- **Critical process-guard fix.** `_g_process` wrapped the
  `Get-CimInstance` assignment in parentheses, so PowerShell emitted the
  whole CIM object as a formatted table. The guard compared table text to
  `PROTECTED_PROCESSES`, and `kill_process` on LSASS, CSRSS, SERVICES,
  WINLOGON, WHIDS or Sysmon minted a dry-run plan instead of refusing.
  The assignment is now bare and the guard refuses as designed.
- **716 tests**, full suite green, ruff clean.

## What's new in 1.17.0

- **Measured protection is armed by default.** Automatic containment is
  limited to `snapshot` + `kill_process` at score 9+, with a 2-action
  per-run cap and a 30-minute cooldown. The snapshot is written before the
  kill.
- **Everything else stays human-approved.** Host isolation, quarantine,
  disabling users, removing admins, stopping services, credential rotation,
  task/Run-key/WMI removal and IP blocking require approval.
- **`PlasmaWatch` drives the sweep.** A SYSTEM task runs
  `watch once --enforce` every 5 minutes. `--no-autoprotect` installs the
  old dry-run posture and removes the task.
- **Protected components stay protected in code.** WinRM, RDP, WHIDS,
  Sysmon, LSASS, BFE, MpsSvc, Administrator, SYSTEM and service accounts
  are refused; isolation keeps RDP/WinRM open.
- **New `plasma protect` commands:** `status`, `arm`, `disarm`,
  `protected`.
- **715 tests**, full suite green, ruff clean.

## What's new in 1.16.3

- **Command-tree type metadata.** `/v1/commands` now reports `type` (`int`,
  `str`, or null) for every option and positional. The OpenAPI `Option` and
  `Positional` schemas require the field.
- **698 tests**, full suite green, ruff clean.

## What's new in 1.16.2

- **Serve hardening.** Serialized argparse validation, byte-safe API-key
  comparison, 411 for missing `Content-Length`, socket timeouts, broken-pipe
  handling, UTF-8 child I/O, `stdin=DEVNULL`, and process-tree kill on
  timeout.
- **Audit reliability and redaction.** Serialized audit appends, a 30 s
  lock timeout, failed-write logging, and redaction of `--prompt` values
  and credential-shaped argv items.
- **Command tree completeness.** `/v1/commands` returns a separate `root`
  and 127 commands, each with `positionals` as well as options. The
  OpenAPI schemas describe both.
- **Explicit lifecycles.** `plasma/lifecycle.py` names the serve request,
  plan, approval, enforcement, prevention, WHIDS, FIM, canary, drift,
  identity-schedule, capture, fleet, kill-switch, tenant and ring
  machines, with pure classifiers used by the modules.
- **698 tests**, full suite green, ruff clean.

## What's new in 1.16.1

- **OpenAPI 3.1 for `plasma serve`.** `GET /openapi.json` publishes the
  spec; `GET /docs` serves a self-contained HTML reference. Both are
  unauthenticated. The spec covers the four API routes, both auth schemes
  and the error envelopes.
- **674 tests**, full suite green, ruff clean.

## What's new in 1.16.0

- **`plasma serve` — the full CLI over HTTP.** `POST /v1/exec` takes an
  argv list and runs it through the real parser, so every command, flag and
  default is available exactly as it is on the command line. `GET
  /v1/commands` returns the full command tree.
- **API-key auth, read-only mode, TLS, audit and hard timeouts.** The
  default bind is loopback and non-loopback binds refuse the default key;
`--api-key-file` or
  `PLASMA_SERVE_API_KEY` overrides it. `--read-only` refuses every mutating
  command. Every call lands in `<root>/serve/audit.jsonl`.
- **667 tests**, full suite green, ruff clean.

## What's new in 1.15.9

- **`observe canary` filters server-side.** The collector pulled every
  4624/4625 for seven days and timed out at 240 s on a busy DC. It now uses
  a `FilterXPath` on `TargetUserName`, so only canary logons cross the wire.
- **639 tests**, full suite green, ruff clean.

## What's new in 1.15.8

- **Observatory collectors get 240 s.** `observe edges` and `observe canary`
  exceeded the 90 s limit on a busy domain controller.
- **Fleet pull ships in the frozen exe.** `pywinrm` is now collected by
  PyInstaller, so `plasma fleet scan` works from the single-file binary.
- **Terminal approvals leave the queue.** `control approvals list` hides
  `approval_invalid`, `denied` and `expired` rows; the ledger keeps history.
- **638 tests**, full suite green, ruff clean.

## What's new in 1.15.7

- **`remove_run_key` accepts the canonical registry spelling.** The
  allowlist regex was case-sensitive and expected `SOFTWARE`; the real key
  is `Software`, so every `HKCU:\Software\...\Run` target was refused.
  The regex is now case-insensitive.
- **637 tests**, full suite green, ruff clean.

## What's new in 1.15.6

- **WHIDS `storm_first_ts` alerts validate.** The strict contract carries the
  timestamp WHIDS writes on storm alerts. WS1 parses 24,965/24,965 events;
  WS2 90,724/90,724.
- **636 tests**, full suite green, ruff clean.

## What's new in 1.15.5

- **WHIDS `storm_count` alerts validate.** The strict contract carries the
  integer `storm_count` WHIDS writes on storm alerts. WS1 now parses
  24,874/24,874 events; WS2 89,603/89,603.
- **635 tests**, full suite green, ruff clean.

## What's new in 1.15.4

- **Long command lines validate.** Encoded PowerShell can exceed 8 KiB;
  `cmdline` now allows 32 KiB.
- **WHIDS `storm` alerts validate.** The strict contract carries the boolean
  `storm` field WHIDS writes on storm alerts.
- **634 tests**, full suite green, ruff clean.

## What's new in 1.15.3

- **WHIDS `suppressed` alerts validate.** The strict event contract now
  carries the `suppressed` reason WHIDS writes on suppressed alerts.
- **`dest_ip` accepts workstation names and IPv6 zone IDs.** 4776 NTLM
  events put the calling machine in `dest_ip`; IPv6 may carry `%zone`.
  A 10,000-event sample from each host now validates with zero failures.
- **633 tests**, full suite green, ruff clean.

## What's new in 1.15.2

- **DTrace events validate.** The strict event contract now accepts
  `source="dtrace"`, `kind="trace"`, `event_id=0` and `action="observed"`.
  The estate drill had been counting every DTrace row as a parse failure:
  1,419/22,818 events on WS1 and 765/77,950 on WS2.
- **Persistence chains read the command line.** `description` matchers now
  also search `cmdline`, so a real 4688 `net user /add` followed by
  `schtasks` fires `persistence_after_privilege`. Findings carry the matched
  command line as evidence.
- **Snapshot and remove-admin survive domain controllers.** The
  `Administrators` lookup uses `net localgroup Administrators` instead of
  `Get-LocalGroupMember -Group 'Administrators'`, which fails with “group not
  found” or Win32 error 1789 on some hosts. The same fix covers
  `observatory.sketch`.
- **631 tests**, full suite green, ruff clean.

## What's new in 1.15.1

- **Security and state-machine hardening** — failed actions are journaled
  as failed, locks cover the whole operation, the kill switch fails closed,
  MCP defaults to read-only scopes, update tag pinning works, and manifest
  verification rejects path traversal.
- **Section-injection predicate fixed** — `NtMapViewOfSection` takes
  `(SectionHandle, ProcessHandle, ...)`; the script filtered `arg0`, so it
  fired on every section map. It now filters `arg1`. Negative control on
  WS2: 12 rows/5 s before, 0 after.
- **Telemetry provenance** — coverage now derives a third axis from the
  shipped Sysmon config: `live`, `partial`, `dormant` or `unknown` per rule
  and technique. Weighted coverage counts only rules that can actually fire.
- **The dormant rules are live** — the config now enables DriverLoad (6),
  unsigned ImageLoad (7), LSASS ProcessAccess (10) and PipeEvent (17/18),
  so the LSASS, unsigned-driver and named-pipe rules are no longer
  inventory. `sysmon_config` is a health check.
- **Injection depth** — four new DTrace scripts (hijack, hollow, section,
  remote write) and four chains, covering the primitives that leave no RWX
  flip or no new thread on their own.
- **259-rule Sigma corpus** — the Windows/Sysmon SigmaHQ tree converted,
  curated and vendored (168 techniques, DRL 1.1, provenance pinned).
  Coverage moves to **94.6 rollup / 89.2 exact / 85.9 weighted**; the blind
  set is down to input capture (T1056, T1056.001).
- **Capture before containment** — `enforce` writes a host snapshot before
  the first automatic kill, so the response does not delete the evidence
  the detection produced.
- **Prevention, two tiers** — `plasma enforce` turns watch findings into
  policy-gated, reversible containment (injection → kill the accessing
  process, canary → isolation for approval). `plasma prevent` configures
  the Windows enforcement points: AppLocker, firewall egress default-deny,
  Defender ASR and LSA protection. Off by default, dry-run first, journaled
  and rollbackable.
- **Full identity plane** — 4624/4625 logons, 4768/4769/4770/4771 Kerberos,
  4776 NTLM and 4688 process lineage with creator, parent and command line.
- **Coverage provenance** — evidence class derived from rule shape, so
  substr-only techniques are labelled keyword-only. 94.6 rollup /
  89.2 exact / 85.9 weighted; blind spots T1056, T1056.001.
- **Sigma, FIM, Sysmon gaps** — Sigma→gene conversion, critical-file
  integrity, and LSASS access / unsigned driver / named-pipe rules.
- **PyYAML is a feature dependency** — only `sigma convert` asks for it.
- 605 tests pass (21 skipped).

## What's new in 1.9.5

- **One handle test, both scripts** — `inject-rwx` now uses the same
  low-word comparison as `inject-remote-thread`, so self-RWX can never be
  misclassified by a 64-bit literal quirk.
- **APC chain** — cross-process RWX followed by an APC from the same image
  inside 30 s forms `injection_apc_chain` at score 9. `inject-apc` itself is
  documented as high-volume.
- **README corrected** — WHIDS is detect-only (`report`); containment is the
  separate, plan-gated response plane.
- 492 tests pass (21 skipped).

## What's new in 1.9.4

- **Injection precision** — `inject-rwx` now matches RWX with modifier bits
  and records whether the caller targeted itself or another process.
  Self-RWX (JIT) scores 5; cross-process RWX scores 8, and only that can
  satisfy `injection_chain`.
- **APC coverage** — `inject-apc` witnesses `NtQueueApcThread`,
  `NtQueueApcThreadEx` and `NtQueueApcThreadEx2`.
- Positive controls on WS1 and WS2 for self/cross-process RWX, remote
  threads and APC queueing. 488 tests pass (21 skipped).

## What's new in 1.9.3

- **Kernel-boundary injection evidence (T1055)** — two reviewed DTrace
  scripts witness the RWX permission flip (`inject-rwx`) and thread creation
  in another process (`inject-remote-thread`); `injection_chain` binds both
  to the same image at score 9.
- Field-verified on WS1 and WS2 (DTrace Sun D 1.13.1). Coverage stays
  91.7% rollup / 75.0% exact / 83.3% weighted; blind spots T1056,
  T1056.001, T1112.

484 tests pass (21 skipped).

## What's new in 1.9.2

- **DTrace descriptions redacted** — trace rows can carry command-line
  detail; the normalized description now passes through the same credential
  redactor as WHIDS alerts.

475 tests pass (21 skipped).

## What's new in 1.9.1

- **ACL hardening fixed for existing installs** — 1.9.0 applied an
  inheritable `(OI)(CI)` ACE recursively with `/T`, which left existing
  files with an inherit-only ACE (empty effective DACL) and Windows refused
  to execute them. The installer now adds explicit Full Control to every
  existing child after setting the root inheritance. This also restores
  nodes upgraded to 1.9.0.
- 475 tests pass (21 skipped).

## What's new in 1.9.0 — security review

A focused secure-code review of the agent and desk surfaces.

- **MCP context is server-authoritative** — `_meta` tenant/scopes were a
  self-asserted claim. Tenant and scopes now come from `PLASMA_TENANT` /
  `PLASMA_SCOPES`; trusting client `_meta` requires an explicit
  `PLASMA_TRUST_CLIENT_META=1`. Read tools are tenant-filtered, the health
  tool checks local-host ownership, and `isolate_host` is local-only.
- **Approval/allow-list fixes** — an explicit allow list can no longer
  bypass assist/supervised approval. Non-integer approval ids and
  oversized/malformed JSON-RPC requests are refused without crashing the
  server.
- **DTrace MSI verification** — the downloaded Microsoft MSI must carry a
  valid Microsoft Authenticode signature before `msiexec` runs.
- **Notification secrets** — webhooks must be HTTPS; Telegram tokens are
  redacted from error strings.
- **Filesystem** — the installer restricts `%ProgramData%\Plasma` to
  SYSTEM + Administrators (well-known SIDs), protecting policy, kill-switch,
  approvals, ledger and events from inherited ProgramData permissions.
- **Fleet transport** — WinRM endpoints must be HTTPS unless
  `allow_insecure_winrm: true` is set for a controlled lab.
- **Response hardening** — isolation also allows outbound RDP/WinRM
  responses, loopback/broadcast block targets are refused, the current user
  is protected from disable/rotate, and gene-rule domains are escaped and
  validated against rule injection.

474 tests pass (21 skipped).

## What's new in 1.8.7

- **PowerShell policy-test scratch files are suppressed** — every
  PowerShell start deletes a `__PSScriptPolicyTest_*.ps1` file in Temp.
  That produced fleet `shared_hash` findings on every host pair (identical
  content) and a stream of low-value File-Delete alerts. Both are now
  recognised as PowerShell housekeeping.

454 tests pass (21 skipped).

## What's new in 1.8.6

- **Fleet reads a bounded tail over WinRM** — the previous base64 read
  returned the whole events store; a large store exceeded the WinRM
  envelope and the host answered HTTP 400. The pull now reads only the
  last ~1 MB (enough for the 200-row cap), then falls back to line mode.

452 tests pass (21 skipped).

## What's new in 1.8.5

- **Pull clears the watch backlog counter** — after `whids pull`, the next
  `watch` sweep no longer reports the same alert rows as "unpulled".
- **Legacy storm summaries are covered** — inverted first/last timestamps
  from 1.8.3 are normalised before coverage checks, so old storms do not
  spawn duplicates.

452 tests pass (21 skipped).

## What's new in 1.8.4

- **Storm windows are time-ordered** — alert files are scanned by path, so
  a storm spanning rotated logs could record `first_ts` after `last_ts`.
  Groups are sorted before sampling and summarising.

451 tests pass (21 skipped).

## What's new in 1.8.3

- **Alert-storm coalescing** — a process repeating the same Tcpip service
  key write 17k times no longer stores 17k rows. `whids pull` keeps a few
  samples plus one summary (count, first/last timestamp, max score), and
  re-pulling is idempotent. `watch` collapses identical findings into one
  line with an occurrence count.
- **Why it matters** — the signal (one agent looping on a privileged key)
  stays visible; the diary and the alert budget do not drown in it.

450 tests pass (21 skipped).

## What's new in 1.8.2

- **Windows service-path suppression widened** — ADFS and Microsoft.NET
  service binaries also update their service keys during normal operation.
  They are now suppressed alongside System32/SysWOW64; `C:\Windows\Temp`,
  `Tasks` and `Debug` are explicitly excluded, and LOLBins keep full score.

448 tests pass (21 skipped).

## What's new in 1.8.1

A short follow-up from the live estate run of 1.8.0.

- **Service-registry false-positive storm fixed** — Windows' own service
  binaries (`dns.exe`, `lsass.exe`, `DFSRs.exe`, AD WebServices) produced
  401 criticality-8 alerts on one server during normal servicing. They are
  now suppressed by System32/SysWOW64 path evidence; `reg.exe`, `sc.exe`
  and PowerShell keep the full score.
- **Fleet shared-hash noise fixed** — `cmd.exe`/`powershell.exe` hashes are
  identical on every Windows host and no longer become score-8 cross-host
  findings. User-path hashes still do.
- **Watch first sweep no longer floods** — a fresh install/upgrade starts
  at the current end of the alert log; only new criticality-8+ alerts are
  surfaced. Compressed/archived logs are excluded from counts.
- **Run-key suppression narrowed** — a Microsoft-signed LOLBin writing a
  Run key is the technique, not a benign installer.

447 tests pass (21 skipped).

## What's new in 1.8.0

This is the production-hardening release, driven by a full re-test on the
Windows estate.

- **WHIDS init hang, root-caused** — an oversized `Dumps` tree inside the
  install directory made WHIDS' startup ACL reset exceed the SCM timeout.
  Detect-only nodes now ship with dump hooks off; `whids prune` and the
  watchdog move legacy trees out of the install path, not delete them file
  by file.
- **Watch surfaces lone critical alerts** — a criticality-8+ WHIDS alert is
  reported on the next sweep, with per-file offsets that survive log
  rotation. Previously only the 25-row growth counter was visible.
- **Fleet false positives cut** — lateral movement now requires network
  logons (`type=3/10`) and reports `linked` only when the source address is
  another host in the case; shared domains/IPs need at least one scored row.
- **Chain user binding** — a brute-force burst must end in a success for the
  same user; another user's success no longer completes the story.
- **Response safety** — the kill switch now blocks CLI and playbook applies,
  rotated credentials are redacted from the journal, quarantine is
  hash-pinned and refuses protected paths, WMI undo restores bindings by
  name, isolation verifies management allows before blocking, and the
  journal is locked, fsynced and id-safe.
- **Collector edge cases** — empty stores are no longer "ok", deep
  persistence no longer flags unsigned Windows binaries, and identity drops
  malformed domains/timestamps.

440 tests pass (21 skipped).

## What's new in 1.7.2

- **Implicit state machines formalised** — update phases, approvals,
  actuate plans, playbook plans, undo, tenant ownership, rings, canaries
  and the service lifecycle now have explicit states and single-use
  transitions.
- **No plan or approval reuse** — reusing an actuate/playbook plan or an
  approval is refused; undo requires its own dry-run.
- **Atomic writes** — binary rotation recovers from an interrupted rename;
  canary manifests are written atomically and deduped.
- **Exclusive tenant ownership** — a host belongs to one tenant.

See [State machines](state-machines.md).

## What's new in 1.7.0

Plasma is now **agent-native**, not just agent-adjacent:

- **Capability contract** — 20 typed tools with scopes, risk tiers,
  preconditions and JSON schemas. Unknown tools and extra arguments are
  refused before anything runs.
- **Deterministic policy engine** — assist / supervised / autonomous tiers,
  deny lists, blast-radius and rate limits. The model never authorises.
- **Provenance ledger** — every decision and action is appended to a
  hash-chained log with harness, model, prompt digest, arguments, policy
  digest, approval and outcome. `plasma control audit verify`.
- **Approval queue** — high/critical actions return an approval id; a human
  approves or denies, and the approval is single-use.
- **Kill switch** — global and per-host, blocks actions but not reads.
- **MCP server** — `plasma mcp serve` exposes the typed tools over stdio to
  any harness.
- **Compliance evidence** — CBN, NDPA, PCI DSS and ISO 27001 control
  matrices generated from real state.
- **Assurance** — CycloneDX SBOM, safety case and redacted support bundle.
- **Deployment rings** — canary/broad assignment and one-command rollback.
- **Safety evals** — `plasma eval run` covers tier behaviour, injections,
  blast radius, rate limits and refusals.

Read [Agent-native operation](agent-native.md) and the
[Control plane](control-plane.md).

## What's new in 1.6.x

- **Self-healing WHIDS** — `plasma whids ensure` force-stops a hung
  `StartPending` and restarts the sensor. The installer registers
  **PlasmaWhidsWatchdog** as a SYSTEM task that runs it every two minutes;
  every action is logged. Crashes are already covered by SCM failure
  actions; this covers the hang.
- **DTrace provisioning without winget** — `trace provision` downloads the
  official Microsoft package directly (winget is absent on Server 2022 by
  default), enables `bcdedit /set dtrace on`, and is idempotent. Readiness
  is capability-based: installed + enabled is ready.
- **Trace rows are estate-consistent** — the reviewed scripts emit `tid`,
  which works across the DTrace builds on Windows Server; `pid` is not
  portable between them.
- **Installer convergence** — updates re-stage the WHIDS config, rules,
  binary and Sysmon config from the bundle, and roll back the config once
  if a new one cannot start.
- **Gene alerts keep their technique** — WHIDS 1.7 omits the ATTACK block;
  Plasma maps the rule name to its technique on ingest.

Prefer a visual tour? **[Open the one-page overview](https://drolu.github.io/plasma/onepager.html)**.

## What you get in 1.4.0

- **Story detection** — deterministic chain rules (phish spawn, brute-force
  success, persistence-after-privilege) that fire on sequences, not single
  events, and run inside every `watch` sweep.
- **Honest ATT&CK coverage** — 91.9% with parent rollup, 64.7%
  fidelity-weighted (keyword-only evidence derived and discounted), and the
  blind spots named out loud.
- **Deep persistence probe** — every auto-start location with Authenticode
  status and a surfaced `suspect` heuristic; no driver, no service.
- **Signed updates** — `update apply` refuses any binary whose Authenticode
  signer does not match thumbprints pinned inside the installed exe.
- **Playbooks** — `contain-user`, `isolate-box`: fixed sequences applied as
  one plan-gated unit, aborting on the first failure, reversible last-first.
- **Store hygiene** — `store rotate|compact|stats` keeps the diary bounded.
- **Interception** — typed rules compiled into NTFS ACLs, Windows
  Firewall rules and the MCP tool-call gateway; plan-gated and reversible.
- **Canaries and tokens** — randomized, believable decoy documents
  (score 10 on modification/deletion), DNS hostname tokens observed through
  a narrow Sysmon EID 22 include (score 8), HTTP `.url` tokens served by a
  loopback-first local collector (score 8), and configured canary accounts
  (score 10). All hits land in the same `source="canary"` event path.
- **MSI + GPO** — an enterprise package that provisions a node silently
  through Group Policy.
- **DTrace, on demand** — reviewed, bounded kernel/syscall tracing where
  the host supports it, normalized into the same event contract.

## Doctrine

1. **Read-only by default.** Collectors read. Manual actions require
   `--apply --plan <id>` from a seen dry-run.
2. **Containment is armed but narrow; prevention is audit-first.**
   `enforce` is limited to `snapshot` + `kill_process` at score 9+, with
   isolation and every other action behind approval. `prevent` does
   nothing until you apply a plan. Both are policy-gated and journaled.
3. **Deterministic.** Detection is written rules and written chains. The
   model selects probes; it never decides guilt and never runs commands.
4. **Bounded.** Every collector has a time window, a row cap and a size cap.
5. **Local.** Events never leave the host by default. The desk pulls what it
   needs.
6. **Reversible.** Every applied action or prevention control carries a
   journal entry and an undo recipe — where something cannot be undone, the
   CLI says so up front.

## Where to go next

- New here? [Getting started](getting-started.md).
- Want the mental model? [Concepts](concepts.md).
- Operating an estate? [Operations](operations.md) and [Fleet](fleet.md).
- About to respond to an incident? [Response](response.md).
- Judging it for a regulated environment? [Security model](security-model.md).
