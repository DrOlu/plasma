---
eyebrow: PRODUCT GUIDE
title: Plasma
subtitle: Product Guide - a lake-less, agent-native Windows EDR
version: v2.4.0
platform: Windows x64 - Linux/macOS management desk
date: 2 January 2027
tagline: Detects always. Contains only when armed. Blocks only through Microsoft's own enforcement points.
blurb: This document is self-contained. Commands are JSON-first and use meaningful exit codes. Security-sensitive operations are plan-gated, journaled and reversible.
---

# Executive summary

Plasma is a Windows endpoint detection and response product built on a different premise: **the endpoint keeps its own telemetry and answers questions about itself**. Sensors normalize into one local JSONL contract. A frozen 121M on-device model selects from a closed menu of 18 read-only probes. An agent harness can investigate through a typed capability contract, but every mutation is policy-gated, plan-gated, journaled and reversible.

Plasma is deliberately narrow. It is not a kernel driver, not a cloud console and not a commodity-malware classifier. It is the investigation and response layer for boxes you administer: identity-led compromise, lateral movement, living-off-the-land activity, host exposure and root-cause questions where shipping the diary to a central lake is unacceptable.

## Release 2.4.0 at a glance

- **Frozen 18-probe menu:** ten event/graph probes plus eight artifact probes over saved assessment, SBOM/exposure, ITDR, fleet/HA queue, SOAR playbook, supply-chain, tenant and enterprise state. Weights are unchanged; the menu and bridges are hash-manifested data.
- **Lake-less evidence:** bounded local artifacts, hash-sealed reports, optional Ed25519 signatures and no central log store required.
- **Reversible response:** dry-run -> single-use plan -> approval -> apply -> undo, with a hash-chained journal and kill switch.
- **Enterprise platform:** RBAC/SSO/SCIM, signed policy-as-code, connectors, fleet jobs, live response, threat intel, cloud/identity normalization, compliance WORM, crypto/air-gap, Kubernetes admission/runtime/provenance, supportability, AI governance, Linux/macOS ingestion, baselines, detection CI, ITDR, SBOM/exposure, HA queue, SOAR playflows, supply-chain attestations, deployment templates and MSP tenancy.
- **Verification:** 1437 collected tests (1400 passed, 37 skipped by default; 35/35 golden engine prompts pass with weights), ruff clean, bandit 0 medium/high, live-validated on two Windows Server 2022 AWS EC2 hosts.

# At a glance

| Area | Plasma 2.4.0 |
|---|---|
| Platform | Windows x64 endpoints; Python-based management desk on Windows, Linux or macOS |
| Install | Single-file `plasma-2.4.0-windows-x64.exe` and MSI `plasma-2.4.0-windows-x64.msi` |
| Sensors | Sysmon, WHIDS detect-only (25 hand-written + 259 Sigma + IOC feed), identity Event Log API, kernel/user ETW tap, DTrace, canaries, memory scan |
| On-device model | 121M neuralOS needle3 router, ~35 MB weights, CPU only, closed 18-probe read-only menu |
| Interfaces | JSON CLI, HTTP API, MCP stdio server, RBAC web console, fleet desk, WinRM/SSM pull |
| Response | 13 allowlisted reversible actions, plan-gated and journaled; prevention uses Windows enforcement points |
| State machines | 28 explicit machines audited by `plasma state audit` |
| Served commands | 333 commands across CLI, help and API |
| Storage | Local bounded files under the Plasma root; no central log lake |
| Release assets | `plasma-2.4.0-windows-x64.exe`, `plasma-2.4.0-windows-x64.msi`, `SHA256SUMS` |

# Design philosophy

1. **Read-only by default.** Collectors read. Manual actions require `--apply --plan <id>` from a seen dry-run.
2. **Containment is armed but narrow; prevention is audit-first.** `enforce` is limited to snapshot and kill at score 9+; isolation and every other action sit behind approval. `prevent` does nothing until you apply a plan.
3. **Deterministic.** Detection is written rules and written chains. The model selects a probe; it never decides guilt and never runs commands.
4. **Bounded.** Every collector has a time window, a row cap and a size cap. Probe answers are digests capped at 25 rows plus counts.
5. **Local.** Events never leave the host by default. The desk pulls what it needs; artifact probes read only saved local state under the Plasma root.
6. **Reversible.** Every applied action or prevention control carries a journal entry and an undo recipe; where something cannot be undone, the CLI says so up front.

# Architecture

```text
SENSORS            Sysmon - WHIDS gene rules - Security-log identity -
                   ETW tap - deep persistence probe - canary tokens -
                   memory scan - DTrace
        |
        v  one strict event contract (events.jsonl on the box)
ON-DEVICE BRAIN    frozen neuralOS instance - 18 read-only probes:
                   10 event/graph + 8 saved-artifact probes
        |
        v  optional: local neuralOSd orchestrator with signed envelope
CONTROL PLANE      JSON CLI - MCP server - HTTP API - RBAC console -
                   agents, approvals, policy-as-code, connectors, fleet
        |
        v  pull-based answers over WinRM/SSM, never a standing server
DESK               status - ask - probe - query - tree - summarize -
                   case - watch - fleet - health - coverage
        |
        v  measured, policy-gated, journaled, reversible
PROTECTION         enforce - prevent (AppLocker, egress, ASR, LSA, CFA,
                   Network Protection) - intercept - edge blocklists
```

The endpoint is the source of truth. State remains bounded local JSON/JSONL plus sealed reports. A desk or orchestrator asks questions and receives structured digests; it does not require a standing telemetry pipeline.

# Detection capabilities

## Telemetry and kernel depth

- Sysmon and WHIDS normalized into one strict `PlasmaEvent` contract; 25 hand-written baseline gene rules, a vendored 259-rule SigmaHQ corpus and IOC matching.
- Kernel ETW providers for process, file, registry and network visibility; optional external ELAM/PPL ETW-TI broker verification (`plasma tap etwti`); user-mode sidecar `plasma-tap`.
- Identity Event Log API collection, deep persistence probes, canary files/accounts/tokens, on-demand memory scanning and DTrace where supported.
- Linux auditd and macOS unified-log parsing into normalized rows without a central lake.

## Zero-day evidence ladder

A bounded causal sketch (Count-Min/Bloom/motif state, SHA-256 sealed `zeroday-state.json`) learns local normal. Novelty, generic write -> exec/credential/persistence motifs, memory proof, harmless honey bait, cross-host LSH behavioural vaccines (estate ledger), edge URL-shape anomaly, agent tool-call intent/taint and an analyst brief combine into an explainable ladder. Cold baselines cap novelty at 4.0 and pure novelty at 6.4; high conviction requires independent proof.

## Identity, cloud and exposure

- **ITDR:** offline AD/Entra-style identity exports build a bounded graph of users, groups, roles and service accounts; finds privileged paths and flags MFA/stale credential/service-account risks with approval-gated response plans.
- **SBOM/exposure:** CycloneDX, SPDX and plain software lists match offline vulnerability feeds, ranked by `(cvss*6 + epss*100*1.5 + kev*20) * asset_criticality` capped at 100 and enriched with CISA KEV and EPSS.
- **Host assessment:** bounded inventory, configuration rules, exposure matching, local attack-path graph, opt-in safe loopback/allowlisted TCP and TLS checks, and a sealed risk report with grade and remediation.
- **Cloud/identity:** Entra, Okta, M365, AWS CloudTrail and GCP audit records normalize into bounded local rows.

# On-device brain and frozen probe menu

Plasma ships a frozen 121M neuralOS needle3 instance. The model selects one probe and extracts grounded arguments from a closed menu; the bridge executes a bounded read-only digest. The weights (`needle3.cact`) stay byte-identical across 2.4.0; the menu, triggers and bridges are data embedded in the release and covered by the SHA-256 manifest.

## Event and graph probes (10)

| Probe | Answers |
|---|---|
| `plasma_overview` | totals, severity/kind/host breakdown, techniques |
| `plasma_recent` | newest events, optionally one host |
| `plasma_alerts` | Sentinel detections by severity / technique |
| `plasma_processes` | process and image-load events, filter by host/process/user |
| `plasma_network` | outbound connections, filter by IP/port |
| `plasma_dns` | DNS lookups grouped by query |
| `plasma_persistence` | registry / Run-key / IFEO / scheduled-task indicators |
| `plasma_search` | free-text search across command lines and paths |
| `plasma_graph_overview` | entity/edge overview of the relationship layer |
| `plasma_graph_neighbors` | one-hop neighbors of a host/process/user/IP/domain |

## Artifact probes (8, new in 2.4.0)

| Probe | Answers | Source under root |
|---|---|---|
| `plasma_assessment` | posture, risk score/grade, config findings, attack-path counts, remediation | `assess/report.json` |
| `plasma_exposure` | prioritised CVEs/SBOM exposure with KEV/EPSS | `sbom/report.json`, fallback `assess/report.json` |
| `plasma_itdr` | identity risks, privileged paths, MFA/stale/service-account findings, response plans | `itdr/report.json` |
| `plasma_queue` | fleet jobs, HA queue status, retries, worker leases | `jobs/*.json`, `state/ha-status.json` |
| `plasma_playbooks` | SOAR runs awaiting approval, failures, recent runs | `playflow/runs.json` |
| `plasma_supply` | signed attestation subjects, provenance builder, integrity, CycloneDX SBOM | `supply/*.json` |
| `plasma_tenants` | MSP tenant plans, status, quotas, tokens count, bounded usage | `tenants/registry.json` |
| `plasma_enterprise` | configured readiness summary across 16 modules | saved state files under root |

## Running the menu

```powershell
# Event probes read the local normalized event store
plasma ask --prompt "critical alerts" --events C:\ProgramData\Plasma\data\events.jsonl
plasma probe --tool plasma_overview --events C:\ProgramData\Plasma\data\events.jsonl

# Artifact probes read saved local state under --root (or PLASMA_ROOT)
plasma probe --tool plasma_itdr --root C:\ProgramData\Plasma
plasma probe --tool plasma_exposure --root C:\ProgramData\Plasma --args '{"kev":true}'
plasma probe --tool plasma_enterprise --root C:\ProgramData\Plasma --args '{"module":"ha"}'
plasma ask --prompt "what vulnerabilities should we patch first?" --root C:\ProgramData\Plasma
plasma ask --prompt "privileged identity paths" --root C:\ProgramData\Plasma
plasma ask --prompt "which playbooks need approval" --root C:\ProgramData\Plasma
plasma ask --prompt "tenant quotas" --root C:\ProgramData\Plasma
plasma status --events C:\ProgramData\Plasma\data\events.jsonl
```

Artifact root resolution: `--root`, then `PLASMA_ROOT`, then the parent of a `...\data\events.jsonl` event path, then the platform default (`C:\ProgramData\Plasma` on Windows, `/var/lib/plasma` elsewhere).

## Contract and trust gates

- **Read-only:** no probe writes state, claims jobs, approves playbooks or changes tenants. Response actions stay in deterministic plan-gated commands.
- **Integrity:** sealed reports and attestations are verified with canonical JSON SHA-256 and report `integrity_valid`; tampering is visible rather than silently answered. Python and PowerShell bridges return parity fields and never write to the state tree.
- **Missing state:** returns `configured:false` with a remediation hint, never a guess.
- **No secret leakage:** tenant tokens/hashes and RBAC token hashes are stripped from probe output.
- **Model discipline:** artifact probes use narrow model schemas (assessment `focus`, queue `status`; other new probes expose no model arguments) and exact triggers. The golden selection matrix passes 35/35 with the shipped needle3 engine and weights; the direct `probe --args` CLI retains full validated filters.

# Agent-native control plane

- **JSON-first CLI:** every command prints structured JSON and uses meaningful exit codes.
- **MCP stdio server:** `plasma mcp serve --root C:\ProgramData\Plasma` exposes typed tools to any harness; read-only scopes by default, risky tools require approval and dry-run first.
- **HTTP API:** `plasma serve --host 127.0.0.1 --port 9999 --api-key <key>` for bounded local/remote queries; TLS supported.
- **RBAC and enterprise identity:** local users, one-time tokens, capability roles, four-eyes approvals, audited break-glass, OIDC authorization-code + PKCE with JWKS verification, and SCIM 2.0 user provisioning.
- **Agent governance:** agent registry, least-privilege tool allowlists, prompt-injection checks, deterministic red-team suite and ledger inspection of agent tool calls.
- **Admin surfaces:** `plasma enterprise console` serves an RBAC dashboard and JSON endpoints; `plasma help --json` returns the complete machine-readable command catalog.

# Safety model

```powershell
# 1. dry-run first (default)
plasma actuate execute block_ip --target 203.0.113.77 --reason "C2 callback"
# 2. apply once with the plan id from the dry-run
plasma actuate execute block_ip --target 203.0.113.77 --reason "C2 callback" --apply --plan <id>
# 3. undo with a fresh dry-run plan
plasma actuate undo <id>
```

- Every mutation is allowlisted, plan-gated, single-use and journaled in a hash-chained ledger.
- Dry-runs expire; applied plans cannot be reused; rollback uses recorded undo recipes.
- `plasma killswitch engage` blocks high-risk execution while leaving read-only queries available.
- `plasma enforce run` is armed but narrow (snapshot + kill at score 9+); isolation and all other actions require approval.
- `plasma prevent` is audit-first and only configures Microsoft enforcement points (AppLocker, firewall egress, ASR, LSA, CFA, Network Protection, driver blocklist); no Plasma kernel driver is installed.
- Re-running `plasma state audit` and `plasma ledger verify` checks implicit state machines and ledger links.

# Prevention and response

- **Enforce:** measured automatic containment on high-confidence findings, bounded per run with cooldown.
- **Prevent:** hardened configuration candidates rendered as plans, applied only with approval, with backups and rollback.
- **Intercept:** NTFS ACL canary protection, firewall blocks, and agent tool-call gateway policy broker.
- **Playbooks:** `plasma playbook list`, `plasma playbook run contain-user <user> --reason ...`, `plasma playbook undo <id>`; conditional SOAR playflows support structured conditions, approval gates and custom handlers.
- **Edge automation:** push/verify/restore blocklists to nginx, IIS, firewall, HAProxy, Cloudflare Lists, AWS WAFv2, ModSecurity and CrowdSec.
- **Incident workflow:** case files, tree/timeline, evidence custody, hash-chained quarantine vault, bounded memory scan and forensic helpers.

# Enterprise platform

| Module | Current capability (Plasma 2.4.0) |
|---|---|
| RBAC / SSO / SCIM | Local users, roles, four-eyes, break-glass, OIDC/PKCE/JWKS, `/scim/v2/Users`, console security headers |
| Policy-as-code | Ed25519-signed bundles, rings, selector overrides, whitelisted config, apply with backup, drift, rollback |
| Connectors | Splunk, Sentinel, Elastic, QRadar, syslog, OCSF, OTel, ServiceNow, Jira, PagerDuty, Opsgenie, Slack, Teams, webhook; retry spool |
| Fleet jobs | Durable allowlisted jobs, idempotency keys, maintenance windows, atomic claims, worker leases/heartbeats/reclaim, cancel/retry |
| Live response | Quarantine vault, hash-verified restore, bounded evidence collection, persistence rollback, USB device policy |
| Threat intel | STIX 2.1, MISP, TAXII, plain IOCs, signing, local matching, blocklist export |
| Cloud / identity | Entra, Okta, M365, AWS CloudTrail, GCP audit ingestion |
| Compliance | Eight continuous control frameworks, WORM evidence chain, legal hold, retention rebuild |
| Crypto / air-gap | AES-256-GCM state encryption, key files/env, signed air-gap bundle create/inspect/extract |
| Kubernetes | AdmissionReview v1 webhook, runtime audit sensor, image provenance check, production manifests, hardened defaults |
| Supportability | Prometheus metrics, preflight, SLOs, redacted diagnostics zip, bounded state |
| AI governance | Agent registry, autonomy/tool checks, prompt-injection red-team |
| Platforms | Linux auditd and macOS unified-log ingestion, user-mode process snapshot collector |
| Bench / detect CI | CIS/STIG facts, patch exposure, backup checks; Sigma/tap validation, shadow evaluation, fixtures, coverage |
| ITDR | Offline identity graph, privileged paths, MFA/stale/service-account findings, response plans, sealed report |
| SBOM / exposure | CycloneDX/SPDX/software lists, offline feed matching, KEV/EPSS priority, sealed report |
| HA queue | SQLite WAL queue, atomic claims, lease expiry reclaim, exponential retry, leader leases, read-model snapshot |
| SOAR playflow | Structured conditions (no eval), safe dry-run, approval gates, built-in/custom handlers, bounded run journal |
| Supply chain | In-toto/SLSA-style attestations, Ed25519 signing/verification, digest checks, CycloneDX SBOM generation |
| Ecosystem | Terraform, Ansible, Helm and GitHub Actions templates; signed local package catalog with traversal rejection and per-file SHA-256 install verification |
| MSP tenancy | Scoped tenant directories, hashed tokens, suspend/resume, byte/event quotas, usage summary |

## Current-version enterprise examples

```powershell
plasma enterprise itdr --action scan --path identity.json --apply --private-key key.pem
plasma enterprise sbom --action scan --path sbom.json --file feed.json --kev kev.json --epss epss.csv --apply --private-key key.pem
plasma enterprise ha --action init
plasma enterprise ha --action enqueue --extra '{"job":"scan"}' --idempotency-key daily-1
plasma enterprise playflow --action run --name phishing-triage --extra '{"severity":"critical"}' --apply --value approved
plasma enterprise supply --action attest --path plasma-2.4.0-windows-x64.exe --private-key key.pem --apply
plasma enterprise supply --action sbom --path packages.json --name plasma --value 2.4.0 --apply
plasma enterprise ecosystem --action templates --out .\deploy
plasma enterprise tenant --action create --name "Acme Corp" --value pro
plasma enterprise k8s --action manifests --out k8s/ --value plasma:2.4.0
```

# Host security assessment

```powershell
plasma assess inventory --apply
plasma assess config
plasma assess exposure --feed vuln.json --public-key feed.pub
plasma assess paths --graph
plasma assess active --target 127.0.0.1 --ports 443,8443 --tls-ports 8443 --apply
plasma assess report --feed vuln.json --apply --private-key key.pem
plasma assess status --public-key key.pem
```

Passive-first: inventory, configuration findings, offline exposure matching, local attack-path graph and opt-in safe TCP/TLS checks only. No exploitation, payload delivery, credential guessing, brute force or arbitrary scanning. Reports are hash-sealed and optionally signed; `plasma probe --tool plasma_assessment --root C:\ProgramData\Plasma` reads the saved report through the frozen menu.

# Deployment and operations overview

- **Single file:** `.\plasma-2.4.0-windows-x64.exe install` chooses FULL or MINIMAL, verifies the embedded manifest, stages sensors, writes config and registers scheduled tasks.
- **MSI:** `msiexec /i plasma-2.4.0-windows-x64.msi /qn PLASMA_ROOT="D:\Plasma"` for GPO/Intune/SCCM deployment.
- **Scoop:** `scoop bucket add plasma https://github.com/DrOlu/scoop-bucket` then `scoop install plasma/plasma` (available now).
- **Winget:** package `DrOlu.Plasma` 2.4.0 is submitted to `microsoft/winget-pkgs` and pending Microsoft review; once accepted, `winget install --id DrOlu.Plasma --exact`.
- **Chocolatey:** package `plasma-edr` 2.4.0 has been pushed to the Chocolatey community repository and is pending moderation; once approved, `choco install plasma-edr -y`.
- **Health:** `plasma health`, `plasma status`, `plasma watch once`, `plasma whids status`, `plasma tap status`.
- **Updates:** signed self-update with pinned signer thumbprints, staged rings and rollback (`plasma update auto`, `plasma ring`, `plasma rollback`).
- **Bundle path:** `plasma bundle build --out dist --version 2.4.0`, `plasma manifest verify --dir dist/plasma-2.4.0`, then `.\packaging\install.ps1 -Bundle .\dist\plasma-2.4.0`.

The companion **Operations Guide** carries the full install, configuration, runbook and troubleshooting detail.

# Field validation and assurance

- **Live 2.4.0 estate (WS1 + WS2, Windows Server 2022 AWS EC2):** release hash verified; version 2.4.0; 18 probe names; real collector assessment; ITDR (7 findings, signed report valid); SBOM (2 findings, 1 KEV hit, priority 100); HA queue and fleet job; playflow approval gate; supply attestation (signed, valid); tenancy quotas and token stripping; enterprise module summary; PowerShell 5.1 bridge parity for all eight artifact probes; tampered seal detected; 12 `plasma ask` prompts selected the intended probes and returned configured results.
- **Engine selection:** 35/35 golden prompts pass on the shipped needle3 engine and weights, including argument grounding.
- **Default test suite:** 1437 collected, 1400 passed, 37 skipped; ruff clean; bandit 0 medium/high; 333 served commands.
- **Earlier live validation:** kernel ETW providers, edge blocklist push/verify/restore, adversary drills (8/10 with documented network gap), 100,000-event soak, host assessment, ITDR/SBOM/enterprise features and fleet jobs verified on the same lab estate.

## Honest boundaries

Code cannot substitute for a Microsoft-attestation-signed kernel/ELAM/PPL driver, a third-party penetration test, SOC 2 Type II observation, FIPS validation, live vendor certification or a real multi-node Kubernetes soak. Plasma 2.4.0 ships local controls, sealed evidence and verification plumbing for these programmes and states their status explicitly.

# How Plasma differs

| Alternative | Where it is stronger | Where Plasma is different |
|---|---|---|
| CrowdStrike Falcon / Microsoft Defender / SentinelOne | Certified scale, threat intel, kernel/OS integration, third-party benchmarks | Lake-less local ownership, no telemetry egress, on-device 121M router, explicit dry-run/plan/apply/undo, integrated ITDR/SBOM/SOAR in one binary |
| LimaCharlie | Cloud retention and search, 65 sensor commands, commercial SOC 2 | Offline/air-gap operation, local model, sealed local artifacts, reversible safety model, built-in assessment/ITDR/SBOM/supply-chain |
| Cynet On-Premises | Classic on-prem EPP/EDR/NDR/UBA/deception/forensics | No central data lake; per-host evidence and seals; probe menu; open CLI/MCP; integrated exposure and supply-chain modules |
| Wazuh / SEGARK / Kizashi | Open-source/self-hosted SIEM or EDR consoles, central clusters, broad log ingestion | No central indexer/database cluster; deterministic local digests; on-device model; bounded sealed state |
| BloodHound / Tracecat | Deep specialist ITDR graph or SOAR workflow ecosystem | ITDR/SOAR integrated with endpoint evidence and response gates; no extra graph DB or cloud workflow service required |

Plasma's genuine differentiator is the combination: **a lake-less local evidence contract, a frozen on-device router with a refusal gate, and human-gated reversible response, delivered in one lightweight binary.** It is not a claim of superior commodity-malware detection or enterprise certification; evaluate it for air-gapped, regulated, edge, SMB and MSSP environments where local ownership and accountability matter.

# Release notes 2.4.0

- Expanded the frozen menu to 18 read-only probes with eight artifact probes and no weight changes.
- Added root resolution (`--root` / `PLASMA_ROOT`), canonical JSON seal verification, Python/PowerShell parity, bounded digests, secret stripping and read-only tree validation.
- Added `state/ha-status.json` portable queue read model with serialized/retried snapshot writes for Windows concurrency.
- Tuned narrow model schemas and exact triggers for 35/35 golden selection accuracy; added 13 probe tests and 16 selection prompts.
- Updated documentation, live site, website and rebuilt Product and Operations guides for 2.4.0.

# Documentation map

- Frozen probe reference: `docs/probes.md`
- Host assessment: `docs/assess.md`
- Enterprise platform: `docs/enterprise-platform.md` and `docs/reach10.md`
- CLI reference: `docs/cli.md`
- Operations runbook: `docs/operations.md` and the Plasma Operations Guide
- Live docs: https://drolu.github.io/plasma/
- Releases: https://github.com/DrOlu/plasma/releases
