# Changelog

## 2.4.0 — 2027-01-01

- **Expanded frozen probe menu (18 read-only probes).** Added eight artifact-backed probes to the frozen neuralOS instance without changing the weights (`needle3.cact` stays byte-identical):
  - `plasma_assessment` — host risk score/grade, configuration and hardening findings, attack-path counts, remediation plan, focus filter (`assess/report.json`).
  - `plasma_exposure` — prioritised CVEs/SBOM exposure with KEV/EPSS, affected software and fixed versions (`sbom/report.json`, fallback `assess/report.json`).
  - `plasma_itdr` — identity risks, privileged paths, MFA gaps, stale privileged accounts, service-account findings and response plans (`itdr/report.json`).
  - `plasma_queue` — fleet jobs and HA SQLite queue status, retries, leases and recent jobs (`jobs/*.json`, `state/ha-status.json`, read-only SQLite fallback).
  - `plasma_playbooks` — SOAR playbook runs awaiting approval, failures, recent runs and built-ins (`playflow/runs.json`).
  - `plasma_supply` — signed attestation subjects, provenance builder, integrity and CycloneDX SBOM components (`supply/*.json`).
  - `plasma_tenants` — MSP tenant plans, active/suspended status, quotas, token count and bounded byte/event usage (`tenants/registry.json`).
  - `plasma_enterprise` — bounded readiness summary across 16 configured modules.
- **Read-only artifact contract.** New probes read only saved local state under `--root` / `PLASMA_ROOT` (platform default `C:\ProgramData\Plasma` or `/var/lib/plasma`); missing state returns `configured:false` with a hint, never a guess. Sealed artifacts are verified with canonical JSON and report `integrity_valid`; tokens/hashes are never returned. Python and PowerShell bridges stay at parity (stdlib-only).
- **Narrow model schemas + triggers.** The menu exposes only grounded arguments (assessment `focus`, queue `status`), with exact triggers for the new phrasings; 35/35 golden selection prompts pass on the shipped needle3 engine and weights, including argument checks. Direct probe CLI retains validated severity/KEV/finding_type/user/status/module/limit filters.
- **CLI and HA mirror.** `plasma probe` and `plasma ask` accept `--root`, forwarded through the hidden frozen `_bridge` entry point; PowerShell bridge accepts `-Root`. HA queue mutations mirror a compact read model to `state/ha-status.json` so both bridges report queue state portably without SQLite; snapshot writes are serialized and retried so concurrent workers never fail on a Windows mirror race (the queue transaction remains the source of truth).
- **Windows PowerShell 5.1 compatibility.** PowerShell 5.1 parses JSON floats as `Decimal`; canonical seal verification now preserves their JSON spelling instead of appending a second decimal suffix, so sealed artifact checks pass on PowerShell-only endpoints (verified live on Windows Server 2022).
- **Tests.** 13 new probe/parity tests in `tests/test_probe_expansion.py` plus 16 new selection-matrix entries. Default suite: 1437 collected, 1400 passed, 37 skipped (engine-dependent selection skipped without weights; all 35 pass with the shipped engine). Ruff clean; bandit 0 medium/high; 333 served commands.

## 2.3.0 — 2027-01-01

- **ITDR (`plasma enterprise itdr`).** Offline identity exports (`plasma.itdr/1`) build a bounded graph (≤500 nodes/2,000 edges) of users, groups, roles and service accounts; finds privileged paths (depth ≤4) and flags missing MFA, stale privileged logons, old privileged passwords, disabled privileged members, privileged/old-secret service accounts and Kerberoastable services. Produces human-gated response plans and sealed/signed reports.
- **SBOM and exposure prioritisation (`plasma enterprise sbom`).** Parses CycloneDX, SPDX and plain software lists; matches against the offline assessment feed; enriches with CISA KEV and EPSS; priority `(cvss*6 + epss*100*1.5 + kev*20) * asset_criticality` capped at 100; sealed report with tamper detection.
- **HA SQLite job queue and leases (`plasma enterprise ha`).** WAL-mode SQLite queue with atomic claims, idempotency keys, heartbeat/lease expiry reclaim, exponential retry, cancel, stats and leader leases; 6-worker/24-job concurrency test proves exactly-once claims.
- **Conditional SOAR playbooks (`plasma enterprise playflow`).** Multi-step playbooks with structured condition evaluator (no `eval`), safe dry-run, approval gates, built-in `set`/`assert`/`notify`/`noop`/`fail`, custom handlers, per-step error handling and bounded run journal.
- **Supply-chain attestations (`plasma enterprise supply`).** In-toto-style statements with SLSA-style provenance, SHA-256 subjects, Ed25519 signing and verification (integrity, shape, signature requirement, artifact digests), plus CycloneDX 1.5 SBOM generation.
- **Ecosystem (`plasma enterprise ecosystem`).** Offline Terraform, Ansible, Helm and GitHub Actions templates; signed local package catalog with traversal rejection and per-file SHA-256 verification on install.
- **MSP multi-tenancy (`plasma enterprise tenant`).** Scoped tenant directories, byte/event quotas, hashed tokens, suspend/resume and usage summary; the existing host-tenant registry is preserved.
- **Docs/help.** 333 commands across help/CLI/docs; new "ITDR, SBOM & scale" guide and updated PDFs/website.
- **Honest boundary.** Signed kernel/ELAM driver, third-party pen test, SOC 2 Type II, FIPS validation, live vendor certification and real-cluster soak remain external work; 2.3.0 ships the interfaces, controls and evidence plumbing for them.
- **Tests.** Added 15 tests (ITDR, SBOM, HA concurrency/reclaim, SOAR, supply chain, ecosystem catalog, tenants, CLI). Full suite: 1408 collected, 1387 passed, 21 skipped; ruff clean; bandit 0 medium/high.
## 2.2.0 — 2027-01-01

- **Host security assessment (`plasma assess`).** New `plasma/assess.py` and CLI group with 7 commands (326 served commands):
  - **Bounded inventory.** Windows PowerShell collector (OS, hotfixes, installed software, services, listening ports, local admins/users, SMB shares, firewall profiles, scheduled tasks, SMB/Defender/UAC/TLS config) plus Linux/macOS package collector and JSON import. Normalised, capped (500 items, 200 ports, trimmed ~1.5 MB) and hash/signature-sealed under `assess/`.
  - **Configuration findings.** Wildcard-exposed management ports, SMB signing disabled/guest enabled, firewall disabled, privileged service binaries in user-writable paths, unquoted service paths, user-writable scheduled tasks, world-writable shares, excessive local admins, weak TLS, Defender/UAC disabled, passwordless enabled users; each with evidence, remediation, ATT&CK and CIS/STIG/PCI/SOC2 mappings.
  - **Offline vulnerability exposure.** Version-range/explicit-version matching against a signed-or-unsigned `plasma.assess.vulnfeed/1` feed; CVSS, EPSS and known-exploit weighting; no cloud dependency.
  - **Local attack-path graph.** Bounded graph (≤300 nodes/600 edges) of users, services, binaries, shares, ports and SYSTEM/root with path findings (service binary hijack, writable task, writable share, admin blast radius, exposed management surface).
  - **Safe active checks (opt-in).** Loopback by default; non-loopback requires allowlist CIDR; TCP connect and TLS handshake only; weak TLS, self-signed and expiring/expired certificate findings. No payloads, auth attempts, brute force or arbitrary scanning.
  - **Sealed risk report.** Combined 0–100 score and grade, severity summary, remediation plan, inventory/attack-path/active summaries; optional Ed25519 signature; `status` verifies seals/signatures.
- **Tests.** Added 8 assessment tests covering inventory normalisation, collector injection, config rules, version/exposure matching, signed feed tamper rejection, graph/path findings, allowlist enforcement, live local TCP/TLS probes, sealed report tamper detection and CLI flow. Full suite: 1393 collected, 1372 passed, 21 skipped; ruff clean; bandit 0 medium/high.
## 2.1.0 — 2027-01-01

- **Real identity flows.** OIDC authorization-code flow with PKCE, discovery, token exchange and RS256/384/512 JWKS ID-token verification (issuer/audience/expiry/nonce); console `/sso/login` and `/sso/callback` with group→role mapping via environment-named client secret. SCIM 2.0 `/scim/v2/Users` GET/POST with bearer token.
- **High-availability fleet jobs.** Worker leases (`lease_owner`, `heartbeat_at`, `lease_expires_at`), automatic reclaim of jobs from expired leases, and `heartbeat` action. Claims remain atomic.
- **Connector outbox.** Failed deliveries are spooled (bounded) and retried with exponential backoff via `connector --action spool|flush`.
- **User-mode Linux/macOS collector.** Process snapshot from `ps` with stateful new-process diffing and suspicious-command findings; `platform --action snapshot|collect`.
- **Kubernetes production manifests.** `k8s --action manifests` renders hardened Deployment, Service, ServiceAccount, policy ConfigMap and fail-closed ValidatingWebhookConfiguration.
- **Frozen-exe fleet fix (live WS1).** Fleet default executor now invokes the built Plasma executable directly when frozen instead of passing Python's `-c` flag; verified a real Windows `health` job reaches `succeeded`.
- **Tests.** Added OIDC/JWKS/SCIM integration tests (mock IdP), HA lease, spool, native parser, manifest and frozen-executor tests. Full suite: 1384 collected, 1363 passed, 21 skipped; ruff clean; bandit 0 medium/high.
## 2.0.0 — 2027-01-01

- **General and security code review across the enterprise platform.**
  - **Implicit state machines formalised.** Added `FLEET_JOB`, `QUARANTINE_ITEM`, `POLICY_BUNDLE` and `WORM_CHAIN` to `plasma/lifecycle.py` and `state machines` (now 28 machines), with state-audit visibility.
  - **Fleet job atomic claim.** `run_next` now claims due work under a lock, preventing two workers from executing the same job; retry/cancel transitions remain bounded.
  - **Policy rollback now restores config.** Rolling back a policy that had applied config restores the config snapshot taken at apply time instead of only the active bundle.
  - **Device policy fails closed.** USB apply without Windows or an injected runner now returns an error rather than recording a simulated success.
  - **Bounded live-response reads.** Evidence collection and verification hash only the requested prefix instead of loading the whole file into memory.
  - **Compliance legal hold fixed.** WORM exports record the case, retention skips held cases (using UTC timestamps), and authorized retention rebuilds the chain safely.
  - **Diagnostics redaction.** Diagnostics bundles recursively redact token/secret/password/api-key fields before zipping and never include raw events.
  - **Console hardening.** Security headers added (nosniff, DENY framing, no-referrer, CSP); default bind remains loopback.
  - **Kubernetes hardening.** Admission serve defaults to loopback (pass `--host 0.0.0.0` deliberately); provenance verification returns a clear error when the attestation path is missing; registry token lookup cleaned up.
  - **Input edge cases fixed.** URL IOCs no longer misclassified as domains; string `fixed_by` values in patch exposure are not iterated character-by-character; non-numeric indicator confidence falls back safely; GCP method extraction avoids operator-precedence ambiguity.
  - **Tests.** Added review regression tests for state machines, atomic claims, fail-closed device policy, WORM legal holds, diagnostics redaction, console headers, policy config rollback, IOC parsing and patch lists.
## 1.40.0 — 2027-01-01

- **Enterprise control plane and platform.** New `plasma enterprise` command group (318 served commands) with 17 subcommands:
  - **Identity and console.** `plasma/rbac.py` and `plasma/console.py`: local users and one-time tokens, capability roles (viewer/analyst/responder/approver/admin/auditor), four-eyes approvals, break-glass with audited reason, hash-chained RBAC audit, OIDC/SAML metadata and SCIM JSON sync. Web console serves an HTML dashboard and `/api/status|findings|approvals|approve|login` over bounded local/estate state.
  - **Policy-as-code.** `plasma/policycode.py`: Ed25519-signed bundles with ring, whitelisted config sections, selector overrides, apply with backup/journal, drift verification and rollback.
  - **Integration bus.** `plasma/connectors.py`: Splunk HEC, Sentinel, Elastic, QRadar, syslog, OCSF-style finding events (2001), OpenTelemetry logs, ServiceNow, Jira, PagerDuty, Opsgenie, Slack, Teams and webhook connectors. Dry-run by default; secrets stay in env/file and are scrubbed from state/journal.
  - **Fleet orchestration.** `plasma/fleetjobs.py`: durable JSON job queue with allowlisted commands, per-target isolated results, exponential backoff, idempotency keys, tags, maintenance windows, cancel/retry and partial status.
  - **Live response/DFIR.** `plasma/liveresponse.py`: hash-verified quarantine vault with restore, bounded evidence collection with per-row hash chain and verification, persistence rollback plans (registry Run, scheduled task, service, startup), USB device policy.
  - **Threat intel and cloud/identity.** `plasma/threatintel.py`: STIX 2.1, MISP, plain IOC and TAXII fetch, optional Ed25519 signing, expiry/cap handling, local matching and blocklist export. `plasma/identitycloud.py`: Entra, Okta, M365, AWS CloudTrail and GCP audit normalisation into `kind=auth|cloud` rows.
  - **Kubernetes.** `plasma/k8s.py`: AdmissionReview v1 webhook (privileged/host namespaces/hostPath/registry/digest/latest/non-root/limits/capabilities/read-only enforcement, exempt namespaces, dry-run warnings), runtime audit ingest with `k8s_exec`, RBAC and secret findings, and Ed25519 SLSA-style image provenance verification with optional registry manifest digest check. HTTPS admission server.
  - **Compliance and crypto.** `plasma/compliance_ext.py`: 8 continuous controls with SOC2/ISO27001/PCI/NIST/HIPAA/GDPR/NIS2/DORA mappings, hash-chained signed WORM evidence vault, legal hold and authorized retention. `plasma/cryptostore.py`: AES-256-GCM state encryption, 0600 key files/env keys, FIPS deployment signal and signed air-gap bundles.
  - **Supportability, AI governance, platforms, baselines, detection CI.** Prometheus metrics, redacted diagnostics zip, preflight and SLO (`support.py`); agent registry/least-privilege/prompt-injection red-team (`aigov.py`); Linux auditd and macOS unified-log ingest (`platforms.py`); CIS/STIG facts assessment, patch exposure and backup checks (`bench.py`); Sigma/tap validation, shadow evaluation, positive/negative fixtures and coverage (`detectci.py`).
- **Docs/help.** `docs/enterprise-platform.md`, `plasma help enterprise ...` entries, CLI reference and website updates.
- **Tests.** 1369 collected, 1348 passed, 21 skipped; ruff clean. No live Windows estate run is claimed for 1.40; all new enterprise paths are unit/CLI tested with injected transports and runners.
## 1.39.0 — 2027-01-01

- **Lake-less zero-day evidence ladder.** New `zeroday` command group and `plasma/zeroday.py`:
  - **Bounded causal sketch.** Fixed-size per-host sketch (512 atoms, 512 edges, 64 motifs, 128 pending writes, 4×256 Count-Min cells, 8,192-bit Bloom filter) over privacy-safe behaviour atoms; SHA-256 sealed `zeroday-state.json`; explicit `plasma zeroday baseline` learning so `watch` never poisons its own baseline.
  - **Surprise and compound novelty.** Rarity, unseen atoms/edges, generic motifs and risk flags; cold baselines cap at 4.0 and pure novelty caps at 6.4; high conviction requires independent proof.
  - **Generic motifs.** `write_then_exec`, `user_writable_exec`, `credential_access`, `persistence_write`, `office_child`, `script_host`, `exec_network`, `service_install`, `hive_dump`, `suspicious_encoded`.
  - **Memory proof.** `memory_proof()` / `memory_gate()` correlate score-gated PIDs with HollowsHunter findings and never claim clean without a scan.
  - **Honey bait.** `plasma zeroday bait deploy|status|scan` writes four harmless bait files with random markers, fake identities and full paths (generic basenames alone do not match).
  - **Cross-host vaccines.** `plasma/vaccine.py` produces 64-bit SimHash/4×16-bit LSH fingerprints; host ledgers carry only hashes/bands/counts, estate merge finds identical risky behaviour on two or more hosts (`estate_shared_behaviour`).
  - **Edge request-shape anomaly.** `edge.shape_findings()` detects novel, high-entropy URL shapes with a strong error ratio from one source and feeds the existing edge finding/blocklist path. Strict thresholds keep ordinary static assets and crawlers quiet.
  - **Agent intent/taint.** `plasma/agentguard.py` and `plasma zeroday agent` score source-to-sink taint and sequence drift from the hash-chained agent ledger; MCP `evaluate_agent_call` attaches an observational `intent` assessment. No new blocking path.
  - **Analyst brief.** `plasma zeroday brief` returns deterministic hypotheses and the likely next memory probe. `analyst_brief(..., explainer=...)` accepts an advisory local model whose text never changes a score.
  - **Watch integration.** `watch once` runs the evidence ladder once a baseline exists, dedupes candidates in `zeroday-watch-state.json`, and remains silent without a baseline.
- **Tests.** 1346 collected, 1325 passed, 21 skipped; ruff clean; bandit 0 medium/high. 300 served commands.

## 1.38.0 — 2026-12-31

- **Kernel depth, ETW-TI broker path and rule calibration.**
  - **Kernel-File CreateNewFile (event 30).** Kernel-File now subscribes keyword `0x1000` (mask `0x1480`); `kf-create-public` and `kf-create-startup` match event 30 (`CreateNewFile`) instead of event 12, which also fires on opens. A 25-second baseline on WS1 previously produced 13 `kf-create-public` false matches; after the change, **0 matches**.
  - **Rule exclusions.** Rules accept an optional 8th pipe field `exclude` (`;`-separated) and rules JSON `exclude` list; the tap skips a match when the value contains any excluded substring. `kp-process-from-temp` and `kp-process-from-appdata-temp` exclude `\_MEI`, removing PyInstaller self-process false positives. Live baselines: WS1 25s 1,383 kernel events → **0 matches**; WS2 15s 3,487 events → **0 matches**.
  - **Provider attribution.** `provider_events` uses the canonical provider name; `tap.run` surfaces a bounded `stderr_tail` when present.
  - **ETW-TI broker contract.** `plasma tap etwti --verify-broker PATH` checks existence, SHA-256, Authenticode status, signer, EKU OIDs and ELAM-EKU candidacy (exit 2 when signature is known but not valid). `--ingest JSONL --events FILE` validates tap-format ETW-TI rows from an external PPL broker (rejects other providers/malformed rows), normalises calling/target/thread ids into alerts and dedupes. Live on WS1: self-signed release reports `UnknownError`/untrusted root (exit 2); ingest wrote the normalised alert with calling/target/thread ids.
  - **Kernel-Network calibration.** Tried setting `EVENT_TRACE_FLAG_NETWORK_TCPIP` via `ControlTrace(UPDATE)` and via a classic kernel trace (SystemIoProvider network keyword `0x200`). On Server 2022 build 20348 the classic session delivered only ETW meta events (EventTrace/EventTraceConfig) and no TcpIp events; the unstable experimental path was removed. `kernel-network` remains explicit opt-in and reports `provider_events: 0` honestly on Server 2022.
- **Response breadth — L7/WAF and direct APIs.**
  - New edge targets in `plasma/edgepush.py` + `plasma/edgeapi.py`: **`modsecurity`** (`@ipMatch` SecRule file, chunked unique rule IDs, backup/test/reload/rollback), **`haproxy_runtime`** (HAProxy Runtime API Unix socket `show map`/`add map`/`del map`; exact IPs, CIDR entries reported skipped, unmanaged map entries untouched), **`crowdsec_lapi`** (`POST /v1/alerts`, `GET /v1/decisions?ip=`, `DELETE /v1/decisions/{id}`, scenario filtering), **`cloudflare`** (paginated Lists API, comment-prefix managed sync/create/delete) and **`aws_waf`** (WAFv2 GetIPSet/UpdateIPSet, pure-Python SigV4 cross-checked against botocore, optimistic-lock retry, CIDR normalisation).
  - Dry-run by default (state-only for remote targets, no secrets required); verify is read-only drift; restore rolls back; kill switch gates apply; secrets come from fields, `*_file` or env vars (`PLASMA_CROWDSEC_API_KEY`, `PLASMA_CLOUDFLARE_API_TOKEN`, `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`) and are scrubbed from errors/state/journals. New exports: `modsecurity`, `cloudflare`, `aws_waf`. Live on WS1: ModSecurity target push → verify in_sync → remove/push diff → restore backup.
- **Adversary validation and soak harness.**
  - **`plasma eval adversary`** stages 10 reversible, uniquely tagged `PlasmaAdversary-<run_id>` techniques (temp/public execution, Public/Startup file create, Run/IFEO/Winlogon/Services-ImagePath registry keys, port 4444 + metadata TCP connects), cleans them up, and scores tap match JSONL against expected rules and a baseline. Live WS1 & WS2: baseline clean (0 FP); **8/10** techniques detected — 9 kernel rules hit (`kp-process-from-temp`, `kp-process-from-public`, `kp-image-load-public`, `kf-create-public`, `kf-create-startup`, `kr-run-key-create`, `kr-ifeo-create`, `kr-winlogon-create`, `kr-service-imagepath`), 0 unexpected rules; the two network techniques are the documented blind spot while Kernel-Network is silent on Server 2022.
  - **`plasma eval soak`** generates a deterministic synthetic store and runs bounded-tail read/detect/window rounds. Live WS1: 100,000 events (26.42 MB), 52k events/s generation, max round 2.88 s, loaded/window rows capped at 5,000, peak 29.02 MB tracemalloc.
- **Agent tamper protection.**
  - **`plasma selfprotect status|apply|undo`** hardens the state root on Windows to SYSTEM + BUILTIN\Administrators via SIDs (inheritance disabled, DirectorySecurity/FileSecurity), with saved SDDL backup and DACL-only restore (icacls reset fallback); on POSIX owner-only 0700/0600. `apply` records a binary SHA-256 baseline; `status` compares it and reports Authenticode status honestly (self-signed untrusted root shows `UnknownError`). Dry-run by default, journaled, reversible. Live WS1: apply hardened, `icacls` showed SYSTEM/Administrators only, undo restored the exact original inherited ACL.
  - `posture` adds `tamper_protection`; `lifecycle` adds the `self_protect` machine (24 machines including persisted update); `state audit` validates `selfprotect-state.json`.
- **Docs and help.** New/updated help entries for `selfprotect *`, `eval adversary`, `eval soak`, `tap etwti --verify-broker/--ingest`, edge targets and exports, and state audit; 289 served commands, 236 capability commands, 26 MCP tools.
- **Tests.** 1329 collected, 1308 passed, 21 skipped; ruff clean; bandit 0 medium/high.

## 1.37.2 — 2026-12-30

- **Live calibration II (found validating 1.37.1 on WS1).**
  - **Removed `kp-image-load-temp`.** A 16-second kernel window on WS1 produced 53 `kp-image-load-temp` matches for Plasma's own PyInstaller runtime DLLs extracted under `%TEMP%\_MEI...` (and any PyInstaller/installer app does the same). The rule is removed; process-start-from-temp/public/AppData-temp and image-load-from-public/downloads remain (56 tap rules total).
  - **Removed `kr-service-create` and `kr-run-key-delete`.** Live debug showed `Kernel-Registry` CreateKey `RelativeName` for HKLM services is `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\...` (no `CurrentControlSet` literal; matching `\Services\` alone also matches noisy `Tcpip\Parameters` subkey creation) and `DeleteKey` (event 3) has no `KeyName` on Server 2022. The live-verified rules are `kr-run-key-create` (`CreateKey` `RelativeName`), `kr-ifeo-create`, `kr-winlogon-create`, and `kr-service-imagepath` (`SetValueKey` `=ValueName|ImagePath`).
  - **Live-verified on 1.37.1/1.37.2:** kernel ETW window (`--providers kernel`) enabled 3/3 providers (0 failures) with `provider_events` `{Kernel-Process:1738, Kernel-File:37490, Kernel-Registry:2924}`; matches and normalised events observed for `kr-run-key-create`, `kr-service-imagepath`, `kf-create-public`, and `kp-process-from-temp` (ProcessStart event 1 with `ImageName` device path under Temp). `tap etwti --probe` exits 3 (ELAM/PPL gated); `plasma tap etwti` shows provider present, admin true, protection none, eligible false. WS2 upgraded to 1.37.1/1.37.2; edge automation pushed/verified/restored a real Windows Firewall rule and nginx target on WS1.
- **Tests.** 1303 collected, 1282 passed, 21 skipped; ruff clean; bandit 0 medium/high.

## 1.37.1 — 2026-12-30

- **Live-estate calibration (validating 1.37.0 on WS1 / WS2).**
  - **Kernel-Registry rules now match real events.** On Windows Server 2022 `Kernel-Registry` event 5 (`SetValueKey`) carries an empty `KeyName` (only `ValueName`/data), so rules keyed on `KeyName` at event 5 could never fire. The rules now use `CreateKey` (event 1, `RelativeName` — verified live) and `DeleteKey` (event 3, `KeyName`) for Run/IFEO/Winlogon/Service key creation and deletion, plus the live `=ValueName|ImagePath` rule; the dormant event-5 `KeyName` rules were removed. 59 tap rules total.
  - **Kernel-Network calibrated as opt-in.** On Server 2022 a user-mode trace delivered zero `Microsoft-Windows-Kernel-Network` events even with all keywords (confirmed with `logman` + `tracerpt`), so `kernel-network` is no longer in the default `kernel` group (`kernel` = kernel-process, kernel-file, kernel-registry). The alias and rules remain for hosts/builds where it emits. The tap summary now includes per-provider `provider_events` counts so an enabled-but-silent provider is visible instead of implied.
  - **Rules files with BOM.** `tap.load_rules` reads `utf-8-sig`, so a rules JSON written by PowerShell 5's default `Set-Content -Encoding UTF8` loads instead of failing with "Unexpected UTF-8 BOM". `tap etwti --probe` and `tap run` now exit 3 when the ETW session cannot start (matching the documented meaning).
  - **Verified live on WS1:** kernel ETW window (`--providers kernel-process,kernel-network,kernel-registry,kernel-file`) enabled 4/4 providers (0 failures), captured `Kernel-Process` ProcessStart + ImageLoad, `Kernel-File` create (`\Users\Public\...`), and `Kernel-Registry` value-write events; `plasma tap etwti` reported provider present, admin true, protection `none`, eligible false (honest ELAM/PPL gating); `tap etwti --probe` exited 3. Edge automation: `edge blocklist push --apply` created the Windows Firewall rule (`PlasmaBlocklistTest1370` → `203.0.113.9`), `verify` was in sync, `restore` removed the rule and rolled back the nginx target file; `state machines`, `state audit`, `capabilities` (231 commands / 26 tools) and `eval swarm` green.
- **Tests.** 1303 collected, 1282 passed, 21 skipped; ruff clean; bandit 0 medium/high.

## 1.37.0 — 2026-12-30

- **Telemetry depth (driverless kernel ETW + honest ETW-TI path).** The ETW tap now subscribes to four kernel manifest providers from an elevated user-mode session — `Microsoft-Windows-Kernel-Process`, `Kernel-Network`, `Kernel-Registry` (write keywords only), `Kernel-File` (create/delete keywords only) — with 26 new rules (process/image from temp/public/downloads, startup-folder file create, shadow-copy delete, Run/IFEO/Winlogon/Service value writes, cloud-metadata TCP connect, port 4444) and exact `=field` matching (`=dport`, `=ValueName`). Kernel matches normalise to `process`/`image_load`/`network`/`registry`/`file` PlasmaEvents with mapped pid/ppid/image/dest_ip/dest_port/registry_path/file_path. The C++ side picks the highest-severity matching rule per event and keeps matches in a bounded severity-prioritised buffer (a storm keeps critical/high instead of first arrivals). `--providers` accepts groups `gap` and `kernel`; `plasma tap list` shows them. `etwti` alias + 10 match-all ETW-TI rules (remote VM alloc/protect/map, APC, SetThreadContext, remote read/write, suspend, driver load/unload) are shipped; `plasma tap etwti [--probe]` reports provider presence, admin, process protection level (`ProcessProtectionInformation`) and ELAM/PPL eligibility honestly — Plasma ships no kernel driver.
- **Edge automation (close the loop on the edge node).** New `plasma/sketch`-independent `plasma/edgepush.py`: reconcile the active blocklist into configured `blocklist.targets` — **nginx** (`deny` include + `nginx -t` + reload), **HAProxy** (one value per line for `src -f` + reload), **CrowdSec** (decisions CSV + `cscli decisions import`), **Windows Firewall** (`<rule>*` inbound block rules, chunked, `Set-NetFirewallAddressFilter`, verified via `Get-NetFirewallAddressFilter`), **IIS** (`ipSecurity` diff via `appcmd`, CIDR→mask spelling, verified via `appcmd list config`). Dry-run by default; atomic writes, backups, test→reload with automatic rollback on failure, kill-switch gate, state (`edgepush-state.json`) and journal (`edgepush-journal.jsonl`). `plasma edge blocklist push|verify|restore|targets`; `enforce` auto-syncs configured targets after an automatic `block_ip`, auto-undo and lease renewal. New blocklist exports: `haproxy`, `crowdsec`, `nftables`, `ipset`. `posture` adds `blocklist_push` (configured/attention/none) and `telemetry_depth` (kernel rule count + ETW-TI status).
- **Code review, FP/FN fixes.**
  - **Authentication status.** 4776 and 4768 are emitted for successes and failures: `plasma/authstatus.py` classifies by status/description/severity. Successful NTLM validations no longer fire `swarm_spray_local`/`estate_spray_swarm`; failed 4768 is not counted as a spray success; `estate_spray_success` requires the success to follow the failures (ledger `failures.by_source` now carries `first`/`last`).
  - **Edge attribution.** `effective_source` walks X-Forwarded-For right-to-left (spoofed left-most entries ignored); RFC 7239 `Forwarded: for=` tokens (quoted/bracketed/port) are cleaned; non-IP tokens are dropped; IPv4-mapped IPv6 addresses normalise to IPv4 for trusted-proxy, CIDR and /24 matching. `edge_army_signature` requires at least one 4xx in the 3-path sequence (benign 200 health-check fleets stay quiet).
  - **Window selection.** `_peak_window` accepts `min_distinct`/`min_count` and `swarm_scan` tests its floors inline; a wide-but-shallow later window can no longer mask an earlier window meeting both thresholds (edge enum/login too).
  - **Watch/state.** Chain dedupe keeps a bounded list of signatures per chain type (concurrent stories each alert once); non-dict alert state no longer crashes a sweep; the 30-minute window sorts by parsed timestamp; future-dated heartbeats are not fresh; canary account regex accepts `DOMAIN\account`; ordered seen-trimming; swarm dedupe eviction moves refreshed keys to the end.
  - **Canary tokens.** HTTP hit reading carries the persisted dedupe `seen` set forward across rotation/truncation.
  - **Enforce.** Approval claims are single-use (`approval_claimed` counts as used); `renew` extends from `max(now, expiry)` and refreshes the blocklist entry TTL; non-numeric journal ids do not crash append; `block_ip` validation accepts IPv6 and CIDR (≥ /8) and rejects loopback/unspecified/broadcast.
  - **Blocklist.** Read-modify-write locked (`agentstate.lock`); allowlist accepts wide ranges (e.g. `/7`, `/0`); unreadable `config.json` fails closed; adding an address to the allowlist lifts existing blocks from list/export/`is_blocked`; IPv4-mapped matching.
  - **Stateful stores.** Jobs record stdout/stderr paths before Popen, `_finalize` never overwrites a terminal state, cancel checks signal failure, dead-worker loss has a grace window; inbox validates rows/`next_seq`, released/nacked rows stay claimable past the cursor, corrupt state files are preserved as `*.corrupt`; agent-token temp file chmod 0600 before replace and `calls_per_hour` clamped to the bounded call log; autoupdate records update-machine progress instead of resetting to idle; `statemachine.load` tolerates non-dict state; `flock` release checks the PID token; tolerant ISO parser handles 7-digit fractions and `+0000` across profile/fleet/estate/edge/query; `detect validate` flags RE2-incompatible constructs (lookaround, backreference, atomic/conditional groups).
- **Implicit state machines formalised.** `lifecycle` adds `BLOCKLIST_ENTRY`, `EDGE_FOLLOW_LOG`, `HEARTBEAT_CHAIN`, `INBOX_ROW`, `JOB`, `EDGE_PUSH_TARGET`, `INDICATOR_BUNDLE` and extends `ENFORCE` with denied/claim/approved/renewed/auto-undo states plus pure classifiers; `MACHINES` registry incl. persisted update machine. New `plasma state machines` and read-only `plasma state audit --root` (reports unknown states/malformed files/heartbeat tamper without mutating); `docs/state-machines.md` updated.
- **CLI/help/docs/site/PDF.** Help entries for every new command; `tap run` provider groups; `edge blocklist` push/verify/restore/targets + new export formats; docs/sensors, swarm-defense, cli, detection, index; website section; PDF addenda.
- **Tests.** 78 new tests (`test_telemetry.py`, `test_edgepush.py`, `test_review_fixes.py`, state-machine tests); 1302 collected, 1281 passed, 21 skipped; ruff clean; bandit 0 medium/high.

The canonical history lives in
[CHANGELOG.md](https://github.com/DrOlu/plasma/blob/main/CHANGELOG.md).
Highlights by release:

## 1.36.1 — 2026-12-30

- **Live-estate calibration (validating 1.36.0 on WS1/WS2).** `swarm_spawn_rate` excludes Plasma's own installers (`_is_self`) and cloud/install/service-wrapper launch agents (`ec2launch.exe`, `ec2launchv2.exe`, `ec2config.exe`, `cloudbase-init.exe`, `sysprep.exe`, `setup.exe`, `unattend.exe`, `nssm.exe`, `winsw.exe`); `swarm_lolbin_breadth` counts only named accounts (skips `-`, SYSTEM and machine accounts) and keys on the bare account. Real stores scan clean on both hosts.
- **Journal robustness.** `enforce._read_journal` skips non-object lines (a JSON-array line in a hand-edited journal no longer crashes `enforce expire`/`renew` or other readers).
- **Windows PID probe hardened.** `jobs._pid_alive` declares Win32 `argtypes`/`restype` (HANDLE-safe) so handle truncation cannot produce a false "lost" job (root cause of an intermittent windows-latest py3.12 CI flake in `job submit --wait`).
- **Tests.** 1 new test plus extended assertions; 1224 collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.36.0 — 2026-12-30

- **Edge.** `plasma edge follow` incremental byte-offset streaming into a bounded rolling window with a HyperLogLog distinct-source sketch (`plasma/sketch.py`); `edge_army_signature`, `edge_swarm_single_shot`, `edge_swarm_subnet`; trusted-proxy X-Forwarded-For resolution (`edge.trusted_proxies`, `--trusted-proxy`); `plasma edge blocklist list|add|remove|export|expire` with TTL, allowlist and /8 guards and cidr/nginx/iis/json exports.
- **Containment.** Automatic actions carry an `auto_undo_minutes` lease; `enforce expire [--apply]` + `enforce renew`; `max_per_type_per_hour` caps; blocklist allowlist guard; Ed25519-signed indicators (`swarm indicators --sign-key/--verify-key`, `estate sync --sign-key`) and `enforce run --indicators [--indicators-key]`.
- **Identity.** `failure_decay` (24h lookback, 6h half-life) → `estate_spray_swarm_slow`; `successes` by source → `estate_spray_success`; adaptive breadth threshold (sqrt scaling from 36 hosts); canary SPN honeytoken (`canary.spns` → `canary_spn_ticketed`).
- **Host.** `swarm_spawn_rate`, `swarm_recon`, `swarm_lolbin_breadth`, `swarm_beacon`, `swarm_identity_burst`.
- **Resilience/perf.** Inbox low-score coalescing (`occurrences`) and priority eviction; sweep cap 60 priority-first + `sweep_truncated`; hash-chained `watch-heartbeat.json` + `plasma watch heartbeat` + posture gap; one tail read per sweep for chain/swarm/edge; incremental `watch-swarm-window.json`; HyperLogLog sketches.
- **Eval/CLI/docs.** `plasma eval swarm` 17 scenarios (7 new); new CLI commands/options and help entries; docs/swarm-defense.md, cli.md, index, website, PDF addenda.
- **Tests.** 40 new tests in `tests/test_army.py`; 1223 collected; full suite, ruff and bandit (0 medium/high) pass.
## 1.35.1 — 2026-12-30

- **Live-estate calibration (found validating 1.35.0 on WS1/WS2).** `swarm_churn` excludes Windows service/COM containers (`svchost.exe`, `dllhost.exe`, `wmiprvse.exe`) and `swarm_branching` excludes service/explorer parents (`BENIGN_SERVICE_PARENTS` + `explorer.exe`, `taskhostw.exe`, `lsass.exe`, `csrss.exe`, `smss.exe`, `wininit.exe`, `winlogon.exe`, `runtimebroker.exe`) — a freshly booted host scanned clean instead of flagging svchost/service-host activity.
- **Estate burst bug.** `estate.merge` dropped zero activity buckets (it only accumulated positive counts), so an estate whose hosts were active in just one 5-minute bucket had a one-key median and never reported `estate_swarm_burst`; the merge now retains every bucket key from the host ledgers.
- **eval swarm.** The estate burst scenario now uses 240 + 120 rows inside a 40-second span so the larger side of any bucket boundary holds ≥ 180 rows (no flake at 5-minute boundaries).
- **Tests.** 3 new tests (service-host churn/branching exclusions, zero-bucket merge burst); 1183 collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.35.0 — 2026-12-30

- **Swarm defence (lake-less).** Host swarm detectors (`plasma swarm scan`: churn, fanout, scan, branching, local spray; wired into `watch` with peak-window dedupe); estate swarm intelligence in the ledger build/merge (`activity` 5-min histogram, `failures` by account/source, `edge` error sources; findings `estate_swarm_burst`, `estate_swarm_breadth`, `estate_spray_swarm`, `estate_spray_slow`, `estate_edge_fanout`); edge access-log ingest and probing detectors (`plasma edge ingest|scan`: enum, login, exploit, distributed); credential canary tokens (`--kind credential`); narrow `enforcement.auto_approve_findings` containment rules with `block_ip`/`kill_process` proposals for edge/estate/swarm findings; estate `indicators.json` propagation + `plasma swarm indicators`; read-only `plasma posture` readiness across detect/deceive/contain/treat; `plasma eval swarm` purple-team scenarios; `examples/plugins/linux-auth-sensor`.
- **Tests.** 52 new tests in `tests/test_swarm.py`; 1180 collected; full suite, ruff and bandit (0 medium/high) pass.
- **Docs.** `docs/swarm-defense.md`, CLI reference, help entries for every new command, website section, PDF addenda.

## 1.34.1 — 2026-12-28

- **Jobs fix (found on the live Windows estate).** `job submit` workers now run the plasma subcommand through the submitting executable/interpreter instead of trying to exec it directly; `job submit --wait` no longer crashes with `TypeError: 'bool' object is not callable`; the Windows liveness probe uses `OpenProcess`/`GetExitCodeProcess` instead of `os.kill(pid, 0)` (which terminates the process on Windows); fixed a race where a fast job's terminal state could be overwritten with `running`; `job wait` timeouts return a clean envelope.
- **Tests.** 5 new tests (real detached child success/failure, wait timeout, liveness probe read-only, CLI remainder `--wait`). 1128 collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.34.0 — 2026-12-28

- **Agentic loops.** Standard JSON envelope + capabilities manifest; durable findings inbox (cursor/lease/ack/nack, SSE stream) fed by watch and estate sync; asynchronous jobs with idempotency keys; scoped agent tokens with allowlists and budgets enforced by serve and MCP, session-tagged audit (`plasma audit --session`); policy-driven auto-approval for reversible actions; request-id idempotent applies; digest-mode query pagination (`--fields --cursor --max-bytes`); `plasma explain <finding_id>`; `plasma eval agent` scenario harness.
- **MCP tools.** `inbox_pull`, `inbox_ack`, `explain_finding`, `job_submit`, `job_status`, `capabilities`.
- **Serve.** `/v1/events/stream` (SSE), token auth, idempotency, session in audit rows; fixed `_audit` returning None so mutating HTTP calls no longer fail with "cannot write the audit row".
- **Help + docs + PDFs + site.** New `plasma help` entries for every new command; `docs/agent-loops.md`; website and both PDF guides updated.
- 1123 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.33.0 — 2026-11-25

- **Chains.** Host binding on every chain (cross-host stitching was FP class #1); domain-preserving identity binding; `exclude_parent` basename matching; `min_score` gate so WHIDS benign rows (0.2) cannot complete persistence; step 0 accepts 4732/4728/4756; persistence step 2 action-shaped with WMI/COM/task-scheduler run-key variants; brute-force floor 5 → 4 failures; every non-overlapping story reported (bounded 10/chain).
- **Watch.** Chain stories reported once per signature (`watch-chain-state.json`); a long-lived story no longer re-fires every sweep.
- **Baseline rules.** SAM `+security`; quoted group names; `\psexesvc`/`MSSE-*` pipes; masquerade anchored to the directory boundary (deep System32 paths fire, WinSxS nesting allowed); `iwr`/`wget` with URL anchor; `ControlSet00\d` service writes with depth anchor; certutil `/urlcache`/`/verifyctl`; ProgramData/Roaming user paths; LSASS caller allowlist (WerFault/Defender).
- **Sigma converter.** Wildcards translate; Sigma escape layer honored; duplicate match variables uniquified; EventID selections become metadata; unknown services refused; `|re` flags preserved. Corpus regenerated at the pinned commit: 259 → 257, 36 repaired, 2 refused honestly.
- **Engine.** `validate` coerces string criticality; `replay` validates candidate rules (`ok: false` on errors); `coverage` reports PowerShell-channel rules live and unsubscribed channels unknown; Sysmon empty-exclude pass-all semantics verified against the live estate (registry telemetry confirmed flowing — the audit's headline claim was refuted, not fixed).
- 1097 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.32.0 — 2026-11-25

- **Critical-band de-saturation.** First-seen identity components cap at 0.85; a row whose novelty is only identity caps at 8.9. Benign first-runs land in the high band; the critical band (9.0+) requires a content signal at 0.95+ or a volume spike. Verified before: a benign `zoom-installer.exe /silent` scored exactly 10.0 — the same as mimikatz.
- **Volume sign fix.** Spikes only (`max(0, z)`); a drop scored max novelty before — one benign logon in a below-median hour reached 10.0. No-baseline hours never score; constant baselines need ≥ 3× median + 5; a lone volume spike caps at 8.5.
- **Service damping narrowed.** Applies only to familiar children of service hosts; first-seen children (PsExec/service-installed payloads) keep full weight — `services.exe>mimikatz.exe` no longer scores 5.5.
- **Dilution guard.** Score floors at half the strongest component; a novel C2 destination on familiar chrome.exe surfaces at 5.0 instead of 1.5. Trace scores weight the rarest edge 0.7/mean 0.3.
- **Poison-resistant rarity.** Counts are trusted only to 50 in the rarity math (tables stay honest for merge/diff); one burst cannot normalise a tool.
- **Estate hygiene.** `profile merge` keeps the newest profile per host; a single-host estate is skipped instead of double-counting the same evidence at weight 2.5.
- **Quoted-path shapes** keep the process identity (`"C:\...\evil.exe" x a.zip` no longer shares a shape with 7-Zip).
- **Updater look-alikes scored.** `plasma-update*` prefix matching is exact now; `plasma-updater.exe` gets no self-damping.
- 1075 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.31.0 — 2026-11-24

- **FP fix — answered feeds are not blind.** When the last identity pull answered with events, zero in-window auth rows now score `estate_identity_unverified` (7, reason `identity_outside_window`); `estate_identity_blind` (9) is reserved for a failed pull or a stopped feed whose last pull brought nothing.
- **FN fix — coverage gaps are visible.** Hosts whose ledger predates coverage blocks are listed in `estate status` under `coverage.unknown` rather than silently skipped.
- **Attribution guard.** `sync` verifies the remote ledger's host and kind, not just its integrity hash; a mismatched reply is a recorded per-host failure.
- **Race fix.** `estate save`, `findings.json` and the identity marker write to per-process temp files before `os.replace`, so overlapping writers cannot corrupt each other.
- **Performance.** Identity dedupe hashes a bounded 64 MB tail of the store instead of the whole file — a large win on hosts with hundreds of thousands of rows.
- **Robustness.** `merge` and `findings` skip malformed ledger sections (wrong types) instead of raising.
- 1070 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.30.0 — 2026-11-24

- **Coverage, not silence.** Host ledgers now include `coverage`: rows seen, identity and Kerberos counts, event kinds, last event/identity times, whether identity events existed before the window, and the last identity pull result.
- **Identity pull marker.** `identity.pull` writes `identity-pull.json` beside the event store on every attempt, with `ok`, `events_seen`, `written` and the error when the Security channel could not answer.
- **Quiet vs blind.** `estate_identity_blind` (9) fires when the pull failed or the identity feed stopped inside the window; `estate_identity_unverified` (7) when other telemetry flows but no identity evidence exists; `estate_no_telemetry` (8) for zero rows; `estate_kerberos_blind` (8) for a `--role dc` host with no 4768/4769; `estate_identity_stale` (8) when the pull marker is older than `--max-identity-age` (default 180 minutes).
- **Role-aware.** Member servers with zero Kerberos events are not flagged.
- 1060 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.29.1 — 2026-11-24

- **Remote ledger integrity.** `estate sync` verifies the SHA-256 of every ledger returned by a host before accepting it; a corrupted reply is recorded as a host failure instead of being merged.
- **Atomic findings.** `findings.json` is replaced atomically, like `estate.json` and per-host ledgers.
- 1051 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.29.0 — 2026-11-24

- **Estate edge ledger.** `plasma estate build` reduces a bounded window to a small hash-sealed count ledger: users, first/last seen, bounded sources, logon types, `user>process` pairs and hashes. No command lines, file paths or event rows leave the host.
- **Merge and correlate.** `estate merge` keeps the newest ledger per host and signs the estate view; `estate findings` raises user fan-out (9 with a shared source, 7 for a same-name pattern), source fan-out, shared file hashes, stale hosts and new host edges against a baseline.
- **Continuous sync.** `estate sync` pulls one ledger per host in parallel over WinRM or files, saves `hosts/<name>.json`, `estate.json` and `findings.json`, records per-host failures without aborting, and supports `--loop --interval`.
- **Bounded and verified.** 200 users, 10 sources per user, 200 process pairs and 256 KiB per host ledger; 5,000 identities on the desk. SHA-256 integrity is verified on load, merge and status.
- **Scale tested.** A 1,000-host, 10,000-identity merge and correlation completes in seconds and stays under the estate byte bound.
- 1051 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.28.1 — 2026-11-22

- **Responder args from a file.** `plasma plugin act --args-file` reads the JSON argument object from disk, avoiding Windows native-argument quoting when the action takes paths.
- 1036 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.28.0 — 2026-11-22

- **Plugin ABI.** Four plugin kinds — sensor, detector, responder, exporter — as bounded external processes with a signed manifest, NDJSON contract, per-record validation, quarantine and dedupe. Plugins never write the store directly.
- **Sensor and detector host.** `plasma plugin run` streams events or findings with a hard timeout, line cap, event cap and stderr log; ten invalid records stop the run.
- **Responder actions.** `plugin act` previews exact argv and returns a plan id; apply requires that id and a reason, checks the kill switch and the plugin's enabled state, verifies, journals and supports undo. Paths are checked against declared roots.
- **Ingest and export.** JSONL, Windows Event Log and HMAC webhook ingest; batched webhook and syslog export with bounded spooling on failure.
- **Signing and scaffolding.** Ed25519 keygen/sign/verify, pinned trust keys, and `plugin new` for all three plugin kinds.
- **Docs and schemas.** `docs/plugin-api.md` plus manifest and envelope JSON schemas.
- 1035 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.27.7 — 2026-11-22

- **TTPForge-driven coverage.** Four new baseline rules close the gaps the ForgeArmory run exposed: masqueraded system binaries (T1036.005), PowerShell download via 4104 (`WebClient`/`DownloadFile`/`Invoke-WebRequest`, T1105), WMI reconnaissance via 4104 (`Get-WmiObject`/`Get-CimInstance` over Win32_ classes, T1047/T1082) and `wmic` query reconnaissance (T1047/T1082). Rule count 21 → 25.
- **Query self-match fixed.** `plasma query --contains X` no longer returns the query process's own command line; the current PID is excluded when the image name matches and the row is under five minutes old.
- **Docs corrected** to the real baseline count.
- 995 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.27.6 — 2026-11-22

- **Defender and ngen parents damped.** A final estate pass showed `mpcmdrun.exe` (Defender) and `ngentask.exe` scoring at the top for genuinely rare but routine shapes. They join the benign service-parent set.
- 990 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.27.5 — 2026-11-22

- **Estate scoring ignores incomplete pairs.** An authentication row has a user but no image; the estate component built `user>` and scored it as first-seen, so 4624 rows topped the ranking at 10.0. Estate components now require a complete image edge or identity pair.
- 989 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.27.4 — 2026-11-22

- **Staged installer recognised.** The second estate pass showed the release downloaded as `plasma-1.27.3.exe` in Temp still topping WS2's ranking. The self-filter now also matches `plasma-<semver>[-suffix].exe`, while look-alike payload names remain scorable.
- 988 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.27.3 — 2026-11-22

- **Self-detection tightened.** Only the shipped `plasma.exe`, `plasma-<version>-windows-x64.exe` and the updater are treated as Plasma's own; a payload called `plasma-anything.exe` is scored like any other image. Children of Plasma's process tree are damped like other service parents.
- Second estate pass also confirmed that the injection markers must not be named `plasma-*` to be visible; that was a test-harness artefact, not a detector rule.
- 988 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.27.2 — 2026-11-22

- **Operational self-noise removed.** Rows and traces rooted in a `plasma*.exe` binary are skipped by default, so an upgrade cannot dominate its own anomaly ranking. `--include-self` restores them.
- **Critical band at 9.0.** With service parents damped, genuine first-seen binaries land at 9.1-9.7 again; the band now starts at 9.0 (high 7.5, medium 6.0).
- 986 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.27.1 — 2026-11-22

- **Estate calibration.** First-run scoring on WS1/WS2 ranked routine servicing (`devicecensus.exe`, `upfc.exe`, `usoclient.exe` and friends) as critical novelty. Children of a small signed service-parent set are now damped by 0.55, and the critical band starts at 9.5 instead of 9.0. Novelty from `svchost.exe` still surfaces, at triage level rather than red.
- No raw-data or profile-format change.
- 984 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.27.0 — 2026-11-22

- **Behavioural profiles.** `plasma profile build` reduces the bounded local store to counts — images, parent→child edges, identity pairs, destination/registry/file families, command-line shapes and robust hourly volume. Tens of kilobytes, no event rows, no raw command lines, SHA-256 integrity.
- **Explainable anomaly scores.** `plasma anomaly score|explain` fuse categorical rarity, first-seen keys, robust daily volume and optional estate rarity into a 0–10 score with per-component counts. Cold profiles return no score.
- **Causal traces.** `plasma anomaly trace` joins process spans by PID/PPID within one host, handles PID reuse, and scores traces by edge rarity. Traces never cross hosts.
- **Estate tier.** `plasma fleet profiles` builds each host's profile where the data lives and returns only the profile, then merges an estate baseline for cross-host rarity.
- **Credential-safe shapes.** `net user <name> <password>`, `--password=...` and similar values collapse to `<cred>` before counting.
- 982 tests collected; full suite, ruff and bandit (0 medium/high) pass.

## 1.26.6 — 2026-11-21

- **Two more chain false positives closed.** `persistence_after_privilege` matched any `schtasks` invocation, so a cleanup `schtasks /delete` completed the chain; it now requires `/create`. It also matched Plasma's own scheduled-task registration; events whose parent is a `plasma*.exe` binary are excluded from that step. Both have regression cases.
- 957 tests collected; full suite and `-W error` pass.

## 1.26.5 — 2026-11-21

- **Chain false positive fixed.** `persistence_after_privilege` matched the bare substring `sched`, so a read-only `Get-ScheduledTask` query completed the chain after an unrelated account change and scored 9 — the automatic-containment band. The step now requires `schtasks`, and a regression case pins the miss.
- 957 tests collected; full suite and `-W error` pass.

## 1.26.4 — 2026-11-21

- **Estate-caught fix.** `Plasma Sensitive File Delete`, `Plasma Hidden File Attribute` and `Plasma Registry Evasion` were first cut at criticality 4-5. WHIDS loaded them (281 genes) and then silently dropped every alert, because `sensors/whids.toml` forwards only criticality > 5. All three now sit at 6.
- `plasma detect validate` warns when a gene's criticality is at or below the WHIDS forwarding threshold, so a rule that can never reach the alert log is visible before deployment.
- Added regression tests for the threshold and the rule set; 957 tests collected.

## 1.26.3 — 2026-11-21

- `Plasma Encoded Cmd` now matches `powershell -e <base64>` as well as `-enc`, `-ec` and `-encodedcommand`, with a base64-length guard.
- Added `Plasma Sensitive File Delete` (T1070.004), `Plasma Hidden File Attribute` (T1564.001) and `Plasma Registry Evasion` (T1112/T1564.001). Their criticality was raised to 6 in 1.26.4 after estate testing showed WHIDS drops anything at or below its forwarding threshold of 5.
- Suppressed PowerShell `__PSScriptPolicyTest` temp artifacts at info/0.2; they were triggering public-folder and SharePoint Sigma rules on both estate hosts.
- Extended `persistence_after_privilege` to recognise `sc.exe create` and `reg add ...\Run`, with sequenced regression cases.
- Added a six-case Atomic Red Team smoke suite: `sensors/atomic-smoke.json`, `tests/test_atomic_fixes.py`, `docs/atomic-smoke.md`.
- 955 tests collected; full suite and `-W error` pass.

## 1.26.2 — 2026-11-21

- `PlasmaWatch`, `PlasmaWhidsWatchdog` and `PlasmaCanaryShield` now register both an `AtStartup` trigger and `StartWhenAvailable`, so enforcement resumes immediately after a reboot or a missed timer run.
- Added restart-on-failure, `MultipleInstances IgnoreNew` and execution time limits to the scheduled tasks; a hung sweep can no longer wedge the schedule.
- `PlasmaUpdate` remains a daily maintenance-window task; it gains overlap protection and a bounded runtime, not a boot trigger.
- `plasma health` now reports present Plasma tasks that lack an `AtStartup` trigger.
- 949 tests collected; full suite and `-W error` pass.

## 1.26.1 — 2026-11-21

- Fixed overlapping labels and link paths in the enterprise architecture SVG/PNG; regenerated the product and operations PDFs.
- No runtime behavior change from 1.26.0.
- 943 tests collected; full suite and `-W error` pass.

## 1.26.0 — 2026-11-21

- **Named-pipe canaries.** `canary pipe deploy|list|remove|serve|install|uninstall`
  creates decoy pipes and a SYSTEM listener. A client that connects is
  identified with `GetNamedPipeClientProcessId`, verified, and killed unless
  protected/trusted. Enumeration alone does not trigger.
- **Proper architecture diagram.** The enterprise AD page now uses a real SVG
  illustration instead of ASCII art, with a PNG companion for the PDF.
- **Enterprise guide expanded** with pipe-canary rollout, scanner caveats and
  disarm steps.
- **Shield hardening from estate drills:** scheduled-task argument quoting,
  fresh-root Sysmon backup, case-preserving Sysmon conditions, journal ids,
  DTD/entity refusal.
- 943 tests collected; full suite and `-W error` pass.

## 1.25.0 — 2026-11-21

- **Active canary shield.** New `plasma canary shield` previews/installs a
  narrow Sysmon FileCreate/FileDelete/RegistryEvent include and a
  one-minute SYSTEM task. When a process creates, deletes or registry-writes
  a canary, the sweep verifies the live PID/image, refuses protected/trusted
  processes and kills the process.
- **Registry canaries.** `canary registry deploy|list|remove` adds decoy
  keys under `Software\PlasmaDecoy` in HKCU or HKLM.
- **False-positive boundary.** Reads do not trigger; Explorer, Plasma,
  Defender, backup and system processes are skipped; protected processes are
  refused. A pure in-place overwrite is still caught by `canary verify` as a
  hash change, without process attribution.
- **Enterprise AD deployment guide.** Detailed installation, configuration,
  GPO/SCCM/Intune rollout, fleet, canary shield, SIEM, operations, rollback
  and troubleshooting for a domain network.
- 933 tests collected; full suite and `-W error` pass.

## 1.24.1 — 2026-11-20

- **ACL intercept refuses without a canary.** `plasma intercept apply` on an
  ACL rule with no matching canary paths now returns a structured JSON
  refusal (`code: REFUSED`) instead of a Python traceback.
- **Invalid summary duration is structured.** `plasma summarize --since
  yesterday` now returns a JSON query error instead of a traceback.
- 921 tests collected; full suite and `-W error` pass; bandit 0 high/medium;
  pip-audit 0 known vulnerabilities.

## 1.24.0 — 2026-11-20

- **Opt-in Defender enforcement.** New `prevent cfa`, `prevent network` and
  `prevent driver-blocklist` controls: preview, plan-gated apply, positive
  verification and rollback by journal id. WDAC remains read-only.
- **Rollback proves the restored value.** CFA/Network Protection and the
  driver-blocklist rollback compare the resulting value with the captured
  previous value, not just the PowerShell exit code.
- **Actionable posture.** `prevent posture` now says which controls Plasma
  can apply, gives the preview command and emits a recommendation per gap.
- **Detection regression suite.** `plasma detect test` runs deterministic
  positive and negative chain cases; a broken expectation exits 2.
- **Security hardening.** All outbound downloads are HTTPS-only with no
  embedded credentials; Sysmon XML refuses DTD/entity input; query regex and
  detection case files are bounded; MCP `get_case` no longer writes.
- **Agent surface.** MCP adds `get_enforcement_posture` (20 tools total).
- 919 tests collected; full suite and `-W error` pass.

## 1.23.0 — 2026-11-20

- **Typed investigation.** `plasma query` adds a closed local query language
  with exact, glob, time, score and aggregate filters. Unknown fields are
  refused. `plasma tree` builds lineage only from explicit `pid`/`ppid`
  edges, and `plasma summarize` reduces a bounded tail to a compact digest.
- **Case workspace.** `plasma case` collects selected events and findings,
  records notes, renders a timeline and Markdown report, and seals every
  artifact with a SHA-256 manifest. `case verify` detects changes.
- **Triggered memory triage.** `plasma memory triage` scans only PIDs
  selected by injection- or credential-shaped alerts, deduplicated across
  runs.
- **Identity coverage.** 4720/4722/4724/4728/4732/4756/4648/4672-class
  account, group and privilege events normalize into the event contract.
  4662/4672 are supported but excluded from the default high-volume pull.
  4688 now retains parent PID for lineage.
- **Detection harness.** `plasma detect validate|diff|replay` compiles rule
  regexes, compares rule sets by name and hash, and replays chains over a
  captured store.
- **Tamper and blind-spot accounting.** `health` verifies canary integrity,
  names blind spots, and includes them in the verdict. `prevent posture`
  reads WDAC, Controlled Folder Access, Network Protection and the
  vulnerable driver blocklist without changing them.
- **Agent surface.** MCP adds `query_events`, `get_process_tree`,
  `get_summary`, `get_coverage`, `get_blind_spots`, `get_case`,
  `scan_memory` and `simulate_policy`. `control policy simulate` explains a
  decision without creating an action, approval or ledger row.
- 900 tests collected; full suite passes.

## 1.22.0 — 2026-11-20

- **Memory scanning.** New `plasma memory scan` binds HollowsHunter/PE-sieve
  as a pinned, on-demand probe for hollowing, implanted PEs, shellcode,
  code patches and IAT hooks. Reports are archived under `<root>/memory/`;
  findings become `source="memory"` alerts.
- **No dumps by default.** `--dump` is explicit and refused with `--all`;
  the scanner is SHA-256 verified before execution.
- **JIT noise control.** Managed .NET shellcode false positives are
  suppressed from the alert stream and reported as a count.
- **Bundled and bounded.** 64-bit and 32-bit scanners are fetched into the
  Windows payload; targeted PID/name scans are the default, `--all` is
  explicit.
- Estate-tested on WS1 with a real `powershell.exe` scan (3.4s deep scan;
  managed JIT suppressed). 846 tests collected; full suite and `-W error`
  pass.

## 1.21.0 — 2026-11-19

- **Intercept phases 0-3.** New `plasma intercept` surface: shadow rule
  evaluation over the event store, NTFS deny/audit protection for canary
  files, a synchronous MCP tool-call gateway, and a native policy broker
  for ACL and firewall rules.
- **Plan-gated and reversible.** Every intercept apply is dry-run first,
  payload-bound, journaled with an undo recipe, verified, and reversible.
- **No kernel driver.** The broker uses gates Windows already owns: NTFS
  ACLs, Windows Firewall, and the MCP boundary.
- **Estate-verified on WS1 and WS2:** shadow matches, canary write denial,
  ACL rollback, firewall rule apply/rollback, and an MCP `INTERCEPTED`
  response.
- 833 tests collected; full suite and `-W error` pass.

## 1.20.1 — 2026-11-19

- **Root help names the token model.** `plasma --help` now says canary files
  and native DNS/HTTP tokens are normalized into the event store, matching
  the command help and the 1.20.0 feature set.
- No behavior change; this is a documentation/help patch on top of 1.20.0.

## 1.20.0 — 2026-11-19

- **Believable file canaries.** Random subdirectories and document names by
  default, valid xlsx/docx/pdf/csv bodies, and no self-identifying marker in
  the file. `--no-randomize` preserves a pinned layout.
- **DNS tokens.** `canary token create --kind dns` allocates a unique
  hostname; `canary sysmon --apply` writes a narrow Sysmon EID 22 include
  and hot-reloads it. Matches become score-8 `canary_dns_tripped` findings.
- **HTTP tokens.** `canary token create --kind http` writes a plausible
  Windows `.url` shortcut; `canary serve` is a loopback-first local
  collector that refuses non-loopback binds without an explicit flag.
- **One evidence path.** DNS/HTTP hits are appended as `source="canary"`
  alert rows, deduplicated across sweeps; `watch` surfaces them, `fleet`
  adds `canary_token_hit` (score 9), and enforcement maps them to
  approval-gated isolation.
- **Canary accounts are in the sweep.** `config.json` `canary.accounts` (or
  `watch --canary-account`) queries 4624/4625/4771/4776; repeated logons are
  deduplicated.
- **Offset fix.** Short append-only logs no longer look replaced when they
  grow, so the first hit is not re-ingested on every sweep.
- Field-tested on WS1 and WS2: file deploy/verify/tamper, real Sysmon EID 22
  query, HTTP collector hit, watch findings, and a real 4625 on a disabled
  canary account. 823 tests collected; full suite and `-W error` pass;
  `ruff check` clean on the changed modules.

## 1.19.3 — 2026-11-18

MSI upgrades now converge the running node.

- **`install --rotate`.** The MSI custom action passes `--rotate`, so after
  staging the new version the installer swaps `bin\plasma.exe` and restarts
  the registered tasks. Previously the package copied a versioned sibling
  and updated `config.json`, but the running node kept executing the old
  canonical binary — an MSI upgrade from 1.19.1 to 1.19.2 left `/healthz`
  reporting 1.19.1.
- **Rotation is all-or-nothing.** A failed canonical swap returns exit 4
  with the rotation detail instead of reporting a successful install.
- Verified on WS2: silent MSI install exits 0, `bin\plasma.exe --version`
  and `/healthz` both report 1.19.3.
- 788 tests collected; full suite and `-W error` pass; `ruff check` clean.

## 1.19.2 — 2026-11-18

Enterprise MSI packaging.

- **The MSI is Authenticode-signed** in the release workflow, using the same
  PFX and timestamp as the exe; `SHA256SUMS` covers the signed MSI.
- **The MSI is built with `-arch x64`**, so it installs under
  `C:\Program Files\Plasma` instead of `Program Files (x86)`.
- Verified on WS2: silent MSI install exits 0, installed exe and `/healthz`
  report 1.19.2.
- 786 tests collected; full suite and `-W error` pass; `ruff check` clean.

## 1.19.1 — 2026-11-18

Holistic security and correctness review.

- **HTTP boundary:** canonical parsed command paths, complete read-only
  coverage, loopback-only default key, TLS handshake in the worker thread,
  request-smuggling defenses, incremental output caps, audit redaction and
  fail-closed auditing for mutations.
- **Response/prevention:** kill switch covers undo and prevention, approval
  queue re-checks policy and is atomic, protected paths/processes/tasks are
  hardened, plans are identity- and time-bound, capture failure gates
  automatic kills, prevention rollback is plan-gated and verified.
- **Collection/data:** tap/observatory/drift redaction, identity failure
  reporting, malformed WHIDS/watch rows skipped, content-aware dedupe,
  trace validation/MSI hardening, deep persistence parsing, BOM-safe store,
  canary/fleet/health/Sigma/notify/FIM fixes.
- **Install/update:** dry-run is read-only, operator config is preserved,
  Sysmon and updates require valid signatures, ring/hold/promote logic
  fixed, rotation/rollback/locking hardened, prerelease ordering fixed.
- **Agent trust:** policy type validation, fail-closed tenants, ledger
  truncation checkpoint, terminal denials and single-use approvals.
- 785 tests collected; full suite and `-W error` pass; `ruff check` clean.

## 1.19.0 — 2026-11-18

Agent-oriented help for every command.

- **Every command has a detailed help page.** Description, examples,
  notes, safety, output and see-also, not just flags. `-h` works
  everywhere.
- **`plasma help` is the discovery command.** Grouped command map and the
  dry-run → plan → apply workflow; `plasma help <path>` for one command.
- **`plasma help --json` is the machine catalog.** Schema
  `plasma.help/1` with every path, argument, example and safety class.
- **The HTTP API carries the same metadata.** `/v1/commands` rows include
  summary, description, examples and safety; `help --json` is executable
  through `/v1/exec`.
- 755 tests collected; full suite passes; ruff error-level checks clean.

## 1.18.6 — 2026-11-18

Manual administrator updates can clear SYSTEM-owned stale processes.

- **Escalate the cleanup to SYSTEM when needed.** A remote Administrator
  token often cannot terminate SYSTEM-owned `serve` processes
  (`Access is denied`), which left the old API image on port 9999 after a
  manual `update auto`. If any plasma process survives the direct kill and
  the updater is not already SYSTEM, it registers a one-shot SYSTEM task to
  finish the cleanup, waits, and removes the task. The normal
  `PlasmaUpdate` path is already SYSTEM and skips the escalation.
- 743 tests collected; full suite passes; ruff error-level checks clean.

## 1.18.5 — 2026-11-18

Serve-process cleanup that works on hardened hosts.

- **Identify lingering plasma processes by image name.** WS1 hides
  `CommandLine` and `ExecutablePath` from WMI, so the command-line match
  used in 1.18.4 found nothing and the old serve process kept port 9999.
  The updater now walks its own ancestor chain and stops every other
  `plasma*` process before rotation. All of them are restarted by
  `_start_tasks` (or by their normal schedule), and the update process
  cannot kill itself.
- 742 tests collected; full suite passes; ruff error-level checks clean.

## 1.18.4 — 2026-11-18

Ring selection and serve restart fixes found on the live estate.

- **An explicit host ring now wins.** A host assigned to `canary` was still
  compared against the configured default (`broad`) and skipped by the
  `PlasmaUpdate` task. `update auto` now derives the ring from the host's
  assignment, falling back to `config.json` only when the host is unassigned.
- **Restarting `PlasmaServe` actually restarts the API.** PyInstaller's
  one-file bootloader re-execs itself as a child; `schtasks /end` killed the
  parent but left the child holding port 9999, so `/healthz` kept reporting
  the old version. The updater now stops lingering `serve` processes before
  rotation so the restarted task binds and serves the new binary.
- 742 tests collected; full suite passes; ruff error-level checks clean.

## 1.18.3 — 2026-11-18

Manual `update apply` shares the hardened rotation path.

- **`update apply` now quiesces and restarts the scheduled tasks** with the
  same `rotate_running` helper as `update auto`, so the manual path cannot
  hit the in-use-image failure that prompted 1.18.2.
- 738 tests collected; full suite passes; ruff error-level checks clean.

## 1.18.2 — 2026-11-18

Self-update rotation reliability on Windows.

- **The tasks holding the binary are quiesced around the swap.**
  `PlasmaServe`, `PlasmaWatch`, `PlasmaWhidsWatchdog` and
  `PlasmaIdentityPull` stop before rotation and restart afterwards; a
  serve-launched update skips `PlasmaServe` so it cannot kill itself.
- **Retries and stale-backup recovery.** A locked image is retried five
  times, a stale `.old` backup is preserved under a unique name, a
  read-only attribute is cleared first, and a failed swap restores the
  previous binary. `PlasmaServe` restarts after the update, so `/healthz`
  reports the new version.
- 737 tests collected; full suite passes; ruff error-level checks clean.

## 1.18.1 — 2026-11-18

Self-update install robustness.

- **A locked staged exe no longer aborts the install.** The installer
  skips the `sys.executable` copy when the bytes already match and
  tolerates a locked destination; the updater's rotation is authoritative.
- 731 tests collected; full suite passes; ruff clean.

## 1.18.0 — 2026-11-18

Measured self-update.

- **`plasma update auto`** checks the latest release and applies it through
  the existing SHA256 + Authenticode + install + rotate path. Signed
  releases only.
- **`PlasmaUpdate` daily SYSTEM task** with a random minute inside the
  02:00–05:00 maintenance window. `--no-autoupdate` disables it.
- **Ring-aware:** `broad` waits 24 hours; `canary` updates immediately;
  `rollback` never auto-updates.
- **Kill-switch aware; one update at a time; previous binary kept.**
- **Canonical `plasma.exe` rotated** and `PlasmaServe` restarted after a
  successful update.
- **`update-journal.jsonl` and `update-state.json`** record every attempt.
- 731 tests collected; full suite passes; ruff clean.

## 1.17.1 — 2026-11-17

Critical process-guard fix.

- **Protected process names were not matched.** `_g_process` wrapped the
  `Get-CimInstance` assignment in parentheses, so PowerShell emitted the
  whole CIM object as a formatted table. The guard compared table text to
  `PROTECTED_PROCESSES`, and `kill_process` on LSASS, CSRSS, SERVICES,
  WINLOGON, WHIDS or Sysmon minted a dry-run plan instead of refusing.
  The assignment is now bare and the guard refuses as designed.
- 716 tests collected; full suite passes; ruff clean.

## 1.17.0 — 2026-11-17

Measured protection is armed by default.

- **Automatic containment is on, but narrow.** Default policy:
  `enabled: true`, `mode: "enforce"`, `min_score: 9`,
  `allowed_actions: ["snapshot", "kill_process"]`, 2 actions per run,
  30-minute cooldown. Snapshot is written before the kill.
- **Everything else stays human-approved.** Isolation, quarantine,
  disabling users, removing admins, stopping services, credential
  rotation, task/Run-key/WMI removal and IP blocking require approval.
- **`PlasmaWatch` drives the sweep.** A SYSTEM task runs
  `watch once --enforce` every 5 minutes. `--no-autoprotect` installs the
  old dry-run posture and removes the task.
- **Protected components stay protected in code.** WinRM, RDP, WHIDS,
  Sysmon, LSASS, BFE, MpsSvc, Administrator, SYSTEM and service accounts
  are refused. Isolation keeps RDP/WinRM open.
- **Upgrades migrate the old default; custom blocks are preserved.**
- **New `plasma protect` commands:** `status`, `arm`, `disarm`,
  `protected`.
- 715 tests collected; full suite passes; ruff clean.

## 1.16.3 — 2026-11-17

Command-tree type metadata.

- **Options and positionals carry their argparse type.** `/v1/commands` now
  reports `type` (`int`, `str`, or null) for every option and positional.
  The OpenAPI `Option` and `Positional` schemas require the field.
- 698 tests collected; full suite passes; ruff clean.

## 1.16.2 — 2026-11-17

Serve hardening, command-tree completeness and explicit lifecycles.

- **Serve concurrency and edge cases.** Argparse validation is serialized;
  API keys are compared as bytes; a missing `Content-Length` returns 411;
  the handler has a socket timeout; broken pipes are ignored; child
  processes get UTF-8 I/O, `stdin=DEVNULL`, and a process-tree kill on
  timeout.
- **Audit reliability and redaction.** Audit appends are serialized and
  use a 30 s lock timeout; failed writes are logged. `--prompt` values and
  credential-shaped argv items are redacted.
- **Command tree completeness.** `/v1/commands` returns a separate `root`
  and 127 commands, each with `positionals` as well as options. The
  OpenAPI schemas describe both.
- **Explicit lifecycles.** `plasma/lifecycle.py` names the serve request,
  plan, approval, enforcement, prevention, WHIDS, FIM, canary, drift,
  identity-schedule, capture, fleet, kill-switch, tenant and ring
  machines, with pure classifiers used by the modules.
- 698 tests collected; full suite passes; ruff clean.

## 1.16.1 — 2026-11-17

OpenAPI 3.1 for `plasma serve`.

- **`GET /openapi.json`** publishes an OpenAPI 3.1 document covering the
  four API routes, both auth schemes, the request/response envelopes and
  the error responses. No auth required.
- **`GET /docs`** serves a self-contained HTML reference that renders the
  spec; no CDN, no external dependency.
- **`plasma/openapi.py`** is the single source of truth; `info.version`
  tracks the package version, and a unit test asserts the spec paths and
  the server routes do not drift apart.
- 674 tests collected; full suite passes; ruff clean.

## 1.16.0 — 2026-11-17

`plasma serve`: the full CLI over an authenticated HTTP API.

- **One endpoint, the whole CLI.** `POST /v1/exec` takes an argv list and
  runs it through the real parser, so every command, flag and default is
  available exactly as it is on the command line. `GET /v1/commands`
  returns the full command tree with options, mutating flags and
  long-running markers.
- **API-key auth.** Bearer token or `X-API-Key`; the default is
  `plasmaplasma` for lab use, and `--api-key-file` or
  `PLASMA_SERVE_API_KEY` overrides it.
- **Read-only mode.** `--read-only` refuses every command that changes host
  or Plasma state, including any `--apply`.
- **Bounded execution.** Each call runs in a child process with a hard
  timeout, a 1 MiB request cap and an 8 MiB output cap.
- **Audit.** Every call is appended to `<root>/serve/audit.jsonl`.
- **TLS.** `--tls-cert` and `--tls-key` wrap the listener in HTTPS.
- 667 tests collected; full suite passes; ruff clean.

## 1.15.9 — 2026-11-17

Canary collector performance.

- **`observe canary` filters server-side.** The collector pulled every
  4624/4625 for seven days and timed out at 240 s on a busy DC. It now uses
  a `FilterXPath` on `TargetUserName`, so only canary logons cross the wire.
- 639 tests collected; full suite passes; ruff clean.

## 1.15.8 — 2026-11-17

Operational gaps from the deep drill.

- **Observatory collectors get 240 s.** `observe edges` and `observe canary`
  exceeded the 90 s limit on a busy domain controller. The default is now
  240 s; the dedicated `canary status` and `fim verify` paths are unchanged.
- **Fleet pull ships in the frozen exe.** `pywinrm` is now a build
  dependency and is collected by PyInstaller, so `plasma fleet scan` works
  from the single-file binary, not only from a Python desk install.
- **Terminal approvals leave the queue.** `control approvals list` no longer
  shows rows whose outcome is `approval_invalid`, `denied` or `expired`;
  the audit ledger still keeps the history.
- 638 tests collected; full suite passes; ruff clean.

## 1.15.7 — 2026-11-17

Run-key allowlist fix from the deep drill.

- **`remove_run_key` accepts the canonical registry spelling.** The
  allowlist regex was case-sensitive and expected `SOFTWARE`; the real key
  is `Software`, so every `HKCU:\Software\...\Run` target was refused.
  The regex is now case-insensitive.
- 637 tests collected; full suite passes; ruff clean.

## 1.15.6 — 2026-11-17

Final WHIDS storm field.

- **WHIDS `storm_first_ts` alerts validate.** The strict contract carries the
  timestamp WHIDS writes on storm alerts. WS1 parses 24,965/24,965 events;
  WS2 90,724/90,724.
- 636 tests collected; full suite passes; ruff clean.

## 1.15.5 — 2026-11-17

Last contract field from the 1.15.4 estate audit.

- **WHIDS `storm_count` alerts validate.** The strict contract carries the
  integer `storm_count` WHIDS writes on storm alerts. WS1 now parses
  24,874/24,874 events; WS2 89,603/89,603.
- 635 tests collected; full suite passes; ruff clean.

## 1.15.4 — 2026-11-17

Final contract edges from the 1.15.3 estate audit.

- **Long command lines validate.** Encoded PowerShell can exceed 8 KiB;
  `cmdline` now allows 32 KiB.
- **WHIDS `storm` alerts validate.** The strict contract carries the boolean
  `storm` field WHIDS writes on storm alerts.
- 634 tests collected; full suite passes; ruff clean.

## 1.15.3 — 2026-11-17

Deeper contract audit from the same estate drill.

- **WHIDS `suppressed` alerts validate.** The strict `PlasmaEvent` contract
  now carries the `suppressed` reason WHIDS writes on suppressed alerts.
- **`dest_ip` accepts workstation names and IPv6 zone IDs.** 4776 NTLM
  events put the calling machine in `dest_ip`; IPv6 may carry `%zone`.
  A 10,000-event sample from each host now validates with zero failures.
- 633 tests collected; full suite passes; ruff clean.

## 1.15.2 — 2026-11-16

Field-found fixes from the neuralOSd-orchestrated estate drill.

- **DTrace events now validate.** The strict `PlasmaEvent` contract accepts
  `source="dtrace"`, `kind="trace"`, `event_id=0` and `action="observed"`.
  Before this, every DTrace row was counted as a parse failure: 1,419/22,818
  events on WS1 and 765/77,950 on WS2.
- **Persistence chains read the command line.** `description` matchers now
  also search `cmdline`, so a real 4688 `net user /add` followed by
  `schtasks` fires `persistence_after_privilege` instead of being invisible.
  Findings now carry the matched `cmdline` as evidence.
- **Snapshot and remove-admin survive domain controllers.** The
  `Administrators` lookup uses `net localgroup Administrators` instead of
  `Get-LocalGroupMember -Group 'Administrators'`, which fails with “group not
  found” or Win32 error 1789 on some hosts. The same fix covers
  `observatory.sketch`.
- 631 tests collected; full suite passes; ruff clean.

## 1.15.1 — 2026-11-15

Two field-found follow-ups to the review.

- **Non-terminating PowerShell errors now fail the action.** `Disable-LocalUser`
  on a missing account writes an error but leaves `$LASTEXITCODE` at 0, so
  the action was journaled as applied. `actuate` now runs payloads with
  `$ErrorActionPreference='Stop'`; the estate drill now records
  `mode: failed`.
- **PowerShell BOM state files are readable.** `Set-Content -Encoding UTF8`
  writes a BOM; `agentstate.read_json` and the kill-switch reader now use
  `utf-8-sig`. The kill-switch restore drill had left the switch engaged.
- 605 passed / 21 skipped.

## 1.15.0 — 2026-11-15

Holistic security and state-machine review.

- **Failed actions are no longer reported as applied.** `actuate` now checks
  the payload exit code, journals `mode: failed` with a `failure` reason,
  and still allows undo of a partially applied action. Playbook undo marks
  the whole reversal failed instead of claiming success.
- **Locks cover the whole operation.** A shared `agentstate.lock` uses a PID
  token and a 300 s stale window; the old 30 s window let a second process
  steal the actuate journal lock during a 60 s apply. State machines,
  ledger, prevention, enforcement, rings, killswitch and policy writes use
  it.
- **Kill switch fails closed.** A corrupt `killswitch.json` now reports the
  switch engaged instead of silently disabling containment.
- **MCP is least-privilege by default.** A harness that does not declare
  `PLASMA_SCOPES` gets read-only scopes, not `*`. Policy evaluation with no
  scopes denies instead of inheriting a wildcard.
- **Update pinning works.** `download_and_verify` honours the requested tag
  (it silently installed latest before), matches the SHA256SUMS line to the
  actual exe asset, and `update apply --tag` exposes it.
- **Path and quoting hardening.** Manifest verification rejects `..` paths;
  the WHIDS watchdog task escapes single quotes; DTrace validation catches
  whitespace-separated `system (`; AppLocker allow paths reject control
  characters; WMI capture and removal use the same bounded set.
- **Enforcement approvals are single-use and policy-checked.** Pending
  requests are deduplicated, consumed on approval, and re-checked against
  the current allowlist.
- 602 passed / 21 skipped.

## 1.14.3 — 2026-11-15

Fix the section-injection predicate.

- `NtMapViewOfSection` takes `(SectionHandle, ProcessHandle, ...)`. The
  script filtered `arg0` (the section handle) against the process
  pseudo-handle, so the predicate was always true and fired on every
  section map. It now filters `arg1`.
- Negative control on WS2: the old predicate produced 12 rows in 5 s
  (including Sysmon mapping its own sections); the fixed predicate produced
  0. The chain still requires a remote thread from the same image.
- Removed the constant `remote` / `remote_thread` fields the scripts emitted
  after the predicate had already established the distinction.
- The handle test is split per script instead of looping over three
  different syscall signatures.
- 583 passed / 21 skipped.

## 1.14.2 — 2026-11-15

Enable both halves of the named-pipe rule.

- The Sysmon `PipeEvent` include filter named only `CreatePipe`, so EID 18
  (ConnectPipe) never fired. A live pipe-connect test on WS1/WS2 returned
  zero EID 18 events. The config now includes both types.
- The telemetry parser honours the `EventType` filter instead of assuming
  the element enables 17 and 18 together.
- 583 passed / 21 skipped.

## 1.14.1 — 2026-11-15

Ship the config the telemetry axis reads.

- `sysmon-config.xml` is now part of the embedded sensor payload. Without
  it, an installed node could not derive `live`/`dormant` and reported 17
  techniques as `unknown` (weighted 82.7 instead of 85.9). The field check
  caught it on both hosts.
- 581 passed / 21 skipped.

## 1.14.0 — 2026-11-15

Telemetry provenance, and the injection primitives that leave no RWX flip.

- **Third provenance axis** — coverage derives `live` / `partial` / `dormant`
  / `unknown` per rule and technique from the shipped Sysmon config. Weighted
  coverage counts only rules that can fire; `weighted_all_pct` keeps the
  unfiltered number for comparison, and `dormant_techniques` names what is
  inventory rather than coverage.
- **Dormant rules made live** — the config now enables DriverLoad (6),
  unsigned ImageLoad (7), LSASS ProcessAccess (10) and PipeEvent (17/18).
  The LSASS, unsigned-driver and named-pipe rules from 1.10.0 are no longer
  inventory. `sysmon_config` is a health check that names missing event IDs.
- **Config drift fixed** — `sensors/sysmon-config.xml` and the installed
  config are now the same document; the FileDelete include filter the docs
  promised is present, and FileCreate is documented.
- **Injection depth** — four new reviewed DTrace scripts: thread hijack
  (`NtSetContextThread`), hollowing (`NtUnmapViewOfSection`), section map
  (`NtMapViewOfSection`) and remote write (`NtWriteVirtualMemory`). Four
  chains bind them to a remote thread from the same image; the write chain
  covers the case with no RWX flip and no new thread of its own.
- 580 passed / 21 skipped.

## 1.13.0 — 2026-11-15

Detection breadth, finally. The pipeline existed; the corpus did not.

- **259-rule SigmaHQ corpus** (`sensors/plasma-sigma.gen`) converted from
  the Windows/Sysmon tree at commit `54967d64`, curated to 168 techniques.
  Provenance in `sigma-sources.json`; the data ships under DRL 1.1 with the
  licence text, not MIT. Rebuild with `tools/sync_sigma_corpus.py`.
- **Coverage** moves to **94.6% rollup (35/37), 89.2% exact (33/37), 85.9%
  fidelity-weighted**. Blind set is down to input capture: T1056,
  T1056.001.
- **Converter correctness** — gene conditions now translate Sigma `not` to
  the gene `!` grammar. The first field load proved WHIDS rejects `not`
  outright; 278 rules (19 baseline/IOC + 259 Sigma) now compile and load
  with no errors. Unsupported modifiers (`windash`, `cidr`, `base64offset`,
  `fieldref`) are refused rather than mistranslated. `|all` is implemented
  as an AND of per-value match variables; upstream author and source file
  are preserved for DRL attribution.
- **Containment auto-path** now includes credential access (T1003 family)
  and token manipulation (T1134 family), still behind the score-9 floor and
  the capture-first snapshot.
- **Prevention safety** surfaces `capture_ok` at run level.
- 572 passed / 21 skipped.

## 1.12.2 — 2026-11-15

Response review fixes: capture the evidence before deleting it.

- **Capture before containment.** `enforce` now writes one host-state
  snapshot (read-only export, through the dry-run + plan gate) before the
  first automatic `kill_process` in a run. Killing the injecting process
  destroys the in-memory artifact the detection exists to surface; the
  journal records `capture: applied|failed|skipped`. Default
  `allowed_actions` is now `["snapshot", "kill_process"]`. Operators can
  drop snapshot for speed or move kill into `require_approval` for
  forensics first.
- **Egress DNS warning.** `prevent egress` warns when no port-53 destination
  is in the allowlist, instead of leaving the documentation to promise a
  guard the code did not enforce. It still refuses an empty allowlist.
- **Security-model anchors committed** — enforcement and prevention
  journals/backups are recorded in the published threat model (the edit
  landed after the 1.12.1 tag).
- Website response copy no longer implies all action is manual.
- 563 passed / 21 skipped.

## 1.12.1 — 2026-11-15

Field fixes from the first prevention drill on the estate.

- **AppLocker verification** now reads the local policy object. `-Effective`
  lagged the local write and reported zero rules immediately after a
  successful apply; the field drill showed `applied: true, rules: 0`.
  Verified on WS2: apply → 4 rules, audit mode; rollback → 0 rules.
- **AppLocker rollback** applies an empty policy when there was no prior
  policy. Removing the registry key did not clear a locally-applied policy;
  the empty-policy path does (verified on WS2).
- **Prevention status** no longer reports a phantom `null` ASR rule when
  Defender returns empty arrays.
- 558 passed / 21 skipped.

## 1.12.0 — 2026-11-15

Prevention, in two honest tiers.

- **Tier 0 — `plasma enforce`**: watch findings become policy-gated,
  reversible containment. Injection findings and chain detections kill the
  accessing process; a tripped canary queues host isolation for approval.
  Off by default and dry-run unless `enabled` + `mode: enforce` are set.
  Score floor, per-run cap, cooldown, action allowlist, approval queue,
  kill switch and a decision journal. `watch once --enforce` wires it to a
  sweep.
- **Tier 1 — `plasma prevent`**: AppLocker (audit by default), firewall
  egress default-deny with a mandatory allowlist, Defender ASR rules and LSA
  protection. Every control is dry-run first, plan-gated, verified, journaled
  and rollbackable by id.
- **Still no kernel driver.** Inline blocking at the file/process/network
  boundary is delegated to Microsoft's signed enforcement points; Plasma owns
  the policy, evidence and rollback. This is a deliberate limit, documented
  in `docs/prevention.md`.
- Findings now carry structured entities (pid, user, path, technique) so
  enforcement acts on data instead of re-parsing text.
- 555 passed / 21 skipped.

## 1.11.0 — 2026-11-15

Identity coverage beyond logons, and the lineage edge that was missing.

- **Kerberos and NTLM** — `identity pull` now reads 4768 (TGT), 4769
  (service ticket), 4770 (renewal), 4771 (pre-auth failure) and 4776 (NTLM
  credential validation) in addition to 4624/4625. Kerberos IDs are
  KDC-generated: a domain controller reports them, a member server reports
  zero, and the result says so rather than erroring.
- **4688 process lineage** — process-creation records are normalized as
  `kind="process"` with creator subject, parent image, full image path and
  command line (redacted). This is the creator→child edge the store did not
  have; Sysmon EID 1 remains the richer source where installed.
- **`kerberos_brute_force` chain** (score 9) — five 4771 pre-auth failures
  followed by a 4768 TGT success for the same account within 30 minutes.
- **Bounded and allowlisted** — `--max-events` (default 2000) caps every
  pull; `--ids` accepts only the supported set, rejecting anything else
  before PowerShell runs. Machine accounts and realm-qualified UPNs are
  normalized correctly.
- Field-verified on the estate: WS1 (DC) produced 4768/4769/4771/4776 and
  4688 rows with zero normalization failures; WS2 (member) produced 4688
  lineage and zero Kerberos, as expected.
- 529 passed / 21 skipped.

## 1.10.1 — 2026-11-15

Two claims made honest, one release after the features landed.

- **Evidence class is derived, not declared.** A tap rule whose only match
  key is `substr` is keyword evidence; anything structured is behavioural.
  The label is computed from the rule at coverage time, so it cannot drift
  from the rules. Result: 15 keyword-only techniques (was reported as 2),
  and `weighted_pct` falls to the honest **64.7%** (was 80.3%). It climbs
  back as behavioural rules land.
- **PyYAML is no longer a startup dependency.** `import yaml` moved into the
  Sigma parser; `plasma sigma convert` gives a clean message if PyYAML is
  absent, and every other command (watch, canary, coverage, `--version`)
  starts without it.
- 513 passed / 21 skipped.

## 1.10.0 — 2026-11-15

Detection breadth, standing authentication, and coverage honesty.

- **Sigma -> gene converter** (`plasma sigma convert`): Windows/Sysmon
  categories, field modifiers and boolean conditions map mechanically; every
  refused rule is reported with its reason.
- **Three Sysmon gaps closed** — EventID 10 (LSASS access, T1003.001),
  EventID 6 (unsigned driver from a user-writable path, T1014), EventID
  17/18 (PsExec/Cobalt-shaped named pipes, T1021/T1090).
- **FIM** (`plasma fim baseline|verify|status`): configurable critical paths,
  hash/size diff, and watch findings at 8 (modified/removed) and 6 (added).
  This is the PCI DSS 11.5.1 control, separate from canaries.
- **Standing identity pull** — `install`/`update` registers the SYSTEM task
  `PlasmaIdentityPull` (15 minutes), so 4624/4625 reach the store between
  operator sweeps. `plasma identity schedule|schedule-status|unschedule`.
- **Coverage provenance** — T1055/T1055.001 are labelled `keyword-only` and
  discounted in `weighted_pct`. T1021 is now in the core matrix and covered
  by the named-pipe rule. Coverage: 91.9 rollup (34/37), 75.7 exact (28/37),
  80.3 weighted; blind T1056, T1056.001, T1112.
- 509 passed / 21 skipped.

## 1.9.5 — 2026-11-15

Consistency and claim corrections.

- `inject-rwx` now tests the target handle with the same low-word form as
  `inject-remote-thread` (`(arg0 & 0xffffffff) == 0xffffffff`). Both scripts
  make one platform assumption; a build that truncates 64-bit literals can
  no longer turn self-RWX into a high-severity event.
- `injection_apc_chain` (score 9, 30 s) escalates a cross-process RWX flip
  followed by an APC from the same image. `inject-apc` is documented as
  high-volume and is not chained on its own.
- README no longer claims WHIDS kills or contains: the shipped config is
  detect-only (`report`), and containment lives in the plan-gated response
  plane.
- 492 passed / 21 skipped.

## 1.9.4 — 2026-11-14

Injection evidence precision, with positive controls on both hosts.

- `inject-rwx` matches RWX with modifier bits (`arg3 & 0xff == 0x40`) and
  records whether the caller targeted itself or another process. Self-RWX
  scores 5 (JIT warm-up); cross-process RWX scores 8.
- `injection_chain` requires a cross-process RWX row (`"self": 0`), so a
  process warming up its own JIT pages can never satisfy the first step.
- `inject-remote-thread` compares only the low 32 bits of the target handle,
  avoiding an untyped 64-bit literal; `inject-apc` covers the
  `NtQueueApcThread` family, including `NtQueueApcThreadEx2`.
- Positive controls on WS1 and WS2: local RWX produced `self=1` score 5;
  `VirtualProtectEx` on a scratch notepad produced `self=0` score 8;
  `CreateRemoteThread` produced a remote-thread row; `QueueUserAPC`
  produced an `NtQueueApcThreadEx2` row. All three scripts compile and pass
  `trace selftest` on both hosts.
- 488 passed / 21 skipped.

## 1.9.3 — 2026-11-14

Kernel-boundary process-injection evidence (T1055).

- New reviewed DTrace scripts: `inject-rwx` (`NtProtectVirtualMemory` with
  PAGE_EXECUTE_READWRITE) and `inject-remote-thread` (`NtCreateThreadEx`
  into another process). Both use the stable syscall provider and compile
  plus pass `trace selftest` on WS1 and WS2; firing was positively
  controlled in 1.9.4.
- `injection_chain` (score 9, 120 s) binds both halves to the same image,
  so ordinary system thread creation cannot collide with a JIT RWX page.
- DTrace remains on-demand and is excluded from always-on coverage:
  91.7 / 75.0 / 83.3, blind T1056, T1056.001, T1112.
- 484 passed / 21 skipped.

## 1.6.2 — 2026-11-13

- **DTrace readiness is capability-based** — the "2.0" package still calls
  itself 1.1.0 / Sun D 1.13.1, so `trace check`/`provision` no longer chase
  a version string; installed + enabled means ready.

## 1.6.1 — 2026-11-13

- **DTrace version probe** — `trace check` runs the resolved `dtrace.exe`.
- **Trace rows use `tid`** — `pid` is not portable across the DTrace builds
  on the estate; `tid` works on both hosts.

## 1.9.2 — 2026-11-14

- DTrace normalized descriptions pass through the credential redactor.
- 475 passed / 21 skipped.

## 1.9.1 — 2026-11-14

- Fix ACL hardening on existing installs: recursive inheritable ACEs left
  files with an empty effective DACL and blocked execution. Add explicit
  Full Control to existing children after the root inheritance change.
- 475 passed / 21 skipped.

## 1.9.0 — 2026-11-14

Secure-code review release.

- MCP tenant/scopes are server-authoritative; client `_meta` claims are
  ignored unless PLASMA_TRUST_CLIENT_META=1. Tenant-filtered reads, local
  health ownership, local-only isolate_host.
- Allow lists cannot bypass assist/supervised approvals. Malformed params
  and approval ids are refused; oversized JSON-RPC lines are bounded.
- DTrace MSI requires a valid Microsoft Authenticode signature.
- Webhook URLs must be HTTPS; Telegram tokens redacted from errors.
- Plasma root ACL restricted to SYSTEM/Administrators at install.
- WinRM fleet transport requires HTTPS unless explicitly opted out.
- Isolation adds outbound management allows; loopback/broadcast block
  targets refused; current user protected; gene domains escaped.
- 474 passed / 21 skipped.

## 1.8.7 — 2026-11-14

- Suppress PowerShell's `__PSScriptPolicyTest_*.ps1` scratch-file deletes
  in whids and exclude their identical hashes from fleet shared_hash.
- 454 passed / 21 skipped.

## 1.8.6 — 2026-11-14

- fleet WinRM pull reads a bounded tail instead of the whole store; large
  stores no longer exceed the WinRM envelope (HTTP 400).
- 452 passed / 21 skipped.

## 1.8.5 — 2026-11-14

- whids.pull updates watch-alerts-state so a pull is not immediately
  reported as an unpulled backlog.
- Legacy inverted storm summaries are normalised for coverage.
- 452 passed / 21 skipped.

## 1.8.4 — 2026-11-14

- Storm groups are sorted by timestamp before sampling/summary; rotated
  logs are scanned by path, so the window could otherwise be inverted.
- 451 passed / 21 skipped.

## 1.8.3 — 2026-11-14

- whids.pull coalesces repeated identical alerts into samples + a storm
  summary (count, first/last, max score). Re-pulling is idempotent.
- watch collapses identical high-criticality findings with an occurrence
  count, so one loop cannot consume the ten-item budget.
- 450 passed / 21 skipped.

## 1.8.2 — 2026-11-14

- Service-registry suppression now covers Windows service binaries under
  ADFS and Microsoft.NET as well as System32/SysWOW64. Temp/Tasks/Debug are
  excluded; reg.exe/sc.exe/powershell.exe keep full severity.
- 448 passed / 21 skipped.

## 1.8.1 — 2026-11-14

Follow-up from the live 1.8.0 estate run.

- Service-registry alerts from Windows' own service binaries (dns.exe,
  lsass.exe, DFSRs.exe, AD WebServices) are suppressed by System32 path
  evidence; reg.exe/sc.exe/powershell.exe keep full severity.
- Fleet no longer treats shared cmd.exe/powershell.exe hashes as cross-host
  indicators; user-path hashes still produce shared_hash.
- watch initializes new alert files at end-of-file (no history flood) and
  ignores .gz/.old-* logs in counts.
- Run-key suppression no longer covers Microsoft-signed LOLBins.
- 447 passed / 21 skipped.

## 1.8.0 — 2026-11-14

Production-hardening release from a full Windows-estate re-test.

- WHIDS startup hang root-caused: 145k dump files / 2.3 GB inside the
  install directory made the startup ACL reset exceed the SCM timeout.
  Dump hooks are off in detect-only mode; `plasma whids prune` and the
  watchdog move oversized/legacy trees out of the install path.
- watch: a single criticality-8+ WHIDS alert is surfaced immediately;
  per-file offsets handle append, truncation and rotation.
- fleet: lateral movement requires network auth logons and reports a
  source-address link; shared domains/IPs require at least one scored row.
- chain: brute-force success must belong to the same user as the burst.
- actuate: kill switch enforced on CLI/playbook applies; rotate_credential
  passwords redacted from the journal; quarantine hash-pinned with protected
  paths; WMI undo by name; isolation fail-closed; journal lock/fsync/id-safety.
- MCP: rate limit counts actions, not reads; approvals are tenant-scoped.
- identity/deep/health/store edge cases fixed.
- 440 passed / 21 skipped.

## 1.7.2 — 2026-11-13

- **Explicit state machines** — update phases, single-use plans and
  approvals, undo gates, exclusive tenant ownership, atomic bin/manifest
  writes. See [State machines](state-machines.md).

## 1.7.1 — 2026-11-13

- **Ring gate wired** — `update apply --ring` refuses a host outside the
  ring before downloading.

## 1.7.0 — 2026-11-13

- **Agent-native trust layer** — typed capability contract, deterministic
  policy engine (assist/supervised/autonomous), approval queue, hash-chained
  provenance, kill switch, tenants and an MCP server.
- **Evidence and assurance** — CBN/NDPA/PCI/ISO control matrices, SBOM,
  safety case, support bundle and a safety eval suite.
- **Rings and rollback** — canary/broad assignment and one-command rollback.

## 1.6.0 — 2026-11-13

- **WHIDS watchdog** — `plasma whids ensure` heals a hung StartPending or a
  stopped sensor; the installer registers `PlasmaWhidsWatchdog` (SYSTEM,
  every 2 minutes).
- **DTrace 2.0 provisioning** — `trace provision` downloads the official
  MSI when winget is absent and upgrades 1.x in place; scripts emit
  `pid` + `tid`.

## 1.5.10 — 2026-11-13

- **Gene alerts keep their technique** — WHIDS 1.7 omits the ATTACK block,
  so `normalize_alert()` maps the rule name to its technique. FileDelete
  drills now land as `T1070.004` in the store.

## 1.5.9 — 2026-11-13

- **Coverage resolves the bundled sensors** — `plasma coverage` works on
  installed nodes, not just in a repo checkout.

## 1.5.8 — 2026-11-13

- **D scripts run on Windows DTrace** — `/* */` comments, a terminated
  predicate, `tid` instead of the unreadable `pid`, and no tracer
  self-noise. Verified live on WS1.

## 1.5.7 — 2026-11-13

- **DTrace enabled state parsed correctly** — `bcdedit` prints
  `dtrace Yes`; `trace check` now recognises it instead of advising another
  `trace provision`.

## 1.5.6 — 2026-11-13

- **Config file lookup matches the bundle layout** — `sensors/whids.toml`
  is now found one level above the WHIDS payload, so upgrades rewrite a
  stale `config.toml` as well as the rules.

## 1.5.5 — 2026-11-13

- **Baseline rules actually reach the engine** — rule lookup accepts both
  `sensors/whids/` and `sensors/`; stale `*.bak.gen` files count as drift
  and are cleaned on install.

## 1.5.4 — 2026-11-13

- **Sysmon config convergence** — `install --force` re-applies the baseline
  Sysmon config (hot reload), so old nodes gain FileDelete and the other
  telemetry added since v1.3.

## 1.5.3 — 2026-11-13

- **DTrace payload actually ships** — the frozen bundle now carries
  `sensors/dtrace/*.d`; installed nodes can `trace list|selftest|run`.
- **DTrace outside PATH** — `trace check` finds
  `%ProgramFiles%\DTrace\dtrace.exe` (the MSI does not touch PATH).
- Installer convergence fix from 1.5.2: existing WHIDS installs are
  re-staged from the bundle; stale configs no longer survive upgrades.

## 1.5.2 — 2026-11-13

- **WHIDS convergence** — `install --force` rewrites `config.toml`, rules
  and the binary from the bundle, restarts only on drift, and rolls back the
  config once if the new one cannot start.

## 1.5.0 — 2026-11-13

- **DTrace integration** — `plasma trace list|check|selftest|run|provision`:
  reviewed D scripts (syscall errors, process creation, ETW kernel-process),
  bounded runs (window + row cap), normalized `kind: "trace"` rows in the
  same store. Explicit provisioning (Microsoft.DTrace via winget +
  `bcdedit /set dtrace on`) — never installed silently.
- Docs: new DTrace page; detection/troubleshooting updated.

## 1.4.0 — 2026-11-13

- **WHIDS init-hang handling** — explicit channel list, supervised start
  with bounded wait, force-stop + degraded recording, `plasma whids diagnose`.
- **Canary files** — `canary deploy|verify|status`; watch verifies decoys and
  reports score-10 impact findings. Coverage now attributes T1486 to
  `canary:verify`.
- **MSI + GPO packaging** — release adds `plasma-<version>-windows-x64.msi`;
  silent install, `PLASMA_ROOT` property, GPO instructions, upgrade in place.
- Coverage: 91.7% rollup / 75.0% exact / 83.3% weighted; blind spots are
  T1056, T1056.001 and T1112.

## 1.3.0 — 2026-11-13

- **ATT&CK parent rollup** — coverage now reports both the exact count
  (72.2%) and the rollup count (88.9%).
- **Fidelity-aware coverage** — every tap and gene rule carries a fidelity
  (high/medium/low); `weighted_pct` (80.6%) discounts weak rules.
- **Five new gene rules** — File Delete by LOLBin (T1070.004), Run Key
  Persistence (T1547.001), Service Registry Persistence (T1543.003),
  Privileged Group Add (T1098), Execution From User Paths (T1204.002).
- **Sysmon baseline** — bounded FileDelete include filter so the deletion
  rule has real telemetry; existing nodes apply it with `Sysmon64.exe -c`.
- Remaining blind spots are explicit: T1056/T1056.001, T1112, T1486.

## 1.2.0 — 2026-11-12

- **Pinned-signer update verification** — `update apply` refuses any binary
  whose Authenticode signer is not in the pinned set; override via
  `PLASMA_SIGNER_THUMBPRINTS`.
- **Anonymous updates** — public repository, no token required.
- **Release signing in CI** — signtool + DigiCert timestamp before hashing,
  when the signing secrets exist.
- **SignPath Foundation application** prepared (`docs/SIGNPATH_APPLICATION.md`).
- **Reproducible engine fetch** — pinned upstream revision
  (`tools/fetch_engine.py`) after the engine bundles disappeared upstream.

## 1.1.0 — 2026-11-05

- **Chain detection** — phish spawn, brute-force success,
  persistence-after-privilege; runs inside `watch`.
- **ATT&CK coverage** — `plasma coverage` (58.3% of the curated core, blind
  spots named).
- **Deep persistence probe** — every auto-start location + signature status.
- **Store hygiene** — `store rotate|compact|stats`.
- **Playbooks** — `contain-user`, `isolate-box` (one plan gates the sequence).
- **New actions** — `disable_task`, `remove_run_key`.
- **Watch throttling**, `sensor_heartbeat`, `rdp_hardening_drift`.

## 1.0.0 — 2026-10-19

First stable release after a full audit: 24 defects fixed (dead detection
rule, WHIDS confidence-scale bug that could wipe the IOC file, UTC
timestamp corruption, update downgrade bug, plan-gated actuate, journal
robustness, and more). 202 tests at release.

## 0.11.x

Auto-update, alerting, health/watch, deeper detection rules.

## 0.10.x

Intelligent installer (FULL/MINIMAL decision, Sysmon auto-download, repair
semantics), BOM-tolerant config reads.

## 0.9.x

Identity plane (Event Log API) and fleet correlation scoring.

## 0.8.x

`plasma fleet`: desk-side cross-host pull/correlate/report.

## 0.7.0

krabsetw ETW tap (`plasma-tap.exe`), manifest-verified rules, matches-only.
