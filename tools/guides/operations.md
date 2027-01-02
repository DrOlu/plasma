---
eyebrow: OPERATIONS GUIDE
title: Plasma
subtitle: Operations Guide - install, run, query and respond on Windows endpoints
version: v2.4.0
platform: Windows x64 endpoints - Linux/macOS management desk
date: 2 January 2027
tagline: Local first. Bounded always. Every change journaled and reversible.
blurb: This runbook covers Plasma 2.4.0 installation, configuration, the frozen 18-probe menu, host assessment, enterprise operations, fleet and response runbooks, troubleshooting and release verification.
---

# Scope and prerequisites

This is the operator runbook for **Plasma 2.4.0** on Windows x64 (Windows 10/11, Server 2016 or newer). The management desk and optional fleet tooling run on Windows, Linux or macOS. The current release artifacts are:

- `plasma-2.4.0-windows-x64.exe` - single-file installer and CLI
- `plasma-2.4.0-windows-x64.msi` - MSI package for GPO/Intune/SCCM
- `SHA256SUMS` - release checksums

Requirements: local administrator on endpoints, PowerShell 5.1 or newer, optional internet access for Sysmon provisioning (MINIMAL mode works offline), and WinRM 5985 or SSM for a remote desk. Nodes older than 1.9.1 should still be upgraded first; the installer repairs ACLs automatically.

# Install and upgrade

## Manual install

```powershell
# 1. Download the 2.4.0 release assets and verify them
Get-FileHash .\plasma-2.4.0-windows-x64.exe -Algorithm SHA256
Get-Content .\SHA256SUMS
Get-AuthenticodeSignature .\plasma-2.4.0-windows-x64.exe | Format-List

# 2. Dry-run the install plan (writes nothing)
.\plasma-2.4.0-windows-x64.exe install --dry-run

# 3. Install
.\plasma-2.4.0-windows-x64.exe install

# 4. Verify
plasma --version
plasma health
plasma status --events C:\ProgramData\Plasma\data\events.jsonl
plasma whids status
```

Custom root and event path:

```powershell
.\plasma-2.4.0-windows-x64.exe install --root D:\Plasma --events D:\Plasma\data\events.jsonl
```

MINIMAL mode (identity + ETW tap + canaries/memory, no always-on WHIDS):

```powershell
.\plasma-2.4.0-windows-x64.exe install --skip-whids
```

The installer verifies the embedded manifest and payload hashes, picks FULL or MINIMAL, stages the instance and sensors, writes `C:\ProgramData\Plasma\config.json`, registers `PlasmaWatch`, `PlasmaUpdate`, `PlasmaWhidsWatchdog` and identity-pull tasks, adds `AtStartup` and `StartWhenAvailable` to the watch/watchdog tasks, and flips the `current` junction. `plasma install --force` is the supported repair path.

## Package managers

Scoop (available now):

```powershell
scoop bucket add plasma https://github.com/DrOlu/scoop-bucket
scoop install plasma/plasma
```

Winget package `DrOlu.Plasma` 2.4.0 has been submitted to `microsoft/winget-pkgs` (PR #525286) and is pending Microsoft review. Once accepted:

```powershell
winget install --id DrOlu.Plasma --exact
```

Chocolatey: the `plasma-edr` 2.4.0 package has been pushed to the Chocolatey community repository and is pending moderation. Once approved:

```powershell
choco install plasma-edr -y
```

All three package managers install the `plasma` CLI. Run `plasma install` from an elevated PowerShell to provision sensors and services.

## MSI, GPO, SCCM and Intune

```powershell
msiexec /i plasma-2.4.0-windows-x64.msi /qn /norestart
msiexec /i plasma-2.4.0-windows-x64.msi /qn PLASMA_ROOT="D:\Plasma"
msiexec /i plasma-2.4.0-windows-x64.msi /qn /l*v C:\Windows\Temp\plasma-msi.log
```

- **GPO:** publish `plasma-2.4.0-windows-x64.msi` from a read-only share under Computer Configuration -> Software Settings -> Software Installation; use an MST for `PLASMA_ROOT`.
- **Intune/SCCM install command:** `msiexec /i plasma-2.4.0-windows-x64.msi /qn /norestart`; detection: `C:\ProgramData\Plasma\bin\plasma.exe` exists and `plasma --version` reports `2.4.0`.
- **Startup script hash check:**

```powershell
$src = '\\dfs\software\plasma\plasma-2.4.0-windows-x64.msi'
$sum = '\\dfs\software\plasma\SHA256SUMS'
$expected = (Get-Content $sum | Select-String 'plasma-2.4.0-windows-x64.msi').Line.Split()[0]
$actual = (Get-FileHash $src -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected.ToLower()) { throw 'Plasma MSI hash mismatch' }
Start-Process msiexec.exe -ArgumentList "/i `"$src`" /qn /norestart" -Wait
```

## Bundle and self-update

```bash
# build a versioned bundle (include engines with --engines <dir> if needed)
plasma bundle build --out dist --version 2.4.0
plasma manifest verify --dir dist/plasma-2.4.0

# stage/install a bundle from a desk
.\packaging\install.ps1 -Bundle .\dist\plasma-2.4.0 -DryRun
.\packaging\install.ps1 -Bundle .\dist\plasma-2.4.0
```

Updates use pinned signer thumbprints, staged rings and rollback:

```powershell
plasma update auto
plasma ring status
plasma rollback
```

# Configuration and root layout

The primary config is `C:\ProgramData\Plasma\config.json` (or `<PLASMA_ROOT>\config.json`). A production-oriented example for 2.4.0:

```json
{
  "version": "2.4.0",
  "events_path": "C:\\ProgramData\\Plasma\\data\\events.jsonl",
  "sensors": {
    "whids": {"status": "active", "min_version": "1.7.0"},
    "sysmon": {"status": "active"}
  },
  "retention": {"max_mb": 512, "keep_files": 4},
  "response": {
    "enabled": true,
    "mode": "enforce",
    "min_score": 9,
    "max_actions_per_run": 2,
    "cooldown_seconds": 1800
  },
  "canary": {"accounts": ["svc-print-archive"]},
  "update": {"ring": "broad"},
  "serve": {"bind": "127.0.0.1", "port": 9999}
}
```

Root layout and what reads it:

| Path under root | Contents | Read by |
|---|---|---|
| `data\events.jsonl` | normalized bounded event rows | event probes, query, watch, fleet |
| `assess\report.json` | sealed host risk report | `plasma_assessment`, `assess status` |
| `sbom\report.json` | sealed SBOM/exposure report | `plasma_exposure`, `sbom status` |
| `itdr\report.json` | sealed identity risk report | `plasma_itdr`, `itdr status` |
| `jobs\*.json` | fleet job records | `plasma_queue`, `fleetjob` |
| `state\ha.db`, `state\ha-status.json` | HA SQLite queue and portable read model | `plasma_queue`, `ha` |
| `playflow\runs.json` | bounded SOAR run journal | `plasma_playbooks`, `playflow runs` |
| `supply\attestation.json`, `supply\sbom.json` | signed attestation and generated SBOM | `plasma_supply` |
| `tenants\registry.json`, `tenants\<id>\` | MSP tenants, quota/usage scope | `plasma_tenants`, `tenant` |
| `policies\`, `worm\`, `backups\` | signed policy, WORM evidence, backups | policy/compliance commands |
| `logs\`, `current\`, `bin\` | logs, current bundle junction, canonical binary | operations |

Never store credentials inline in configs. Use environment variables (for example `PLASMA_STATE_KEY_FILE`, connector `token_env`, fleet `password_env`). The root ACL is SYSTEM + Administrators only; run administrative commands as Administrator.

# Daily operations

```powershell
plasma health
plasma status --events C:\ProgramData\Plasma\data\events.jsonl
plasma watch once
plasma query --kind alert --min-score 0.7 --since 24h
plasma coverage
plasma state audit
plasma capabilities
```

- `health` returns one JSON verdict with per-check detail and exits 1 when a required check fails.
- `status` verifies the bundle manifest and lists the 18 probe names plus event coverage.
- `watch once` performs health, drift, alerts and chain checks.
- `query`, `tree`, `case`, `drift` and `fleet` read bounded local/estate state; no central lake is created.

# Frozen 18-probe menu operations

The frozen instance has **10 event/graph probes** and **8 artifact probes**. Weights never change during a release; the menu is embedded and hash-verified. See `docs/probes.md` for the full contract.

## Event and graph probes

```powershell
plasma probe --tool plasma_overview --events C:\ProgramData\Plasma\data\events.jsonl
plasma probe --tool plasma_alerts --args '{"severity":"critical"}' --events C:\ProgramData\Plasma\data\events.jsonl
plasma probe --tool plasma_network --args '{"dest_port":4444}' --events C:\ProgramData\Plasma\data\events.jsonl
plasma ask --prompt "critical alerts" --events C:\ProgramData\Plasma\data\events.jsonl
```

## Artifact probes (read saved state, never write)

| Probe | Query it answers | Save the artifact first with |
|---|---|---|
| `plasma_assessment` | posture, risk grade, findings, remediation | `plasma assess report --feed feed.json --apply --private-key key.pem` |
| `plasma_exposure` | prioritised CVEs/SBOM with KEV/EPSS | `plasma enterprise sbom --action scan --path sbom.json --file feed.json --apply --private-key key.pem` |
| `plasma_itdr` | identity risks and privileged paths | `plasma enterprise itdr --action scan --path identity.json --apply --private-key key.pem` |
| `plasma_queue` | fleet jobs, HA retries, leases | `plasma enterprise fleetjob --action submit ...`; `plasma enterprise ha --action init` |
| `plasma_playbooks` | pending approvals, failures, recent runs | `plasma enterprise playflow --action run ...` |
| `plasma_supply` | signed attestation, provenance, SBOM | `plasma enterprise supply --action attest --path ARTIFACT --private-key key.pem --apply` |
| `plasma_tenants` | tenant plans, status, quotas, usage | `plasma enterprise tenant --action create --name "Acme Corp" --value pro` |
| `plasma_enterprise` | configured module readiness | run the relevant `plasma enterprise ...` commands |

## Direct artifact probe examples

```powershell
plasma probe --tool plasma_assessment --root C:\ProgramData\Plasma
plasma probe --tool plasma_assessment --root C:\ProgramData\Plasma --args '{"focus":"config"}'
plasma probe --tool plasma_exposure --root C:\ProgramData\Plasma --args '{"kev":true}'
plasma probe --tool plasma_itdr --root C:\ProgramData\Plasma --args '{"user":"alice"}'
plasma probe --tool plasma_queue --root C:\ProgramData\Plasma --args '{"status":"retry"}'
plasma probe --tool plasma_playbooks --root C:\ProgramData\Plasma --args '{"status":"awaiting_approval"}'
plasma probe --tool plasma_supply --root C:\ProgramData\Plasma
plasma probe --tool plasma_tenants --root C:\ProgramData\Plasma --args '{"status":"suspended"}'
plasma probe --tool plasma_enterprise --root C:\ProgramData\Plasma --args '{"module":"itdr"}'
```

## Natural-language `ask` examples

```powershell
plasma ask --prompt "host security posture" --root C:\ProgramData\Plasma
plasma ask --prompt "what vulnerabilities should we patch first?" --root C:\ProgramData\Plasma
plasma ask --prompt "any identity risks" --root C:\ProgramData\Plasma
plasma ask --prompt "privileged identity paths" --root C:\ProgramData\Plasma
plasma ask --prompt "what jobs are queued" --root C:\ProgramData\Plasma
plasma ask --prompt "which playbooks need approval" --root C:\ProgramData\Plasma
plasma ask --prompt "is the release attested" --root C:\ProgramData\Plasma
plasma ask --prompt "tenant quotas" --root C:\ProgramData\Plasma
plasma ask --prompt "which enterprise modules are configured" --root C:\ProgramData\Plasma
```

## Root resolution, parity and troubleshooting

- **Root:** `--root` first, then `PLASMA_ROOT`, then the grandparent of a `...\data\events.jsonl` path, then the platform default (`C:\ProgramData\Plasma` on Windows, `/var/lib/plasma` elsewhere). Event probes keep using `--events`.
- **PowerShell-only endpoints:** `powershell.exe -NoProfile -File bridge.ps1 -Tool plasma_itdr -ArgsJson '{}' -Root C:\ProgramData\Plasma` returns the same digest fields as the Python bridge and verifies sealed integrity with canonical JSON. Windows PowerShell 5.1 decimal handling is supported.
- **Missing artifact:** returns `configured:false` with a hint naming the command to run; it is not an error and never invents an answer.
- **Tampered seal:** returns `integrity_valid:false`; re-run the authoritative status command (`plasma assess status --public-key key.pem`, `itdr --action status`, `sbom --action status`) to confirm.
- **No probe selected:** call `plasma probe --tool NAME --root ROOT` deterministically. The model is a 121M router; the golden matrix covers 35 prompts and the direct probe path is always available.
- **Selection verification on a developer host:** set `PLASMA_ENGINE` and `PLASMA_MODEL`, then run `pytest tests/test_selection.py` (35/35).

# Host security assessment operations

```powershell
plasma assess inventory --apply
plasma assess inventory --root C:\ProgramData\Plasma --apply
plasma assess config --root C:\ProgramData\Plasma
plasma assess exposure --root C:\ProgramData\Plasma --feed vuln.json --public-key feed.pub
plasma assess paths --root C:\ProgramData\Plasma --graph
plasma assess active --root C:\ProgramData\Plasma --target 127.0.0.1 --ports 443,8443 --tls-ports 8443 --apply
plasma assess report --root C:\ProgramData\Plasma --feed vuln.json --apply --private-key key.pem
plasma assess status --root C:\ProgramData\Plasma --public-key key.pem
plasma probe --tool plasma_assessment --root C:\ProgramData\Plasma
```

Active checks are loopback by default; non-loopback targets require an allowlist. No exploitation, payload delivery, credential guessing or brute force is performed. Re-run after patching or configuration changes; point-in-time reports are sealed and optionally signed.

# Enterprise operations

## Identity, policy and integrations

```powershell
plasma enterprise rbac --action init --value admin
plasma enterprise rbac --action add-user --name analyst --roles analyst --value analyst@example.com
plasma enterprise rbac --action scim-token
plasma enterprise console --host 127.0.0.1 --port 8443 --cert cert.pem --tls-key key.pem
plasma enterprise policy --action keygen --out keys --name plasma-policy
plasma enterprise policy --action validate --path policy.json
plasma enterprise policy --action apply --path policy.json --public-key keys/plasma-policy.pub --apply
plasma enterprise connector --action test --name sentinel --apply
plasma enterprise connector --action spool
plasma enterprise connector --action flush
plasma enterprise fleetjob --action submit --command health --targets WS1,WS2 --idempotency-key daily-1
plasma enterprise fleetjob --action list
```

## Live response, intel, cloud and compliance

```powershell
plasma enterprise live --action quarantine --path C:\evidence\file.bin --case IR-2026-042 --apply
plasma enterprise live --action collect --case IR-2026-042 --path C:\evidence\file.bin --apply
plasma enterprise intel --action import-stix --path bundle.json --private-key key.pem
plasma enterprise cloud --action ingest --name aws --path cloudtrail.json --apply
plasma enterprise compliance --action controls
plasma enterprise compliance --action worm-export --private-key key.pem
plasma enterprise crypto --action encrypt --path state.json --key-file state.key
```

## Kubernetes, supportability and engineering

```powershell
plasma enterprise k8s --action validate --path admissionreview.json
plasma enterprise k8s --action manifests --out k8s/ --value plasma:2.4.0
plasma enterprise k8s --action serve --host 127.0.0.1 --port 8443 --cert tls.crt --tls-key tls.key
plasma enterprise support --action metrics --root C:\ProgramData\Plasma
plasma enterprise support --action diagnostics --root C:\ProgramData\Plasma
plasma enterprise aigov --action register --name triage-bot --autonomy read --allowed-tools inbox_pull
plasma enterprise platform --action ingest --name linux --path audit.log --apply
plasma enterprise bench --action cis --path facts.json
plasma enterprise detectci --action validate-sigma --path rule.yml
plasma enterprise detectci --action shadow --path sensors/plasma-tap-rules.json --events events.jsonl
```

## ITDR, SBOM, HA, playflow, supply chain, ecosystem and tenants

```powershell
plasma enterprise itdr --action scan --path identity.json --apply --private-key key.pem
plasma enterprise itdr --action status --public-key key.pem
plasma enterprise sbom --action scan --path sbom.json --file feed.json --kev kev.json --epss epss.csv --apply --private-key key.pem
plasma enterprise sbom --action status --public-key key.pem

plasma enterprise ha --action init
plasma enterprise ha --action enqueue --extra '{"job":"scan"}' --idempotency-key daily-1
plasma enterprise ha --action claim --name worker-1
plasma enterprise ha --action heartbeat --target JOB --name worker-1
plasma enterprise ha --action complete --target JOB --name worker-1 --value ok --extra '{"ok":true}'
plasma enterprise ha --action stats

plasma enterprise playflow --action list
plasma enterprise playflow --action run --name phishing-triage --extra '{"severity":"critical"}'
plasma enterprise playflow --action run --name phishing-triage --extra '{"severity":"critical"}' --apply --value approved
plasma enterprise playflow --action runs --limit 20

plasma enterprise supply --action attest --path plasma-2.4.0-windows-x64.exe --private-key key.pem --apply
plasma enterprise supply --action verify --path supply/attestation.json --public-key key.pem
plasma enterprise supply --action sbom --path packages.json --name plasma --value 2.4.0 --apply

plasma enterprise ecosystem --action templates --out .\deploy
plasma enterprise ecosystem --action publish --path package.json --private-key key.pem
plasma enterprise ecosystem --action catalog --public-key key.pem
plasma enterprise ecosystem --action install --name PLUGIN --out .\plugins --public-key key.pem

plasma enterprise tenant --action create --name "Acme Corp" --value pro
plasma enterprise tenant --action token --target acme-corp
plasma enterprise tenant --action auth --value TOKEN
plasma enterprise tenant --action suspend --target acme-corp
plasma enterprise tenant --action usage --target acme-corp
plasma enterprise tenant --action summary
```

Secrets stay in environment/file references; probe outputs strip service-account token hashes and raw tenant tokens.

# Fleet and desk operations

```powershell
plasma fleet pull --inventory fleet.json --case case-01
plasma fleet correlate --case case-01
plasma fleet report --case case-01
plasma fleet scan --inventory fleet.json --case case-01
plasma estate build --events C:\ProgramData\Plasma\data\events.jsonl --out estate\hosts\WS1.json
plasma estate merge --dir estate\hosts --out estate\estate.json
plasma estate findings --ledger estate\estate.json --threshold 5
```

Fleet inventory uses `password_env`; inline secrets are refused. The desk pulls bounded tails per host over WinRM/SSM. Worker leases, heartbeats and expiry reclaim are supported by fleet jobs and the HA SQLite queue; `state/ha-status.json` mirrors a compact read model for probes.

# Response and prevention runbooks

```powershell
# Plan-gated action
plasma actuate execute block_ip --target 203.0.113.77 --reason "C2 callback"
plasma actuate execute block_ip --target 203.0.113.77 --reason "C2 callback" --apply --plan <id>
plasma actuate undo <id>

# Playbook
plasma playbook list
plasma playbook run contain-user alice --reason "IR-2026-042"
plasma playbook run contain-user alice --reason "IR-2026-042" --apply --plan <id>
plasma playbook undo <id>

# Prevention posture and dry-run plan
plasma enforce run
plasma prevent status
plasma prevent posture
plasma killswitch status
```

- Always dry-run first; apply requires the plan id from the seen dry-run.
- The kill switch blocks execution while leaving read-only queries available.
- `enforce` is narrow (snapshot + kill at score 9+); isolation and other actions require approval.
- Prevention changes use Microsoft enforcement points and record backups/undo; re-run `plasma prevent posture` after applying a plan.

# Backup, restore and air-gap

- Back up the Plasma root (`C:\ProgramData\Plasma`) with your standard enterprise backup; it contains bounded local state and config but no central lake.
- For a portable encrypted transfer, use `plasma enterprise crypto --action airgap-create` and signed air-gap bundle inspection/extraction on the destination; verify signatures before import.
- Quarantined files are hash-verified in the quarantine vault; restore with `plasma enterprise live --action restore --value <id> --apply`.
- WORM evidence is hash-chained; legal holds prevent retention purge for held cases. Retention use UTC timestamps and rebuilds the chain.

# Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `plasma probe` returns `configured:false` for an artifact probe | No saved report/state under root | Run the matching `plasma assess report --apply`, `itdr --action scan --apply`, `sbom --action scan --apply`, `supply --action attest ... --apply`, or `tenant --action create` |
| `integrity_valid:false` on a probe | Report was modified or seal mismatch | Re-run authoritative status with the public key; regenerate and re-sign the report |
| `plasma ask` returns no probe | Request outside the 18-probe menu or router uncertainty | Use `plasma probe --tool NAME` directly; keep prompts within menu scope |
| `plasma --version` still shows an old number | Running a stale binary or MSI ProductVersion note | Run `plasma --version`; replace with `plasma-2.4.0-windows-x64.exe install --force` or MSI `2.4.0`; rebuild after upgrade |
| WHIDS stuck in StartPending | WHIDS 1.7.0 init hang on some hosts | `plasma whids ensure`; `plasma whids diagnose`; installer watchdog heals it |
| Health `degraded` with `install_mode: MINIMAL` | Installed without Sysmon/WHIDS | Expected on MINIMAL nodes; reinstall FULL where Sysmon/WHIDS are possible |
| WinRM authentication fails | Port 5985 closed or `SeNetworkLogonRight` stripped | `winrm quickconfig -force` locally; restore the logon right or use SSM |
| MSI reports ProductVersion 1.1.0 / tool prints `Sun D 1.13.1` | Microsoft package metadata quirk | Expected; Plasma treats installed + enabled as ready and scripts emit `tid` |
| `plasma status` reports manifest verification failure | Tampered or incomplete bundle | Re-download the release, verify `SHA256SUMS`, reinstall |

# Verification and support

- **Release:** Plasma 2.4.0, released 2 January 2027. Assets: `plasma-2.4.0-windows-x64.exe`, `plasma-2.4.0-windows-x64.msi`, `SHA256SUMS`.
- **Tests:** 1437 collected, 1400 passed, 37 skipped by default (engine-dependent selection skips without weights). With `PLASMA_ENGINE` and `PLASMA_MODEL` set, all 35 golden selection prompts pass. Ruff clean; bandit 0 medium/high; 333 served commands.
- **Probe contract:** `tests/test_probe_expansion.py` covers filters, tamper detection, missing state, caps, secret stripping, read-only tree hashing, PowerShell parity and root plumbing; `tests/test_menu.py` locks the 18-probe menu schema.
- **Live validation:** WS1 and WS2 (Windows Server 2022 AWS EC2) passed the full 2.4.0 suite including real collector assessment, ITDR, SBOM, HA, fleet job, playflow, supply, tenants, all eight artifact probes, Windows PowerShell 5.1 parity, tampered seal detection and 12 `plasma ask` prompts. Final release smoke passed on both hosts.
- **Docs and guides:** https://drolu.github.io/plasma/ and https://drolu.github.io/plasma/probes/; Product Guide and Operations Guide PDFs are published in the site root and match this 2.4.0 release.
- **Honest limits:** signed kernel/ELAM/PPL driver, third-party penetration test, SOC 2 Type II, FIPS validation, live vendor certification and real multi-node Kubernetes soak remain external programmes.
