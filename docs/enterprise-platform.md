# Enterprise platform

Plasma 1.40 adds the control-plane, integration and governance features an
enterprise needs to run the lake-less endpoint sensor at scale. Everything is
available under one command group:

```text
plasma enterprise <status|console|rbac|policy|connector|fleetjob|live|intel|cloud|compliance|crypto|k8s|support|aigov|platform|bench|detectci> --action ...
```

Most actions are dry-run by default or read-only. Secrets are referenced by
environment variable or file and are scrubbed from state, journals and errors.
Integrations can be exercised offline; live vendor validation is deployment
work.

## Identity: RBAC, SSO metadata, SCIM, break-glass

`plasma/rbac.py` provides local users, one-time tokens, capability roles and
sessions.

| Role | Permissions |
|---|---|
| `viewer` | read |
| `analyst` | read, triage |
| `responder` | read, triage, plan |
| `approver` | read, triage, approve |
| `admin` | all, including apply/policy/connect/fleet/live |
| `auditor` | read, audit |

```powershell
plasma enterprise rbac --action init --value admin
plasma enterprise rbac --action add-user --name analyst --roles analyst
plasma enterprise rbac --action approve-check --target <approver-token> --value <requester>
plasma enterprise rbac --action login --token <pls_...>
plasma enterprise rbac --action scim --path users.json
plasma enterprise rbac --action sso-set --name oidc --value https://idp.example --target plasma-web
plasma enterprise rbac --action breakglass --value true
```

- Approval enforces **four-eyes**: the requester cannot approve their own action.
- Break-glass admin approval requires a reason and writes an audit entry.
- `sso-set` stores validated metadata for an identity-aware proxy; this build
  does not perform the browser OIDC/SAML dance itself.
- RBAC audit rows are hash-chained and verifiable (`--action audit-verify`).

### Console

```powershell
plasma enterprise console --host 127.0.0.1 --port 8443 --cert cert.pem --tls-key key.pem
```

The console serves a small HTML dashboard and JSON endpoints (`/api/status`,
`/api/findings`, `/api/approvals`, `/api/approve`, `/api/login`). It reads
bounded local/estate metadata and never starts a central event store. Local
RBAC tokens sign in; put TLS and an SSO proxy in front for production.

## Policy-as-code and GitOps

Bundles are signed JSON documents containing a ring, whitelisted config
sections, selector-based overrides and optional agent/intercept/canary
fragments.

```powershell
plasma enterprise policy --action keygen --out policies/keys
plasma enterprise policy --action sign --path bundle.json --private-key policies/keys/plasma-policy.key --out signed.json
plasma enterprise policy --action validate --path signed.json
plasma enterprise policy --action apply --path signed.json --apply --reason "CHG-123"
plasma enterprise policy --action drift
plasma enterprise policy --action rollback --reason "rollback"
```

- Only whitelisted keys (`enforcement`, `canary`, `update`, `blocklist`,
  `notify`, `retention`, `serve`, `search`, `watch`, `canary_tokens`) can be
  written to `config.json`.
- Apply verifies Ed25519 signature, backs up the previous policy/config and is
  journaled. Drift compares signature and config.
- Overrides are resolved by target attributes (`role`, `site`, `tag`, `ring`).

## Integration bus

One outbound connector model renders and delivers bounded findings:

```powershell
plasma enterprise connector --action add --extra '{"name":"sentinel","type":"sentinel","url":"https://...","token_env":"PLASMA_SENTINEL_TOKEN"}'
plasma enterprise connector --action list
plasma enterprise connector --action render --name sentinel --extra '{"type":"beacon","score":9}'
plasma enterprise connector --action test --name sentinel --apply
```

Types: `splunk_hec`, `sentinel`, `elastic`, `qradar`, `syslog`, `ocsf`,
`otel`, `servicenow`, `jira`, `pagerduty`, `opsgenie`, `slack`, `teams`,
`webhook`. OCSF-style finding events (class 2001) and OpenTelemetry log
records are available locally without a vendor. Dry-run never touches the
network; `--apply` sends and records bounded state/journal entries. Secrets are
never written to state.

## Fleet orchestration

```powershell
plasma enterprise fleetjob --action submit --command "watch once" --targets WS1,WS2
plasma enterprise fleetjob --action run
plasma enterprise fleetjob --action status --name <job-id>
plasma enterprise fleetjob --action cancel --name <job-id>
```

Jobs are durable JSON records with allowlisted commands, per-target isolated
results, exponential retry backoff, idempotency keys, tags, maintenance
windows (`{"start_hour":1,"end_hour":5}`, UTC) and cancellation. `estate sync`
can be submitted as kind `estate_sync`.

## Live response and DFIR

```powershell
plasma enterprise live --action quarantine --path C:\Users\a\evil.exe --reason malware --apply
plasma enterprise live --action restore --value <id> --apply
plasma enterprise live --action collect --case IR-1 --path C:\evidence\file.bin --apply
plasma enterprise live --action verify-evidence --path <manifest>
plasma enterprise live --action persistence --name service --target EvilSvc --apply
plasma enterprise live --action device --value block --apply
```

- Quarantine copies, hashes and verifies before removing the original; restore
  re-verifies the hash. Protected Windows system paths are refused.
- Evidence collection copies bounded files into a case bundle with a
  per-row hash chain (`collector`, sha256, prev/hash); `verify-evidence`
  detects tampering.
- Persistence rollback renders explicit argv for registry Run values,
  scheduled tasks, services and startup files; protected services are refused.
- Device policy records USB policy and can apply the USBSTOR registry value
  through a runner/Windows.
- Existing `actuate`/`memory` commands remain the path for process kill,
  network isolation and memory scanning.

## Threat intelligence

```powershell
plasma enterprise intel --action import-stix --path bundle.json --private-key key.pem
plasma enterprise intel --action import-misp --path misp.json
plasma enterprise intel --action match --events events.jsonl
plasma enterprise intel --action export-blocklist
plasma enterprise intel --action fetch-taxii --url https://taxii.example --collection col --apply
```

Supports STIX 2.1 indicator patterns (IPv4/domain/URL/hashes), MISP
attributes and plain lists. Indicators are expiry-checked, capped, optionally
Ed25519-signed and matched locally against bounded rows. Blocklist export
returns only network indicators.

## Cloud and identity normalisation

```powershell
plasma enterprise cloud --action ingest --name aws --path cloudtrail.json --apply --events events.jsonl
plasma enterprise cloud --action summary --name entra --path signins.json
```

Providers: `entra`, `okta`, `m365`, `aws`, `gcp`. Parsing is deterministic and
offline; `--apply` appends bounded `kind=auth` / `kind=cloud` rows to the event
store so existing identity, swarm and estate correlation can use them.

## Kubernetes

```powershell
plasma enterprise k8s --action policy-set --extra '{"allowed_registries":["registry.example.com"],"require_digest":true}'
plasma enterprise k8s --action validate --path admissionreview.json
plasma enterprise k8s --action serve --host 127.0.0.1 --port 8443 --cert tls.crt --tls-key tls.key
plasma enterprise k8s --action runtime-ingest --path audit.json --apply
plasma enterprise k8s --action verify-provenance --value registry.example.com/app@sha256:... --path provenance.json --public-key cosign.pub --apply
plasma enterprise k8s --action sign-provenance --path provenance.json --private-key key.pem --out signed.json
```

- **Admission:** AdmissionReview v1 webhook. Denies privileged containers,
  hostNetwork/PID/IPC, hostPath, mutable `latest` tags, missing digests,
  unapproved registries, root users and (optionally) missing limits/capability
  drops/read-only root. Exempt namespaces default to `kube-system` and
  `kube-public`. Set `"enforce": false` for dry-run warnings.
- **Runtime sensors:** normalises Kubernetes audit EventList/Event objects and
  detects `k8s_exec`, RBAC changes, secret access and anonymous writes. No
  audit lake is stored.
- **Image provenance:** verifies an Ed25519-signed SLSA-style subject digest
  against the image `@sha256` reference; `--apply` fetches the registry
  manifest digest and checks it matches. A tag-only image is refused.

## Compliance, WORM and legal hold

```powershell
plasma enterprise compliance --action controls
plasma enterprise compliance --action worm-export --private-key key.pem
plasma enterprise compliance --action worm-verify --public-key key.pub
plasma enterprise compliance --action legalhold --case IR-1 --value true --reason litigation
plasma enterprise compliance --action retention --days 365 --apply
```

Continuous controls report `met`, `partial` or `gap` honestly (unknown facts
are not passed). WORM exports are hash-chained and optionally signed; verify
detects missing or modified files. Legal hold protects a case from retention;
authorized retention rebuilds the chain over retained rows and records the
purge in `retention.json`.

## Encryption, keys and air-gap

```powershell
plasma enterprise crypto --action keygen --out state.key
plasma enterprise crypto --action encrypt --path state.json --key-file state.key
plasma enterprise crypto --action decrypt --path state.json.enc --key-file state.key
plasma enterprise crypto --action airgap-create --path update.exe --path sensors.zip --out bundle --private-key key.pem
plasma enterprise crypto --action airgap-verify --path bundle --public-key key.pub
```

AES-256-GCM envelopes (`PLASMAENC1`) for state files; 32-byte keys from a
0600 key file or environment variable. Air-gap bundles copy files plus a signed
manifest with SHA-256 entries. `status` reports FIPS mode as a deployment
signal using AES-GCM/SHA-256/Ed25519; it does not claim a validated module.

## Supportability and observability

```powershell
plasma enterprise support --action metrics
plasma enterprise support --action diagnostics --out diag.zip
plasma enterprise support --action preflight
plasma enterprise support --action slo
```

Prometheus text metrics, a redacted diagnostics zip (never raw events),
preflight checks and health/freshness SLO summaries.

## AI governance

```powershell
plasma enterprise aigov --action register --name triage-bot --autonomy read --allowed-tools inbox_pull
plasma enterprise aigov --action evaluate --name triage-bot --value inbox_pull --extra '{}'
plasma enterprise aigov --action redteam
```

Agent registry with autonomy levels, tool allow/deny lists, prompt-injection
pattern checks (instruction override, system-prompt leak, policy bypass,
secret exfil, shell injection) and a deterministic red-team suite. Advisory
metadata; existing policy, approvals and kill switch remain authoritative.

## Non-Windows ingestion

```powershell
plasma enterprise platform --action ingest --name linux --path audit.log --apply
plasma enterprise platform --action parse --name macos --path unified.json
```

Linux auditd `key=value` / JSON records and macOS unified-log JSON/text are
normalised into the common PlasmaEvent contract.

## Baselines and detection CI

```powershell
plasma enterprise bench --action cis --path facts.json
plasma enterprise bench --action stig --path facts.json
plasma enterprise bench --action exposure --path patches.json
plasma enterprise detectci --action validate-rules --path sensors/plasma-tap-rules.json
plasma enterprise detectci --action shadow --path sensors/plasma-tap-rules.json --events events.jsonl
plasma enterprise detectci --action test --path rules.json --path fixtures.json
```

CIS/STIG-style checks report unknown when no fact is supplied. Patch exposure
compares installed patch IDs against fixed-by lists. Detection CI validates
Sigma/tap rules, shadow-evaluates without alerting, runs positive/negative
fixtures and reports ATT&CK coverage.

## Limits

- SSO/SAML/OIDC browser flows and SCIM transport are deployment integrations;
  Plasma stores configuration and supports token/SCIM JSON sync.
- Vendor connectors render and deliver standard payloads; validate each
  endpoint in your environment.
- Admission control enforces policy for Pods; it is not a general
  policy engine for every Kubernetes resource.
- Live response is dry-run first and cross-platform for file evidence; some
  host persistence/device actions are Windows-specific.

## 2.1.0+ upgrades

### Real OIDC login and SCIM 2.0 endpoints

```powershell
plasma enterprise rbac --action sso-set --name oidc --value https://idp.example --target plasma-web --extra '{"client_secret_env":"PLASMA_OIDC_SECRET","redirect_uri":"https://console.example/sso/callback","group_roles":{"soc-admins":["admin"]},"default_role":"viewer"}'
plasma enterprise rbac --action scim-token
```

- `GET /sso/login` performs discovery, generates PKCE and state/nonce, and redirects to the IdP authorization endpoint.
- `GET /sso/callback` exchanges the code, verifies the RS256/384/512 ID token against the JWKS (issuer, audience, expiry, nonce), maps groups to roles and issues a console session.
- `GET /sso/callback` uses the client secret from the named environment variable; no secret is stored in `rbac.json`.
- `GET|POST /scim/v2/Users` requires `Authorization: Bearer <scim token>` and upserts users.

### Fleet worker leases

Jobs carry `lease_owner`, `heartbeat_at` and `lease_expires_at`. A crashed worker's running job is reclaimed after lease expiry; `fleetjob --action heartbeat --name JOB --value WORKER` extends a lease. Claims remain atomic under a lock.

### Connector retry spool

Failed deliveries are appended to a bounded spool. `connector --action spool` lists it; `connector --action flush` retries due items with exponential backoff. Successful deliveries are removed.

### Linux/macOS process snapshot collector

```powershell
plasma enterprise platform --action collect --apply --events events.jsonl
plasma enterprise platform --action snapshot
```

Reads `ps -eo pid=,ppid=,user=,comm=,args=` on Linux/macOS, emits only newly seen process rows and flags suspicious command patterns. Run it from a systemd timer or launchd job. It is user-mode and complements (does not replace) auditd/unified-log ingestion.

### Kubernetes production manifests

```powershell
plasma enterprise k8s --action manifests --out k8s/ --value plasma:2.4.0 --extra '{"allowed_registries":["registry.example.com"]}'
```

Renders namespace, hardened Deployment (non-root, read-only root, dropped capabilities, probes), Service, ServiceAccount, ConfigMap policy and a Fail-closed ValidatingWebhookConfiguration. Replace `REPLACE_WITH_BASE64_CA` after cert-manager/CA injection.

## ITDR, exposure, HA, SOAR and ecosystem (2.3.0+)

The 2.3.0 enterprise additions extend the same lake-less model:

- `plasma enterprise itdr` builds a bounded identity graph from offline exports, finds privileged paths and MFA/stale/service-account risks, emits approval-gated response plans and seals/signs reports.
- `plasma enterprise sbom` parses CycloneDX/SPDX SBOMs, matches the offline vulnerability feed and ranks findings with KEV/EPSS and asset criticality.
- `plasma enterprise ha` provides a WAL-mode SQLite queue with atomic claims, lease expiry reclaim, retries, idempotency and leader leases.
- `plasma enterprise playflow` runs conditional multi-step SOAR playbooks with structured conditions (never `eval`) and approval gates.
- `plasma enterprise supply` emits and verifies in-toto/SLSA-style attestations and CycloneDX SBOMs.
- `plasma enterprise ecosystem` renders Terraform, Ansible, Helm and GitHub Actions templates and installs packages through a signed, digest-verified local catalog.
- `plasma enterprise tenant` adds MSP tenant scopes, hashed tokens and byte/event quotas alongside the existing host tenant registry.

See [ITDR, SBOM & scale](reach10.md) for schemas, commands and the honest list of capabilities that still require external certification or hardware.

## Querying enterprise state through the frozen probe menu (2.4.0)

The 2.4.0 probe menu adds eight read-only artifact probes so `plasma ask` and
`plasma probe` can answer questions over saved enterprise state without a
central log lake:

```powershell
plasma ask --prompt "what vulnerabilities should we patch first?" --root C:\ProgramData\Plasma
plasma ask --prompt "any identity risks" --root C:\ProgramData\Plasma
plasma probe --tool plasma_enterprise --root C:\ProgramData\Plasma
```

`plasma_assessment`, `plasma_exposure`, `plasma_itdr`, `plasma_queue`,
`plasma_playbooks`, `plasma_supply`, `plasma_tenants` and
`plasma_enterprise` read `assess/report.json`, `sbom/report.json`,
`itdr/report.json`, `jobs/*.json` + `state/ha-status.json`,
`playflow/runs.json`, `supply/*.json`, `tenants/registry.json` and bounded
module status. Sealed artifacts are verified and report `integrity_valid`;
missing state is an honest `configured: false`. See [Frozen probe menu](probes.md).
