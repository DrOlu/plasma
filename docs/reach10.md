# ITDR, exposure, scale and ecosystem (2.3.0+)

Plasma 2.3.0 introduced the largest code-solvable enterprise additions, carried forward in 2.4.0 while keeping the
lake-less contract: bounded local JSON, hash-sealed evidence, explicit
approvals and no central log store. Every command below is offline-first and
returns structured JSON.

## Identity threat detection and response (ITDR)

```powershell
plasma enterprise itdr --action scan --path identity.json
plasma enterprise itdr --action scan --path identity.json --apply --private-key key.pem
plasma enterprise itdr --action status --public-key key.pem
```

Input schema (`plasma.itdr/1`) accepts offline exports of AD/Entra-style
objects: `users` (enabled, mfa, last_logon, password_age_days), `groups`
(members), `roles` (members/assignments) and `service_accounts` (privileged,
spn, password_age_days, owner), plus explicit `access` edges.

- **Bounded graph.** At most 500 nodes and 2,000 edges; user, group, role and
  service nodes with membership, assignment, ownership and access edges.
- **Privileged paths.** Breadth-first paths (depth ≤ 4) from non-privileged
  enabled users to privileged groups/roles (including well-known names such as
  Domain Admins, Enterprise Admins, Global Administrator and Privileged Role
  Administrator). Effective privilege flows through the reverse graph for
  per-user checks.
- **Findings.** Privileged path, missing MFA for privileged users, stale
  privileged logons (90 days), passwords older than one year, disabled users
  still in privileged groups, privileged service accounts, service secrets
  older than one year and Kerberoastable service accounts with old secrets.
- **Response plans.** Each finding proposes principal actions (`disable_user`,
  `revoke_sessions`, `remove_privileged_groups`, `rotate_credential`) and every
  entry carries `requires_approval: true`. `--apply` seals the report (and
  signs it when a private key is given); `status` verifies it.

## SBOM and exposure prioritisation

```powershell
plasma enterprise sbom --action scan --path sbom.json --file feed.json \
  --kev kev.json --epss epss.csv --criticality 1.5
plasma enterprise sbom --action scan --path sbom.json --file feed.json --apply --private-key key.pem
plasma enterprise sbom --action status --public-key key.pem
```

- Parses CycloneDX `components`, SPDX `packages` or a plain `software` list.
- Matches components against the offline `plasma.assess.vulnfeed/1` feed using
  the same version-range engine as `plasma assess exposure`.
- Enriches each finding with CISA KEV and EPSS values. Priority is
  `(cvss*6 + epss*100*1.5 + kev*20) * asset_criticality`, capped at 100, with
  an extra +10 when the feed itself marks the exploit known; findings are sorted
  by priority.
- Optional `--apply` seals (and optionally signs) `sbom/report.json`.

## High-availability SQLite job queue

```powershell
plasma enterprise ha --action init
plasma enterprise ha --action enqueue --extra '{"job":"scan"}' --idempotency-key daily-1
plasma enterprise ha --action claim --name worker-1
plasma enterprise ha --action heartbeat --target JOB --name worker-1
plasma enterprise ha --action complete --target JOB --name worker-1 --extra '{"ok":true}'
plasma enterprise ha --action lease --target leader --name node-a
```

- WAL-mode SQLite under `state/ha.db` with `BEGIN IMMEDIATE` transactions.
- Idempotency keys, due-time ordering, lease expiry reclaim, heartbeat with
  owner check, exponential retry backoff (30 s base, capped at 300 s) and
  terminal `failed` after `--max-attempts`.
- Leader/worker leases with expiry for single-writer jobs.
- Safe for multiple worker processes on one host; verified with a concurrent
  6-worker, 24-job test that claims each job exactly once.

## Conditional SOAR playbooks

```powershell
plasma enterprise playflow --action list
plasma enterprise playflow --action run --name phishing-triage --extra '{"severity":"high"}'
plasma enterprise playflow --action run --name phishing-triage --extra '{"severity":"critical"}' --apply --value approved
```

- Steps are evaluated with structured conditions (`all`, `any`, `not`, `field`,
  `op`, `value`; operators `eq`, `ne`, `in`, `not_in`, `contains`, `gt`, `gte`,
  `lt`, `lte`, `exists`) — never `eval`.
- Dry-run evaluates conditions and `set` context safely, and stops before
  side effects. `approve` steps pause with `awaiting_approval` until
  `--apply --value approved`.
- Built-in actions are `set`, `assert`, `notify`, `noop`, `fail`; custom
  handlers can be registered by the host. Failed steps stop the run unless
  `on_error: continue`. Runs are journaled (bounded 100).

## Supply-chain attestations and SBOM generation

```powershell
plasma enterprise supply --action attest --path plasma.exe --private-key key.pem --apply
plasma enterprise supply --action verify --path supply/attestation.json --public-key key.pem
plasma enterprise supply --action sbom --path packages.json --name plasma --value 2.4.0 --apply
```

- Produces in-toto-style Statements (`https://in-toto.io/Statement/v1`) with
  SHA-256 subjects and a SLSA-style provenance predicate, hash-sealed and
  optionally Ed25519-signed.
- `verify` checks integrity/signature, statement shape, optional
  `require_signature` and exact artifact digests.
- `sbom` generates CycloneDX 1.5 JSON locally.

## Deployment templates and signed catalog

```powershell
plasma enterprise ecosystem --action templates --out ./deploy
plasma enterprise ecosystem --action publish --path package.json --private-key key.pem
plasma enterprise ecosystem --action catalog --public-key key.pem
plasma enterprise ecosystem --action install --name my-plugin --out ./plugins --public-key key.pem
```

- Static templates: Terraform (AWS hardened instance/SG with IMDSv2 and
  encrypted root), Ansible (Windows install and health assert), Helm chart
  (non-root, read-only root, dropped capabilities, resources) and GitHub
  Actions CI (tests, lint, bandit, SBOM artifact).
- Catalog manifests are sealed and signed; `publish` rejects path traversal and
  copies package files with SHA-256 digests; `install` re-verifies the catalog,
  manifest and every file digest before copying.

## Multi-tenant / MSP isolation

```powershell
plasma enterprise tenant --action create --name "Acme Corp" --value pro
plasma enterprise tenant --action token --target acme-corp
plasma enterprise tenant --action auth --value ptn_...
plasma enterprise tenant --action usage --target acme-corp
plasma enterprise tenant --action summary
```

- Each tenant gets a scoped directory under `tenants/<id>/`, a plan label and
  byte/event quotas. Tokens are returned once and stored only as SHA-256
  hashes; suspended tenants fail authentication and cannot mint tokens.
- `usage` counts bytes and event rows in the tenant scope; `check_quota`
  accounts for incoming rows; `summary` rolls up over-quota and suspended
  tenants.
- The original host-inventory tenant registry (`plasma control tenants`) is
  unchanged; the MSP module lives alongside it in `plasma/msp.py`.

## What remains outside code alone

Plasma can ship the interfaces, local controls and verification for the items
below, but it cannot honestly claim them without external work:

| Capability | What exists in Plasma 2.4.0 | What is still required |
|---|---|---|
| Signed kernel driver, ELAM and PPL ETW-TI broker | User-mode ETW/ETW-TI ingestion, verification of an external broker | Microsoft-attestation-signed driver/ELAM, Partner Center submission, HLK and independent review |
| Third-party penetration test, SOC 2 Type II, FIPS validation | Hardening, sealed audit evidence, compliance control mappings, FIPS deployment signal | External assessor, observation window, CMVP lab validation |
| Live-certified SIEM/EDR/cloud integrations | Connectors, OCSF/OTel renderers, retry spool | Vendor partner programs and live certification testing |
| Native Linux/macOS/Kubernetes sensors at scale | User-mode `ps` collector, auditd/unified-log parsers, admission webhook and manifests | Signed OS packages/daemons, real multi-node cluster soak and performance sign-off |
| Internet-scale NVD/OSV/KEV/EPSS feeds | Offline feed format, KEV/EPSS enrichment, signed feed verification | Scheduled feed mirroring and operational freshness SLAs |

## Tests

The ITDR/exposure/scale additions are covered by dedicated unit and CLI tests for ITDR,
SBOM scoring/tamper detection, HA concurrency/reclaim/leases, SOAR conditions
and approvals, attestations/SBOM, templates/catalog tampering, tenant quotas
and the enterprise CLI flow.
