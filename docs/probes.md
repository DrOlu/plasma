# Frozen probe menu (2.4.0)

Plasma ships a frozen 121M neuralOS instance (`needle3.cact`) with an
18-probe, read-only menu. The weights do not change between releases; the
menu (`instance/needle_menu.json`), bridges and trigger schemas are data
that are hash-manifested and embedded into each release. The model chooses
the probe and extracts grounded arguments; the bridge executes a bounded,
read-only digest. Response actions never live in the probe menu.

## Event and graph probes (10)

These read the local normalized event store (`--events`, then
`PLASMA_EVENTS`, then the instance/sample store, then
`C:\ProgramData\Plasma\data\events.jsonl`).

| Probe | Answers |
|---|---|
| `plasma_overview` | totals, severity/kind/host breakdown, techniques |
| `plasma_recent` | newest events, optionally one host |
| `plasma_alerts` | Sentinel detections by severity / technique |
| `plasma_processes` | process + image-load events, filter by host/process/user |
| `plasma_network` | outbound connections, filter by IP/port |
| `plasma_dns` | DNS lookups grouped by query |
| `plasma_persistence` | registry / Run-key / IFEO / scheduled-task indicators |
| `plasma_search` | free-text search across command lines and paths |
| `plasma_graph_overview` | entity/edge overview of the relationship layer |
| `plasma_graph_neighbors` | one-hop neighbors of a host/process/user/IP/domain |

## Artifact probes (8)

These read saved local state under the Plasma root: `--root`, then
`PLASMA_ROOT`, then the platform default (`C:\ProgramData\Plasma` on
Windows, `/var/lib/plasma` elsewhere). If `PLASMA_EVENTS` points to a
`data/events.jsonl` path, its grandparent is used as the root fallback.
All artifact probes are read-only, bounded to 25 rows per list and verify
any sealed artifact's `integrity.sha256` before reporting `integrity_valid`.

| Probe | Answers | Artifact | Optional filters |
|---|---|---|---|
| `plasma_assessment` | host posture, risk score/grade, configuration and hardening findings, attack-path counts, remediation plan | `assess/report.json` | `focus` (`all`, `risk`, `config`, `paths`, `remediation`), `severity`, `limit` |
| `plasma_exposure` | prioritised CVEs/SBOM exposure with KEV/EPSS, affected software and fixed versions | `sbom/report.json`, fallback `assess/report.json` | `severity`, `kev`, `limit` |
| `plasma_itdr` | identity risks, privileged paths, MFA gaps, stale privileged accounts, service-account risks and response plans | `itdr/report.json` | `severity`, `finding_type`, `user`, `limit` |
| `plasma_queue` | fleet jobs and HA SQLite queue state: queued/running/retrying/failed jobs, leases and recent job details | `jobs/*.json`, `state/ha-status.json` (read-only fallback `state/ha.db`) | `status`, `limit` |
| `plasma_playbooks` | SOAR playbook runs awaiting approval, failures, recent runs and built-ins | `playflow/runs.json` | `status`, `limit` |
| `plasma_supply` | signed release attestation subjects, provenance builder, integrity, and CycloneDX SBOM components | `supply/attestation.json`, `supply/sbom.json` | none |
| `plasma_tenants` | MSP tenants, plans, active/suspended status, quotas, token count and bounded byte/event usage | `tenants/registry.json`, `tenants/<id>/` | `status`, `limit` |
| `plasma_enterprise` | which enterprise modules are configured with bounded summaries (assess, RBAC, policy, connectors, fleet jobs, intel, compliance, K8s, crypto, ITDR, SBOM, HA, playflow, ecosystem, tenants, supply) | saved state files under root | `module` |

### Model schema vs direct filters

The model-facing menu deliberately exposes narrow schemas so a 121M router
only fills arguments grounded in the request:

* `plasma_assessment`: optional `focus` enum;
* `plasma_queue`: optional `status` enum;
* other artifact probes expose no model arguments.

The direct probe CLI (`plasma probe --tool ... --args '{...}'`) and both
bridges still accept and validate the full filter set above. This keeps
`ask` truthful (no invented severity/KEV/tenant filters) while automation
can request exact slices deterministically.

## Running probes

```powershell
# Direct event probe
plasma probe --tool plasma_alerts --args '{"severity":"critical"}' --events C:\ProgramData\Plasma\data\events.jsonl

# Direct artifact probe
plasma probe --tool plasma_itdr --root C:\ProgramData\Plasma
plasma probe --tool plasma_exposure --root C:\ProgramData\Plasma --args '{"kev":true}'
plasma probe --tool plasma_enterprise --root C:\ProgramData\Plasma --args '{"module":"ha"}'

# Natural-language selection through the local model
plasma ask --prompt "what vulnerabilities should we patch first?" --root C:\ProgramData\Plasma
plasma ask --prompt "any identity risks" --root C:\ProgramData\Plasma
plasma ask --prompt "which playbooks need approval" --root C:\ProgramData\Plasma
```

Python-only bundles run `bridge.py`; PowerShell-only endpoints run
`bridge.ps1` with the same probe names, arguments, digests and seal checks.
Both bridges are stdlib-only and never write to the artifact tree.

## Data flow and integrity

1. The engine (`needle`) reads the frozen menu and returns a grounded
   function call or a structured refusal.
2. Plasma forwards the call to the local bridge with the selected root or
   event store.
3. The bridge reads only saved local artifacts (or event rows), checks
   sealed integrity with canonical JSON (`integrity.sha256`), caps lists,
   and returns JSON. Missing state is `configured: false` with a hint, not
   an exception or a guess.
4. Response actions stay outside the menu in deterministic, plan-gated,
   journaled commands with approvals and undo.

HA state is mirrored to `state/ha-status.json` on every queue mutation so
the PowerShell bridge can read it portably without SQLite. The Python
bridge can fall back to a read-only SQLite connection when a legacy host
has `state/ha.db` but no snapshot yet.

## Verification

The menu is tested at three layers:

* **Bridge unit tests** (`tests/test_probe_expansion.py`): filters, tamper
  detection, missing state, row caps, secret stripping, read-only tree
  hashing, CLI root plumbing and Python/PowerShell parity.
* **Menu contract tests** (`tests/test_menu.py`): 18 probes, triggers,
  parameter cages and the read-only name guard.
* **Selection matrix** (`tests/test_selection.py`, `instance/golden.json`):
  35 prompts across legacy and new probes, including argument checks;
  run with `PLASMA_ENGINE` and `PLASMA_MODEL` set to the shipped engine and
  weights.

To add a probe in a future release: implement the bridge reader in both
`instance/bridge.py` and `instance/bridge.ps1`, add a narrow menu entry with
distinct triggers, add golden prompts, update tests and `verification.txt`,
then rebuild the bundle/exe so the manifest carries the new hashes. The
model weights stay unchanged.
