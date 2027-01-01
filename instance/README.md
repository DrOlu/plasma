# Plasma frozen instance

A neuralOS instance over normalized endpoint events and saved local security
artifacts. The menu routes plain English to eighteen read-only probes; the
bridge executes them against the local event store or saved state files. The
instance is frozen per release: `models.py`, `needle_menu.json`,
`graph_edges.json`, `bridge.py`, `bridge.ps1`, `graph_bridge.py`.

## Event and graph probes (10)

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

| Probe | Answers | Source under root |
|---|---|---|
| `plasma_assessment` | posture grade/risk, findings and remediation | `assess/report.json` |
| `plasma_exposure` | SBOM/CVE exposure with KEV/EPSS priority | `sbom/report.json` or `assess/report.json` |
| `plasma_itdr` | identity risks, privileged paths and response plans | `itdr/report.json` |
| `plasma_queue` | fleet jobs and HA queue state, leases | `jobs/*.json`, `state/ha-status.json` |
| `plasma_playbooks` | SOAR pending approvals, failures, recent runs | `playflow/runs.json` |
| `plasma_supply` | signed attestation and CycloneDX SBOM status | `supply/attestation.json`, `supply/sbom.json` |
| `plasma_tenants` | tenant plans/status/quotas and bounded usage | `tenants/registry.json` |
| `plasma_enterprise` | configured module readiness summary | saved state under root |

## Runtime

* **Windows with Python:** `python bridge.py --tool ... --args '{...}' [--events FILE] [--root DIR]`
* **Windows without Python:** `pwsh -File bridge.ps1 -Tool ... -ArgsJson '{...}' [-EventsPath FILE] [-Root DIR]`
* **Selection engine:** `needle.exe --model needle3.cact --tools needle_menu.json --prompt "..."`

The event store is resolved from `PLASMA_EVENTS`, then `./events.jsonl`, then
the packaged samples, then `C:\ProgramData\Plasma\data\events.jsonl`.
The artifact root is resolved from `--root`, then `PLASMA_ROOT`, then a
`...\data\events.jsonl` parent fallback, then the platform default
(`C:\ProgramData\Plasma` or `/var/lib/plasma`).

## Contract

Read-only probes only. Results are capped at 25 rows plus counts. Every event
record is shape-checked (`PlasmaEvent` at build time; generated validators on
the PowerShell surface); sealed artifacts are verified with canonical JSON
and report `integrity_valid`. Errors and missing saved state are data.
Response actions belong to Sentinel's deterministic policy layer, never to
the model.
