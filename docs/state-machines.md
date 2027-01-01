# State machines

Several Plasma workflows used to keep their state implicitly — in a file
that might exist, a service that might be pending, or a journal row that
was never marked used. v1.7.2 makes the risky ones explicit and closes the
transitions that could double-execute or leave a half-finished phase.

| Machine | States | Invariant | Fix in 1.7.2 |
|---|---|---|---|
| **Update** | `idle → staged → verified → installing → installed → rotated`; `failed` | A host can only be in one phase; a new run resets the phase and keeps history | Persisted `state/update.json`; `update check` reports it; atomic bin rotation with recovery |
| **Approval** | `pending → approved/denied → consumed` | An approval is single-use and bound to `tool + args_sha256` | `ledger.consume_approval()` checks and marks consumption under the ledger lock |
| **Actuate plan** | `dry-run → applied` | A plan runs once; the payload digest must still match | Reusing a plan is refused |
| **Actuate undo** | `undo dry-run → undo applied` | Undo is dry-run first, single-use, digest-bound | `--plan` required (or a prior undo dry-run); double undo refused |
| **Playbook** | `dry-run → applied / aborted` | A playbook plan runs once; steps apply in order | Reusing a playbook plan is refused |
| **Playbook undo** | `undo dry-run → undo applied` | Each step is undone once, last-first | `--plan` required; double undo refused |
| **Tenant ownership** | `unassigned → tenant` | A host belongs to at most one tenant; unassigned falls back to `default` | `tenants.add` removes the host from every other tenant |
| **Ring membership** | `host → one ring`; `current` ring | A host is in one ring; updates check membership | `assign` removes the host from other rings; `update apply --ring` gate |
| **Canary** | `absent → deployed → intact / tripped` | The manifest is never half-written; duplicate paths are recorded once | Atomic manifest write and path dedupe |
| **WHIDS service** | `stopped → startpending → running → stopping`; `hung` | A hung `StartPending` is force-stopped then started | Watchdog `whids ensure`; supervised install start |
| **DTrace** | `unavailable → installed → enabled(pending reboot) → available` | Provisioning is idempotent; a reboot is required after enabling | Capability-based readiness; explicit `reboot_required` |
| **Ledger** | append-only hash chain | Every decision/action is ordered and tamper-evident | Approval consumption is its own `approval_use` row |

## Implicit machines formalised in 1.37.0

Every state file, journal status and lease that used to be "implicit" now has
a named `Machine` and a pure classifier in `plasma/lifecycle.py` (the
persisted update machine stays in `plasma/statemachine.py`):

| Machine | States | Classifier |
|---|---|---|
| **Update** (persisted `state/update.json`) | `idle → staged → verified → installing → installed → rotated`; `failed` | `autoupdate._state` now advances without resetting; `statemachine.load` tolerates non-dict files |
| **Enforce action** (journal) | `dry-run`, `pending_approval`, `denied`, `approval_claimed`, `approved`, `applied`, `renewed`, `auto_undo`, `refused`, `failed`, `skipped` | `enforce_state` |
| **Actuate plan / undo** | `proposed → applied → undone`; `failed` | `plan_state` |
| **Approval** | `pending → approved → used`; `denied`, `expired`, `invalid` | `approval_state` |
| **Blocklist entry** | `active → expired` / `removed` | `blocklist_state` |
| **Edge follow log** | `new → streaming → rotated → reset`; `error` | `edge_follow_state` |
| **Watch heartbeat chain** | `missing → genesis → chained`; `stale`, `tampered`, `future` | `heartbeat_state` |
| **Inbox row** | `new → claimed → released` / `acked`; `parked` | `inbox_state` |
| **Job** | `queued → running → succeeded` / `failed` / `cancelled` / `lost` | `job_state` |
| **Edge push target** | `new → applied` / `in_sync` / `drifted` / `failed` / `restored` | `edge_push_state` (10 target types incl. ModSecurity/HAProxy runtime/CrowdSec LAPI/Cloudflare/AWS WAF) |
| **Indicator bundle** | `unsigned → signed → verified`; `tampered` | `indicator_bundle_state` |
| **Self-protection** (1.38.0) | `unhardened → hardened` / `restoring`; `failed` | `selfprotect_state`; `state audit` checks `selfprotect-state.json` |
| **Fleet job** (2.0.0) | `queued → running → retry → succeeded / partial / failed / cancelled`; retry from terminal | `FLEET_JOB`; atomic claim lock and bounded per-target results |
| **Quarantine item** (2.0.0) | `quarantined → restored` | `QUARANTINE_ITEM`; hash-verified restore |
| **Policy bundle** (2.0.0) | `untracked → applied → drifted → rolled_back` | `POLICY_BUNDLE`; signed apply, drift and config-snapshot rollback |
| **WORM evidence chain** (2.0.0) | `empty → sealed → tampered / rewritten` | `WORM_CHAIN`; legal-hold-aware retention rebuild |

```powershell
plasma state machines                 # full catalog as JSON (name/states/transitions)
plasma state audit --root .plasma     # read-only audit of state on disk
```

`state audit` reports unknown states, malformed rows, invalid edge-follow
offsets and a broken heartbeat digest chain as issues (exit 2) without
mutating anything. It never rewrites a state file.

## Inspecting state

```powershell
plasma update check                     # includes "state"
plasma control approvals list           # pending
plasma control audit verify             # chain integrity
plasma ring status
plasma control tenants list
plasma whids diagnose                   # service phase + watchdog
plasma trace check
plasma state machines
plasma state audit --root .plasma
```

## Recovery

- **Update failed mid-phase**: `update check` shows `failed`; re-run
  `update apply`. `rotate_bin` restores a missing bin from `.old` if the
  previous run died between renames.
- **Approval already used**: the tool returns `APPROVAL_INVALID`; create a
  new dry-run and approve it again.
- **Undo needed**: run the undo dry-run, then `--apply --plan <id>`. A
  second undo is refused.
- **Host in the wrong tenant**: re-add it to the intended tenant; ownership
  moves atomically.
- **Canary manifest damaged**: `canary deploy` re-hashes existing files
  and writes a fresh manifest atomically.

## Design rule

A transition that can change a host must have one of: a typed tool and a
policy decision, a single-use plan, or a single-use approval. If a step can
be repeated by retrying a request, it is a bug.
