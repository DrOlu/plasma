# Zero-day evidence ladder

Zero-day detection cannot begin with a signature: by definition there is
none. Plasma instead asks four bounded questions:

1. **Is this behaviour novel for this host and role?**
2. **Does the causal context violate an invariant or match a risky motif?**
3. **Is there independent proof (memory, deception, another host)?**
4. **What does the evidence justify — watch, investigate, or act?**

The result is a **lake-less evidence ladder**. Every component is a fixed-size
local sketch or a small finding. Raw command lines, addresses and event rows
are never shipped to a central service.

> **Honesty note.** No detector can promise zero false positives and zero
> false negatives. The design goal here is to make pure novelty *insufficient*
> for high conviction, keep benign lookalikes below the watch band, and
> require corroboration before an autonomous response.

## 1. Bounded causal sketch

`plasma/zeroday.py` keeps a fixed-size per-host sketch:

| Component | Bound |
|---|---|
| behaviour atoms | 512 |
| parent→child edges | 512 |
| generic motifs | 64 |
| pending file writes | 128 |
| Count-Min frequency cells | 4 × 256 |
| Bloom filter for first-seen | 8,192 bits |

Atoms are normalised shapes: image basename, parent, parent→child edge,
command-line shape, destination family, registry family, file family, and
user→image. Raw addresses and command lines do not survive normalisation.
The sketch is sealed with SHA-256 and stored as `zeroday-state.json`.

```powershell
plasma zeroday baseline --events C:\ProgramData\Plasma\data\events.jsonl
plasma zeroday status
```

The sketch is learned explicitly. `watch` does not fold alerted rows back into
the baseline, so a patient attacker cannot train the host to accept it.

## 2. Surprise scoring and compound novelty

Each new row is scored against the baseline using:

- fraction of unseen behaviour atoms;
- Count-Min rarity;
- unseen parent→child edges;
- new or risky generic motifs;
- context flags: user-writable process path, credential terms, persistence
  terms, network destination.

High-conviction scoring is gated:

- a cold baseline (fewer than 10 observations) caps novelty at **4.0**;
- pure novelty without a risky motif or context caps at **6.4**;
- a single novel event alone cannot reach the high-conviction band.

Rows at or above the watch band appear in `plasma zeroday scan` and in
`plasma watch once` when a baseline exists. Findings are deduplicated per sweep.

### Generic motifs

The detectors do not depend on a malware name:

| Motif | Meaning |
|---|---|
| `write_then_exec` | a file written recently is then executed |
| `user_writable_exec` | process image runs from Temp/AppData/Downloads/Public |
| `credential_access` | LSASS, SAM/NTDS, dump or credential-tool terms |
| `persistence_write` | Run keys, IFEO, Winlogon, service, startup, schtasks |
| `office_child` | Office parent spawns a process |
| `script_host` | PowerShell, WScript, MSHTA, rundll32, regsvr32 and similar |
| `exec_network` | network destination attached to process execution |
| `service_install` | service creation |
| `hive_dump` | `reg save` of SAM/SECURITY/SYSTEM |
| `suspicious_encoded` | encoded/hidden PowerShell or download cradle shapes |

## 3. Memory proof

Memory is checked only when the causal score justifies the cost, or when the
operator runs a scan explicitly. A memory finding adds independent proof: a
pid can be linked to a `HollowsHunter` finding for hollowing, reflective load,
shellcode, header modification or replacement.

```powershell
# pick a PID from a high-scoring candidate
plasma memory scan --pid 4242 --deep
plasma zeroday scan --events events.jsonl --memory-scan scan.json
```

`memory_proof()` and `memory_gate()` are deterministic and bounded. They
never report “clean” when no scan ran.

## 4. Honey bait and deception

Bait files are harmless and contain no working credentials or callbacks.

```powershell
plasma zeroday bait deploy --root C:\ProgramData\Plasma
plasma zeroday bait scan --events events.jsonl
```

Deployment writes four believable files under the Plasma root and seals
their paths, random markers and fake identities in `honey-manifest.json`.
A hit requires either the full bait path or the per-deployment random token —
a generic filename such as `credentials.txt` is not enough. A bait hit is
score 10 and raises the candidate to the high-conviction band.

## 5. Cross-host behavioural vaccines

Each host turns risky causal sequences into a 64-bit SimHash split into four
16-bit LSH bands. The normal estate ledger carries those fingerprints; the
desk finds the same fingerprint on two or more hosts.

```powershell
plasma estate build --events events.jsonl --window 60 --out ledger.json
plasma estate merge --dir estate\hosts --out estate\estate.json
plasma estate findings --ledger estate\estate.json
plasma zeroday vaccines --estate estate\estate.json
```

Only hashes, bands, counts and a few motif labels leave the host. The
`estate_shared_behaviour` finding is especially useful for a zero-day wave
moving across a role cohort.

## 6. Edge request-shape anomaly

URL signatures miss an exploit against a new parser bug. `edge.shape_findings`
normalises paths into templates and looks for a source that produces several
distinct, novel, high-entropy URL shapes with a strong error ratio. It is
deliberately strict: a single weird URL, normal static assets, and ordinary
crawlers stay quiet. Findings use the existing edge finding shape and feed
the blocklist pipeline.

## 7. Agent intent and taint

Agent tool calls already land in the hash-chained ledger. `plasma/agentguard.py`
scores sequences for source-to-sink taint (an untrusted read tool followed
within four calls by a mutating or outbound tool) and tool-sequence drift.

```powershell
plasma zeroday agent --root C:\ProgramData\Plasma
```

MCP additionally returns an `intent` assessment on each gated tool call.
Monitoring never executes or blocks a call by itself; existing policy,
kill-switch and approval controls remain authoritative.

## 8. Local model as analyst, not detector

`plasma zeroday brief` produces a deterministic summary, hypotheses and a
likely next probe. `analyst_brief(findings, explainer=...)` accepts an optional
local explainer callable; its text is placed in a separate `explanation`
field and never changes a score. The deterministic fallback works with no
model at all.

```powershell
plasma zeroday brief --events C:\ProgramData\Plasma\data\events.jsonl
```

## Full command set

```text
plasma zeroday baseline  --events PATH [--root DIR]
plasma zeroday status    [--root DIR]
plasma zeroday scan      --events PATH [--profile PROFILE.json]
                         [--memory-scan SCAN.json] [--deception]
plasma zeroday brief     --events PATH [--profile PROFILE.json]
                         [--memory-scan SCAN.json]
plasma zeroday bait deploy [--directory DIR]
plasma zeroday bait status
plasma zeroday bait scan --events PATH
plasma zeroday agent     [--root DIR]
plasma zeroday vaccines  --estate estate.json
```

## Limits and false-positive discipline

- The sketch is a behavioural baseline, not a reputation service.
- Anomaly scores are **triage signals**. Automatic blocking still requires
  the normal enforce policy, approval and kill switch.
- High entropy or a new binary by itself is not a finding.
- Cold baselines, missing memory scans and cross-host skips are reported
  honestly rather than treated as clean.
- A zero-day can avoid these telemetry sources; the stack raises the cost and
  shortens dwell time, but it is not a guarantee of detection.
