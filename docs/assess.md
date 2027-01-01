# Host security assessment

`plasma assess` adds a passive-first, per-host security assessment layer:
bounded inventory, configuration and misconfiguration analysis, offline
vulnerability exposure matching, a local attack-path graph, opt-in safe
active checks and a sealed risk report.

It is **not** an exploitation framework. There are no exploit payloads, no
password guessing, no brute force, no arbitrary external scanning and no
LLM-driven offensive agent. The goal is to answer:

1. What is installed and exposed on this host?
2. What is misconfigured or over-privileged?
3. Which known vulnerabilities affect what is actually installed?
4. What is the shortest local path to SYSTEM/root or sensitive data?
5. What should be fixed first, and what does the evidence prove?

## Lake-less design

Everything is bounded and local:

- `assess/inventory.json` — hash-sealed, capped lists (500 items, 200 ports,
  max ~1.5 MB after trimming).
- `assess/report.json` — hash-sealed (optionally Ed25519-signed) report with
  findings, remediation, risk score and grade.
- `assess/history.jsonl` — last 200 risk summaries only.
- No raw command lines, file contents, memory dumps or event lake are
  collected.
- Vulnerability feeds are offline JSON snapshots; optionally Ed25519-signed.

## Commands

```text
plasma assess inventory [--file INVENTORY.json] [--platform windows|linux|macos] [--apply] [--private-key KEY]
plasma assess config    [--inventory INVENTORY.json]
plasma assess exposure  --feed FEED.json [--inventory INVENTORY.json] [--public-key FEED.pub]
plasma assess paths     [--graph] [--inventory INVENTORY.json]
plasma assess active    [--target 127.0.0.1] [--ports 443,8443] [--tls-ports 8443] [--allowlist CIDR] [--timeout 1] --apply
plasma assess report    [--feed FEED.json] [--active] [--apply] [--private-key KEY] [--public-key KEY.pub]
plasma assess status    [--public-key KEY.pub]
```

Every command prints JSON. `inventory`, `active` and `report` are dry-run
unless `--apply` is passed (active also requires `--apply` to open a socket).
`config`, `exposure`, `paths` and `status` are read-only.

## Inventory

`windows_collect_script()` gathers via PowerShell: OS, hotfixes, installed
software, services, listening TCP ports, local administrators, local users,
SMB shares, firewall profiles, scheduled tasks and selected security config
(SMB signing/guest, Defender, UAC, TLS minimum, RDP/WinRM).

Linux/macOS collection captures OS metadata, package versions and root-level
accounts; for production, import a fuller inventory JSON with `--file`.

Example inventory:

```json
{
  "host": "WS1",
  "platform": "windows",
  "software": [{"name": "OpenSSL", "version": "1.1.1"}],
  "services": [{"name": "Svc", "account": "LocalSystem",
                "binary_path": "C:\\Users\\Public\\svc.exe"}],
  "ports": [{"port": 3389, "address": "0.0.0.0"}],
  "config": {"smb_signing": "disabled", "tls_min": "1.0"}
}
```

## Configuration rules

The engine checks, among others:

- management ports (3389, 5985/5986, 445, 135/139, databases/cache/listeners)
  bound to wildcard addresses
- SMB signing disabled / SMB guest enabled
- firewall disabled on one or more profiles
- privileged services running from user-writable paths
- unquoted service paths
- scheduled tasks with commands in user-writable paths
- world-writable SMB shares
- large local administrator groups
- weak minimum TLS (1.0/1.1)
- Defender disabled / UAC disabled
- enabled local accounts without a password requirement
- certificate issues from safe active checks

Each finding includes severity, score, bounded evidence, remediation,
ATT&CK technique(s) and framework mappings (CIS/STIG/PCI/SOC2).

## Vulnerability exposure

Offline feed format (`plasma.assess.vulnfeed/1`):

```json
{
  "schema": "plasma.assess.vulnfeed/1",
  "vulnerabilities": [
    {"cve": "CVE-2024-0001", "software": "openssl",
     "title": "OpenSSL vulnerability", "severity": "critical",
     "cvss": 9.8, "epss": 0.4, "exploit_known": true,
     "affected": {"min": "1.0.0", "max": "3.0.0", "max_inclusive": false},
     "fixed_version": "3.0.0", "remediation": "Upgrade OpenSSL"}
  ]
}
```

Matching is exact software name (case-insensitive) plus version range or
explicit versions list. `fixed_version`, `exploit_known` and `epss` raise
priority. A feed can be signed:

```powershell
plasma assess exposure --feed feed.json --public-key feed.pub
```

## Attack-path graph

`plasma assess paths --graph` builds a bounded graph (≤300 nodes, ≤600
edges) of users, services, binaries, shares, listening ports and the
SYSTEM/root privilege node, then reports paths such as:

- low-privileged user → user-writable service binary → privileged service → SYSTEM
- user → writable scheduled-task binary → SYSTEM
- any user → world-writable share → data
- external → exposed management port → SYSTEM

This is local only; estate-wide identity joins remain in `plasma estate` and
`plasma fleet`.

## Safe active checks

`plasma assess active` performs only:

- TCP connect to an allowlisted port
- TLS handshake (no HTTP request, no credentials, no payload)

Defaults: target `127.0.0.1`; non-loopback targets require an explicit
`--allowlist` CIDR. At most 64 ports, short timeouts. Findings include weak
TLS versions, self-signed certificates and certificates expiring within 30
days (or already expired).

## Report and remediation

```powershell
plasma assess report --feed feed.json --active --apply --private-key assess.key
plasma assess status --public-key assess.pub
```

The report combines config, exposure, attack-path and active findings into
a 0–100 risk score and grade (`critical` ≥75, `high` ≥50, `medium` ≥25,
`low` >0, `none`), severity summary, remediation list and inventory
summary. `status` verifies the hash/seal or signature of saved artifacts.

## Limits

- A clean assessment is a point-in-time exposure view, not proof of security.
- The Windows collector is bound by PowerShell cmdlet availability and
  permissions; errors are suppressed and reflected as missing data, not
  invented values.
- The engine does not exploit vulnerabilities; “exposure” means installed
  version and configuration match a known risk.
- Active checks are deliberately small; no broad network scanning.
