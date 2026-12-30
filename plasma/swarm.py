"""Swarm detection: the shape of autonomous, high-volume attackers.

Agentic attack tools (ARTEX, Strix and similar multi-agent frameworks) do not
invent new Windows primitives; they automate old ones at machine speed. A
swarm leaves a shape a single operator rarely does: one image cycling through
many distinct command shapes, one process fanning out to many destinations or
ports, one parent branching into many children, one source spraying many
accounts, and — across the estate — the same burst landing on several hosts in
the same few minutes.

Everything here stays lake-less:

* host detectors scan a bounded tail of the local events store (no
  persistence beyond the existing store);
* estate detectors read the merged, hash-sealed count ledger, which carries
  only coarse 5-minute activity buckets and failure counts — never commands,
  never paths, never raw rows;
* findings are deterministic, explainable and carry the entities needed for a
  plan-gated response (pid, source address, account, host).
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from .anomaly import BENIGN_SERVICE_PARENTS, _is_self
from .authstatus import is_failure as _auth_is_failure
from .profile import _basename, _parent, _row_time, cmd_shape

DEFAULT_WINDOW_MINUTES = 10
SHORT_WINDOW_MINUTES = 5

# Host-side thresholds. Deliberately conservative: a swarm repeats a shape a
# human does not, so the floor sits well above routine administration.
CHURN_MIN_SHAPES = 10
CHURN_MIN_ROWS = 10
FANOUT_MIN_DESTS = 15
SCAN_MIN_PORTS = 12
SCAN_MIN_DESTS = 4
BRANCH_MIN_CHILDREN = 12
SPRAY_MIN_USERS = 6
SPRAY_MIN_FAILURES = 8

# Windows service/COM containers legitimately vary their command shapes
# (one svchost.exe carries many -k/-s service instances) and spawn many
# different children (services.exe, svchost.exe at boot). Exclude them from
# churn/branching; they are not single-purpose tools.
CHURN_EXCLUDED_IMAGES = frozenset({"svchost.exe", "dllhost.exe", "wmiprvse.exe"})
BRANCH_EXCLUDED_PARENTS = frozenset(BENIGN_SERVICE_PARENTS) | frozenset({
    "explorer.exe", "taskhostw.exe", "lsass.exe", "csrss.exe", "smss.exe",
    "wininit.exe", "winlogon.exe", "runtimebroker.exe",
})
# Cloud/OS launch and install agents legitimately spawn many children in a
# burst when a host boots (ec2launch runs its startup scripts; setup/sysprep
# run installers). Excluded like the service hosts; Plasma's own binaries
# are excluded by _is_self.
SPAWN_EXCLUDED_PARENTS = BRANCH_EXCLUDED_PARENTS | frozenset({
    "ec2launch.exe", "ec2launchv2.exe", "ec2config.exe",
    "cloudbase-init.exe", "sysprep.exe", "setup.exe", "unattend.exe",
    "nssm.exe", "winsw.exe",
})

# Identity rows that count as a failure across SMB/Kerberos/NTLM.
FAILURE_IDS = frozenset({4625, 4771, 4776})

# Second-wave host detectors (agent toolchain footprints).
SPAWN_MIN_ROWS = 20
SPAWN_WINDOW_SECONDS = 60
RECON_MIN_VERBS = 5
LOLBIN_MIN_IMAGES = 6
BEACON_MIN_SAMPLES = 6
BEACON_MAX_CV = 0.25
BEACON_MIN_GAP_SECONDS = 5.0
IDENTITY_BURST_CREATES = 3
IDENTITY_BURST_GROUPS = 2
IDENTITY_GROUP_IDS = frozenset({4728, 4732, 4756})

RECON_VERBS = [
    ("whoami", re.compile(r"(?i)\bwhoami(?:\.exe)?\b")),
    ("ipconfig", re.compile(r"(?i)\bipconfig(?:\.exe)?\b")),
    ("nltest", re.compile(r"(?i)\bnltest(?:\.exe)?\b")),
    ("net_user", re.compile(r"(?i)\bnet1?(?:\.exe)?\s+user\b")),
    ("net_group", re.compile(r"(?i)\bnet1?(?:\.exe)?\s+(?:local)?group\b")),
    ("net_view", re.compile(r"(?i)\bnet1?(?:\.exe)?\s+(?:view|share)\b")),
    ("systeminfo", re.compile(r"(?i)\bsysteminfo(?:\.exe)?\b")),
    ("tasklist", re.compile(r"(?i)\btasklist(?:\.exe)?\b")),
    ("query_user", re.compile(r"(?i)\bquery\s+user\b")),
    ("dsquery", re.compile(r"(?i)\bdsquery(?:\.exe)?\b")),
    ("get_ad", re.compile(r"(?i)\b(?:get-aduser|get-addomain|get-adcomputer|"
                          r"get-adgroup|get-adgroupmember|get-adprincipalgroupmembership)\b")),
    ("arp", re.compile(r"(?i)\barp(?:\.exe)?\s+-a\b")),
    ("route", re.compile(r"(?i)\broute(?:\.exe)?\s+print\b")),
    ("wmic", re.compile(r"(?i)\bwmic(?:\.exe)?\b")),
    ("nslookup", re.compile(r"(?i)\bnslookup(?:\.exe)?\b")),
    ("gpresult", re.compile(r"(?i)\bgpresult(?:\.exe)?\b")),
    ("schtasks_query", re.compile(r"(?i)\bschtasks(?:\.exe)?\s+/query\b")),
    ("sc_query", re.compile(r"(?i)\bsc(?:\.exe)?\s+query\b")),
    ("reg_query", re.compile(r"(?i)\breg(?:\.exe)?\s+query\b")),
]

LOLBIN_IMAGES = frozenset({
    "certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe", "mshta.exe",
    "regsvr32.exe", "rundll32.exe", "wmic.exe", "schtasks.exe", "nltest.exe",
    "net.exe", "net1.exe", "powershell.exe", "cmd.exe", "cscript.exe",
    "wscript.exe", "msbuild.exe", "installutil.exe", "regasm.exe",
    "regsvcs.exe", "at.exe", "sc.exe", "netsh.exe", "findstr.exe",
    "robocopy.exe", "forfiles.exe", "esentutl.exe", "msiexec.exe",
    "odbcconf.exe", "hh.exe", "msxsl.exe", "pcalua.exe",
})

# Estate thresholds (5-minute activity buckets from the estate ledger).
ACTIVITY_BUCKET_MINUTES = 5
ESTATE_BURST_FLOOR = 100
ESTATE_BURST_RATIO = 4.0
ESTATE_HOST_BURST_FLOOR = 30
ESTATE_HOST_BURST_RATIO = 4.0
ESTATE_SPRAY_MIN_USERS = 5
ESTATE_SPRAY_MIN_HOSTS = 3
EDGE_FANOUT_MIN_HOSTS = 3
EDGE_FANOUT_MIN_EVENTS = 25
ESTATE_DECAY_USER_MIN_WEIGHT = 0.5
ESTATE_SPRAY_SUCCESS_MIN_FAILS = 4
ESTATE_SPRAY_SUCCESS_MIN_WEIGHT = 4.0

MAX_FINDINGS = 50
MAX_INDICATORS = 100


def _iso(stamp: datetime | None) -> str | None:
    if stamp is None:
        return None
    return stamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _ts(row: dict):
    return _row_time(row)


def _account(value) -> str:
    """Normalised bare account name, or '' for noise/service accounts."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    account = text.replace("/", "\\").split("\\")[-1].split("@")[0]
    if not account or account.endswith("$") or account in (
            "system", "local service", "network service", "-"):
        return ""
    return account


def _host_of(row: dict, default: str = "") -> str:
    return str(row.get("host") or default or "").strip()


def _image_of(row: dict) -> str:
    return _basename(row.get("process") or row.get("image"))


def _event_id(row: dict) -> int:
    try:
        return int(row.get("event_id") or 0)
    except (TypeError, ValueError):
        return 0


def _is_failure(row: dict) -> bool:
    # 4776/4768 are emitted for both outcomes: status/description decides.
    return _auth_is_failure(row)


class _Window:
    """Peak sliding-window observation of distinct values over time-sorted rows."""

    __slots__ = ("count", "distinct", "left", "peak_row", "right", "t0", "t1",
                 "values")

    def __init__(self):
        self.left = self.right = 0
        self.distinct = 0
        self.count = 0
        self.values: list[str] = []
        self.t0 = self.t1 = None
        self.peak_row = None


def _peak_window(entries, window_seconds, value_fn, min_distinct: int = 0,
                 min_count: int = 0):
    """Best (largest distinct-value, then largest row count) sliding window.

    ``entries`` is a list of (stamp, row, value) sorted by stamp. Only the
    peak window is reported per actor, so one long burst yields one finding
    instead of one per row. When ``min_distinct`` / ``min_count`` are given
    only windows meeting both floors are considered, so a wide-but-shallow
    window cannot mask a slightly narrower window that meets both floors.
    """
    counts: Counter = Counter()
    left = 0
    best = _Window()
    best_cmp = (0, 0)
    for right, (stamp, row, value) in enumerate(entries):
        counts[value] += 1
        while (stamp - entries[left][0]).total_seconds() > window_seconds:
            old = entries[left][2]
            counts[old] -= 1
            if counts[old] <= 0:
                del counts[old]
            left += 1
        candidate = (len(counts), right - left + 1)
        if candidate[0] < min_distinct or candidate[1] < min_count:
            continue
        if candidate > best_cmp:
            best_cmp = candidate
            best.left, best.right = left, right
            best.distinct, best.count = candidate
            best.values = [key for key, _ in counts.most_common(5)]
            best.t0 = entries[left][0]
            best.t1 = stamp
            best.peak_row = row
    return best


def _max_window_count(entries, window_seconds):
    """Peak row count in any sliding window over time-sorted (stamp, row)."""
    left = 0
    best = {"count": 0, "t0": None, "t1": None, "row": None}
    for right, (stamp, row) in enumerate(entries):
        while (stamp - entries[left][0]).total_seconds() > window_seconds:
            left += 1
        count = right - left + 1
        if count > best["count"]:
            best = {"count": count, "t0": entries[left][0], "t1": stamp,
                    "row": row}
    return best


def _rows_with_time(rows: list[dict]):
    """Parseable, non-suppressed rows with a timestamp, sorted by time."""
    parsed = []
    for row in rows or []:
        if not isinstance(row, dict) or row.get("suppressed"):
            continue
        stamp = _ts(row)
        if stamp is None:
            continue
        parsed.append((stamp, row))
    parsed.sort(key=lambda item: item[0])
    return parsed


def _dedupe_top(counter: Counter, limit: int = 5) -> list[str]:
    return [str(key) for key, _ in counter.most_common(limit)]


def scan_rows(rows: list[dict], host: str | None = None,
              window_minutes: int = DEFAULT_WINDOW_MINUTES,
              short_window_minutes: int = SHORT_WINDOW_MINUTES) -> list[dict]:
    """Host-level swarm findings over parsed event rows.

    Ten deterministic behaviours, each a bounded sliding window per actor:

    ``swarm_churn``         one image running many distinct command shapes
    ``swarm_fanout``        one image contacting many distinct destinations
    ``swarm_scan``          one image touching many distinct ports on many hosts
    ``swarm_branching``     one parent spawning many distinct child images
    ``swarm_spray_local``   many accounts failed in a short window
    ``swarm_spawn_rate``    one parent spawning many children in a minute
    ``swarm_recon``         many distinct recon verbs in a short window
    ``swarm_lolbin_breadth`` many distinct dual-use binaries by one user
    ``swarm_beacon``        regular callbacks to one destination
    ``swarm_identity_burst`` account creations / privileged group adds
    """
    events = _rows_with_time(rows)
    window_s = max(1, int(window_minutes)) * 60
    short_s = max(1, int(short_window_minutes)) * 60
    findings: list[dict] = []

    # --- churn: distinct command shapes per (host, image) ------------------
    churn_groups: dict[tuple, list] = defaultdict(list)
    # --- fanout: distinct destination addresses per (host, image) ---------
    fanout_groups: dict[tuple, list] = defaultdict(list)
    # --- scan: destinations and ports per (host, image) -------------------
    scan_groups: dict[tuple, list] = defaultdict(list)
    # --- branching: distinct child images per (host, parent) --------------
    branch_groups: dict[tuple, list] = defaultdict(list)
    # --- local spray: distinct failing accounts per (host, source) --------
    spray_groups: dict[tuple, list] = defaultdict(list)
    # --- spawn rate: child process starts per (host, parent, ppid) --------
    spawn_groups: dict[tuple, list] = defaultdict(list)
    # --- recon: recon verb occurrences per host ----------------------------
    recon_groups: dict[str, list] = defaultdict(list)
    # --- lolbin breadth: (host, user) -> dual-use images ------------------
    lolbin_groups: dict[tuple, list] = defaultdict(list)
    # --- beacon: timestamps per (host, image, destination) ----------------
    beacon_groups: dict[tuple, list] = defaultdict(list)
    # --- identity burst: 4720 / group-add rows per host -------------------
    identity_groups: dict[tuple, list] = defaultdict(list)

    for stamp, row in events:
        image = _image_of(row)
        parent = _parent(row)
        host_key = _host_of(row, host or "")
        if image and not _is_self(image) and not _is_self(parent):
            shape = cmd_shape(row.get("cmdline"), image)
            if shape and image not in CHURN_EXCLUDED_IMAGES:
                churn_groups[(host_key, image)].append((stamp, row, shape))
            dest = str(row.get("dest_ip") or "").strip()
            if dest:
                fanout_groups[(host_key, image)].append((stamp, row, dest))
            port = row.get("dest_port")
            try:
                port_int = int(port) if port not in (None, "") else 0
            except (TypeError, ValueError):
                port_int = 0
            if dest and 1 <= port_int <= 65535:
                scan_groups[(host_key, image)].append((stamp, row, port_int))
            if parent and parent != image and \
                    parent not in BRANCH_EXCLUDED_PARENTS and \
                    row.get("kind") in ("process", "alert", None, ""):
                branch_groups[(host_key, parent)].append((stamp, row, image))
        if _is_failure(row):
            account = _account(row.get("user"))
            if account:
                source = str(row.get("dest_ip") or "").strip()
                spray_groups[(host_key, source)].append((stamp, row, account))
        kind = str(row.get("kind") or "").lower()
        if parent and parent not in SPAWN_EXCLUDED_PARENTS and \
                not _is_self(parent) and kind in ("process", "alert", ""):
            ppid = str(row.get("ppid") or "")
            spawn_groups[(host_key, parent, ppid)].append((stamp, row))
        cmdline = str(row.get("cmdline") or "")
        if cmdline and not _is_self(image) and not _is_self(parent):
            for verb_name, pattern in RECON_VERBS:
                if pattern.search(cmdline):
                    recon_groups[host_key].append((stamp, row, verb_name))
        if image and kind in ("process", "alert", "") and \
                image in LOLBIN_IMAGES:
            # Only named accounts: boot/service rows attributed to "-" or a
            # machine account mix unrelated system tasks into one bucket.
            user = _account(row.get("user"))
            if user:
                lolbin_groups[(host_key, user)].append((stamp, row, image))
        dest_ip = str(row.get("dest_ip") or "").strip()
        if kind == "network" and image and dest_ip:
            beacon_groups[(host_key, image, dest_ip)].append((stamp, row, dest_ip))
        eid = _event_id(row)
        if eid == 4720:
            identity_groups[(host_key, "account_creation")].append((stamp, row))
        elif eid in IDENTITY_GROUP_IDS:
            identity_groups[(host_key, "privileged_group_add")].append((stamp, row))

    for (host_key, image), entries in churn_groups.items():
        if len(entries) < CHURN_MIN_ROWS:
            continue
        peak = _peak_window(entries, window_s, lambda item: item[2],
                            min_distinct=CHURN_MIN_SHAPES)
        if peak.distinct < CHURN_MIN_SHAPES:
            continue
        row = peak.peak_row or {}
        findings.append({
            "type": "swarm_churn",
            "key": f"churn:{host_key}:{image}",
            "score": 8,
            "host": host_key or None,
            "process": image,
            "user": str(row.get("user") or "") or None,
            "pid": row.get("pid"),
            "distinct_shapes": peak.distinct,
            "rows": peak.count,
            "window_minutes": int(window_minutes),
            "from": _iso(peak.t0),
            "to": _iso(peak.t1),
            "examples": peak.values[:3],
            "detail": (f"{image} ran {peak.distinct} distinct command shapes "
                       f"({peak.count} rows) in {int(window_minutes)} min on "
                       f"{host_key or 'host'} — agent-loop churn"),
        })

    for (host_key, image), entries in fanout_groups.items():
        if len(entries) < FANOUT_MIN_DESTS:
            continue
        peak = _peak_window(entries, window_s, lambda item: item[2],
                            min_distinct=FANOUT_MIN_DESTS)
        if peak.distinct < FANOUT_MIN_DESTS:
            continue
        row = peak.peak_row or {}
        findings.append({
            "type": "swarm_fanout",
            "key": f"fanout:{host_key}:{image}",
            "score": 8,
            "host": host_key or None,
            "process": image,
            "user": str(row.get("user") or "") or None,
            "pid": row.get("pid"),
            "distinct_dests": peak.distinct,
            "rows": peak.count,
            "window_minutes": int(window_minutes),
            "from": _iso(peak.t0),
            "to": _iso(peak.t1),
            "dests": peak.values,
            "detail": (f"{image} contacted {peak.distinct} distinct "
                       f"destinations in {int(window_minutes)} min on "
                       f"{host_key or 'host'} — fan-out/enumeration"),
        })

    for (host_key, image), entries in scan_groups.items():
        if len(entries) < SCAN_MIN_PORTS:
            continue
        # Slide over rows keeping both distinct ports and distinct dests.
        ports: Counter = Counter()
        dests: Counter = Counter()
        left = 0
        best = None
        for right, (stamp, row, port_int) in enumerate(entries):
            ports[port_int] += 1
            dests[str(row.get("dest_ip") or "").strip()] += 1
            while (stamp - entries[left][0]).total_seconds() > short_s:
                old_port = entries[left][2]
                ports[old_port] -= 1
                if ports[old_port] <= 0:
                    del ports[old_port]
                old_dest = str(entries[left][1].get("dest_ip") or "").strip()
                dests[old_dest] -= 1
                if dests[old_dest] <= 0:
                    del dests[old_dest]
                left += 1
            # Test the floors inline: keeping only the lexicographic maximum
            # let a wide-but-shallow later window overwrite an earlier
            # window that met both thresholds.
            if len(ports) >= SCAN_MIN_PORTS and len(dests) >= SCAN_MIN_DESTS:
                candidate = (len(ports), len(dests), right - left + 1,
                             entries[left][0], stamp, row)
                if best is None or candidate[:2] > best[:2]:
                    best = candidate
        if best is not None:
            row = best[5] or {}
            findings.append({
                "type": "swarm_scan",
                "key": f"scan:{host_key}:{image}",
                "score": 8,
                "host": host_key or None,
                "process": image,
                "user": str(row.get("user") or "") or None,
                "pid": row.get("pid"),
                "distinct_ports": best[0],
                "distinct_dests": best[1],
                "rows": best[2],
                "window_minutes": int(short_window_minutes),
                "from": _iso(best[3]),
                "to": _iso(best[4]),
                "detail": (f"{image} touched {best[0]} distinct ports across "
                           f"{best[1]} destinations in "
                           f"{int(short_window_minutes)} min on "
                           f"{host_key or 'host'} — port scan"),
            })

    for (host_key, parent), entries in branch_groups.items():
        if len(entries) < BRANCH_MIN_CHILDREN:
            continue
        peak = _peak_window(entries, short_s, lambda item: item[2],
                            min_distinct=BRANCH_MIN_CHILDREN)
        if peak.distinct < BRANCH_MIN_CHILDREN:
            continue
        row = peak.peak_row or {}
        findings.append({
            "type": "swarm_branching",
            "key": f"branch:{host_key}:{parent}",
            "score": 7,
            "host": host_key or None,
            "parent": parent,
            "user": str(row.get("user") or "") or None,
            "distinct_children": peak.distinct,
            "rows": peak.count,
            "window_minutes": int(short_window_minutes),
            "from": _iso(peak.t0),
            "to": _iso(peak.t1),
            "children": peak.values,
            "detail": (f"{parent} spawned {peak.distinct} distinct child "
                       f"images in {int(short_window_minutes)} min on "
                       f"{host_key or 'host'} — orchestration burst"),
        })

    for (host_key, source), entries in spray_groups.items():
        if len(entries) < SPRAY_MIN_FAILURES:
            continue
        peak = _peak_window(entries, window_s, lambda item: item[2],
                            min_distinct=SPRAY_MIN_USERS,
                            min_count=SPRAY_MIN_FAILURES)
        if peak.distinct < SPRAY_MIN_USERS or peak.count < SPRAY_MIN_FAILURES:
            continue
        row = peak.peak_row or {}
        findings.append({
            "type": "swarm_spray_local",
            "key": f"spray:{host_key}:{source or 'local'}",
            "score": 8,
            "host": host_key or None,
            "source": source or None,
            "dest_ip": source or None,
            "user": str(row.get("user") or "") or None,
            "distinct_users": peak.distinct,
            "failures": peak.count,
            "window_minutes": int(window_minutes),
            "from": _iso(peak.t0),
            "to": _iso(peak.t1),
            "users": peak.values,
            "detail": (f"{peak.count} failed logons across {peak.distinct} "
                       f"accounts in {int(window_minutes)} min on "
                       f"{host_key or 'host'}"
                       + (f" from {source}" if source else "")
                       + " — password spray"),
        })


    # --- spawn rate: one parent starting many children in a minute --------
    for (host_key, parent, ppid), entries in spawn_groups.items():
        if len(entries) < SPAWN_MIN_ROWS:
            continue
        peak = _max_window_count(entries, SPAWN_WINDOW_SECONDS)
        if peak["count"] < SPAWN_MIN_ROWS:
            continue
        row = peak["row"] or {}
        findings.append({
            "type": "swarm_spawn_rate",
            "key": f"spawn:{host_key}:{parent}:{ppid}",
            "score": 7,
            "host": host_key or None,
            "parent": parent,
            "ppid": ppid or None,
            "user": str(row.get("user") or "") or None,
            "spawns": peak["count"],
            "window_seconds": SPAWN_WINDOW_SECONDS,
            "from": _iso(peak["t0"]),
            "to": _iso(peak["t1"]),
            "detail": (f"{parent} started {peak['count']} child processes in "
                       f"{SPAWN_WINDOW_SECONDS}s on {host_key or 'host'} — "
                       "agent loop spawn rate"),
        })

    # --- recon: distinct recon verbs in a short window --------------------
    for host_key, entries in recon_groups.items():
        if len(entries) < RECON_MIN_VERBS:
            continue
        peak = _peak_window(entries, short_s, lambda item: item[2],
                            min_distinct=RECON_MIN_VERBS)
        if peak.distinct < RECON_MIN_VERBS:
            continue
        findings.append({
            "type": "swarm_recon",
            "key": f"recon:{host_key}",
            "score": 7,
            "host": host_key or None,
            "verbs": sorted(peak.values),
            "distinct_verbs": peak.distinct,
            "rows": peak.count,
            "window_minutes": int(short_window_minutes),
            "from": _iso(peak.t0),
            "to": _iso(peak.t1),
            "detail": (f"{peak.distinct} distinct recon verbs in "
                       f"{int(short_window_minutes)} min on "
                       f"{host_key or 'host'} — enumeration phase"),
        })

    # --- lolbin breadth: distinct dual-use binaries by one user/host ------
    for (host_key, user), entries in lolbin_groups.items():
        if len(entries) < LOLBIN_MIN_IMAGES:
            continue
        peak = _peak_window(entries, window_s, lambda item: item[2],
                            min_distinct=LOLBIN_MIN_IMAGES)
        if peak.distinct < LOLBIN_MIN_IMAGES:
            continue
        findings.append({
            "type": "swarm_lolbin_breadth",
            "key": f"lolbin:{host_key}:{user or '-'}",
            "score": 8,
            "host": host_key or None,
            "user": user or None,
            "distinct_images": peak.distinct,
            "rows": peak.count,
            "window_minutes": int(window_minutes),
            "from": _iso(peak.t0),
            "to": _iso(peak.t1),
            "images": sorted(peak.values),
            "detail": (f"{peak.distinct} distinct LOLBin images in "
                       f"{int(window_minutes)} min on {host_key or 'host'}"
                       + (f" by {user}" if user else "")
                       + " — toolchain breadth"),
        })

    # --- beacon: regular callbacks to one destination ---------------------
    for (host_key, image, dest_ip), entries in beacon_groups.items():
        stamps = [stamp for stamp, _row, _dest in entries]
        if len(stamps) < BEACON_MIN_SAMPLES:
            continue
        gaps = [(stamps[index + 1] - stamps[index]).total_seconds()
                for index in range(len(stamps) - 1)]
        gaps = [gap for gap in gaps if gap > 0]
        if len(gaps) < BEACON_MIN_SAMPLES - 1:
            continue
        mean = sum(gaps) / len(gaps)
        if mean < BEACON_MIN_GAP_SECONDS:
            continue
        variance = sum((gap - mean) ** 2 for gap in gaps) / len(gaps)
        cv = (variance ** 0.5) / mean
        if cv > BEACON_MAX_CV:
            continue
        findings.append({
            "type": "swarm_beacon",
            "key": f"beacon:{host_key}:{image}:{dest_ip}",
            "score": 7,
            "host": host_key or None,
            "process": image,
            "dest_ip": dest_ip,
            "samples": len(stamps),
            "mean_gap_seconds": round(mean, 1),
            "cv": round(cv, 3),
            "from": _iso(stamps[0]),
            "to": _iso(stamps[-1]),
            "detail": (f"{image} called {dest_ip} {len(stamps)} times with "
                       f"near-constant {mean:.0f}s intervals (cv={cv:.2f}) — "
                       "beaconing"),
        })

    # --- identity burst: account creations / privileged group adds --------
    for (host_key, burst_kind), entries in identity_groups.items():
        threshold = (IDENTITY_BURST_CREATES
                     if burst_kind == "account_creation"
                     else IDENTITY_BURST_GROUPS)
        if len(entries) < threshold:
            continue
        peak = _max_window_count(entries, window_s)
        if peak["count"] < threshold:
            continue
        findings.append({
            "type": "swarm_identity_burst",
            "key": f"identity:{host_key}:{burst_kind}",
            "score": 8,
            "host": host_key or None,
            "burst": burst_kind,
            "count": peak["count"],
            "window_minutes": int(window_minutes),
            "from": _iso(peak["t0"]),
            "to": _iso(peak["t1"]),
            "detail": (f"{peak['count']} {burst_kind.replace('_', ' ')} "
                       f"events in {int(window_minutes)} min on "
                       f"{host_key or 'host'} — identity churn"),
        })

    findings.sort(key=lambda item: (-item["score"], item["type"], item["key"]))
    return findings[:MAX_FINDINGS]


def scan_store(events_path, max_rows: int = 5000,
               window_minutes: int = DEFAULT_WINDOW_MINUTES,
               short_window_minutes: int = SHORT_WINDOW_MINUTES,
               host: str | None = None) -> dict:
    """Scan the bounded tail of an events store for swarm behaviour."""
    from .query import _load_rows

    rows = _load_rows(events_path, max_rows=max(1, int(max_rows)))
    findings = scan_rows(rows, host=host, window_minutes=window_minutes,
                         short_window_minutes=short_window_minutes)
    counts: Counter = Counter(f["type"] for f in findings)
    return {
        "ok": True,
        "scanned_rows": len(rows),
        "findings": findings,
        "count": len(findings),
        "counts": dict(counts),
        "top_score": max((f["score"] for f in findings), default=0),
    }


# ---------------------------------------------------------------------------
# estate-level swarm intelligence (over the merged ledger only)
# ---------------------------------------------------------------------------

def _to_float(value, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _median(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    mid = len(ordered) // 2
    return (float(ordered[mid]) if len(ordered) % 2
            else (ordered[mid - 1] + ordered[mid]) / 2.0)


def _bucket_iso(bucket: str, bucket_minutes: int) -> str | None:
    try:
        seconds = int(bucket) * max(1, int(bucket_minutes)) * 60
    except (TypeError, ValueError):
        return None
    return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat().replace(
        "+00:00", "Z")


def host_burst_buckets(activity: dict) -> list[str]:
    """Buckets where one host's activity is a clear step above its own norm."""
    rows = activity.get("rows") if isinstance(activity, dict) else None
    if not isinstance(rows, dict) or not rows:
        return []
    values = []
    for value in rows.values():
        try:
            values.append(int(value or 0))
        except (TypeError, ValueError):
            continue
    if len(values) < 3:
        return []
    median = _median([float(v) for v in values])
    floor = max(ESTATE_HOST_BURST_FLOOR, median * ESTATE_HOST_BURST_RATIO)
    bursts = []
    for bucket, value in rows.items():
        try:
            count = int(value or 0)
        except (TypeError, ValueError):
            continue
        if count >= floor and count > median:
            bursts.append(str(bucket))
    return sorted(bursts)[:20]


def estate_findings(estate: dict) -> list[dict]:
    """Swarm findings over the merged estate ledger. Pure, no I/O."""
    found: list[dict] = []
    activity = estate.get("activity") if isinstance(estate.get("activity"), dict) else {}
    bucket_minutes = int(activity.get("bucket_minutes") or ACTIVITY_BUCKET_MINUTES)
    rows_by_bucket = activity.get("rows") if isinstance(activity.get("rows"), dict) else {}

    clean_rows: dict[str, int] = {}
    for bucket, value in rows_by_bucket.items():
        try:
            clean_rows[str(bucket)] = int(value or 0)
        except (TypeError, ValueError):
            continue
    if len(clean_rows) >= 2:
        values = list(clean_rows.values())
        median = _median([float(v) for v in values])
        top_bucket = max(clean_rows, key=lambda key: clean_rows[key])
        top_rows = clean_rows[top_bucket]
        floor = max(ESTATE_BURST_FLOOR, median * ESTATE_BURST_RATIO)
        if top_rows >= floor and top_rows > median:
            hosts_map = activity.get("hosts") if isinstance(
                activity.get("hosts"), dict) else {}
            top_map = activity.get("top") if isinstance(
                activity.get("top"), dict) else {}
            try:
                host_count = int(hosts_map.get(top_bucket) or 0)
            except (TypeError, ValueError):
                host_count = 0
            score = 9 if top_rows >= max(ESTATE_BURST_FLOOR * 5,
                                         median * ESTATE_BURST_RATIO * 3) else 8
            top_hosts = top_map.get(top_bucket) if isinstance(
                top_map.get(top_bucket), list) else []
            found.append({
                "type": "estate_swarm_burst",
                "key": f"bucket:{top_bucket}",
                "score": score,
                "bucket": top_bucket,
                "bucket_start": _bucket_iso(top_bucket, bucket_minutes),
                "rows": top_rows,
                "median": round(median, 1),
                "hosts": host_count,
                "top_hosts": top_hosts[:5],
                "detail": (f"estate activity in one {bucket_minutes}-min "
                           f"bucket was {top_rows} rows vs median "
                           f"{median:.0f} across {host_count} host(s) — "
                           "swarm-speed burst"),
            })

    # Several hosts bursting in the same bucket is the estate-shaped swarm.
    bursts = activity.get("bursts") if isinstance(activity.get("bursts"), dict) else {}
    by_bucket: dict[str, list[str]] = defaultdict(list)
    for host, buckets in bursts.items():
        if not isinstance(buckets, list):
            continue
        for bucket in buckets[:20]:
            by_bucket[str(bucket)].append(str(host))
    for bucket, hosts in sorted(by_bucket.items()):
        if len(hosts) < 2:
            continue
        found.append({
            "type": "estate_swarm_breadth",
            "key": f"bucket:{bucket}",
            "score": 8,
            "bucket": bucket,
            "bucket_start": _bucket_iso(bucket, bucket_minutes),
            "hosts": sorted(hosts)[:20],
            "host_count": len(hosts),
            "detail": (f"{len(hosts)} hosts each showed a burst in the same "
                       f"{bucket_minutes}-min bucket"
                       + (f" ({_bucket_iso(bucket, bucket_minutes)})"
                          if _bucket_iso(bucket, bucket_minutes) else "")
                       + " — swarm landing across the estate"),
        })

    failures = estate.get("failures") if isinstance(estate.get("failures"), dict) else {}
    by_source = failures.get("by_source") if isinstance(
        failures.get("by_source"), dict) else {}
    for source, info in by_source.items():
        if not isinstance(info, dict):
            continue
        users = [str(u) for u in (info.get("users") or []) if u]
        hosts = [str(h) for h in (info.get("hosts") or []) if h]
        try:
            count = int(info.get("count") or 0)
        except (TypeError, ValueError):
            count = 0
        if len(users) >= ESTATE_SPRAY_MIN_USERS or \
                len(hosts) >= ESTATE_SPRAY_MIN_HOSTS:
            found.append({
                "type": "estate_spray_swarm",
                "key": f"source:{source}",
                "score": 9,
                "source": str(source),
                "count": count,
                "users": users[:10],
                "hosts": hosts[:10],
                "host_count": len(hosts),
                "detail": (f"source {source} failed logons against "
                           f"{len(users)} account(s) on {len(hosts)} host(s) "
                           f"({count} failures) — distributed spray"),
            })

    by_user = failures.get("by_user") if isinstance(failures.get("by_user"), dict) else {}
    for user, hosts in by_user.items():
        if not isinstance(hosts, dict):
            continue
        host_names = sorted(str(h) for h in hosts)
        total = 0
        for value in hosts.values():
            try:
                total += int(value or 0)
            except (TypeError, ValueError):
                continue
        if len(host_names) >= ESTATE_SPRAY_MIN_HOSTS:
            found.append({
                "type": "estate_spray_slow",
                "key": f"user:{user}",
                "score": 8,
                "user": str(user),
                "hosts": host_names[:10],
                "host_count": len(host_names),
                "failures": total,
                "detail": (f"account '{user}' failed logons on "
                           f"{len(host_names)} hosts ({total} failures) — "
                           "low-and-slow credential probing"),
            })

    # Slow distributed spray: decayed failure memory (half-life 6h, 24h
    # lookback) catches a spray that never fills a single 60-minute window.
    decay = estate.get("failure_decay") if isinstance(
        estate.get("failure_decay"), dict) else {}
    decay_sources = decay.get("sources") if isinstance(
        decay.get("sources"), dict) else {}
    for source, info in decay_sources.items():
        if not isinstance(info, dict):
            continue
        users_map = info.get("users") if isinstance(
            info.get("users"), dict) else {}
        active_users = [user for user, weight in users_map.items()
                        if _to_float(weight) >= ESTATE_DECAY_USER_MIN_WEIGHT]
        hosts = [str(h) for h in (info.get("hosts") or []) if h]
        weight = _to_float(info.get("weight"))
        if len(active_users) >= ESTATE_SPRAY_MIN_USERS or \
                len(hosts) >= ESTATE_SPRAY_MIN_HOSTS:
            found.append({
                "type": "estate_spray_swarm_slow",
                "key": f"source:{source}",
                "score": 8,
                "source": str(source),
                "weight": round(weight, 2),
                "users": sorted(active_users)[:10],
                "hosts": hosts[:10],
                "host_count": len(hosts),
                "half_life_hours": decay.get("half_life_hours"),
                "detail": (f"source {source} carries {weight:.1f} decayed "
                           f"failure weight across {len(active_users)} "
                           f"account(s) on {len(hosts)} host(s) "
                           f"(half-life {decay.get('half_life_hours')}h) — "
                           "slow distributed spray"),
            })

    # Spray success: failures from a source followed by a success from that
    # same source inside the window.
    successes = estate.get("successes") if isinstance(
        estate.get("successes"), dict) else {}
    success_sources = successes.get("by_source") if isinstance(
        successes.get("by_source"), dict) else {}
    for source, info in success_sources.items():
        if not isinstance(info, dict):
            continue
        try:
            ok_count = int(info.get("count") or 0)
        except (TypeError, ValueError):
            ok_count = 0
        if ok_count <= 0:
            continue
        fail_info = by_source.get(source) if isinstance(by_source, dict) else None
        try:
            fail_count = int((fail_info or {}).get("count") or 0) \
                if isinstance(fail_info, dict) else 0
        except (TypeError, ValueError):
            fail_count = 0
        decay_info = decay_sources.get(source) if isinstance(
            decay_sources, dict) else None
        decay_weight = _to_float((decay_info or {}).get("weight")) \
            if isinstance(decay_info, dict) else 0.0
        # The success must not predate the failures (a failed logon burst
        # after a clean success is not "failed ... then succeeded").
        fail_first = None
        if isinstance(fail_info, dict) and fail_info.get("first"):
            fail_first = _row_time({"ts": fail_info.get("first")})
        success_last = _row_time({"ts": info.get("last")})
        if fail_first is not None and success_last is not None and \
                success_last < fail_first:
            continue
        if fail_count >= ESTATE_SPRAY_SUCCESS_MIN_FAILS or \
                decay_weight >= ESTATE_SPRAY_SUCCESS_MIN_WEIGHT:
            found.append({
                "type": "estate_spray_success",
                "key": f"source:{source}",
                "score": 9,
                "source": str(source),
                "failures": fail_count,
                "failure_weight": round(decay_weight, 2),
                "successes": ok_count,
                "users": [str(u) for u in (info.get("users") or [])][:5],
                "hosts": [str(h) for h in (info.get("hosts") or [])][:5],
                "detail": (f"source {source} failed logons ({fail_count} in "
                           f"window, {decay_weight:.1f} decayed weight) and "
                           f"then succeeded {ok_count} time(s) — spray success"),
            })

    edge = estate.get("edge") if isinstance(estate.get("edge"), dict) else {}
    edge_sources = edge.get("sources") if isinstance(edge.get("sources"), dict) else {}
    for source, info in edge_sources.items():
        if not isinstance(info, dict):
            continue
        hosts = [str(h) for h in (info.get("hosts") or []) if h]
        try:
            count = int(info.get("count") or 0)
        except (TypeError, ValueError):
            count = 0
        if len(hosts) >= EDGE_FANOUT_MIN_HOSTS and count >= EDGE_FANOUT_MIN_EVENTS:
            found.append({
                "type": "estate_edge_fanout",
                "key": f"source:{source}",
                "score": 8,
                "source": str(source),
                "count": count,
                "hosts": hosts[:10],
                "host_count": len(hosts),
                "detail": (f"edge source {source} produced {count} error "
                           f"responses across {len(hosts)} edge host(s) — "
                           "distributed probing"),
            })

    found.sort(key=lambda item: (-item["score"], item["type"], item["key"]))
    return found


# ---------------------------------------------------------------------------
# indicators for containment propagation
# ---------------------------------------------------------------------------

INDICATOR_ACTIONS = {
    "sources": ["block_ip"],
    "hashes": ["quarantine_file"],
    "users": ["disable_user"],
    "hosts": ["isolate_host"],
}


def indicators(findings: list[dict]) -> dict:
    """Extract compact, containment-ready indicators from findings.

    This is the artefact an estate sync writes next to findings.json so a
    desk (or another host's control loop) can act on the swarm's shared
    infrastructure — source addresses, hashes, accounts, hosts — without any
    events leaving the estate.
    """
    buckets: dict[str, dict[str, dict]] = {
        "sources": {}, "hashes": {}, "users": {}, "hosts": {}}

    def add(kind: str, value, finding: dict, hosts=None):
        text = str(value or "").strip()
        if not text:
            return
        table = buckets[kind]
        entry = table.get(text)
        if entry is None:
            entry = {
                "value": text,
                "reason": finding.get("type"),
                "score": int(finding.get("score") or 0),
                "hosts": [],
            }
            table[text] = entry
        entry["score"] = max(entry["score"], int(finding.get("score") or 0))
        for host in (hosts or []):
            host = str(host or "").strip()
            if host and host not in entry["hosts"] and len(entry["hosts"]) < 20:
                entry["hosts"].append(host)
        if finding.get("detail") and not entry.get("detail"):
            entry["detail"] = str(finding.get("detail"))[:200]

    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        try:
            score = int(finding.get("score") or 0)
        except (TypeError, ValueError):
            continue
        if score < 7:
            continue
        ftype = str(finding.get("type") or "")
        hosts = finding.get("hosts") if isinstance(finding.get("hosts"), list) else []
        if ftype in ("estate_source_fanout", "estate_spray_swarm",
                     "estate_edge_fanout") or ftype.startswith("edge_"):
            add("sources", finding.get("source") or finding.get("src_ip"),
                finding, hosts)
        if ftype in ("canary_http_tripped", "canary_dns_tripped"):
            add("sources", finding.get("dest_ip"), finding)
        if ftype == "estate_hash_fanout":
            add("hashes", finding.get("hash"), finding, hosts)
        if ftype == "estate_user_fanout" and finding.get("linked"):
            add("users", finding.get("user"), finding, hosts)
        if ftype == "estate_spray_slow":
            add("users", finding.get("user"), finding, hosts)
        if ftype in ("canary_tripped", "canary_account_tripped") and \
                finding.get("host"):
            add("hosts", finding.get("host"), finding)
        if ftype.startswith("chain_injection") and finding.get("host"):
            add("hosts", finding.get("host"), finding)

    out = {}
    for kind, table in buckets.items():
        ordered = sorted(table.values(),
                         key=lambda item: (-item["score"], item["value"]))
        out[kind] = ordered[:MAX_INDICATORS]
    out["suggested_actions"] = dict(INDICATOR_ACTIONS)
    out["count"] = sum(len(out[kind]) for kind in buckets)
    return out


def summary(rows: list[dict] | None = None, findings: list[dict] | None = None) -> dict:
    counts = Counter((f.get("type") or "?") for f in (findings or []))
    return {"count": len(findings or []), "by_type": dict(counts),
            "top_score": max((f.get("score") or 0 for f in (findings or [])),
                             default=0)}


# ---------------------------------------------------------------------------
# signed indicator bundles
# ---------------------------------------------------------------------------

def _indicator_bytes(doc: dict) -> bytes:
    body = {key: value for key, value in doc.items() if key != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sign_indicators(doc: dict, private_key_path) -> dict:
    """Return a copy of the indicators document signed with Ed25519."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )

    key = serialization.load_pem_private_key(
        Path(private_key_path).read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("indicator signing key must be Ed25519")
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key_id = hashlib.sha256(public).hexdigest()[:16]
    body = {k: v for k, v in doc.items() if k != "signature"}
    signature = key.sign(_indicator_bytes(body))
    signed = dict(body)
    signed["signature"] = {
        "alg": "ed25519",
        "key_id": key_id,
        "sig": base64.b64encode(signature).decode("ascii"),
    }
    return signed


def verify_indicators(doc: dict, public_key_path) -> dict:
    """Verify an indicators bundle's Ed25519 signature against a public key."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PublicKey,
    )

    if not isinstance(doc, dict):
        return {"ok": False, "error": "indicators must be an object"}
    signature = doc.get("signature")
    if not isinstance(signature, dict) or not signature.get("sig"):
        return {"ok": False, "error": "indicators carry no signature"}
    if signature.get("alg") != "ed25519":
        return {"ok": False, "error": "unsupported signature algorithm"}
    try:
        public = serialization.load_pem_public_key(
            Path(public_key_path).read_bytes())
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"cannot read public key: {exc}"}
    if not isinstance(public, Ed25519PublicKey):
        return {"ok": False, "error": "verification key must be Ed25519"}
    raw = public.public_bytes(serialization.Encoding.Raw,
                              serialization.PublicFormat.Raw)
    key_id = hashlib.sha256(raw).hexdigest()[:16]
    if signature.get("key_id") and signature["key_id"] != key_id:
        return {"ok": False, "error": "key id mismatch", "key_id": key_id}
    try:
        raw_sig = base64.b64decode(str(signature["sig"]))
        public.verify(raw_sig, _indicator_bytes(doc))
    except Exception:  # noqa: BLE001 - any verification failure is invalid
        return {"ok": False, "error": "signature does not verify",
                "key_id": key_id}
    return {"ok": True, "key_id": key_id}
