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

from collections import Counter, defaultdict
from datetime import datetime, timezone

from .anomaly import BENIGN_SERVICE_PARENTS, _is_self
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

# Identity rows that count as a failure across SMB/Kerberos/NTLM.
FAILURE_IDS = frozenset({4625, 4771, 4776})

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
    return _event_id(row) in FAILURE_IDS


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


def _peak_window(entries, window_seconds, value_fn):
    """Best (largest distinct-value, then largest row count) sliding window.

    ``entries`` is a list of (stamp, row, value) sorted by stamp. Only the
    peak window is reported per actor, so one long burst yields one finding
    instead of one per row.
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
        if candidate > best_cmp:
            best_cmp = candidate
            best.left, best.right = left, right
            best.distinct, best.count = candidate
            best.values = [key for key, _ in counts.most_common(5)]
            best.t0 = entries[left][0]
            best.t1 = stamp
            best.peak_row = row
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

    Five deterministic behaviours, each a bounded sliding window per actor:

    ``swarm_churn``      one image running many distinct command shapes
    ``swarm_fanout``     one image contacting many distinct destinations
    ``swarm_scan``       one image touching many distinct ports on many hosts
    ``swarm_branching``  one parent spawning many distinct child images
    ``swarm_spray_local`` many accounts failed in a short window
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

    for (host_key, image), entries in churn_groups.items():
        if len(entries) < CHURN_MIN_ROWS:
            continue
        peak = _peak_window(entries, window_s, lambda item: item[2])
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
        peak = _peak_window(entries, window_s, lambda item: item[2])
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
        best = (0, 0, 0, None, None, None)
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
            candidate = (len(ports), len(dests), right - left + 1)
            if candidate[:2] > best[:2]:
                best = (candidate[0], candidate[1], candidate[2],
                        entries[left][0], stamp, row)
        if best[0] >= SCAN_MIN_PORTS and best[1] >= SCAN_MIN_DESTS:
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
        peak = _peak_window(entries, short_s, lambda item: item[2])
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
        peak = _peak_window(entries, window_s, lambda item: item[2])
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
