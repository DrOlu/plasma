"""Edge telemetry: reverse-proxy, WAF and IdP access logs — kept local.

An EDR sees the host; autonomous pentest swarms (ARTEX, Strix and similar)
spend most of their effort *before* the host: enumeration, credential
stuffing, exploit payloads against internet-facing apps. The one place that
is visible is the edge access log. This module ingests those logs into the
same bounded local event store — no shipping, no lake — as ``kind="http"``
rows and detects the swarm-shaped probing patterns:

* ``edge_swarm_enum``      one source requesting many distinct paths, mostly 4xx
* ``edge_swarm_login``     one source failing login repeatedly / many accounts
* ``edge_exploit_probe``   injection / traversal / RCE payload shapes
* ``edge_swarm_distributed``  many sources probing together

Formats: nginx/apache combined (and common), plus JSON-lines records with the
usual field aliases (ts/time/@timestamp, src_ip/remote_addr/client_ip, path/uri/url,
status/status_code, user/username, user_agent/ua).
"""

from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .profile import _row_time

DEFAULT_WINDOW_MINUTES = 10
DEFAULT_MAX_LINES = 5000
MAX_PATH_CHARS = 300

ENUM_MIN_4XX = 30
ENUM_MIN_PATHS = 20
LOGIN_MIN_FAILS = 10
LOGIN_MIN_USERS = 5
EXPLOIT_MIN_HITS = 3
EXPLOIT_MIN_PATTERNS = 2
DIST_MIN_SOURCES = 12
DIST_MIN_PER_SOURCE = 2
DIST_MIN_ERRORS = 30

COMBINED_RE = re.compile(
    r'^(?P<src>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?')

LOGIN_PATH_RE = re.compile(
    r"(?i)(/login|/signin|/sign-in|/auth|/oauth|/token|/session|"
    r"/wp-login|/admin/login|/api/login|/api/auth|/account/login|/sso)")

EXPLOIT_PATTERNS = [
    ("traversal", re.compile(
        r"(?i)(\.\./|\.\.%2f|%2e%2e|/etc/passwd|win\.ini|boot\.ini)")),
    ("sqli", re.compile(
        r"(?i)(union(?:\s+all)?\s+select|\bor\s+1\s*=\s*1\b|"
        r"'\s*or\s*'1'\s*=\s*'1|sleep\(\d+\)|benchmark\(|"
        r"information_schema|xp_cmdshell)")),
    ("xss", re.compile(r"(?i)(<script|javascript:|onerror\s*=|onload\s*=)")),
    ("jndi", re.compile(r"(?i)(\$\{jndi:|%24%7bjndi)")),
    ("cmdi", re.compile(
        r"(?i)(;\s*(cat|id|whoami|wget|curl|bash|sh)\b|"
        r"\|\s*(whoami|id|uname|cat)\b|`(id|whoami)`|\$\(id\))")),
    ("sensitive", re.compile(
        r"(?i)(%00|/\.git/config|/\.svn/|/phpmyadmin|/wp-config\.php|"
        r"/actuator|/server-status|/cgi-bin/|/bin/(?:sh|bash)|cmd\.exe|"
        r"powershell)")),
]

_MONTHS = {name: index for index, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
     "Nov", "Dec"), start=1)}


def _iso(stamp: datetime) -> str:
    return stamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_log_time(text: str) -> str | None:
    """Parse apache/nginx ``10/Oct/2000:13:55:36 -0700`` into ISO UTC."""
    value = str(text or "").strip()
    if not value:
        return None
    if value.isdigit():
        number = int(value)
        if number > 10 ** 12:
            number = number / 1000.0
        try:
            return _iso(datetime.fromtimestamp(number, tz=timezone.utc))
        except (OverflowError, OSError, ValueError):
            return None
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return _iso(stamp)
    except ValueError:
        pass
    match = re.match(
        r"^(\d{1,2})/([A-Za-z]{3}|\d{1,2})/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*"
        r"([+-]\d{4})?$", value)
    if not match:
        return None
    day, mon, year, hour, minute, second, tz = match.groups()
    month = _MONTHS.get(mon.title())
    if not month and mon.isdigit() and 1 <= int(mon) <= 12:
        month = int(mon)
    if not month:
        return None
    offset = 0
    if tz:
        sign = 1 if tz[0] == "+" else -1
        offset = sign * (int(tz[1:3]) * 60 + int(tz[3:5]))
    try:
        local = datetime(int(year), month, int(day), int(hour), int(minute),
                         int(second), tzinfo=timezone.utc)
    except ValueError:
        return None
    return _iso(local - timedelta(minutes=offset))


def _first(data: dict, *keys):
    for key in keys:
        value = data.get(key)
        if value not in (None, ""):
            return value
    return None


def _split_request(request: str) -> tuple[str, str]:
    parts = str(request or "").strip().split()
    if len(parts) >= 2:
        return parts[0].upper()[:12], " ".join(parts[1:-1]) or parts[1]
    return "", str(request or "").strip()


def _normalize(fields: dict, host: str) -> dict | None:
    ts = _parse_log_time(fields.get("ts") or "")
    if not ts:
        return None
    method = str(fields.get("method") or "").upper()[:12]
    path = str(fields.get("path") or "")[:MAX_PATH_CHARS]
    if not path and fields.get("request"):
        method, path = _split_request(fields["request"])
        path = path[:MAX_PATH_CHARS]
    if not method and not path:
        return None
    try:
        status = int(fields.get("status")) if fields.get("status") not in (
            None, "") else 0
    except (TypeError, ValueError):
        status = 0
    src = str(fields.get("src") or "").strip()[:64]
    user = str(fields.get("user") or "").strip()
    if user in ("-", ""):
        user = ""
    ua = str(fields.get("ua") or "")[:200]
    dest_host = str(fields.get("dest_host") or "")[:120]
    return {
        "ts": ts,
        "host": str(host or fields.get("host") or "edge")[:80],
        "kind": "http",
        "source": "edge",
        "src_ip": src or None,
        "method": method or None,
        "path": path,
        "status": status,
        "user": user or None,
        "user_agent": ua or None,
        "dest_host": dest_host or None,
        "description": f"{method or 'REQ'} {path} -> {status} from {src or '-'}",
        "score": 0.0,
    }


def _json_row(data: dict, host: str) -> dict | None:
    ts = _first(data, "ts", "time", "timestamp", "@timestamp", "datetime",
                "date", "eventTime")
    src = _first(data, "src_ip", "client_ip", "remote_addr", "remote", "ip",
                 "source_ip", "client", "remote_ip", "src")
    if isinstance(src, str) and "," in src:
        src = src.split(",", 1)[0].strip()
    path = _first(data, "path", "uri", "url", "request_uri", "target",
                  "route")
    request = _first(data, "request", "raw_request")
    method = _first(data, "method", "http_method", "verb")
    status = _first(data, "status", "status_code", "code", "response_code")
    user = _first(data, "user", "username", "user_name", "account", "actor")
    ua = _first(data, "user_agent", "ua", "http_user_agent")
    dest_host = _first(data, "dest_host", "vhost", "site", "server_name",
                       "host_header")
    fields = {
        "ts": ts, "src": src, "path": path, "request": request,
        "method": method, "status": status, "user": user, "ua": ua,
        "dest_host": dest_host,
    }
    return _normalize(fields, host)


def parse_line(line: str, host: str = "edge", fmt: str = "auto") -> dict | None:
    """Parse one access-log line (combined or JSON) into a normalized row."""
    text = str(line or "").strip()
    if not text:
        return None
    fmt = str(fmt or "auto").lower()
    if fmt in ("auto", "json") and text.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            row = _json_row(data, host)
            if row is not None:
                return row
        if fmt == "json":
            return None
    if fmt in ("auto", "combined", "common", "apache", "nginx"):
        match = COMBINED_RE.match(text)
        if match:
            fields = {
                "ts": match.group("ts"),
                "src": match.group("src"),
                "user": match.group("user"),
                "request": match.group("request"),
                "status": match.group("status"),
                "ua": match.group("ua"),
            }
            return _normalize(fields, host)
    return None


def _tail_lines(path, max_lines: int = DEFAULT_MAX_LINES,
                max_bytes: int = 8 << 20) -> list[str]:
    """Read at most the last ``max_lines`` lines without loading the file."""
    path = Path(path)
    if not path.exists():
        return []
    try:
        size = path.stat().st_size
        start = max(0, size - max(1, int(max_bytes)))
        with path.open("rb") as fh:
            fh.seek(start)
            blob = fh.read()
        if start:
            cut = blob.find(b"\n")
            blob = blob[cut + 1:] if cut >= 0 else b""
        lines = blob.decode("utf-8", "replace").splitlines()
        return lines[-max(1, int(max_lines)):]
    except OSError:
        return []


def ingest_log(path, out_events, host: str | None = None,
               max_lines: int = DEFAULT_MAX_LINES, fmt: str = "auto") -> dict:
    """Parse a bounded tail of an access log into the local event store."""
    from . import plugin_host

    lines = _tail_lines(path, max_lines=max_lines)
    edge_host = host or Path(path).name or "edge"
    events = []
    skipped = 0
    for line in lines:
        row = parse_line(line, host=edge_host, fmt=fmt)
        if row is None:
            skipped += 1
            continue
        events.append(row)
    appended = plugin_host.append_events(out_events, events)
    return {
        "ok": True,
        "read": len(lines),
        "parsed": len(events),
        "skipped": skipped,
        "written": appended["written"],
        "duplicates": appended["duplicates"],
        "out": appended["out"],
        "host": edge_host,
    }


# ---------------------------------------------------------------------------
# probing detectors
# ---------------------------------------------------------------------------

def _http_entries(rows: list[dict]):
    entries = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        stamp = _row_time(row)
        if stamp is None:
            continue
        entries.append((stamp, row))
    entries.sort(key=lambda item: item[0])
    return entries


def _is_error(status: int) -> bool:
    return 400 <= int(status or 0) <= 499


def _is_auth_fail(status: int) -> bool:
    return int(status or 0) in (401, 403, 429)


def _exploit_tags(path: str) -> list[str]:
    tags = []
    for name, pattern in EXPLOIT_PATTERNS:
        if pattern.search(path or ""):
            tags.append(name)
    return tags


def probe_findings(rows: list[dict],
                   window_minutes: int = DEFAULT_WINDOW_MINUTES) -> list[dict]:
    """Detect swarm-shaped probing in normalized ``kind=http`` rows."""
    from .swarm import _peak_window

    entries = _http_entries(rows)
    window_s = max(1, int(window_minutes)) * 60
    findings: list[dict] = []

    enum_groups: dict[str, list] = {}
    login_groups: dict[str, list] = {}
    exploit_groups: dict[str, list] = {}
    per_source: dict[str, list] = {}

    for stamp, row in entries:
        src = str(row.get("src_ip") or "").strip()
        if not src:
            continue
        per_source.setdefault(src, []).append((stamp, row))
        status = int(row.get("status") or 0)
        path = str(row.get("path") or "")
        if _is_error(status):
            enum_groups.setdefault(src, []).append((stamp, row, path))
        if LOGIN_PATH_RE.search(path) and _is_auth_fail(status):
            login_groups.setdefault(src, []).append((stamp, row, path))
        tags = _exploit_tags(path)
        if tags:
            exploit_groups.setdefault(src, []).append((stamp, row, tuple(tags)))

    for src, group in enum_groups.items():
        if len(group) < ENUM_MIN_4XX:
            continue
        # Distinct paths in a window, using the full path as the value.
        peak = _peak_window(group, window_s, lambda item: item[2] or "/")
        if peak.distinct < ENUM_MIN_PATHS or peak.count < ENUM_MIN_4XX:
            continue
        row = peak.peak_row or {}
        findings.append({
            "type": "edge_swarm_enum",
            "key": f"enum:{src}",
            "score": 8,
            "src_ip": src,
            "source": src,
            "requests": peak.count,
            "distinct_paths": peak.distinct,
            "user_agent": row.get("user_agent"),
            "dest_host": row.get("dest_host"),
            "window_minutes": int(window_minutes),
            "from": _iso(peak.t0),
            "to": _iso(peak.t1),
            "paths": peak.values[:3],
            "detail": (f"{src} produced {peak.count} 4xx responses across "
                       f"{peak.distinct} distinct paths in "
                       f"{int(window_minutes)} min — directory/content "
                       "enumeration"),
        })

    for src, group in login_groups.items():
        if len(group) < LOGIN_MIN_FAILS:
            continue
        peak = _peak_window(group, window_s, lambda item: item[2] or "/")
        if peak.count < LOGIN_MIN_FAILS:
            continue
        users = Counter()
        agents = Counter()
        for _stamp, row, _path in group:
            if row.get("user"):
                users[str(row["user"])] += 1
            if row.get("user_agent"):
                agents[str(row["user_agent"])] += 1
        findings.append({
            "type": "edge_swarm_login",
            "key": f"login:{src}",
            "score": 9,
            "src_ip": src,
            "source": src,
            "failures": peak.count,
            "distinct_users": len(users),
            "users": [name for name, _ in users.most_common(5)],
            "paths": peak.values[:3],
            "user_agent": agents.most_common(1)[0][0] if agents else None,
            "window_minutes": int(window_minutes),
            "from": _iso(peak.t0),
            "to": _iso(peak.t1),
            "detail": (f"{src} failed {peak.count} login attempts against "
                       f"{max(1, len(users))} account(s) in "
                       f"{int(window_minutes)} min — credential stuffing / "
                       "brute force"),
        })

    for src, group in exploit_groups.items():
        if len(group) < EXPLOIT_MIN_HITS:
            continue
        peak = _peak_window(group, window_s, lambda item: "|".join(item[2]))
        pattern_counter: Counter = Counter()
        for _stamp, _row, tags in group:
            for tag in tags:
                pattern_counter[tag] += 1
        patterns = sorted(pattern_counter)
        if len(patterns) < EXPLOIT_MIN_PATTERNS and \
                len(group) < EXPLOIT_MIN_HITS * 2:
            continue
        row = peak.peak_row or {}
        findings.append({
            "type": "edge_exploit_probe",
            "key": f"exploit:{src}",
            "score": 8,
            "src_ip": src,
            "source": src,
            "hits": len(group),
            "patterns": patterns,
            "user_agent": row.get("user_agent"),
            "dest_host": row.get("dest_host"),
            "window_minutes": int(window_minutes),
            "from": _iso(peak.t0),
            "to": _iso(peak.t1),
            "examples": [str(item[1].get("path") or "")[:120]
                         for item in group[:3]],
            "detail": (f"{src} sent {len(group)} requests with exploit "
                       f"payload shapes ({', '.join(patterns[:5])}) — "
                       "automated exploitation attempt"),
        })

    # Distributed probing: many sources each producing repeated 4xx errors
    # inside the newest window of the log.
    if entries:
        newest = entries[-1][0]
        cutoff = newest.timestamp() - window_s
        by_src: Counter = Counter()
        total = 0
        for src, group in per_source.items():
            for stamp, row in group:
                if stamp.timestamp() < cutoff:
                    continue
                status = int(row.get("status") or 0)
                if 400 <= status <= 499:
                    by_src[src] += 1
                    total += 1
        noisy = [src for src, count in by_src.items()
                 if count >= DIST_MIN_PER_SOURCE]
        if len(noisy) >= DIST_MIN_SOURCES and total >= DIST_MIN_ERRORS:
            findings.append({
                "type": "edge_swarm_distributed",
                "key": "distributed",
                "score": 8,
                "sources": len(noisy),
                "errors": total,
                "top_sources": sorted(
                    noisy, key=lambda s: -by_src[s])[:10],
                "window_minutes": int(window_minutes),
                "detail": (f"{len(noisy)} distinct sources produced {total} "
                           f"4xx responses within {int(window_minutes)} min "
                           "— distributed swarm probing"),
            })

    findings.sort(key=lambda item: (-item["score"], item["type"], item["key"]))
    return findings[:50]


def scan_store(events_path, max_rows: int = 5000,
               window_minutes: int = DEFAULT_WINDOW_MINUTES) -> dict:
    """Scan the bounded tail of an events store for edge probe patterns."""
    from .query import _load_rows

    rows = _load_rows(events_path, max_rows=max(1, int(max_rows)))
    http_rows = [row for row in rows
                 if str(row.get("kind") or "").lower() in ("http", "edge")]
    findings = probe_findings(http_rows, window_minutes=window_minutes)
    counts = Counter(f["type"] for f in findings)
    return {
        "ok": True,
        "scanned_rows": len(rows),
        "http_rows": len(http_rows),
        "findings": findings,
        "count": len(findings),
        "counts": dict(counts),
        "top_score": max((f["score"] for f in findings), default=0),
    }
