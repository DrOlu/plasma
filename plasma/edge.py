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

import hashlib
import ipaddress
import json
import math
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import sketch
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
SINGLE_MIN_SOURCES = 25
SINGLE_MAX_PER_SOURCE = 2
SUBNET_MIN_SOURCES = 10
ARMY_MIN_SOURCES = 6
ARMY_SEQ_LEN = 3

FOLLOW_STATE_FILE = "edge-follow-state.json"
FOLLOW_MAX_ROWS = 10000
FOLLOW_MAX_BYTES = 8 << 20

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
    from .timeparse import parse_iso_datetime
    stamp = parse_iso_datetime(value)
    if stamp is not None:
        return _iso(stamp)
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


def _clean_forwarded_token(part) -> str:
    """One X-Forwarded-For / RFC 7239 Forwarded entry -> bare address text."""
    token = str(part or "").strip()
    if not token:
        return ""
    if ";" in token:
        token = token.split(";", 1)[0].strip()
    if "=" in token:
        key, _, value = token.partition("=")
        if key.strip().lower() != "for":
            return ""
        token = value.strip()
    token = token.strip().strip('"').strip("'")
    if token.startswith("["):
        end = token.find("]")
        token = token[1:end] if end > 0 else token
    # bare IPv4 with a port ("203.0.113.5:4711"): one colon + a dot
    if token.count(":") == 1 and "." in token:
        token = token.split(":", 1)[0]
    return token.strip()


def _ip_address(value):
    text = str(value or "").strip()
    if not text:
        return None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if address.version == 6 and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _canonical_ip(value) -> str:
    text = str(value or "").strip()
    address = _ip_address(text)
    return str(address) if address is not None else text


def _xff_list(raw) -> list[str]:
    if isinstance(raw, str):
        parts = raw.split(",")
    elif isinstance(raw, (list, tuple)):
        parts = list(raw)
    else:
        return []
    values: list[str] = []
    for part in parts[:20]:
        token = _clean_forwarded_token(part)
        if not token or _ip_address(token) is None:
            continue
        if token not in values:
            values.append(token[:64])
    return values[:10]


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
    src = _canonical_ip(str(fields.get("src") or "").strip())[:64]
    user = str(fields.get("user") or "").strip()
    if user in ("-", ""):
        user = ""
    ua = str(fields.get("ua") or "")[:200]
    dest_host = str(fields.get("dest_host") or "")[:120]
    row = {
        "ts": ts,
        "host": str(host or fields.get("host") or "edge")[:80],
        "kind": "http",
        "source": "edge",
        "src_ip": src or None,
        "peer_ip": src or None,
        "method": method or None,
        "path": path,
        "status": status,
        "user": user or None,
        "user_agent": ua or None,
        "dest_host": dest_host or None,
        "description": f"{method or 'REQ'} {path} -> {status} from {src or '-'}",
        "score": 0.0,
    }
    xff = _xff_list(fields.get("xff"))
    if xff:
        row["xff"] = xff
    return row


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
    xff_raw = _first(data, "x_forwarded_for", "x-forwarded-for", "xff",
                     "forwarded_for", "forwarded")
    xff = _xff_list(xff_raw)
    fields = {
        "ts": ts, "src": src, "path": path, "request": request,
        "method": method, "status": status, "user": user, "ua": ua,
        "dest_host": dest_host, "xff": xff,
    }
    return _normalize(fields, host)


def _ip_in(value: str, networks) -> bool:
    address = _ip_address(value)
    if address is None:
        return False
    for network in networks or ():
        try:
            parsed = ipaddress.ip_network(network, strict=False)
        except ValueError:
            continue
        if address.version == parsed.version and address in parsed:
            return True
    return False


def trusted_proxies(root=None) -> list[str]:
    """Configured trusted proxy addresses/CIDRs (config edge.trusted_proxies)."""
    if root is None:
        return []
    path = Path(root) / "config.json"
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return []
    edge_cfg = data.get("edge") if isinstance(data, dict) else None
    values = edge_cfg.get("trusted_proxies") if isinstance(edge_cfg, dict) else None
    out = []
    if isinstance(values, (list, tuple)):
        for value in values:
            text = str(value or "").strip()
            if not text:
                continue
            try:
                if "/" in text:
                    out.append(str(ipaddress.ip_network(text, strict=False)))
                else:
                    out.append(str(ipaddress.ip_address(text)))
            except ValueError:
                continue
    return out


def effective_source(row: dict, trusted=None) -> str:
    """The client address to attribute: XFF when the peer is a trusted proxy.

    Walk the X-Forwarded-For chain right-to-left: each trusted proxy
    appends the address it saw, so the right-most entry not in
    ``trusted_proxies`` is the first hop we can believe. Reading left-to-
    right lets a client-supplied header choose the value we attribute (and
    later block). Non-IP garbage is ignored.
    """
    peer = _canonical_ip(str(row.get("peer_ip") or row.get("src_ip") or "").strip())
    xff = row.get("xff") or []
    if xff and trusted and peer and _ip_in(peer, trusted):
        for candidate in reversed(list(xff)):
            address = _ip_address(_clean_forwarded_token(candidate))
            if address is None:
                continue
            if _ip_in(str(address), trusted):
                continue
            return str(address)
    return peer


def _apply_effective_source(row: dict, trusted) -> dict:
    if not trusted or not row.get("xff"):
        return row
    peer = str(row.get("peer_ip") or row.get("src_ip") or "").strip()
    resolved = effective_source(row, trusted)
    if resolved and resolved != peer:
        row["src_ip"] = resolved
        row["description"] = (f"{row.get('method') or 'REQ'} "
                              f"{row.get('path') or ''} -> "
                              f"{row.get('status') or 0} from {resolved}")
    return row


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
               max_lines: int = DEFAULT_MAX_LINES, fmt: str = "auto",
               trusted_proxy_list=None, root=None) -> dict:
    """Parse a bounded tail of an access log into the local event store."""
    from . import plugin_host

    trusted = list(trusted_proxy_list or []) or trusted_proxies(root)
    lines = _tail_lines(path, max_lines=max_lines)
    edge_host = host or Path(path).name or "edge"
    events = []
    skipped = 0
    for line in lines:
        row = parse_line(line, host=edge_host, fmt=fmt)
        if row is None:
            skipped += 1
            continue
        events.append(_apply_effective_source(row, trusted))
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
        peak = _peak_window(group, window_s, lambda item: item[2] or "/",
                            min_distinct=ENUM_MIN_PATHS,
                            min_count=ENUM_MIN_4XX)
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
        peak = _peak_window(group, window_s, lambda item: item[2] or "/",
                            min_count=LOGIN_MIN_FAILS)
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


    # --- distributed single-shot and /24-subnet armies -------------------
    if entries:
        newest = entries[-1][0]
        cutoff = newest.timestamp() - window_s
        per_src_err: Counter = Counter()
        per_src_paths: dict[str, Counter] = defaultdict(Counter)
        for stamp, row in entries:
            if stamp.timestamp() < cutoff:
                continue
            status = int(row.get("status") or 0)
            if 400 <= status <= 499:
                src = str(row.get("src_ip") or "").strip()
                if not src:
                    continue
                per_src_err[src] += 1
                per_src_paths[src][str(row.get("path") or "/")] += 1
        single = sorted(src for src, count in per_src_err.items()
                        if 1 <= count <= SINGLE_MAX_PER_SOURCE)
        if len(single) >= SINGLE_MIN_SOURCES:
            targets: Counter = Counter()
            for src in single:
                targets.update(per_src_paths[src])
            target_path, target_hits = targets.most_common(1)[0]
            findings.append({
                "type": "edge_swarm_single_shot",
                "key": "single-shot",
                "score": 8,
                "sources": len(single),
                "errors": sum(per_src_err[src] for src in single),
                "target_path": target_path,
                "target_hits": target_hits,
                "sample_sources": single[:10],
                "window_minutes": int(window_minutes),
                "detail": (f"{len(single)} distinct sources each made "
                           f"{SINGLE_MAX_PER_SOURCE} or fewer 4xx requests in "
                           f"{int(window_minutes)} min (top target "
                           f"{target_path}) — distributed single-shot army"),
            })
        nets: dict[str, set] = defaultdict(set)
        net_errors: Counter = Counter()
        for src, count in per_src_err.items():
            net = _net24(src)
            if net:
                nets[net].add(src)
                net_errors[net] += count
        subnet_found = 0
        for net, sources in sorted(nets.items(),
                                   key=lambda item: (-len(item[1]), item[0])):
            if subnet_found >= 3:
                break
            if len(sources) < SUBNET_MIN_SOURCES:
                continue
            subnet_found += 1
            findings.append({
                "type": "edge_swarm_subnet",
                "key": f"subnet:{net}",
                "score": 8,
                "subnet": net,
                "sources": len(sources),
                "errors": net_errors[net],
                "sample_sources": sorted(sources)[:10],
                "window_minutes": int(window_minutes),
                "detail": (f"{len(sources)} distinct sources in {net} made "
                           f"{net_errors[net]} 4xx requests in "
                           f"{int(window_minutes)} min — subnet-sized army"),
            })

        # --- shared path-sequence signature across many sources ----------
        sequences: dict[str, list[str]] = defaultdict(list)
        sig_sources: dict[str, set] = defaultdict(set)
        seq_has_error: dict[str, bool] = defaultdict(bool)
        for stamp, row in entries:
            if stamp.timestamp() < cutoff:
                continue
            src = str(row.get("src_ip") or "").strip()
            if not src:
                continue
            seq = sequences[src]
            if len(seq) >= ARMY_SEQ_LEN:
                continue
            if _is_error(int(row.get("status") or 0)):
                seq_has_error[src] = True
            seq.append(_norm_path(str(row.get("path") or "/")))
            if len(seq) == ARMY_SEQ_LEN and seq_has_error[src]:
                # benign 200 health checks share sequences too; a probing
                # tooling signature needs at least one error response.
                sig_sources["|".join(seq)].add(src)
        army = [(sig, sorted(srcs)) for sig, srcs in sig_sources.items()
                if len(srcs) >= ARMY_MIN_SOURCES]
        army.sort(key=lambda item: (-len(item[1]), item[0]))
        for sig, srcs in army[:5]:
            findings.append({
                "type": "edge_army_signature",
                "key": f"signature:{hashlib.sha1(sig.encode(), usedforsecurity=False).hexdigest()[:12]}",
                "score": 8,
                "signature": hashlib.sha1(sig.encode(), usedforsecurity=False).hexdigest()[:12],
                "paths": sig.split("|")[:ARMY_SEQ_LEN],
                "sources": len(srcs),
                "sample_sources": srcs[:10],
                "window_minutes": int(window_minutes),
                "detail": (f"{len(srcs)} distinct sources followed the same "
                           f"path sequence ({sig}) in "
                           f"{int(window_minutes)} min — tooling signature"),
            })
    findings.sort(key=lambda item: (-item["score"], item["type"], item["key"]))
    findings.extend(shape_findings(rows, window_minutes=window_minutes))
    return findings[:50]



def _shape_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((count / total) * math.log2(count / total)
                for count in counts.values())


def _path_shape(path: str) -> dict:
    """Normalise one request path into a template plus shape features."""
    raw = str(path or "")
    base, _, query = raw.partition("?")
    segments = []
    for part in base.split("/"):
        if not part:
            continue
        token = part.lower()
        if re.fullmatch(r"\d+", token):
            token = "<n>"
        elif re.fullmatch(r"[0-9a-f]{8,}", token):
            token = "<hex>"
        elif re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                token):
            token = "<uuid>"
        elif len(token) > 48:
            token = token[:24] + "…" + token[-12:]
        segments.append(token)
    params = 0
    if query:
        params = sum(1 for part in query.split("&") if part)
    template = "/" + "/".join(segments[:8])
    entropy = _shape_entropy(base)
    return {
        "template": template[:160],
        "entropy": round(entropy, 2),
        "length": len(base),
        "depth": len(segments),
        "params": params,
    }


def _shape_is_novel(shape: dict) -> bool:
    """A cautious flag for requests that do not resemble normal URL shapes."""
    votes = [
        shape["entropy"] >= 4.1,
        shape["length"] >= 140,
        shape["depth"] >= 7,
        shape["params"] >= 6,
    ]
    return sum(votes) >= 2 or (shape["entropy"] >= 4.6 and
                               shape["length"] >= 80)


def shape_findings(rows: list[dict],
                   window_minutes: int = DEFAULT_WINDOW_MINUTES) -> list[dict]:
    """Detect unknown exploit-shaped requests by URL shape, not signature.

    A template seen once across the whole window is considered novel.  A
    source must produce several distinct novel, high-entropy shapes, with a
    strong error ratio, before a finding is emitted.  This is deliberately
    stricter than a single weird URL so normal crawlers and typos stay quiet.
    """
    from .swarm import _peak_window

    entries = _http_entries(rows)
    if not entries:
        return []
    window_s = max(1, int(window_minutes)) * 60
    template_counts: Counter = Counter()
    shaped = []
    for stamp, row in entries:
        shape = _path_shape(str(row.get("path") or ""))
        template_counts[shape["template"]] += 1
        shaped.append((stamp, row, shape))
    suspicious_by_src: dict[str, list] = {}
    for stamp, row, shape in shaped:
        src = str(row.get("src_ip") or "").strip()
        if not src:
            continue
        status = int(row.get("status") or 0)
        novel = template_counts.get(shape["template"], 0) <= 1
        errors = 400 <= status <= 499 or 500 <= status <= 599
        if novel and _shape_is_novel(shape) and (errors or 200 <= status < 300):
            suspicious_by_src.setdefault(src, []).append((stamp, row, shape))
    findings = []
    for src, items in suspicious_by_src.items():
        if len(items) < 5:
            continue
        peak_items = [(item[0], item[1], item[2]["template"])
                      for item in items]
        peak = _peak_window(peak_items, window_s,
                            lambda item: item[2],
                            min_distinct=4, min_count=5)
        if peak.distinct < 4 or peak.count < 5:
            continue
        errors = sum(1 for _s, row, _shape in items
                     if 400 <= int(row.get("status") or 0) <= 599)
        error_ratio = errors / max(1, len(items))
        if error_ratio < 0.6:
            continue
        high_shape = sum(1 for _s, _row, shape in items
                         if shape["entropy"] >= 4.5 or shape["length"] >= 160)
        if high_shape < 2:
            continue
        features = sorted({
            feature for _s, _row, shape in items for feature in (
                "high_entropy" if shape["entropy"] >= 4.1 else "",
                "long_path" if shape["length"] >= 140 else "",
                "deep_path" if shape["depth"] >= 7 else "",
                "many_params" if shape["params"] >= 6 else "",
            ) if feature
        })
        row = peak.peak_row or {}
        findings.append({
            "type": "edge_shape_anomaly",
            "key": f"shape:{src}",
            "score": 8 if peak.count >= 10 else 7,
            "src_ip": src,
            "source": src,
            "requests": peak.count,
            "distinct_shapes": peak.distinct,
            "features": features,
            "paths": [item[2] for item in peak_items[:3]],
            "window_minutes": int(window_minutes),
            "from": _iso(peak.t0),
            "to": _iso(peak.t1),
            "user_agent": row.get("user_agent"),
            "detail": (f"{src} sent {peak.count} requests across "
                       f"{peak.distinct} novel URL shapes ({', '.join(features)}) "
                       "— possible unknown exploit or parser attack"),
        })
    return findings


def _norm_path(value: str) -> str:
    """A path shape for army signatures: no query, no ids/numbers."""
    path = str(value or "/").split("?", 1)[0].strip().lower()
    path = re.sub(r"\d+", "#", path)
    return path[:120] or "/"


def _net24(value: str):
    address = _ip_address(value)
    if address is None or address.version != 4:
        return None
    return str(ipaddress.ip_network(f"{address}/24", strict=False))


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _head_token(path: Path, limit: int = 512) -> str:
    limit = max(0, min(int(limit), 512))
    if not limit:
        return ""
    try:
        with path.open("rb") as handle:
            return hashlib.sha1(handle.read(limit), usedforsecurity=False).hexdigest()
    except OSError:
        return ""


_ROW_FIELDS = ("ts", "host", "kind", "source", "src_ip", "peer_ip", "method",
               "path", "status", "user", "user_agent", "dest_host",
               "description")


def _compact_row(row: dict) -> dict:
    out = {key: row[key] for key in _ROW_FIELDS if key in row}
    if row.get("xff"):
        out["xff"] = list(row["xff"])[:10]
    return out


def follow_state_path(root) -> Path:
    return Path(root) / FOLLOW_STATE_FILE


def _load_follow_state(root) -> dict:
    path = follow_state_path(root)
    if not path.exists():
        return {"schema": 1, "logs": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return {"schema": 1, "logs": {}}
    if not isinstance(data, dict) or not isinstance(data.get("logs"), dict):
        return {"schema": 1, "logs": {}}
    return data


def _save_follow_state(root, data: dict) -> None:
    path = follow_state_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{time.time_ns()}.tmp")
    tmp.write_text(json.dumps(data, separators=(",", ":"), sort_keys=True)
                   + "\n", encoding="utf-8")
    tmp.replace(path)


def follow_step(root, log_path, host: str | None = None, fmt: str = "auto",
                window_minutes: int = DEFAULT_WINDOW_MINUTES,
                trusted_proxy_list=None) -> dict:
    """Process only new bytes appended to an access log, keep a bounded
    window in state and run the edge detectors over it."""
    root = Path(root)
    log = Path(log_path)
    if not log.exists():
        return {"ok": False, "error": f"log not found: {log_path}"}
    try:
        size = log.stat().st_size
    except OSError as exc:
        return {"ok": False, "error": str(exc)[:200]}
    state = _load_follow_state(root)
    key = str(log.resolve())
    previous = state["logs"].get(key) or {}
    trusted = list(trusted_proxy_list or []) or trusted_proxies(root)
    prior_rows: list[dict] = []
    full_window = FOLLOW_MAX_BYTES
    if previous:
        offset = int(previous.get("offset") or 0)
        saved_head = str(previous.get("head") or "")
        head = _head_token(log, min(offset, 512))
        rotated = size < offset or (saved_head and saved_head != head)
        if rotated:
            start = max(0, size - full_window)
        else:
            start = offset
            prior_rows = [r for r in (previous.get("rows") or [])
                          if isinstance(r, dict)]
    else:
        start = max(0, size - full_window)
    if size - start > full_window:
        start = size - full_window
    blob = b""
    if size > start:
        try:
            with log.open("rb") as handle:
                handle.seek(start)
                blob = handle.read(FOLLOW_MAX_BYTES)
        except OSError as exc:
            return {"ok": False, "error": str(exc)[:200]}
    cut = blob.rfind(b"\n")
    new_lines = new_rows = 0
    consumed = start
    fresh: list[dict] = []
    if cut >= 0:
        consumed = start + cut + 1
        text = blob[:cut + 1].decode("utf-8", "replace")
        edge_host = host or log.name or "edge"
        for line in text.splitlines():
            new_lines += 1
            row = parse_line(line, host=edge_host, fmt=fmt)
            if row is None:
                continue
            fresh.append(_apply_effective_source(row, trusted))
            new_rows += 1
    rows = prior_rows + fresh
    parsed = []
    for row in rows:
        stamp = _row_time(row)
        if stamp is not None:
            parsed.append((stamp, row))
    if not parsed:
        kept: list[dict] = []
    else:
        newest = max(item[0] for item in parsed)
        keep_seconds = max(int(window_minutes) * 60, 600) + 300
        cutoff = newest.timestamp() - keep_seconds
        ordered = sorted(parsed, key=lambda item: item[0])
        kept = [_compact_row(row) for stamp, row in ordered
                if stamp.timestamp() >= cutoff]
        kept = kept[-FOLLOW_MAX_ROWS:]
    hll = sketch.HLL()
    for row in kept:
        hll.add(row.get("src_ip"))
    findings = probe_findings(kept, window_minutes=window_minutes)
    state["logs"][key] = {
        "offset": consumed,
        "head": _head_token(log, min(consumed, 512)),
        "rows": kept,
        "hll": hll.to_dict(),
        "updated_at": _now_iso(),
    }
    if len(state["logs"]) > 20:
        # Evict by updated_at (the just-followed log is newest), not by
        # insertion order: otherwise the active log's fresh state could be
        # dropped and every run would reseed from the 8 MB tail.
        ordered_logs = sorted(
            state["logs"].items(),
            key=lambda item: str((item[1] or {}).get("updated_at") or ""))
        state["logs"] = dict(ordered_logs[-20:])
    _save_follow_state(root, state)
    counts = Counter(f["type"] for f in findings)
    return {
        "ok": True,
        "log": str(log),
        "new_lines": new_lines,
        "new_rows": new_rows,
        "window_rows": len(kept),
        "distinct_sources_estimate": hll.estimate(),
        "findings": findings,
        "count": len(findings),
        "counts": dict(counts),
        "top_score": max((f["score"] for f in findings), default=0),
    }


def follow(root, log_path, host: str | None = None, fmt: str = "auto",
           window_minutes: int = DEFAULT_WINDOW_MINUTES,
           trusted_proxy_list=None, loop: bool = False, interval: int = 60,
           ingest: bool = True) -> dict:
    """Stream-follow an access log; optionally loop and feed the inbox."""

    def one_cycle():
        result = follow_step(root, log_path, host=host, fmt=fmt,
                             window_minutes=window_minutes,
                             trusted_proxy_list=trusted_proxy_list)
        if ingest and result.get("ok") and result.get("findings"):
            try:
                from . import inbox as inbox_mod
                inbox_mod.ingest(root, result["findings"], source="edge-follow")
            except OSError:
                pass
        return result

    if not loop:
        return one_cycle()
    while True:
        result = one_cycle()
        print(json.dumps(result, separators=(",", ":"), default=str),
              flush=True)
        time.sleep(max(5, int(interval)))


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
