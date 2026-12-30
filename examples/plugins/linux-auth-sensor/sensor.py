#!/usr/bin/env python3
"""Linux auth.log sensor: bounded sshd/sudo lines -> normalized NDJSON events.

Reads the log named by PLASMA_AUTH_LOG (default /var/log/auth.log), keeps
the last PLASMA_PLUGIN_MAX_EVENTS parseable events and prints them in
chronological order. sshd failures become 4625, successes 4624, sudo calls a
process event — the same shapes the Windows identity collector emits, so the
swarm/estate detectors read a Linux host the same way they read Windows.

No network access, no state written: the plugin host bounds and normalizes
everything downstream.
"""
from __future__ import annotations

import json
import os
import re
import socket
import sys
from datetime import datetime, timedelta, timezone

MONTHS = {name: index for index, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct",
     "Nov", "Dec"), start=1)}

TS_RE = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+\S+\s+(.*)$")
FAIL_RE = re.compile(
    r"sshd\[\d+\]: (?:Failed password for (?:invalid user )?|"
    r"Invalid user )(\S+) from (\S+)")
ACCEPT_RE = re.compile(r"sshd\[\d+\]: Accepted (\S+) for (\S+) from (\S+)")
SUDO_RE = re.compile(r"sudo(?:\[\d+\])?: (\S+) : .*?COMMAND=(.+)$")


def _iso(mon: str, day: str, hour: str, minute: str, second: str,
         now: datetime) -> str:
    month = MONTHS.get(mon, 1)
    try:
        stamp = datetime(now.year, month, int(day), int(hour), int(minute),
                         int(second), tzinfo=timezone.utc)
    except ValueError:
        return now.isoformat().replace("+00:00", "Z")
    # A December line read in January belongs to the previous year.
    if stamp > now + timedelta(days=1):
        stamp = stamp.replace(year=now.year - 1)
    return stamp.isoformat().replace("+00:00", "Z")


def parse_line(line: str, host: str, now: datetime) -> dict | None:
    match = TS_RE.match(line.strip())
    if not match:
        return None
    mon, day, hour, minute, second, rest = match.groups()
    ts = _iso(mon, day, hour, minute, second, now)
    failed = FAIL_RE.search(rest)
    if failed:
        user, source = failed.groups()
        return {"ts": ts, "host": host, "kind": "auth", "event_id": 4625,
                "user": user[:64], "dest_ip": source[:45],
                "description": f"sshd failed password for {user[:64]} "
                               f"from {source[:45]}", "score": 0.3}
    accepted = ACCEPT_RE.search(rest)
    if accepted:
        method, user, source = accepted.groups()
        return {"ts": ts, "host": host, "kind": "auth", "event_id": 4624,
                "user": user[:64], "dest_ip": source[:45],
                "description": f"sshd accepted {method[:32]} for "
                               f"{user[:64]} from {source[:45]} "
                               "logon type=3", "score": 0.1}
    sudo = SUDO_RE.search(rest)
    if sudo:
        user, command = sudo.groups()
        return {"ts": ts, "host": host, "kind": "process",
                "process": "sudo", "user": user[:64],
                "cmdline": command[:300], "score": 0.2,
                "description": f"sudo: {command[:160]}"}
    return None


def main() -> int:
    limit = max(1, int(os.environ.get("PLASMA_PLUGIN_MAX_EVENTS", "200")))
    path = os.environ.get("PLASMA_AUTH_LOG", "/var/log/auth.log")
    host = os.environ.get("PLASMA_AUTH_HOST") or socket.gethostname()
    now = datetime.now(timezone.utc)
    try:
        with open(path, "rb") as handle:
            handle.seek(0, 2)
            size = handle.tell()
            handle.seek(max(0, size - (4 << 20)))
            blob = handle.read().decode("utf-8", "replace")
    except OSError:
        return 0
    events = []
    for line in blob.splitlines():
        parsed = parse_line(line, host, now)
        if parsed is not None:
            events.append(parsed)
    for seq, event in enumerate(events[-limit:]):
        sys.stdout.write(json.dumps({
            "v": 1, "type": "event", "plugin": "linux-auth-sensor",
            "seq": seq, "event": event,
        }) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
