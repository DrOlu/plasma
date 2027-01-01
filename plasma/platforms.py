"""Non-Windows endpoint ingestion: Linux auditd and macOS unified logs.

These parsers normalise bounded log excerpts into Plasma event rows so the
same detection logic can run on Linux/macOS hosts without a log lake.
Collection is delegated to the host's audit daemon or ``log show``; this
module is deterministic and offline-testable.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

from . import agentstate

KEY_VALUE = re.compile(r'(\w+)=("[^"]*"|\S+)')


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _row(**kw) -> dict:
    base = {"ts": _now(), "host": "linux", "kind": "process", "event_id": 1,
            "process": "", "parent": "", "user": "", "pid": None,
            "ppid": None, "cmdline": "", "image_path": "",
            "file_path": "", "dest_ip": "", "dest_port": None,
            "source": "linux-audit"}
    base.update(kw)
    return base


def parse_linux_audit(line: str, host: str = "linux") -> dict | None:
    text = str(line or "").strip()
    if not text:
        return None
    record = {}
    if text.startswith("{"):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            doc = None
        if isinstance(doc, dict):
            msg = str(doc.get("msg") or doc.get("message") or "")
            record = {**doc, **{k: v for k, v in KEY_VALUE.findall(msg)}}
        else:
            return None
    else:
        record = {key: value for key, value in KEY_VALUE.findall(text)}
    if not record:
        return None
    def clean(value):
        return str(value or "").strip('"')
    syscall = clean(record.get("syscall") or record.get("type") or "")
    exe = clean(record.get("exe") or record.get("comm") or "")
    argv = record.get("argv") or record.get("a0") or ""
    if isinstance(argv, list):
        argv = " ".join(str(item) for item in argv)
    a0 = clean(record.get("a0") or "")
    command = clean(argv) or a0
    kind = "process"
    event_id = 1
    if "connect" in syscall or clean(record.get("key")) in ("net", "network"):
        kind = "network"
        event_id = 3
    elif "open" in syscall or "write" in syscall or "unlink" in syscall:
        kind = "file"
        event_id = 30
    elif "login" in syscall or "auth" in syscall or "sudo" in syscall:
        kind = "auth"
        event_id = 4624
    if not (exe or command or record.get("name")):
        return None
    return _row(
        ts=str(record.get("timestamp") or record.get("ts") or _now()),
        host=host, kind=kind, event_id=event_id, source="linux-audit",
        process=Path(exe.replace("/", "/")).name if exe else "",
        image_path=exe, cmdline=(f"{exe} {command}" if command else exe)[:2000],
        pid=int(record["pid"]) if str(record.get("pid") or "").isdigit()
        else None,
        ppid=int(record["ppid"]) if str(record.get("ppid") or "").isdigit()
        else None,
        user=clean(record.get("uid") or record.get("auid") or
                   record.get("user")),
        file_path=clean(record.get("name") or record.get("path")),
        dest_ip=clean(record.get("addr") or record.get("saddr")),
        dest_port=int(record["dest"]) if str(record.get("dest") or "").isdigit()
        else None,
        audit_key=clean(record.get("key"))[:80],
        description=str(record.get("type") or syscall)[:200],
    )


def parse_macos_log(line: str, host: str = "macos") -> dict | None:
    text = str(line or "").strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            record = json.loads(text)
        except json.JSONDecodeError:
            return None
        if not isinstance(record, dict):
            return None
    else:
        match = re.match(
            r"^(?P<ts>\S+\s+\S+)\s+(?P<process>\S+)\[(?P<pid>\d+)\]\s*"
            r"(?:<[^>]+>\s*)?(?P<message>.*)$", text)
        if not match:
            return None
        record = {"timestamp": match.group("ts"),
                  "process": match.group("process"),
                  "processID": match.group("pid"),
                  "eventMessage": match.group("message")}
    message = str(record.get("eventMessage") or record.get("message") or "")
    process_path = str(record.get("processImagePath") or
                       record.get("process") or "")
    process = Path(process_path.replace("\\", "/")).name
    kind = "process"
    event_id = 1
    if re.search(r"(?i)\b(login|authentication|sudo|su)\b", message):
        kind = "auth"
        event_id = 4624
    elif re.search(r"(?i)\b(open|write|unlink|rename)\b", message):
        kind = "file"
        event_id = 30
    elif re.search(r"(?i)\b(connect|socket|network)\b", message):
        kind = "network"
        event_id = 3
    if not process and not message:
        return None
    return _row(
        ts=str(record.get("timestamp") or _now()), host=host, kind=kind,
        event_id=event_id, source="macos-unified-log",
        process=process, image_path=process_path, cmdline=message[:2000],
        pid=int(record["processID"]) if str(record.get("processID") or
                                            "").isdigit() else None,
        user=str(record.get("user") or record.get("userID") or ""),
        subsystem=str(record.get("subsystem") or "")[:120],
        category=str(record.get("category") or "")[:120],
        description=message[:400],
    )


def parse_text(platform: str, text: str, host: str | None = None) -> dict:
    platform = str(platform).lower()
    if platform not in ("linux", "macos"):
        return {"ok": False, "error": "platform must be linux or macos"}
    parser = parse_linux_audit if platform == "linux" else parse_macos_log
    default_host = host or ("linux" if platform == "linux" else "macos")
    rows = []
    skipped = 0
    for line in str(text or "").splitlines()[:5000]:
        if not line.strip():
            continue
        row = parser(line, default_host)
        if row:
            rows.append(row)
        else:
            skipped += 1
    return {"ok": True, "platform": platform, "rows": rows,
            "count": len(rows), "skipped": skipped}


def ingest_file(root, platform: str, path, out_events=None) -> dict:
    source = Path(path)
    if not source.exists():
        return {"ok": False, "error": "input file not found"}
    result = parse_text(platform, source.read_text(encoding="utf-8",
                                                   errors="replace"))
    if not result["ok"]:
        return result
    target = Path(out_events) if out_events else (
        agentstate.base(root) / "data" / "events.jsonl")
    target.parent.mkdir(parents=True, exist_ok=True)
    with agentstate.lock(target.parent / ".platforms.lock", stale=60):
        agentstate.ensure_trailing_newline(target)
        with target.open("a", encoding="utf-8") as handle:
            for row in result["rows"]:
                handle.write(json.dumps(row, sort_keys=True) + "\n")
    return {"ok": True, "platform": platform,
            "written": len(result["rows"]), "skipped": result["skipped"],
            "events": str(target)}
