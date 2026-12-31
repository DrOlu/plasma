"""Lake-less zero-day evidence: causal sketches, surprise and proof.

Zero-day detection cannot ask "what does this sample look like?" when no
sample label exists.  This module therefore builds a small, fixed-size
picture of what a process just did, compares it with a compact baseline,
and combines independent evidence before calling anything high confidence.

Nothing here is a log lake.  The sketch has a fixed number of atoms, edges,
motif counters, Count-Min cells and Bloom bits; it is serialised as a small
JSON object and hash-sealed.  It stores behaviour shapes, never raw command
lines, addresses or file contents.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from collections import OrderedDict
from pathlib import Path

from . import agentstate, profile

SCHEMA = 1
STATE_FILE = "zeroday-state.json"
DEFAULT_MAX_ROWS = 5000
MAX_ATOMS = 512
MAX_EDGES = 512
MAX_MOTIFS = 64
MAX_PENDING_WRITES = 128
CM_DEPTH = 4
CM_WIDTH = 256
BLOOM_BITS = 8192
BLOOM_HASHES = 3

HIGH_CONVICTION = 8.5
WATCH_CONVICTION = 6.5

USER_WRITABLE = (
    "\\temp\\", "\\tmp\\", "\\appdata\\", "\\users\\public\\",
    "\\downloads\\", "\\desktop\\", "\\perflogs\\",
)
OFFICE_PARENTS = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    "msaccess.exe", "mspub.exe", "onenote.exe", "visio.exe",
}
SCRIPT_HOSTS = {
    "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "installutil.exe",
    "wmic.exe", "certutil.exe", "bitsadmin.exe", "forfiles.exe",
}
CREDENTIAL_TERMS = (
    "lsass", "sekurlsa", "logonpasswords", "mimikatz", "procdump",
    "comsvcs", "minidump", "ntds.dit", "pwdump", "reg save hklm\\sam",
    "reg save hklm\\security", "reg save hklm\\system", "hashdump",
    "dcsync", "vaultcmd", "cmdkey", "nltest", "wdigest", "kerberos::",
)
PERSISTENCE_TERMS = (
    "\\currentversion\\run", "\\currentversion\\runonce",
    "image file execution options", "\\winlogon\\", "\\lsa\\",
    "schtasks", "new-service", "sc create", "sc.exe create",
    "reg add", "wmic", "startup", "\\services\\", "webshell",
)
MOTIF_NAMES = (
    "write_then_exec", "user_writable_exec", "credential_access",
    "persistence_write", "office_child", "script_host",
    "exec_network", "service_install", "hive_dump", "suspicious_encoded",
)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      default=str)


def _hash64(value) -> int:
    digest = hashlib.blake2b(str(value).encode("utf-8", "replace"),
                             digest_size=8).digest()
    return int.from_bytes(digest, "big")


def state_path(root) -> Path:
    return agentstate.base(root) / STATE_FILE


def _norm_path(value) -> str:
    return str(value or "").replace("/", "\\").strip().lower()


def _is_user_writable(value) -> bool:
    text = _norm_path(value)
    return any(marker in text for marker in USER_WRITABLE)


def _image_and_parent(row) -> tuple[str, str]:
    image = profile._image(row)
    parent = profile._parent(row)
    return image, parent


def _text(row) -> str:
    parts = (
        row.get("process"), row.get("image"), row.get("parent"),
        row.get("cmdline"), row.get("command_line"), row.get("target_image"),
        row.get("destination"), row.get("description"),
        row.get("registry_path"), row.get("file_path"),
        row.get("image_path"), row.get("process_path"),
    )
    return " ".join(str(part) for part in parts if part).lower()


def behavior_atoms(row: dict) -> list[str]:
    """Return bounded, privacy-safe behaviour atoms for one event row."""
    if not isinstance(row, dict):
        return []
    image, parent = _image_and_parent(row)
    atoms: list[str] = []
    kind = str(row.get("kind") or "event").lower()
    event_id = row.get("event_id")
    if image:
        atoms.append(f"img:{image}")
    if parent:
        atoms.append(f"par:{parent}")
    if parent and image:
        atoms.append(f"edge:{parent}>{image}")
    shape = profile.cmd_shape(row.get("cmdline") or row.get("command_line"),
                              image or None)
    if shape:
        atoms.append(f"cmd:{shape}")
    dest = profile.dest_family(row)
    if dest:
        atoms.append(f"dst:{dest}")
    reg = profile.registry_family(row.get("registry_path"))
    if reg:
        atoms.append(f"reg:{reg}")
    file_family = profile.file_family(row.get("file_path"))
    if file_family:
        atoms.append(f"file:{file_family}")
    user = profile._user(row)
    if user and image:
        atoms.append(f"uimg:{user}|{image}")
    atoms.append(f"kind:{kind}:eid:{event_id if event_id is not None else '-'}")
    return atoms[:24]


class CountMinSketch:
    """Fixed-size frequency sketch with deterministic hashing."""

    def __init__(self, depth: int = CM_DEPTH, width: int = CM_WIDTH,
                 cells: list[list[int]] | None = None):
        self.depth = max(1, int(depth))
        self.width = max(1, int(width))
        if cells is not None:
            self.cells = [[int(v) for v in row[:self.width]]
                          for row in cells[:self.depth]]
            while len(self.cells) < self.depth:
                self.cells.append([0] * self.width)
            for row in self.cells:
                row.extend([0] * (self.width - len(row)))
        else:
            self.cells = [[0] * self.width for _ in range(self.depth)]

    def _indices(self, value):
        out = []
        for seed in range(self.depth):
            out.append(_hash64(f"{seed}:{value}") % self.width)
        return out

    def add(self, value, count: int = 1) -> None:
        for seed, index in enumerate(self._indices(value)):
            self.cells[seed][index] += max(0, int(count))

    def estimate(self, value) -> int:
        values = [self.cells[seed][index]
                  for seed, index in enumerate(self._indices(value))]
        return min(values) if values else 0

    def to_dict(self) -> dict:
        return {"depth": self.depth, "width": self.width,
                "cells": self.cells}

    @classmethod
    def from_dict(cls, doc) -> CountMinSketch:
        if not isinstance(doc, dict):
            return cls()
        return cls(doc.get("depth", CM_DEPTH), doc.get("width", CM_WIDTH),
                   doc.get("cells"))


class Bloom:
    """Small fixed Bloom filter used for bounded first-seen checks."""

    def __init__(self, bits: int = BLOOM_BITS, hashes: int = BLOOM_HASHES,
                 data: bytes | None = None):
        self.bits = max(64, int(bits))
        self.hashes = max(1, int(hashes))
        self.data = bytearray(data or b"\x00" * ((self.bits + 7) // 8))
        if len(self.data) != (self.bits + 7) // 8:
            self.data = bytearray((self.bits + 7) // 8)

    def _positions(self, value):
        out = []
        for seed in range(self.hashes):
            out.append(_hash64(f"b:{seed}:{value}") % self.bits)
        return out

    def seen(self, value) -> bool:
        for pos in self._positions(value):
            if not (self.data[pos // 8] & (1 << (pos % 8))):
                return False
        return True

    def add(self, value) -> None:
        for pos in self._positions(value):
            self.data[pos // 8] |= 1 << (pos % 8)

    def to_dict(self) -> dict:
        return {"bits": self.bits, "hashes": self.hashes,
                "data": base64.b64encode(bytes(self.data)).decode("ascii")}

    @classmethod
    def from_dict(cls, doc) -> Bloom:
        if not isinstance(doc, dict):
            return cls()
        try:
            raw = base64.b64decode(str(doc.get("data") or ""))
        except (ValueError, TypeError):
            raw = b""
        return cls(doc.get("bits", BLOOM_BITS), doc.get("hashes", BLOOM_HASHES),
                   raw)


class CausalSketch:
    """Bounded causal graph/baseline sketch for one host."""

    def __init__(self, schema: int = SCHEMA):
        self.schema = int(schema)
        self.total = 0
        self.atoms = OrderedDict()
        self.motifs: dict[str, int] = {}
        self.edges: list[dict] = []
        self.pending_writes: OrderedDict[str, int] = OrderedDict()
        self.cm = CountMinSketch()
        self.bloom = Bloom()
        self.distinct_hosts: set[str] = set()
        self.integrity: dict | None = None
        self.updated_at = _now()

    # -- observations ---------------------------------------------------
    def _motifs_for_row(self, row: dict, image: str,
                        parent: str, record: bool = False) -> list[str]:
        text = _text(row)
        path = _norm_path(row.get("file_path"))
        image_path = _norm_path(row.get("image_path") or row.get("process_path")
                                or row.get("image"))
        found: list[str] = []
        for written, _stamp in list(self.pending_writes.items()):
            base = written.rsplit("\\", 1)[-1]
            if base and (base == image or written == image_path):
                found.append("write_then_exec")
                break
        if image and _is_user_writable(image_path):
            found.append("user_writable_exec")
        if any(term in text for term in CREDENTIAL_TERMS):
            found.append("credential_access")
        if any(term in text for term in PERSISTENCE_TERMS):
            found.append("persistence_write")
        if parent in OFFICE_PARENTS and image:
            found.append("office_child")
        if image in SCRIPT_HOSTS or image.startswith("powershell"):
            found.append("script_host")
        if row.get("dest_ip") and image:
            found.append("exec_network")
        if "new-service" in text or "sc create" in text:
            found.append("service_install")
        if "reg save" in text and any(k in text for k in ("sam", "security", "system")):
            found.append("hive_dump")
        if any(k in text for k in (
                "-enc", "-encodedcommand", "frombase64string",
                "invoke-expression", "downloadstring", "bypass",
                "hidden", "convertto-securestring")):
            found.append("suspicious_encoded")
        # A file write is remembered until the next few rows.  Recording is
        # deliberately an observe() side effect, never part of a read-only
        # novelty query.
        if record and path and not found:
            self.pending_writes[path] = self.total
            while len(self.pending_writes) > MAX_PENDING_WRITES:
                self.pending_writes.popitem(last=False)
        return sorted(set(found))

    def novelty(self, row: dict) -> dict:
        """Score how surprising one row is against this sketch (read-only)."""
        atoms = behavior_atoms(row)
        new_atoms = [atom for atom in atoms if not self.bloom.seen(atom)]
        seen_ratio = (len(new_atoms) / len(atoms)) if atoms else 0.0
        rarity = 0.0
        if atoms:
            rarity = sum(1.0 / (1 + self.cm.estimate(atom))
                         for atom in atoms) / len(atoms)
            rarity = min(1.0, rarity * 2.0)
        image, parent = _image_and_parent(row)
        motifs = self._motifs_for_row(row, image, parent, record=False)
        new_motifs = [motif for motif in motifs if motif not in self.motifs]
        text = _text(row)
        risk_flags: list[str] = []
        if _is_user_writable(row.get("image_path") or image):
            risk_flags.append("user_writable_path")
        if any(term in text for term in CREDENTIAL_TERMS):
            risk_flags.append("credential_terms")
        if any(term in text for term in PERSISTENCE_TERMS):
            risk_flags.append("persistence_terms")
        if row.get("dest_ip"):
            risk_flags.append("network_destination")
        # Pure novelty is deliberately capped.  A benign new binary may
        # reach the watch band, not the high-conviction band by itself.
        raw = (2.0 * seen_ratio + 1.2 * min(1.0, len(new_atoms) / 3.0) +
               1.4 * rarity + 0.7 * min(2, len(new_motifs)) +
               0.45 * min(3, len(risk_flags)))
        if not risk_flags and not any(m in {
                "credential_access", "persistence_write", "hive_dump",
                "write_then_exec"} for m in motifs):
            raw = min(raw, 6.4)
        cold = self.total < 10
        if cold:
            # Never call a cold baseline high conviction; run baseline first.
            raw = min(raw, 4.0)
        return {
            "atoms": atoms,
            "new_atoms": new_atoms[:12],
            "new_atom_count": len(new_atoms),
            "seen_ratio": round(seen_ratio, 4),
            "rarity": round(rarity, 4),
            "motifs": motifs,
            "new_motifs": new_motifs,
            "risk_flags": risk_flags,
            "score": round(max(0.0, min(10.0, raw)), 2),
            "total_seen": self.total,
            "cold_start": cold,
        }

    def observe(self, row: dict, update: bool = True) -> dict:
        """Compute novelty, then optionally fold the row into the sketch."""
        result = self.novelty(row)
        if not update:
            return result
        image, parent = _image_and_parent(row)
        atoms = result["atoms"]
        # Record a pending file write only after this row has been scored.
        write_path = _norm_path(row.get("file_path"))
        if write_path and "write_then_exec" not in result["motifs"]:
            self.pending_writes[write_path] = self.total
            while len(self.pending_writes) > MAX_PENDING_WRITES:
                self.pending_writes.popitem(last=False)
        for atom in atoms:
            self.bloom.add(atom)
            self.cm.add(atom)
            if atom in self.atoms:
                self.atoms[atom] += 1
                self.atoms.move_to_end(atom)
            else:
                self.atoms[atom] = 1
            while len(self.atoms) > MAX_ATOMS:
                self.atoms.popitem(last=False)
        for motif in result["motifs"]:
            self.motifs[motif] = self.motifs.get(motif, 0) + 1
        while len(self.motifs) > MAX_MOTIFS:
            victim = min(self.motifs, key=lambda k: (self.motifs[k], k))
            self.motifs.pop(victim, None)
        if image or parent:
            self.edges.append({
                "t": str(row.get("ts") or ""),
                "parent": parent,
                "image": image,
                "atoms": len(atoms),
                "motifs": result["motifs"][:4],
                "dest": bool(row.get("dest_ip")),
            })
            if len(self.edges) > MAX_EDGES:
                self.edges = self.edges[-MAX_EDGES:]
        host = str(row.get("host") or "").strip().lower()
        if host and len(self.distinct_hosts) < 64:
            self.distinct_hosts.add(host)
        self.total += 1
        self.updated_at = _now()
        return result

    def add_rows(self, rows, update: bool = True) -> dict:
        scores = []
        for row in rows:
            if isinstance(row, dict):
                scores.append(self.observe(row, update=update))
        return {"rows": len(scores),
                "top_score": max((s["score"] for s in scores), default=0.0),
                "motifs": dict(sorted(self.motifs.items())),
                "total": self.total}

    # -- bounded persistence -------------------------------------------
    def seal(self) -> dict:
        body = self.to_dict(include_integrity=False)
        self.integrity = {
            "sha256": hashlib.sha256(_canonical(body).encode()).hexdigest()
        }
        return self.to_dict()

    def to_dict(self, include_integrity: bool = True) -> dict:
        doc = {
            "schema": self.schema,
            "total": self.total,
            "updated_at": self.updated_at,
            "atoms": dict(list(self.atoms.items())[-MAX_ATOMS:]),
            "motifs": dict(sorted(self.motifs.items())[:MAX_MOTIFS]),
            "edges": self.edges[-MAX_EDGES:],
            "pending_writes": list(self.pending_writes.items())[-MAX_PENDING_WRITES:],
            "cm": self.cm.to_dict(),
            "bloom": self.bloom.to_dict(),
            "distinct_hosts": sorted(self.distinct_hosts),
        }
        if include_integrity and self.integrity is not None:
            doc["integrity"] = self.integrity
        return doc

    @classmethod
    def from_dict(cls, doc) -> CausalSketch:
        if not isinstance(doc, dict):
            return cls()
        sketch = cls(doc.get("schema", SCHEMA))
        sketch.total = int(doc.get("total") or 0)
        sketch.atoms = OrderedDict(
            (str(k), int(v)) for k, v in (doc.get("atoms") or {}).items())
        sketch.motifs = {str(k): int(v)
                         for k, v in (doc.get("motifs") or {}).items()}
        sketch.edges = [e for e in (doc.get("edges") or [])
                        if isinstance(e, dict)][-MAX_EDGES:]
        sketch.pending_writes = OrderedDict(
            (str(k), int(v)) for k, v in
            (doc.get("pending_writes") or [])) if isinstance(
                doc.get("pending_writes"), list) else OrderedDict()
        sketch.cm = CountMinSketch.from_dict(doc.get("cm"))
        sketch.bloom = Bloom.from_dict(doc.get("bloom"))
        sketch.distinct_hosts = set(doc.get("distinct_hosts") or [])
        sketch.integrity = doc.get("integrity") if isinstance(
            doc.get("integrity"), dict) else None
        sketch.updated_at = str(doc.get("updated_at") or _now())
        return sketch

    def verify(self) -> bool:
        if not isinstance(self.integrity, dict):
            return False
        stored = self.integrity.get("sha256")
        body = self.to_dict(include_integrity=False)
        return stored == hashlib.sha256(_canonical(body).encode()).hexdigest()


def load_sketch(root) -> CausalSketch:
    path = state_path(root)
    doc = agentstate.read_json(path, None)
    if not isinstance(doc, dict):
        return CausalSketch()
    sketch = CausalSketch.from_dict(doc)
    if not sketch.verify():
        # Keep the data, but mark it unverified; callers can decide.
        sketch.integrity = {"sha256": None, "warning": "integrity mismatch"}
    return sketch


def save_sketch(root, sketch: CausalSketch) -> dict:
    path = state_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = sketch.seal()
    agentstate.write_json(path, doc)
    return {"ok": True, "path": str(path), "bytes": path.stat().st_size,
            "total": sketch.total}


def build_baseline(rows, root=None) -> dict:
    sketch = CausalSketch()
    result = sketch.add_rows(rows)
    if root is not None:
        saved = save_sketch(root, sketch)
        result["saved"] = saved["path"]
    return {"ok": True, **result}


# -- memory proof --------------------------------------------------------

MEMORY_STRONG_KINDS = {
    "hollowing", "hollowed", "reflective", "reflective_dll", "shellcode",
    "implanted_pe", "implanted_shc", "patched", "patched_module",
    "hdr_modified", "header_modified", "replaced", "process_replaced",
}


def memory_proof(scan_result: dict | None = None,
                 findings: list[dict] | None = None) -> dict:
    """Turn memory-scan findings into an evidence-ladder component.

    The scanner is optional; when it is absent this returns ``triggered:
    False`` rather than pretending memory was checked.  It never claims a
    process is clean because a scan was not run.
    """
    rows = findings
    if rows is None and isinstance(scan_result, dict):
        rows = scan_result.get("findings") or []
    checked = findings is not None or isinstance(scan_result, dict)
    rows = [row for row in (rows or []) if isinstance(row, dict)]
    strong = []
    for row in rows:
        kind = str(row.get("kind") or row.get("rule") or "").lower()
        tech = str(row.get("technique") or "").lower()
        score = 0
        if kind in MEMORY_STRONG_KINDS or "shellcode" in kind:
            score = 3
        elif "unbacked" in kind or "implant" in kind or "thread" in tech:
            score = 2
        elif kind:
            score = 1
        if score:
            strong.append({
                "pid": row.get("pid"),
                "image": row.get("process") or row.get("image"),
                "kind": kind,
                "score": score,
                "file_path": row.get("file_path"),
            })
    if not strong:
        return {"triggered": False, "score": 0.0, "findings": [],
                "checked": checked}
    return {
        "triggered": True,
        "score": min(4.0, 1.5 + max(item["score"] for item in strong)),
        "findings": strong[:12],
        "checked": checked,
    }


def memory_gate(rows: list[dict], sketch: CausalSketch, limit: int = 3) -> list[dict]:
    """Pick the small number of PIDs worth an on-demand memory scan."""
    candidates = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        pid = row.get("pid")
        if pid is None:
            continue
        result = sketch.novelty(row)
        if result["score"] < WATCH_CONVICTION:
            continue
        candidates.append({
            "pid": pid, "image": profile._image(row),
            "score": result["score"], "motifs": result["motifs"],
            "ts": row.get("ts"),
        })
    by_pid: dict[str, dict] = {}
    for item in sorted(candidates, key=lambda c: (-float(c["score"]),
                                                  str(c["ts"]))):
        key = str(item["pid"])
        if key not in by_pid:
            by_pid[key] = item
    return list(by_pid.values())[:max(0, int(limit))]


# -- evidence ladder -----------------------------------------------------

def _recent_memory_rows(rows) -> list[dict]:
    out = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        if str(row.get("kind") or "").lower() in ("memory", "mems scan") or \
                row.get("event_id") == 9100:
            out.append(row)
    return out


def evidence_ladder(rows: list[dict], sketch: CausalSketch,
                    profile_data: dict | None = None,
                    memory_scan: dict | None = None,
                    deception_hits: list[dict] | None = None,
                    vaccine_hits: list[dict] | None = None,
                    limit: int = 50) -> dict:
    """Combine independent signals into ranked, explainable findings."""
    candidates = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            continue
        surprise = sketch.novelty(row)
        components = [{
            "name": "novelty",
            "value": surprise["score"],
            "detail": {
                "new_atoms": surprise["new_atom_count"],
                "motifs": surprise["motifs"],
                "risk_flags": surprise["risk_flags"],
            },
        }]
        score = surprise["score"]
        # Existing profile anomaly score is additive evidence, never the
        # sole basis for judgment.
        if isinstance(profile_data, dict):
            try:
                from . import anomaly
                old = anomaly.score_row(row, profile_data)
                if old.get("score") is not None:
                    old_score = float(old["score"])
                    components.append({
                        "name": "profile", "value": old_score,
                        "detail": [c.get("name") for c in old.get("components", [])],
                    })
                    score = 0.65 * score + 0.35 * old_score
            except (KeyError, TypeError, ValueError):
                pass
        pid = row.get("pid")
        if isinstance(memory_scan, dict) and pid is not None:
            matched = [f for f in (memory_scan.get("findings") or [])
                       if str(f.get("pid")) == str(pid)]
            proof = memory_proof(findings=matched)
            if proof["triggered"]:
                components.append({"name": "memory_proof",
                                   "value": proof["score"],
                                   "detail": proof["findings"]})
                score = min(10.0, score + proof["score"])
        if deception_hits:
            for hit in deception_hits:
                if str(hit.get("row_index")) == str(index) or (
                        hit.get("pid") is not None and
                        str(hit.get("pid")) == str(pid)):
                    components.append({"name": "deception", "value": 10.0,
                                       "detail": hit.get("reason")})
                    score = 10.0
        if vaccine_hits:
            for hit in vaccine_hits:
                if hit.get("row_index") == index or (
                        hit.get("fingerprint") and hit.get("row_index") is None):
                    components.append({"name": "vaccine", "value": hit.get(
                        "score", 8.0), "detail": hit.get("detail")})
                    score = min(10.0, max(score, float(hit.get("score", 8.0))))
        score = round(max(0.0, min(10.0, score)), 2)
        if score >= WATCH_CONVICTION:
            candidates.append({
                "type": "zeroday_chain",
                "key": "zd:" + hashlib.sha256(
                    _canonical({"pid": pid, "ts": row.get("ts"),
                                "image": profile._image(row),
                                "motifs": surprise["motifs"]}).encode()).hexdigest()[:20],
                "score": score,
                "band": ("critical" if score >= HIGH_CONVICTION else "watch"),
                "pid": pid,
                "image": profile._image(row),
                "motifs": surprise["motifs"],
                "risk_flags": surprise["risk_flags"],
                "reasons": [c["name"] for c in components],
                "components": components,
                "row": row,
            })
    candidates.sort(key=lambda item: (-item["score"], item["key"]))
    return {
        "ok": True,
        "generated_at": _now(),
        "findings": candidates[:max(1, int(limit))],
        "candidate_count": len(candidates),
        "baseline_rows": sketch.total,
        "high_conviction": sum(1 for f in candidates
                               if f["score"] >= HIGH_CONVICTION),
    }


def analyst_brief(findings: list[dict] | None = None,
                  explainer=None) -> dict:
    """Deterministic analyst summary plus an optional local-model layer.

    ``explainer`` is a callable taking a bounded prompt and returning text.
    It is advisory only: its output is placed in a separate field and never
    changes a score or verdict.
    """
    findings = sorted(findings or [], key=lambda f: -float(f.get("score", 0)))
    if not findings:
        return {"ok": True, "summary": "No zero-day candidates above the watch band.",
                "next_probe": None, "hypotheses": [], "model": "deterministic-fallback"}
    top = findings[0]
    motifs = top.get("motifs") or []
    hypotheses = []
    if "credential_access" in motifs or "hive_dump" in motifs:
        hypotheses.append("credential theft or credential-dumping behaviour")
    if "write_then_exec" in motifs or "user_writable_exec" in motifs:
        hypotheses.append("dropped or user-writable executable")
    if "persistence_write" in motifs or "service_install" in motifs:
        hypotheses.append("persistence or service installation")
    if "exec_network" in motifs:
        hypotheses.append("post-execution network activity")
    if not hypotheses:
        hypotheses.append("novel behaviour chain without a known signature")
    next_probe = None
    if top.get("pid") is not None:
        next_probe = f"plasma memory scan --pid {top['pid']} --deep"
    result = {
        "ok": True,
        "summary": (f"{len(findings)} candidate(s); highest score "
                    f"{top['score']} for {top.get('image') or 'unknown'} "
                    f"(PID {top.get('pid')})."),
        "top_key": top.get("key"),
        "hypotheses": hypotheses,
        "next_probe": next_probe,
        "recommended": "review evidence and approve any containment separately",
        "model": "deterministic-fallback",
    }
    if callable(explainer):
        prompt = (
            "Explain this defensive evidence in two sentences. Do not propose "
            "or execute actions. Facts: "
            + _canonical({"score": top.get("score"),
                          "image": top.get("image"), "pid": top.get("pid"),
                          "motifs": motifs, "reasons": top.get("reasons")})
        )
        try:
            explanation = str(explainer(prompt))[:1000]
        except Exception as exc:  # noqa: BLE001 - advisory model must not fail triage
            explanation = f"local explainer unavailable: {exc}"[:300]
        result["explanation"] = explanation
        result["model"] = "local-explainer-advisory"
    return result


def analyze(events_path, root=None, profile_data: dict | None = None,
            memory_scan: dict | None = None, deception_hits: list[dict] | None = None,
            vaccine_hits: list[dict] | None = None, limit: int = 50) -> dict:
    """Read a bounded tail and evaluate it against the saved sketch."""
    from .query import _load_rows
    rows = _load_rows(events_path, max_rows=DEFAULT_MAX_ROWS)
    sketch = load_sketch(root)
    result = evidence_ladder(
        rows, sketch, profile_data=profile_data, memory_scan=memory_scan,
        deception_hits=deception_hits, vaccine_hits=vaccine_hits, limit=limit)
    result["brief"] = analyst_brief(result["findings"])
    return result
