"""Identity threat detection and response (ITDR) over an exported identity graph.

Processes an offline JSON export of users, groups, roles and service accounts
(AD/Entra-style).  Builds a bounded graph, finds paths to privileged
principals, flags MFA/stale/service-account risks and produces human-gated
response plans.  It never calls AD/Entra directly.
"""

from __future__ import annotations

import hashlib
import time
from collections import deque

from . import agentstate

SCHEMA_IN = "plasma.itdr/1"
SCHEMA_OUT = "plasma.itdr.report/1"
MAX_NODES = 500
MAX_EDGES = 2000
MAX_FINDINGS = 200
MAX_DEPTH = 4
STALE_DAYS = 90
PRIVILEGED_NAMES = {
    "domain admins", "enterprise admins", "administrators", "schema admins",
    "account operators", "backup operators", "server operators",
    "print operators", "dns admins", "group policy creator owners",
    "global administrators", "privileged role administrator",
    "security administrator", "exchange administrator", "user administrator",
    "application administrator", "cloud application administrator",
    "conditional access administrator", "global reader",
}


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _id(kind: str, name: str) -> str:
    return f"{kind}:{str(name or '').strip().lower()}"


def _bool(value, default=False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "enabled")


def _days_since(value) -> float | None:
    if value in (None, "", "never", "Never"):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        from .timeparse import parse_iso_datetime
        stamp = parse_iso_datetime(str(value))
        if stamp is None:
            return None
        return max(0.0, time.time() - stamp.timestamp()) / 86400.0
    except (ValueError, TypeError):
        return None


def _finding(kind, severity, score, title, detail, evidence=None,
             remediation="", techniques=None) -> dict:
    evidence = evidence if isinstance(evidence, (dict, list)) else {}
    fid = "ITDR-" + hashlib.sha256(
        f"{kind}:{detail}".encode("utf-8", "replace")).hexdigest()[:10]
    return {"id": fid, "type": kind, "severity": severity,
            "score": round(min(10.0, float(score)), 2), "title": title,
            "detail": detail[:500], "evidence": evidence,
            "remediation": remediation[:400],
            "techniques": list(techniques or []),
            "requires_approval": True}


def build_graph(doc: dict) -> dict:
    if not isinstance(doc, dict):
        raise TypeError("identity export must be a JSON object")
    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def add(kind, name, **attrs):
        name = str(name or "").strip()
        if not name:
            return None
        nid = _id(kind, name)
        if nid not in nodes and len(nodes) < MAX_NODES:
            nodes[nid] = {"id": nid, "type": kind, "name": name[:200],
                          "privileged": False, "enabled": True, **attrs}
        elif nid in nodes:
            nodes[nid].update(attrs)
        return nid

    def link(src, dst, relation="member_of"):
        if src and dst and src != dst and len(edges) < MAX_EDGES:
            item = {"src": src, "dst": dst, "relation": relation}
            if item not in edges:
                edges.append(item)

    for user in doc.get("users") or []:
        if not isinstance(user, dict) or not user.get("name"):
            continue
        nid = add("user", user.get("name"),
                  enabled=_bool(user.get("enabled"), True),
                  mfa=_bool(user.get("mfa"), None) if user.get("mfa") is not None
                  else None,
                  last_logon=user.get("last_logon"),
                  password_age_days=user.get("password_age_days"),
                  privileged=_bool(user.get("privileged")))
        for group in user.get("groups") or user.get("memberOf") or []:
            gid = add("group", str(group))
            link(nid, gid, "member_of")
    for group in doc.get("groups") or []:
        if not isinstance(group, dict) or not group.get("name"):
            continue
        name = str(group.get("name"))
        gid = add("group", name,
                  privileged=_bool(group.get("privileged")) or
                  name.strip().lower() in PRIVILEGED_NAMES)
        if gid and name.strip().lower() in PRIVILEGED_NAMES:
            nodes[gid]["privileged"] = True
        for member in group.get("members") or []:
            member = str(member)
            kind = "group" if any(
                str(g.get("name", "")).lower() == member.lower()
                for g in doc.get("groups") or [] if isinstance(g, dict)) else "user"
            mid = add(kind, member)
            link(mid, gid, "member_of")
    for role in doc.get("roles") or []:
        if not isinstance(role, dict) or not role.get("name"):
            continue
        name = str(role.get("name"))
        rid = add("role", name,
                  privileged=_bool(role.get("privileged")) or
                  name.strip().lower() in PRIVILEGED_NAMES)
        if rid and name.strip().lower() in PRIVILEGED_NAMES:
            nodes[rid]["privileged"] = True
        for member in role.get("members") or role.get("assignments") or []:
            member = str(member)
            mid = add("user", member)
            link(mid, rid, "assigned")
    for svc in doc.get("service_accounts") or []:
        if not isinstance(svc, dict) or not svc.get("name"):
            continue
        sid = add("service", svc.get("name"),
                  enabled=_bool(svc.get("enabled"), True),
                  privileged=_bool(svc.get("privileged")),
                  spn=_bool(svc.get("spn")),
                  owner=svc.get("owner"),
                  password_age_days=svc.get("password_age_days"))
        if svc.get("owner"):
            link(_id("user", str(svc["owner"])) if _id(
                "user", str(svc["owner"])) in nodes else None, sid, "owns")
    # Any explicit access edges.
    for item in doc.get("access") or []:
        if not isinstance(item, dict):
            continue
        mid = add(str(item.get("source_type") or "user"),
                  item.get("source"))
        did = add(str(item.get("target_type") or "group"),
                  item.get("target"))
        link(mid, did, str(item.get("relation") or "access"))
    return {"nodes": list(nodes.values()), "edges": edges,
            "node_count": len(nodes), "edge_count": len(edges)}


def _shortest_paths(graph: dict, sources: list[str],
                    targets: set[str], max_depth: int = MAX_DEPTH):
    adjacency: dict[str, list[str]] = {}
    for edge in graph["edges"]:
        adjacency.setdefault(edge["src"], []).append(edge["dst"])
    results = []
    for source in sources:
        queue = deque([(source, [source])])
        visited = {source}
        found = None
        while queue:
            current, path = queue.popleft()
            if len(path) - 1 > max_depth:
                continue
            if current in targets and current != source:
                found = path
                break
            for nxt in adjacency.get(current, []):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, path + [nxt]))
        if found:
            results.append(found)
    results.sort(key=lambda p: (len(p), p))
    return results


def scan_identity(doc: dict) -> dict:
    graph = build_graph(doc)
    nodes = {node["id"]: node for node in graph["nodes"]}
    privileged = {nid for nid, node in nodes.items()
                  if node.get("privileged")}
    non_priv_users = [nid for nid, node in nodes.items()
                      if node["type"] == "user" and node.get("enabled", True)
                      and nid not in privileged]
    paths = _shortest_paths(graph, non_priv_users, privileged)
    # Effective privilege: any node that can reach a privileged principal
    # through membership, role assignment or access edges.
    reverse: dict[str, list[str]] = {}
    for edge in graph["edges"]:
        reverse.setdefault(edge["dst"], []).append(edge["src"])
    effective = set(privileged)
    stack = list(privileged)
    while stack:
        current = stack.pop()
        for prev in reverse.get(current, []):
            if prev not in effective:
                effective.add(prev)
                stack.append(prev)
    findings: list[dict] = []
    for path in paths[:80]:
        labels = " -> ".join(nodes[n]["name"] for n in path if n in nodes)
        findings.append(_finding(
            "itdr_privileged_path", "critical" if len(path) <= 3 else "high",
            9 if len(path) <= 3 else 7.5,
            "Privileged identity path",
            f"Non-privileged identity reaches a privileged principal: {labels}",
            {"path": path, "path_length": len(path) - 1},
            "Remove excess membership/nesting, require PIM/JIT and review "
            "role assignments.",
            ["T1078", "T1098"]))
    for nid, node in nodes.items():
        name = node["name"]
        if node["type"] == "user":
            is_privileged = bool(node.get("privileged")) or nid in effective
            if node.get("enabled", True) and is_privileged:
                if node.get("mfa") is False:
                    findings.append(_finding(
                        "itdr_mfa_missing_privileged", "high", 8,
                        "Privileged user without MFA",
                        f"{name} is privileged and MFA is disabled",
                        {"user": name, "roles": node.get("privileged"),
                         "via_group": nid not in privileged},
                        "Enforce phishing-resistant MFA for privileged users.",
                        ["T1078.004", "T1110"]))
                age = _days_since(node.get("last_logon"))
                if age is None or age > STALE_DAYS:
                    findings.append(_finding(
                        "itdr_stale_privileged", "medium", 6.5,
                        "Stale privileged account",
                        f"{name} is privileged and last logon is "
                        f"{'never/unknown' if age is None else f'{age:.0f} days ago'}",
                        {"user": name, "last_logon": node.get("last_logon")},
                        "Disable or reduce privilege on dormant accounts.",
                        ["T1078"]))
                if node.get("password_age_days") is not None and \
                        float(node.get("password_age_days") or 0) > 365:
                    findings.append(_finding(
                        "itdr_privileged_password_age", "medium", 5.5,
                        "Privileged credential older than one year",
                        f"{name} password age is {node.get('password_age_days')} days",
                        {"user": name, "password_age_days":
                         node.get("password_age_days")},
                        "Rotate privileged credentials and use managed "
                        "identities.", ["T1556"]))
            if not node.get("enabled", True):
                for edge in graph["edges"]:
                    if edge["src"] == nid and edge["relation"] == "member_of":
                        dst = nodes.get(edge["dst"])
                        if dst and dst.get("privileged"):
                            findings.append(_finding(
                                "itdr_disabled_privileged_member", "medium", 5.5,
                                "Disabled account still in privileged group",
                                f"Disabled user {name} remains in {dst['name']}",
                                {"user": name, "group": dst["name"]},
                                "Remove disabled accounts from privileged groups.",
                                ["T1098", "T1078"]))
        elif node["type"] == "service":
            if node.get("privileged"):
                findings.append(_finding(
                    "itdr_service_account_privileged", "high", 7.5,
                    "Privileged service account",
                    f"Service account {name} has privileged access",
                    {"service_account": name},
                    "Use a gMSA or least-privilege service identity; rotate secret.",
                    ["T1078.002"]))
            age = node.get("password_age_days")
            if age is not None and float(age or 0) > 365:
                findings.append(_finding(
                    "itdr_service_account_old_secret", "medium", 6,
                    "Service account secret older than one year",
                    f"Service account {name} password age is {age} days",
                    {"service_account": name, "password_age_days": age,
                     "spn": node.get("spn")},
                    "Rotate the service account secret and move to gMSA.",
                    ["T1078.002", "T1558"]))
            if node.get("spn") and float(age or 0) > 180:
                findings.append(_finding(
                    "itdr_kerberoastable_service", "medium", 6.5,
                    "Kerberoastable service account with old secret",
                    f"Service account {name} has an SPN and secret age {age} days",
                    {"service_account": name, "spn": True,
                     "password_age_days": age},
                    "Use AES-only strong long secrets or gMSA; limit SPN exposure.",
                    ["T1558.003"]))
    # Response plan (advisory only).
    plan = []
    seen = set()
    for item in findings:
        if item["type"] not in ("itdr_privileged_path",
                                "itdr_mfa_missing_privileged",
                                "itdr_stale_privileged",
                                "itdr_disabled_privileged_member"):
            continue
        raw = item["evidence"].get("path") or [
            f"user:{item['evidence'].get('user', '')}"]
        for nid in raw:
            node = nodes.get(nid) or {}
            if node.get("type") == "user" and nid not in seen:
                seen.add(nid)
                plan.append({"principal": node.get("name"),
                             "actions": ["disable_user", "revoke_sessions",
                                         "remove_privileged_groups",
                                         "rotate_credential"],
                             "requires_approval": True,
                             "finding": item["id"]})
    severity_count = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for item in findings:
        severity_count[item["severity"]] += 1
    return {
        "schema": SCHEMA_OUT, "generated_at": _now(),
        "graph": graph, "findings": findings[:MAX_FINDINGS],
        "finding_count": len(findings),
        "severity": severity_count,
        "response_plans": plan[:100],
        "privileged_paths": len(paths),
    }


def verify_report(doc: dict, public_key=None) -> bool:
    from .assess import verify_artifact
    return verify_artifact(doc, public_key=public_key)


def scan(root, doc: dict, apply: bool = False, private_key=None) -> dict:
    report = scan_identity(doc)
    if not apply:
        return {"ok": True, "dry_run": True, "report": report}
    from .assess import seal_artifact
    sealed = seal_artifact(report, private_key)
    directory = agentstate.base(root) / "itdr"
    directory.mkdir(parents=True, exist_ok=True)
    agentstate.write_json(directory / "report.json", sealed)
    return {"ok": True, "dry_run": False,
            "path": str(directory / "report.json"),
            "finding_count": report["finding_count"],
            "severity": report["severity"]}


def status(root, public_key=None) -> dict:
    path = agentstate.base(root) / "itdr" / "report.json"
    if not path.exists():
        return {"ok": True, "configured": False}
    doc = agentstate.read_json(path, None)
    return {"ok": True, "configured": True,
            "valid": bool(isinstance(doc, dict) and verify_report(
                doc, public_key=public_key)),
            "generated_at": doc.get("generated_at") if isinstance(
                doc, dict) else None,
            "finding_count": doc.get("finding_count") if isinstance(
                doc, dict) else None,
            "severity": doc.get("severity") if isinstance(doc, dict) else None}
