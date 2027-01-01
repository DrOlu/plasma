"""SBOM, KEV/EPSS enrichment and prioritised exposure management.

Parses CycloneDX and SPDX JSON SBOMs, matches components against the offline
assessment vulnerability feed (plasma.assess.vulnfeed/1), and enriches each
finding with CISA KEV and EPSS-style prioritisation.  Fully offline.
"""

from __future__ import annotations

import time

from . import agentstate, assess


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def parse_sbom(doc) -> list[dict]:
    if isinstance(doc, list):
        doc = {"software": doc}
    if not isinstance(doc, dict):
        raise TypeError("SBOM must be a JSON object")
    components = doc.get("components")
    if isinstance(components, list):
        out = []
        for item in components:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "")
            if not name:
                continue
            out.append({"name": name,
                        "version": str(item.get("version") or ""),
                        "vendor": str(item.get("publisher") or "")})
        return out
    packages = doc.get("packages")
    if isinstance(packages, list):
        out = []
        for item in packages:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "")
            if name:
                out.append({"name": name,
                            "version": str(item.get("versionInfo")
                                           or item.get("version") or ""),
                            "vendor": str(item.get("supplier") or "")})
        return out
    return assess.normalize_inventory({"software": doc.get("software")
                                       or []})["software"]


def kev_map(doc) -> dict:
    if isinstance(doc, dict) and isinstance(doc.get("vulnerabilities"), list):
        items = doc["vulnerabilities"]
    elif isinstance(doc, list):
        items = doc
    else:
        items = []
    out = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cveID") or item.get("cve") or "").upper()
        if cve:
            out[cve] = {
                "name": str(item.get("vulnerabilityName") or "")[:200],
                "ransomware": str(item.get("knownRansomwareCampaignUse") or
                                  "").lower() == "known",
            }
    return out


def epss_map(doc) -> dict:
    out = {}
    items = []
    if isinstance(doc, dict):
        if isinstance(doc.get("data"), list):
            items = doc["data"]
        elif all(isinstance(v, (int, float)) for v in doc.values()):
            return {str(k).upper(): float(v) for k, v in doc.items()}
    elif isinstance(doc, list):
        items = doc
    elif isinstance(doc, str):
        for line in doc.splitlines():
            cve, _, score = line.partition(",")
            try:
                out[cve.strip().upper()] = float(score.strip())
            except ValueError:
                continue
        return out
    for item in items:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cve") or item.get("CVE") or "").upper()
        try:
            out[cve] = float(item.get("epss") or item.get("score") or 0)
        except (TypeError, ValueError):
            continue
    return out


def score_exposure(finding: dict, kev: dict, epss: dict,
                   asset_criticality: float = 1.0) -> dict:
    evidence = finding.get("evidence") or {}
    cve = str(evidence.get("cve") or "").upper()
    cvss = float(evidence.get("cvss") or 0)
    epss_value = float(epss.get(cve) or evidence.get("epss") or 0)
    kev_hit = cve in kev or bool(evidence.get("exploit_known"))
    try:
        criticality = max(0.5, min(2.0, float(asset_criticality)))
    except (TypeError, ValueError):
        criticality = 1.0
    priority = (cvss * 6.0 + epss_value * 100.0 * 1.5 +
                (20.0 if kev_hit else 0.0)) * criticality
    priority = round(max(0.0, min(100.0, priority)), 1)
    if kev_hit and evidence.get("exploit_known"):
        priority = min(100.0, priority + 10)
    enriched = dict(finding)
    enriched["priority"] = priority
    enriched["kev"] = kev_hit
    enriched["epss"] = epss_value
    enriched["ransomware"] = bool((kev.get(cve) or {}).get("ransomware"))
    enriched["asset_criticality"] = criticality
    if kev_hit and enriched.get("severity") != "critical":
        enriched["severity"] = "high" if enriched.get("severity") == "medium" \
            else enriched.get("severity")
    return enriched


def scan(sbom_doc, feed: dict, kev_doc=None, epss_doc=None,
         asset_criticality: float = 1.0) -> dict:
    software = parse_sbom(sbom_doc)
    inv = assess.normalize_inventory({"host": "sbom", "platform": "sbom",
                                      "software": software})
    base = assess.exposure_findings(inv, feed)
    kev = kev_map(kev_doc) if kev_doc is not None else {}
    epss = epss_map(epss_doc) if epss_doc is not None else {}
    findings = [score_exposure(item, kev, epss, asset_criticality)
                for item in base]
    findings.sort(key=lambda item: (-float(item.get("priority") or 0),
                                    item.get("id", "")))
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for item in findings:
        counts[item.get("severity", "low")] = counts.get(
            item.get("severity", "low"), 0) + 1
    return {"schema": "plasma.sbom.report/1", "generated_at": _now(),
            "components": len(software), "findings": findings,
            "count": len(findings), "severity": counts,
            "kev_hits": sum(1 for item in findings if item.get("kev")),
            "top_priority": findings[0]["priority"] if findings else 0}


def save(root, report: dict, private_key=None) -> dict:
    from .assess import seal_artifact
    directory = agentstate.base(root) / "sbom"
    directory.mkdir(parents=True, exist_ok=True)
    sealed = seal_artifact(report, private_key)
    path = directory / "report.json"
    agentstate.write_json(path, sealed)
    return {"ok": True, "path": str(path), "count": report.get("count"),
            "top_priority": report.get("top_priority"),
            "sha256": sealed["integrity"]["sha256"]}


def status(root, public_key=None) -> dict:
    path = agentstate.base(root) / "sbom" / "report.json"
    if not path.exists():
        return {"ok": True, "configured": False}
    doc = agentstate.read_json(path, None)
    return {"ok": True, "configured": True,
            "valid": bool(isinstance(doc, dict) and
                          assess.verify_artifact(doc, public_key=public_key)),
            "count": doc.get("count") if isinstance(doc, dict) else None,
            "top_priority": doc.get("top_priority") if isinstance(
                doc, dict) else None,
            "kev_hits": doc.get("kev_hits") if isinstance(doc, dict) else None}
