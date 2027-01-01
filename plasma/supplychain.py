"""Supply-chain attestations, SLSA-style provenance and SBOM generation.

Creates signed in-toto-style statements over file digests, verifies them off
line against a public key, and emits CycloneDX 1.5 SBOM documents.  Nothing
is uploaded; attestations and SBOMs stay local and bounded.
"""

from __future__ import annotations

import hashlib
import time
from pathlib import Path

from . import agentstate, assess

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_SLSA = "https://slsa.dev/provenance/v1"
PREDICATE_SBOM = "https://cyclonedx.org/bom"
SCHEMA = "plasma.supply/1"


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def subjects(artifacts) -> list[dict]:
    out = []
    for item in artifacts or []:
        if isinstance(item, dict):
            name = str(item.get("name") or "")
            sha = str(item.get("sha256") or "")
            if name and len(sha) == 64:
                out.append({"name": name, "digest": {"sha256": sha.lower()}})
            continue
        path = Path(str(item))
        if not path.is_file():
            raise FileNotFoundError(f"artifact not found: {path}")
        out.append({"name": path.name,
                    "digest": {"sha256": sha256_file(path)}})
    return out


def sbom_components(packages) -> list[dict]:
    out = []
    for item in packages or []:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        component = {"type": "library", "name": name,
                     "version": str(item.get("version") or "0")}
        if item.get("vendor"):
            component["publisher"] = str(item["vendor"])[:200]
        if item.get("license"):
            component["licenses"] = [{"license": {"id": str(item["license"])}}]
        if item.get("purl"):
            component["purl"] = str(item["purl"])[:400]
        out.append(component)
    return out[:2000]


def sbom(packages, name: str = "plasma", version: str = "") -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.5",
            "version": 1,
            "metadata": {"timestamp": _now(),
                         "component": {"type": "application", "name": name,
                                       "version": version or "0.0.0"}},
            "components": sbom_components(packages)}


def build_predicate(builder: str = "", build_type: str = "plasma.local",
                    parameters: dict | None = None,
                    dependencies=None) -> dict:
    return {
        "buildDefinition": {
            "buildType": build_type,
            "externalParameters": parameters or {},
            "resolvedDependencies": dependencies or [],
        },
        "runDetails": {
            "builder": {"id": builder or "plasma-cli"},
            "metadata": {"invocationId": "inv-" + hashlib.sha256(
                f"{_now()}:{builder}".encode()).hexdigest()[:12],
                         "finishedOn": _now()},
        },
    }


def attest(artifacts, predicate=None, predicate_type=PREDICATE_SLSA,
           builder: str = "", parameters: dict | None = None,
           private_key=None) -> dict:
    statement = {
        "_type": STATEMENT_TYPE,
        "subject": subjects(artifacts),
        "predicateType": str(predicate_type),
        "predicate": predicate if isinstance(predicate, dict) else
        build_predicate(builder=builder, parameters=parameters),
    }
    if not statement["subject"]:
        raise ValueError("attestation requires at least one artifact")
    sealed = assess.seal_artifact(statement, private_key)
    return {"ok": True, "attestation": sealed,
            "subjects": len(statement["subject"]),
            "signed": bool(private_key)}


def verify(doc: dict, public_key=None, artifacts=None,
           require_signature: bool = False) -> dict:
    if not isinstance(doc, dict):
        return {"ok": False, "valid": False, "reason": "not an object"}
    statement = doc.get("attestation") if isinstance(
        doc.get("attestation"), dict) else doc
    integrity = assess.verify_artifact(statement, public_key=public_key)
    if not integrity:
        return {"ok": True, "valid": False,
                "reason": "integrity or signature check failed"}
    if require_signature and not statement.get("signature"):
        return {"ok": True, "valid": False, "reason": "signature required"}
    if statement.get("_type") != STATEMENT_TYPE:
        return {"ok": True, "valid": False, "reason": "wrong statement type"}
    subj = statement.get("subject")
    if not isinstance(subj, list) or not subj:
        return {"ok": True, "valid": False, "reason": "no subjects"}
    if artifacts is not None:
        expected = {item["name"]: item["digest"]["sha256"]
                    for item in subjects(artifacts)}
        actual = {}
        for item in subj:
            if isinstance(item, dict) and isinstance(item.get("digest"), dict):
                actual[str(item.get("name"))] = str(
                    item["digest"].get("sha256") or "")
        if expected != actual:
            return {"ok": True, "valid": False,
                    "reason": "artifact digest mismatch"}
    return {"ok": True, "valid": True, "subjects": len(subj),
            "predicate_type": statement.get("predicateType"),
            "signed": bool(statement.get("signature"))}


def save(root, doc: dict, name: str = "attestation") -> dict:
    directory = agentstate.base(root) / "supply"
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"{name}.json"
    agentstate.write_json(target, doc)
    return {"ok": True, "path": str(target),
            "bytes": target.stat().st_size}
