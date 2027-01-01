"""CLI dispatcher for the enterprise command group."""

from __future__ import annotations

import json
import shlex
from pathlib import Path

from . import (
    aigov,
    bench,
    compliance_ext,
    connectors,
    console,
    cryptostore,
    detectci,
    fleetjobs,
    identitycloud,
    k8s,
    liveresponse,
    platforms,
    policycode,
    rbac,
    signing,
    support,
    threatintel,
)

ROOT_DEFAULT = "C:\\ProgramData\\Plasma"


def _json_arg(text, default=None):
    if text in (None, ""):
        return default
    if isinstance(text, (dict, list)):
        return text
    return json.loads(str(text))


def _print(emit, result, code=0):
    emit(result)
    return code


# -- status --------------------------------------------------------------

def enterprise_status(root):
    def safe(fn):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)[:200]}
    return {
        "ok": True,
        "rbac": safe(lambda: rbac.status(root)),
        "policy": safe(lambda: policycode.status(root)),
        "connectors": safe(lambda: connectors.list_connectors(root)),
        "fleetjobs": safe(lambda: fleetjobs.stats(root)),
        "intel": safe(lambda: threatintel.status(root)),
        "compliance": safe(lambda: compliance_ext.controls(root).get("summary")),
        "k8s": safe(lambda: k8s.status(root)),
        "crypto": safe(cryptostore.status),
    }


# -- rbac ----------------------------------------------------------------

def rbac_action(args):
    action = args.action
    root = args.root
    if action == "init":
        return rbac.init(root, admin_name=args.value or args.name or "admin")
    if action == "add-user":
        return rbac.add_user(root, args.name or "user",
                             roles=args.roles or args.value or "analyst",
                             email=args.user or "", idp=args.target or "local")
    if action == "list-users":
        return rbac.list_users(root)
    if action == "assign":
        return rbac.assign_roles(root, args.target or args.name or "",
                                 args.roles or args.value or "")
    if action == "disable":
        flag = True if args.value is None else str(args.value).lower() not in (
            "false", "0", "no", "enable")
        return rbac.disable_user(root, args.target or args.name or "", flag)
    if action == "check":
        return rbac.check(root, args.target or args.token or "",
                          args.value or args.roles or "read")
    if action == "approve-check":
        return rbac.can_approve(root, args.target or args.token or "",
                                args.value or args.user or "unknown",
                                break_glass_reason=args.reason)
    if action == "login":
        return rbac.login(root, args.token or args.value or "")
    if action == "verify":
        principal = rbac.verify_session(root, args.token or args.value or "")
        return {"ok": bool(principal), "principal": principal}
    if action == "logout":
        return rbac.logout(root, args.token or args.value or "")
    if action == "sso-status":
        return rbac.sso_status(root)
    if action == "sso-set":
        extra = _json_arg(args.extra, {}) or {}
        return rbac.configure_sso(
            root, args.name or "oidc", args.value or "", args.target or "",
            args.url or "", enabled=True,
            client_secret_env=extra.get("client_secret_env", ""),
            group_roles=extra.get("group_roles"),
            default_role=extra.get("default_role", "viewer"),
            redirect_uri=extra.get("redirect_uri", ""),
            scopes=extra.get("scopes", "openid email profile"))
    if action == "scim-token":
        return rbac.set_scim_token(root)
    if action == "scim":
        data = _json_arg(Path(args.path[0]).read_text(encoding="utf-8-sig")) \
            if args.path else _json_arg(args.extra, [])
        users = data.get("Resources") if isinstance(data, dict) and \
            isinstance(data.get("Resources"), list) else data
        return rbac.scim_sync(root, users if isinstance(users, list) else [])
    if action == "breakglass":
        enable = True if args.value is None else str(args.value).lower() not in (
            "false", "0", "no", "off")
        return rbac.enable_break_glass(root, enable)
    if action == "audit-verify":
        return rbac.audit_verify(root)
    if action == "status":
        return rbac.status(root)
    return {"ok": False, "error": f"unknown rbac action: {action}"}


# -- policy --------------------------------------------------------------

def policy_action(args):
    root = args.root
    action = args.action
    files = args.path or []
    if action == "keygen":
        out = args.out or str(Path(root) / "policies" / "keys")
        result = signing.keygen(out, args.name or "plasma-policy")
        return result
    if action == "validate":
        return policycode.validate(policycode.load_bundle(files[0]))
    if action == "sign":
        bundle = policycode.load_bundle(args.file or files[0])
        signed = policycode.sign_bundle(bundle, args.private_key)
        if signed.get("ok") and args.out:
            Path(args.out).write_text(json.dumps(
                signed["bundle"], indent=2, sort_keys=True) + "\n",
                encoding="utf-8")
        return signed
    if action == "diff":
        old = policycode.load_bundle(files[0])
        new = policycode.load_bundle(files[1])
        return policycode.diff(old, new)
    if action == "resolve":
        bundle = policycode.load_bundle(args.file or files[0])
        return {"ok": True, "resolved": policycode.resolve(
            bundle, _json_arg(args.extra, {"role": args.value or "member"}))}
    if action == "apply":
        return policycode.apply(root, args.file or files[0],
                                public_key_path=args.public_key,
                                ring=args.value or None,
                                apply_config=bool(args.apply),
                                reason=args.reason or "")
    if action == "drift":
        return policycode.drift(root, public_key_path=args.public_key)
    if action == "rollback":
        return policycode.rollback(root, reason=args.reason or "")
    if action == "status":
        return policycode.status(root)
    return {"ok": False, "error": f"unknown policy action: {action}"}


# -- connectors ----------------------------------------------------------

def connector_action(args):
    root = args.root
    action = args.action
    path = connectors.config_path(root)
    if action == "list":
        return connectors.list_connectors(root)
    if action == "add":
        spec = _json_arg(args.extra, {})
        if not isinstance(spec, dict) or not spec.get("name") or not spec.get("type"):
            return {"ok": False, "error": "need --extra JSON with name and type"}
        if spec.get("type") not in connectors.TYPES:
            return {"ok": False, "error": "unsupported connector type"}
        doc = connectors.load_config(root)
        doc["connectors"] = [c for c in doc["connectors"]
                             if c.get("name") != spec["name"]]
        doc["connectors"].append(spec)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
        return {"ok": True, "connector": connectors._public(spec),
                "count": len(doc["connectors"])}
    if action == "remove":
        doc = connectors.load_config(root)
        before = len(doc["connectors"])
        doc["connectors"] = [c for c in doc["connectors"]
                             if c.get("name") != args.name]
        path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
        return {"ok": True, "removed": before - len(doc["connectors"])}
    if action in ("render", "test"):
        finding = _json_arg(args.extra, {"type": "connector_test",
                                         "score": 3, "host": "test-host",
                                         "detail": "Plasma connector test"})
        if action == "test":
            return connectors.test_connector(root, args.name or "",
                                             apply=bool(args.apply))
        doc = connectors.load_config(root)
        connector = next((c for c in doc["connectors"]
                          if c.get("name") == args.name), None)
        if not connector:
            return {"ok": False, "error": "connector not found"}
        return {"ok": True, "request": connectors.render(connector, finding)}
    if action == "send":
        finding = _json_arg(Path(args.path[0]).read_text(encoding="utf-8-sig")) \
            if args.path else _json_arg(args.extra, {})
        return connectors.send(root, args.name or "", finding,
                               apply=bool(args.apply))
    if action == "spool":
        return connectors.spool_status(root)
    if action == "flush":
        return connectors.flush(root, connector_name=args.name or None,
                                limit=int(args.limit))
    if action == "export":
        raw = Path(args.path[0]).read_text(encoding="utf-8-sig") if args.path \
            else ""
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            doc = [json.loads(line) for line in raw.splitlines() if line.strip()]
        findings = doc.get("findings") if isinstance(doc, dict) else doc
        results = []
        for finding in (findings or [])[:50]:
            results.append(connectors.send(root, args.name or "", finding,
                                           apply=bool(args.apply)))
        return {"ok": all(item.get("ok") for item in results),
                "sent": len(results), "results": results}
    return {"ok": False, "error": f"unknown connector action: {action}"}


# -- fleet jobs ----------------------------------------------------------

def fleetjob_action(args):
    root = args.root
    action = args.action
    if action == "submit":
        extra = _json_arg(args.extra, {})
        command = shlex.split(args.command) if args.command else \
            extra.get("command") or []
        targets = []
        if args.targets:
            targets += [p.strip() for p in args.targets.split(",") if p.strip()]
        if args.target:
            targets.append(args.target)
        if not targets:
            targets = extra.get("targets") or []
        groups = args.group or extra.get("group")
        tags = args.tags.split(",") if args.tags else extra.get("tags") or []
        window = _json_arg(args.maintenance_window,
                           extra.get("maintenance_window"))
        return fleetjobs.submit(
            root, kind=args.value or extra.get("kind") or "local",
            command=command, inventory=args.inventory or
            extra.get("inventory"), targets=targets, group=groups,
            idempotency_key=args.idempotency_key or
            extra.get("idempotency_key"),
            max_attempts=int(args.max_attempts), timeout=int(args.timeout),
            maintenance_window=window, tags=tags)
    if action == "status":
        return fleetjobs.status(root, args.name or args.target or "")
    if action == "list":
        return fleetjobs.list_jobs(root, status_filter=args.value or None,
                                   limit=int(args.limit))
    if action == "cancel":
        return fleetjobs.cancel(root, args.name or args.target or "")
    if action == "retry":
        return fleetjobs.retry(root, args.name or args.target or "")
    if action == "run":
        return fleetjobs.run_until_empty(
            root, max_jobs=int(args.limit),
            tags=args.tags.split(",") if args.tags else None)
    if action == "heartbeat":
        return fleetjobs.heartbeat(root, args.name or args.target or "",
                                   args.value or "worker",
                                   seconds=int(args.timeout))
    if action == "stats":
        return fleetjobs.stats(root)
    return {"ok": False, "error": f"unknown fleetjob action: {action}"}


# -- live response -------------------------------------------------------

def live_action(args):
    root = args.root
    action = args.action
    paths = args.path or []
    if action == "quarantine":
        return liveresponse.quarantine(root, paths[0] if paths else args.value,
                                       args.reason or "", apply=bool(args.apply),
                                       case=args.case)
    if action == "restore":
        return liveresponse.restore(root, args.value or args.name or "",
                                    apply=bool(args.apply))
    if action == "list":
        return liveresponse.quarantine_list(root)
    if action == "persistence":
        return liveresponse.rollback_persistence(
            root, args.name or "registry_run", args.target or args.value or "",
            apply=bool(args.apply), reason=args.reason or "")
    if action == "device":
        allow = str(args.value or "status").lower()
        if allow == "status":
            return liveresponse.device_policy(root, "status")
        return liveresponse.device_policy(
            root, "set", allow_usb=args.allow_usb if getattr(
                args, "allow_usb", None) is not None else allow in (
                    "allow", "true", "on"), apply=bool(args.apply),
            reason=args.reason or "")
    if action == "collect":
        return liveresponse.collect_evidence(
            root, args.case or "case", paths, apply=bool(args.apply),
            dest=args.out, max_bytes=int(args.max_bytes))
    if action == "verify-evidence":
        return liveresponse.verify_evidence(paths[0] if paths else args.value)
    return {"ok": False, "error": f"unknown live action: {action}"}


# -- threat intel --------------------------------------------------------

def intel_action(args):
    root = args.root
    action = args.action
    paths = args.path or []
    if action in ("import-stix", "import-misp", "import-plain"):
        raw = Path(paths[0] if paths else args.value).read_text(
            encoding="utf-8-sig")
        if action == "import-stix":
            items = threatintel.parse_stix(json.loads(raw))
        elif action == "import-misp":
            items = threatintel.parse_misp(json.loads(raw))
        else:
            items = threatintel.parse_plain(raw, source="manual")
        return threatintel.import_indicators(
            root, items, source=action.split("-", 1)[1],
            private_key=args.private_key)
    if action == "status":
        return threatintel.status(root, public_key=args.public_key)
    if action == "match":
        from .query import _load_rows
        rows = _load_rows(args.events, max_rows=int(args.limit) or 5000)
        return threatintel.match_rows(rows, root, limit=int(args.limit) or 50)
    if action == "export-blocklist":
        return threatintel.export_blocklist(root)
    if action == "fetch-taxii":
        result = threatintel.fetch_taxii(
            args.url or "", args.collection or None,
            token_env=args.value or "TAXII_TOKEN")
        if result.get("ok") and args.apply:
            result["import"] = threatintel.import_indicators(
                root, result.get("items") or [], source="taxii",
                private_key=args.private_key)
        return result
    return {"ok": False, "error": f"unknown intel action: {action}"}


# -- cloud identity ------------------------------------------------------

def cloud_action(args):
    root = args.root
    action = args.action
    paths = args.path or []
    if action == "ingest":
        return identitycloud.ingest_file(
            root, args.name or "entra", paths[0] if paths else args.value,
            out_events=args.events if args.events and args.events != (
                "C:\\ProgramData\\Plasma\\data\\events.jsonl") else None,
            max_rows=int(args.limit) or 5000)
    if action == "normalize":
        raw = json.loads(Path(paths[0] if paths else args.value).read_text(
            encoding="utf-8-sig"))
        return identitycloud.normalize(args.name or "entra", raw)
    if action == "summary":
        raw = json.loads(Path(paths[0] if paths else args.value).read_text(
            encoding="utf-8-sig"))
        result = identitycloud.normalize(args.name or "entra", raw)
        return {**identitycloud.summary(result.get("rows") or []),
                "ok": result.get("ok"), "skipped": result.get("skipped")}
    return {"ok": False, "error": f"unknown cloud action: {action}"}


# -- compliance ----------------------------------------------------------

def compliance_action(args):
    root = args.root
    action = args.action
    if action == "controls":
        return compliance_ext.controls(root)
    if action == "worm-export":
        frameworks = None
        if args.value:
            frameworks = [part.strip() for part in args.value.split(",")
                          if part.strip()]
        return compliance_ext.worm_export(root, frameworks=frameworks,
                                          private_key=args.private_key,
                                          case=args.case)
    if action == "worm-verify":
        return compliance_ext.worm_verify(root, public_key=args.public_key)
    if action == "legalhold":
        enable = True if args.value is None else str(args.value).lower() not in (
            "false", "0", "no", "off", "release")
        return compliance_ext.set_legal_hold(root, args.case or args.name or "",
                                             enable=enable,
                                             reason=args.reason or "")
    if action == "retention":
        return compliance_ext.retention_purge(
            root, days=int(args.days), apply=bool(args.apply))
    return {"ok": False, "error": f"unknown compliance action: {action}"}


# -- crypto / airgap -----------------------------------------------------

def crypto_action(args):
    action = args.action
    paths = args.path or []
    if action == "keygen":
        return cryptostore.generate_key(args.out or args.value)
    if action == "encrypt":
        return cryptostore.encrypt_file(paths[0] if paths else args.value,
                                        dest=args.out,
                                        key_file=args.key_file)
    if action == "decrypt":
        return cryptostore.decrypt_file(paths[0] if paths else args.value,
                                        dest=args.out,
                                        key_file=args.key_file)
    if action == "status":
        return cryptostore.status()
    if action == "airgap-create":
        return cryptostore.airgap_create(paths, args.out,
                                         private_key=args.private_key)
    if action == "airgap-verify":
        return cryptostore.airgap_verify(paths[0] if paths else args.value,
                                         public_key=args.public_key)
    return {"ok": False, "error": f"unknown crypto action: {action}"}


# -- kubernetes ----------------------------------------------------------

def k8s_action(args):
    root = args.root
    action = args.action
    paths = args.path or []
    if action == "policy-show":
        return {"ok": True, "policy": k8s.load_policy(root)}
    if action == "manifests":
        if not args.out:
            return {"ok": False, "error": "pass --out DIR"}
        policy = {**k8s.load_policy(root), **(_json_arg(args.extra, {}) or {})}
        return k8s.write_manifests(args.out, policy,
                                   image=args.value or "plasma:2.1.0",
                                   namespace=args.name or "plasma-system")
    if action == "policy-set":
        doc = _json_arg(args.extra, {})
        current = k8s.load_policy(root)
        if isinstance(doc, dict):
            current.update(doc)
        return k8s.save_policy(root, current)
    if action in ("validate", "admission"):
        review = json.loads(Path(paths[0] if paths else args.value).read_text(
            encoding="utf-8-sig"))
        if isinstance(review, dict) and "request" not in review:
            review = {"request": {"uid": args.name or "local", "object": review,
                                  "namespace": args.value or "default"}}
        return k8s.admission_review(review, k8s.load_policy(root))
    if action == "serve":
        k8s.serve_admission(root, args.host or "127.0.0.1",
                            int(args.port), args.cert, args.tls_key)
        return {"ok": True, "serving": True}
    if action == "runtime-ingest":
        doc = json.loads(Path(paths[0] if paths else args.value).read_text(
            encoding="utf-8-sig"))
        result = k8s.runtime_ingest(doc, host=args.name or "k8s-cluster")
        if args.apply and result.get("rows"):
            from . import identitycloud
            identitycloud.append_rows(args.events, result["rows"])
            result["written"] = len(result["rows"])
        return result
    if action == "verify-provenance":
        if not paths:
            return {"ok": False, "error": "pass the provenance JSON with --path"}
        prov = json.loads(Path(paths[0]).read_text(encoding="utf-8-sig"))
        registry_digest = None
        if args.apply:
            fetched = k8s.registry_manifest_digest(args.value or "")
            if not fetched.get("ok"):
                return fetched
            registry_digest = fetched["digest"]
        return k8s.verify_provenance(args.value or "", prov,
                                     args.public_key, registry_digest)
    if action == "sign-provenance":
        doc = json.loads(Path(paths[0] if paths else args.value).read_text(
            encoding="utf-8-sig"))
        signed = k8s.sign_provenance(doc, args.private_key)
        if args.out:
            Path(args.out).write_text(json.dumps(signed, indent=2) + "\n",
                                      encoding="utf-8")
        return {"ok": True, "provenance": signed}
    if action == "manifest-digest":
        return k8s.registry_manifest_digest(args.value or "")
    if action == "status":
        return k8s.status(root)
    return {"ok": False, "error": f"unknown k8s action: {action}"}


# -- support / observability --------------------------------------------

def support_action(args):
    root = args.root
    action = args.action
    if action == "metrics":
        return support.metrics(root)
    if action == "diagnostics":
        return support.diagnostics(root, out=args.out)
    if action == "preflight":
        return support.preflight(root)
    if action == "slo":
        try:
            max_age = float(args.value) if args.value else 60.0
        except ValueError:
            max_age = 60.0
        return support.slo(root, max_age_minutes=max_age)
    return {"ok": False, "error": f"unknown support action: {action}"}


# -- AI governance -------------------------------------------------------

def aigov_action(args):
    root = args.root
    action = args.action
    if action == "register":
        allowed = [part.strip() for part in (args.allowed_tools or
                                             args.value or "").split(",")
                   if part.strip()]
        return aigov.register(
            root, args.name or "", name=args.display_name or args.name or "",
            owner=args.owner or "", allowed_tools=allowed,
            denied_tools=[p.strip() for p in (args.denied_tools or "").split(",")
                          if p.strip()],
            autonomy=args.autonomy or "read", model=args.model or "")
    if action == "list":
        return aigov.list_agents(root)
    if action == "revoke":
        return aigov.revoke(root, args.name or "", True)
    if action == "evaluate":
        return aigov.evaluate(root, args.name or "", args.value or "",
                              _json_arg(args.extra, {}))
    if action == "redteam":
        return aigov.redteam(root)
    return {"ok": False, "error": f"unknown aigov action: {action}"}


# -- platform ------------------------------------------------------------

def platform_action(args):
    root = args.root
    action = args.action
    paths = args.path or []
    if action == "parse":
        text = Path(paths[0] if paths else args.value).read_text(
            encoding="utf-8", errors="replace")
        return platforms.parse_text(args.name or "linux", text,
                                    host=args.target or None)
    if action == "snapshot":
        from . import native
        return native.collect_processes()
    if action == "collect":
        from . import native
        return native.collect(root,
                              events_path=args.events if args.events and
                              args.events != "C:\\ProgramData\\Plasma\\data\\events.jsonl"
                              else None,
                              apply=bool(args.apply),
                              host=args.target or None)
    if action == "ingest":
        return platforms.ingest_file(root, args.name or "linux",
                                     paths[0] if paths else args.value,
                                     out_events=args.events if args.events and
                                     args.events != "C:\\ProgramData\\Plasma\\data\\events.jsonl"
                                     else None)
    return {"ok": False, "error": f"unknown platform action: {action}"}


# -- bench ---------------------------------------------------------------

def bench_action(args):
    root = args.root
    action = args.action
    facts = _json_arg(args.extra, None)
    paths = args.path or []
    if action in ("cis", "stig"):
        if paths:
            facts = json.loads(Path(paths[0]).read_text(encoding="utf-8-sig"))
        return bench.assess(root, framework=action, facts=facts)
    if action == "exposure":
        doc = json.loads(Path(paths[0] if paths else args.value).read_text(
            encoding="utf-8-sig"))
        return bench.patch_exposure(doc.get("patches") or [],
                                    doc.get("vulnerabilities") or [])
    if action == "backup":
        if paths:
            facts = json.loads(Path(paths[0]).read_text(encoding="utf-8-sig"))
        return bench.backup_check(root, facts=facts)
    return {"ok": False, "error": f"unknown bench action: {action}"}


# -- detection CI --------------------------------------------------------

def detectci_action(args):
    action = args.action
    paths = args.path or []
    if action == "validate-sigma":
        return detectci.validate_sigma(paths[0] if paths else args.value)
    if action == "validate-rules":
        return detectci.validate_tap_rules(paths[0] if paths else args.value)
    if action == "shadow":
        from .query import _load_rows
        rows = _load_rows(args.events, max_rows=int(args.limit) or 5000)
        return detectci.shadow(rows, paths[0] if paths else args.value)
    if action == "test":
        if len(paths) < 2:
            return {"ok": False, "error": "pass --path RULES --path FIXTURES"}
        return detectci.test_file(paths[0], paths[1])
    if action == "coverage":
        return detectci.coverage_report()
    return {"ok": False, "error": f"unknown detectci action: {action}"}


HANDLERS = {
    "rbac": rbac_action,
    "policy": policy_action,
    "connector": connector_action,
    "fleetjob": fleetjob_action,
    "live": live_action,
    "intel": intel_action,
    "cloud": cloud_action,
    "compliance": compliance_action,
    "crypto": crypto_action,
    "k8s": k8s_action,
    "support": support_action,
    "aigov": aigov_action,
    "platform": platform_action,
    "bench": bench_action,
    "detectci": detectci_action,
}


def run(args, emit):
    try:
        if args.enterprise_command == "status":
            return _print(emit, enterprise_status(args.root), 0)
        if args.enterprise_command == "console":
            emit({"ok": True, "console": f"http://{args.host or '127.0.0.1'}:"
                                         f"{args.port}",
                  "note": "serving; Ctrl-C to stop"})
            console.serve(args.root, args.host or "127.0.0.1",
                          int(args.port), args.cert, args.tls_key)
            return 0
        handler = HANDLERS.get(args.enterprise_command)
        if not handler:
            return _print(emit, {"ok": False, "error": "unknown command"}, 1)
        result = handler(args)
        return _print(emit, result, 0 if isinstance(result, dict) and
                      result.get("ok") is not False else 1)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        return _print(emit, {"ok": False, "error": f"{type(exc).__name__}: "
                                                      f"{exc}"[:400]}, 1)
    except KeyboardInterrupt:
        return 0
