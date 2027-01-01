"""Kubernetes admission control, runtime sensor and image provenance.

The admission webhook is a small HTTPS server compatible with Kubernetes
AdmissionReview v1.  It denies privileged/host-namespace workloads, hostPath
mounts, untrusted registries and mutable tags according to a policy.  Image
provenance verifies a signed SLSA-style attestation against the image
digest, optionally fetching the registry manifest digest directly.

The runtime sensor normalises Kubernetes audit events into bounded Plasma
rows and findings.  No raw audit lake is stored.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import ssl
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import agentstate, signing

POLICY_FILE = "k8s-policy.json"
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
REGISTRY_HOST_RE = re.compile(r"^[a-z0-9.-]+(?::\d+)?(?:/|$)")

DEFAULT_POLICY = {
    "schema": "plasma.k8s.policy/1",
    "enforce": True,
    "exempt_namespaces": ["kube-system", "kube-public"],
    "allowed_registries": [],
    "require_digest": True,
    "forbid_latest": True,
    "require_non_root": True,
    "forbid_privileged": True,
    "forbid_host_namespaces": True,
    "forbid_host_path": True,
    "require_limits": False,
    "drop_all_capabilities": False,
    "require_read_only_root": False,
    "require_signature": False,
    "trusted_public_key": "",
}


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def policy_path(root) -> Path:
    return agentstate.base(root) / POLICY_FILE


def default_policy() -> dict:
    return dict(DEFAULT_POLICY)


def load_policy(root) -> dict:
    doc = agentstate.read_json(policy_path(root), None)
    if isinstance(doc, dict):
        merged = default_policy()
        merged.update({key: value for key, value in doc.items()
                       if key in DEFAULT_POLICY})
        return merged
    return default_policy()


def save_policy(root, policy: dict) -> dict:
    clean = default_policy()
    clean.update({key: value for key, value in policy.items()
                  if key in DEFAULT_POLICY})
    if not isinstance(clean.get("allowed_registries"), list):
        return {"ok": False, "error": "allowed_registries must be a list"}
    for key in ("enforce", "require_digest", "forbid_latest",
                "require_non_root", "forbid_privileged",
                "forbid_host_namespaces", "forbid_host_path",
                "require_limits", "drop_all_capabilities",
                "require_read_only_root", "require_signature"):
        clean[key] = bool(clean.get(key))
    clean["schema"] = "plasma.k8s.policy/1"
    clean["updated_at"] = _now()
    agentstate.write_json(policy_path(root), clean)
    return {"ok": True, "policy": clean}


def _containers(pod: dict):
    spec = pod.get("spec") if isinstance(pod.get("spec"), dict) else {}
    for key in ("containers", "initContainers", "ephemeralContainers"):
        for item in spec.get(key) or []:
            if isinstance(item, dict):
                yield key, item


def _pod_sec(pod: dict) -> dict:
    spec = pod.get("spec") if isinstance(pod.get("spec"), dict) else {}
    return spec.get("securityContext") if isinstance(
        spec.get("securityContext"), dict) else {}


def validate_pod(pod: dict, policy: dict | None = None,
                 namespace: str = "default") -> dict:
    policy = {**default_policy(), **(policy or {})}
    violations: list[str] = []
    warnings: list[str] = []
    if namespace in (policy.get("exempt_namespaces") or []):
        return {"allowed": True, "violations": [], "warnings": ["exempt namespace"]}
    spec = pod.get("spec") if isinstance(pod.get("spec"), dict) else {}
    pod_sec = _pod_sec(pod)
    if policy.get("forbid_host_namespaces"):
        for field in ("hostNetwork", "hostPID", "hostIPC"):
            if spec.get(field):
                violations.append(f"host namespace enabled: {field}")
    if policy.get("forbid_host_path"):
        for volume in spec.get("volumes") or []:
            if isinstance(volume, dict) and "hostPath" in volume:
                violations.append(
                    f"hostPath volume forbidden: {volume.get('name')}")
    registries = [str(r).lower().rstrip("/") for r in
                  (policy.get("allowed_registries") or [])]
    pod_non_root = pod_sec.get("runAsNonRoot")
    for container_kind, container in _containers(pod):
        name = str(container.get("name") or "unnamed")
        image = str(container.get("image") or "")
        if not image:
            violations.append(f"{container_kind}/{name}: image is required")
            continue
        low = image.lower()
        if policy.get("forbid_latest") and "@sha256:" not in low:
            last = low.rsplit("/", 1)[-1]
            if ":" not in last or last.endswith(":latest"):
                violations.append(
                    f"{container_kind}/{name}: mutable latest tag")
        if policy.get("require_digest") and not DIGEST_RE.search(low):
            violations.append(
                f"{container_kind}/{name}: image digest @sha256 required")
        if registries and not any(
                low.startswith(prefix + "/") or low == prefix
                for prefix in registries):
            violations.append(
                f"{container_kind}/{name}: registry not allowed ({image})")
        sec = container.get("securityContext") if isinstance(
            container.get("securityContext"), dict) else {}
        if policy.get("forbid_privileged") and sec.get("privileged") is True:
            violations.append(f"{container_kind}/{name}: privileged container")
        if policy.get("require_non_root"):
            value = sec.get("runAsNonRoot")
            effective = value if value is not None else pod_non_root
            if effective is not True:
                violations.append(
                    f"{container_kind}/{name}: runAsNonRoot must be true")
            if sec.get("runAsUser") == 0 or pod_sec.get("runAsUser") == 0:
                violations.append(f"{container_kind}/{name}: runAsUser 0")
        if policy.get("require_read_only_root") and \
                sec.get("readOnlyRootFilesystem") is not True:
            violations.append(
                f"{container_kind}/{name}: readOnlyRootFilesystem required")
        if policy.get("drop_all_capabilities"):
            caps = sec.get("capabilities") if isinstance(
                sec.get("capabilities"), dict) else {}
            dropped = [str(item).upper() for item in (caps.get("drop") or [])]
            if "ALL" not in dropped:
                violations.append(f"{container_kind}/{name}: must drop ALL caps")
        if policy.get("require_limits"):
            limits = container.get("resources", {}).get("limits") if isinstance(
                container.get("resources"), dict) else None
            if not isinstance(limits, dict) or not limits:
                violations.append(f"{container_kind}/{name}: resource limits required")
    if policy.get("require_signature"):
        annotations = pod.get("metadata", {}).get("annotations", {}) if isinstance(
            pod.get("metadata"), dict) else {}
        if annotations.get("plasma.io/provenance-verified") != "true":
            violations.append("signed image provenance is required")
    if policy.get("enforce", True):
        return {"allowed": not violations, "violations": violations,
                "warnings": warnings}
    return {"allowed": True, "violations": violations, "warnings": warnings}


def admission_review(review: dict, policy: dict | None = None) -> dict:
    request = review.get("request") if isinstance(review, dict) else None
    if not isinstance(request, dict):
        return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
                "response": {"uid": "", "allowed": False,
                             "status": {"message": "malformed AdmissionReview"}}}
    uid = str(request.get("uid") or "")
    obj = request.get("object") if isinstance(request.get("object"), dict) else {}
    if obj.get("kind") == "Pod":
        pod = obj
    else:
        pod = {"metadata": obj.get("metadata") or {},
               "spec": obj.get("spec") or {}}
    namespace = str(request.get("namespace") or
                    (pod.get("metadata") or {}).get("namespace") or "default")
    verdict = validate_pod(pod, policy, namespace)
    response = {
        "uid": uid,
        "allowed": bool(verdict["allowed"]),
        "warnings": verdict.get("warnings") or [],
    }
    if not verdict["allowed"]:
        response["status"] = {
            "code": 403,
            "reason": "Forbidden",
            "message": "Plasma admission denied: " +
                       "; ".join(verdict["violations"])[:1500],
        }
    elif verdict.get("violations"):
        response["warnings"] = list(verdict["violations"])[:20] + \
            list(response["warnings"])
    return {"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
            "response": response}


def make_admission_handler(root, policy=None):
    policy_state = {"policy": policy or load_policy(root)}
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            if self.path in ("/healthz", "/"):
                body = json.dumps({"ok": True, "service": "plasma-k8s-admission",
                                   "version": "1.40"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_error(404)

        def do_POST(self):
            if self.path not in ("/validate", "/admission"):
                self.send_error(404)
                return
            length = int(self.headers.get("Content-Length") or 0)
            if length > 4 * 1024 * 1024:
                self.send_error(413)
                return
            try:
                review = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self.send_error(400)
                return
            with lock:
                result = admission_review(review, policy_state["policy"])
            body = json.dumps(result).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def make_admission_server(root, host: str = "127.0.0.1", port: int = 8443,
                          cert: str | None = None, key: str | None = None,
                          policy: dict | None = None):
    server = ThreadingHTTPServer((host, int(port)),
                                 make_admission_handler(root, policy))
    if cert and key:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    return server


def serve_admission(root, host: str = "127.0.0.1", port: int = 8443,
                    cert: str | None = None, key: str | None = None) -> None:
    if not cert or not key:
        raise ValueError("admission webhook requires --cert and --key")
    server = make_admission_server(root, host, port, cert, key)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def runtime_ingest(doc, host: str = "k8s-cluster") -> dict:
    """Normalise Kubernetes audit EventList/Event objects and detect signals."""
    if isinstance(doc, dict) and isinstance(doc.get("items"), list):
        items = doc["items"]
    elif isinstance(doc, dict) and isinstance(doc.get("events"), list):
        items = doc["events"]
    elif isinstance(doc, list):
        items = doc
    else:
        items = [doc] if isinstance(doc, dict) else []
    rows, findings = [], []
    for event in items[:5000]:
        if not isinstance(event, dict):
            continue
        verb = str(event.get("verb") or "")
        user_obj = event.get("user") if isinstance(event.get("user"), dict) else {}
        user = str(user_obj.get("username") or "")
        source_ips = event.get("sourceIPs") or []
        src_ip = str(source_ips[0]) if source_ips else ""
        obj_ref = event.get("objectRef") if isinstance(
            event.get("objectRef"), dict) else {}
        resource = str(obj_ref.get("resource") or "")
        subresource = str(obj_ref.get("subresource") or "")
        namespace = str(obj_ref.get("namespace") or "")
        name = str(obj_ref.get("name") or "")
        uri = str(event.get("requestURI") or "")
        status = event.get("responseStatus") if isinstance(
            event.get("responseStatus"), dict) else {}
        code = status.get("code", 0)
        ts = str(event.get("stageTimestamp") or event.get("requestReceivedTimestamp")
                 or _now())
        row = {
            "ts": ts, "host": host, "kind": "cloud", "event_id": 0,
            "source": "k8s-audit", "user": user, "src_ip": src_ip,
            "process": f"k8s:{verb}:{resource}"[:120],
            "description": (f"k8s {verb} {resource}/{subresource} "
                            f"namespace={namespace} name={name} user={user} "
                            f"code={code} uri={uri[:160]}"),
            "action": f"{verb}:{resource}/{subresource}".strip("/"),
            "namespace": namespace, "resource": resource,
            "resource_name": name, "success": int(code or 0) < 400,
            "uri": uri[:300],
        }
        rows.append(row)
        signal = None
        if resource == "pods" and subresource == "exec" and verb == "create":
            signal = ("k8s_exec", 8, "kubectl exec into a pod")
        elif verb in ("create", "update") and resource in (
                "clusterrolebindings", "rolebindings", "roles",
                "clusterroles") and "system:" not in user:
            signal = ("k8s_rbac_change", 8, "RBAC change")
        elif user in ("system:anonymous", "") and verb in ("create", "delete"):
            signal = ("k8s_anonymous_write", 9, "anonymous write")
        elif resource in ("secrets", "serviceaccounts/token") and verb in (
                "get", "list", "create"):
            signal = ("k8s_secret_access", 6, "secret access")
        if signal:
            kind, score, detail = signal
            findings.append({
                "type": kind, "key": f"{kind}:{user}:{namespace}/{name}",
                "score": score, "user": user, "src_ip": src_ip,
                "namespace": namespace, "resource": resource,
                "detail": f"{detail}: {verb} {resource}/{subresource} "
                          f"{namespace}/{name} by {user or 'anonymous'}",
            })
    return {"ok": True, "rows": rows, "count": len(rows),
            "findings": findings, "findings_count": len(findings)}


def parse_image(ref: str) -> dict:
    text = str(ref or "").strip()
    digest = None
    if "@" in text:
        text, digest = text.rsplit("@", 1)
    tag = None
    last = text.rsplit("/", 1)[-1]
    registry = "docker.io"
    if "/" in text and ("." in text.split("/", 1)[0] or ":" in
                        text.split("/", 1)[0]):
        registry, text = text.split("/", 1)
    if ":" in last:
        tag = last.rsplit(":", 1)[1]
    return {"registry": registry, "repository": text, "tag": tag,
            "digest": digest, "raw": str(ref)}


def verify_provenance(image_ref: str, provenance: dict,
                      public_key_path, registry_digest: str | None = None) -> dict:
    image = parse_image(image_ref)
    if not signing.verify(provenance, public_key_path, field="signature"):
        return {"ok": False, "error": "provenance signature invalid"}
    claimed = str(provenance.get("subject_digest") or "")
    actual = image.get("digest")
    if registry_digest:
        if registry_digest != actual and actual:
            return {"ok": False, "error": "image ref digest differs from "
                                          "registry manifest digest"}
        actual = registry_digest
    if not actual:
        return {"ok": False, "error": "image reference must pin @sha256 digest"}
    if not actual.startswith("sha256:") or len(actual) != 71:
        return {"ok": False, "error": "invalid image digest"}
    if claimed != actual:
        return {"ok": False, "error": "provenance subject_digest does not "
                                      "match image digest",
                "expected": actual, "claimed": claimed}
    subject = str(provenance.get("image") or "")
    if subject and subject not in (image_ref, image["repository"], image["raw"]) \
            and subject.split("@", 1)[0] not in (
                image["repository"], image["raw"].split("@", 1)[0]):
        return {"ok": False, "error": "provenance image repository differs"}
    return {
        "ok": True, "image": image_ref, "digest": actual,
        "predicate_type": provenance.get("predicate_type"),
        "builder": provenance.get("builder"),
        "materials": len(provenance.get("materials") or []),
        "signature_valid": True,
    }


def registry_manifest_digest(image_ref: str, transport=None,
                             token_env: str = "K8S_REGISTRY_TOKEN",
                             timeout: int = 15) -> dict:
    image = parse_image(image_ref)
    registry = image["registry"]
    repo = image["repository"]
    reference = image["digest"] or image["tag"] or "latest"
    scheme = "http" if registry.startswith(("127.0.0.1", "localhost")) else "https"
    url = f"{scheme}://{registry}/v2/{repo}/manifests/{reference}"
    headers = {"Accept": "application/vnd.oci.image.manifest.v1+json, "
                         "application/vnd.docker.distribution.manifest.v2+json"}
    token = os.environ.get(token_env)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if transport is None:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in ("http", "https"):
            return {"ok": False, "error": "registry URL must be http(s)"}
        request = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as resp:  # nosec B310
                raw = resp.read(4 * 1024 * 1024)
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)[:300]}
    else:
        result = transport(url, headers)
        if isinstance(result, tuple):
            status_code, raw = result
            if not 200 <= int(status_code) < 300:
                return {"ok": False, "error": f"registry status {status_code}"}
        else:
            raw = result
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    return {"ok": True, "digest": digest, "url": url,
            "size": len(raw)}


def sign_provenance(doc: dict, private_key_path) -> dict:
    return signing.seal(doc, private_key_path, field="signature")


def status(root) -> dict:
    policy = load_policy(root)
    return {"ok": True, "policy": policy,
            "enforce": policy.get("enforce"),
            "admission_ready": True}

def manifests(policy: dict | None = None, image: str = "plasma:2.1.0",
              namespace: str = "plasma-system") -> dict:
    """Render production Kubernetes manifests for the admission webhook."""
    policy = {**default_policy(), **(policy or {})}
    policy_json = json.dumps(policy, indent=2, sort_keys=True)
    deployment = f"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: plasma-admission
  namespace: {namespace}
  labels: {{app: plasma-admission}}
spec:
  replicas: 2
  selector:
    matchLabels: {{app: plasma-admission}}
  template:
    metadata:
      labels: {{app: plasma-admission}}
    spec:
      serviceAccountName: plasma-admission
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        seccompProfile: {{type: RuntimeDefault}}
      containers:
        - name: admission
          image: {image}
          imagePullPolicy: IfNotPresent
          args:
            - enterprise
            - k8s
            - --action
            - serve
            - --host
            - 0.0.0.0
            - --port
            - "8443"
            - --root
            - /var/lib/plasma
            - --cert
            - /tls/tls.crt
            - --tls-key
            - /tls/tls.key
          ports:
            - containerPort: 8443
              name: https
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          volumeMounts:
            - name: tls
              mountPath: /tls
              readOnly: true
            - name: state
              mountPath: /var/lib/plasma
          resources:
            requests: {{cpu: 100m, memory: 128Mi}}
            limits: {{cpu: 500m, memory: 256Mi}}
          livenessProbe:
            httpGet: {{path: /healthz, port: 8443, scheme: HTTPS}}
            initialDelaySeconds: 10
          readinessProbe:
            httpGet: {{path: /healthz, port: 8443, scheme: HTTPS}}
            initialDelaySeconds: 5
      volumes:
        - name: tls
          secret:
            secretName: plasma-admission-tls
        - name: state
          emptyDir: {{}}
---
apiVersion: v1
kind: Service
metadata:
  name: plasma-admission
  namespace: {namespace}
spec:
  selector: {{app: plasma-admission}}
  ports:
    - port: 443
      targetPort: 8443
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: plasma-admission
  namespace: {namespace}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: plasma-k8s-policy
  namespace: {namespace}
data:
  policy.json: |
{chr(10).join("    " + line for line in policy_json.splitlines())}
"""
    webhook = f"""apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: plasma-admission
webhooks:
  - name: pods.plasma.example
    admissionReviewVersions: ["v1"]
    sideEffects: None
    failurePolicy: Fail
    matchPolicy: Equivalent
    timeoutSeconds: 5
    clientConfig:
      service:
        name: plasma-admission
        namespace: {namespace}
        path: /validate
        port: 443
      caBundle: REPLACE_WITH_BASE64_CA
    rules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pods"]
        scope: Namespaced
    namespaceSelector:
      matchExpressions:
        - key: kubernetes.io/metadata.name
          operator: NotIn
          values: ["kube-system", "kube-public"]
"""
    return {"namespace.yaml": f"""apiVersion: v1
kind: Namespace
metadata:
  name: {namespace}
""", "deployment.yaml": deployment, "webhook.yaml": webhook,
            "kustomization.yaml": """resources:
  - namespace.yaml
  - deployment.yaml
  - webhook.yaml
"""}


def write_manifests(out_dir, policy: dict | None = None,
                    image: str = "plasma:2.1.0",
                    namespace: str = "plasma-system") -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    files = manifests(policy, image=image, namespace=namespace)
    written = []
    for name, body in files.items():
        target = out / name
        target.write_text(body, encoding="utf-8")
        written.append(str(target))
    return {"ok": True, "directory": str(out), "files": written}

