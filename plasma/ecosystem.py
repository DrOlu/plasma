"""Deployment templates and a signed local plugin/package catalog.

Generates Terraform, Ansible, Helm and GitHub Actions templates for Plasma
and manages an offline, hash-sealed catalog of plugin/connector/detection
packages.  Catalog installs verify every file digest before copying.
"""

from __future__ import annotations

import shutil
from pathlib import Path, PurePosixPath

from . import agentstate, assess, supplychain

SCHEMA = "plasma.ecosystem.catalog/1"
MAX_PACKAGES = 200
MAX_FILES = 100


def _terraform() -> str:
    return """variable "region" {
  type    = string
  default = "us-east-1"
}

variable "instance_type" {
  type    = string
  default = "t3.medium"
}

variable "name" {
  type    = string
  default = "plasma-management"
}

data "aws_ami" "windows" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["Windows_Server-2022-English-Full-Base-*"]
  }
}

resource "aws_security_group" "plasma" {
  name        = "${var.name}-sg"
  description = "Plasma management plane; restrict ingress to your admin CIDR"
  ingress {
    description = "Management API (TLS)"
    from_port   = 8443
    to_port     = 8443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Name = var.name }
}

resource "aws_instance" "plasma" {
  ami                    = data.aws_ami.windows.id
  instance_type          = var.instance_type
  vpc_security_group_ids = [aws_security_group.plasma.id]
  metadata_options {
    http_tokens = "required"
  }
  root_block_device {
    encrypted = true
  }
  tags = { Name = var.name, Product = "Plasma" }
}

output "instance_id" {
  value = aws_instance.plasma.id
}
"""


def _ansible() -> str:
    return """---
- name: Install and configure Plasma on Windows endpoints
  hosts: plasma_windows
  gather_facts: false
  vars:
    plasma_source: "C:\\\\Install\\\\plasma-setup.exe"
  tasks:
    - name: Ensure Plasma directory exists
      ansible.windows.win_file:
        path: C:\\ProgramData\\Plasma
        state: directory
    - name: Install Plasma
      ansible.windows.win_package:
        path: "{{ plasma_source }}"
        arguments: /quiet /norestart
        product_id: Plasma
        state: present
    - name: Verify Plasma health
      ansible.windows.win_command: plasma health --json
      register: plasma_health
      changed_when: false
    - name: Assert healthy
      ansible.builtin.assert:
        that:
          - plasma_health.rc == 0
"""


def _helm() -> dict:
    chart = """apiVersion: v2
name: plasma
description: Plasma lake-less EDR management plane
type: application
version: 2.3.0
appVersion: "2.3.0"
"""
    values = """replicaCount: 2
image:
  repository: ghcr.io/drolu/plasma
  tag: "2.3.0"
  pullPolicy: IfNotPresent
service:
  type: ClusterIP
  port: 8443
resources:
  requests:
    cpu: 250m
    memory: 512Mi
  limits:
    cpu: "1"
    memory: 1Gi
securityContext:
  runAsNonRoot: true
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
"""
    deployment = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "plasma.fullname" . }}
spec:
  replicas: {{ .Values.replicaCount }}
  selector:
    matchLabels:
      app.kubernetes.io/name: plasma
  template:
    metadata:
      labels:
        app.kubernetes.io/name: plasma
    spec:
      serviceAccountName: plasma
      containers:
        - name: plasma
          image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"
          imagePullPolicy: {{ .Values.image.pullPolicy }}
          ports:
            - containerPort: {{ .Values.service.port }}
          securityContext:
            runAsNonRoot: true
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
          resources:
{{ toYaml .Values.resources | indent 12 }}
          volumeMounts:
            - name: state
              mountPath: /var/lib/plasma
      volumes:
        - name: state
          emptyDir: {}
"""
    service = """apiVersion: v1
kind: Service
metadata:
  name: {{ include "plasma.fullname" . }}
spec:
  type: {{ .Values.service.type }}
  ports:
    - port: {{ .Values.service.port }}
      targetPort: {{ .Values.service.port }}
  selector:
    app.kubernetes.io/name: plasma
"""
    helpers = """{{- define "plasma.fullname" -}}
{{- if .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
plasma
{{- end -}}
{{- end -}}
"""
    return {
        "Chart.yaml": chart,
        "values.yaml": values,
        "templates/_helpers.tpl": helpers,
        "templates/deployment.yaml": deployment,
        "templates/service.yaml": service,
    }


def _github_actions() -> str:
    return """name: plasma-ci

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        python-version: ["3.11", "3.12"]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: ${{ matrix.python-version }}
      - name: Install
        run: pip install -e .[dev]
      - name: Unit tests
        run: pytest -q
      - name: Lint
        run: ruff check plasma tests

  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - name: Install tools
        run: pip install bandit cyclonedx-bom
      - name: Bandit
        run: bandit -r plasma -ll
      - name: SBOM
        run: cyclonedx-py environment -o sbom.json
      - uses: actions/upload-artifact@v4
        with:
          name: sbom
          path: sbom.json
"""


def templates() -> dict:
    """Return template name -> mapping of relative path -> content."""
    return {
        "terraform": {"main.tf": _terraform(),
                      "README.md": "Run `terraform init && terraform plan` "
                                    "after restricting ingress CIDRs.\n"},
        "ansible": {"playbook.yml": _ansible(),
                    "inventory.ini": "[plasma_windows]\n"
                                     "ws1 ansible_host=CHANGE_ME\n"},
        "helm": _helm(),
        "github-actions": {".github/workflows/plasma-ci.yml": _github_actions()},
    }


def write_templates(out, kind: str | None = None) -> dict:
    if kind and kind not in templates():
        return {"ok": False, "error": f"unknown template kind: {kind}"}
    selected = {kind: templates()[kind]} if kind else templates()
    base = Path(out)
    written = []
    for files in selected.values():
        for rel, content in files.items():
            target = base / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            written.append(str(target))
    return {"ok": True, "written": written, "count": len(written)}


# -- signed local catalog -------------------------------------------------

def _catalog_path(root) -> Path:
    return agentstate.base(root) / "ecosystem" / "catalog.json"


def _clean_rel(rel) -> PurePosixPath:
    path = PurePosixPath(str(rel).replace("\\", "/"))
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError(f"unsafe relative path: {rel}")
    return path


def _load_catalog(root, public_key=None) -> dict:
    doc = agentstate.read_json(_catalog_path(root), None)
    if not isinstance(doc, dict):
        return {"schema": SCHEMA, "packages": []}
    if not assess.verify_artifact(doc, public_key=public_key):
        raise ValueError("catalog integrity or signature failed")
    return doc


def catalog(root, public_key=None) -> dict:
    try:
        doc = _load_catalog(root, public_key=public_key)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "packages": doc.get("packages") or [],
            "count": len(doc.get("packages") or []),
            "signed": bool(doc.get("signature"))}


def publish(root, item_path, private_key=None) -> dict:
    path = Path(item_path)
    item = agentstate.read_json(path, None)
    if not isinstance(item, dict):
        return {"ok": False, "error": "package manifest must be JSON object"}
    name = str(item.get("name") or "").strip().lower()
    version = str(item.get("version") or "0.1.0").strip()
    files = item.get("files")
    if not name or not isinstance(files, list) or not files:
        return {"ok": False, "error": "package needs name and files list"}
    if len(files) > MAX_FILES:
        return {"ok": False, "error": f"package exceeds {MAX_FILES} files"}
    for char in name:
        if char not in "abcdefghijklmnopqrstuvwxyz0123456789-_":
            return {"ok": False, "error": "name allows lowercase letters, "
                                          "digits, dash and underscore only"}
    source_dir = path.parent.resolve()
    dest_dir = agentstate.base(root) / "ecosystem" / "packages" / name / \
        version
    entries = []
    copied = []
    try:
        for rel in files:
            safe = _clean_rel(rel)
            src = (source_dir / str(safe)).resolve()
            if src != source_dir and source_dir not in src.parents:
                return {"ok": False,
                        "error": f"file escapes package dir: {rel}"}
            if not src.is_file():
                return {"ok": False, "error": f"file not found: {rel}"}
            dest = dest_dir / "files" / str(safe)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dest)
            entries.append({"path": str(safe),
                            "sha256": supplychain.sha256_file(dest),
                            "bytes": dest.stat().st_size})
            copied.append(str(dest))
    except (ValueError, OSError) as exc:
        return {"ok": False, "error": str(exc)}
    manifest = {"schema": SCHEMA, "name": name, "version": version,
                "kind": str(item.get("kind") or "plugin")[:40],
                "description": str(item.get("description") or "")[:400],
                "files": entries}
    sealed_manifest = assess.seal_artifact(manifest, private_key)
    agentstate.write_json(dest_dir / "manifest.json", sealed_manifest)
    try:
        doc = _load_catalog(root)
    except ValueError:
        doc = {"schema": SCHEMA, "packages": []}
    packages = [p for p in doc.get("packages") or []
                if not (p.get("name") == name and p.get("version") == version)]
    packages.append({"name": name, "version": version,
                     "kind": manifest["kind"],
                     "description": manifest["description"],
                     "manifest_sha256": sealed_manifest["integrity"]["sha256"],
                     "files": len(entries)})
    packages = packages[-MAX_PACKAGES:]
    sealed = assess.seal_artifact({"schema": SCHEMA,
                                   "packages": packages}, private_key)
    agentstate.write_json(_catalog_path(root), sealed)
    return {"ok": True, "name": name, "version": version,
            "files": len(entries), "copied": copied,
            "catalog_signed": bool(private_key)}


def install(root, name: str, version: str | None = None, out=None,
            public_key=None) -> dict:
    try:
        doc = _load_catalog(root, public_key=public_key)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    name = str(name or "").strip().lower()
    entries = [p for p in doc.get("packages") or []
               if p.get("name") == name and (not version or
                                             p.get("version") == version)]
    if not entries:
        return {"ok": False, "error": f"package not in catalog: {name}"}
    entry = entries[-1]
    src_dir = agentstate.base(root) / "ecosystem" / "packages" / name / \
        str(entry["version"])
    manifest = agentstate.read_json(src_dir / "manifest.json", None)
    if not isinstance(manifest, dict) or not assess.verify_artifact(
            manifest, public_key=public_key):
        return {"ok": False, "error": "package manifest integrity failed"}
    target = Path(out) if out else agentstate.base(root) / "ecosystem" / \
        "installed" / name
    installed = []
    for item in manifest.get("files") or []:
        try:
            rel = _clean_rel(item.get("path"))
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        src = src_dir / "files" / str(rel)
        if not src.is_file() or supplychain.sha256_file(src) != item.get(
                "sha256"):
            return {"ok": False, "error": f"digest mismatch for {rel}"}
        dest = target / str(rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest)
        installed.append(str(dest))
    return {"ok": True, "name": name, "version": entry["version"],
            "installed": installed, "count": len(installed)}
