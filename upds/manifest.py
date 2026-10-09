"""Loading, indexing and validating UPDS manifests."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

try:
    import jsonschema
except ImportError:  # pragma: no cover
    jsonschema = None

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "schema" / "upds-1.0.schema.json"
MANIFEST_DIR = ROOT / "manifests"

ACTIONS = ("create", "read", "update", "delete", "import")


@dataclass
class Manifest:
    path: Path
    data: dict[str, Any]

    @property
    def resource(self) -> str:
        return self.data["resource"]

    @property
    def platform(self) -> str:
        return self.data["platform"]

    def aliases(self) -> list[tuple[str, str]]:
        out = []
        for tool, names in (self.data.get("aliases") or {}).items():
            for n in names:
                out.append((tool, n))
        return out

    def operations(self, action: str) -> list[dict[str, Any]]:
        return ((self.data.get("actions") or {}).get(action) or {}).get("operations") or []

    def sensitive_permissions(self) -> set[str]:
        return set((self.data.get("risk") or {}).get("sensitive_permissions") or [])


@dataclass
class Registry:
    manifests: list[Manifest] = field(default_factory=list)
    by_alias: dict[tuple[str, str], Manifest] = field(default_factory=dict)
    by_resource: dict[str, Manifest] = field(default_factory=dict)

    def lookup(self, tool: str, type_name: str) -> Manifest | None:
        m = self.by_alias.get((tool, type_name))
        if m is None and tool == "opentofu":  # OpenTofu shares Terraform's provider ecosystem
            m = self.by_alias.get(("terraform", type_name))
        return m


def load_schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text())


def load_manifests(directory: Path | None = None) -> Registry:
    directory = directory or MANIFEST_DIR
    reg = Registry()
    for p in sorted(directory.rglob("*.yaml")) + sorted(directory.rglob("*.yml")):
        data = yaml.safe_load(p.read_text())
        if not isinstance(data, dict) or data.get("upds") is None:
            continue
        m = Manifest(p, data)
        reg.manifests.append(m)
        reg.by_resource[m.resource] = m
        for key in m.aliases():
            reg.by_alias[key] = m
    return reg


def validate(manifest: Manifest, schema: dict[str, Any] | None = None) -> list[str]:
    """Return a list of validation errors (empty = valid)."""
    schema = schema or load_schema()
    errors: list[str] = []
    if jsonschema is None:
        return ["jsonschema not installed"]
    validator = jsonschema.Draft202012Validator(schema)
    for e in sorted(validator.iter_errors(manifest.data), key=lambda e: list(e.path)):
        loc = "/".join(str(x) for x in e.path) or "<root>"
        errors.append(f"{loc}: {e.message}")
    # Semantic checks beyond the schema
    for action in ACTIONS:
        for op in manifest.operations(action):
            if not op.get("permissions"):
                errors.append(f"actions/{action}/{op.get('call')}: no permissions")
    return errors
