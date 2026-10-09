"""Core extraction: correlate planned changes with manifests and derive the permission set."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any

from .adapters import Change
from .conditions import evaluate
from .manifest import Manifest, Registry


@dataclass
class OperationRecord:
    address: str
    resource: str          # canonical UPDS resource id
    type_name: str
    action: str
    call: str
    purpose: str
    permissions: list[str]
    condition: str         # always | met | unknown
    cross_service: bool = False
    destructive: bool = False
    sensitive: bool = False


@dataclass
class Report:
    tool: str
    records: list[OperationRecord] = field(default_factory=list)
    missing: list[dict[str, Any]] = field(default_factory=list)
    replaced: list[str] = field(default_factory=list)

    # ---- derived views -------------------------------------------------
    def permissions(self, include_unknown: bool = True) -> list[str]:
        s: set[str] = set()
        for r in self.records:
            if r.condition == "unknown" and not include_unknown:
                continue
            s.update(r.permissions)
        return sorted(s)

    def permissions_by_service(self) -> dict[str, list[str]]:
        out: dict[str, set[str]] = defaultdict(set)
        for p in self.permissions():
            out[service_of(p)].add(p)
        return {k: sorted(v) for k, v in sorted(out.items())}

    def summary(self) -> dict[str, Any]:
        by_action = Counter(r.action for r in self.records)
        addresses = {r.address for r in self.records} | {m["address"] for m in self.missing}
        return {
            "tool": self.tool,
            "resources": len(addresses),
            "resources_without_manifest": len(self.missing),
            "operations": len(self.records),
            "operations_by_action": dict(by_action),
            "distinct_permissions": len(self.permissions()),
            "distinct_permissions_certain": len(self.permissions(include_unknown=False)),
            "conditional_met": sum(r.condition == "met" for r in self.records),
            "conditional_unknown": sum(r.condition == "unknown" for r in self.records),
            "cross_service_operations": sum(r.cross_service for r in self.records),
            "destructive_operations": sum(r.destructive for r in self.records),
            "sensitive_permissions": sorted({p for r in self.records if r.sensitive for p in r.permissions}),
            "replacements": self.replaced,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "permissions": self.permissions(),
            "permissions_by_service": self.permissions_by_service(),
            "operations": [asdict(r) for r in self.records],
            "missing_manifests": self.missing,
        }


def service_of(permission: str) -> str:
    """Service prefix of a permission in any of the supported vocabularies."""
    if ":" in permission:                      # aws: s3:GetObject
        return permission.split(":", 1)[0]
    if permission.startswith("Microsoft."):    # azure: Microsoft.Storage/storageAccounts/write
        return permission.split("/", 1)[0]
    if "." in permission:                      # gcp: storage.buckets.get
        return permission.split(".", 1)[0]
    if "/" in permission:                      # kubernetes: apps/deployments:create
        return permission.split("/", 1)[0]
    return permission


def extract(changes: list[Change], registry: Registry) -> Report:
    tool = changes[0].tool if changes else "unknown"
    report = Report(tool=tool)
    for ch in changes:
        m: Manifest | None = registry.lookup(ch.tool, ch.type_name)
        if m is None:
            report.missing.append({"address": ch.address, "type": ch.type_name, "actions": ch.raw_actions})
            continue
        if ch.replace:
            report.replaced.append(ch.address)
        sensitive = m.sensitive_permissions()
        resource_service = service_of(m.resource.split("/", 1)[1].split("/")[0]) if "/" in m.resource else ""
        for action in ch.actions:
            for op in m.operations(action):
                cfg = ch.after if action != "delete" else (ch.before if ch.before is not None else ch.after)
                result = evaluate(op.get("when"), cfg, ch.after_unknown if action != "delete" else None, ch.before,
                                  ch.configured if action != "delete" else None)
                if result is False:
                    continue
                condition = "always" if op.get("when") is None else ("met" if result else "unknown")
                perms = list(op["permissions"])
                report.records.append(OperationRecord(
                    address=ch.address,
                    resource=m.resource,
                    type_name=ch.type_name,
                    action=action,
                    call=op["call"],
                    purpose=op.get("purpose", ""),
                    permissions=perms,
                    condition=condition,
                    cross_service=bool(op.get("cross_service")) or any(service_of(p) != resource_service and resource_service for p in perms),
                    destructive=bool(op.get("destructive")) or action == "delete",
                    sensitive=any(p in sensitive for p in perms),
                ))
    return report
