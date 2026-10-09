"""Adapter for `terraform show -json <planfile>` / `tofu show -json <planfile>` output."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import Change


def classify(actions: list[str], include_refresh: bool = True) -> tuple[list[str], bool]:
    """Map Terraform change actions to UPDS actions.

    Terraform refreshes every managed resource during plan/apply, so a resource
    that is otherwise untouched still requires its read permissions.
    """
    s = set(actions)
    if s == {"create"}:
        return ["create", "read"], False   # providers read the new resource back after creating it
    if s == {"delete"}:
        return ["read", "delete"], False
    if s == {"update"}:
        return ["read", "update"], False
    if s == {"create", "delete"}:
        return ["read", "delete", "create"], True
    if s == {"read"}:
        return ["read"], False
    if s == {"no-op"}:
        return (["read"] if include_refresh else []), False
    return sorted(s & {"create", "read", "update", "delete"}), False


def _flatten_expressions(expr: dict[str, Any], prefix: str = "") -> set[str]:
    """Attribute paths written in source, from the plan's `configuration` expressions."""
    out: set[str] = set()
    for key, val in (expr or {}).items():
        path = f"{prefix}{key}"
        out.add(path)
        if isinstance(val, list):               # nested block(s)
            for block in val:
                if isinstance(block, dict):
                    out |= _flatten_expressions(block, path + ".")
        elif isinstance(val, dict) and not ({"constant_value", "references"} & set(val)):
            out |= _flatten_expressions(val, path + ".")
    return out


def _configured_by_address(plan: dict[str, Any]) -> dict[str, set[str]]:
    """Map resource address (without index) -> configured attribute paths."""
    out: dict[str, set[str]] = {}

    def walk(module: dict[str, Any], prefix: str) -> None:
        for r in module.get("resources") or []:
            out[prefix + r["address"]] = _flatten_expressions(r.get("expressions") or {})
        for name, call in (module.get("module_calls") or {}).items():
            walk(call.get("module") or {}, f"{prefix}module.{name}.")

    walk((plan.get("configuration") or {}).get("root_module") or {}, "")
    return out


def _strip_index(address: str) -> str:
    import re
    return re.sub(r"\[[^\]]*\]", "", address)


def parse(path: Path | str, include_refresh: bool = True, tool: str = "terraform") -> list[Change]:
    plan: dict[str, Any] = json.loads(Path(path).read_text())
    configured = _configured_by_address(plan)
    changes: list[Change] = []
    for rc in plan.get("resource_changes") or []:
        if rc.get("mode") != "managed":
            continue  # data sources only read; handled separately if desired
        ch = rc.get("change") or {}
        raw = ch.get("actions") or []
        actions, replace = classify(raw, include_refresh)
        if not actions:
            continue
        changes.append(Change(
            tool=tool,
            address=rc.get("address", "?"),
            type_name=rc.get("type", "?"),
            actions=actions,
            replace=replace,
            before=ch.get("before"),
            after=ch.get("after"),
            after_unknown=ch.get("after_unknown"),
            provider=rc.get("provider_name"),
            raw_actions=raw,
            configured=configured.get(_strip_index(rc.get("address", ""))),
        ))
    return changes
