"""Adapter for `pulumi preview --json` output (demonstrates IaC-tool independence)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import Change

_OPS = {
    "create": (["create", "read"], False),
    "update": (["read", "update"], False),
    "delete": (["read", "delete"], False),
    "replace": (["read", "delete", "create"], True),
    "create-replacement": (["create", "read"], True),
    "delete-replaced": (["delete"], True),
    "same": (["read"], False),
    "read": (["read"], False),
    "refresh": (["read"], False),
}


def _snake(name: str) -> str:
    """Pulumi exposes inputs in camelCase; manifests use the provider's snake_case names."""
    out = []
    for ch in name:
        if ch.isupper():
            out.append("_" + ch.lower())
        else:
            out.append(ch)
    return "".join(out)


def _normalise(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {_snake(k): _normalise(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_normalise(v) for v in obj]
    return obj


def _flatten(obj: Any, prefix: str = "") -> set[str]:
    out: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.add(prefix + k)
            out |= _flatten(v, prefix + k + ".")
    elif isinstance(obj, list):
        for el in obj:
            out |= _flatten(el, prefix)
    return out


def parse(path: Path | str, include_refresh: bool = True, tool: str = "pulumi") -> list[Change]:
    preview: dict[str, Any] = json.loads(Path(path).read_text())
    changes: list[Change] = []
    for step in preview.get("steps") or []:
        op = step.get("op")
        if op not in _OPS:
            continue
        actions, replace = _OPS[op]
        if op == "same" and not include_refresh:
            continue
        new, old = step.get("newState") or {}, step.get("oldState") or {}
        type_name = new.get("type") or old.get("type") or "?"
        if type_name.startswith("pulumi:"):
            continue  # stacks/providers, not cloud resources
        changes.append(Change(
            tool=tool,
            address=step.get("urn", "?").split("::")[-1],
            type_name=type_name,
            actions=actions,
            replace=replace,
            before=_normalise(old.get("inputs")),
            after=_normalise(new.get("inputs")),
            after_unknown=None,
            provider=new.get("provider"),
            raw_actions=[op],
            configured=_flatten(_normalise(new.get("inputs") or old.get("inputs") or {})),
        ))
    return changes
