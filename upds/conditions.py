"""Evaluation of UPDS `when` conditions against a planned configuration.

A condition evaluates to True (operation will run), False (it will not) or
None (cannot be decided at plan time because the attribute is unknown until
apply). Unknown results are surfaced to the reviewer rather than hidden.
"""
from __future__ import annotations

from typing import Any, Iterable

UNKNOWN = None


def _walk(obj: Any, parts: list[str]) -> list[Any]:
    """Resolve a dotted path; lists are traversed element-wise (IaC blocks are lists)."""
    if not parts:
        return [obj]
    if obj is None:
        return []
    head, rest = parts[0], parts[1:]
    if isinstance(obj, list):
        out: list[Any] = []
        for el in obj:
            out.extend(_walk(el, parts))
        return out
    if isinstance(obj, dict) and head in obj:
        return _walk(obj[head], rest)
    return []


def resolve(config: Any, path: str) -> list[Any]:
    return [v for v in _walk(config, path.split(".")) if v is not None]


def is_unknown(after_unknown: Any, path: str) -> bool:
    """True when the plan marks the attribute as known-after-apply."""
    vals = _walk(after_unknown, path.split("."))
    return any(v is True or (isinstance(v, (dict, list)) and v) for v in vals)


def _truthy(v: Any) -> bool:
    if v in (False, None, 0, "", "false", "False"):
        return False
    if isinstance(v, (dict, list)):
        return len(v) > 0
    return True


def _present(vals: list[Any]) -> bool:
    for v in vals:
        if v in ("", [], {}):
            continue
        return True
    return False


def is_configured(configured: set[str] | None, path: str) -> bool | None:
    """Whether the author set this attribute in the IaC source.

    None = no configuration information available (fall back to planned values only).
    A path counts as configured when it, a prefix of it, or a child of it was written.
    """
    if configured is None:
        return None
    if path in configured:
        return True
    return any(c.startswith(path + ".") or path.startswith(c + ".") for c in configured)


def evaluate(cond: dict | None, after: Any, after_unknown: Any = None, before: Any = None,
             configured: set[str] | None = None) -> bool | None:
    """Evaluate a condition. Returns True/False, or None when undecidable at plan time.

    Providers mark every Optional+Computed attribute as unknown-after-apply even when
    the author never set it. An attribute is therefore treated as unknown only when it
    is configured in source and its planned value is unresolved (e.g. a reference to
    another resource), which is the only case a reviewer genuinely cannot decide.
    """
    if cond is None:
        return True
    if "all" in cond:
        results = [evaluate(c, after, after_unknown, before, configured) for c in cond["all"]]
        if any(r is False for r in results):
            return False
        return UNKNOWN if any(r is None for r in results) else True
    if "any" in cond:
        results = [evaluate(c, after, after_unknown, before, configured) for c in cond["any"]]
        if any(r is True for r in results):
            return True
        return UNKNOWN if any(r is None for r in results) else False
    if "not" in cond:
        r = evaluate(cond["not"], after, after_unknown, before, configured)
        return UNKNOWN if r is None else (not r)

    attr, op = cond["attr"], cond["op"]
    vals = resolve(after, attr)
    conf = is_configured(configured, attr)
    unknown = is_unknown(after_unknown, attr) if after_unknown is not None else False
    if conf is False:
        unknown = False          # not written by the author: computed-only, never a trigger
    if op == "exists" and conf is True:
        return True              # configured, even if its value resolves only at apply
    if op == "absent" and conf is True:
        return False

    if op == "exists":
        return True if _present(vals) else (UNKNOWN if unknown else False)
    if op == "absent":
        return False if _present(vals) else (UNKNOWN if unknown else True)
    if op == "truthy":
        # booleans and their string forms, plus non-empty strings, maps and lists
        if any(_truthy(v) for v in vals):
            return True
        return UNKNOWN if unknown else False
    if op == "falsy":
        if vals and all(not _truthy(v) for v in vals):
            return True
        return UNKNOWN if unknown else (False if vals else True)
    if op == "eq":
        if any(v == cond.get("value") for v in vals):
            return True
        return UNKNOWN if unknown else False
    if op == "ne":
        if vals and all(v != cond.get("value") for v in vals):
            return True
        return UNKNOWN if unknown else False
    if op == "in":
        allowed: Iterable[Any] = cond.get("value") or []
        if any(v in allowed for v in vals):
            return True
        return UNKNOWN if unknown else False
    if op == "changed":
        if unknown:
            return UNKNOWN
        return resolve(before, attr) != vals
    raise ValueError(f"unknown condition operator: {op}")
