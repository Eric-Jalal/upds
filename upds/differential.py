"""Differential check: declared operations vs operations observed in provider debug logs.

Observed side: `TF_LOG_PROVIDER=debug` logs from a plan or apply. Every outgoing request is a
"HTTP Request Sent" line carrying rpc.service, rpc.method, tf_rpc and tf_resource_type.
Predicted side: the extractor's records for the corresponding plan JSON.

Two levels are reported. Operation level compares the manifest `call` names with
service:Method observed. Permission level maps each observed method to IAM actions through the
iann0036/iam-dataset SDK map and compares with the declared `permissions`.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from .adapters import terraform
from .extract import extract
from .manifest import load_manifests

ROOT = Path(__file__).resolve().parent.parent
IAM_MAP = ROOT / "reference" / "iam-map.json"

PHASE_TO_ACTION = {"ReadResource": "read", "PlanResourceChange": "plan", "ApplyResourceChange": "apply"}
_KV = re.compile(r'(\S+?)=("[^"]*"|\S+)')


_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T")


def _records(path: Path):
    """Yield log records; lines without a timestamp continue the previous record (request bodies)."""
    cur: list[str] = []
    for line in path.read_text(errors="replace").splitlines():
        if _TS.match(line):
            if cur:
                yield " ".join(cur)
            cur = [line]
        elif cur:
            cur.append(line)
    if cur:
        yield " ".join(cur)


def parse_log(path: Path) -> list[dict[str, str]]:
    out = []
    for line in _records(path):
        if "HTTP Request Sent" not in line:
            continue
        kv = {k: v.strip('"') for k, v in _KV.findall(line)}
        if kv.get("tf_rpc") in (None, "ConfigureProvider", "ValidateProviderConfig", "GetProviderSchema"):
            continue  # provider-level identity calls, not resource operations
        svc, meth = kv.get("rpc.service"), kv.get("rpc.method")
        if not svc or not meth:
            continue
        out.append({"type": kv.get("tf_resource_type", "?"), "phase": PHASE_TO_ACTION.get(kv.get("tf_rpc", ""), kv.get("tf_rpc", "?")),
                    "service": svc, "method": meth, "op": f"{svc.lower()}:{meth}"})
    return out


def observed_sets(logs: list[Path]) -> dict[tuple[str, str], set[str]]:
    sets: dict[tuple[str, str], set[str]] = defaultdict(set)
    for p in logs:
        for r in parse_log(p):
            sets[(r["type"], r["phase"])].add(r["op"])
    return sets


def is_api_method(call: str, iam_map: dict[str, list[str]]) -> bool:
    """A declared call is observable only if it names a real SDK method (per the SDK map).
    Entries such as iam:PassRole model a permission the service evaluates during another call."""
    svc, meth = call.split(":", 1)
    return f"{SERVICE_ALIAS.get(svc, svc.upper())}.{meth}" in iam_map


def predicted_sets(plan: Path, iam_map: dict[str, list[str]] | None = None) -> tuple[dict[tuple[str, str], set[str]], dict[tuple[str, str], set[str]], dict[str, list[str]]]:
    """Returns (ops by (type, action), permissions by (type, action), raw plan actions by type)."""
    reg = load_manifests()
    changes = terraform.parse(plan)
    rep = extract(changes, reg)
    ops: dict[tuple[str, str], set[str]] = defaultdict(set)
    perms: dict[tuple[str, str], set[str]] = defaultdict(set)
    for r in rep.records:
        if iam_map is not None and not is_api_method(r.call, iam_map):
            continue  # permission evaluated server-side during another call, never a request of its own
        ops[(r.type_name, r.action)].add(r.call)
        perms[(r.type_name, r.action)].update(r.permissions)
    raw = {c.type_name: c.raw_actions for c in changes}
    return ops, perms, raw


def load_iam_map() -> dict[str, list[str]]:
    m = json.loads(IAM_MAP.read_text())["sdk_method_iam_mappings"]
    return {k: [a["action"] for a in v] for k, v in m.items()}


SERVICE_ALIAS = {"s3": "S3", "iam": "IAM", "lambda": "Lambda", "dynamodb": "DynamoDB", "kms": "KMS", "sqs": "SQS", "ec2": "EC2", "sts": "STS"}


def to_actions(op: str, iam_map: dict[str, list[str]]) -> set[str]:
    svc, meth = op.split(":", 1)
    key = f"{SERVICE_ALIAS.get(svc, svc.upper())}.{meth}"
    acts = iam_map.get(key)
    if acts is None:
        return {f"{svc}:{meth}"}  # 1:1 by default
    same = {a for a in acts if a.split(":", 1)[0] == svc}
    return same or set(acts)


def compare(observed: dict[tuple[str, str], set[str]], pred_ops, pred_perms, raw: dict[str, list[str]], iam_map) -> dict[str, Any]:
    """Compare per resource type. Apply-phase observations are matched against the planned
    action(s) for that type: create, update, delete, or delete+create for a replacement."""
    rows = []
    per_type = []
    tot = {"obs_ops": 0, "pred_ops": 0, "tp_ops": 0, "obs_perms": 0, "pred_perms": 0, "tp_perms": 0}
    types = sorted({t for t, _ in observed} | {t for t, _ in pred_ops})
    for t in types:
        acts = raw.get(t, [])
        apply_actions = [a for a in acts if a in ("create", "update", "delete")]
        o_apply = observed.get((t, "apply"), set())
        o_read = observed.get((t, "read"), set()) | observed.get((t, "plan"), set())
        p_apply = set().union(*[pred_ops.get((t, a), set()) for a in apply_actions]) if apply_actions else set()
        p_read = pred_ops.get((t, "read"), set())
        pp_apply = set().union(*[pred_perms.get((t, a), set()) for a in apply_actions]) if apply_actions else set()
        pp_read = pred_perms.get((t, "read"), set())
        # Per-resource grant: the union over phases is what a deployment identity must hold.
        o_all, p_all, pp_all = o_read | o_apply, p_read | p_apply, pp_read | pp_apply
        if o_all or p_all:
            tp = o_all & p_all
            o_acts = set().union(*[to_actions(x, iam_map) for x in o_all]) if o_all else set()
            tp_acts = o_acts & pp_all
            per_type.append({"type": t, "planned": apply_actions,
                             "observed_ops": len(o_all), "declared_ops": len(p_all),
                             "op_precision": round(len(tp) / len(p_all), 2) if p_all else None, "op_recall": round(len(tp) / len(o_all), 2) if o_all else None,
                             "perm_precision": round(len(tp_acts) / len(pp_all), 2) if pp_all else None, "perm_recall": round(len(tp_acts) / len(o_acts), 2) if o_acts else None,
                             "observed_not_declared": sorted(o_all - p_all), "declared_not_observed": sorted(p_all - o_all),
                             "actions_not_declared": sorted(o_acts - pp_all), "declared_actions_not_needed": sorted(pp_all - o_acts)})
            tot["obs_ops"] += len(o_all); tot["pred_ops"] += len(p_all); tot["tp_ops"] += len(tp)
            tot["obs_perms"] += len(o_acts); tot["pred_perms"] += len(pp_all); tot["tp_perms"] += len(tp_acts)
        for label, o, p, pp in (("read", o_read, p_read, pp_read), ("apply", o_apply, p_apply, pp_apply)):
            if not o and not p:
                continue
            tp = o & p
            o_acts = set().union(*[to_actions(x, iam_map) for x in o]) if o else set()
            tp_acts = o_acts & pp
            rows.append({"type": t, "phase": label, "planned": apply_actions if label == "apply" else ["read"],
                         "observed_ops": sorted(o), "predicted_ops": sorted(p),
                         "observed_not_predicted": sorted(o - p), "predicted_not_observed": sorted(p - o),
                         "op_precision": round(len(tp) / len(p), 2) if p else None, "op_recall": round(len(tp) / len(o), 2) if o else None,
                         "observed_actions": sorted(o_acts), "predicted_actions": sorted(pp),
                         "actions_not_declared": sorted(o_acts - pp), "declared_not_needed": sorted(pp - o_acts),
                         "perm_precision": round(len(tp_acts) / len(pp), 2) if pp else None, "perm_recall": round(len(tp_acts) / len(o_acts), 2) if o_acts else None})
    summary = {**tot,
               "op_precision": round(tot["tp_ops"] / tot["pred_ops"], 3) if tot["pred_ops"] else None,
               "op_recall": round(tot["tp_ops"] / tot["obs_ops"], 3) if tot["obs_ops"] else None,
               "perm_precision": round(tot["tp_perms"] / tot["pred_perms"], 3) if tot["pred_perms"] else None,
               "perm_recall": round(tot["tp_perms"] / tot["obs_perms"], 3) if tot["obs_perms"] else None}
    return {"summary": summary, "per_type": per_type, "phases": rows}


def run(plan: Path, logs: list[Path]) -> dict[str, Any]:
    iam_map = load_iam_map()
    pred_ops, pred_perms, raw = predicted_sets(plan, iam_map)
    return compare(observed_sets(logs), pred_ops, pred_perms, raw, iam_map)
