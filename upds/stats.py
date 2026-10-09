"""Descriptive statistics over the manifest corpus (what the declarations reveal)."""
from __future__ import annotations

from statistics import median
from typing import Any

from .extract import own_service, service_of
from .manifest import ACTIONS, Manifest, Registry


def manifest_stats(m: Manifest) -> dict[str, Any]:
    own = own_service(m.resource)
    row: dict[str, Any] = {"resource": m.resource, "platform": m.platform,
                           "update_strategy": (m.data.get("lifecycle") or {}).get("update_strategy", "?")}
    all_perms: set[str] = set()
    total_ops = cond_ops = cross_ops = 0
    for a in ACTIONS:
        ops = m.operations(a)
        perms = {p for op in ops for p in op["permissions"]}
        row[f"{a}_ops"] = len(ops)
        row[f"{a}_perms"] = len(perms)
        if a == "import":          # import is not part of a deployment; reported separately
            continue
        all_perms |= perms
        total_ops += len(ops)
        cond_ops += sum(1 for op in ops if op.get("when") is not None)
        cross_ops += sum(1 for op in ops if op.get("cross_service") or any(service_of(p) != own for p in op["permissions"]))
    row["total_ops"] = total_ops          # create + read + update + delete
    row["conditional_ops"] = cond_ops
    row["distinct_perms"] = len(all_perms)
    row["services"] = len({service_of(p) for p in all_perms})
    row["cross_service_perms"] = sum(1 for p in all_perms if service_of(p) != own)
    row["conditional_share"] = round(cond_ops / total_ops, 2) if total_ops else 0
    row["cross_service_share"] = round(cross_ops / total_ops, 2) if total_ops else 0
    row["sensitive"] = len(m.sensitive_permissions())
    row["method"] = m.data["provenance"]["method"]
    return row


def corpus_stats(reg: Registry) -> dict[str, Any]:
    rows = [manifest_stats(m) for m in reg.manifests]
    def med(key: str) -> float:
        vals = [r[key] for r in rows if isinstance(r[key], (int, float))]
        return median(vals) if vals else 0
    return {
        "manifests": len(rows),
        "platforms": sorted({r["platform"] for r in rows}),
        "median_total_ops": med("total_ops"),
        "median_distinct_perms": med("distinct_perms"),
        "median_read_ops": med("read_ops"),
        "median_create_perms": med("create_perms"),
        "median_services_touched": med("services"),
        "mean_conditional_share": round(sum(r["conditional_share"] for r in rows) / len(rows), 2) if rows else 0,
        "median_conditional_share": med("conditional_share"),
        "pooled_conditional_share": round(sum(r["conditional_ops"] for r in rows) / sum(r["total_ops"] for r in rows), 2) if rows else 0,
        "total_declared_ops": sum(r["total_ops"] for r in rows),
        "mean_cross_service_share": round(sum(r["cross_service_share"] for r in rows) / len(rows), 2) if rows else 0,
        "rows": rows,
    }


def stats_markdown(stats: dict[str, Any]) -> str:
    cols = ["resource", "update_strategy", "create_ops", "read_ops", "update_ops", "delete_ops",
            "total_ops", "distinct_perms", "services", "conditional_share", "cross_service_share", "sensitive"]
    out = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for r in stats["rows"]:
        out.append("| " + " | ".join(str(r[c]) for c in cols) + " |")
    out.append("")
    out.append(f"manifests={stats['manifests']} platforms={','.join(stats['platforms'])} "
               f"median ops={stats['median_total_ops']} median perms={stats['median_distinct_perms']} "
               f"median read ops={stats['median_read_ops']} median services={stats['median_services_touched']} "
               f"conditional share={stats['mean_conditional_share']} cross-service share={stats['mean_cross_service_share']}")
    return "\n".join(out)
