"""Rendering of extraction results for humans (Markdown) and machines (JSON)."""
from __future__ import annotations

import json
from collections import defaultdict

from .extract import Report


def to_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2)


def to_markdown(report: Report, title: str = "UPDS permission report") -> str:
    s = report.summary()
    lines: list[str] = [f"## {title}", ""]
    lines.append(f"**{s['resources']}** resources · **{s['operations']}** API operations · "
                 f"**{s['distinct_permissions']}** distinct permissions "
                 f"({s['conditional_unknown']} operations depend on values known only after apply)")
    if s["replacements"]:
        lines.append("")
        lines.append("> :warning: **Replacement (destroy + create)**: " + ", ".join(f"`{a}`" for a in s["replacements"]))
    if report.missing:
        lines.append("")
        lines.append("> :x: **No UPDS manifest** for: " + ", ".join(f"`{m['type']}` ({m['address']})" for m in report.missing)
                     + " — permissions for these resources cannot be derived; the provider has not declared them.")
    if s["sensitive_permissions"]:
        lines.append("")
        lines.append("> :key: **Sensitive permissions requested**: " + ", ".join(f"`{p}`" for p in s["sensitive_permissions"]))

    lines += ["", "### Operation chain", ""]
    by_addr: dict[str, list] = defaultdict(list)
    for r in report.records:
        by_addr[r.address].append(r)
    for addr, recs in by_addr.items():
        lines.append(f"<details><summary><code>{addr}</code> — {recs[0].resource}, {len(recs)} operations</summary>")
        lines.append("")
        lines.append("| Action | API call | Purpose | Permissions | Condition |")
        lines.append("|---|---|---|---|---|")
        for r in recs:
            flag = {"always": "", "met": "conditional (met)", "unknown": "conditional (unknown until apply)"}[r.condition]
            extra = " ⚠" if r.destructive and r.action != "read" else ""
            lines.append(f"| {r.action}{extra} | `{r.call}` | {r.purpose} | {', '.join(f'`{p}`' for p in r.permissions)} | {flag} |")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    lines += ["### Permissions to provision", ""]
    for svc, perms in report.permissions_by_service().items():
        lines.append(f"- **{svc}**: " + ", ".join(f"`{p}`" for p in perms))
    lines.append("")
    return "\n".join(lines)
