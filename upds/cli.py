"""Command-line interface: upds extract | validate | stats | list."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .adapters import pulumi as pulumi_adapter
from .adapters import terraform as tf_adapter
from .extract import extract
from .manifest import load_manifests, load_schema, validate
from .report import to_json, to_markdown
from .stats import corpus_stats, stats_markdown

ADAPTERS = {"terraform": tf_adapter, "opentofu": tf_adapter, "pulumi": pulumi_adapter}


def cmd_extract(args: argparse.Namespace) -> int:
    reg = load_manifests(Path(args.manifests) if args.manifests else None)
    adapter = ADAPTERS[args.tool]
    changes = adapter.parse(args.plan, include_refresh=not args.changes_only, tool=args.tool)
    report = extract(changes, reg)
    out = to_markdown(report, title=args.title) if args.format == "markdown" else to_json(report)
    if args.output:
        Path(args.output).write_text(out)
    else:
        print(out)
    if report.missing and args.fail_closed:
        print(f"upds: {len(report.missing)} resource(s) without a UPDS manifest; refusing (fail-closed).", file=sys.stderr)
        return 2
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    reg = load_manifests(Path(args.manifests) if args.manifests else None)
    schema = load_schema()
    bad = 0
    for m in reg.manifests:
        errs = validate(m, schema)
        status = "ok " if not errs else "ERR"
        print(f"{status} {m.path.relative_to(m.path.parents[len(m.path.parents) - 1]) if False else m.path.name:40s} {m.resource}")
        for e in errs:
            bad += 1
            print(f"      - {e}")
    print(f"{len(reg.manifests)} manifests, {bad} error(s)")
    return 1 if bad else 0


def cmd_stats(args: argparse.Namespace) -> int:
    reg = load_manifests(Path(args.manifests) if args.manifests else None)
    st = corpus_stats(reg)
    print(json.dumps(st, indent=2) if args.format == "json" else stats_markdown(st))
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    reg = load_manifests(Path(args.manifests) if args.manifests else None)
    for m in reg.manifests:
        print(f"{m.resource:40s} {m.platform:10s} aliases={', '.join(f'{t}:{n}' for t, n in m.aliases())}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="upds", description="UPDS reference extractor and manifest tools")
    p.add_argument("--version", action="version", version=f"upds {__version__}")
    p.add_argument("--manifests", help="manifest directory (default: bundled manifests/)")
    sub = p.add_subparsers(dest="cmd", required=True)

    e = sub.add_parser("extract", help="derive the permission report for a plan")
    e.add_argument("plan", help="plan JSON (terraform show -json / tofu show -json / pulumi preview --json)")
    e.add_argument("--tool", choices=sorted(ADAPTERS), default="terraform")
    e.add_argument("--format", choices=["markdown", "json"], default="markdown")
    e.add_argument("--output", "-o")
    e.add_argument("--title", default="UPDS permission report")
    e.add_argument("--changes-only", action="store_true", help="ignore refresh reads of unchanged resources")
    e.add_argument("--fail-closed", action="store_true", help="exit 2 if any resource lacks a manifest")
    e.set_defaults(func=cmd_extract)

    v = sub.add_parser("validate", help="validate all manifests against the UPDS schema")
    v.set_defaults(func=cmd_validate)

    s = sub.add_parser("stats", help="descriptive statistics over the manifest corpus")
    s.add_argument("--format", choices=["markdown", "json"], default="markdown")
    s.set_defaults(func=cmd_stats)

    l = sub.add_parser("list", help="list manifests and aliases")
    l.set_defaults(func=cmd_list)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
