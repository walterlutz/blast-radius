"""Command line entry point."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from .model import Severity
from .parse import ParseError, load_allowed_tools, load_settings
from .report import render
from .rules import run_rules


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="blast-radius",
        description=(
            "Report what an AI agent permission config actually permits, "
            "rather than what it looks like it permits."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser("check", help="analyse a permission config")
    source = check.add_mutually_exclusive_group(required=True)
    source.add_argument("settings", nargs="?", help="path to a Claude Code settings.json")
    source.add_argument(
        "--allowed-tools",
        metavar="LIST",
        help="an --allowedTools style list: JSON array, or comma separated",
    )
    check.add_argument(
        "--fail-on",
        default="critical",
        metavar="LEVEL",
        help=(
            "exit 1 when a finding at this severity or worse is present: "
            "critical (default), warning, info, or never"
        ),
    )
    return parser


def _threshold(raw: str) -> Severity | None:
    if raw.strip().lower() == "never":
        return None
    return Severity.parse(raw)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        threshold = _threshold(args.fail_on)
    except ValueError as exc:
        parser.error(str(exc))

    try:
        if args.allowed_tools is not None:
            rules = load_allowed_tools(args.allowed_tools)
            source = "--allowed-tools"
        else:
            rules = load_settings(args.settings)
            source = args.settings
    except ParseError as exc:
        # Exit 2 separates "could not analyse" from "analysed, found problems".
        # A CI step that treats every non-zero exit as findings would otherwise
        # report a typo in a path as a security result.
        print(f"blast-radius: {exc}", file=sys.stderr)
        return 2

    findings = run_rules(rules)
    print(render(findings, source))

    if threshold is None:
        return 0
    return 1 if any(f.severity >= threshold for f in findings) else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
