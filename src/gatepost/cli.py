"""Gatepost command-line interface.

Exit codes:
  0 - no findings at or above the --fail-on threshold, scan complete
  1 - findings at or above the --fail-on threshold
  2 - the scan was incomplete (unreadable or oversized files); the
      report lists why, so an incomplete scan never reads as a pass
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .engine import (
    DEFAULT_MAX_FILE_SIZE,
    apply_baseline,
    load_baseline,
    scan_directory,
    write_baseline,
)
from .models import SEVERITIES, severity_at_least
from .report import render_json, render_sarif, render_text
from .rules import ALL_RULES


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gatepost",
        description="Scan a folder for security problems in code, secrets, "
        "AI-agent configuration, and infrastructure config.",
    )
    parser.add_argument("path", nargs="?", default=".", help="folder to scan (default: current folder)")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text",
                        help="report format (default: text)")
    parser.add_argument("--severity", choices=SEVERITIES, default=None,
                        help="only report findings at or above this severity")
    parser.add_argument("--fail-on", choices=SEVERITIES, default="high",
                        help="exit 1 when a finding at or above this severity exists (default: high)")
    parser.add_argument("--baseline", metavar="FILE",
                        help="suppress findings whose fingerprints are in this baseline file")
    parser.add_argument("--write-baseline", metavar="FILE",
                        help="write the current findings as a baseline file")
    parser.add_argument("--max-file-size", type=int, default=DEFAULT_MAX_FILE_SIZE,
                        help="skip (and report as incomplete) files larger than this many bytes")
    parser.add_argument("--list-rules", action="store_true", help="list all rules and exit")
    parser.add_argument("--version", action="version", version=f"gatepost {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.list_rules:
        for rule in ALL_RULES:
            print(f"{rule.id:36} {rule.severity:8} {rule.cwe:10} {rule.message}")
        print(f"\n{len(ALL_RULES)} rules")
        return 0

    result = scan_directory(args.path, max_file_size=args.max_file_size)

    if args.write_baseline:
        write_baseline(result.findings, args.write_baseline)

    if args.baseline:
        apply_baseline(result, load_baseline(args.baseline))

    if args.severity:
        result.findings = [f for f in result.findings if severity_at_least(f.severity, args.severity)]

    if args.format == "json":
        sys.stdout.write(render_json(result))
    elif args.format == "sarif":
        sys.stdout.write(render_sarif(result))
    else:
        sys.stdout.write(render_text(result))

    if result.incomplete:
        return 2
    if any(severity_at_least(f.severity, args.fail_on) for f in result.findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
