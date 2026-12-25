#!/usr/bin/env python3
"""log-sentinel: zero-dependency security log analyzer (CLI entrypoint).

Run on Termux (noexec storage) with an explicit interpreter:
    python3 log_sentinel.py <logs...>   or   bash bin/log-sentinel <logs...>
"""
from __future__ import annotations

import argparse
import os
import sys
from typing import Dict, Optional

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core import __version__  # noqa: E402
from core import reporters  # noqa: E402
from core.analyzer import ConfigError, analyze, evaluate_gate, load_config  # noqa: E402
from core.scanner import ScanStats, scan  # noqa: E402

DEFAULT_HTML = "log-sentinel-report.html"
EXIT_OK, EXIT_GATE, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="log-sentinel",
        description="Detect brute force, scanning and injection attempts in access/auth logs.",
        epilog="Exit codes: 0 ok, 1 quality gate failed, 2 usage or input error.")
    p.add_argument("paths", nargs="+", help="log files or directories (plain text or .gz)")
    p.add_argument("-c", "--config", help="JSON config overriding the defaults")
    p.add_argument("--format", choices=("auto", "access", "auth"), default="auto", help="log format (default: auto)")
    p.add_argument("--year", type=int, help="year for syslog timestamps that have no year (default: current)")
    p.add_argument("--json", action="store_true", help="emit the report as JSON")
    p.add_argument("--html", action="store_true", help="write a standalone HTML5 dashboard")
    p.add_argument("-o", "--out", help="output file (JSON or HTML); with both flags it is a path stem")
    p.add_argument("--fail-on", choices=("none", "low", "medium", "high", "critical"),
                   help="exit 1 if a finding reaches this severity (default from config)")
    p.add_argument("--max-score", type=int, help="exit 1 if the risk score exceeds this value (0-100)")
    p.add_argument("--limit", type=int, default=50, help="max findings in text output, 0 = all (default: 50)")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    p.add_argument("-q", "--quiet", action="store_true", help="suppress the text report")
    p.add_argument("--version", action="version", version="log-sentinel %s" % __version__)
    return p


def _plan_outputs(parser: argparse.ArgumentParser, args: argparse.Namespace) -> Dict[str, Optional[str]]:
    plan: Dict[str, Optional[str]] = {}
    if args.json and args.html:
        if not args.out:
            parser.error("--json together with --html requires -o/--out (used as path stem)")
        stem = os.path.splitext(args.out)[0]
        plan["json"], plan["html"] = stem + ".json", stem + ".html"
    elif args.json:
        plan["json"] = args.out
    elif args.html:
        plan["html"] = args.out or DEFAULT_HTML
    return plan


def _write(path: str, text: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    sys.stderr.write("[+] wrote %s\n" % path)


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    plan = _plan_outputs(parser, args)
    if args.max_score is not None and not 0 <= args.max_score <= 100:
        parser.error("--max-score must be between 0 and 100")

    try:
        cfg = load_config(args.config)
        stats = ScanStats()
        entries = list(scan(args.paths, fmt=args.format, year=args.year, stats=stats))
    except (ConfigError, FileNotFoundError) as exc:
        sys.stderr.write("error: %s\n" % exc)
        return EXIT_ERROR

    for message in stats.errors:
        sys.stderr.write("warning: %s\n" % message)
    if stats.total_lines and not stats.parsed_lines:
        sys.stderr.write("warning: no recognizable log lines (try --format access|auth)\n")

    report = analyze(entries, cfg, sources=stats.sources, total_lines=stats.total_lines,
                     skipped_lines=stats.skipped_lines)

    try:
        json_to_stdout = args.json and not plan.get("json")
        if json_to_stdout:
            sys.stdout.write(reporters.render_json(report) + "\n")
        elif not args.quiet:
            color = sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")
            sys.stdout.write(reporters.render_text(report, color=color, limit=args.limit) + "\n")
        if plan.get("json"):
            _write(plan["json"], reporters.render_json(report) + "\n")
        if plan.get("html"):
            _write(plan["html"], reporters.render_html(report))
    except (OSError, ValueError) as exc:
        sys.stderr.write("error: %s\n" % exc)
        return EXIT_ERROR

    gate = cfg["gate"]
    fail_on = args.fail_on if args.fail_on is not None else gate["fail_on"]
    max_score = args.max_score if args.max_score is not None else gate["max_score"]
    failed, reasons = evaluate_gate(report, fail_on, max_score)
    if failed:
        for reason in reasons:
            sys.stderr.write("GATE FAILED: %s\n" % reason)
        return EXIT_GATE
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
