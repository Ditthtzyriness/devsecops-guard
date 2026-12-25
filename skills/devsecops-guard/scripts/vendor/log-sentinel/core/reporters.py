"""Reporters: ASCII CLI output, JSON emitter and standalone HTML5 dashboard renderer."""
from __future__ import annotations

import dataclasses
import json
import os
from typing import Dict, Optional

from .analyzer import SEVERITIES, _iso
from .models import Report

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATE_PATH = os.path.join(ROOT, "ui", "dashboard.html")
PLACEHOLDER = "/*__LOG_SENTINEL_DATA__*/null"

_ANSI = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[90m"}
_RESET = "\033[0m"


def report_to_dict(report: Report) -> Dict[str, object]:
    data = dataclasses.asdict(report)
    for finding in data["findings"]:
        finding["first_seen"] = _iso(finding["first_seen"])
        finding["last_seen"] = _iso(finding["last_seen"])
    return data


def _ascii(text: object) -> str:
    """Strip control chars and non-ASCII so hostile log content cannot drive the terminal."""
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in str(text))


def _bar(score: int, width: int = 20) -> str:
    filled = int(round(width * score / 100.0))
    return "[" + "#" * filled + "-" * (width - filled) + "]"


def _paint(text: str, severity: str, color: bool) -> str:
    return (_ANSI.get(severity, "") + text + _RESET) if color else text


def render_text(report: Report, color: bool = False, limit: int = 50) -> str:
    out = []
    rule = "+" + "-" * 70 + "+"
    out += [rule, "| %-68s |" % ("LOG-SENTINEL v%s - security log audit" % report.version), rule]
    verdict_sev = {"CLEAN": "info", "LOW": "low", "ELEVATED": "medium", "HIGH": "high", "CRITICAL": "critical"}
    out.append("Risk score : %3d/100 %s %s" % (
        report.risk_score, _bar(report.risk_score), _paint(report.verdict, verdict_sev[report.verdict], color)))
    out.append("Sources    : %d file(s)" % len(report.sources))
    out.append("Lines      : %d total, %d parsed, %d skipped" % (
        report.total_lines, report.parsed_lines, report.skipped_lines))
    out.append("Entries    : %d http, %d auth" % (report.http_entries, report.auth_entries))
    out.append("Findings   : " + "  ".join("%s=%d" % (s, report.severity_counts.get(s, 0)) for s in SEVERITIES))
    out.append("HTTP status: " + (" ".join("%s=%d" % kv for kv in report.status_counts.items()) or "n/a"))
    out.append("")
    out.append("TOP OFFENDERS")
    if report.top_ips:
        width = max(15, min(39, max(len(_ascii(p.ip)) for p in report.top_ips)))
        out.append("%-*s %7s %6s %6s %6s %6s  %s" % (width, "IP", "REQ", "4XX", "5XX", "AUTH", "SCORE", "RULES"))
        for p in report.top_ips:
            out.append("%-*s %7d %6d %6d %6d %6d  %s" % (
                width, _ascii(p.ip)[:width], p.requests, p.errors_4xx, p.errors_5xx, p.auth_failures,
                p.score, ",".join(p.rules) or "-"))
    else:
        out.append("  (no activity)")
    out.append("")
    out.append("FINDINGS")
    if not report.findings:
        out.append("  none - traffic looks clean")
    shown = report.findings if limit <= 0 else report.findings[:limit]
    for f in shown:
        tag = _paint("[%s]" % f.severity.upper(), f.severity, color)
        out.append("%s %s  %s (x%d)" % (tag, _ascii(f.ip), _ascii(f.title), f.count))
        out.append("    " + _ascii(f.detail))
        if f.first_seen is not None:
            out.append("    seen: %s -> %s" % (_iso(f.first_seen), _iso(f.last_seen)))
        for line in f.evidence[:2]:
            out.append("    > " + _ascii(line)[:150])
    if len(shown) < len(report.findings):
        out.append("  ... %d more finding(s) hidden (use --limit 0 or --json)" % (len(report.findings) - len(shown)))
    return "\n".join(out)


def render_json(report: Report) -> str:
    return json.dumps(report_to_dict(report), indent=2, ensure_ascii=True)


def _safe_json(data: object) -> str:
    """JSON that is safe to embed inside an inline script element."""
    text = json.dumps(data, ensure_ascii=True)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def render_html(report: Report, template_path: Optional[str] = None) -> str:
    path = template_path or TEMPLATE_PATH
    with open(path, "r", encoding="utf-8") as handle:
        template = handle.read()
    if PLACEHOLDER not in template:
        raise ValueError("dashboard template is missing the data placeholder")
    return template.replace(PLACEHOLDER, _safe_json(report_to_dict(report)), 1)
