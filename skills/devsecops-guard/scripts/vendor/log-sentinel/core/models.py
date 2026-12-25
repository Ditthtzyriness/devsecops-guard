"""Immutable domain models for log-sentinel."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional, Tuple

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def severity_rank(severity: str) -> int:
    """Numeric rank of a severity label; unknown labels rank -1."""
    return SEVERITY_ORDER.get(severity, -1)


@dataclass(frozen=True)
class LogEntry:
    """One parsed log line (HTTP access record or sshd auth event)."""

    source: str
    line_no: int
    kind: str  # "http" or "auth"
    ip: str
    timestamp: Optional[float]  # epoch seconds (UTC) or None
    method: str = ""
    path: str = ""
    status: int = 0
    size: int = 0
    user_agent: str = ""
    user: str = ""
    event: str = ""  # auth only: "failed" or "accepted"
    raw: str = ""


@dataclass(frozen=True)
class Finding:
    """A single detection produced by an analyzer rule."""

    rule: str
    severity: str
    ip: str
    title: str
    detail: str
    count: int
    evidence: Tuple[str, ...] = ()
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None


@dataclass(frozen=True)
class IPProfile:
    """Per-IP activity summary and risk score (0-100)."""

    ip: str
    requests: int
    errors_4xx: int
    errors_5xx: int
    auth_failures: int
    score: int
    rules: Tuple[str, ...]


@dataclass(frozen=True)
class Report:
    """Complete analysis result consumed by every reporter."""

    tool: str
    version: str
    generated_at: str
    sources: Tuple[str, ...]
    total_lines: int
    parsed_lines: int
    skipped_lines: int
    http_entries: int
    auth_entries: int
    risk_score: int
    verdict: str
    severity_counts: Dict[str, int]
    status_counts: Dict[str, int]
    timeline: Tuple[Dict[str, object], ...]
    top_ips: Tuple[IPProfile, ...]
    findings: Tuple[Finding, ...]
