"""Log collection and parsing: HTTP access logs (common/combined) and sshd auth logs."""
from __future__ import annotations

import gzip
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterator, List, Optional, Sequence

from .models import LogEntry

MONTHS = {m: i for i, m in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}

ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<req>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<size>\d+|-)'
    r'(?: "(?:[^"\\]|\\.)*" "(?P<ua>(?:[^"\\]|\\.)*)")?'
)
ACCESS_TS_RE = re.compile(r"^(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$")
SYSLOG_RE = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<rest>.*)$")
ISO_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})[T ](?P<time>\d{2}:\d{2}:\d{2})(?:\.\d+)?"
    r"(?P<tz>Z|[+-]\d{2}:?\d{2})?\s+(?P<rest>.*)$"
)
IP_PAT = r"(?P<ip>[0-9A-Fa-f:.]+)"
FAILED_RE = re.compile(
    r"sshd(?:\[\d+\])?: Failed (?:password|publickey|keyboard-interactive/pam) for "
    r"(?:invalid user )?(?P<user>\S+) from " + IP_PAT)
ACCEPTED_RE = re.compile(r"sshd(?:\[\d+\])?: Accepted \S+ for (?P<user>\S+) from " + IP_PAT)

LOG_NAME_HINTS = ("access", "error", "auth", "secure", "syslog", "sshd")
RAW_LIMIT = 300


@dataclass
class ScanStats:
    """Mutable counters filled while scanning (not a domain model)."""

    files: int = 0
    total_lines: int = 0
    parsed_lines: int = 0
    skipped_lines: int = 0
    sources: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


def parse_access_ts(text: str) -> Optional[float]:
    m = ACCESS_TS_RE.match(text)
    if not m:
        return None
    day, mon, year, hh, mm, ss, sign, tzh, tzm = m.groups()
    month = MONTHS.get(mon.title())
    if not month:
        return None
    try:
        offset = timedelta(hours=int(tzh), minutes=int(tzm))
        if sign == "-":
            offset = -offset
        stamp = datetime(int(year), month, int(day), int(hh), int(mm), int(ss), tzinfo=timezone(offset))
        return stamp.timestamp()
    except (ValueError, OverflowError):
        return None


def parse_syslog_ts(mon: str, day: str, time_s: str, year: int) -> Optional[float]:
    month = MONTHS.get(mon)
    if not month:
        return None
    try:
        hh, mm, ss = (int(x) for x in time_s.split(":"))
        return datetime(year, month, int(day), hh, mm, ss, tzinfo=timezone.utc).timestamp()
    except (ValueError, OverflowError):
        return None


def parse_iso_ts(date: str, time_s: str, tz: Optional[str]) -> Optional[float]:
    try:
        base = datetime.strptime(date + " " + time_s, "%Y-%m-%d %H:%M:%S")
        offset = timedelta(0)
        if tz and tz != "Z":
            sign = -1 if tz[0] == "-" else 1
            digits = tz[1:].replace(":", "")
            offset = sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:4]))
        return base.replace(tzinfo=timezone(offset)).timestamp()
    except (ValueError, OverflowError):
        return None


def parse_access_line(line: str, source: str = "", line_no: int = 0) -> Optional[LogEntry]:
    m = ACCESS_RE.match(line)
    if not m:
        return None
    req = m.group("req")
    parts = req.split(" ")
    if len(parts) >= 2:
        method, path = parts[0][:16], parts[1]
    else:
        method, path = "", req
    size = m.group("size")
    return LogEntry(
        source=source, line_no=line_no, kind="http", ip=m.group("ip"),
        timestamp=parse_access_ts(m.group("ts")), method=method, path=path[:2048],
        status=int(m.group("status")), size=int(size) if size.isdigit() else 0,
        user_agent=m.group("ua") or "", raw=line[:RAW_LIMIT])


def parse_auth_line(line: str, source: str = "", line_no: int = 0, year: Optional[int] = None) -> Optional[LogEntry]:
    iso = ISO_RE.match(line)
    if iso:
        stamp = parse_iso_ts(iso.group("date"), iso.group("time"), iso.group("tz"))
        rest = iso.group("rest")
    else:
        sys_m = SYSLOG_RE.match(line)
        if not sys_m:
            return None
        use_year = year or datetime.now(timezone.utc).year
        stamp = parse_syslog_ts(sys_m.group("mon"), sys_m.group("day"), sys_m.group("time"), use_year)
        rest = sys_m.group("rest")
    for regex, event in ((FAILED_RE, "failed"), (ACCEPTED_RE, "accepted")):
        found = regex.search(rest)
        if found:
            return LogEntry(
                source=source, line_no=line_no, kind="auth", ip=found.group("ip"), timestamp=stamp,
                user=found.group("user"), event=event, raw=line[:RAW_LIMIT])
    return None


def parse_line(line: str, source: str = "", line_no: int = 0, fmt: str = "auto",
               year: Optional[int] = None) -> Optional[LogEntry]:
    """Parse one line. fmt is one of: auto, access, auth."""
    if fmt in ("auto", "access"):
        entry = parse_access_line(line, source, line_no)
        if entry is not None or fmt == "access":
            return entry
    return parse_auth_line(line, source, line_no, year)


def _looks_like_log(name: str) -> bool:
    low = name.lower()
    return ".log" in low or low.endswith(".gz") or low.startswith(LOG_NAME_HINTS)


def collect_files(paths: Sequence[str]) -> List[str]:
    """Expand files/directories into a de-duplicated, ordered list of log files."""
    files: List[str] = []
    for path in paths:
        if os.path.isdir(path):
            for root, dirs, names in os.walk(path):
                dirs.sort()
                for name in sorted(names):
                    if _looks_like_log(name):
                        files.append(os.path.join(root, name))
        elif os.path.isfile(path):
            files.append(path)
        else:
            raise FileNotFoundError("path not found: %s" % path)
    seen = set()
    unique = []
    for item in files:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


def open_log(path: str):
    if path.lower().endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def scan(paths: Sequence[str], fmt: str = "auto", year: Optional[int] = None,
         stats: Optional[ScanStats] = None) -> Iterator[LogEntry]:
    """Validate paths eagerly, then lazily yield parsed entries."""
    stats = stats if stats is not None else ScanStats()
    files = collect_files(paths)

    def _iter() -> Iterator[LogEntry]:
        for path in files:
            stats.files += 1
            stats.sources.append(path)
            try:
                with open_log(path) as handle:
                    for number, line in enumerate(handle, 1):
                        line = line.rstrip("\r\n")
                        if not line.strip():
                            continue
                        stats.total_lines += 1
                        entry = parse_line(line, path, number, fmt, year)
                        if entry is None:
                            stats.skipped_lines += 1
                            continue
                        stats.parsed_lines += 1
                        yield entry
            except (OSError, EOFError) as exc:
                stats.errors.append("%s: %s" % (path, exc))

    return _iter()
