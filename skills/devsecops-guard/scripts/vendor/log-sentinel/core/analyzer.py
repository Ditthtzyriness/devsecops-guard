"""Detection rules, scoring and aggregation for log-sentinel."""
from __future__ import annotations

import copy
import ipaddress
import json
import os
import re
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import unquote_plus

from . import __version__
from .models import Finding, IPProfile, LogEntry, Report, severity_rank

SEVERITIES = ("critical", "high", "medium", "low", "info")
VERDICTS = ("CLEAN", "LOW", "ELEVATED", "HIGH", "CRITICAL")
FAIL_LEVELS = ("none", "low", "medium", "high", "critical")

DEFAULT_CONFIG = {
    "window_seconds": 300,
    "top_ips": 20,
    "thresholds": {
        "http_auth_failures": 10,
        "ssh_failures": 5,
        "scan_distinct_404": 15,
        "request_flood": 300,
        "error_5xx_ratio": 0.3,
        "error_5xx_min": 20,
    },
    "login_paths": ["/login", "/signin", "/wp-login.php", "/xmlrpc.php", "/admin", "/user/login", "/auth"],
    "sensitive_paths": ["/.env", "/.git", "/.aws", "/.ssh", "/.ds_store", "/config.php", "/phpmyadmin", "/pma/", "/server-status", "/etc/passwd", "/actuator", "/backup.sql", "/dump.sql", "/id_rsa", "/cgi-bin/", "/boaform", "/vendor/phpunit"],
    "bad_user_agents": ["sqlmap", "nikto", "nmap", "masscan", "zgrab", "acunetix", "wpscan", "dirbuster", "gobuster", "hydra", "nuclei", "havij", "ffuf"],
    "injection_patterns": [
        "union(\\s|\\+|/\\*.*?\\*/)+select",
        "\\.\\./",
        "<\\s*script",
        "etc/passwd",
        "\\$\\{jndi:",
        "(;|\\|)\\s*(cat|wget|curl|nc)\\s",
        "\\bor\\s+1\\s*=\\s*1",
        "sleep\\(\\s*\\d+\\s*\\)",
        "%00",
    ],
    "trusted_ips": [],
    "severity_points": {"info": 0, "low": 5, "medium": 15, "high": 30, "critical": 50},
    "gate": {"fail_on": "high", "max_score": None},
}


class ConfigError(ValueError):
    """Raised when the configuration file is missing or invalid."""


# --------------------------------------------------------------------------- config

def deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = copy.deepcopy(value)
    return out


def _compile_patterns(cfg: dict) -> List["re.Pattern"]:
    try:
        return [re.compile(p, re.IGNORECASE) for p in cfg["injection_patterns"]]
    except re.error as exc:
        raise ConfigError("invalid injection pattern: %s" % exc)


def _parse_networks(cfg: dict) -> list:
    nets = []
    for item in cfg["trusted_ips"]:
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            raise ConfigError("invalid trusted_ips entry: %s" % item)
    return nets


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate_config(cfg: dict) -> None:
    if not _is_number(cfg.get("window_seconds")) or cfg["window_seconds"] <= 0:
        raise ConfigError("window_seconds must be a positive number")
    if not _is_number(cfg.get("top_ips")) or cfg["top_ips"] < 1:
        raise ConfigError("top_ips must be a number >= 1")
    for name in ("thresholds", "severity_points", "gate"):
        if not isinstance(cfg.get(name), dict):
            raise ConfigError("%s must be an object" % name)
    for key, value in cfg["thresholds"].items():
        if not _is_number(value) or value <= 0:
            raise ConfigError("thresholds.%s must be a positive number" % key)
    for sev in SEVERITIES:
        if not _is_number(cfg["severity_points"].get(sev)):
            raise ConfigError("severity_points.%s must be a number" % sev)
    for key in ("login_paths", "sensitive_paths", "bad_user_agents", "injection_patterns", "trusted_ips"):
        value = cfg.get(key)
        if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
            raise ConfigError("%s must be a list of strings" % key)
    if cfg["gate"].get("fail_on") not in FAIL_LEVELS:
        raise ConfigError("gate.fail_on must be one of: %s" % ", ".join(FAIL_LEVELS))
    max_score = cfg["gate"].get("max_score")
    if max_score is not None and (not isinstance(max_score, int) or isinstance(max_score, bool)
                                  or not 0 <= max_score <= 100):
        raise ConfigError("gate.max_score must be null or an integer 0-100")
    _compile_patterns(cfg)
    _parse_networks(cfg)


def load_config(path: Optional[str] = None) -> dict:
    """Defaults merged with an optional JSON file, then validated."""
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if path:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                user = json.load(handle)
        except OSError as exc:
            raise ConfigError("cannot read config %s: %s" % (path, exc))
        except ValueError as exc:
            raise ConfigError("invalid JSON in %s: %s" % (path, exc))
        if not isinstance(user, dict):
            raise ConfigError("config root must be a JSON object")
        cfg = deep_merge(cfg, user)
    validate_config(cfg)
    return cfg


# --------------------------------------------------------------------------- helpers

def is_trusted(ip: str, networks: Sequence) -> bool:
    if not networks:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def _iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def max_in_window(times: Sequence[Optional[float]], window: float) -> int:
    """Largest number of events inside any sliding window (falls back to len if no timestamps)."""
    stamps = sorted(t for t in times if t is not None)
    if not stamps:
        return len(times)
    best = 0
    low = 0
    for high, value in enumerate(stamps):
        while value - stamps[low] > window:
            low += 1
        best = max(best, high - low + 1)
    return best


def _evidence(entries: Sequence[LogEntry], limit: int = 3) -> Tuple[str, ...]:
    return tuple("%s:%d: %s" % (os.path.basename(e.source) or "-", e.line_no, e.raw[:160]) for e in entries[:limit])


def _make(rule: str, severity: str, ip: str, title: str, detail: str,
          entries: Sequence[LogEntry], count: Optional[int] = None) -> Finding:
    stamps = [e.timestamp for e in entries if e.timestamp is not None]
    return Finding(
        rule=rule, severity=severity, ip=ip, title=title, detail=detail,
        count=len(entries) if count is None else count, evidence=_evidence(entries),
        first_seen=min(stamps) if stamps else None, last_seen=max(stamps) if stamps else None)


def _norm_path(path: str) -> str:
    return path.split("?", 1)[0].lower()


def _is_login_path(path: str, login_paths: Sequence[str]) -> bool:
    base = _norm_path(path).rstrip("/") or "/"
    for item in login_paths:
        item = item.lower().rstrip("/")
        if base == item or base.startswith(item + "/"):
            return True
    return False


def _status_class(status: int) -> str:
    if 100 <= status < 600:
        return "%dxx" % (status // 100)
    return "other"


# --------------------------------------------------------------------------- detectors

def detect_ssh(auth_by_ip: Dict[str, List[LogEntry]], cfg: dict) -> List[Finding]:
    out: List[Finding] = []
    thr = cfg["thresholds"]["ssh_failures"]
    win = cfg["window_seconds"]
    for ip, events in auth_by_ip.items():
        ordered = sorted(events, key=lambda e: (e.timestamp if e.timestamp is not None else 0.0, e.line_no))
        fails = [e for e in ordered if e.event == "failed"]
        peak = max_in_window([e.timestamp for e in fails], win)
        if fails and peak >= thr:
            sev = "critical" if peak >= thr * 4 else "high"
            users = len({e.user for e in fails})
            out.append(_make("ssh_bruteforce", sev, ip, "SSH brute force",
                             "%d failed logins within %ds (threshold %d), %d distinct user(s) targeted"
                             % (peak, win, thr, users), fails))
        seen = 0
        for event in ordered:
            if event.event == "failed":
                seen += 1
            elif event.event == "accepted" and seen >= thr:
                out.append(_make("ssh_compromise", "critical", ip, "SSH login succeeded after repeated failures",
                                 "login accepted for '%s' after %d failures from the same IP" % (event.user, seen),
                                 [event], 1))
                break
    return out


def detect_http_auth(http_by_ip: Dict[str, List[LogEntry]], cfg: dict) -> List[Finding]:
    out: List[Finding] = []
    thr = cfg["thresholds"]["http_auth_failures"]
    win = cfg["window_seconds"]
    for ip, events in http_by_ip.items():
        tries = [e for e in events if e.status == 401 or (
            _is_login_path(e.path, cfg["login_paths"]) and (e.method == "POST" or e.status in (401, 403)))]
        peak = max_in_window([e.timestamp for e in tries], win)
        if tries and peak >= thr:
            sev = "critical" if peak >= thr * 4 else "high"
            out.append(_make("http_bruteforce", sev, ip, "HTTP authentication brute force",
                             "%d login/auth attempts within %ds (threshold %d)" % (peak, win, thr), tries))
    return out


def detect_scan(http_by_ip: Dict[str, List[LogEntry]], cfg: dict) -> List[Finding]:
    out: List[Finding] = []
    thr = cfg["thresholds"]["scan_distinct_404"]
    for ip, events in http_by_ip.items():
        misses = [e for e in events if e.status == 404]
        distinct = {_norm_path(e.path) for e in misses}
        if len(distinct) >= thr:
            sev = "high" if len(distinct) >= thr * 4 else "medium"
            out.append(_make("path_scan", sev, ip, "Path scanning / enumeration",
                             "%d distinct missing paths requested (threshold %d)" % (len(distinct), thr), misses))
    return out


def detect_sensitive(http_by_ip: Dict[str, List[LogEntry]], cfg: dict) -> List[Finding]:
    out: List[Finding] = []
    needles = [s.lower() for s in cfg["sensitive_paths"]]
    for ip, events in http_by_ip.items():
        hits = [e for e in events if any(n in unquote_plus(e.path).lower() for n in needles)]
        if not hits:
            continue
        served = [e for e in hits if 200 <= e.status < 300]
        if served:
            out.append(_make("sensitive_exposed", "critical", ip, "Sensitive path served (HTTP 2xx)",
                             "%d request(s) to sensitive paths returned success, possible data exposure" % len(served),
                             served))
        else:
            sev = "medium" if len(hits) >= 3 else "low"
            out.append(_make("sensitive_probe", sev, ip, "Sensitive path probing",
                             "%d request(s) to sensitive paths (all denied or missing)" % len(hits), hits))
    return out


def detect_injection(http_by_ip: Dict[str, List[LogEntry]], cfg: dict, patterns: Sequence) -> List[Finding]:
    out: List[Finding] = []
    for ip, events in http_by_ip.items():
        hits = []
        for e in events:
            decoded = unquote_plus(unquote_plus(e.path))
            text = e.path + "\n" + decoded
            if any(p.search(text) for p in patterns):
                hits.append(e)
        if not hits:
            continue
        worse = any(e.status >= 500 or 200 <= e.status < 300 for e in hits)
        sev = "high" if (len(hits) >= 5 or worse) else "medium"
        out.append(_make("injection_attempt", sev, ip, "Injection / traversal attempt",
                         "%d request(s) matched attack patterns%s" % (
                             len(hits), " (some got 2xx/5xx responses)" if worse else ""), hits))
    return out


def detect_bad_agents(http_by_ip: Dict[str, List[LogEntry]], cfg: dict) -> List[Finding]:
    out: List[Finding] = []
    tokens = [t.lower() for t in cfg["bad_user_agents"]]
    for ip, events in http_by_ip.items():
        hits = []
        matched = set()
        for e in events:
            agent = e.user_agent.lower()
            found = [t for t in tokens if t in agent]
            if found:
                hits.append(e)
                matched.update(found)
        if hits:
            out.append(_make("bad_user_agent", "medium", ip, "Known attack tool user-agent",
                             "user-agent matched: %s" % ", ".join(sorted(matched)), hits))
    return out


def detect_flood(http_by_ip: Dict[str, List[LogEntry]], cfg: dict) -> List[Finding]:
    out: List[Finding] = []
    thr = cfg["thresholds"]["request_flood"]
    win = cfg["window_seconds"]
    for ip, events in http_by_ip.items():
        peak = max_in_window([e.timestamp for e in events], win)
        if peak >= thr:
            sev = "high" if peak >= thr * 4 else "medium"
            out.append(_make("request_flood", sev, ip, "Request flood",
                             "%d requests within %ds (threshold %d)" % (peak, win, thr), events, len(events)))
    return out


def detect_error_spike(total: int, errors: List[LogEntry], cfg: dict) -> List[Finding]:
    th = cfg["thresholds"]
    if total >= th["error_5xx_min"] and total and len(errors) / float(total) >= th["error_5xx_ratio"]:
        ratio = 100.0 * len(errors) / total
        return [_make("error_spike", "medium", "*", "Server error spike",
                      "%.1f%% of %d HTTP responses were 5xx" % (ratio, total), errors)]
    return []


# --------------------------------------------------------------------------- aggregation

def verdict_for(score: int, findings: Sequence[Finding]) -> str:
    level = 0
    if score > 0:
        level = 1
    if score >= 25:
        level = 2
    if score >= 60:
        level = 3
    if score >= 85:
        level = 4
    top = max((severity_rank(f.severity) for f in findings), default=-1)
    floor = {4: 3, 3: 2, 2: 1}.get(top, 0)
    return VERDICTS[max(level, floor)]


def _timeline(points: Sequence[Tuple[Optional[float], bool]]) -> Tuple[Dict[str, object], ...]:
    stamped = [(t, bad) for t, bad in points if t is not None]
    if not stamped:
        return ()
    low = min(t for t, _ in stamped)
    high = max(t for t, _ in stamped)
    span = high - low
    if span <= 10 * 86400:
        bucket = 3600
    elif span <= 240 * 86400:
        bucket = 86400
    else:
        bucket = int(span // 240) + 1
    start = int(low // bucket) * bucket
    size = int((high - start) // bucket) + 1
    events = [0] * size
    bad_counts = [0] * size
    for t, bad in stamped:
        idx = int((t - start) // bucket)
        events[idx] += 1
        if bad:
            bad_counts[idx] += 1
    return tuple({"t": _iso(start + i * bucket), "events": events[i], "suspicious": bad_counts[i]}
                 for i in range(size))


def analyze(entries: Iterable[LogEntry], cfg: Optional[dict] = None, sources: Sequence[str] = (),
            total_lines: int = 0, skipped_lines: int = 0, now: Optional[float] = None) -> Report:
    """Run every detector and aggregate the result into an immutable Report."""
    cfg = cfg or load_config()
    items = list(entries)
    networks = _parse_networks(cfg)
    patterns = _compile_patterns(cfg)

    http_by_ip: Dict[str, List[LogEntry]] = defaultdict(list)
    auth_by_ip: Dict[str, List[LogEntry]] = defaultdict(list)
    status_counts: Counter = Counter()
    points: List[Tuple[Optional[float], bool]] = []
    http_total = 0
    errors_5xx: List[LogEntry] = []
    for e in items:
        bad = False
        if e.kind == "http":
            http_total += 1
            status_counts[_status_class(e.status)] += 1
            bad = e.status >= 400
            if e.status >= 500:
                errors_5xx.append(e)
        elif e.kind == "auth":
            bad = e.event == "failed"
        points.append((e.timestamp, bad))
        if is_trusted(e.ip, networks):
            continue
        (http_by_ip if e.kind == "http" else auth_by_ip)[e.ip].append(e)

    findings: List[Finding] = []
    findings += detect_ssh(auth_by_ip, cfg)
    findings += detect_http_auth(http_by_ip, cfg)
    findings += detect_scan(http_by_ip, cfg)
    findings += detect_sensitive(http_by_ip, cfg)
    findings += detect_injection(http_by_ip, cfg, patterns)
    findings += detect_bad_agents(http_by_ip, cfg)
    findings += detect_flood(http_by_ip, cfg)
    findings += detect_error_spike(http_total, errors_5xx, cfg)
    findings.sort(key=lambda f: (-severity_rank(f.severity), -f.count, f.ip, f.rule))

    pts = cfg["severity_points"]
    risk = min(100, int(sum(pts.get(f.severity, 0) for f in findings)))

    profiles: List[IPProfile] = []
    for ip in set(http_by_ip) | set(auth_by_ip):
        web = http_by_ip.get(ip, [])
        mine = [f for f in findings if f.ip == ip]
        profiles.append(IPProfile(
            ip=ip, requests=len(web),
            errors_4xx=sum(1 for e in web if 400 <= e.status < 500),
            errors_5xx=sum(1 for e in web if e.status >= 500),
            auth_failures=sum(1 for e in auth_by_ip.get(ip, []) if e.event == "failed"),
            score=min(100, int(sum(pts.get(f.severity, 0) for f in mine))),
            rules=tuple(sorted({f.rule for f in mine}))))
    profiles.sort(key=lambda p: (-p.score, -p.requests, -p.auth_failures, p.ip))

    sev_counts = Counter(f.severity for f in findings)
    stamp = time.time() if now is None else now
    return Report(
        tool="log-sentinel", version=__version__, generated_at=_iso(stamp) or "",
        sources=tuple(sources), total_lines=total_lines or (len(items) + skipped_lines),
        parsed_lines=len(items), skipped_lines=skipped_lines, http_entries=http_total,
        auth_entries=len(items) - http_total, risk_score=risk, verdict=verdict_for(risk, findings),
        severity_counts={s: sev_counts.get(s, 0) for s in SEVERITIES},
        status_counts=dict(sorted(status_counts.items())), timeline=_timeline(points),
        top_ips=tuple(profiles[: int(cfg["top_ips"])]), findings=tuple(findings))


def evaluate_gate(report: Report, fail_on: str = "high", max_score: Optional[int] = None) -> Tuple[bool, List[str]]:
    """CI quality gate. Returns (failed, reasons)."""
    reasons: List[str] = []
    if fail_on and fail_on != "none":
        threshold = severity_rank(fail_on)
        hit = sum(1 for f in report.findings if severity_rank(f.severity) >= threshold)
        if hit:
            reasons.append("%d finding(s) at or above severity '%s'" % (hit, fail_on))
    if max_score is not None and report.risk_score > max_score:
        reasons.append("risk score %d exceeds max-score %d" % (report.risk_score, max_score))
    return (bool(reasons), reasons)
