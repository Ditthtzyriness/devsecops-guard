#!/usr/bin/env python3
"""devsecops-guard: unified, evidence-backed DevSecOps audit runner.

Bundles Secret Shield (secret & credential leaks -> SARIF) and Log Sentinel
(nginx/Apache access logs & sshd auth logs -> JSON, HTML dashboard, SARIF).
Python 3 standard library only; safe to run offline and on Android Termux.

Exit codes:
  0 - all gates passed
  1 - gate failed (secrets found or log quality gate exceeded)
  2 - usage or execution error
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

BASE_DIR = Path(__file__).resolve().parent
SS_DIR = BASE_DIR / "vendor" / "secret-shield"
LS_DIR = BASE_DIR / "vendor" / "log-sentinel"
VERSION = "1.0.0"

EXIT_OK, EXIT_GATE, EXIT_ERROR = 0, 1, 2

SARIF_LEVEL = {
    "CRITICAL": "error",
    "critical": "error",
    "HIGH": "error",
    "high": "error",
    "MEDIUM": "warning",
    "medium": "warning",
    "LOW": "note",
    "low": "note",
    "info": "note",
}

SS_RULES = [
    ("SEC-001", "Bot API Token", "CRITICAL"),
    ("SEC-002", "GitHub Personal Access / Fine-Grained Token", "CRITICAL"),
    ("SEC-003", "LLM Provider API Key (OpenAI / Anthropic)", "CRITICAL"),
    ("SEC-004", "Google Cloud / Firebase API Key", "HIGH"),
    ("SEC-005", "AWS Access Key ID", "CRITICAL"),
    ("SEC-006", "Cryptographic Private Key Header", "CRITICAL"),
    ("SEC-007", "Database Connection URI with Embedded Credentials", "HIGH"),
    ("SEC-008", "Hardcoded JSON Web Token (JWT)", "MEDIUM"),
    ("SEC-009", "Payment Gateway / Webhook Secret Key", "HIGH"),
    ("SEC-010", "Incoming ChatOps Webhook URL", "HIGH"),
    ("SEC-ENT", "High-Entropy Hardcoded Credential Assignment", "HIGH"),
]

LS_RULES = [
    ("ssh_bruteforce", "SSH brute force", "high"),
    ("ssh_compromise", "SSH login after repeated failures", "critical"),
    ("http_bruteforce", "HTTP repeated 401 / login attempts", "high"),
    ("path_scan", "Path scanning (many 404s)", "medium"),
    ("sensitive_exposed", "Sensitive path exposed with 2xx", "critical"),
    ("sensitive_probe", "Sensitive path probing", "low"),
    ("injection_attempt", "SQLi / traversal / XSS / JNDI / command injection", "medium"),
    ("bad_user_agent", "Known attack-tool User-Agent", "medium"),
    ("request_flood", "Request rate flood", "medium"),
    ("error_spike", "5xx error spike", "medium"),
]

CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def clean_text(value: Any, limit: int = 220) -> str:
    text = CONTROL_CHARS.sub("?", str(value))
    return text if len(text) <= limit else text[: limit - 3] + "..."


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_cmd(cmd: List[str], timeout: int, cwd: Optional[Path] = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def git_info(repo: Path) -> Dict[str, Any]:
    if not (repo / ".git").exists():
        return {"is_repo": False}
    info: Dict[str, Any] = {"is_repo": True}
    for key, args in (
        ("commit", ["rev-parse", "HEAD"]),
        ("branch", ["rev-parse", "--abbrev-ref", "HEAD"]),
    ):
        try:
            res = run_cmd(["git", "-C", str(repo), *args], timeout=10)
            info[key] = res.stdout.strip() if res.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            info[key] = None
    try:
        res = run_cmd(["git", "-C", str(repo), "status", "--porcelain"], timeout=15)
        info["dirty"] = bool(res.stdout.strip()) if res.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        info["dirty"] = None
    return info


def exclude_from_git(repo: Path, out_dir: Path) -> None:
    git_dir = repo / ".git"
    if not git_dir.is_dir():
        return
    try:
        rel = out_dir.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return
    entry = rel.rstrip("/") + "/"
    exclude_path = git_dir / "info" / "exclude"
    try:
        exclude_path.parent.mkdir(parents=True, exist_ok=True)
        existing = exclude_path.read_text(encoding="utf-8") if exclude_path.exists() else ""
        if entry not in existing.splitlines():
            with exclude_path.open("a", encoding="utf-8") as fh:
                if existing and not existing.endswith("\n"):
                    fh.write("\n")
                fh.write(entry + "\n")
    except OSError:
        pass


def secret_sarif(secret_report: Dict[str, Any]) -> Dict[str, Any]:
    descriptors = [
        {
            "id": rid,
            "name": title.replace(" ", ""),
            "shortDescription": {"text": title},
            "defaultConfiguration": {"level": SARIF_LEVEL.get(sev, "warning")},
        }
        for rid, title, sev in SS_RULES
    ]
    results = []
    for item in secret_report.get("findings", []):
        sev = str(item.get("severity", "MEDIUM"))
        results.append({
            "ruleId": item.get("rule_id", "SEC-ENT"),
            "level": SARIF_LEVEL.get(sev, "warning"),
            "message": {
                "text": clean_text(
                    f"{item.get('title')} detected "
                    f"(masked={item.get('masked_match')}, entropy={item.get('entropy')})."
                    + (f" Commit {item.get('commit_hash')[:10]}." if item.get("commit_hash") else "")
                )
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(item.get("file", "unknown")).replace("\\", "/")},
                    "region": {"startLine": max(1, int(item.get("line") or 1))},
                }
            }],
            "partialFingerprints": {"primaryLocationLineHash": str(item.get("fingerprint", ""))},
        })
    return {
        "tool": {
            "driver": {
                "name": "secret-shield",
                "version": "2.0.0",
                "informationUri": "https://github.com/Ditthtzyriness/secret-shield",
                "rules": descriptors,
            }
        },
        "results": results,
    }


def log_sarif(log_report: Dict[str, Any], repo: Path) -> Dict[str, Any]:
    sources = log_report.get("sources", [])
    uri = "logs/security.log"
    if sources:
        src = Path(str(sources[0]))
        try:
            uri = src.resolve().relative_to(repo.resolve()).as_posix()
        except (ValueError, OSError):
            uri = src.name

    results = []
    for finding in log_report.get("findings", []):
        sev = str(finding.get("severity", "medium"))
        samples = [clean_text(s, 120) for s in list(finding.get("evidence", []))[:3]]
        msg = f"{finding.get('title')} from {finding.get('ip')} ({finding.get('count')} events). {clean_text(finding.get('detail'))}"
        if samples:
            msg += " Samples: " + " | ".join(samples)
        results.append({
            "ruleId": f"LS-{finding.get('rule')}",
            "level": SARIF_LEVEL.get(sev, "warning"),
            "message": {"text": clean_text(msg, 900)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": 1},
                }
            }],
        })

    descriptors = [
        {
            "id": f"LS-{rid}",
            "name": rid,
            "shortDescription": {"text": title},
            "defaultConfiguration": {"level": SARIF_LEVEL.get(sev, "warning")},
        }
        for rid, title, sev in LS_RULES
    ]
    return {
        "tool": {
            "driver": {
                "name": "log-sentinel",
                "version": str(log_report.get("version", "1.0.0")),
                "informationUri": "https://github.com/Ditthtzyriness/log-sentinel",
                "rules": descriptors,
            }
        },
        "results": results,
    }


def install_hook(repo: Path, force: bool) -> None:
    git_dir = repo / ".git"
    if not git_dir.is_dir():
        raise RuntimeError(f"Not a Git repository (no .git directory): {repo}")
    hooks = git_dir / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    hook = hooks / "pre-commit"
    marker = "# devsecops-guard pre-commit hook"
    if hook.exists() and marker not in hook.read_text(encoding="utf-8", errors="replace") and not force:
        raise RuntimeError(f"Existing pre-commit hook found at {hook}. Re-run with --force only after reviewing it.")
    guard_path = BASE_DIR / "guard.py"
    content = (
        "#!/usr/bin/env sh\n"
        f"{marker}\n"
        f'exec "{sys.executable}" "{guard_path}" --repo "{repo.resolve()}" --staged\n'
    )
    hook.write_text(content, encoding="utf-8")
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"[+] Installed pre-commit hook: {hook}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="guard.py",
        description="Unified secret-leak and security-log audit with SARIF + hashed evidence output.",
    )
    p.add_argument("--repo", default=".", help="Target repository directory (default: current directory)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true", help="Scan only staged Git diff additions")
    mode.add_argument("--history", type=int, metavar="N", help="Scan secrets in the last N Git commits")
    p.add_argument("--logs", nargs="+", help="Optional nginx/Apache access or sshd auth log files/directories to analyze")
    p.add_argument("--log-format", choices=("auto", "access", "auth"), default="auto", help="Log format hint (default: auto)")
    p.add_argument("--fail-on", choices=("none", "low", "medium", "high", "critical"), default="high",
                   help="Log gate severity threshold (default: high)")
    p.add_argument("--max-score", type=int, help="Fail if log risk score exceeds 0-100")
    p.add_argument("--write-baseline", action="store_true",
                   help="Write current secret findings to <repo>/secret-shield.baseline.json as accepted baseline, then re-verify")
    p.add_argument("--out-dir", help="Evidence output directory (default: <repo>/.devsecops-guard)")
    p.add_argument("--install-hook", action="store_true", help="Install pre-commit hook running guard.py --staged")
    p.add_argument("--force", action="store_true", help="Allow overwriting an existing non-guard pre-commit hook")
    p.add_argument("--timeout", type=int, default=120, help="Per-scanner timeout in seconds (default: 120)")
    p.add_argument("--quiet", action="store_true", help="Suppress human-readable summary")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.max_score is not None and not 0 <= args.max_score <= 100:
        print("error: --max-score must be between 0 and 100", file=sys.stderr)
        return EXIT_ERROR

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"error: repository directory not found: {repo}", file=sys.stderr)
        return EXIT_ERROR

    if not (SS_DIR / "shield.py").is_file() or not (LS_DIR / "log_sentinel.py").is_file():
        print("error: vendored scanner files missing from scripts/vendor/", file=sys.stderr)
        return EXIT_ERROR

    try:
        if args.install_hook:
            install_hook(repo, args.force)
            return EXIT_OK

        out_dir = Path(args.out_dir).resolve() if args.out_dir else repo / ".devsecops-guard"
        out_dir.mkdir(parents=True, exist_ok=True)
        exclude_from_git(repo, out_dir)

        reasons: List[str] = []
        baseline_written = False

        # Optional: write baseline allowlist, then re-scan to verify suppression.
        if args.write_baseline:
            base_cmd = [sys.executable, str(SS_DIR / "shield.py"), str(repo), "--write-baseline"]
            if args.staged:
                base_cmd.append("--staged")
            elif args.history is not None:
                base_cmd.extend(["--history", str(args.history)])
            res = run_cmd(base_cmd, args.timeout)
            if res.returncode != 0:
                print(f"[secret-shield baseline error] {clean_text(res.stderr or res.stdout)}", file=sys.stderr)
                return EXIT_ERROR
            baseline_written = True

        # 1. Secret Shield run (JSON format is already masked; never print raw file contents).
        ss_cmd = [sys.executable, str(SS_DIR / "shield.py"), str(repo), "--format", "json"]
        if args.staged:
            ss_cmd.append("--staged")
        elif args.history is not None:
            ss_cmd.extend(["--history", str(args.history)])

        try:
            ss_res = run_cmd(ss_cmd, args.timeout)
        except subprocess.TimeoutExpired:
            print(f"error: secret-shield timed out after {args.timeout}s", file=sys.stderr)
            return EXIT_ERROR

        try:
            ss_report = json.loads(ss_res.stdout)
        except json.JSONDecodeError:
            print(f"error: invalid secret-shield output: {clean_text(ss_res.stderr or ss_res.stdout, 500)}", file=sys.stderr)
            return EXIT_ERROR

        # exit code 0 = clean, 1 = findings (gate failure), 2 = scanner error
        if ss_res.returncode not in (0, 1):
            print(f"error: secret-shield failed: {clean_text(ss_res.stderr or ss_res.stdout, 500)}", file=sys.stderr)
            return EXIT_ERROR

        secret_findings = ss_report.get("findings", [])
        secrets_passed = not secret_findings
        if not secrets_passed:
            reasons.append(f"{len(secret_findings)} active secret finding(s) in {ss_report.get('mode')} scan")

        ss_json_path = out_dir / "secret-shield.json"
        ss_json_path.write_text(json.dumps(ss_report, indent=2) + "\n", encoding="utf-8")

        # 2. Optional Log Sentinel run.
        log_summary: Optional[Dict[str, Any]] = None
        ls_run_sarif: Optional[Dict[str, Any]] = None
        log_json_path: Optional[Path] = None
        log_html_path: Optional[Path] = None
        logs_gate_failed = False

        if args.logs:
            stem = out_dir / "log-sentinel-report"
            ls_cmd = [
                sys.executable, str(LS_DIR / "log_sentinel.py"),
                *args.logs,
                "--format", args.log_format,
                "--json", "--html",
                "-o", str(stem),
                "--fail-on", args.fail_on,
            ]
            if args.max_score is not None:
                ls_cmd.extend(["--max-score", str(args.max_score)])
            try:
                ls_res = run_cmd(ls_cmd, args.timeout)
            except subprocess.TimeoutExpired:
                print(f"error: log-sentinel timed out after {args.timeout}s", file=sys.stderr)
                return EXIT_ERROR

            if ls_res.returncode not in (0, 1):
                print(f"error: log-sentinel failed: {clean_text(ls_res.stderr, 500)}", file=sys.stderr)
                return EXIT_ERROR

            log_json_path = stem.with_suffix(".json")
            log_html_path = stem.with_suffix(".html")
            if not log_json_path.is_file():
                print("error: log-sentinel did not produce a JSON report", file=sys.stderr)
                return EXIT_ERROR

            log_report = json.loads(log_json_path.read_text(encoding="utf-8"))
            logs_gate_failed = ls_res.returncode == 1
            if logs_gate_failed:
                reasons.append(
                    f"log-sentinel gate failed (verdict={log_report.get('verdict')}, "
                    f"risk_score={log_report.get('risk_score')}, fail_on={args.fail_on})"
                )
            log_summary = {
                "sources": log_report.get("sources", []),
                "total_lines": log_report.get("total_lines", 0),
                "parsed_lines": log_report.get("parsed_lines", 0),
                "risk_score": log_report.get("risk_score", 0),
                "verdict": log_report.get("verdict", "UNKNOWN"),
                "severity_counts": log_report.get("severity_counts", {}),
                "finding_count": len(log_report.get("findings", [])),
                "gate": {"fail_on": args.fail_on, "max_score": args.max_score, "passed": not logs_gate_failed},
                "top_findings": [
                    {
                        "rule": f.get("rule"),
                        "severity": f.get("severity"),
                        "ip": f.get("ip"),
                        "title": f.get("title"),
                        "count": f.get("count"),
                    }
                    for f in log_report.get("findings", [])[:20]
                ],
            }
            ls_run_sarif = log_sarif(log_report, repo)

        # 3. Unified SARIF for GitHub Code Scanning (codeql-action/upload-sarif).
        sarif_doc = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [secret_sarif(ss_report)] + ([ls_run_sarif] if ls_run_sarif else []),
        }
        sarif_path = out_dir / "devsecops-guard.sarif"
        sarif_path.write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")

        passed = secrets_passed and not logs_gate_failed
        artifacts: Dict[str, Any] = {
            "sarif": {"path": str(sarif_path), "sha256": sha256_file(sarif_path)},
            "secret_json": {"path": str(ss_json_path), "sha256": sha256_file(ss_json_path)},
        }
        if log_json_path and log_html_path and log_html_path.is_file():
            artifacts["log_json"] = {"path": str(log_json_path), "sha256": sha256_file(log_json_path)}
            artifacts["log_html"] = {"path": str(log_html_path), "sha256": sha256_file(log_html_path)}

        next_actions: List[str] = []
        if not secrets_passed:
            next_actions.extend([
                "Remove hardcoded secrets and load them from environment variables or a secret manager; update .env.example with placeholders only.",
                "Revoke and rotate any real credential that was exposed. Masking in reports does not make the credential safe.",
            ])
            if args.history is not None or ss_report.get("mode") != "directory":
                next_actions.append(
                    "For secrets already committed to Git, purge them from history (git filter-repo) and force-push only after coordinating with collaborators."
                )
            next_actions.append(
                "Use --write-baseline ONLY for reviewed false positives or test fixtures. Never baseline an unrotated live credential to make the gate green."
            )
            next_actions.append(f"Re-run: python3 {Path(__file__).resolve()} --repo {repo}" + (" --staged" if args.staged else ""))
        if logs_gate_failed:
            next_actions.append(
                "Review log findings: block hostile source IPs at firewall/WAF, check sensitive_exposed endpoints, and restrict /.env or /.git access."
            )
        if passed:
            next_actions.append("Gate passed. Attach devsecops-guard.sarif (upload-sarif) or evidence hashes to the PR/commit as proof.")

        evidence = {
            "tool": "devsecops-guard",
            "version": VERSION,
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "repo": str(repo),
            "git": git_info(repo),
            "gate": {"passed": passed, "reasons": reasons},
            "secrets": {
                "mode": ss_report.get("mode"),
                "files_scanned": ss_report.get("files_scanned", 0),
                "total_findings": ss_report.get("total_findings", 0),
                "suppressed_count": ss_report.get("suppressed_count", 0),
                "severity_breakdown": ss_report.get("severity_breakdown", {}),
                "baseline_written": baseline_written,
                "findings": [
                    {
                        "rule_id": f.get("rule_id"),
                        "severity": f.get("severity"),
                        "title": f.get("title"),
                        "file": f.get("file"),
                        "line": f.get("line"),
                        "masked_match": f.get("masked_match"),
                        "fingerprint": f.get("fingerprint"),
                        "commit_hash": f.get("commit_hash"),
                    }
                    for f in secret_findings
                ],
            },
            "logs": log_summary,
            "artifacts": artifacts,
            "next_actions": next_actions,
        }
        evidence_path = out_dir / "evidence.json"
        evidence_path.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")

        if not args.quiet:
            print("=== devsecops-guard ===")
            print(f"Repo           : {repo}")
            print(f"Secret scan    : mode={ss_report.get('mode')} files={ss_report.get('files_scanned')} "
                  f"findings={ss_report.get('total_findings')} suppressed={ss_report.get('suppressed_count')}")
            for f in secret_findings[:20]:
                loc = f"{f.get('file')}:{f.get('line')}"
                print(f"  [{f.get('severity')}] {f.get('rule_id')} {loc} ({f.get('masked_match')})")
            if len(secret_findings) > 20:
                print(f"  ... and {len(secret_findings) - 20} more (see secret-shield.json)")
            if log_summary:
                print(f"Log analysis   : verdict={log_summary['verdict']} score={log_summary['risk_score']}/100 "
                      f"findings={log_summary['finding_count']} fail_on={args.fail_on}")
            print(f"GATE           : {'PASS' if passed else 'FAIL'}")
            print(f"Evidence       : {evidence_path}")
            print(f"SARIF          : {sarif_path}")
            if log_html_path and log_html_path.is_file():
                print(f"Log dashboard  : {log_html_path}")

        return EXIT_OK if passed else EXIT_GATE

    except subprocess.TimeoutExpired as exc:
        print(f"error: command timed out: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except (OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
