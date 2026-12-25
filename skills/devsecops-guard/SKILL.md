---
name: devsecops-guard
description: Evidence-driven DevSecOps audit and remediation loop combining Secret Shield (API keys, tokens, private keys, DB URIs, and high-entropy secrets into masked findings and SARIF v2.1.0) with Log Sentinel (nginx/Apache access and sshd auth logs for brute force, injection, exposed .env/.git detection, HTML dashboard, and quality gates). Use before git commit, push, or pull request; when asked to scan a repo for leaked secrets, check staged changes, audit git history for credentials, verify a security fix, generate SARIF for GitHub Code Scanning, or analyze server/web logs for attacks. Zero dependencies (Python 3 stdlib only), offline-capable, and Termux-ready.
---

# DevSecOps Guard

Run deterministic security gates with bundled scanners and produce verifiable, non-secret-leaking evidence (`evidence.json`, SARIF, HTML dashboard) for commits and pull requests.

## Core rules

- **Never print or read raw secrets into context.** `guard.py` and its outputs contain masked matches (`sk-p************EFGH`) and SHA-256 fingerprints only. Do not `cat` a flagged `.env` or credential file to "inspect" it — use the reported `file:line` and masked match.
- **Never baseline a live leak just to pass.** `--write-baseline` is only for reviewed false positives or intentional test fixtures. Real leaked credentials must be rotated and removed.
- **A fix is only proven by a re-run.** After editing code to remove a leak, re-run `guard.py` and confirm exit code `0`. Attach the new artifact hashes to the PR/commit summary as proof.
- **Do not silently overwrite hooks or baselines.** `guard.py` refuses to overwrite an existing foreign pre-commit hook without `--force` and warns before replacing an existing baseline file.

## Quick start

Run the bundled runner with an explicit interpreter (required on Termux shared storage, which is mounted `noexec`):

```bash
# Full working-tree secret scan (default)
python3 scripts/guard.py --repo /path/to/repo

# Staged changes only (pre-commit equivalent)
python3 scripts/guard.py --repo /path/to/repo --staged

# Last N commits history forensics
python3 scripts/guard.py --repo /path/to/repo --history 50

# Secret scan + server log analysis with log gate
python3 scripts/guard.py --repo /path/to/repo --logs /var/log/nginx /var/log/auth.log --fail-on high
```

Exit codes:
- `0`: all gates passed.
- `1`: gate failed (active secret findings or log gate exceeded).
- `2`: usage or scanner execution error.

## Audit -> Remediate -> Verify loop

1. **Baseline run**: execute `guard.py` with `--repo` pointing at the target repository. Default output directory is `<repo>/.devsecops-guard/` (automatically added to `.git/info/exclude` so artifacts are never committed).
2. **Read the evidence**: parse `<out-dir>/evidence.json`. Each secret finding has `rule_id`, `severity`, `file`, `line`, `masked_match`, `fingerprint`, and optional `commit_hash`. Log findings are summarized under `logs` (risk score 0–100, verdict, per-rule counts).
3. **Remediate safely**:
   - Replace hardcoded secrets with environment variables or a secret manager (`process.env.*` in Node.js, `os.environ` in Python, `env()` in Laravel). Put placeholders in `.env.example`, and confirm real secret files (`.env`, `*.pem`, `*.key`) are in `.gitignore`.
   - Treat any credential committed to Git as compromised: instruct the user to revoke/rotate it at the provider. Removing the line from HEAD does not invalidate the secret. For committed history cleanup, see [references/remediation.md](references/remediation.md).
   - For log findings (brute force, `sensitive_exposed`, `injection_attempt`), apply the matching server/WAF remediation in [references/remediation.md](references/remediation.md). Do not edit raw log files to hide attacks.
   - For reviewed false positives only, use `--write-baseline` (writes `<repo>/secret-shield.baseline.json`, then automatically re-verifies).
4. **Re-verify**: run `guard.py` again until exit code is `0`. Report the `gate.passed` status and `artifacts.sarif.sha256` hash as evidence.

## Pre-commit protection

Install a local Git hook that blocks commits containing staged secrets:

```bash
python3 scripts/guard.py --repo /path/to/project --install-hook
```

The hook runs `guard.py --staged` and exits `1` (blocking commit) on findings. Existing non-guard hooks are protected unless `--force` is explicitly requested.

## SARIF and GitHub Code Scanning

`guard.py` always writes `devsecops-guard.sarif` (SARIF v2.1.0 with `secret-shield` and optional `log-sentinel` runs, masked messages, and repo-relative URIs). Upload it in CI with `github/codeql-action/upload-sarif` so alerts appear in GitHub's Security tab.

For a ready-to-use GitHub Actions workflow (SARIF upload, evidence artifact retention, PR evidence comment) and log-path tips, read [references/ci-integration.md](references/ci-integration.md).

## Scanner notes and limitations

- Bundled scanners live in `scripts/vendor/secret-shield` and `scripts/vendor/log-sentinel` (MIT licensed, from `Ditthtzyriness/secret-shield` and `Ditthtzyriness/log-sentinel`). They are self-contained Python stdlib tools and never require network access.
- Secret Shield skips `vendor/`, `node_modules/`, `dist/`, `build/`, `.venv/`, lockfiles, and files larger than 1 MB by default. Use explicit path checks if secrets might live in skipped directories.
- Log Sentinel expects nginx/Apache common/combined access logs and syslog/ISO sshd auth logs (plain or `.gz`). Syslog timestamps lack a year — pass `--log-format auth` or check log-sentinel options if analyzing old archives. Exit code `1` from log-sentinel means gate failure; `2` means unreadable input.
- Never run log-sentinel or active network probing against systems without authorization; log analysis here is strictly passive on local files.
