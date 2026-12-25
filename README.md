# devsecops-guard

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Agent Skills](https://img.shields.io/badge/Agent_Skills-SKILL.md-blueviolet)](skills/devsecops-guard/SKILL.md)

**Evidence-driven DevSecOps guard skill for AI coding agents.** Blocks leaked secrets before they reach commits or PRs, audits server logs for active attacks, and proves every fix with **SARIF v2.1.0** and **SHA-256-hashed evidence** — zero dependencies, fully offline, and ready for Android Termux.

Bundles two zero-dependency Python 3 scanners directly inside the skill so agents never need to `pip install`, `npm install`, or fetch tools from the network:

- [**Secret Shield**](https://github.com/Ditthtzyriness/secret-shield) — API keys, GitHub PATs, LLM keys, private keys, payment/webhook secrets, high-entropy assignments, git staged/history modes, and SHA-256 baseline allowlist.
- [**Log Sentinel**](https://github.com/Ditthtzyriness/log-sentinel) — nginx/Apache access logs and sshd auth logs: brute force, `ssh_compromise`, `.env`/`.git` exposure, SQLi/XSS/traversal probes, risk scoring, quality gate, and a standalone HTML dashboard.

## Why this skill is different

Most security agent skills are prompt checklists. `devsecops-guard` enforces a deterministic **audit → remediate → verify loop**:

1. **Masked by default** — findings use `sk-p************EFGH` and SHA-256 fingerprints. Raw secrets never enter the agent's context window or chat logs.
2. **Proof over claims** — every run writes `evidence.json` containing the commit SHA, gate verdict, artifact SHA-256 hashes, and next actions. Re-running after a fix proves it is actually clean.
3. **GitHub Code Scanning native** — emits unified SARIF v2.1.0 (`secret-shield` + `log-sentinel` runs) ready for `github/codeql-action/upload-sarif`.
4. **Safe automation boundaries** — refuses to overwrite foreign pre-commit hooks without `--force`, excludes its output directory via `.git/info/exclude`, and instructs agents never to baseline a live leak just to pass a gate.
5. **Runs anywhere Python 3 runs** — Linux, macOS, CI runners, and Termux (noexec-safe explicit interpreter invocation).

## Quick install (Agent Skills standard)

Copy `skills/devsecops-guard` into your agent's skills directory:

```bash
# Claude Code (project-level)
mkdir -p .claude/skills && cp -r skills/devsecops-guard .claude/skills/

# Claude Code (user-level, all projects)
mkdir -p ~/.claude/skills && cp -r skills/devsecops-guard ~/.claude/skills/

# Kimi / generic agents supporting .agents/skills
mkdir -p ~/.agents/skills && cp -r skills/devsecops-guard ~/.agents/skills/
```

Then simply ask your agent:
- *"Run devsecops-guard before I commit and fix any leaked secrets."*
- *"Check the last 50 commits for exposed API keys and generate SARIF."*
- *"Analyze our nginx and sshd logs and block if anything critical shows up."*

## Direct CLI usage (no agent required)

Everything works standalone via `skills/devsecops-guard/scripts/guard.py`:

```bash
G=skills/devsecops-guard/scripts/guard.py

# Full working-tree secret audit (default output: .devsecops-guard/)
python3 $G --repo /path/to/project

# Staged changes only
python3 $G --repo /path/to/project --staged

# Git commit history forensics (last 50 commits)
python3 $G --repo /path/to/project --history 50

# Combined secret + log audit with quality gates
python3 $G --repo /path/to/project \
  --logs /var/log/nginx /var/log/auth.log \
  --fail-on high --max-score 60

# Install pre-commit hook that runs guard.py --staged
python3 $G --repo /path/to/project --install-hook
```

| Exit code | Meaning |
|-----------|---------|
| `0` | All gates passed |
| `1` | Gate failed (active secret findings or log threshold exceeded) |
| `2` | Usage error, missing input paths, or scanner error |

### Output artifacts

```
.devsecops-guard/
├── evidence.json              # Gate result, commit info, masked findings, SHA-256 of artifacts
├── devsecops-guard.sarif      # SARIF v2.1.0 for GitHub Code Scanning
├── secret-shield.json         # Masked Secret Shield JSON report
└── log-sentinel-report.*      # JSON + standalone dark HTML dashboard (when --logs used)
```

## CI integration

See [references/ci-integration.md](skills/devsecops-guard/references/ci-integration.md) for a ready-to-copy GitHub Actions workflow (SARIF upload + evidence artifact upload even on failed gates), diff-only PR scanning, and PR evidence summaries.

A self-check CI workflow for this repo is included at [`ci/github-actions.yml`](ci/github-actions.yml) — copy it to `.github/workflows/ci.yml` to enable the CI badge and pipeline on GitHub.

## Repository structure

```
skills/devsecops-guard/
├── SKILL.md                   # Trigger metadata + agent workflow
├── scripts/
│   ├── guard.py               # Unified runner, SARIF merger, evidence & hash writer
│   └── vendor/                # Pinned MIT-licensed Secret Shield & Log Sentinel
├── references/
│   ├── remediation.md         # Per-rule fixes, env patterns, history purge, log actions
│   └── ci-integration.md      # GitHub Actions + PR evidence workflow
└── evals/evals.json           # Behavior evaluation cases for skill tuning
CI and tests are at tests/test_guard.py and ci/github-actions.yml.
```

## Limitations (honest notes)

- Secret Shield skips `vendor/`, `node_modules/`, `dist/`, build folders, lockfiles, and files >1 MB by default, and filters strings containing common placeholder words. Regex scanning complements — never replaces — `.env` hygiene and secret managers.
- Secret scanning does not rotate credentials. Any key committed to Git must be revoked/rotated at the provider, and git history purged if required.
- Log Sentinel holds entries in memory and expects common/combined access logs or sshd `Failed`/`Accepted` auth events.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Credits & License

MIT License — Copyright (c) 2026 Leonardo Ditthtzyriness.

Wraps and redistributes [secret-shield](https://github.com/Ditthtzyriness/secret-shield) and [log-sentinel](https://github.com/Ditthtzyriness/log-sentinel), both MIT licensed. Upstream `LICENSE` files are preserved in `skills/devsecops-guard/scripts/vendor/`.
