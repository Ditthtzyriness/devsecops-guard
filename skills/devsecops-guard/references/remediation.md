# Remediation Playbook

Reference for fixing `devsecops-guard` findings without leaking raw secrets into chat or reports.

## Secret Shield rule IDs

| Rule | Finding | Severity | Fix pattern |
|------|---------|----------|-------------|
| `SEC-001` | Bot API Token (Telegram-style) | CRITICAL | Revoke via BotFather (`/revoke`), store in `BOT_TOKEN` env var. |
| `SEC-002` | GitHub PAT / fine-grained token | CRITICAL | Revoke in GitHub Settings -> Developer settings -> Personal access tokens. Replace with `GITHUB_TOKEN` / GitHub App token in CI. |
| `SEC-003` | LLM API key (OpenAI / Anthropic) | CRITICAL | Rotate in provider console immediately. Read via `process.env.OPENAI_API_KEY` / `os.environ["ANTHROPIC_API_KEY"]`. |
| `SEC-004` | Google Cloud / Firebase API key | HIGH | Rotate key, restrict by IP/HTTP referrer and API scope in Google Cloud Console. |
| `SEC-005` | AWS Access Key ID | CRITICAL | Deactivate/delete key in IAM, prefer IAM roles or OIDC federation over static keys. |
| `SEC-006` | Private key header (RSA/EC/OPENSSH/PGP) | CRITICAL | Remove key file from repo and history. Load from mounted secret path or CI secret store; add `*.pem`, `*.key`, `id_rsa*` to `.gitignore`. |
| `SEC-007` | Database URI with embedded password | HIGH | Rotate DB password, move full DSN to `DATABASE_URL` env var. |
| `SEC-008` | Hardcoded JWT | MEDIUM | Decode header/payload only to identify issuer (`alg`/`iss`) — never execute or exfiltrate tokens. Use short-lived tokens from env or auth flow. |
| `SEC-009` | Payment gateway secret (Midtrans / Stripe / DOKU) | HIGH | Rotate server/webhook key in payment dashboard; keep only public client key in frontend code. |
| `SEC-010` | Slack / Discord webhook URL | HIGH | Delete and recreate webhook in workspace/server settings; store new URL in `SLACK_WEBHOOK_URL` secret. |
| `SEC-ENT` | High-Entropy assignment | HIGH | Inspect context at `file:line` without pasting value. Distinguish random secret from base64 cert/public test vector. Replace or baseline. |

Upstream note: Secret Shield's `is_false_positive` filter discards matches containing placeholder hints (`example`, `sample`, `dummy`, `placeholder`, `your_token`, `your_api_key`, `your_secret`, `changeme`, `replace_me`, `xxxxxxxx`) anywhere in the full matched token. Because this check also runs on the whole database URI, a staging/real DSN with hostname `db.example.com` (or a password containing `sample`) can be skipped by `SEC-007`. When reviewing `.env*` files with connection strings, double-check DSNs manually rather than assuming a clean scan proves no embedded credentials exist.

## Safe code replacement patterns

**Node.js / Next.js (never expose server secrets with `NEXT_PUBLIC_`)**
```javascript
const apiKey = process.env.OPENAI_API_KEY;
if (!apiKey) throw new Error("Missing OPENAI_API_KEY");
```

**Python**
```python
import os
api_key = os.environ["LLM_API_KEY"]  # fail fast when missing
```

**PHP / Laravel**
```php
$key = env('MIDTRANS_SERVER_KEY');
```

Always pair `.env` cleanup with a committed `.env.example` containing placeholders like `OPENAI_API_KEY=replace_me` and `.gitignore` entries for `.env`, `.env.local`, `.env.production` (keep `.env.example` tracked via `!.env.example`).

## Purging committed secrets from Git history

1. **Rotate first.** History rewriting does not revoke a stolen key.
2. Confirm with the user before rewriting history — it rewrites commit SHAs and requires force-pushing shared branches.
3. Preferred tool (outside this stdlib-only skill, install if permitted): `git filter-repo` or `git filter-branch --force` for small repos. Remove file (`--invert-paths --path config.py`) or replace text (`--replace-text replacements.txt` where `replacements.txt` contains the literal secret on the local machine only — do not paste the secret into shell history or PR comments; use `read -s` or a local file).
4. Tell collaborators to re-clone or reset local branches (`git fetch origin && git reset --hard origin/main`).
5. Re-run `python3 scripts/guard.py --repo <repo> --history 50` to verify history is clean.

## Inline suppression vs baseline

- `secret-shield:ignore` comment on a line suppresses that line in upstream Secret Shield — use sparingly and review in code review; never suggest it to hide a real credential.
- `--write-baseline` stores SHA-256 fingerprints in `<repo>/secret-shield.baseline.json` without plaintext secrets. Commit the baseline file if using it for legacy false positives so CI shares the same allowlist.

## Log Sentinel rule IDs

| Rule | Severity | Action |
|------|----------|--------|
| `ssh_bruteforce` | high / critical | Restrict SSH via firewall/security group, disable password auth (`PasswordAuthentication no`), enable `fail2ban` or equivalent rate limiting. |
| `ssh_compromise` | critical | Treat host as compromised: isolate host, revoke affected account keys/credentials, check persistence, preserve forensic disk/log copies before remediation. |
| `http_bruteforce` | high / critical | Add WAF / rate-limit on `/login` endpoints, enforce MFA, alert on distributed attempts. |
| `path_scan` | medium / high | Block scanner IPs at WAF, verify no non-public admin paths respond with 2xx. |
| `sensitive_exposed` | critical | Immediately deny public access to `/.env`, `/.git`, `*.sql`, config backups; rotate any credentials in exposed `.env`. |
| `sensitive_probe` | low / medium | Confirm deny rules return 403/404 consistently; monitor repeat sources. |
| `injection_attempt` | medium / high | Audit matching endpoints for parameter binding (prepared statements), path canonicalization, output encoding. Status `2xx`/`5xx` with 5+ hits warrants code review. |
| `bad_user_agent` | medium | Block known scanner UAs at WAF as noise reduction (not a security boundary). |
| `request_flood` | medium / high | Apply per-IP rate limits and upstream CDN/proxy protection. |
| `error_spike` | medium | Correlate with deploy logs and exception traces; rule out accidental exposure of stack traces. |

Serve `log-sentinel-report.html` or attach it to build artifacts — it is self-contained, uses no external CDN, and escapes untrusted log strings.
