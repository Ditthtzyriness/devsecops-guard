# CI Integration & Evidence PRs

`guard.py` writes deterministic, hashed artifacts into `<repo>/.devsecops-guard/` (or `--out-dir`):

- `devsecops-guard.sarif` — SARIF v2.1.0 for GitHub Code Scanning (`secret-shield` + optional `log-sentinel` runs).
- `evidence.json` — gate decision, commit SHA, finding counts, masked findings, SHA-256 hashes of every generated report, and next actions.
- `secret-shield.json` — full masked Secret Shield report.
- `log-sentinel-report.json` and `log-sentinel-report.html` — written when `--logs` is passed.

## GitHub Actions workflow

Copy the skill folder into the repository (for example `.github/devsecops-guard/` or `.ci/devsecops-guard/`) so CI runs a pinned, reviewable copy rather than pulling an unpinned script over the network.

Save as `.github/workflows/devsecops-guard.yml`:

```yaml
name: devsecops-guard

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write   # required for Code Scanning SARIF upload

jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run secret gate and emit SARIF
        run: |
          python3 .ci/devsecops-guard/scripts/guard.py \
            --repo . \
            --out-dir "$RUNNER_TEMP/devsecops-guard"

      - name: Upload SARIF to Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ runner.temp }}/devsecops-guard/devsecops-guard.sarif
          category: devsecops-guard

      - name: Upload evidence bundle
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: devsecops-guard-evidence-${{ github.sha }}
          path: ${{ runner.temp }}/devsecops-guard/
          if-no-files-found: warn
          retention-days: 14
```

`if: always()` ensures SARIF and evidence are uploaded even when the gate fails (exit code `1`), so developers can inspect Code Scanning alerts and download the HTML/JSON evidence directly from the failed run. On public forks, GitHub may restrict `security-events: write` — the upload step can then be limited to internal PRs while `evidence.json` artifacts remain available.

### Adding log analysis

Pass one or more log files or directories with `--logs` and tune the gate with `--fail-on` and `--max-score`:

```bash
python3 .ci/devsecops-guard/scripts/guard.py \
  --repo . \
  --logs logs/nginx-access.log logs/auth.log \
  --fail-on high \
  --max-score 60 \
  --out-dir "$RUNNER_TEMP/devsecops-guard"
```

Exit code `1` means either secrets were found or the log gate failed; `evidence.json` -> `gate.reasons` distinguishes them. Exit code `2` means invalid log paths or scanner error — fix paths rather than lowering the gate.

### PR diff-only secret scanning (`--staged` in CI)

On GitHub Actions PR events, `actions/checkout` does not stage the PR diff. Stage the diff blobs into the index first, then run `--staged`:

```bash
git fetch origin "${{ github.base_ref }}"
git diff "origin/${{ github.base_ref }}...HEAD" --binary | git apply --cached
python3 .ci/devsecops-guard/scripts/guard.py --repo . --staged --out-dir "$RUNNER_TEMP/devsecops-guard"
```

`git apply --cached` stages new blobs without modifying the working tree. Keep a full working-tree scan (`--repo .` without `--staged`) on `push` to `main` as a backstop.

## Writing evidence into a PR or commit message

Copy only non-sensitive fields from `evidence.json` — never paste raw log lines or credential values. Example summary:

```markdown
### DevSecOps Gate Evidence
- Result: PASS (commit `a1b2c3d`)
- Secret scan: 0 active findings (3 suppressed by reviewed baseline)
- SARIF SHA-256: `<sha256 from evidence.artifacts.sarif.sha256>`
- Evidence: workflow artifact `devsecops-guard-evidence-<sha>` (evidence.json, SARIF, optional HTML dashboard)
```

## Local pre-commit installation

From the skill directory:

```bash
python3 scripts/guard.py --repo /path/to/project --install-hook
```

On Termux:
- Run `python3` explicitly; Termux shared storage (`/sdcard`, `~/storage/shared`) is mounted `noexec` and ignores executable bits.
- Log paths on shared storage can be slow to read; copy rotated logs into the app private home directory first when analyzing large `.gz` archives.
