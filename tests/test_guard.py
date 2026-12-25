#!/usr/bin/env python3
"""End-to-end unittest suite for the bundled devsecops-guard runner (stdlib only)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = REPO_ROOT / "skills" / "devsecops-guard"
GUARD = SKILL_DIR / "scripts" / "guard.py"
LS_SAMPLES = SKILL_DIR / "scripts" / "vendor" / "log-sentinel" / "samples"

# Synthetic strings constructed at runtime so no literal test token sits in source.
FAKE_SK = "sk-proj-" + "A1b2C3d4" * 5
FAKE_GHP = "ghp_" + "Z9y8X7w6" * 5


class GuardRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        subprocess.run(["git", "init", "-q", str(self.repo)], check=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.email", "test@example.com"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "config", "user.name", "Test"], check=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_guard(self, *extra: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(GUARD), "--repo", str(self.repo), *extra],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_clean_repo_passes_with_valid_sarif_and_hashes(self) -> None:
        (self.repo / "app.js").write_text("const key = process.env.API_KEY;\n", encoding="utf-8")
        res = self.run_guard()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        ev = json.loads((self.repo / ".devsecops-guard" / "evidence.json").read_text())
        self.assertTrue(ev["gate"]["passed"])
        self.assertEqual(ev["secrets"]["total_findings"], 0)
        self.assertEqual(len(ev["artifacts"]["sarif"]["sha256"]), 64)
        sarif = json.loads(Path(ev["artifacts"]["sarif"]["path"]).read_text())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "secret-shield")
        # Output directory is excluded locally via .git/info/exclude.
        exclude = (self.repo / ".git" / "info" / "exclude").read_text()
        self.assertIn(".devsecops-guard/", exclude)

    def test_planted_secret_fails_gate_and_never_leaks_raw_secret(self) -> None:
        (self.repo / "leak.py").write_text(f'api_key = "{FAKE_SK}"\n', encoding="utf-8")
        res = self.run_guard()
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertNotIn(FAKE_SK, res.stdout)
        self.assertNotIn(FAKE_SK, res.stderr)
        out_dir = self.repo / ".devsecops-guard"
        for artifact in out_dir.iterdir():
            self.assertNotIn(FAKE_SK, artifact.read_text(errors="replace"), f"leak in {artifact.name}")
        ev = json.loads((out_dir / "evidence.json").read_text())
        self.assertFalse(ev["gate"]["passed"])
        self.assertEqual(ev["secrets"]["findings"][0]["rule_id"], "SEC-003")
        self.assertIn("*", ev["secrets"]["findings"][0]["masked_match"])

    def test_staged_mode_and_pre_commit_hook(self) -> None:
        (self.repo / "committed.py").write_text("safe = 1\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "committed.py"], check=True)
        subprocess.run(["git", "-C", str(self.repo), "commit", "-qm", "init"], check=True)

        (self.repo / "staged.py").write_text(f'token = "{FAKE_GHP}"\n', encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo), "add", "staged.py"], check=True)

        # Unstaged working tree ignores staged.py? It is staged and on disk, so test staged specifically.
        res = self.run_guard("--staged", "--quiet")
        self.assertEqual(res.returncode, 1)

        hook = self.run_guard("--install-hook")
        self.assertEqual(hook.returncode, 0, hook.stderr)
        commit = subprocess.run(
            ["git", "-C", str(self.repo), "commit", "-m", "should be blocked"],
            capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(commit.returncode, 0, "pre-commit hook failed to block secret commit")

    def test_hook_does_not_clobber_foreign_hook_without_force(self) -> None:
        hooks = self.repo / ".git" / "hooks"
        hooks.mkdir(exist_ok=True)
        (hooks / "pre-commit").write_text("#!/bin/sh\necho custom\n", encoding="utf-8")
        res = self.run_guard("--install-hook")
        self.assertEqual(res.returncode, 2)
        self.assertIn("custom", (hooks / "pre-commit").read_text())

    def test_log_sentinel_gate_and_html_dashboard(self) -> None:
        (self.repo / "readme.txt").write_text("hello\n", encoding="utf-8")
        res_fail = self.run_guard("--logs", str(LS_SAMPLES), "--fail-on", "high")
        self.assertEqual(res_fail.returncode, 1, res_fail.stderr)
        out_dir = self.repo / ".devsecops-guard"
        self.assertTrue((out_dir / "log-sentinel-report.html").is_file())
        ev = json.loads((out_dir / "evidence.json").read_text())
        self.assertFalse(ev["logs"]["gate"]["passed"])
        self.assertIn(ev["logs"]["verdict"], ("CRITICAL", "HIGH", "ELEVATED"))
        sarif = json.loads((out_dir / "devsecops-guard.sarif").read_text())
        self.assertEqual(len(sarif["runs"]), 2)
        self.assertGreater(len(sarif["runs"][1]["results"]), 0)

        res_ok = self.run_guard("--logs", str(LS_SAMPLES), "--fail-on", "none", "--quiet")
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)

    def test_invalid_log_path_is_exit_2_not_gate_failure(self) -> None:
        (self.repo / "readme.txt").write_text("hello\n", encoding="utf-8")
        res = self.run_guard("--logs", str(self.repo / "does-not-exist.log"))
        self.assertEqual(res.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
