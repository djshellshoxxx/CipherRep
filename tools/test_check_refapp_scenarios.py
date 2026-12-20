#!/usr/bin/env python3
"""Mutation tests for tools/check_refapp_scenarios.py (stdlib unittest, noncryptographic).

Run: python3 -I tools/test_check_refapp_scenarios.py
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

import check_refapp_scenarios as crs  # noqa: E402


class CheckRefappScenariosTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="tcrs-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "repo"
        shutil.copytree(ROOT / "docs/reference-app", self.root / "docs/reference-app")
        shutil.copytree(ROOT / "tests/fixtures", self.root / "tests/fixtures")

    def _mutate_doc(self, rel, old, new):
        p = self.root / rel
        txt = p.read_text(encoding="utf-8")
        self.assertIn(old, txt, f"anchor missing in {rel}: {old!r}")
        p.write_text(txt.replace(old, new, 1), encoding="utf-8")

    def test_baseline_passes(self):
        findings, n_scenarios, n_docs = crs.validate_root(self.root)
        self.assertEqual(findings, [])
        self.assertEqual(n_scenarios, 25)
        self.assertEqual(n_docs, 5)

    def test_missing_fixture_fails(self):
        self._mutate_doc(
            "docs/reference-app/demo-scenarios.md",
            "`arithmetic-spec-fail-1799-of-20`",
            "`arithmetic-does-not-exist`",
        )
        findings, *_ = crs.validate_root(self.root)
        self.assertTrue(any("not found" in f for f in findings), findings)

    def test_duplicate_fixture_id_fails(self):
        src = self.root / "tests/fixtures/freshness/fresh-snapshot-too-old.json"
        dup = self.root / "tests/fixtures/freshness/fresh-snapshot-too-old-dup.json"
        shutil.copy2(src, dup)
        findings, *_ = crs.validate_root(self.root)
        self.assertTrue(any("not unique" in f for f in findings), findings)

    def test_mismatched_status_fails(self):
        self._mutate_doc(
            "docs/reference-app/demo-scenarios.md",
            "STALE / STALE_SNAPSHOT",
            "INVALID / STALE_SNAPSHOT",
        )
        findings, *_ = crs.validate_root(self.root)
        self.assertTrue(any("DS-005" in f and "!=" in f for f in findings), findings)

    def test_mismatched_reason_fails(self):
        self._mutate_doc(
            "docs/reference-app/demo-scenarios.md",
            "| DS-002 | Threshold not met (one point short) | 19 ratings of 90 and one of 89; T=90; M=20 (sum 1799) | INVALID / POLICY_MISMATCH |",
            "| DS-002 | Threshold not met (one point short) | 19 ratings of 90 and one of 89; T=90; M=20 (sum 1799) | INVALID / AUDIENCE_MISMATCH |",
        )
        findings, *_ = crs.validate_root(self.root)
        self.assertTrue(any("DS-002" in f and "!=" in f for f in findings), findings)

    def test_fixture_expected_mutation_detected(self):
        p = self.root / "tests/fixtures/policy/policy-audience-mismatch.json"
        doc = json.loads(p.read_text(encoding="utf-8"))
        doc["expected"]["reason"] = "POLICY_MISMATCH"
        p.write_text(json.dumps(doc), encoding="utf-8")
        findings, *_ = crs.validate_root(self.root)
        self.assertTrue(any("DS-014" in f and "!=" in f for f in findings), findings)

    def test_ds001_missing_arithmetic_gate_pass_fails(self):
        self._mutate_doc(
            "docs/reference-app/demo-scenarios.md",
            "App: `arithmetic_gate: PASS`",
            "App: `status: VALID`",
        )
        findings, *_ = crs.validate_root(self.root)
        self.assertTrue(any("DS-001" in f and "arithmetic_gate: PASS" in f for f in findings), findings)

    def test_continue_final_state_mismatch_fails(self):
        self._mutate_doc(
            "docs/reference-app/demo-scenarios.md",
            "final_state `revoked`); verifier mapping GAP | `life-auth-issue-revoke`",
            "final_state `expired`); verifier mapping GAP | `life-auth-issue-revoke`",
        )
        findings, *_ = crs.validate_root(self.root)
        self.assertTrue(any("DS-015" in f and "final_state" in f for f in findings), findings)

    def test_gap_row_missing_from_register_fails(self):
        self._mutate_doc(
            "docs/reference-app/demo-scenarios.md",
            "| GAP-D | DS-021 |",
            "| GAP-D | (none) |",
        )
        findings, *_ = crs.validate_root(self.root)
        self.assertTrue(any("DS-021" in f and "GAP register" in f for f in findings), findings)

    def test_gap_row_marked_pass_fails(self):
        self._mutate_doc(
            "docs/reference-app/demo-scenarios.md",
            "GAP: INCOMPLETE_SNAPSHOT (suggested reason, no status mapping in spec)",
            "GAP: PASS (INCOMPLETE_SNAPSHOT)",
        )
        findings, *_ = crs.validate_root(self.root)
        self.assertTrue(any("DS-021" in f and "passing" in f for f in findings), findings)

    def test_unnegated_overclaim_words_fail(self):
        for word in ("anonymous", "unbreakable", "guarantee", "production-ready"):
            with self.subTest(word=word):
                p = self.root / "docs/reference-app/README.md"
                orig = p.read_text(encoding="utf-8")
                p.write_text(orig + f"\nThis system provides {word} claims.\n", encoding="utf-8")
                findings, *_ = crs.validate_root(self.root)
                p.write_text(orig, encoding="utf-8")
                self.assertTrue(any("overclaim" in f and word in f for f in findings), findings)

    def test_negated_overclaim_passes(self):
        p = self.root / "docs/reference-app/README.md"
        p.write_text(p.read_text(encoding="utf-8") + "\nMakes no guarantee of anonymous or unbreakable status; not production-ready.\n", encoding="utf-8")
        findings, *_ = crs.validate_root(self.root)
        self.assertEqual(findings, [])

    def test_cli_exit_codes(self):
        ok = subprocess.run(
            [sys.executable, "-I", str(TOOLS / "check_refapp_scenarios.py"), "--root", str(self.root)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self._mutate_doc(
            "docs/reference-app/architecture.md",
            "## 1. Purpose and boundary",
            "## 1. Purpose and boundary\nThis prototype is production-ready.",
        )
        bad = subprocess.run(
            [sys.executable, "-I", str(TOOLS / "check_refapp_scenarios.py"), "--root", str(self.root)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(bad.returncode, 1, bad.stdout + bad.stderr)
        self.assertIn("FINDING:", bad.stdout)


if __name__ == "__main__":
    unittest.main()
