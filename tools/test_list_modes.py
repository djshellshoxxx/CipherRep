#!/usr/bin/env python3
"""Tests for tools/check_fixtures.py --list (python mode). Stdlib only, NONCRYPTOGRAPHIC mock.

Covers: golden TSV lines for three fixtures, sorted order by path relative to the fixtures
dir, stdout/stderr split, ERROR rows (exit 1), computed-not-expected output on a deliberately
wrong-expectation fixture, and unchanged normal-mode output.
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
SCRIPT = TOOLS / "check_fixtures.py"
FIXTURES = ROOT / "tests" / "fixtures"
SCHEMA = FIXTURES / "schema" / "fixture-v0.1.schema.json"

GOLDEN = [
    "arithmetic-count-equals-min-valid\tVALID\t-\t-",
    "life-contrib-skip-validation\tINVALID\tINVALID_TRANSITION\t-",
    "policy-audience-mismatch\tINVALID\tAUDIENCE_MISMATCH\t-",
]


def run(*args):
    return subprocess.run([sys.executable, "-I", str(SCRIPT), *args],
                          capture_output=True, text=True, check=False)


def write_fixture(root, rel, doc):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


ARITH_INPUT = {"ratings": [100, 80], "threshold": 90, "minimum_count": 2}


def on_disk_fixture_count():
    count = sum(1 for p in FIXTURES.rglob("*.json") if p != SCHEMA)
    assert count >= 107, f"expected at least 107 baseline fixtures, found {count}"
    return count


class ListModeTests(unittest.TestCase):
    def test_list_prints_one_line_per_fixture(self):
        r = run("--list")
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = r.stdout.splitlines()
        self.assertEqual(len(lines), on_disk_fixture_count())
        for line in lines:
            self.assertEqual(line.count("\t"), 3, line)

    def test_golden_lines_for_three_fixtures(self):
        lines = run("--list").stdout.splitlines()
        for g in GOLDEN:
            self.assertIn(g, lines)

    def test_sorted_by_path_relative_to_fixtures_dir(self):
        paths = sorted((p for p in FIXTURES.rglob("*.json") if p != SCHEMA),
                       key=lambda p: p.relative_to(FIXTURES).as_posix())
        expected_ids = [json.loads(p.read_text(encoding="utf-8"))["fixture_id"] for p in paths]
        got_ids = [line.split("\t")[0] for line in run("--list").stdout.splitlines()]
        self.assertEqual(got_ids, expected_ids)

    def test_stdout_only_and_clean_stderr_on_clean_tree(self):
        r = run("--list")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stderr, "")
        self.assertNotRegex(r.stdout, r"(?m)^checked \d+ fixture")

    def test_computed_not_expected_and_mismatch_goes_to_stderr(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Deliberate wrong expectation: sum 50 < threshold*N = 180, so computed is
            # INVALID/POLICY_MISMATCH while the fixture claims VALID.
            write_fixture(root, "arithmetic/wrong-expect.json", {
                "fixture_version": "0.1", "fixture_id": "wrong-expect", "profile": "R0-arithmetic",
                "kind": "arithmetic-mock", "input": {"ratings": [20, 30], "threshold": 90, "minimum_count": 2},
                "expected": {"status": "VALID"}, "notes": "deliberately wrong expectation"})
            r = run("--list", "--fixtures", str(root))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, "wrong-expect\tINVALID\tPOLICY_MISMATCH\t-\n")
            self.assertIn("wrong-expect", r.stderr)

    def test_parse_failure_is_error_row_and_exit_1(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_fixture(root, "arithmetic/good.json", {
                "fixture_version": "0.1", "fixture_id": "good", "profile": "R0-arithmetic",
                "kind": "arithmetic-mock", "input": ARITH_INPUT, "expected": {"status": "VALID"}})
            bad = root / "arithmetic" / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            r = run("--list", "--fixtures", str(root))
            self.assertEqual(r.returncode, 1)
            # sorted by relative path: arithmetic/bad.json before arithmetic/good.json
            rows = r.stdout.splitlines()
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[1], "good\tVALID\t-\t-")
            cells = rows[0].split("\t")
            self.assertEqual(cells[0], "bad")
            self.assertEqual(cells[1], "ERROR")
            self.assertTrue(cells[2].startswith("JSONDecodeError"), cells[2])
            self.assertEqual(cells[3], "-")


    def test_relocated_tree_with_schema_is_not_parsed_as_fixture(self):
        # F1: the schema lives under <fixtures>/schema/ in every copy, not only the real tree.
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td) / "fixtures"
            shutil.copytree(FIXTURES, dst)
            self.assertTrue((dst / "schema" / "fixture-v0.1.schema.json").is_file())
            r = run("--list", "--fixtures", str(dst))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertNotIn("\tERROR\t", r.stdout)
            self.assertNotIn("schema", r.stdout)
            self.assertEqual(len(r.stdout.splitlines()), on_disk_fixture_count())
            self.assertEqual(r.stderr, "")

    def test_missing_fixtures_dir_is_nonzero_with_stderr(self):
        # F2: a typo'd --fixtures must not look like an empty, successful run.
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "no-such-dir"
            r = run("--list", "--fixtures", str(missing))
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(r.stdout, "")
            self.assertIn("no-such-dir", r.stderr)

    def test_missing_expected_block_still_computes_row(self):
        # F3: the computed outcome does not depend on the expected block.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_fixture(root, "arithmetic/no-expect.json", {
                "fixture_version": "0.1", "fixture_id": "no-expect", "profile": "R0-arithmetic",
                "kind": "arithmetic-mock", "input": ARITH_INPUT})
            r = run("--list", "--fixtures", str(root))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout, "no-expect\tVALID\t-\t-\n")
            self.assertIn("no-expect", r.stderr)


class NormalModeTests(unittest.TestCase):
    def test_normal_mode_unchanged(self):
        r = run()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, f"checked {on_disk_fixture_count()} fixture(s); 0 finding(s)\n")
        self.assertEqual(r.stderr, "")


if __name__ == "__main__":
    unittest.main()
