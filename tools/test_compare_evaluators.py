#!/usr/bin/env python3
"""Tests for tools/compare_evaluators.py (stdlib unittest, synthetic outputs).

NONCRYPTOGRAPHIC mock fixtures only. Run: python3 -I tools/test_compare_evaluators.py
"""
import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("compare_evaluators", HERE / "compare_evaluators.py")
ce = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ce)

EXPECTED = {
    "a-valid": ("VALID", None, None),
    "b-invalid": ("INVALID", "POLICY_MISMATCH", None),
}


def tsv(*rows):
    return "\n".join("\t".join(r) for r in rows) + "\n"


def jsonl(*objs):
    return "\n".join(json.dumps(o, sort_keys=True) for o in objs) + "\n"


GOOD_PY = tsv(("a-valid", "VALID", "-", "-"), ("b-invalid", "INVALID", "POLICY_MISMATCH", "-"))
GOOD_NODE = GOOD_PY
GOOD_RUST = jsonl(
    {"fixture_id": "a-valid", "status": "VALID", "reason": None, "final_state": None},
    {"fixture_id": "b-invalid", "status": "INVALID", "reason": "POLICY_MISMATCH", "final_state": None},
)


def run(expected, py, node, rust):
    outs, errs = {}, []
    for name, text, parser in (("python", py, ce.parse_tsv), ("node", node, ce.parse_tsv),
                               ("rust", rust, ce.parse_jsonl)):
        if text is None:
            continue
        d, e = parser(name, text)
        outs[name] = d
        errs.extend(e)
    rows, problems = ce.compare(expected, outs, errs)
    return rows, problems


class CompareTests(unittest.TestCase):
    def test_agreement_has_no_problems(self):
        rows, problems = run(EXPECTED, GOOD_PY, GOOD_NODE, GOOD_RUST)
        self.assertEqual(problems, [])
        self.assertTrue(all(r.ok for r in rows))

    def test_one_evaluator_differs(self):
        bad_node = tsv(("a-valid", "VALID", "-", "-"), ("b-invalid", "INVALID", "INVALID_ENCODING", "-"))
        rows, problems = run(EXPECTED, GOOD_PY, bad_node, GOOD_RUST)
        self.assertTrue(problems)
        bad = [r for r in rows if not r.ok]
        self.assertEqual([r.fixture_id for r in bad], ["b-invalid"])
        self.assertIn("DISAGREE", " ".join(bad[0].notes))

    def test_missing_fixture_in_one_evaluator(self):
        rust_missing = jsonl({"fixture_id": "a-valid", "status": "VALID", "reason": None, "final_state": None})
        rows, problems = run(EXPECTED, GOOD_PY, GOOD_NODE, rust_missing)
        self.assertTrue(problems)
        bad = [r for r in rows if not r.ok]
        self.assertEqual([r.fixture_id for r in bad], ["b-invalid"])
        self.assertIn("MISSING in rust", " ".join(bad[0].notes))

    def test_extra_fixture_not_in_tree(self):
        py_extra = GOOD_PY + tsv(("c-ghost", "VALID", "-", "-"))
        node_extra = GOOD_NODE + tsv(("c-ghost", "VALID", "-", "-"))
        rust_extra = GOOD_RUST + jsonl({"fixture_id": "c-ghost", "status": "VALID", "reason": None, "final_state": None})
        rows, problems = run(EXPECTED, py_extra, node_extra, rust_extra)
        self.assertTrue(problems)
        bad = [r for r in rows if not r.ok]
        self.assertEqual([r.fixture_id for r in bad], ["c-ghost"])
        self.assertIn("EXTRA", " ".join(bad[0].notes))

    def test_all_agree_but_differ_from_expected_block(self):
        all_valid = tsv(("a-valid", "VALID", "-", "-"), ("b-invalid", "VALID", "-", "-"))
        rust_valid = jsonl(
            {"fixture_id": "a-valid", "status": "VALID", "reason": None, "final_state": None},
            {"fixture_id": "b-invalid", "status": "VALID", "reason": None, "final_state": None},
        )
        rows, problems = run(EXPECTED, all_valid, all_valid, rust_valid)
        self.assertTrue(problems)
        bad = [r for r in rows if not r.ok]
        self.assertEqual([r.fixture_id for r in bad], ["b-invalid"])
        self.assertIn("differs from expected", " ".join(bad[0].notes))

    def test_malformed_tsv_line_is_reported(self):
        py_bad = GOOD_PY + "b-invalid\tINVALID\n"  # 2 fields, malformed
        rows, problems = run(EXPECTED, py_bad, GOOD_NODE, GOOD_RUST)
        self.assertTrue(any("expected 4 TSV fields" in p for p in problems))

    def test_blank_tsv_line_is_reported(self):
        rows, problems = run(EXPECTED, GOOD_PY + "\n", GOOD_NODE, GOOD_RUST)
        self.assertTrue(any("blank line" in p for p in problems))

    def test_duplicate_tsv_fixture_is_reported(self):
        py_dup = GOOD_PY + tsv(("a-valid", "VALID", "-", "-"))
        rows, problems = run(EXPECTED, py_dup, GOOD_NODE, GOOD_RUST)
        self.assertTrue(any("duplicate fixture_id" in p for p in problems))

    def test_malformed_jsonl_bad_json(self):
        rows, problems = run(EXPECTED, GOOD_PY, GOOD_NODE, GOOD_RUST + "{not json\n")
        self.assertTrue(any("rust" in p and "invalid JSON" in p for p in problems))

    def test_jsonl_missing_key_is_reported(self):
        rust_bad = jsonl({"fixture_id": "a-valid", "status": "VALID", "reason": None})
        rows, problems = run(EXPECTED, GOOD_PY, GOOD_NODE, rust_bad)
        self.assertTrue(any("keys must be" in p for p in problems))

    def test_jsonl_wrong_type_is_reported(self):
        rust_bad = jsonl({"fixture_id": "a-valid", "status": 1, "reason": None, "final_state": None})
        rows, problems = run(EXPECTED, GOOD_PY, GOOD_NODE, rust_bad)
        self.assertTrue(any("keys must be" in p or "status must be" in p for p in problems))

    def test_skip_rust_still_checks_expected(self):
        rows, problems = run(EXPECTED, GOOD_PY, GOOD_NODE, None)
        self.assertEqual(problems, [])
        wrong = tsv(("a-valid", "INVALID", "POLICY_MISMATCH", "-"), ("b-invalid", "INVALID", "POLICY_MISMATCH", "-"))
        rows, problems = run(EXPECTED, wrong, wrong, None)
        self.assertTrue(problems)


class ExpectedLoaderTests(unittest.TestCase):
    def _write(self, base, rel, doc):
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(doc), encoding="utf-8")

    def test_loads_expected_and_skips_schema(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            self._write(base, "x/a.json", {"fixture_id": "a-valid", "expected": {"status": "VALID"}})
            self._write(base, "x/b.json", {"fixture_id": "b-invalid",
                                           "expected": {"status": "INVALID", "reason": "POLICY_MISMATCH"}})
            self._write(base, ce.SCHEMA_REL, {"not": "a fixture"})
            exp = ce.load_expected(base)
            self.assertEqual(exp, {"a-valid": ("VALID", None, None),
                                   "b-invalid": ("INVALID", "POLICY_MISMATCH", None)})

    def test_duplicate_fixture_id_is_hard_error(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            self._write(base, "x/a.json", {"fixture_id": "dup", "expected": {"status": "VALID"}})
            self._write(base, "y/b.json", {"fixture_id": "dup", "expected": {"status": "VALID"}})
            with self.assertRaises(ce.Problem):
                ce.load_expected(base)

    def test_missing_expected_status_is_hard_error(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            self._write(base, "x/a.json", {"fixture_id": "a", "expected": {}})
            with self.assertRaises(ce.Problem):
                ce.load_expected(base)


class CliTests(unittest.TestCase):
    def test_real_tree_python_and_node_agree_skip_rust(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = ce.main(["--skip-rust"])
        self.assertEqual(rc, 0, out.getvalue())

    def test_bad_fixture_dir_is_usage_error(self):
        with tempfile.TemporaryDirectory() as td, contextlib.redirect_stdout(io.StringIO()):
            rc = ce.main(["--skip-rust", "--fixtures", str(Path(td) / "nope")])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
