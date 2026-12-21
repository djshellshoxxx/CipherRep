#!/usr/bin/env python3
"""Unit and planted-divergence tests for tools/fuzz_differential.py.

Run: python3 -I tools/test_fuzz_differential.py
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

import fuzz_differential as fd  # noqa: E402


class FuzzDifferentialTests(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", str(TOOLS / "fuzz_differential.py"), *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_deterministic_150_case_batch_passes_all_7_profiles(self) -> None:
        proc = self._run_cli("--cases", "150", "--seed", "999")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS: 150/150 differential fuzz cases agree 3-way", proc.stdout)
        for profile in fd.PROFILES:
            self.assertIn(f"{profile}=", proc.stdout)

    def test_corpus_generation_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            c1 = fd.generate_corpus(Path(d1), 70, 4242)
            c2 = fd.generate_corpus(Path(d2), 70, 4242)
            self.assertEqual(list(c1.keys()), list(c2.keys()))
            for fid in c1:
                self.assertEqual(
                    c1[fid][1].read_bytes(),
                    c2[fid][1].read_bytes(),
                )

    def test_corpus_exercises_multiple_statuses_and_pipeline_never_valid(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            corpus = fd.generate_corpus(Path(d), 150, 20261221)
            statuses = set()
            for profile, _, doc in corpus.values():
                st = doc["expected"]["status"]
                statuses.add(st)
                if profile in ("P10-pipeline", "CR-COM-retention"):
                    self.assertNotEqual(st, "VALID", f"{profile} generated VALID: {doc}")
            self.assertTrue({"VALID", "CONTINUE", "INVALID", "UNSUPPORTED", "STALE"}.issubset(statuses))

    def test_planted_output_divergence_detected_with_reproducer(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            corpus = fd.generate_corpus(Path(d), 14, 77)
            outputs = {"python": {}, "node": {}, "rust": {}}
            for fid, (_, _, doc) in corpus.items():
                exp = doc["expected"]
                v = (exp["status"], exp.get("reason"), exp.get("final_state"))
                for name in outputs:
                    outputs[name][fid] = v
            target_fid = sorted(corpus)[0]
            outputs["node"][target_fid] = ("INVALID", "PLANTED_MISMATCH", None)

            divs = fd.verify_agreement(corpus, outputs, [])
            self.assertEqual(len(divs), 1)
            self.assertEqual(divs[0]["fixture_id"], target_fid)
            self.assertIn("3-way evaluator disagreement", str(divs[0]["reason"]))
            self.assertIn(target_fid, str(divs[0]["reproducer"]))

    def test_planted_pipeline_valid_overclaim_fails_even_with_three_way_agreement(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            corpus = fd.generate_corpus(Path(d), 14, 77)
            outputs = {"python": {}, "node": {}, "rust": {}}
            pipeline_fid = None
            for fid, (profile, _, doc) in corpus.items():
                exp = doc["expected"]
                v = (exp["status"], exp.get("reason"), exp.get("final_state"))
                if profile == "P10-pipeline" and pipeline_fid is None:
                    pipeline_fid = fid
                    v = ("VALID", None, None)
                for name in outputs:
                    outputs[name][fid] = v
            self.assertIsNotNone(pipeline_fid)

            divs = fd.verify_agreement(corpus, outputs, [])
            self.assertEqual(len(divs), 1)
            self.assertEqual(divs[0]["fixture_id"], pipeline_fid)
            self.assertIn("non-overclaim violation", str(divs[0]["reason"]))

    def test_planted_divergence_via_cli_rust_bin_exits_1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            shim = Path(td) / "fake_rust_bin.py"
            shim.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "from pathlib import Path\n"
                "args = sys.argv[1:]\n"
                "fdir = Path(args[args.index('--fixtures') + 1])\n"
                "flipped = False\n"
                "for p in sorted(fdir.glob('*.json')):\n"
                "    doc = json.loads(p.read_text(encoding='utf-8'))\n"
                "    exp = doc['expected']\n"
                "    status = exp['status']\n"
                "    reason = exp.get('reason')\n"
                "    final_state = exp.get('final_state')\n"
                "    if not flipped and doc['profile'] == 'P10-pipeline':\n"
                "        flipped = True\n"
                "        status = 'VALID'\n"
                "        reason = None\n"
                "    print(json.dumps({'fixture_id': doc['fixture_id'], 'status': status, 'reason': reason, 'final_state': final_state}))\n",
                encoding="utf-8",
            )
            os.chmod(shim, shim.stat().st_mode | stat.S_IXUSR)

            proc = self._run_cli("--cases", "21", "--seed", "123", "--rust-bin", str(shim))
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            self.assertIn("DIVERGENCE", proc.stdout)
            self.assertIn("minimal reproducer JSON", proc.stdout)
            self.assertIn('"profile": "P10-pipeline"', proc.stdout)

    def test_invalid_cli_args_return_setup_error(self) -> None:
        bad_cases = self._run_cli("--cases", "0")
        self.assertEqual(bad_cases.returncode, 2)

        missing_bin = self._run_cli("--rust-bin", "/nonexistent/cipherrep-conformance")
        self.assertEqual(missing_bin.returncode, 2)


if __name__ == "__main__":
    unittest.main()
