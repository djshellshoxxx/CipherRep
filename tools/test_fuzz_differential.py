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

    def test_deterministic_180_case_batch_passes_all_9_profiles(self) -> None:
        proc = self._run_cli("--cases", "180", "--seed", "999")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS: 180/180 differential fuzz cases agree 3-way", proc.stdout)
        self.assertEqual(len(fd.PROFILES), 9)
        for profile in fd.PROFILES:
            self.assertIn(f"{profile}=", proc.stdout)

    def test_corpus_generation_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            c1 = fd.generate_corpus(Path(d1), 90, 4242)
            c2 = fd.generate_corpus(Path(d2), 90, 4242)
            self.assertEqual(list(c1.keys()), list(c2.keys()))
            for fid in c1:
                self.assertEqual(
                    c1[fid][1].read_bytes(),
                    c2[fid][1].read_bytes(),
                )

    def test_corpus_exercises_multiple_statuses_and_never_overclaims_valid(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            corpus = fd.generate_corpus(Path(d), 270, 20261221)
            statuses = set()
            reasons = set()
            for profile, _, doc in corpus.values():
                st = doc["expected"]["status"]
                statuses.add(st)
                if "reason" in doc["expected"]:
                    reasons.add(doc["expected"]["reason"])
                if profile != "R0-arithmetic":
                    self.assertNotEqual(st, "VALID", f"{profile} generated VALID: {doc}")
            self.assertTrue({"VALID", "CONTINUE", "INVALID", "UNSUPPORTED", "STALE"}.issubset(statuses))
            self.assertIn("INVALID_ELIGIBILITY", reasons)
            self.assertIn("DUPLICATE_AUTHORIZATION", reasons)
            self.assertIn("AGGREGATE_MISMATCH", reasons)

    def test_unknown_member_cases_fail_even_with_three_way_agreement(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            corpus = fd.generate_corpus(Path(d), 450, 20261221)
            mutated = [f for f in corpus if f.endswith(fd.UNKNOWN_MEMBER_SUFFIX)]
            self.assertEqual({corpus[f][0] for f in mutated}, set(fd.PROFILES))
            outputs = {"python": {}, "node": {}, "rust": {}}
            for fid, (_, _, doc) in corpus.items():
                exp = doc["expected"]
                v = (exp["status"], exp.get("reason"), exp.get("final_state"))
                if fid == mutated[0]:
                    v = ("CONTINUE", None, None)
                for name in outputs:
                    outputs[name][fid] = v

            divs = fd.verify_agreement(corpus, outputs, [])
            self.assertEqual([d["fixture_id"] for d in divs], [mutated[0]])
            self.assertIn("unknown member accepted", str(divs[0]["reason"]))

    def test_planted_output_divergence_detected_with_reproducer(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            corpus = fd.generate_corpus(Path(d), 18, 77)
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

    def test_planted_non_overclaim_profiles_fail_on_valid_even_with_three_way_agreement(self) -> None:
        non_r0_profiles = [p for p in fd.PROFILES if p != "R0-arithmetic"]
        self.assertEqual(len(non_r0_profiles), 8)
        for target_profile in non_r0_profiles:
            with self.subTest(profile=target_profile), tempfile.TemporaryDirectory() as d:
                corpus = fd.generate_corpus(Path(d), 18, 77)
                outputs = {"python": {}, "node": {}, "rust": {}}
                target_fid = None
                for fid, (profile, _, doc) in corpus.items():
                    exp = doc["expected"]
                    v = (exp["status"], exp.get("reason"), exp.get("final_state"))
                    if profile == target_profile and target_fid is None:
                        target_fid = fid
                        v = ("VALID", None, None)
                    for name in outputs:
                        outputs[name][fid] = v
                self.assertIsNotNone(target_fid)

                divs = fd.verify_agreement(corpus, outputs, [])
                self.assertEqual(len(divs), 1)
                self.assertEqual(divs[0]["fixture_id"], target_fid)
                self.assertIn("non-overclaim violation", str(divs[0]["reason"]))

    def test_w4_aud_016_lexical_ijson_mutations_and_prototype_keys(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            corpus = fd.generate_corpus(Path(d), 240, 20261221)
            raw_joined = "\n".join(p.read_text(encoding="utf-8") for _, p, _ in corpus.values())
            for proto_key in ("__proto__", "constructor"):
                self.assertIn(proto_key, raw_joined, f"expected {proto_key!r} in fuzzed corpus")

            lex_cases = fd.generate_lexical_ijson_cases(20261221)
            names = {c[0] for c in lex_cases}
            for required in ("neg-zero", "dup-key-top", "dup-key-nested", "lone-surrogate", "exp-int"):
                self.assertTrue(any(required in n for n in names), f"missing lexical case {required}")

        divs = fd.verify_lexical_ijson(seed=20261221)
        self.assertEqual(divs, [], f"unexpected lexical I-JSON divergences: {divs}")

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
                "    try:\n"
                "        doc = json.loads(p.read_text(encoding='utf-8'))\n"
                "    except Exception:\n"
                "        print(json.dumps({'fixture_id': None, 'status': None, 'reason': None, 'final_state': None}))\n"
                "        continue\n"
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

            proc = self._run_cli("--cases", "24", "--seed", "123", "--rust-bin", str(shim))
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
