#!/usr/bin/env python3
"""Tests for the comparison and fuzz harness against stub tools (stdlib unittest).

Experimental and unqualified. It does not decide owner gate D4.
Run: python3 -I harness/test_harness.py
The stubs stand in for the Go and Rust tools, so no compiler is needed.
"""
import contextlib
import hashlib
import io
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import compare_dcbor as compare  # noqa: E402
import fuzz_dcbor  # noqa: E402

# The Python line tool under another name, with one planted fault.
STUB = """#!{python}
import sys, time
sys.path.insert(0, {tooldir!r})
import dcbor_tool

NAME, FAULT = {name!r}, {fault!r}
limits = dcbor_tool.parse_flags(sys.argv[1:])
replies = []
for raw in sys.stdin.buffer:
    line = raw.decode("ascii").removesuffix("\\n")
    reply = dcbor_tool.reply(line, limits)
    if line == "V":
        reply = "OK\\t" + NAME + "\\t-"
    elif line.startswith("S\\t") and (NAME == "rust") != (FAULT == "rust-digest"):
        reply = "OK\\t-"
    if FAULT == "digest" and line.startswith("S\\t"):
        reply = "OK\\t" + "0" * 64
    if FAULT == "offset" and reply.startswith("ERR\\tTRAILING_BYTES"):
        reply = "ERR\\tTRAILING_BYTES\\t9"
    if FAULT == "code" and reply.startswith("ERR\\tTRAILING_BYTES"):
        reply = "ERR\\tTRUNCATED\\t1"
    if FAULT == "planted" and line.startswith("D\\t") and 0xf6 in bytes.fromhex(line[2:]):
        reply = "ERR\\tTRUNCATED\\t0"
    if FAULT == "hang" and line == "D\\t0000":
        time.sleep(60)
    replies.append(reply)
if FAULT == "extra" and replies:
    replies.append("OK")
if FAULT == "missing" and replies != ["OK\\t" + NAME + "\\t-"]:
    replies = replies[:-1]
sys.stdout.write("".join(reply + "\\n" for reply in replies))
if FAULT == "exit" and replies and replies[0].startswith("OK\\tb"):
    sys.exit(3)
if FAULT == "exit" and len(replies) > 1:
    sys.exit(3)
"""

CASES = [
    {"id": "t/roundtrip", "source": "test", "op": "roundtrip", "value": "i1", "hex": "01",
     "sha256": hashlib.sha256(b"\x01").hexdigest()},
    {"id": "t/trailing", "source": "test", "op": "decode-error", "hex": "0000",
     "error": "TRAILING_BYTES", "offset": 1, "rfc_class": "not-well-formed"},
    {"id": "t/closed", "source": "test", "op": "closed-map", "allowed": "[ ]", "hex": "a10000",
     "error": "UNKNOWN_KEY", "offset": 1},
]


class Stubs(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.write_vectors(CASES)

    def write_vectors(self, cases, **extra):
        doc = {"format": compare.FORMAT, "status": compare.NOTE,
               "limits": dict(zip(compare.LIMIT_NAMES, (64, 4, 8, 32))), "cases": cases, **extra}
        (self.dir / "cases.json").write_text(json.dumps(doc), encoding="ascii")

    def stub(self, name, fault="agree"):
        path = self.dir / f"stub-{name}"
        path.write_text(STUB.format(python=sys.executable, tooldir=str(HERE.parent / "python"),
                                    name=name, fault=fault), encoding="ascii")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return str(path)

    def run_compare(self, go="agree", rust="agree", timeout=30, extra=()):
        args = ["--require", "go,rust", "--go-bin", self.stub("go", go), "--rust-bin", self.stub("rust", rust),
                "--vectors", str(self.dir), "--timeout", str(timeout), *extra]
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = compare.main(args)
        return code, out.getvalue()

    def test_agreeing_stubs_pass_and_report(self):
        report = self.dir / "report.out"
        code, out = self.run_compare(extra=("--report", str(report)))
        self.assertEqual(code, 0, out)
        doc = json.loads(report.read_text(encoding="ascii"))
        self.assertEqual(doc["status"], "experimental-unqualified; does not decide D4")
        self.assertEqual(doc["negative"]["go"]["rejected"], "2/2")
        self.assertEqual(doc["positive"]["rust"]["sha256_match"], "1/1")
        self.assertEqual((doc["crashes"], doc["oom"], doc["divergences"]), (0, 0, []))
        self.assertEqual(set(doc["timing_indicative_not_a_benchmark"]), {"go", "rust"})

    def test_peak_rss_closes_stdin_when_proc_status_is_unavailable(self):
        # A normal EOF-driven line tool must exit; the missing OS statistic is
        # not a failed batch and must not leave it waiting for the timeout.
        children = []
        real_popen = compare.subprocess.Popen

        def launch(*args, **kwargs):
            child = real_popen(*args, **kwargs)
            children.append(child)
            return child

        runner = compare.Runner({"stub": [sys.executable, "-c", "import sys; sys.stdin.buffer.read()"]}, 2.0)
        with mock.patch.object(compare.Path, "read_text", side_effect=OSError("no /proc")), \
             mock.patch.object(compare.subprocess, "Popen", side_effect=launch):
            runner.sample_peak_rss("stub", (64, 4, 8, 32), ["V"])
        self.assertEqual(len(children), 1)
        self.assertEqual(children[0].returncode, 0)
        self.assertTrue(children[0].stdin.closed)
        self.assertNotIn("stub", runner.peak_rss_kib)

    def test_timing_leaves_out_start_up_and_noise(self):
        case = {"op": "encode", "value": "i0", "hex": "00"}
        # A file without cases is legal and has nothing to time.
        vectors = [("a.json", "-", (1, 1, 1, 1), [case]), ("b.json", "-", (2, 2, 2, 2), [])]

        def timing(empty):
            walls = {False: iter(empty), True: iter((2.0, 9.0, 2.0))}
            runner = mock.Mock(commands={"go": []})
            runner.run.side_effect = lambda _name, _limits, batch: ([], next(walls[bool(batch)]), 0.5)
            return compare.measure(runner, vectors)["go"]

        steady = timing((1.0, 1.0, 1.0))
        self.assertEqual(steady["requests_per_run"], compare.TIMED_REQUESTS)
        self.assertEqual(steady["mean_wall_us_per_request"], 50.0)
        self.assertIsNone(steady["mean_cpu_us_per_request"])
        self.assertIsNone(timing((1.0, 3.0, 1.0))["mean_wall_us_per_request"])

    def test_each_fault_fails_with_exit_1(self):
        for side, fault, expected in (
                ("go", "offset", "DIVERGENCE"), ("go", "code", "DIVERGENCE"), ("go", "digest", "DIVERGENCE"),
                ("rust", "rust-digest", "DIVERGENCE"), ("go", "extra", "CRASH"),
                ("go", "missing", "CRASH"), ("go", "exit", "CRASH")):
            with self.subTest(fault=fault):
                code, out = self.run_compare(**{side: fault})
                self.assertEqual(code, 1, out)
                self.assertIn(expected, out)

    def test_a_hang_is_a_crash_narrowed_to_one_request(self):
        code, out = self.run_compare(go="hang", timeout=3)
        self.assertEqual(code, 1, out)
        line = next(line for line in out.splitlines() if line.startswith("CRASH"))
        crash = json.loads(line.removeprefix("CRASH "))
        self.assertEqual(crash["requests"], ["D\t0000"])
        self.assertIn("timeout", crash["reason"])

    def test_setup_errors_exit_2(self):
        go = self.stub("go")
        for args in (["--require", "go", "--go-bin", str(self.dir / "absent")],
                     ["--require", "go,rust", "--go-bin", go],
                     ["--go-bin", go],  # all four are required by default
                     ["--require", "go,cobol", "--go-bin", go]):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(compare.main([*args, "--vectors", str(self.dir)]), 2)
        self.write_vectors(CASES, note="unknown member")
        self.assertEqual(self.run_compare()[0], 2)
        self.write_vectors([{**CASES[0], "note": "unknown member"}])
        self.assertEqual(self.run_compare()[0], 2)

    def test_a_divergence_is_minimized(self):
        commands = {"go": [self.stub("go", "planted")], "rust": [self.stub("rust")]}
        harness = fuzz_dcbor.Differential(compare.Runner(commands, 30))
        harness.run((64, 4, 8, 32), ["D\t8301f602"])
        [found] = harness.divergences
        self.assertEqual(found["problem"], "replies differ")
        self.assertEqual(found["minimized"]["hex"], "f6")
        self.assertEqual(found["minimized"]["replies"], {"go": "ERR\tTRUNCATED\t0", "rust": "OK\tN\tf6"})


class Invariants(unittest.TestCase):
    def test_minimizer_keeps_only_what_fails(self):
        self.assertEqual(fuzz_dcbor.minimize_bytes(bytes(range(40)), lambda d: 7 in d and 31 in d),
                         bytes((7, 31)))

    def test_an_accepted_input_must_re_encode_to_itself(self):
        self.assertIsNone(fuzz_dcbor.invariant("D\t00", "OK\ti0\t00"))
        self.assertIsNotNone(fuzz_dcbor.invariant("D\t1800", "OK\ti0\t00"))


if __name__ == "__main__":
    unittest.main()
