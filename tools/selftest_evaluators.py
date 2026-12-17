#!/usr/bin/env python3
"""Self-test for the two fixture evaluators' strict JSON parsing (stdlib only, NONCRYPTOGRAPHIC).

Runs tools/check_fixtures.py and tools/check_fixtures.mjs (Node) against:
  * every tests/negative-parser/*.json: each tool must exit nonzero and print a finding line
    naming the file, "invalid JSON", and the expected rejection reason (fail closed: every
    negative file must have an entry in EXPECT and vice versa);
  * a boundary control written to a temporary directory: values at +/-(2^53-1) and a
    non-integral float must be accepted by both tools (exit 0);
  * the full fixture run: both tools exit 0 and report the same fixture count, equal to the
    number of fixture JSON files on disk.
Exit 1 on any failure. Deleting a rejection in either tool must make this script fail.
"""
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NEG = ROOT / "tests" / "negative-parser"
FIXTURES = ROOT / "tests" / "fixtures"
SCHEMA = FIXTURES / "schema" / "fixture-v0.1.schema.json"

# Expected rejection substring per negative file. PROVISIONAL: see tests/README.md.
EXPECT = {
    "dup-key-top-level.json": "duplicate key",
    "dup-key-nested.json": "duplicate key",
    "integer-above-safe.json": "safe integer range",
    "integer-below-safe.json": "safe integer range",
    "float-integer-notation.json": "fraction/exponent",
    "exponent-integer-notation.json": "fraction/exponent",
}

NODE = shutil.which("node")
TOOLS = {
    "python": [sys.executable, "-I", str(ROOT / "tools" / "check_fixtures.py")],
    "node": [NODE or "node", str(ROOT / "tools" / "check_fixtures.mjs")],
}

failures = []


def fail(msg):
    failures.append(msg)
    print(f"FAIL: {msg}")


def run(tool, args):
    return subprocess.run(TOOLS[tool] + args, cwd=ROOT, capture_output=True, text=True)


def check_negative():
    present = {p.name for p in NEG.glob("*.json")}
    for name in sorted(present - set(EXPECT)):
        fail(f"negative file {name} has no EXPECT entry")
    for name in sorted(set(EXPECT) - present):
        fail(f"EXPECT entry {name} has no negative file")
    for name in sorted(present & set(EXPECT)):
        path = str(NEG / name)
        for tool in TOOLS:
            if tool == "node" and NODE is None:
                fail("node not found on PATH; cannot run node evaluator")
                return
            r = run(tool, ["--parse-only", path])
            lines = [ln for ln in r.stdout.splitlines() if ln.startswith(path + ":")]
            ok = r.returncode != 0 and any("invalid JSON" in ln and EXPECT[name] in ln for ln in lines)
            if ok:
                print(f"PASS: {tool} rejects {name} ({EXPECT[name]})")
            else:
                fail(f"{tool} did not reject {name} with '{EXPECT[name]}': rc={r.returncode} out={r.stdout!r} err={r.stderr[-300:]!r}")


# Generated at runtime, not committed: tools/validate_docs.py requires every *.json to be UTF-8,
# so a committed invalid-UTF-8 file would fail the docs check. Bytes are a noncryptographic fixture.
GENERATED_NEGATIVE = {
    "invalid-utf8 (generated)": (b'{"fixture_version": "0.1", "a": "\xff"}\n', "invalid UTF-8"),
}


def check_generated_negative():
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        for label, (data, expect) in GENERATED_NEGATIVE.items():
            path = str(Path(tmp) / "invalid-utf8.json")
            Path(path).write_bytes(data)
            for tool in TOOLS:
                if tool == "node" and NODE is None:
                    fail("node not found on PATH; cannot run node evaluator")
                    return
                r = run(tool, ["--parse-only", path])
                lines = [ln for ln in r.stdout.splitlines() if ln.startswith(path + ":")]
                ok = r.returncode != 0 and any("invalid JSON" in ln and expect in ln for ln in lines)
                if ok:
                    print(f"PASS: {tool} rejects {label} ({expect})")
                else:
                    fail(f"{tool} did not reject {label} with '{expect}': rc={r.returncode} out={r.stdout!r}")


def check_boundary_accept():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "boundary-accept.json"
        p.write_text(
            '{"input": {"a": 9007199254740991, "b": -9007199254740991, "c": 1.5, "d": -0}}\n',
            encoding="utf-8",
        )
        for tool in TOOLS:
            if tool == "node" and NODE is None:
                return
            r = run(tool, ["--parse-only", str(p)])
            if r.returncode == 0:
                print(f"PASS: {tool} accepts boundary control")
            else:
                fail(f"{tool} rejected boundary control: out={r.stdout!r} err={r.stderr[-300:]!r}")


def count_fixture_files():
    return sum(1 for p in FIXTURES.rglob("*.json") if p != SCHEMA)


def check_full_run():
    expected = count_fixture_files()
    counts = {}
    for tool in TOOLS:
        if tool == "node" and NODE is None:
            return
        r = run(tool, [])
        m = re.search(r"checked (\d+) fixture\(s\); (\d+) finding\(s\)", r.stdout)
        if r.returncode != 0 or not m or m.group(2) != "0":
            fail(f"{tool} full run not clean: rc={r.returncode} out={r.stdout[-400:]!r}")
            continue
        counts[tool] = int(m.group(1))
    if len(set(counts.values())) > 1 or any(v != expected for v in counts.values()):
        fail(f"fixture counts differ or mismatch on-disk count {expected}: {counts}")
    elif counts:
        print(f"PASS: full run clean, {expected} fixture(s) in both tools")


def check_pipeline_non_overclaim():
    """Verify both Python and Node evaluators reject a P10-pipeline fixture claiming VALID."""
    import json
    src = FIXTURES / "pipeline" / "pipe-all-gates-pass-continue.json"
    if not src.is_file():
        fail("missing pipeline control fixture pipe-all-gates-pass-continue.json")
        return
    with tempfile.TemporaryDirectory() as d:
        doc = json.loads(src.read_text(encoding="utf-8"))
        doc["expected"] = {"status": "VALID"}
        p = Path(d) / "pipe-overclaim.json"
        p.write_text(json.dumps(doc), encoding="utf-8")
        # Python --list outputs computed CONTINUE (not VALID) and flags expected mismatch on stderr
        rp = run("python", ["--list", "--fixtures", d])
        ok_py = rp.returncode == 0 and "\tCONTINUE\t-\t-" in rp.stdout and "fixture expects" in rp.stderr
        if ok_py:
            print("PASS: python P10-pipeline computes CONTINUE and rejects VALID overclaim")
        else:
            fail(f"python P10-pipeline non-overclaim check failed: rc={rp.returncode} out={rp.stdout!r} err={rp.stderr!r}")
        if NODE is not None:
            rn = run("node", ["--list", "--fixtures", d])
            ok_nd = rn.returncode == 1 and "\tERROR\t" in rn.stdout and "CONTINUE" in rn.stdout
            if ok_nd:
                print("PASS: node P10-pipeline rejects VALID overclaim (computed CONTINUE)")
            else:
                fail(f"node P10-pipeline non-overclaim check failed: rc={rn.returncode} out={rn.stdout!r} err={rn.stderr!r}")


def main():
    check_negative()
    check_generated_negative()
    check_boundary_accept()
    check_pipeline_non_overclaim()
    check_full_run()
    print(f"selftest_evaluators: {len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
