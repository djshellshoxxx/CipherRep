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
    "depth-128-arrays": (b"[" * 128 + b"]" * 128, "nesting depth"),
    "depth-128-mixed": (b'{"a":[' * 64 + b']}' * 64, "nesting depth"),
    "invalid-utf8": (b'{"fixture_version": "0.1", "a": "\xff"}\n', "invalid UTF-8"),
    "negative-zero": (b'{"fixture_version": "0.1", "a": -0}\n', "negative zero"),
    "lone-surrogate": (b'{"fixture_version": "0.1", "a": "\\uD800"}\n', "lone UTF-16 surrogate"),
}


def check_generated_negative():
    with tempfile.TemporaryDirectory() as tmp:
        for label, (data, expect) in GENERATED_NEGATIVE.items():
            path = str(Path(tmp) / f"{label}.json")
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
            '{"input": {"a": 9007199254740991, "b": -9007199254740991, "c": 1.5, "d": 0}}\n',
            encoding="utf-8",
        )
        nested = Path(d) / "depth-127.json"
        nested.write_text('{"a":[' * 63 + '["[{}]"]' + ']}' * 63, encoding="utf-8")
        for tool in TOOLS:
            if tool == "node" and NODE is None:
                return
            r = run(tool, ["--parse-only", str(p), str(nested)])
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


def check_diversity_non_overclaim():
    """Verify both Python and Node evaluators reject a P11-diversity-confidence fixture claiming VALID."""
    import json
    src = FIXTURES / "diversity" / "div-balanced-20x5-continue.json"
    if not src.is_file():
        fail("missing diversity control fixture div-balanced-20x5-continue.json")
        return
    with tempfile.TemporaryDirectory() as d:
        doc = json.loads(src.read_text(encoding="utf-8"))
        doc["expected"] = {"status": "VALID"}
        p = Path(d) / "div-overclaim.json"
        p.write_text(json.dumps(doc), encoding="utf-8")
        rp = run("python", ["--list", "--fixtures", d])
        ok_py = rp.returncode == 0 and "\tCONTINUE\t-\t-" in rp.stdout and "fixture expects" in rp.stderr
        if ok_py:
            print("PASS: python P11-diversity-confidence computes CONTINUE and rejects VALID overclaim")
        else:
            fail(f"python P11-diversity-confidence non-overclaim check failed: rc={rp.returncode} out={rp.stdout!r} err={rp.stderr!r}")
        if NODE is not None:
            rn = run("node", ["--list", "--fixtures", d])
            ok_nd = rn.returncode == 1 and "\tERROR\t" in rn.stdout and "CONTINUE" in rn.stdout
            if ok_nd:
                print("PASS: node P11-diversity-confidence rejects VALID overclaim (computed CONTINUE)")
            else:
                fail(f"node P11-diversity-confidence non-overclaim check failed: rc={rn.returncode} out={rn.stdout!r} err={rn.stderr!r}")


def check_claim_scope_non_overclaim():
    """Verify both Python and Node evaluators reject a P13-claim-scope fixture claiming VALID."""
    import json
    src = FIXTURES / "claim-scope" / "scope-single-native-continue.json"
    if not src.is_file():
        fail("missing claim-scope control fixture scope-single-native-continue.json")
        return
    with tempfile.TemporaryDirectory() as d:
        doc = json.loads(src.read_text(encoding="utf-8"))
        doc["expected"] = {"status": "VALID"}
        p = Path(d) / "scope-overclaim.json"
        p.write_text(json.dumps(doc), encoding="utf-8")
        rp = run("python", ["--list", "--fixtures", d])
        ok_py = rp.returncode == 0 and "\tCONTINUE\t-\t-" in rp.stdout and "fixture expects" in rp.stderr
        if ok_py:
            print("PASS: python P13-claim-scope computes CONTINUE and rejects VALID overclaim")
        else:
            fail(f"python P13-claim-scope non-overclaim check failed: rc={rp.returncode} out={rp.stdout!r} err={rp.stderr!r}")
        if NODE is not None:
            rn = run("node", ["--list", "--fixtures", d])
            ok_nd = rn.returncode == 1 and "\tERROR\t" in rn.stdout and "CONTINUE" in rn.stdout
            if ok_nd:
                print("PASS: node P13-claim-scope rejects VALID overclaim (computed CONTINUE)")
            else:
                fail(f"node P13-claim-scope non-overclaim check failed: rc={rn.returncode} out={rn.stdout!r} err={rn.stderr!r}")


def check_cross_evaluator_parity_regressions():
    """Verify Python and Node evaluators agree on AUD-010 and P11 edge cases."""
    import json
    cases = [
        (
            "fresh-exp-eq-iat.json",
            {
                "fixture_id": "fresh-exp-eq-iat",
                "profile": "P02-freshness",
                "input": {
                    "now": 1000,
                    "verifier": {"max_snapshot_age": 100, "seen_challenges": []},
                    "presentation": {
                        "issued_at": 1000,
                        "expires_at": 1000,
                        "snapshot_time": 1000,
                        "challenge_id": "c-1",
                    },
                },
                "expected": {"status": "INVALID", "reason": "INVALID_ENCODING"},
            },
        ),
        (
            "lc-initial-state-as-event.json",
            {
                "fixture_id": "lc-initial-state-as-event",
                "profile": "P05-lifecycle",
                "input": {"machine": "authorization", "events": ["created"]},
                "expected": {"status": "INVALID", "reason": "INVALID_ENCODING"},
            },
        ),
        (
            "lc-contrib-initial-state-as-event.json",
            {
                "fixture_id": "lc-contrib-initial-state-as-event",
                "profile": "P05-lifecycle",
                "input": {"machine": "contribution", "events": ["submitted"]},
                "expected": {"status": "INVALID", "reason": "INVALID_ENCODING"},
            },
        ),
        (
            "gate-empty-critical.json",
            {
                "fixture_id": "gate-empty-critical",
                "profile": "P06-version-gate",
                "input": {
                    "local": {"major": 1, "known_critical": [""]},
                    "message": {"major": 1, "minor": 0, "critical": [""]},
                },
                "expected": {"status": "INVALID", "reason": "INVALID_ENCODING"},
            },
        ),
        (
            "gate-missing-critical.json",
            {
                "fixture_id": "gate-missing-critical",
                "profile": "P06-version-gate",
                "input": {
                    "local": {"major": 1, "known_critical": []},
                    "message": {"major": 1, "minor": 0},
                },
                "expected": {"status": "INVALID", "reason": "INVALID_ENCODING"},
            },
        ),
        (
            "gate-bad-local-major.json",
            {
                "fixture_id": "gate-bad-local-major",
                "profile": "P06-version-gate",
                "input": {
                    "local": {"major": "1", "known_critical": []},
                    "message": {"major": 1, "minor": 0, "critical": []},
                },
                "expected": {"status": "INVALID", "reason": "INVALID_ENCODING"},
            },
        ),
        (
            "div-encoding-precedes-eligibility.json",
            {
                "fixture_id": "div-encoding-precedes-eligibility",
                "profile": "P11-diversity-confidence",
                "input": {
                    "policy": {
                        "min_unique_counterparties": 1,
                        "repeat_k": 2,
                        "min_repeat_counterparties": 0,
                        "per_counterparty_cap": 2,
                        "min_saturated_depth": 1,
                        "min_total_ratings": 1,
                    },
                    "contributions": [
                        {"counterparty_id": "cp-1", "rating": 90, "provenance": "imported"},
                        {"counterparty_id": "cp-2", "rating": 101, "provenance": "native"},
                    ],
                },
                "expected": {"status": "INVALID", "reason": "INVALID_ENCODING"},
            },
        ),
        (
            "div-provenance-case-mismatch.json",
            {
                "fixture_id": "div-provenance-case-mismatch",
                "profile": "P11-diversity-confidence",
                "input": {
                    "policy": {
                        "min_unique_counterparties": 1,
                        "repeat_k": 2,
                        "min_repeat_counterparties": 0,
                        "per_counterparty_cap": 2,
                        "min_saturated_depth": 1,
                        "min_total_ratings": 1,
                    },
                    "contributions": [
                        {"counterparty_id": "cp-1", "rating": 90, "provenance": "Native"},
                    ],
                },
                "expected": {"status": "INVALID", "reason": "INVALID_ENCODING"},
            },
        ),
        (
            "div-proto-key-safe.json",
            {
                "fixture_id": "div-proto-key-safe",
                "profile": "P11-diversity-confidence",
                "input": {
                    "policy": {
                        "min_unique_counterparties": 2,
                        "repeat_k": 2,
                        "min_repeat_counterparties": 1,
                        "per_counterparty_cap": 2,
                        "min_saturated_depth": 3,
                        "min_total_ratings": 3,
                    },
                    "contributions": [
                        {"counterparty_id": "__proto__", "rating": 90, "provenance": "native"},
                        {"counterparty_id": "__proto__", "rating": 80, "provenance": "native"},
                        {"counterparty_id": "constructor", "rating": 70, "provenance": "native"},
                    ],
                },
                "expected": {"status": "CONTINUE"},
            },
        ),
    ]
    with tempfile.TemporaryDirectory() as d:
        for fname, doc in cases:
            (Path(d) / fname).write_text(json.dumps(doc), encoding="utf-8")
        rp = run("python", ["--list", "--fixtures", d])
        if rp.returncode != 0 or rp.stderr.count("fixture expects") > 0:
            fail(f"python parity regression check failed: rc={rp.returncode} out={rp.stdout!r} err={rp.stderr!r}")
            return
        if NODE is None:
            fail("node not found on PATH; cannot run parity regression check")
            return
        rn = run("node", ["--list", "--fixtures", d])
        if rn.returncode != 0:
            fail(f"node parity regression check failed: rc={rn.returncode} out={rn.stdout!r} err={rn.stderr!r}")
            return
        if rp.stdout != rn.stdout:
            fail(f"python and node parity regression outputs diverged:\npy={rp.stdout!r}\nnd={rn.stdout!r}")
            return
        for _, doc in cases:
            fid = doc["fixture_id"]
            exp = doc["expected"]
            exp_reason = exp.get("reason") or "-"
            expected_line = f"{fid}\t{exp['status']}\t{exp_reason}\t-"
            if expected_line not in rp.stdout.splitlines():
                fail(f"missing expected parity line {expected_line!r} in {rp.stdout!r}")
                return
        print(f"PASS: python and node agree on all {len(cases)} AUD-010/P11 parity regression cases")


def check_metadata_and_crash_safety_parity():
    """Verify both Python and Node normal modes catch schema, provenance, metadata, dedupe, and crash hazards."""
    import json

    base_r0 = {
        "fixture_version": "0.2",
        "spec_ref": "spec/reputation-arithmetic-v0.md:1-5",
        "fixture_id": "ok-r0",
        "profile": "R0-arithmetic",
        "kind": "arithmetic-mock",
        "input": {"ratings": [90, 90], "threshold": 90, "minimum_count": 2},
        "expected": {"status": "VALID"},
    }

    # Control: valid 0.2 fixture passes cleanly in both Python and Node normal modes.
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "ok-r0.json").write_text(json.dumps(base_r0), encoding="utf-8")
        for tool in TOOLS:
            if tool == "node" and NODE is None:
                continue
            r = run(tool, ["--fixtures", d])
            if r.returncode != 0 or "; 0 finding(s)" not in r.stdout:
                fail(f"{tool} normal mode rejected valid 0.2 control: rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
                return

    cases = [
        ("non-object-root-array", {"bad.json": "[1, 2, 3]\n"}, "expected object"),
        ("non-object-root-null", {"bad.json": "null\n"}, "expected object"),
        (
            "missing-expected",
            {
                "missing-expected.json": json.dumps({
                    "fixture_version": "0.1",
                    "fixture_id": "missing-expected",
                    "profile": "R0-arithmetic",
                    "kind": "arithmetic-mock",
                    "input": {"ratings": [90, 90], "threshold": 90, "minimum_count": 2},
                }),
            },
            "missing required expected",
        ),
        (
            "v02-missing-spec-ref",
            {
                "no-ref.json": json.dumps({
                    k: v for k, v in {**base_r0, "fixture_id": "no-ref"}.items() if k != "spec_ref"
                }),
            },
            "spec_ref",
        ),
        (
            "bad-spec-ref-missing-file",
            {
                "bad-ref.json": json.dumps({
                    **base_r0,
                    "fixture_id": "bad-ref",
                    "spec_ref": "spec/no-such-spec.md:1-2",
                }),
            },
            "existing line range",
        ),
        (
            "bad-spec-ref-oob-line",
            {
                "oob-ref.json": json.dumps({
                    **base_r0,
                    "fixture_id": "oob-ref",
                    "spec_ref": "spec/reputation-arithmetic-v0.md:1-999999",
                }),
            },
            "existing line range",
        ),
        (
            "fixture-id-filename-mismatch",
            {"wrong-name.json": json.dumps(base_r0)},
            "does not match file name",
        ),
        (
            "duplicate-fixture-content",
            {
                "dup-a.json": json.dumps({**base_r0, "fixture_id": "dup-a"}),
                "dup-b.json": json.dumps({**base_r0, "fixture_id": "dup-b"}),
            },
            "duplicates",
        ),
        (
            "bad-reason-status-coupling",
            {
                "bad-coupling.json": json.dumps({
                    "fixture_version": "0.2",
                    "spec_ref": "spec/versioning-and-compatibility.md:1-5",
                    "fixture_id": "bad-coupling",
                    "profile": "P06-version-gate",
                    "kind": "version-gate-mock",
                    "input": {
                        "local": {"major": 1, "known_critical": []},
                        "message": {"major": 2, "minor": 0, "critical": []},
                    },
                    "expected": {"status": "INVALID", "reason": "UNSUPPORTED_VERSION"},
                }),
            },
            "requires status UNSUPPORTED",
        ),
        (
            "valid-with-reason",
            {
                "valid-reason.json": json.dumps({
                    **base_r0,
                    "fixture_id": "valid-reason",
                    "expected": {"status": "VALID", "reason": "POLICY_MISMATCH"},
                }),
            },
            "must not carry a reason",
        ),
        (
            "non-r0-valid-forbidden",
            {
                "gate-valid.json": json.dumps({
                    "fixture_version": "0.2",
                    "spec_ref": "spec/versioning-and-compatibility.md:1-5",
                    "fixture_id": "gate-valid",
                    "profile": "P06-version-gate",
                    "kind": "version-gate-mock",
                    "input": {
                        "local": {"major": 1, "known_critical": []},
                        "message": {"major": 1, "minor": 0, "critical": []},
                    },
                    "expected": {"status": "VALID"},
                }),
            },
            "must never expect VALID",
        ),
        (
            "kind-profile-mismatch",
            {
                "kind-mismatch.json": json.dumps({
                    **base_r0,
                    "fixture_id": "kind-mismatch",
                    "kind": "version-gate-mock",
                }),
            },
            "kind does not match profile",
        ),
    ]

    for label, files, needle in cases:
        with tempfile.TemporaryDirectory() as d:
            for fname, body in files.items():
                (Path(d) / fname).write_text(body, encoding="utf-8")
            for tool in TOOLS:
                if tool == "node" and NODE is None:
                    continue
                r = run(tool, ["--fixtures", d])
                ok = (
                    r.returncode == 1
                    and needle in r.stdout
                    and "TypeError" not in r.stderr
                    and "Traceback" not in r.stderr
                )
                if ok:
                    print(f"PASS: {tool} normal mode catches {label}")
                else:
                    fail(
                        f"{tool} normal mode did not cleanly catch {label} (want {needle!r}): "
                        f"rc={r.returncode} out={r.stdout!r} err={r.stderr[-300:]!r}"
                    )


def main():
    check_negative()
    check_generated_negative()
    check_boundary_accept()
    check_pipeline_non_overclaim()
    check_diversity_non_overclaim()
    check_claim_scope_non_overclaim()
    check_cross_evaluator_parity_regressions()
    check_metadata_and_crash_safety_parity()
    check_full_run()
    print(f"selftest_evaluators: {len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
