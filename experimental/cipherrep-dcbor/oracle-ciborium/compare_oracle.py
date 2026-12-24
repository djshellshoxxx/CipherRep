#!/usr/bin/env python3
"""Compare the ciborium oracle with the hand-written Rust codec (stdlib only).

Experimental and unqualified. It does not decide owner gate D4 or DR-0005.

Usage: compare_oracle.py --oracle-bin PATH --rust-bin PATH [--cases N] [--seed S]
           [--report FILE] [--timeout SECONDS]
Exit: 0 pass; 1 the strict mode disagrees, a pinned observation changed or a tool
crashed; 2 setup error.

Inputs are the decode inputs of the shared vectors and those of fuzz_dcbor.py.
Only accept or reject is compared. The strict mode has to match on every input.
What the raw and reencode modes accept beyond the codec is counted per code of
the codec and reported; it is not a failure.
"""
import argparse
import json
import random
import shutil
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "harness"))
sys.path.insert(0, str(ROOT / "python"))
import compare_dcbor as compare  # noqa: E402
import fuzz_dcbor  # noqa: E402

MODES = ("raw", "reencode", "strict")
# (mode, hex) -> accepted: weaknesses of the unwrapped library that the report depends on.
PINS = {("raw", "1801"): True, ("reencode", "1801"): False,
        ("raw", "a201020103"): True, ("reencode", "a201020103"): True, ("strict", "a201020103"): False}


def batches(cases, seed):
    """Return {limits: [hex]} with the vector inputs and the generated inputs."""
    out = {}
    for _, _, limits, file_cases in compare.load_vectors(ROOT / "vectors"):
        out.setdefault(limits, []).extend(c["hex"] for c in file_cases if "hex" in c and c["op"] != "encode")
    out.setdefault(fuzz_dcbor.LIMITS, []).extend(data.hex() for data in fuzz_dcbor.exhaustive())
    for limits, request in fuzz_dcbor.generated(random.Random(seed), cases):
        if request.startswith("D\t"):
            out.setdefault(limits, []).append(request[2:])
    return out


def positive_rows():
    """The in-profile rows of RFC 8949 Appendix A."""
    doc = json.loads((ROOT / "vectors" / "rfc8949-appendix-a.json").read_text(encoding="utf-8"))
    return {c["hex"] for c in doc["cases"] if c["op"] == "roundtrip"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--oracle-bin", required=True)
    parser.add_argument("--rust-bin", required=True)
    parser.add_argument("--cases", type=int, default=20000)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--timeout", type=float, default=300.0)
    args = parser.parse_args(argv)
    oracle, rust = shutil.which(args.oracle_bin), shutil.which(args.rust_bin)
    if not oracle or not rust:
        print("setup error: --oracle-bin and --rust-bin have to be executables", file=sys.stderr)
        return 2
    commands = {"rust": [rust], **{mode: [oracle, "--mode", mode] for mode in MODES}}
    runner = compare.Runner(commands, args.timeout)
    totals, failures = Counter(), []
    over = {mode: Counter() for mode in MODES[:2]}
    positives = positive_rows()
    try:
        for limits, inputs in batches(args.cases, args.seed).items():
            requests = ["D\t" + hexed for hexed in inputs]
            replies = {name: runner.run(name, limits, requests)[0] for name in commands}
            for index, hexed in enumerate(inputs):
                reference = replies["rust"][index]
                accepted = reference.startswith("OK")
                totals["accepted" if accepted else "rejected"] += 1
                for mode in MODES:
                    got = replies[mode][index] == "OK"
                    if hexed in positives and not got:
                        failures.append(f"{mode} rejects the Appendix A row {hexed}")
                    if mode == "strict":
                        if got != accepted:
                            failures.append(f"strict differs on {hexed} {limits}: codec says {reference!r}")
                    elif got and not accepted:
                        over[mode][reference.split("\t")[1]] += 1
        for (mode, hexed), expected in PINS.items():
            [reply], _, _ = runner.run(mode, fuzz_dcbor.LIMITS, ["D\t" + hexed])
            if (reply == "OK") != expected:
                failures.append(f"{mode} on {hexed}: expected {'OK' if expected else 'ERR'}, got {reply!r}")
    except compare.Crash as e:
        failures.append(f"crash: {e.reason}")
    except (compare.SetupError, OSError) as e:
        print(f"setup error: {e}", file=sys.stderr)
        return 2
    report = {"status": compare.NOTE, "seed": args.seed, "generated_cases": args.cases,
              "inputs": dict(totals), "over_accepted_by_code": {m: dict(sorted(c.items())) for m, c in over.items()},
              "failures": failures[:20], "failure_count": len(failures)}
    text = json.dumps(report, indent=1) + "\n"
    if args.report:
        args.report.write_text(text, encoding="ascii")
    print(text, end="")
    print("FAIL" if failures else "ok")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
