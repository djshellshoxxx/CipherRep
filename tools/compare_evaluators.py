#!/usr/bin/env python3
"""Cross-evaluator comparator for tests/fixtures (stdlib only).

Runs three evaluators over the fixture tree:
  python  tools/check_fixtures.py --list --fixtures DIR        (TSV)
  node    tools/check_fixtures.mjs --list --fixtures DIR       (TSV)
  rust    cipherrep-conformance --fixtures DIR --json          (JSON lines)
          (or --rust-bin PATH; default: cargo run -q --locked -p cipherrep-conformance)
Each output is normalized to (status, reason, final_state) per fixture_id. Every
fixture must agree across all evaluators AND with its expected block.

Usage: compare_evaluators.py [--fixtures DIR] [--skip-rust] [--rust-bin PATH]
Exit: 0 all agree; 1 disagreement, missing/extra fixture, malformed output or
expected-block mismatch; 2 usage error or an evaluator could not be run.
NONCRYPTOGRAPHIC mock fixtures only.
"""
import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURES = ROOT / "tests" / "fixtures"
SCHEMA_REL = "schema/fixture-v0.1.schema.json"
JSON_KEYS = {"fixture_id", "status", "reason", "final_state"}


class Problem(Exception):
    """Hard error: evaluator cannot run or fixture tree is unusable (exit 2)."""


class Row:
    def __init__(self, fixture_id, expected, values, notes):
        self.fixture_id = fixture_id
        self.expected = expected
        self.values = values
        self.notes = notes
        self.ok = not notes


def _norm(cell):
    return None if cell in ("-", None) else cell


def _add(out, errs, name, lineno, fid, value):
    if fid in out:
        errs.append(f"{name}:{lineno}: duplicate fixture_id {fid!r}")
    else:
        out[fid] = value


def parse_tsv(name, text):
    """Parse '<fixture_id>\\t<status>\\t<reason|->\\t<final|->' lines."""
    out, errs = {}, []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            errs.append(f"{name}:{lineno}: blank line")
            continue
        parts = line.split("\t")
        if len(parts) != 4:
            errs.append(f"{name}:{lineno}: expected 4 TSV fields, got {len(parts)}")
            continue
        fid, status, reason, final = parts
        _add(out, errs, name, lineno, fid, (_norm(status), _norm(reason), _norm(final)))
    return out, errs


def parse_jsonl(name, text):
    """Parse one JSON object per line with exactly the keys fixture_id/status/reason/final_state."""
    out, errs = {}, []
    for lineno, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            errs.append(f"{name}:{lineno}: blank line")
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as e:
            errs.append(f"{name}:{lineno}: invalid JSON: {e.msg}")
            continue
        if not isinstance(obj, dict) or set(obj) != JSON_KEYS:
            errs.append(f"{name}:{lineno}: keys must be {sorted(JSON_KEYS)}")
            continue
        fid, status, reason, final = obj["fixture_id"], obj["status"], obj["reason"], obj["final_state"]
        if not isinstance(fid, str) or not isinstance(status, str) or \
                not (reason is None or isinstance(reason, str)) or \
                not (final is None or isinstance(final, str)):
            errs.append(f"{name}:{lineno}: status must be string, reason/final_state string or null")
            continue
        _add(out, errs, name, lineno, fid, (status, reason, final))
    return out, errs


def load_expected(base):
    """fixture_id -> (status, reason, final_state) from each fixture's expected block."""
    base = Path(base)
    expected = {}
    for p in sorted(base.rglob("*.json")):
        if p.relative_to(base).as_posix() == SCHEMA_REL:
            continue
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
            fid = doc["fixture_id"]
            exp = doc["expected"]
            status = exp["status"]
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise Problem(f"{p}: cannot read fixture_id/expected.status ({type(e).__name__}: {e})")
        if not isinstance(fid, str) or not isinstance(status, str):
            raise Problem(f"{p}: fixture_id and expected.status must be strings")
        if fid in expected:
            raise Problem(f"duplicate fixture_id {fid!r} in tree")
        expected[fid] = (status, exp.get("reason"), exp.get("final_state"))
    return expected


def compare(expected, outputs, parse_errors):
    """Return (rows, problems). rows: every fixture id seen anywhere; problems: list of strings."""
    rows = []
    for fid in sorted(set(expected) | {k for o in outputs.values() for k in o}):
        exp = expected.get(fid)
        values = {n: o.get(fid) for n, o in outputs.items()}
        notes = []
        if exp is None:
            notes.append("EXTRA: output for a fixture id that is not in the tree")
        for n, v in values.items():
            if v is None:
                notes.append(f"MISSING in {n}")
        present = [v for v in values.values() if v is not None]
        if len(set(present)) > 1:
            notes.append("DISAGREE among evaluators")
        if exp is not None and any(v != exp for v in present):
            notes.append("differs from expected block")
        rows.append(Row(fid, exp, values, notes))
    problems = [r.fixture_id + ": " + "; ".join(r.notes) for r in rows if not r.ok]
    problems.extend(parse_errors)
    return rows, problems


def _fmt(t):
    if t is None:
        return "(none)"
    return "/".join("-" if x is None else x for x in t)


def print_report(rows, names, problems, total):
    bad = [r for r in rows if not r.ok]
    if bad:
        headers = ["fixture_id", "expected"] + names + ["notes"]
        table = [[r.fixture_id, _fmt(r.expected)] + [_fmt(r.values.get(n)) for n in names]
                 + ["; ".join(r.notes)] for r in bad]
        widths = [max(len(str(x)) for x in col) for col in zip(headers, *table)]
        line = "  ".join("{:<%d}" % w for w in widths)
        print("DISAGREEMENT TABLE")
        print(line.format(*headers))
        for row in table:
            print(line.format(*row))
    for p in problems:
        if ":" in p and p.split(":", 1)[0] not in {r.fixture_id for r in rows}:
            print(f"output problem: {p}")
    agree = sum(1 for r in rows if r.ok)
    print(f"compare: {agree} of {total} fixture(s) agree across [{', '.join(names)}] and expected blocks; "
          f"{len(problems)} problem(s)")


def run_evaluators(fixtures, skip_rust, rust_bin):
    fixtures = str(fixtures)
    cmds = {
        "python": [sys.executable, "-I", str(ROOT / "tools" / "check_fixtures.py"),
                   "--list", "--fixtures", fixtures],
        "node": [shutil.which("node") or "node", str(ROOT / "tools" / "check_fixtures.mjs"),
                 "--list", "--fixtures", fixtures],
    }
    parsers = {"python": parse_tsv, "node": parse_tsv}
    if not skip_rust:
        if rust_bin:
            cmds["rust"] = [rust_bin, "--fixtures", fixtures, "--json"]
        else:
            cmds["rust"] = ["cargo", "run", "-q", "--locked", "-p", "cipherrep-conformance", "--",
                            "--fixtures", fixtures, "--json"]
        parsers["rust"] = parse_jsonl
    outputs, errs = {}, []
    for name, cmd in cmds.items():
        try:
            proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, check=False)
        except OSError as e:
            raise Problem(f"{name}: cannot run {cmd[0]}: {e}")
        # Evaluators exit 1 when they report findings; their stdout is still evaluated.
        if proc.returncode not in (0, 1):
            raise Problem(f"{name}: exit {proc.returncode}: {proc.stderr.strip()[-300:]}")
        outputs[name], e = parsers[name](name, proc.stdout)
        errs.extend(e)
    return list(cmds), outputs, errs


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--fixtures", default=str(DEFAULT_FIXTURES), help="fixture tree (default tests/fixtures)")
    ap.add_argument("--skip-rust", action="store_true", help="compare python and node only")
    ap.add_argument("--rust-bin", help="prebuilt cipherrep-conformance binary (instead of cargo run)")
    args = ap.parse_args(argv)
    try:
        if not Path(args.fixtures).is_dir():
            raise Problem(f"--fixtures is not a directory: {args.fixtures}")
        expected = load_expected(args.fixtures)
        names, outputs, errs = run_evaluators(args.fixtures, args.skip_rust, args.rust_bin)
    except Problem as e:
        print(f"compare_evaluators.py: {e}", file=sys.stderr)
        return 2
    rows, problems = compare(expected, outputs, errs)
    print_report(rows, names, problems, len(expected))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
