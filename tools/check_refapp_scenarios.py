#!/usr/bin/env python3
"""Reference-app scenario drift and overclaim guard (noncryptographic, stdlib only).

Checks docs/reference-app/:
  1. Parses docs/reference-app/demo-scenarios.md scenario table (DS-001..DS-025)
     and GAP register:
     * every cited fixture_id exists uniquely under tests/fixtures/
     * DS-001 documents arithmetic_gate: PASS and matches arithmetic-spec-pass-1800-of-20
     * every non-GAP, non-DS-001 row's documented status and reason (and final_state
       for CONTINUE lifecycle rows) match the cited fixture's expected block
     * every GAP row (DS-021..DS-025) is listed in the GAP register and never marked
       as passing
  2. Overclaim guard across docs/reference-app/*.md:
     * scans for anonymous, unbreakable, guarantee, production-ready (case-insensitive)
     * every match must be explicitly negated/qualified on the same line (e.g.
       "no ", "not ", "never ", "non-goal", "makes no", "not a", "without ",
       "cannot ", "must not ", "overclaim grep"), or be the documented grep pattern
       in README.md's "How to check this plan" section.

Exit: 0 clean, 1 findings, 2 usage/setup error.
"""
import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS_REL = "docs/reference-app/demo-scenarios.md"
REFAPP_DIR_REL = "docs/reference-app"
FIXTURES_REL = "tests/fixtures"

OVERCLAIM_RE = re.compile(r"(anonymous|unbreakable|guarantee|production-ready)", re.IGNORECASE)
NEGATION_TOKENS = (
    "no ",
    "not ",
    "never ",
    "non-goal",
    "makes no",
    "not a",
    "without ",
    "cannot ",
    "do not ",
    "does not ",
    "must not ",
    "overclaim grep",
)
GREP_DOC_RE = re.compile(r"^\s*grep\s+-[A-Za-z]*\s+\"[^\"]*anonymous\|[^\"]*\"?\s+docs/reference-app/\s*$")


def load_fixtures(fixtures_dir, findings):
    by_id = defaultdict(list)
    if not fixtures_dir.is_dir():
        findings.append(f"{FIXTURES_REL}: missing fixtures directory")
        return by_id
    for p in sorted(fixtures_dir.rglob("*.json")):
        if "schema" in p.relative_to(fixtures_dir).parts:
            continue
        rel = str(p.relative_to(fixtures_dir.parent.parent))
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            findings.append(f"{rel}: unreadable/invalid fixture JSON: {exc}")
            continue
        fid = doc.get("fixture_id")
        if not isinstance(fid, str) or not fid:
            findings.append(f"{rel}: missing fixture_id")
            continue
        by_id[fid].append((rel, doc))
    return by_id


def _split_row(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def parse_scenarios_doc(text, findings):
    """Parse scenario table rows and GAP register IDs from demo-scenarios.md."""
    section = None
    scenario_rows = []
    gap_ids = set()

    for lineno, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if s.startswith("## "):
            section = s[3:].strip().lower()
            continue
        if not s.startswith("|"):
            continue
        cells = _split_row(s)
        if not cells or cells[0].startswith("-"):
            continue
        if section == "scenario table":
            if cells[0] == "ID":
                continue
            if len(cells) < 6:
                findings.append(f"{SCENARIOS_REL}:{lineno}: scenario row has fewer than 6 columns")
                continue
            scenario_rows.append((lineno, cells))
        elif section == "gap register":
            if cells[0] == "GAP":
                continue
            if len(cells) < 4:
                findings.append(f"{SCENARIOS_REL}:{lineno}: GAP register row has fewer than 4 columns")
                continue
            gap_ids.update(re.findall(r"\bDS-\d{3}\b", cells[1]))

    return scenario_rows, gap_ids


def check_scenarios(root, findings):
    sc_path = root / SCENARIOS_REL
    if not sc_path.is_file():
        findings.append(f"{SCENARIOS_REL}: missing file")
        return 0
    text = sc_path.read_text(encoding="utf-8")
    by_id = load_fixtures(root / FIXTURES_REL, findings)
    scenario_rows, gap_ids = parse_scenarios_doc(text, findings)

    if not scenario_rows:
        findings.append(f"{SCENARIOS_REL}: no scenario rows parsed in '## Scenario table'")
        return 0
    if not gap_ids:
        findings.append(f"{SCENARIOS_REL}: no scenario IDs parsed in '## GAP register'")

    seen_ids = set()
    for lineno, cells in scenario_rows:
        ds_id, _scenario, _inputs, expected_cell, fixture_cell, _notes = cells[:6]
        where = f"{SCENARIOS_REL}:{lineno} ({ds_id})"
        if not re.fullmatch(r"DS-\d{3}", ds_id):
            findings.append(f"{where}: invalid scenario ID {ds_id!r}")
            continue
        if ds_id in seen_ids:
            findings.append(f"{where}: duplicate scenario ID {ds_id}")
        seen_ids.add(ds_id)

        is_gap = expected_cell.startswith("GAP:") or fixture_cell == "(none)"
        if is_gap:
            if not expected_cell.startswith("GAP:"):
                findings.append(f"{where}: fixture is (none) but Expected does not start with 'GAP:'")
            if fixture_cell != "(none)":
                findings.append(f"{where}: GAP row must have Fixture '(none)', got {fixture_cell!r}")
            if ds_id not in gap_ids:
                findings.append(f"{where}: GAP row is not listed in '## GAP register'")
            if re.search(r"\b(PASS|VALID)\b", expected_cell):
                findings.append(f"{where}: GAP row must never be marked as passing ({expected_cell!r})")
            continue

        m_fix = re.fullmatch(r"`([a-z0-9-]+)`", fixture_cell)
        if not m_fix:
            findings.append(f"{where}: expected backticked fixture_id, got {fixture_cell!r}")
            continue
        fid = m_fix.group(1)
        matches = by_id.get(fid, [])
        if not matches:
            findings.append(f"{where}: cited fixture {fid!r} not found under {FIXTURES_REL}/")
            continue
        if len(matches) > 1:
            paths = [p for p, _ in matches]
            findings.append(f"{where}: cited fixture {fid!r} is not unique: {paths}")
            continue
        _fx_path, fx_doc = matches[0]
        fx_exp = fx_doc.get("expected") or {}
        fx_status = fx_exp.get("status")
        fx_reason = fx_exp.get("reason")

        if ds_id == "DS-001":
            if fid != "arithmetic-spec-pass-1800-of-20":
                findings.append(f"{where}: DS-001 must cite 'arithmetic-spec-pass-1800-of-20', got {fid!r}")
            if "arithmetic_gate: PASS" not in expected_cell:
                findings.append(f"{where}: DS-001 must document 'arithmetic_gate: PASS'")
            if fx_status != "VALID" or fx_reason is not None:
                findings.append(f"{where}: fixture {fid} expected ({fx_status}, {fx_reason}) != ('VALID', None)")
            continue

        if expected_cell.startswith("CONTINUE"):
            if fx_status != "CONTINUE" or fx_reason is not None:
                findings.append(f"{where}: documented CONTINUE but fixture has status={fx_status!r}, reason={fx_reason!r}")
            m_fs = re.search(r"final_state\s+`([a-z_]+)`", expected_cell)
            if not m_fs:
                findings.append(f"{where}: CONTINUE row missing documented final_state `...`")
            elif m_fs.group(1) != fx_exp.get("final_state"):
                findings.append(
                    f"{where}: documented final_state {m_fs.group(1)!r} != fixture {fx_exp.get('final_state')!r}"
                )
            if "verifier mapping GAP" in expected_cell and ds_id not in gap_ids:
                findings.append(f"{where}: row notes 'verifier mapping GAP' but is missing from '## GAP register'")
            continue

        m_exp = re.match(r"^([A-Z]+)\s*/\s*([A-Z0-9_]+)\b", expected_cell)
        if not m_exp:
            findings.append(f"{where}: could not parse '<STATUS> / <REASON>' from {expected_cell!r}")
            continue
        doc_status, doc_reason = m_exp.group(1), m_exp.group(2)
        if doc_status != fx_status or doc_reason != fx_reason:
            findings.append(
                f"{where}: documented {doc_status} / {doc_reason} != fixture {fid} expected {fx_status} / {fx_reason}"
            )

    expected_range = {f"DS-{i:03d}" for i in range(1, 26)}
    missing_ids = sorted(expected_range - seen_ids)
    if missing_ids:
        findings.append(f"{SCENARIOS_REL}: missing expected scenario row(s): {', '.join(missing_ids)}")

    return len(scenario_rows)


def check_overclaims(root, findings):
    ref_dir = root / REFAPP_DIR_REL
    if not ref_dir.is_dir():
        findings.append(f"{REFAPP_DIR_REL}: missing directory")
        return 0
    md_files = sorted(ref_dir.glob("*.md"))
    for p in md_files:
        rel = str(p.relative_to(root))
        lines = p.read_text(encoding="utf-8").splitlines()
        full_lower = "\n".join(lines).lower()
        for lineno, line in enumerate(lines, 1):
            if not OVERCLAIM_RE.search(line):
                continue
            low = line.lower()
            if any(tok in low for tok in NEGATION_TOKENS):
                continue
            if GREP_DOC_RE.match(line) and "negated or qualified" in full_lower:
                continue
            matches = sorted({m.group(0).lower() for m in OVERCLAIM_RE.finditer(line)})
            findings.append(
                f"{rel}:{lineno}: unnegated/unqualified overclaim term(s) {matches}: {line.strip()}"
            )
    return len(md_files)


def validate_root(root):
    findings = []
    n_scenarios = check_scenarios(root, findings)
    n_docs = check_overclaims(root, findings)
    return findings, n_scenarios, n_docs


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check reference-app scenarios and overclaim guard (stdlib only).")
    ap.add_argument("--root", default=str(ROOT), help="repository root (default: this repo)")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"check_refapp_scenarios.py: root not a directory: {root}", file=sys.stderr)
        return 2
    findings, n_scenarios, n_docs = validate_root(root)
    for f in findings:
        print(f"FINDING: {f}")
    print(f"check_refapp_scenarios: scenarios={n_scenarios}, refapp_docs={n_docs}; {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
