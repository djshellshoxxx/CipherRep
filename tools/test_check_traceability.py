#!/usr/bin/env python3
"""Mutation and regression unit tests for tools/check_traceability.py (stdlib only).

Runs check_traceability.py against the real repository baseline (must pass cleanly)
and against mutated scratch copies verifying fail-closed detection of every drift class:
  - stability promoted to "normative" (registry, entry, or meta-schema enum)
  - broken source file path or out-of-bounds line range
  - missing or dangling traceability link (broken 1-to-1 requirement bijection)
  - unknown trust assumption reference
  - unknown fixture ID or fixture/profile mismatch
  - nonexistent Rust enforcement module path
  - unknown blocking decision ID (invalid D/OD/B code)
  - blocked/partial requirement missing blocking_decisions, or requirement/link decision drift
  - implemented_mock requirement missing fixtures or Rust modules
  - missing coverage of a required active specification/ADR document
  - duplicate JSON keys in a registry file
  - missing registry or meta-schema file

Usage: python3 -I tools/test_check_traceability.py
"""
import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_checker():
    path = ROOT / "tools" / "check_traceability.py"
    if not path.is_file():
        raise FileNotFoundError(f"missing checker script: {path}")
    spec = importlib.util.spec_from_file_location("check_traceability", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _copy_minimal_repo(dst: Path):
    for rel in ("spec", "docs/adr", "tests/fixtures", "crates"):
        shutil.copytree(ROOT / rel, dst / rel)
    (dst / "docs").mkdir(exist_ok=True)
    for rel in ("docs/decision-register.md", "docs/owner-decisions.md"):
        shutil.copy2(ROOT / rel, dst / rel)
    (dst / "security").mkdir(exist_ok=True)
    for p in (ROOT / "security").glob("*.md"):
        shutil.copy2(p, dst / "security" / p.name)


def _mutate_json(base: Path, rel: str, fn):
    path = base / rel
    doc = json.loads(path.read_text(encoding="utf-8"))
    fn(doc)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


class TraceabilityCheckerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ct = _load_checker()

    def _run_mutated(self, mutator):
        with tempfile.TemporaryDirectory(prefix="trace-test-") as td:
            base = Path(td)
            _copy_minimal_repo(base)
            mutator(base)
            return self.ct.check(base)

    def test_baseline_repo_is_clean(self):
        findings, stats = self.ct.check(ROOT)
        self.assertEqual(findings, [], f"unexpected baseline findings: {findings}")
        self.assertGreaterEqual(stats["requirements"], 25)
        self.assertGreaterEqual(stats["trust_assumptions"], 8)
        self.assertEqual(stats["requirements"], stats["links"])

    def test_rejects_normative_stability_in_registry_top_level(self):
        findings, _ = self._run_mutated(
            lambda b: _mutate_json(
                b,
                "spec/schemas/registry/requirements.v0.json",
                lambda d: d.__setitem__("stability", "normative"),
            )
        )
        self.assertTrue(any("normative" in f or "stability" in f for f in findings), findings)

    def test_rejects_normative_stability_in_entry(self):
        findings, _ = self._run_mutated(
            lambda b: _mutate_json(
                b,
                "spec/schemas/registry/trust-assumptions.v0.json",
                lambda d: d["assumptions"][0].__setitem__("stability", "normative"),
            )
        )
        self.assertTrue(any("stability" in f for f in findings), findings)

    def test_rejects_normative_allowed_in_meta_schema(self):
        findings, _ = self._run_mutated(
            lambda b: _mutate_json(
                b,
                "spec/schemas/meta/requirements.schema.json",
                lambda d: d["$defs"]["stability"]["enum"].append("normative"),
            )
        )
        self.assertTrue(any("normative" in f for f in findings), findings)

    def test_rejects_broken_source_line_bounds(self):
        findings, _ = self._run_mutated(
            lambda b: _mutate_json(
                b,
                "spec/schemas/registry/requirements.v0.json",
                lambda d: d["requirements"][0].__setitem__("source", "spec/protocol.md:1-999999"),
            )
        )
        self.assertTrue(any("line range" in f or "source" in f for f in findings), findings)

    def test_rejects_missing_source_file(self):
        findings, _ = self._run_mutated(
            lambda b: _mutate_json(
                b,
                "spec/schemas/registry/requirements.v0.json",
                lambda d: d["requirements"][0].__setitem__("source", "spec/does-not-exist.md:1"),
            )
        )
        self.assertTrue(any("does-not-exist" in f for f in findings), findings)

    def test_rejects_missing_traceability_link_for_requirement(self):
        findings, _ = self._run_mutated(
            lambda b: _mutate_json(
                b,
                "spec/schemas/registry/traceability.v0.json",
                lambda d: d["links"].pop(),
            )
        )
        self.assertTrue(any("missing traceability link" in f for f in findings), findings)

    def test_rejects_dangling_traceability_link(self):
        def add_dangling(doc):
            doc["links"].append({
                "requirement_id": "REQ-GHOST-99",
                "stability": "provisional",
                "profiles": [],
                "fixtures": [],
                "rust_modules": [],
                "blocking_decisions": ["D1"],
                "notes": "dangling",
            })

        findings, _ = self._run_mutated(
            lambda b: _mutate_json(b, "spec/schemas/registry/traceability.v0.json", add_dangling)
        )
        self.assertTrue(any("REQ-GHOST-99" in f for f in findings), findings)

    def test_rejects_unknown_trust_assumption_ref(self):
        findings, _ = self._run_mutated(
            lambda b: _mutate_json(
                b,
                "spec/schemas/registry/requirements.v0.json",
                lambda d: d["requirements"][0]["trust_assumptions"].append("TA-99"),
            )
        )
        self.assertTrue(any("TA-99" in f for f in findings), findings)

    def test_rejects_unknown_fixture_id(self):
        findings, _ = self._run_mutated(
            lambda b: _mutate_json(
                b,
                "spec/schemas/registry/traceability.v0.json",
                lambda d: next(x for x in d["links"] if x["fixtures"])["fixtures"].append("nonexistent-fixture-id"),
            )
        )
        self.assertTrue(any("nonexistent-fixture-id" in f for f in findings), findings)

    def test_rejects_fixture_whose_profile_not_listed_in_link(self):
        def mismatch_profile(doc):
            link = next(x for x in doc["links"] if x["fixtures"] and x["profiles"])
            link["profiles"] = ["P06-version-gate"] if link["profiles"][0] != "P06-version-gate" else ["R0-arithmetic"]

        findings, _ = self._run_mutated(
            lambda b: _mutate_json(b, "spec/schemas/registry/traceability.v0.json", mismatch_profile)
        )
        self.assertTrue(any("profile" in f for f in findings), findings)

    def test_rejects_missing_rust_module(self):
        findings, _ = self._run_mutated(
            lambda b: _mutate_json(
                b,
                "spec/schemas/registry/traceability.v0.json",
                lambda d: next(x for x in d["links"] if x["rust_modules"])["rust_modules"].append(
                    "crates/cipherrep-verifier/src/no_such_module.rs"
                ),
            )
        )
        self.assertTrue(any("no_such_module.rs" in f for f in findings), findings)

    def test_rejects_unknown_decision_id(self):
        findings, _ = self._run_mutated(
            lambda b: _mutate_json(
                b,
                "spec/schemas/registry/requirements.v0.json",
                lambda d: d["requirements"][0]["blocking_decisions"].append("OD-Z99"),
            )
        )
        self.assertTrue(any("OD-Z99" in f for f in findings), findings)

    def test_rejects_blocked_requirement_without_blocking_decisions(self):
        def strip_blockers(doc):
            req = next(r for r in doc["requirements"] if r["enforcement_status"] == "blocked")
            req["blocking_decisions"] = []

        findings, _ = self._run_mutated(
            lambda b: _mutate_json(b, "spec/schemas/registry/requirements.v0.json", strip_blockers)
        )
        self.assertTrue(any("blocking_decisions" in f for f in findings), findings)

    def test_rejects_decision_drift_between_requirement_and_link(self):
        def drift(doc):
            link = next(x for x in doc["links"] if x["blocking_decisions"])
            link["blocking_decisions"] = []

        findings, _ = self._run_mutated(
            lambda b: _mutate_json(b, "spec/schemas/registry/traceability.v0.json", drift)
        )
        self.assertTrue(any("blocking_decisions" in f for f in findings), findings)

    def test_rejects_implemented_mock_without_fixtures_or_modules(self):
        def strip_evidence(base: Path):
            reqs = json.loads((base / "spec/schemas/registry/requirements.v0.json").read_text(encoding="utf-8"))
            target_id = next(r["id"] for r in reqs["requirements"] if r["enforcement_status"] == "implemented_mock")
            _mutate_json(
                base,
                "spec/schemas/registry/traceability.v0.json",
                lambda d: next(x for x in d["links"] if x["requirement_id"] == target_id).__setitem__("rust_modules", []),
            )

        findings, _ = self._run_mutated(strip_evidence)
        self.assertTrue(any("rust_modules" in f for f in findings), findings)

    def test_rejects_missing_required_spec_coverage(self):
        def drop_adr09(base: Path):
            reqs_path = base / "spec/schemas/registry/requirements.v0.json"
            links_path = base / "spec/schemas/registry/traceability.v0.json"
            reqs = json.loads(reqs_path.read_text(encoding="utf-8"))
            dropped = {r["id"] for r in reqs["requirements"] if r["source"].startswith("docs/adr/0009-")}
            reqs["requirements"] = [r for r in reqs["requirements"] if r["id"] not in dropped]
            reqs_path.write_text(json.dumps(reqs, indent=2) + "\n", encoding="utf-8")
            links = json.loads(links_path.read_text(encoding="utf-8"))
            links["links"] = [x for x in links["links"] if x["requirement_id"] not in dropped]
            links_path.write_text(json.dumps(links, indent=2) + "\n", encoding="utf-8")

        findings, _ = self._run_mutated(drop_adr09)
        self.assertTrue(any("0009-relationship-diversity-weighting.md" in f for f in findings), findings)

    def test_rejects_duplicate_json_key_in_registry(self):
        def inject_dup(base: Path):
            p = base / "spec/schemas/registry/traceability.v0.json"
            raw = p.read_text(encoding="utf-8")
            idx = raw.index('"registry_version"')
            p.write_text(raw[:idx] + '"registry_id": "traceability",\n  ' + raw[idx:], encoding="utf-8")

        findings, _ = self._run_mutated(inject_dup)
        self.assertTrue(any("duplicate" in f.lower() for f in findings), findings)

    def test_rejects_missing_registry_file(self):
        findings, _ = self._run_mutated(
            lambda b: (b / "spec/schemas/registry/trust-assumptions.v0.json").unlink()
        )
        self.assertTrue(any("trust-assumptions.v0.json" in f for f in findings), findings)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TraceabilityCheckerTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
