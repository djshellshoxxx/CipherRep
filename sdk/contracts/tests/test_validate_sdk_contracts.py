"""Regression tests for tools/validate_sdk_contracts.py (stdlib unittest, noncryptographic).

Each test copies the owned contract tree plus the spec files it cites into a temp root,
applies one mutation, and expects the validator to exit 1 with a finding. The unmutated
copy must exit 0. Run: python3 -I sdk/contracts/tests/test_validate_sdk_contracts.py
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
VALIDATOR = REPO / "tools" / "validate_sdk_contracts.py"
CONTRACT = "sdk/contracts/contract.v0.json"
COPY_PATHS = [
    "sdk/contracts",
    "spec/verifier-outcomes.md",
    "spec/versioning-and-compatibility.md",
    "spec/lifecycle-contracts.md",
    "sdk/API_SPEC.md",
    "docs/decision-register.md",
]
CRENG_KEYS = (
    "preconditions", "cancellation", "concurrency", "resourceLimits",
    "sideEffects", "atomicity", "retrySemantics", "unknownOutcomeRecovery",
)


class ContractFixture(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sdkc-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "root"
        for rel in COPY_PATHS:
            src, dst = REPO / rel, self.root / rel
            if src.is_dir():
                shutil.copytree(src, dst)
            else:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)

    def contract(self):
        return json.loads((self.root / CONTRACT).read_text(encoding="utf-8"))

    def save(self, c):
        (self.root / CONTRACT).write_text(json.dumps(c, indent=2) + "\n", encoding="utf-8")

    def mutate_contract(self, fn):
        c = self.contract()
        fn(c)
        self.save(c)

    def op(self, c, oid):
        return next(o for o in c["operations"] if o["id"] == oid)

    def mutate_text(self, rel, old, new):
        p = self.root / rel
        text = p.read_text(encoding="utf-8")
        self.assertIn(old, text, f"fixture anchor missing in {rel}")
        p.write_text(text.replace(old, new, 1), encoding="utf-8")

    def run_validator(self):
        proc = subprocess.run(
            [sys.executable, "-I", str(VALIDATOR), "--root", str(self.root)],
            capture_output=True, text=True, check=False,
        )
        return proc.returncode, proc.stdout + proc.stderr

    def assertFinding(self, needle):
        rc, out = self.run_validator()
        self.assertEqual(rc, 1, out)
        self.assertIn("FINDING", out)
        self.assertIn(needle, out)

    def assertClean(self):
        rc, out = self.run_validator()
        self.assertEqual(rc, 0, out)

    # Baseline
    def test_baseline_passes(self):
        self.assertClean()

    # R1: fail-closed gate for operations that reference x-blocked types
    def test_unblocking_op_with_opaque_input_fails(self):
        def fn(c):
            op = self.op(c, "verify_presentation")
            op["status"], op["blockedBy"] = "unblocked", []
        self.mutate_contract(fn)
        self.assertFinding("verify_presentation")

    def test_dropping_blocker_of_referenced_type_fails(self):
        def fn(c):
            self.op(c, "validate_credential")["blockedBy"] = ["D3"]
        self.mutate_contract(fn)
        self.assertFinding("missing x-blocked decision D4")

    # R2: per-operation table rows in every target doc
    def test_removed_row_with_prose_mention_fails(self):
        self.mutate_text("sdk/contracts/targets/c-abi.md",
                         "| `verify_presentation` | blocked | D3, D4 |\n", "")
        self.assertFinding("c-abi.md: does not cover operation `verify_presentation`")

    def test_row_status_mismatch_fails(self):
        self.mutate_text("sdk/contracts/targets/rust.md",
                         "| `init` | unblocked | none |", "| `init` | blocked | none |")
        self.assertFinding("rust.md: row for `init`")

    # R3: CR-ENG-002 interface-contract fields per operation
    def test_missing_creng_field_fails(self):
        self.mutate_contract(lambda c: self.op(c, "load_policy").get("crEng002", {}).pop("retrySemantics", None))
        self.assertFinding("retrySemantics")

    def test_undecided_creng_field_without_named_blocker_fails(self):
        def fn(c):
            self.op(c, "lifecycle_apply_event")["crEng002"]["atomicity"] = "UNDECIDED"
        self.mutate_contract(fn)
        self.assertFinding("UNDECIDED must name a blocker")

    def test_creng_fields_present_on_every_operation(self):
        c = self.contract()
        for op in c["operations"]:
            for key in CRENG_KEYS:
                self.assertIn(key, op.get("crEng002", {}), f"{op['id']} lacks {key}")

    # R4: UNDEFINED decisions cannot be blockers
    def test_undefined_decision_as_blocker_fails(self):
        def fn(c):
            self.op(c, "verify_presentation")["blockedBy"] = ["D3", "D4", "B1"]
        self.mutate_contract(fn)
        self.assertFinding("B1 is UNDEFINED")

    # R5: CR-ENG-002 category mapping is an SDK proposal
    def test_error_category_without_provisional_status_fails(self):
        def fn(c):
            entry = next(e for e in c["errorModel"]["codes"] if e["code"] == "INVALID_ENCODING")
            entry.pop("categoryStatus", None)
        self.mutate_contract(fn)
        self.assertFinding("categoryStatus")

    # R6: dangling references in ownership and serialization
    def test_dangling_zeroization_blocked_item_fails(self):
        self.mutate_contract(lambda c: c["ownership"]["zeroization"].update(blockedItem="no-such-item"))
        self.assertFinding("no-such-item")

    def test_unknown_canonical_bytes_blocker_fails(self):
        self.mutate_contract(lambda c: c["serialization"]["canonicalBytes"].update(blockedBy=["D9"]))
        self.assertFinding("serialization.canonicalBytes")

    # R7: no double consume of an authorization
    def test_lifecycle_lacks_double_consume_error_fails(self):
        def fn(c):
            op = self.op(c, "lifecycle_apply_event")
            op["errors"] = [e for e in op["errors"] if e != "AUTHORIZATION_ALREADY_CONSUMED"]
        self.mutate_contract(fn)
        self.assertFinding("AUTHORIZATION_ALREADY_CONSUMED")

    def test_double_consume_code_is_in_error_model(self):
        codes = [e["code"] for e in self.contract()["errorModel"]["codes"]]
        self.assertIn("AUTHORIZATION_ALREADY_CONSUMED", codes)

    # R8: per-target overrides are machine-readable and checked against target docs
    def test_evm_override_missing_fails(self):
        self.mutate_contract(lambda c: c.pop("targetOverrides", None))
        self.assertFinding("evm.md: row for `init`")

    def test_evm_override_present_in_contract(self):
        overrides = self.contract().get("targetOverrides", {})
        self.assertIn("evm", overrides)
        self.assertIn("init", overrides["evm"])

    # R9: handle release operation covered by every target
    def test_contract_has_handle_release(self):
        self.assertIn("handle_release", [o["id"] for o in self.contract()["operations"]])

    def test_handle_release_row_removed_fails(self):
        p = self.root / "sdk/contracts/targets/rust.md"
        self.assertIn("| `handle_release` |", p.read_text(encoding="utf-8"))
        self.mutate_text("sdk/contracts/targets/rust.md", "| `handle_release` |", "| `removed` |")
        self.assertFinding("rust.md: does not cover operation `handle_release`")

    # R10: conformance types are constrained
    def test_conformance_status_free_string_fails(self):
        self.mutate_contract(lambda c: c["types"]["ConformanceResult"]["fields"]["status"].update(type="string"))
        self.assertFinding("ConformanceResult.status must be the verifier status enum")

    def test_conformance_target_not_target_enum_fails(self):
        self.mutate_contract(lambda c: c["types"]["ConformanceRequest"]["fields"]["target"].update(type="string"))
        self.assertFinding("ConformanceRequest.target must be the target enum")

    # Carried-over mutations (kept as regressions)
    def test_unknown_error_code_fails(self):
        self.mutate_contract(lambda c: self.op(c, "init")["errors"].append("FOO_BAR_NOT_A_CODE"))
        self.assertFinding("references unknown error code 'FOO_BAR_NOT_A_CODE'")

    def test_missing_target_doc_fails(self):
        (self.root / "sdk/contracts/targets/evm.md").unlink()
        self.assertFinding("target doc missing for target evm")

    # R11: contract 0.2.0 operations and the separate gate status
    def test_missing_shipped_operation_fails(self):
        self.mutate_contract(lambda c: c["operations"].remove(self.op(c, "evaluate_diversity")))
        self.assertFinding("required operation missing: evaluate_diversity")

    def test_continue_as_verifier_status_fails(self):
        self.mutate_contract(lambda c: c["errorModel"]["verifierStatuses"].append("CONTINUE"))
        self.assertFinding("gate status CONTINUE must not be in errorModel.verifierStatuses")

    def test_missing_gate_status_list_fails(self):
        self.mutate_contract(lambda c: c["errorModel"].pop("gateStatuses"))
        self.assertFinding("errorModel.gateStatuses must equal")

    def test_removed_gate_operation_row_fails(self):
        self.mutate_text("sdk/contracts/targets/go.md",
                         "| `check_freshness` | unblocked (PROVISIONAL, gate only) | none |\n", "")
        self.assertFinding("go.md: does not cover operation `check_freshness`")

    def test_missing_evm_override_for_new_operation_fails(self):
        self.mutate_contract(lambda c: c["targetOverrides"]["evm"].pop("evaluate_pipeline"))
        self.assertFinding("evm.md: row for `evaluate_pipeline`")

    # R12: map-valued schema nodes are checked, not skipped
    def test_malformed_type_field_entry_fails(self):
        self.mutate_contract(lambda c: c["types"]["GateResult"]["fields"]["status"].update(typo=True))
        self.assertFinding("unexpected key 'typo'")

    # R13: no target doc may deny a shipped implementation
    def test_stale_absence_claim_fails(self):
        self.mutate_text("sdk/contracts/targets/rust.md", "## Operations", "No crate exists on `main`.\n\n## Operations")
        self.assertFinding("rust.md: claims that a shipped crate")

    # R14: hand-copied tables in sdk/API_SPEC.md
    def test_api_spec_category_drift_fails(self):
        self.mutate_text("sdk/API_SPEC.md", "| `REPLAYED_CHALLENGE` | `CONFLICT` |",
                         "| `REPLAYED_CHALLENGE` | `STALE` |")
        self.assertFinding("error code table differs from errorModel.codes (REPLAYED_CHALLENGE)")

    def test_api_spec_missing_operation_row_fails(self):
        self.mutate_text("sdk/API_SPEC.md", "| `evaluate_retention` | unblocked |", "| removed | unblocked |")
        self.assertFinding("differs from the contract operations (evaluate_retention)")


if __name__ == "__main__":
    unittest.main()
