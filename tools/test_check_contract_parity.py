#!/usr/bin/env python3
"""Mutation tests for tools/check_contract_parity.py (stdlib unittest, noncryptographic).

Each test mutates a temp copy of the files the tool reads and expects a finding.
Run: python3 -I tools/test_check_contract_parity.py
"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "tools" / "check_contract_parity.py"
CONTRACT = "sdk/contracts/contract.v0.json"
RUNNER = "crates/cipherrep-refapp/src/runner.rs"
LIB = "crates/cipherrep-sdk/src/lib.rs"
HEADER = "sdk/c/cipherrep.h"
GO = "sdk/go/cipherrep/cipherrep.go"
PY = "sdk/python/cipherrep/__init__.py"
MJS = "sdk/wasm-ts/src/index.mjs"
COPY_PATHS = [
    "sdk/contracts", "sdk/c", "sdk/go/cipherrep", "sdk/python/cipherrep", "sdk/wasm-ts/src", "sdk/evm",
    "crates/cipherrep-sdk/src", "crates/cipherrep-ffi/src", RUNNER,
]


class ParityFixture(unittest.TestCase):
    def setUp(self):
        tmp = Path(tempfile.mkdtemp(prefix="parity-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        self.root = tmp / "root"
        for rel in COPY_PATHS:
            src, dst = REPO / rel, self.root / rel
            if src.is_dir():
                shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__"))
            else:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
        # The literal has its own test below; pin it so each other test sees only its mutation.
        version = json.loads((self.root / CONTRACT).read_text(encoding="utf-8"))["contractVersion"]
        p = self.root / RUNNER
        text, count = re.subn(r'(const SDK_CONTRACT_VERSION: &str = ")[^"]*', rf"\g<1>{version}",
                              p.read_text(encoding="utf-8"))
        self.assertEqual(count, 1)
        p.write_text(text, encoding="utf-8")

    def mutate(self, rel, old, new):
        p = self.root / rel
        text = p.read_text(encoding="utf-8")
        self.assertIn(old, text, f"fixture anchor missing in {rel}")
        p.write_text(text.replace(old, new, 1), encoding="utf-8")

    def mutate_contract(self, fn):
        p = self.root / CONTRACT
        c = json.loads(p.read_text(encoding="utf-8"))
        fn(c)
        p.write_text(json.dumps(c, indent=2) + "\n", encoding="utf-8")

    def run_tool(self):
        proc = subprocess.run([sys.executable, "-I", str(TOOL), "--root", str(self.root)],
                              capture_output=True, text=True, check=False)
        return proc.returncode, proc.stdout + proc.stderr

    def assertFinding(self, needle):
        rc, out = self.run_tool()
        self.assertEqual(rc, 1, out)
        self.assertIn(needle, out)

    def test_baseline_passes(self):
        rc, out = self.run_tool()
        self.assertEqual(rc, 0, out)

    def test_renamed_go_method_fails(self):
        self.mutate(GO, ") LifecycleReplay(", ") LifecycleReplayed(")
        self.assertFinding("declared operation symbol LifecycleReplay not found")
        self.assertFinding("public name LifecycleReplayed is not in symbols")

    def test_undeclared_rust_function_fails(self):
        p = self.root / LIB
        p.write_text(p.read_text(encoding="utf-8") + "\npub fn extra_operation() {}\n", encoding="utf-8")
        self.assertFinding("public name extra_operation is not in symbols")

    def test_undeclared_rust_reexport_fails(self):
        self.mutate(LIB, "is_safe_int};", "is_safe_int, other_helper};")
        self.assertFinding("public name other_helper is not in symbols")

    def test_deleted_header_prototype_fails(self):
        self.mutate(HEADER, "int32_t cr_evaluate_diversity(", "int32_t removed_diversity(")
        self.assertFinding("declared operation symbol cr_evaluate_diversity not found")
        self.assertFinding("cr_evaluate_diversity is not declared in")

    def test_deleted_symbol_entry_fails(self):
        self.mutate_contract(lambda c: c["symbols"]["check_freshness"].pop("python"))
        self.assertFinding("public name check_freshness is not in symbols")
        self.assertFinding("row for `check_freshness` must say 'not implemented'")

    def test_not_implemented_row_with_symbol_fails(self):
        self.mutate("sdk/contracts/targets/go.md",
                    "| `lifecycle_replay` | unblocked (PROVISIONAL, gate only) |",
                    "| `lifecycle_replay` | unblocked (PROVISIONAL), not implemented |")
        self.assertFinding("row for `lifecycle_replay` must not say 'not implemented'")

    def test_operation_without_rust_symbol_fails(self):
        self.mutate_contract(lambda c: c["symbols"].pop("evaluate_retention"))
        self.assertFinding("operation evaluate_retention has no rust symbol")

    def test_stale_helper_fails(self):
        self.mutate_contract(lambda c: c["helperSymbols"]["python"].append("gone"))
        self.assertFinding("stale helper symbol gone")

    def test_python_function_outside_all_fails(self):
        self.mutate(PY, '    "lifecycle_replay",\n', "")
        self.assertFinding("public function lifecycle_replay is not in __all__")

    def test_wasm_export_without_declaration_fails(self):
        p = self.root / MJS
        p.write_text(p.read_text(encoding="utf-8") + "\nexport function extraOp() {}\n", encoding="utf-8")
        self.assertFinding("missing declaration for extraOp")
        self.assertFinding("public name extraOp is not in symbols")

    def append(self, rel, text):
        p = self.root / rel
        p.write_text(p.read_text(encoding="utf-8") + text, encoding="utf-8")

    def test_wasm_const_and_let_function_exports_fail(self):
        self.append(MJS, "\nexport const sneakyConst = () => 1;\nexport let sneakyLet = function () {};\n")
        self.assertFinding("public name sneakyConst is not in symbols")
        self.assertFinding("public name sneakyLet is not in symbols")

    def test_wasm_star_export_fails(self):
        self.append(MJS, "\nexport * from './extra.mjs';\n")
        self.assertFinding("`export *` hides the exported names")

    def test_imported_name_in_python_all_fails(self):
        self.mutate(PY, '    "lifecycle_replay",\n', '    "lifecycle_replay",\n    "sneaky_verify",\n')
        self.assertFinding("public name sneaky_verify is not in symbols")

    def test_unlisted_inline_rust_module_fails(self):
        self.append(LIB, "\npub mod extra { pub fn sneaky_verify() {} }\n")
        self.assertFinding("inline pub mod extra is not listed")

    def test_listed_inline_rust_module_with_new_content_fails(self):
        self.mutate(LIB, "parse_strict_json};", "parse_strict_json};\n    pub fn sneaky_verify() {}")
        self.assertFinding("inline pub mod strict_json is not listed")

    def test_empty_extraction_fails(self):
        (self.root / "sdk/evm/ICipherRepVerifier.sol").write_text("", encoding="utf-8")
        self.assertFinding("no public names extracted for evm")

    def test_contract_version_change_without_refapp_fails(self):
        self.mutate_contract(lambda c: c.update(contractVersion="0.9.0"))
        self.assertFinding("does not equal contractVersion '0.9.0'")


if __name__ == "__main__":
    unittest.main()
