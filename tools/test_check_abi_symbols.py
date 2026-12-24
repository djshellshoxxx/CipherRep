#!/usr/bin/env python3
"""Unit tests for tools/check_abi_symbols.py. Builds stub libraries with cc (Linux).

Run: python3 -I tools/test_check_abi_symbols.py
"""
import contextlib
import io
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

import check_abi_symbols as abi  # noqa: E402

HEADER = ROOT / abi.header_check.HEADER
NAMES = sorted(abi.header_check.parse_header(HEADER.read_text(encoding="utf-8"), [])[1])


class CheckAbiSymbolsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="tabi-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _stub(self, names, stem="stub"):
        source = self.tmp / f"{stem}.c"
        # cr_abi_version has to return the real value so that loading gets to the next symbol.
        source.write_text("".join(f"unsigned {n}(void) {{ return 1; }}\n" for n in names),
                          encoding="utf-8")
        lib = self.tmp / f"lib{stem}.so"
        subprocess.run(["cc", "-shared", "-fPIC", "-o", str(lib), str(source)], check=True)
        return lib

    def test_matching_library_is_clean(self):
        findings, counts = abi.check(self._stub(NAMES))
        self.assertEqual(findings, [])
        self.assertEqual(counts[:2], (len(NAMES), len(NAMES)))

    def test_missing_symbol_is_reported_for_header_and_bindings(self):
        findings, _ = abi.check(self._stub([n for n in NAMES if n != "cr_evaluate_diversity"]))
        self.assertEqual(len(findings), 3, findings)
        for expected in ("declared in the header", abi.PY_PACKAGE, abi.GO_MODULE):
            self.assertTrue(any("cr_evaluate_diversity" in f and expected in f for f in findings), findings)

    def test_extra_symbol_is_reported(self):
        findings, _ = abi.check(self._stub(NAMES + ["cr_undeclared"]))
        self.assertEqual(findings, ["symbol cr_undeclared: exported by the library, not declared in the header"])

    def test_extra_prototype_is_reported(self):
        header = self.tmp / "cipherrep.h"
        header.write_text(HEADER.read_text(encoding="utf-8") + "\nvoid cr_planted(void);\n", encoding="utf-8")
        findings, _ = abi.check(self._stub(NAMES), header=header)
        self.assertEqual(findings, ["symbol cr_planted: declared in the header, missing from the library"])

    def test_bindings_include_names_bound_in_loops(self):
        python = abi.python_references(ROOT)
        self.assertLessEqual({"cr_evaluate_pipeline_ex", "cr_policy_audience_id", "cr_client_capability"}, python)

    def test_python_loader_maps_a_missing_symbol(self):
        ffi = abi._load("_cipherrep_ffi_loader", ROOT / abi.PY_PACKAGE / "_ffi.py")
        lib = self._stub(["cr_abi_version"], "old")
        with self.assertRaisesRegex(ffi.LibraryLoadError, "lacks a required symbol.*cr_init"):
            ffi.load_library(lib)

    def test_cli_exit_codes(self):
        def run(lib):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return abi.main(["--lib", str(lib)])

        self.assertEqual(run(self._stub(NAMES)), 0)
        self.assertEqual(run(self._stub(NAMES[1:], "short")), 1)
        self.assertEqual(run(self.tmp / "absent.so"), 2)


if __name__ == "__main__":
    unittest.main()
