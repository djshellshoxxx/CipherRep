#!/usr/bin/env python3
"""Mutation tests for tools/check_ffi_header.py on temporary copies of its inputs (stdlib unittest).

Run: python3 -I tools/test_check_ffi_header.py
"""
import importlib.util
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("check_ffi_header", ROOT / "tools" / "check_ffi_header.py")
cf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cf)

LIB = cf.FFI_SRC + "/lib.rs"


class CheckFfiHeaderTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="tcf-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        shutil.copytree(ROOT / cf.FFI_SRC, self.root / cf.FFI_SRC)
        for rel in (cf.HEADER, cf.CONTRACT, cf.SDK_ERROR):
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, self.root / rel)

    def mutate(self, rel, old, new):
        path = self.root / rel
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    def assert_finding(self, needle):
        found = cf.check(self.root)[0]
        self.assertTrue(any(needle in f for f in found), "%r: %r" % (needle, found))

    def test_real_inputs_pass(self):
        self.assertEqual(cf.check(ROOT)[0], [])

    def test_mutations_are_found(self):
        cases = {
            "changed define value": (cf.HEADER, "#define CR_EXPIRY_AFTER_SEND                  1",
                                     "#define CR_EXPIRY_AFTER_SEND                  7", "CR_EXPIRY_AFTER_SEND"),
            "removed prototype": (cf.HEADER, "void cr_policy_free(cr_policy_t *policy);", "",
                                  "cr_policy_free: exported by Rust"),
            "extra prototype": (cf.HEADER, "uint32_t cr_abi_version(void);",
                                "uint32_t cr_abi_version(void);\nvoid cr_extra(void);", "cr_extra: declared"),
            "extra export": (LIB, "#[unsafe(no_mangle)]\npub extern \"C\" fn cr_abi_version",
                             "#[unsafe(no_mangle)]\npub extern \"C\" fn cr_extra() {}\n"
                             "#[unsafe(no_mangle)]\npub extern \"C\" fn cr_abi_version",
                             "cr_extra: exported by Rust"),
            "parameter count": (cf.HEADER, "void cr_free_buffer(cr_buffer_t buf);",
                                "void cr_free_buffer(cr_buffer_t buf, int32_t extra);", "cr_free_buffer: Rust takes"),
            "parameter type": (cf.HEADER, "const char *cr_status_str(int32_t status);",
                               "const char *cr_status_str(int64_t status);", "cr_status_str: parameter 1"),
            "pointer constness": (cf.HEADER, "void cr_policy_free(cr_policy_t *policy);",
                                  "void cr_policy_free(const cr_policy_t *policy);", "cr_policy_free: parameter 1"),
            "field type": (cf.HEADER, "int64_t max_list_length;", "int32_t max_list_length;",
                           "struct cr_init_config_t"),
            "field order": (cf.HEADER, "    uint8_t *data;\n    size_t len;", "    size_t len;\n    uint8_t *data;",
                            "struct cr_buffer_t"),
            "new Rust struct": (LIB, "#[repr(C)]", "#[repr(C)]\npub struct CrExtra { pub a: i32 }\n#[repr(C)]",
                                "struct CrExtra"),
            "renumbered error code": (cf.HEADER, "#define CR_ERR_INVALID_PROOF                  3",
                                      "#define CR_ERR_INVALID_PROOF                 30", "CR_ERR_INVALID_PROOF"),
            "status code": (cf.HEADER, "#define CR_STATUS_STALE                       4",
                            "#define CR_STATUS_STALE                       9", "CR_STATUS_STALE"),
            "unparsed declaration": (cf.HEADER, "uint32_t cr_abi_version(void);",
                                     "uint32_t cr_abi_version(void);\ntypedef void (*cr_cb_t)(void);",
                                     "unsupported declaration"),
        }
        for label, (rel, old, new, needle) in cases.items():
            with self.subTest(label=label):
                original = (self.root / rel).read_text(encoding="utf-8")
                self.mutate(rel, old, new)
                self.assert_finding(needle)
                (self.root / rel).write_text(original, encoding="utf-8")

    def test_empty_header_fails_closed(self):
        (self.root / cf.HEADER).write_text("", encoding="utf-8")
        self.assert_finding("parsed no header functions")
        self.assertEqual(cf.main(["--root", str(self.root)]), 1)


if __name__ == "__main__":
    unittest.main()
