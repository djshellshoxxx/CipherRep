#!/usr/bin/env python3
"""Tests for tools/build_wasm.py that need no WASM toolchain.

Run: python3 -I tools/test_build_wasm.py
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_wasm  # noqa: E402


def artifact(name, *files):
    return json.dumps({"reason": "compiler-artifact", "target": {"name": name}, "filenames": list(files)})


class BuiltModuleTests(unittest.TestCase):
    def test_uses_the_path_cargo_reports(self):
        messages = "\n".join((
            artifact("serde", "/elsewhere/libserde.rlib"),
            artifact("cipherrep_wasm", "/elsewhere/cipherrep_wasm.wasm", "/elsewhere/libcipherrep_wasm.rlib"),
            json.dumps({"reason": "build-finished", "success": True}),
        ))
        self.assertEqual(build_wasm.built_module(messages), Path("/elsewhere/cipherrep_wasm.wasm"))

    def test_fails_without_a_reported_module(self):
        for messages in ("", artifact("other", "/elsewhere/other.wasm"), artifact("cipherrep_wasm", "/x/lib.rlib")):
            with self.assertRaises(OSError):
                build_wasm.built_module(messages)


if __name__ == "__main__":
    unittest.main()
