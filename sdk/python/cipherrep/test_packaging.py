"""Tests for the in-tree wheel backend and the installed-package library lookup."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

PYTHON_SDK = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PYTHON_SDK))
sys.path.insert(0, str(PYTHON_SDK / "build_backend"))

import cipherrep_build  # noqa: E402

import cipherrep as cr  # noqa: E402
from cipherrep import _ffi  # noqa: E402


class WheelBackendTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def build(self, library: Path) -> Path:
        with mock.patch.dict(os.environ, {"CIPHERREP_FFI_LIB": str(library)}):
            return self.tmp / cipherrep_build.build_wheel(str(self.tmp))

    def test_contents_and_record_hashes(self) -> None:
        stub = self.tmp / "stub.so"
        stub.write_bytes(b"stand-in library")
        with zipfile.ZipFile(self.build(stub)) as wheel:
            names = set(wheel.namelist())
            record = wheel.read("cipherrep-0.1.0.dist-info/RECORD").decode()
            for line in record.splitlines():
                name, digest, size = line.rsplit(",", 2)
                if name.endswith("/RECORD"):
                    continue
                data = wheel.read(name)
                want = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
                self.assertEqual(digest, f"sha256={want.decode()}", name)
                self.assertEqual(int(size), len(data), name)
            bundled = wheel.read(f"cipherrep/_native/{_ffi._default_lib_name()}")
        self.assertEqual(bundled, b"stand-in library")
        self.assertEqual({line.rsplit(",", 2)[0] for line in record.splitlines()}, names)
        self.assertIn("cipherrep/py.typed", names)
        self.assertIn("cipherrep/__init__.py", names)
        self.assertEqual([n for n in names if "test" in n], [])

    def test_missing_library_fails_the_build(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "does not exist"):
            self.build(self.tmp / "absent.so")

    def build_from_cargo(self, artifacts: list[Path]) -> Path:
        messages = "".join(
            json.dumps({
                "reason": "compiler-artifact",
                "target": {"name": "cipherrep_ffi"},
                "filenames": [str(path)],
            }) + "\n"
            for path in artifacts
        )
        done = subprocess.CompletedProcess([], 0, stdout=messages)
        with mock.patch.dict(os.environ), mock.patch.object(
            cipherrep_build.subprocess, "run", return_value=done
        ):
            os.environ.pop("CIPHERREP_FFI_LIB", None)
            return self.tmp / cipherrep_build.build_wheel(str(self.tmp))

    def test_library_is_the_one_cargo_reports(self) -> None:
        # Somewhere no guess from the environment would find it.
        built = self.tmp / "moved" / _ffi._default_lib_name()
        built.parent.mkdir()
        built.write_bytes(b"freshly built")
        with zipfile.ZipFile(self.build_from_cargo([built])) as wheel:
            bundled = wheel.read(f"cipherrep/_native/{_ffi._default_lib_name()}")
        self.assertEqual(bundled, b"freshly built")

    def test_build_fails_when_cargo_reports_no_library(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "did not report"):
            self.build_from_cargo([])


class InstalledLookupTests(unittest.TestCase):
    def resolve_from(self, module: Path) -> Path:
        with mock.patch.dict(os.environ), mock.patch.object(_ffi, "__file__", str(module)):
            os.environ.pop("CIPHERREP_FFI_LIB", None)
            return _ffi.resolve_library_path()

    def test_shallow_install_path_does_not_raise_index_error(self) -> None:
        self.assertEqual(self.resolve_from(Path("/x/_ffi.py")), Path(_ffi._default_lib_name()))

    def test_bundled_library_is_preferred(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundled = Path(tmp).resolve() / "_native" / _ffi._default_lib_name()
            bundled.parent.mkdir()
            bundled.write_bytes(b"not a library")
            self.assertEqual(self.resolve_from(bundled.parents[1] / "_ffi.py"), bundled)
            # A damaged bundled library is reported as unavailable, not as an OSError.
            with self.assertRaises(cr.CapabilityUnavailableError):
                cr.init(
                    cr.ClientConfig(1, [], cr.ResourceLimits(1024, 16)),
                    library_path=bundled,
                )


if __name__ == "__main__":
    unittest.main()
