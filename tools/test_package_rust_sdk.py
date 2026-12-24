#!/usr/bin/env python3
"""Tests for tools/package_rust_sdk.py.

Run: python3 -I tools/test_package_rust_sdk.py
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

import package_rust_sdk as pkg  # noqa: E402


class PackageRustSdkTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cipherrep-bundle-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def test_deterministic_and_self_describing(self) -> None:
        first = pkg.write_bundle(ROOT, self.tmp / "a")
        second = pkg.write_bundle(ROOT, self.tmp / "b")
        self.assertEqual(first.read_bytes(), second.read_bytes())

        with tarfile.open(first) as tar:
            members = tar.getmembers()
            tar.extractall(self.tmp / "x", filter="data")
        names = [m.name for m in members]
        self.assertEqual(names, sorted(names))
        self.assertTrue(all((m.mtime, m.uid, m.gid) == (0, 0, 0) for m in members))

        bundle = self.tmp / "x" / first.name.removesuffix(".tar.gz")
        self.assertEqual(
            sorted(p.name for p in (bundle / "crates").iterdir()),
            sorted(pkg.TARGET_CLOSURES[pkg.SDK]),
        )
        self.assertIn("UNLICENSED", (bundle / "README.md").read_text())
        self.assertIn("PROVISIONAL", (bundle / "README.md").read_text())
        self.assertIn("publish = false", (bundle / "Cargo.toml").read_text())
        listed = {}
        for line in (bundle / "SHA256SUMS").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            listed[rel] = digest
        files = {
            p.relative_to(bundle).as_posix(): p
            for p in bundle.rglob("*")
            if p.is_file() and p.name != "SHA256SUMS"
        }
        self.assertEqual(set(listed), set(files))
        for rel, path in files.items():
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), listed[rel], rel)

        # The extracted bundle is enough to build the external Rust consumer.
        consumer = self.tmp / "consumer"
        shutil.copytree(
            ROOT / "examples/rust-consumer",
            consumer,
            ignore=shutil.ignore_patterns("target", "Cargo.lock"),
        )
        manifest = consumer / "Cargo.toml"
        manifest.write_text(manifest.read_text().replace(
            "../../crates/cipherrep-sdk", (bundle / "crates/cipherrep-sdk").as_posix()
        ))
        env = os.environ.copy()
        env.pop("CARGO_TARGET_DIR", None)
        proc = subprocess.run(
            ["cargo", "build", "--offline"],
            cwd=consumer, env=env, capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_output_symlink_is_replaced_not_followed(self) -> None:
        out_dir = self.tmp / "out"
        out = pkg.write_bundle(ROOT, out_dir)
        victim = self.tmp / "victim"
        victim.write_text("precious")
        out.unlink()
        out.symlink_to(victim)
        self.assertEqual(pkg.write_bundle(ROOT, out_dir), out)
        self.assertEqual(victim.read_text(), "precious")
        self.assertFalse(out.is_symlink())
        self.assertEqual(out.stat().st_mode & 0o777, 0o644)
        self.assertEqual(list(out_dir.iterdir()), [out])

    def test_failed_write_keeps_previous_archive(self) -> None:
        out_dir = self.tmp / "out"
        out = pkg.write_bundle(ROOT, out_dir)
        before = out.read_bytes()
        with mock.patch.object(tarfile.TarFile, "addfile", side_effect=OSError("disk full")):
            self.assertEqual(pkg.main(["--out", str(out_dir)]), 2)
        self.assertEqual(out.read_bytes(), before)
        self.assertEqual(list(out_dir.iterdir()), [out])

    def _copy_inputs(self) -> Path:
        repo = self.tmp / "repo"
        repo.mkdir()
        for name in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "THIRD-PARTY-NOTICES.md"):
            shutil.copy2(ROOT / name, repo / name)
        shutil.copytree(ROOT / "crates", repo / "crates", ignore=shutil.ignore_patterns("target"))
        return repo

    def test_symlink_and_out_of_closure_dependency_fail(self) -> None:
        repo = self._copy_inputs()
        link = repo / "crates/cipherrep-types/src/outside.rs"
        link.symlink_to(ROOT / "Cargo.toml")
        out = self.tmp / "out"
        self.assertEqual(pkg.main(["--root", str(repo), "--out", str(out)]), 1)
        link.unlink()

        manifest = repo / "crates/cipherrep-types/Cargo.toml"
        manifest.write_text(
            manifest.read_text() + '\n[dependencies]\nescape = { path = "../../../escape" }\n'
        )
        self.assertEqual(pkg.main(["--root", str(repo), "--out", str(out)]), 1)
        self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
