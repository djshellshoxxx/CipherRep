#!/usr/bin/env python3
"""Planted-violation tests for tools/check_experimental.py (stdlib unittest).

Each test builds a temporary tree with dependency-free synthetic crates; cargo runs offline.
Run: python3 -I tools/test_check_experimental.py
"""
import importlib.util
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("check_experimental", ROOT / "tools" / "check_experimental.py")
ce = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ce)

CARGO = """[workspace]

[package]
name = "{name}"
version = "0.1.0"
edition = "2021"
license = "UNLICENSED"
publish = false
"""


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def crate(directory, name, extra=""):
    write(directory / "Cargo.toml", CARGO.format(name=name) + extra)
    write(directory / "src" / "lib.rs", "")


def lock(directory):
    subprocess.run(["cargo", "generate-lockfile", "--offline", "--manifest-path", str(directory / "Cargo.toml")],
                   check=True, capture_output=True)


class CheckExperimentalTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="tce-"))
        self.addCleanup(shutil.rmtree, self.root, True)
        self.mod = self.root / "experimental" / "demo"
        crate(self.mod, "demo")
        lock(self.mod)
        banner = "experimental-unqualified\n"
        write(self.mod / "README.md", banner + f"[Lab]({ce.CDL_HOME}) [All]({ce.CDL_HOME}#projects)\n")
        write(self.mod / "SECURITY_STATUS.md", banner)
        write(self.mod / "THIRD-PARTY-NOTICES.md", "No external packages.\n")
        manifest = json.loads((ROOT / "experimental" / "cipherrep-comms" / "cipherrep.module.json").read_text())
        manifest["id"] = "demo"
        self.manifest = manifest
        write(self.mod / "cipherrep.module.json", json.dumps(manifest))

    def findings(self):
        return ce.check(self.root)[0]

    def assert_finding(self, rule, needle=""):
        found = self.findings()
        self.assertTrue(any(f.startswith(rule) and needle in f for f in found), "%s %r: %r" % (rule, needle, found))

    def edit(self, rel, old, new):
        path = self.mod / rel
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    def test_clean_tree_with_nested_workspace_passes(self):
        nested = self.mod / "oracle"
        crate(nested, "oracle", '\n[dependencies]\ndemo = { path = ".." }\n')
        lock(nested)
        write(nested / "THIRD-PARTY-NOTICES.md", "No external packages.\n")
        write(self.root / "go.mod", "module example.invalid/x // see experimental/demo\n")
        self.assertEqual(self.findings(), [])

    def test_stray_entry(self):
        write(self.root / "experimental" / "notes.txt", "x")
        self.assert_finding("experimental/notes.txt")

    def test_e1_workspace_publish_and_license(self):
        self.edit("Cargo.toml", "publish = false", "publish = true")
        self.assert_finding("E1", "publish")
        self.edit("Cargo.toml", 'license = "UNLICENSED"', 'license = "MIT"')
        self.assert_finding("E1", "UNLICENSED")
        self.edit("Cargo.toml", "[workspace]\n", "")
        self.assert_finding("E1", "[workspace]")

    def test_e1_package_outside_every_workspace(self):
        write(self.mod / "stray" / "Cargo.toml", '[package]\nname = "stray"\nversion = "0.1.0"\n')
        self.assert_finding("E1", "not a member")

    def test_e2_missing_files(self):
        (self.mod / "SECURITY_STATUS.md").unlink()
        self.assert_finding("E2", "SECURITY_STATUS.md")
        crate(self.mod / "oracle", "oracle")
        self.assert_finding("E2", "oracle: missing THIRD-PARTY-NOTICES.md")

    def test_e3_status_word_and_links(self):
        self.edit("SECURITY_STATUS.md", "experimental-unqualified", "fine")
        self.assert_finding("E3", "SECURITY_STATUS.md")
        self.edit("README.md", f"({ce.CDL_HOME})", "(elsewhere)")
        self.assert_finding("E3", "missing link")

    def test_e4_manifest_schema_and_qualification(self):
        for change, needle in (({"qualification": "provisional"}, "must be"), ({"surprise": 1}, "unexpected")):
            with self.subTest(change=change):
                write(self.mod / "cipherrep.module.json", json.dumps({**self.manifest, **change}))
                self.assert_finding("E4", needle)

    def test_e5_stale_lock_and_escaping_path_dependency(self):
        crate(self.root / "outside", "outside", "")
        self.edit("Cargo.toml", "publish = false\n",
                  'publish = false\n\n[dependencies]\noutside = { path = "../../outside" }\n')
        self.assert_finding("E5", "cargo metadata failed")
        self.edit("Cargo.toml", "[workspace]\n", "[workspace]\n")
        lock(self.mod)
        self.assert_finding("E5", "leaves the directory")

    def test_e6_references_from_outside(self):
        for rel, text in (
            ("Cargo.toml", '[dependencies]\ndemo = { path = "experimental/demo" }\n'),
            ("app/go.mod", "replace example.invalid/demo => ../experimental/demo\n"),
            ("app/package.json", '{"dependencies": {"demo": "file:../experimental/demo"}}'),
        ):
            with self.subTest(rel=rel):
                write(self.root / rel, text)
                self.assert_finding("E6", rel)
                (self.root / rel).unlink()

    def test_e7_notice_drift(self):
        write(self.mod / "THIRD-PARTY-NOTICES.md", "| ghost | 9.9.9 | runtime | MIT |\n")
        self.assert_finding("E7", "STALE notice row ghost")

    def test_real_tree_passes(self):
        self.assertEqual(ce.check(ROOT)[0], [])


class ExperimentalManifestPathTests(unittest.TestCase):
    def test_manifest_paths_checked(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            schema = json.loads((ROOT / ce.vm.SCHEMA_REL).read_text())
            manifest = json.loads((ROOT / "experimental/cipherrep-comms/cipherrep.module.json").read_text())
            manifest["test"]["fixturesPath"] = "vectors"
            write(directory / "cipherrep.module.json", json.dumps(manifest))
            findings = []
            ce._check_manifest(directory, "experimental/demo", schema, findings)
            self.assertTrue(any("publicInterfaces" in f for f in findings))
            self.assertTrue(any("test.fixturesPath" in f for f in findings))
            for path in ("src/lib.rs", "Cargo.toml"):
                write(directory / path, "")
            (directory / "vectors").mkdir()
            findings = []
            ce._check_manifest(directory, "experimental/demo", schema, findings)
            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
