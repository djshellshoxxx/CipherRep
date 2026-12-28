#!/usr/bin/env python3
"""Unit tests for tools/validate_manifests.py (stdlib unittest, noncryptographic).

Run: python3 -I tools/test_validate_manifests.py
"""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

import validate_manifests as vm  # noqa: E402


class ValidateManifestsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="tvm-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "repo"
        (self.root / "spec/schemas/meta").mkdir(parents=True)
        shutil.copy2(ROOT / vm.SCHEMA_REL, self.root / vm.SCHEMA_REL)
        shutil.copy2(ROOT / "Cargo.toml", self.root / "Cargo.toml")
        shutil.copytree(ROOT / "crates", self.root / "crates")
        vm.copy_sdk(self.root)
        shutil.copytree(ROOT / "tests/manifests", self.root / "tests/manifests")

    def _mutate_json(self, rel, fn):
        p = self.root / rel
        doc = json.loads(p.read_text(encoding="utf-8"))
        fn(doc)
        p.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    def test_repo_clean(self):
        findings, crates_checked, sdk_checked, pos, neg = vm.validate_root(self.root)
        self.assertEqual(findings, [])
        self.assertEqual(crates_checked, 9)
        self.assertEqual(sdk_checked, 4)
        self.assertGreaterEqual(pos, 1)
        self.assertGreaterEqual(neg, 7)

    def test_selftest_cli_passes(self):
        proc = subprocess.run(
            [sys.executable, "-I", str(TOOLS / "validate_manifests.py"), "--selftest"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("failed=0", proc.stdout)

    def test_unknown_manifest_version_rejected(self):
        self._mutate_json("crates/cipherrep-types/cipherrep.module.json", lambda d: d.update(manifestVersion=2))
        findings, *_ = vm.validate_root(self.root)
        self.assertTrue(any("const 1" in f for f in findings), findings)

    def test_duplicate_json_keys_rejected(self):
        p = self.root / "crates/cipherrep-types/cipherrep.module.json"
        txt = p.read_text(encoding="utf-8")
        p.write_text(txt.replace('"id": "cipherrep-types",', '"id": "cipherrep-types",\n  "id": "dup",', 1), encoding="utf-8")
        findings, *_ = vm.validate_root(self.root)
        self.assertTrue(any("duplicate JSON keys" in f for f in findings), findings)

    def test_bad_layer_rejected(self):
        self._mutate_json("crates/cipherrep-verifier/cipherrep.module.json", lambda d: d.update(layer="unknown-layer"))
        findings, *_ = vm.validate_root(self.root)
        self.assertTrue(any("not in enum" in f for f in findings), findings)

    def test_layer_mismatch_with_layers_json_rejected(self):
        self._mutate_json("crates/cipherrep-verifier/cipherrep.module.json", lambda d: d.update(layer="adapter"))
        findings, *_ = vm.validate_root(self.root)
        self.assertTrue(any("crates/layers.json" in f for f in findings), findings)

    def test_path_traversal_in_public_interfaces_rejected(self):
        self._mutate_json("crates/cipherrep-types/cipherrep.module.json", lambda d: d.update(publicInterfaces=["../Cargo.toml"]))
        findings, *_ = vm.validate_root(self.root)
        self.assertTrue(any("publicInterfaces" in f for f in findings), findings)

    def test_absolute_path_in_artifacts_rejected(self):
        self._mutate_json("crates/cipherrep-types/cipherrep.module.json", lambda d: d["package"].update(artifacts=["/etc/passwd"]))
        findings, *_ = vm.validate_root(self.root)
        self.assertTrue(any("artifacts" in f for f in findings), findings)

    def test_missing_required_field_rejected(self):
        self._mutate_json("crates/cipherrep-lifecycle/cipherrep.module.json", lambda d: d.pop("dataClasses"))
        findings, *_ = vm.validate_root(self.root)
        self.assertTrue(any("missing required key 'dataClasses'" in f for f in findings), findings)

    def test_undeclared_capability_rejected(self):
        self._mutate_json("crates/cipherrep-conformance/cipherrep.module.json", lambda d: d.update(capabilities=["telepathy"]))
        findings, *_ = vm.validate_root(self.root)
        self.assertTrue(any("not in enum" in f for f in findings), findings)

    def test_additional_properties_rejected(self):
        self._mutate_json("crates/cipherrep-types/cipherrep.module.json", lambda d: d.update(extraField=123))
        findings, *_ = vm.validate_root(self.root)
        self.assertTrue(any("unexpected property 'extraField'" in f for f in findings), findings)

    def test_external_dependency_mismatch_rejected(self):
        self._mutate_json("crates/cipherrep-reputation/cipherrep.module.json", lambda d: d["dependencies"]["external"].clear())
        findings, *_ = vm.validate_root(self.root)
        self.assertTrue(any("dependencies.external" in f for f in findings), findings)

    def test_missing_public_interface_file_rejected(self):
        self._mutate_json("crates/cipherrep-types/cipherrep.module.json", lambda d: d.update(publicInterfaces=["src/nonexistent.rs"]))
        findings, *_ = vm.validate_root(self.root)
        self.assertTrue(any("does not exist" in f for f in findings), findings)

    def test_unknown_fixture_filename_rejected(self):
        shutil.copy2(self.root / "tests/manifests/valid-manifest.json", self.root / "tests/manifests/mystery.json")
        findings, *_ = vm.validate_root(self.root)
        self.assertTrue(any("must start with 'valid-' or 'invalid-'" in f for f in findings), findings)

    def _assert_finding(self, text):
        findings, *_ = vm.validate_root(self.root)
        self.assertTrue(any(text in f for f in findings), findings)

    def test_sdk_license_publish_and_version_drift_rejected(self):
        rel = "sdk/python/cipherrep.module.json"
        self._mutate_json(rel, lambda d: d.update(license="MIT", version="0.2.0"))
        self._mutate_json(rel, lambda d: d["package"].update(publish=True))
        for label in ("license", "version", "package.publish"):
            self._assert_finding(f"{rel}: {label} must be")

    def test_sdk_qualification_and_missing_artifact_rejected(self):
        self._mutate_json("sdk/c/cipherrep.module.json", lambda d: d.update(qualification="proposed"))
        (self.root / "sdk/c/packaging/CipherRepConfig.cmake.in").unlink()
        self._assert_finding("qualification must be")
        self._assert_finding("CipherRepConfig.cmake.in' does not exist")

    def test_sdk_package_dependency_declaration_rejected(self):
        self._mutate_json("sdk/wasm-ts/package.json", lambda d: d.update(dependencies={"left-pad": "1"}))
        self._assert_finding("declares dependencies")

    def test_stray_sdk_manifest_rejected(self):
        shutil.copy2(self.root / "sdk/c/cipherrep.module.json", self.root / "sdk/evm/cipherrep.module.json")
        self._assert_finding("not a known SDK package directory")

    def test_target_dependency_inventory_mismatch(self):
        path = self.root / "crates/cipherrep-types/Cargo.toml"
        with path.open("a", encoding="utf-8") as stream:
            stream.write('\n[target."cfg(windows)".dev-dependencies]\nexample-test = "1"\n')
        self._assert_finding("dependencies.external")

    def test_workspace_inherited_dependency_inventory_mismatch(self):
        workspace = self.root / "Cargo.toml"
        with workspace.open("a", encoding="utf-8") as stream:
            stream.write('\n[workspace.dependencies]\nexample-test = "1"\n')
        path = self.root / "crates/cipherrep-types/Cargo.toml"
        with path.open("a", encoding="utf-8") as stream:
            stream.write('\n[dev-dependencies]\nexample-test = { workspace = true }\n')
        self._assert_finding("dependencies.external")

    def test_cli_exit_codes(self):
        ok = subprocess.run(
            [sys.executable, "-I", str(TOOLS / "validate_manifests.py"), "--root", str(self.root)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self._mutate_json("crates/cipherrep-types/cipherrep.module.json", lambda d: d.update(manifestVersion=99))
        bad = subprocess.run(
            [sys.executable, "-I", str(TOOLS / "validate_manifests.py"), "--root", str(self.root)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(bad.returncode, 1, bad.stdout + bad.stderr)
        self.assertIn("FINDING:", bad.stdout)


class DependencyInventoryTests(unittest.TestCase):
    def test_target_and_inherited_dependencies(self):
        cargo = {"dependencies": {"base": {"workspace": True}},
                 "target": {"cfg(windows)": {"build-dependencies": {"target-only": "1.2"},
                                              "dev-dependencies": {"helper": {"workspace": True}}}}}
        findings = []
        workspace, external = vm._extract_cargo_deps(
            cargo, {"base": {"version": "2"}, "helper": {"path": "crates/helper"}}, "Cargo.toml", findings)
        self.assertEqual(findings, [])
        self.assertEqual(workspace, {"helper"})
        self.assertEqual(external, {("base", "2", "runtime"), ("target-only", "1.2", "build")})

    def test_renamed_dependencies_use_package_identity(self):
        cargo = {"dependencies": {"alias": {"package": "actual", "version": "1"},
                                  "local-alias": {"package": "local-crate", "path": "../local"},
                                  "inherited": {"workspace": True}},
                 "target": {"cfg(windows)": {"build-dependencies": {
                     "tool-alias": {"package": "build-tool", "version": "2"}}}}}
        findings = []
        workspace, external = vm._extract_cargo_deps(
            cargo, {"inherited": {"package": "shared", "version": "3"}}, "Cargo.toml", findings)
        self.assertEqual(findings, [])
        self.assertEqual(workspace, {"local-crate"})
        self.assertEqual(external, {("actual", "1", "runtime"), ("shared", "3", "runtime"),
                                    ("build-tool", "2", "build")})

    def test_unrepresentable_sources_reported(self):
        findings = []
        _, external = vm._extract_cargo_deps(
            {"dependencies": {"unknown": {"workspace": True}, "unversioned": {},
                              "git-source": {"git": "https://example.invalid/dummy", "version": "1"}}},
            {}, "Cargo.toml", findings)
        self.assertEqual(external, set())
        self.assertEqual(len(findings), 3)

    def test_fixture_path_must_exist(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            manifest = {"publicInterfaces": [], "package": {"artifacts": []},
                        "consumerExample": None, "test": {"fixturesPath": "vectors"}}
            findings = []
            vm.check_paths_exist(manifest, root, "manifest", findings)
            self.assertTrue(any("test.fixturesPath" in f for f in findings))
            (root / "vectors").mkdir()
            findings = []
            vm.check_paths_exist(manifest, root, "manifest", findings)
            self.assertEqual(findings, [])

    def test_fixture_path_rejects_regular_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "vectors.json").write_text("{}\n", encoding="utf-8")
            manifest = {"publicInterfaces": [], "package": {"artifacts": []},
                        "consumerExample": None, "test": {"fixturesPath": "vectors.json"}}
            findings = []
            vm.check_paths_exist(manifest, root, "manifest", findings)
            self.assertTrue(any("test.fixturesPath" in f and "directory" in f for f in findings), findings)


if __name__ == "__main__":
    unittest.main()
