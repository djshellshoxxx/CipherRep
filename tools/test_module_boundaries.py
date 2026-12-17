#!/usr/bin/env python3
"""Tests for tools/check_module_boundaries.py (stdlib unittest).

Planted-violation metadata lives in tests/boundary/*.json (SYNTHETIC cargo metadata).
Run: python3 -I tools/test_module_boundaries.py
"""
import contextlib
import importlib.util
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BOUNDARY = ROOT / "tests" / "boundary"
_spec = importlib.util.spec_from_file_location("check_module_boundaries", ROOT / "tools" / "check_module_boundaries.py")
cmb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cmb)


def run_main(args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cmb.main(args)
    return rc, out.getvalue()


def _write_layers_doc(cleanup, layers_map):
    td = tempfile.mkdtemp()
    cleanup(shutil.rmtree, td, True)
    doc = json.loads((ROOT / "crates" / "layers.json").read_text(encoding="utf-8"))
    doc["layers"] = layers_map
    p = Path(td) / "layers.json"
    p.write_text(json.dumps(doc, indent=1), encoding="utf-8")
    return str(p)


FIVE_CRATE_LAYERS = {
    "cipherrep-types": "contract",
    "cipherrep-reputation": "domain",
    "cipherrep-verifier": "domain",
    "cipherrep-lifecycle": "domain",
    "cipherrep-conformance": "tooling",
}


class PlantedViolationTests(unittest.TestCase):
    """Each planted violation must be caught with its rule code (exit 1)."""

    def _layers_5(self):
        return _write_layers_doc(self.addCleanup, dict(FIVE_CRATE_LAYERS))

    def planted(self, name):
        return run_main(["--metadata-json", str(BOUNDARY / f"{name}.json"), "--layers", self._layers_5()])

    def assert_caught(self, name, code):
        rc, out = self.planted(name)
        self.assertEqual(rc, 1, out)
        self.assertIn(f"FAIL {code}", out, out)

    def test_baseline_synthetic_passes(self):
        rc, out = self.planted("ok-baseline")
        self.assertEqual(rc, 0, out)
        self.assertIn("PASS", out)

    def test_cycle_including_dev_edge(self):
        self.assert_caught("cycle", "B1")

    def test_domain_depends_on_tooling(self):
        self.assert_caught("domain-to-tooling", "B3")

    def test_contract_depends_on_domain(self):
        self.assert_caught("contract-to-domain", "B3")

    def test_missing_layer(self):
        self.assert_caught("missing-layer", "B2")

    def test_path_dep_outside_workspace(self):
        self.assert_caught("path-dep-outside-workspace", "B4")

    def test_unlisted_dependency(self):
        self.assert_caught("unlisted-dependency", "N1")

    def test_domain_denied_external_crate(self):
        self.assert_caught("domain-denied-external", "B5")

    def test_dev_dependency_is_reported_as_class_dev(self):
        rc, out = self.planted("ok-baseline")
        self.assertEqual(rc, 0, out)
        self.assertIn("external num-bigint 0.5.1 class=dev-only", out)


class CfgEvalTests(unittest.TestCase):
    def test_decidable_forms(self):
        self.assertIs(cmb.eval_cfg("cfg(any())"), False)
        self.assertIs(cmb.eval_cfg("cfg(all())"), True)
        self.assertIs(cmb.eval_cfg("cfg(not(any()))"), True)
        self.assertIs(cmb.eval_cfg("cfg(any(all(), any()))"), True)

    def test_unknown_predicate_stays_active(self):
        self.assertIsNone(cmb.eval_cfg('cfg(target_os = "linux")'))
        self.assertIsNone(cmb.eval_cfg("cfg(any(unix, windows))"))


class GitAndVersionMutationTests(unittest.TestCase):
    def _meta(self):
        return json.loads((BOUNDARY / "ok-baseline.json").read_text(encoding="utf-8"))

    def _layers_5(self):
        return _write_layers_doc(self.addCleanup, dict(FIVE_CRATE_LAYERS))

    def test_git_source_is_flagged(self):
        meta = self._meta()
        for p in meta["packages"]:
            if p["name"] == "num-bigint":
                p["source"] = "git+https://example.invalid/num-bigint#abc123"
        rc, out = run_main(["--metadata-json", self._write(meta), "--layers", self._layers_5()])
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL B7", out)

    def test_unversioned_external_dependency_is_flagged(self):
        meta = self._meta()
        for p in meta["packages"]:
            if p["name"] == "cipherrep-reputation":
                for d in p["dependencies"]:
                    if d["name"] == "num-bigint":
                        d["req"] = "*"
        rc, out = run_main(["--metadata-json", self._write(meta), "--layers", self._layers_5()])
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL B7", out)

    def _write(self, meta):
        td = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, td, True)
        p = Path(td) / "meta.json"
        p.write_text(json.dumps(meta), encoding="utf-8")
        return str(p)


class AdapterAndCompositionLayerTests(unittest.TestCase):
    """ADR-0010 Decision 3 / R5-R6 layer rules for adapter and composition crates."""

    def _build_graph(self, crates_and_layers, edges):
        pkgs = []
        nodes = []
        ws = []
        ids = {name: f"path+file:///synthetic/ws/crates/{name}#0.1.0" for name in crates_and_layers}
        for name in crates_and_layers:
            cid = ids[name]
            ws.append(cid)
            deps_manifest = [
                {"kind": None, "name": dst, "path": None, "req": "*", "source": None}
                for src, dst in edges if src == name
            ]
            pkgs.append({
                "dependencies": deps_manifest,
                "id": cid,
                "license": "UNLICENSED",
                "manifest_path": f"/synthetic/ws/crates/{name}/Cargo.toml",
                "name": name,
                "source": None,
                "version": "0.1.0",
            })
            deps_resolve = [
                {"dep_kinds": [{"kind": None, "target": None}], "name": dst.replace("-", "_"), "pkg": ids[dst]}
                for src, dst in edges if src == name
            ]
            nodes.append({"deps": deps_resolve, "id": cid})
        meta = {
            "packages": pkgs,
            "resolve": {"nodes": nodes, "root": None},
            "version": 1,
            "workspace_members": ws,
            "workspace_root": "/synthetic/ws",
        }
        td = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, td, True)
        mp = Path(td) / "meta.json"
        mp.write_text(json.dumps(meta), encoding="utf-8")
        lp = _write_layers_doc(self.addCleanup, crates_and_layers)
        return run_main(["--metadata-json", str(mp), "--layers", lp])

    def test_valid_five_layer_hierarchy_passes(self):
        layers = {
            "c-types": "contract",
            "c-domain": "domain",
            "c-sdk": "adapter",
            "c-ffi": "composition",
            "c-tool": "tooling",
        }
        edges = [
            ("c-domain", "c-types"),
            ("c-sdk", "c-domain"),
            ("c-sdk", "c-types"),
            ("c-ffi", "c-sdk"),
            ("c-ffi", "c-types"),
            ("c-tool", "c-ffi"),
            ("c-tool", "c-sdk"),
        ]
        rc, out = self._build_graph(layers, edges)
        self.assertEqual(rc, 0, out)
        self.assertIn("PASS", out)

    def test_domain_depends_on_adapter_fails(self):
        layers = {"c-types": "contract", "c-domain": "domain", "c-sdk": "adapter"}
        rc, out = self._build_graph(layers, [("c-domain", "c-sdk")])
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL B3 c-domain (domain) -> c-sdk (adapter)", out)

    def test_adapter_depends_on_composition_fails(self):
        layers = {"c-sdk": "adapter", "c-ffi": "composition"}
        rc, out = self._build_graph(layers, [("c-sdk", "c-ffi")])
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL B3 c-sdk (adapter) -> c-ffi (composition)", out)

    def test_composition_depends_on_tooling_fails(self):
        layers = {"c-ffi": "composition", "c-tool": "tooling"}
        rc, out = self._build_graph(layers, [("c-ffi", "c-tool")])
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL B3 c-ffi (composition) -> c-tool (tooling)", out)

    def test_composition_depends_on_composition_fails(self):
        layers = {"c-ffi-a": "composition", "c-ffi-b": "composition"}
        rc, out = self._build_graph(layers, [("c-ffi-a", "c-ffi-b")])
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL B3 c-ffi-a (composition) -> c-ffi-b (composition)", out)

    def test_adapter_depends_on_tooling_fails(self):
        layers = {"c-sdk": "adapter", "c-tool": "tooling"}
        rc, out = self._build_graph(layers, [("c-sdk", "c-tool")])
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL B3 c-sdk (adapter) -> c-tool (tooling)", out)

    def test_domain_depends_on_composition_fails(self):
        layers = {"c-domain": "domain", "c-ffi": "composition"}
        rc, out = self._build_graph(layers, [("c-domain", "c-ffi")])
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL B3 c-domain (domain) -> c-ffi (composition)", out)


class RealTreeAndMutationTests(unittest.TestCase):
    def test_real_workspace_passes(self):
        rc, out = run_main([])
        self.assertEqual(rc, 0, out)
        self.assertIn("NOT AUTOMATED", out)

    def _mutated_layers(self, mutate):
        doc = json.loads((ROOT / "crates" / "layers.json").read_text(encoding="utf-8"))
        mutate(doc["layers"])
        return _write_layers_doc(self.addCleanup, doc["layers"])

    def test_mutation_contract_crate_moved_to_domain_fails(self):
        layers = self._mutated_layers(lambda m: m.__setitem__("cipherrep-types", "domain"))
        rc, out = run_main(["--layers", layers])
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL B3", out)

    def test_mutation_domain_crate_moved_to_tooling_fails(self):
        layers = self._mutated_layers(lambda m: m.__setitem__("cipherrep-reputation", "tooling"))
        rc, out = run_main(["--layers", layers])
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL B3", out)

    def test_mutation_sdk_moved_to_composition_breaks_ffi_edge(self):
        layers = self._mutated_layers(lambda m: m.__setitem__("cipherrep-sdk", "composition"))
        rc, out = run_main(["--layers", layers])
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL B3 cipherrep-ffi (composition) -> cipherrep-sdk (composition)", out)

    def test_mutation_unknown_layer_name_fails(self):
        layers = self._mutated_layers(lambda m: m.__setitem__("cipherrep-types", "unknown-layer"))
        rc, out = run_main(["--layers", layers])
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL B2", out)

    def test_mutation_missing_crate_entry_fails(self):
        layers = self._mutated_layers(lambda m: m.pop("cipherrep-lifecycle"))
        rc, out = run_main(["--layers", layers])
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL B2", out)


if __name__ == "__main__":
    unittest.main()
