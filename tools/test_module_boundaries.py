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


class SourceScanS1AndS2Tests(unittest.TestCase):
    """Planted-violation and false-positive-prevention tests for S1 (R7) and S2 (R12)."""

    def _make_ws_tree(self):
        td = Path(tempfile.mkdtemp(prefix="tmb-src-"))
        self.addCleanup(shutil.rmtree, td, True)
        for cname in FIVE_CRATE_LAYERS:
            (td / "crates" / cname / "src").mkdir(parents=True, exist_ok=True)
            (td / "crates" / cname / "src" / "lib.rs").write_text(
                "pub fn pure_ok() -> u64 { 42 }\n",
                encoding="utf-8",
            )
        return td

    def _run_ws(self, ws_root, layers_map=None):
        lp = _write_layers_doc(self.addCleanup, dict(layers_map or FIVE_CRATE_LAYERS))
        return run_main([
            "--metadata-json", str(BOUNDARY / "ok-baseline.json"),
            "--layers", lp,
            "--source-root", str(ws_root),
        ])

    def test_clean_synthetic_source_tree_passes(self):
        ws = self._make_ws_tree()
        rc, out = self._run_ws(ws)
        self.assertEqual(rc, 0, out)
        self.assertIn("PASS", out)

    def test_s1_catches_path_escape_dotdot_in_src(self):
        ws = self._make_ws_tree()
        (ws / "crates" / "cipherrep-reputation" / "src" / "lib.rs").write_text(
            '#[path = "../../other/src/secret.rs"]\nmod secret;\n',
            encoding="utf-8",
        )
        rc, out = self._run_ws(ws)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL S1", out)
        self.assertIn("secret.rs", out)

    def test_s1_catches_absolute_path_attribute(self):
        ws = self._make_ws_tree()
        (ws / "crates" / "cipherrep-types" / "src" / "lib.rs").write_text(
            '#[path = "/etc/passwd"]\nmod bad;\n',
            encoding="utf-8",
        )
        rc, out = self._run_ws(ws)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL S1", out)

    def test_s1_catches_include_str_escape_in_src_even_under_cfg_test(self):
        ws = self._make_ws_tree()
        (ws / "crates" / "cipherrep-verifier" / "src" / "lib.rs").write_text(
            '#[cfg(test)]\nmod t { const S: &str = include_str!("../../outside.txt"); }\n',
            encoding="utf-8",
        )
        rc, out = self._run_ws(ws)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL S1", out)

    def test_s1_allows_cfg_test_fixture_read_in_tests_dir_and_local_include(self):
        ws = self._make_ws_tree()
        tests_dir = ws / "crates" / "cipherrep-conformance" / "tests"
        tests_dir.mkdir(parents=True, exist_ok=True)
        (tests_dir / "local.txt").write_text("ok", encoding="utf-8")
        (tests_dir / "integration.rs").write_text(
            'const L: &str = include_str!("local.txt");\n'
            '#[cfg(test)]\nmod t { const F: &str = include_str!("../../tests/fixtures/ok.json"); }\n',
            encoding="utf-8",
        )
        rc, out = self._run_ws(ws)
        self.assertEqual(rc, 0, out)

    def test_s1_catches_non_cfg_test_include_escape_in_tests_dir(self):
        ws = self._make_ws_tree()
        tests_dir = ws / "crates" / "cipherrep-conformance" / "tests"
        tests_dir.mkdir(parents=True, exist_ok=True)
        (tests_dir / "integration.rs").write_text(
            'const F: &str = include_str!("../../secret.txt");\n',
            encoding="utf-8",
        )
        rc, out = self._run_ws(ws)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL S1", out)

    def test_s2_catches_ambient_capabilities_in_domain_and_contract_crates(self):
        cases = [
            ("cipherrep-reputation", "pub fn f() { let _ = std::env::var(\"SECRET\"); }\n"),
            ("cipherrep-reputation", "pub fn f() -> Vec<u8> { std::fs::read(\"x\").unwrap() }\n"),
            ("cipherrep-verifier", "pub fn f() { let _ = std::net::TcpStream::connect(\"127.0.0.1:1\"); }\n"),
            ("cipherrep-lifecycle", "pub fn f() { let _ = std::process::Command::new(\"sh\"); }\n"),
            ("cipherrep-verifier", "pub fn f() { let _ = SystemTime::now(); }\n"),
            ("cipherrep-verifier", "use std::time::SystemTime;\npub fn f() {}\n"),
            ("cipherrep-verifier", "use std::time::Instant;\npub fn f() {}\n"),
            ("cipherrep-types", "use std::{fs, time::Instant};\npub fn f() {}\n"),
            ("cipherrep-reputation", "pub fn f() { println!(\"leak\"); }\n"),
            ("cipherrep-reputation", "pub fn f() { eprintln!(\"leak\"); }\n"),
            ("cipherrep-reputation", "pub fn f() { print!(\"leak\"); }\n"),
            ("cipherrep-reputation", "pub fn f() { eprint!(\"leak\"); }\n"),
            ("cipherrep-reputation", "pub fn f(x: i32) { dbg!(x); }\n"),
        ]
        for cname, src in cases:
            with self.subTest(cname=cname, src=src.strip()):
                ws = self._make_ws_tree()
                (ws / "crates" / cname / "src" / "lib.rs").write_text(src, encoding="utf-8")
                rc, out = self._run_ws(ws)
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL S2", out)

    def test_s2_ignores_comments_strings_char_literals_and_cfg_test_modules(self):
        ws = self._make_ws_tree()
        (ws / "crates" / "cipherrep-verifier" / "src" / "lib.rs").write_text(
            "// std::env::var std::fs::read std::net::TcpStream SystemTime::now() println!(\"x\");\n"
            "/* nested /* std::process::Command eprintln! */ comment */\n"
            "pub const QUOTE: char = '\"';\n"
            "pub const DOC: &str = \"std::fs::read std::env::var SystemTime::now() dbg!(1)\";\n"
            "pub const RAW: &str = r#\"std::net::TcpStream println!(\"hi\")\"#;\n"
            "pub struct Instant(pub i64);\n"
            "pub fn ok() -> Instant { Instant(0) }\n"
            "#[cfg(test)]\n"
            "#[allow(clippy::unwrap_used)]\n"
            "mod tests {\n"
            "    use std::time::SystemTime;\n"
            "    #[test]\n"
            "    fn allowed_in_unit_tests() {\n"
            "        let _ = std::env::var(\"X\");\n"
            "        let _ = std::fs::read(\"Y\");\n"
            "        let _ = SystemTime::now();\n"
            "        println!(\"ok in test\");\n"
            "    }\n"
            "}\n",
            encoding="utf-8",
        )
        rc, out = self._run_ws(ws)
        self.assertEqual(rc, 0, out)

    def test_s2_allows_tooling_layer_capabilities(self):
        ws = self._make_ws_tree()
        (ws / "crates" / "cipherrep-conformance" / "src" / "lib.rs").write_text(
            "pub fn f() { let _ = std::fs::read(\"x\"); println!(\"ok\"); }\n",
            encoding="utf-8",
        )
        rc, out = self._run_ws(ws)
        self.assertEqual(rc, 0, out)

    def test_w4_aud_009_cfg_any_and_not_are_not_exempted_while_cfg_all_test_is_exempt(self):
        bad_cases = [
            ("cipherrep-reputation", "#[cfg(any(test, all()))]\npub fn leak() { let _ = std::fs::read_to_string(\"a\"); }\n", "FAIL S2"),
            ("cipherrep-reputation", "#[cfg(any(test, unix))]\npub fn leak() { let _ = std::env::var(\"SECRET\"); }\n", "FAIL S2"),
            ("cipherrep-reputation", "#[cfg(not(test))]\npub fn leak() { println!(\"prod\"); }\n", "FAIL S2"),
            ("cipherrep-reputation", "#[cfg(all(not(test), unix))]\npub fn leak() { println!(\"prod\"); }\n", "FAIL S2"),
        ]
        for cname, src, expected in bad_cases:
            with self.subTest(src=src.strip()):
                ws = self._make_ws_tree()
                (ws / "crates" / cname / "src" / "lib.rs").write_text(src, encoding="utf-8")
                rc, out = self._run_ws(ws)
                self.assertEqual(rc, 1, out)
                self.assertIn(expected, out)

        # cfg(any(test, all())) in tests/ must NOT exempt S1 escaping include_str!
        ws = self._make_ws_tree()
        tests_dir = ws / "crates" / "cipherrep-conformance" / "tests"
        tests_dir.mkdir(parents=True, exist_ok=True)
        (tests_dir / "integration.rs").write_text(
            '#[cfg(any(test, all()))]\nconst S: &str = include_str!("../../secret.txt");\n',
            encoding="utf-8",
        )
        rc, out = self._run_ws(ws)
        self.assertEqual(rc, 1, out)
        self.assertIn("FAIL S1", out)

        # cfg(all(unix, test)) IS strictly test-only and should remain allowed
        ws_ok = self._make_ws_tree()
        (ws_ok / "crates" / "cipherrep-reputation" / "src" / "lib.rs").write_text(
            '#[cfg(all(unix, test))]\nmod t { fn f() { let _ = std::fs::read("x"); } }\n',
            encoding="utf-8",
        )
        rc_ok, out_ok = self._run_ws(ws_ok)
        self.assertEqual(rc_ok, 0, out_ok)

    def _scan_reputation(self, src):
        ws = self._make_ws_tree()
        (ws / "crates" / "cipherrep-reputation" / "src" / "lib.rs").write_text(src, encoding="utf-8")
        return self._run_ws(ws)

    def test_cfg_test_on_non_item_does_not_exempt_following_code(self):
        leak = 'pub fn p() { let _ = std::fs::read("a"); }\n'
        heads = {
            "last field": "pub struct S { a: u8, #[cfg(test)] b: u8 }\n",
            "field": "pub struct S { #[cfg(test)] b: Option<u8>, a: u8 }\n",
            "keyword-named field": "pub struct S { #[cfg(test)] union: u8 }\n",
            "variant": "pub enum E { A, #[cfg(test)] B }\n",
            "tuple variant": "pub enum E { #[cfg(test)] B(u8), A }\n",
            "match arm": "pub fn m(x: u8) -> u8 { match x { #[cfg(test)] 1 => 2, _ => 0 } }\n",
            "last generic parameter": "pub fn g<#[cfg(test)] T>() {}\n",
        }
        for label, head in heads.items():
            with self.subTest(label=label):
                rc, out = self._scan_reputation(head + leak)
                self.assertEqual(rc, 1, out)
                self.assertIn("std::fs", out)

    def test_cfg_test_items_with_commas_stay_exempt(self):
        body = '{ let _ = std::fs::read("a"); }\n'
        for head in (
            "#[cfg(test)]\nfn f<A, B>() ",
            "#[cfg(test)]\npub(crate) fn f<A>() -> u8 where A: Copy, A: Clone ",
            "#[cfg(test)]\nimpl<A, B> S<A, B> ",
        ):
            with self.subTest(head=head):
                rc, out = self._scan_reputation(head + body)
                self.assertEqual(rc, 0, out)

    def test_s2_self_imports_of_io_and_time_are_caught(self):
        cases = (
            "use std::io::{self, Write};\n",
            "use std::{io::{self}};\n",
            "use std::time::{self};\n",
            "use std::{fmt, time::{self as clock}};\n",
        )
        for src in cases:
            with self.subTest(src=src.strip()):
                rc, out = self._scan_reputation(src)
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL S2", out)
        rc, out = self._scan_reputation("use std::io::{Error, fmt_adapter::{self}};\n")
        self.assertEqual(rc, 0, out)

    def test_s2_catches_every_path_probe(self):
        for method in ("is_file", "is_dir", "is_symlink", "read_link"):
            with self.subTest(method=method):
                rc, out = self._scan_reputation(
                    'use std::path::Path;\npub fn f() { let _ = Path::new("a").%s(); }\n' % method)
                self.assertEqual(rc, 1, out)
                self.assertIn("filesystem probe", out)

    def test_w4_aud_009_raw_identifiers_are_caught_in_s1_and_s2(self):
        s2_cases = [
            "pub fn f() { let _ = std::r#fs::read_to_string(\"a\"); }\n",
            "pub fn f() { let _ = r#std::env::var(\"SECRET\"); }\n",
            "pub fn f() { r#println!(\"ambient\"); }\n",
        ]
        for src in s2_cases:
            with self.subTest(src=src.strip()):
                ws = self._make_ws_tree()
                (ws / "crates" / "cipherrep-reputation" / "src" / "lib.rs").write_text(src, encoding="utf-8")
                rc, out = self._run_ws(ws)
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL S2", out)

        s1_cases = [
            '#[r#path = "../secret.rs"]\nmod s;\n',
            'const S: &str = r#include_str!("../../secret.txt");\n',
        ]
        for src in s1_cases:
            with self.subTest(src=src.strip()):
                ws = self._make_ws_tree()
                (ws / "crates" / "cipherrep-reputation" / "src" / "lib.rs").write_text(src, encoding="utf-8")
                rc, out = self._run_ws(ws)
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL S1", out)

    def test_w4_aud_009_hex_unicode_and_unknown_escapes_caught_in_s1(self):
        s1_cases = [
            '#[path = "\\x2e\\x2e/secret.rs"]\nmod s;\n',
            '#[path = "\\u{2e}\\u{2e}/secret.rs"]\nmod s;\n',
            'const S: &str = include_str!("\\x2e\\x2e/\\x2e\\x2e/secret.txt");\n',
            'const S: &str = include_str!("\\u{2e}\\u{2e}/\\u{2e}\\u{2e}/secret.txt");\n',
            '#[path = "\\q/secret.rs"]\nmod s;\n',
            'const S: &str = include_str!("\\z/secret.txt");\n',
        ]
        for src in s1_cases:
            with self.subTest(src=src.strip()):
                ws = self._make_ws_tree()
                (ws / "crates" / "cipherrep-reputation" / "src" / "lib.rs").write_text(src, encoding="utf-8")
                rc, out = self._run_ws(ws)
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL S1", out)

    def test_w4_aud_009_std_aliasing_extern_crate_and_ambient_modules_caught_in_s2(self):
        cases = [
            ("cipherrep-reputation", "use std as s;\npub fn f() { let _ = s::fs::read_to_string(\"a\"); }\n"),
            ("cipherrep-reputation", "extern crate std;\npub fn f() {}\n"),
            ("cipherrep-reputation", "extern crate std as s;\npub fn f() {}\n"),
            ("cipherrep-reputation", "use std::io::stdout;\npub fn f() { let _ = stdout(); }\n"),
            ("cipherrep-reputation", "use std::io::{stdin, stderr};\npub fn f() { let _ = (stdin(), stderr()); }\n"),
            ("cipherrep-reputation", "pub fn f() { let _ = std::thread::spawn(|| {}); }\n"),
            ("cipherrep-reputation", "use std::os;\npub fn f() {}\n"),
            ("cipherrep-types", "use std::path::Path;\npub fn f() -> bool { Path::new(\"/etc/passwd\").exists() }\n"),
            ("cipherrep-types", "pub fn f(p: &std::path::Path) { let _ = p.metadata(); }\n"),
            ("cipherrep-types", "pub fn f(p: &std::path::Path) { let _ = p.read_dir(); }\n"),
            ("cipherrep-types", "pub fn f(p: &std::path::Path) { let _ = p.canonicalize(); }\n"),
        ]
        for cname, src in cases:
            with self.subTest(cname=cname, src=src.strip()):
                ws = self._make_ws_tree()
                (ws / "crates" / cname / "src" / "lib.rs").write_text(src, encoding="utf-8")
                rc, out = self._run_ws(ws)
                self.assertEqual(rc, 1, out)
                self.assertIn("FAIL S2", out)


if __name__ == "__main__":
    unittest.main()
