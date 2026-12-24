#!/usr/bin/env python3
"""Tests for tools/check_workflows.py. Stdlib unittest only, no network, no third-party deps.

NONCRYPTOGRAPHIC CI lint tests. Synthetic workflow copies carry planted violations; the real
workflow files under .github/workflows are checked by test_real_workflows_pass.
Run: python3 -I tools/test_check_workflows.py
"""
import os
import subprocess
import sys
import tempfile
import unittest

TOOLS = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TOOLS)
sys.path.insert(0, TOOLS)

import check_workflows as cw  # noqa: E402

CHECKER = os.path.join(TOOLS, "check_workflows.py")

RUST_WF = """name: rust-ci

on:
  push:
    branches: [main, "dev/**"]
    paths:
      - "crates/**"
      - "Cargo.*"
      - "rust-toolchain.toml"
      - ".cargo/**"
      - "sdk/**"
      - "apps/**"
      - "branding/**"
      - "CDL-BRANDING.md"
      - "examples/**"
      - "experimental/**"
      - "tests/**"
      - "tools/**"
      - "spec/schemas/**"
      - "THIRD-PARTY-NOTICES.md"
      - ".github/workflows/rust-ci.yml"
  pull_request:
    paths:
      - "crates/**"
      - "Cargo.*"
      - "rust-toolchain.toml"
      - ".cargo/**"
      - "sdk/**"
      - "apps/**"
      - "branding/**"
      - "CDL-BRANDING.md"
      - "examples/**"
      - "experimental/**"
      - "tests/**"
      - "tools/**"
      - "spec/schemas/**"
      - "THIRD-PARTY-NOTICES.md"
      - ".github/workflows/rust-ci.yml"

permissions:
  contents: read

concurrency:
  group: "${{ github.workflow }}-${{ github.ref }}"
  cancel-in-progress: true

jobs:
  rust:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 1
      - name: Cache
        uses: actions/cache@v6
        with:
          path: |
            ~/.cargo/registry
          key: "cargo-${{ runner.os }}-${{ hashFiles('Cargo.lock') }}"
      - name: Test
        run: cargo test --workspace --locked --jobs 2
  cross-eval:
    needs: rust
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 1
      - name: Compare
        run: python3 tools/compare_evaluators.py --rust-bin x
"""

DOCS_WF = """name: docs-validation

on:
  push:
    branches: [main, "dev/**"]
  pull_request:

permissions:
  contents: read

concurrency:
  group: "${{ github.workflow }}-${{ github.ref }}"
  cancel-in-progress: true

jobs:
  validate:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 1
      - uses: actions/setup-python@v7
        with:
          python-version: "3.12"
      - name: Validate docs
        run: python3 tools/validate_docs.py
"""


def findings_for(text, name="rust-ci.yml"):
    return cw.check_workflow_text(name, text)


class ParserTests(unittest.TestCase):
    def test_block_and_flow_and_scalars(self):
        doc = cw.parse_subset("a: 1\nb: [x, \"y/**\"]\nc:\n  - p\n  - q: true\n    r: 'it''s'\n")
        self.assertEqual(doc["a"], 1)
        self.assertEqual(doc["b"], ["x", "y/**"])
        self.assertEqual(doc["c"], ["p", {"q": True, "r": "it's"}])

    def test_block_scalar_keeps_hash_and_colon(self):
        doc = cw.parse_subset("run: |\n  echo '# not a comment: x'\n  echo two\nnext: 2\n")
        self.assertEqual(doc["run"], "echo '# not a comment: x'\necho two\n")
        self.assertEqual(doc["next"], 2)

    def test_comment_stripping_respects_quotes(self):
        self.assertEqual(cw.strip_comment('k: "a # b" # real'), 'k: "a # b"')

    def test_duplicate_key_rejected(self):
        with self.assertRaises(cw.SubsetError):
            cw.parse_subset("a: 1\na: 2\n")

    def test_tab_indent_rejected(self):
        with self.assertRaises(cw.SubsetError):
            cw.parse_subset("a:\n\tb: 1\n")

    def test_unsupported_block_scalar_rejected(self):
        with self.assertRaises(cw.SubsetError):
            cw.parse_subset("run: >\n  folded\n")


class ChecksOnTemplates(unittest.TestCase):
    def test_clean_templates_have_no_findings(self):
        self.assertEqual(findings_for(RUST_WF), [])
        self.assertEqual(findings_for(DOCS_WF, "docs-validation.yml"), [])

    def assert_violation(self, text, old, new, needle, name="rust-ci.yml", count=-1):
        self.assertIn(old, text, "planted pattern missing from template")
        bad = text.replace(old, new, count)
        found = findings_for(bad, name)
        self.assertTrue(found, "planted violation not detected")
        self.assertTrue(any(needle in f for f in found), "no finding mentions %r: %r" % (needle, found))

    def test_third_party_action_rejected(self):
        self.assert_violation(RUST_WF, "actions/cache@v6", "someone/cache@v4", "allowlist")

    def test_unpinned_or_local_action_rejected(self):
        self.assert_violation(RUST_WF, "actions/checkout@v7", "./local-action", "allowlist", count=1)

    def test_missing_permissions_rejected(self):
        self.assert_violation(RUST_WF, "permissions:\n  contents: read\n\n", "", "permissions")

    def test_write_permission_rejected(self):
        self.assert_violation(RUST_WF, "contents: read", "contents: write", "permissions")

    def test_dangling_needs_rejected(self):
        self.assert_violation(RUST_WF, "needs: rust", "needs: ghost", "unknown job")

    def test_needs_cycle_rejected(self):
        self.assert_violation(RUST_WF, "  rust:\n    runs-on", "  rust:\n    needs: cross-eval\n    runs-on", "cycle")

    def test_secrets_usage_rejected(self):
        self.assert_violation(RUST_WF, "run: python3 tools/compare_evaluators.py --rust-bin x",
                              "run: echo ${{ secrets.TOKEN }}", "secrets")

    def test_missing_concurrency_rejected(self):
        self.assert_violation(RUST_WF, "concurrency:\n  group: \"${{ github.workflow }}-${{ github.ref }}\"\n"
                              "  cancel-in-progress: true\n\n", "", "concurrency")

    def test_cancel_in_progress_false_rejected(self):
        self.assert_violation(RUST_WF, "cancel-in-progress: true", "cancel-in-progress: false", "cancel-in-progress")

    def test_missing_fetch_depth_rejected(self):
        self.assert_violation(RUST_WF, "          fetch-depth: 1\n      - name: Cache",
                              "      - name: Cache", "fetch-depth", count=1)

    def test_missing_required_path_rejected(self):
        self.assert_violation(RUST_WF, "      - \"tests/**\"\n", "", "tests/**")

    def test_sdk_app_and_consumer_paths_required_for_each_trigger(self):
        for path in ("sdk/**", "apps/**", "examples/**", "experimental/**"):
            line = f'      - "{path}"\n'
            for trigger, offset in (("push", RUST_WF.index(line)), ("pull_request", RUST_WF.rindex(line))):
                with self.subTest(path=path, trigger=trigger):
                    findings = findings_for(RUST_WF[:offset] + RUST_WF[offset + len(line):])
                    self.assertEqual(findings, [f"rust-ci.yml: {trigger} paths missing required {path!r}"])

    def test_rust_path_exclusion_rejected(self):
        self.assert_violation(RUST_WF, '      - "sdk/**"\n',
                              '      - "sdk/**"\n      - "!sdk/wasm-ts/**"\n', "must not exclude", count=1)

    def test_pull_request_target_rejected(self):
        self.assert_violation(RUST_WF, "  pull_request:\n    paths:", "  pull_request_target:\n    paths:", "trigger")

    def test_release_trigger_rejected(self):
        self.assert_violation(RUST_WF, "  pull_request:\n    paths:", "  release:\n  pull_request:\n    paths:", "trigger")

    def test_uses_and_run_together_rejected(self):
        self.assert_violation(RUST_WF, "      - uses: actions/checkout@v7\n",
                              "      - uses: actions/checkout@v7\n        run: echo hi\n",
                              "exactly one", count=1)

    def test_duplicate_key_in_workflow_rejected(self):
        self.assert_violation(RUST_WF, "    timeout-minutes: 30\n", "    timeout-minutes: 30\n    timeout-minutes: 31\n",
                              "duplicate")

    def test_missing_timeout_rejected(self):
        self.assert_violation(RUST_WF, "    timeout-minutes: 30\n", "", "timeout-minutes")

    def test_publish_command_rejected(self):
        self.assert_violation(RUST_WF, "run: python3 tools/compare_evaluators.py --rust-bin x",
                              "run: cargo publish", "publish")

    def test_branches_changed_rejected(self):
        self.assert_violation(RUST_WF, "branches: [main, \"dev/**\"]", "branches: [main]", "branches", count=1)

    def test_docs_validation_must_not_have_paths(self):
        self.assert_violation(DOCS_WF, "  pull_request:\n", "  pull_request:\n    paths:\n      - \"tools/**\"\n",
                              "always", name="docs-validation.yml")

    def test_tab_indent_is_parse_finding(self):
        self.assert_violation(RUST_WF, "permissions:\n  contents", "permissions:\n\tcontents", "tab")

    def test_dir_requires_both_workflows(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "rust-ci.yml"), "w", encoding="utf-8") as f:
                f.write(RUST_WF)
            found = cw.check_dir(d)
            self.assertTrue(any("docs-validation.yml" in f and "missing" in f for f in found), found)


class SafetyRuleTests(unittest.TestCase):
    CACHE_PATH = "            ~/.cargo/registry\n"
    TEST_STEP = "      - name: Test\n"

    def assert_finding(self, text, needle):
        found = findings_for(text)
        self.assertTrue(any(needle in f for f in found), "no finding mentions %r: %r" % (needle, found))

    def plant(self, old, new):
        self.assertIn(old, RUST_WF)
        return RUST_WF.replace(old, new, 1)

    def test_cache_of_build_tree_rejected(self):
        for entry in ("target", "target/", "crates/x/target/release", "**/target", ".", "./", "~", "~/**",
                      "${{ github.workspace }}", "$GITHUB_WORKSPACE"):
            with self.subTest(entry=entry):
                self.assert_finding(self.plant(self.CACHE_PATH, "            %s\n" % entry), "build tree")

    def test_continue_on_error_rejected(self):
        self.assert_finding(self.plant(self.TEST_STEP, self.TEST_STEP + "        continue-on-error: true\n"),
                            "continue-on-error")
        self.assert_finding(self.plant("  rust:\n", "  rust:\n    continue-on-error: true\n"), "continue-on-error")

    def test_conditions_rejected_except_cache_hit(self):
        self.assert_finding(self.plant("  rust:\n", "  rust:\n    if: false\n"), "job-level if")
        for cond in ("false", "steps.a.outputs.cache-hit != 'true' && false", "steps.a.outputs.cache-hit == 'true'"):
            with self.subTest(cond=cond):
                text = self.plant(self.TEST_STEP, self.TEST_STEP + "        if: %s\n" % cond)
                self.assert_finding(text, "cache-hit check")
        step = ("      - if: steps.a.outputs.cache-hit != 'true'\n"
                "        run: cargo install some-tool --locked\n  cross-eval:\n")
        self.assertEqual(findings_for(self.plant("  cross-eval:\n", step)), [])

    def test_cache_hit_condition_only_skips_a_cargo_install(self):
        cond = "        if: steps.a.outputs.cache-hit != 'true'\n"
        self.assert_finding(self.plant(self.TEST_STEP, self.TEST_STEP + cond), "single cargo install")
        head = "      - if: steps.a.outputs.cache-hit != 'true'\n"
        for body in ("        run: cargo install x && cargo test\n",
                     "        run: cargo install x; cargo test\n",
                     "        run: |\n          cargo install x\n          cargo test\n",
                     "        uses: actions/setup-node@v7\n"):
            with self.subTest(body=body):
                self.assert_finding(self.plant("  cross-eval:\n", head + body + "  cross-eval:\n"),
                                    "single cargo install")

    def test_build_tree_artifact_rejected(self):
        upload = ("      - uses: actions/upload-artifact@v7\n        with:\n          path: %s\n"
                  "  cross-eval:\n")
        for path, clean in (("target/release/cipherrep-conformance", True), ("target/release", False),
                            ("target", False), (".", False)):
            with self.subTest(path=path):
                found = findings_for(self.plant("  cross-eval:\n", upload % path))
                self.assertEqual(found == [], clean, found)

    def test_bindgen_version_mismatch_rejected(self):
        version = cw.bindgen_version()
        self.assertIsNotNone(version)
        step = ('      - uses: actions/cache@v6\n        with:\n          path: ~/.wasm-bindgen\n'
                '          key: "wasm-bindgen-cli-%s"\n'
                '      - run: cargo install wasm-bindgen-cli --version %s --locked\n  cross-eval:\n')
        self.assertEqual(findings_for(self.plant("  cross-eval:\n", step % (version, version))), [])
        self.assert_finding(self.plant("  cross-eval:\n", step % ("0.0.1", version)), "cache key")
        self.assert_finding(self.plant("  cross-eval:\n", step % (version, "0.0.1")), "install must use")


class RepoCheckTests(unittest.TestCase):
    def make_root(self, root, pin="0.2.0"):
        files = {
            "tools/build_wasm.py": 'BINDGEN_VERSION = "0.2.0"\n',
            "tools/test_example.py": "",
            "apps/demo/tests/demo.test.mjs": "",
            "sdk/evm/test_interface.py": "",
            "crates/cipherrep-wasm/Cargo.toml": 'wasm-bindgen = "=%s"\n' % pin,
        }
        for rel, text in files.items():
            path = os.path.join(root, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)

    def test_unreferenced_test_files_and_pin_drift(self):
        step = ("      - run: |\n          python3 tools/test_example.py\n"
                "          python3 sdk/evm/test_interface.py\n"
                "          node --test apps/demo/tests/demo.test.mjs\n"
                "          cargo install wasm-bindgen-cli --version 0.2.0\n")
        with tempfile.TemporaryDirectory() as root:
            self.make_root(root)
            self.assertEqual(cw.check_repo(root, [DOCS_WF + step]), [])
            found = cw.check_repo(root, [DOCS_WF + step.replace("python3 tools", "# tools")])
            self.assertEqual(found, ["tools/test_example.py: test file is not run by any workflow step"])
            found = cw.check_repo(root, [DOCS_WF + step.replace("python3 sdk/evm", "# sdk/evm")])
            self.assertEqual(found, ["sdk/evm/test_interface.py: test file is not run by any workflow step"])
            self.make_root(root, pin="0.3.0")
            found = cw.check_repo(root, [DOCS_WF + step])
            self.assertTrue(any("does not match" in f for f in found), found)


class RealAndCliTests(unittest.TestCase):
    def test_real_workflows_pass(self):
        self.assertEqual(cw.check_dir(os.path.join(ROOT, ".github", "workflows")), [])

    def test_real_rust_ci_includes_native_sdks(self):
        wf_path = os.path.join(ROOT, ".github", "workflows", "rust-ci.yml")
        with open(wf_path, encoding="utf-8") as f:
            doc = cw.parse_subset(f.read())
        self.assertIn("experimental/**", doc["on"]["push"]["paths"])
        self.assertIn("experimental/**", doc["on"]["pull_request"]["paths"])
        self.assertIn("native-sdks", doc["jobs"])
        rust_runs = "\n".join(st.get("run", "") for st in doc["jobs"]["rust"]["steps"])
        self.assertIn("tools/test_module_boundaries.py", rust_runs)
        self.assertIn("tools/check_isolated_modules.py", rust_runs)
        self.assertIn("tools/test_check_isolated_modules.py", rust_runs)
        self.assertIn("tools/test_fuzz_differential.py", rust_runs)
        self.assertIn("tools/test_check_licenses.py", rust_runs)
        self.assertIn("tools/check_experimental.py", rust_runs)
        self.assertIn("cargo doc --workspace --no-deps --locked", rust_runs)
        cross_runs = "\n".join(st.get("run", "") for st in doc["jobs"]["cross-eval"]["steps"])
        self.assertIn("tools/fuzz_differential.py --cases 300", cross_runs)
        native_runs = "\n".join(st.get("run", "") for st in doc["jobs"]["native-sdks"]["steps"])
        self.assertIn("python3 -I -m unittest discover -s sdk/python/cipherrep -v", native_runs)
        self.assertIn("GOEXPERIMENT=cgocheck2", native_runs)
        self.assertIn("go test -race -count=1 -v ./...", native_runs)
        self.assertIn("-fsanitize=address,undefined", native_runs)

    def test_real_experimental_ci_covers_both_isolated_workspaces(self):
        wf_path = os.path.join(ROOT, ".github", "workflows", "experimental-ci.yml")
        with open(wf_path, encoding="utf-8") as f:
            doc = cw.parse_subset(f.read())
        for event in ("push", "pull_request"):
            self.assertIn("experimental/**", doc["on"][event]["paths"])
        comms = "\n".join(st.get("run", "") for st in doc["jobs"]["experimental-comms"]["steps"])
        self.assertIn("cargo test --locked --jobs 2", comms)
        self.assertIn("cargo test --all-features --locked --jobs 2", comms)
        dcbor = "\n".join(st.get("run", "") for st in doc["jobs"]["experimental-dcbor"]["steps"])
        self.assertIn("cargo test --locked --jobs 2", dcbor)
        self.assertIn("GOPROXY=off go test -race -count=1 ./...", dcbor)
        self.assertIn("node --test js/test/dcbor.test.mjs", dcbor)
        self.assertIn("python3 -I harness/compare_dcbor.py", dcbor)
        self.assertIn("python3 -I harness/fuzz_dcbor.py --cases 20000 --seed 1", dcbor)
        self.assertIn("python3 -I compare_oracle.py", dcbor)

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as good, tempfile.TemporaryDirectory() as bad:
            for d, rust in ((good, RUST_WF), (bad, RUST_WF.replace("actions/cache@v6", "x/cache@v4"))):
                with open(os.path.join(d, "rust-ci.yml"), "w", encoding="utf-8") as f:
                    f.write(rust)
                with open(os.path.join(d, "docs-validation.yml"), "w", encoding="utf-8") as f:
                    f.write(DOCS_WF)
            ok = subprocess.run([sys.executable, "-I", CHECKER, "--dir", good], capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            nok = subprocess.run([sys.executable, "-I", CHECKER, "--dir", bad], capture_output=True, text=True)
            self.assertEqual(nok.returncode, 1, nok.stdout + nok.stderr)
            self.assertIn("allowlist", nok.stdout)


if __name__ == "__main__":
    unittest.main()
