#!/usr/bin/env python3
"""Unit and planted-failure mutation tests for tools/check_external_consumers.py.

Run: python3 -I tools/test_check_external_consumers.py
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

import check_external_consumers as cec  # noqa: E402


class StaticAndArtifactTests(unittest.TestCase):
    def test_build_uses_reported_artifact_not_an_old_default_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            name = cec.default_ffi_lib_name()
            old = root / "target" / "debug" / name
            fresh = root / "configured-target" / "debug" / name
            for lib in (old, fresh):
                lib.parent.mkdir(parents=True)
                lib.touch()
            manifest = root / "crates/cipherrep-ffi/Cargo.toml"
            message = {"reason": "compiler-artifact", "manifest_path": str(manifest),
                       "target": {"name": "cipherrep_ffi", "crate_types": ["cdylib", "rlib"]},
                       "filenames": [str(fresh)]}
            result = subprocess.CompletedProcess([], 0, json.dumps(message) + "\n", "")
            with mock.patch.object(cec.subprocess, "run", return_value=result) as build:
                self.assertEqual(cec.resolve_ffi_lib(root, None, False), fresh.resolve())
                self.assertIn("--message-format=json-render-diagnostics", build.call_args.args[0])
            # Explicit skip-build and --ffi-lib are still intentional prebuilt modes.
            self.assertEqual(cec.resolve_ffi_lib(root, str(old), True), old.resolve())
            with mock.patch.object(cec.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")):
                with self.assertRaises(cec.SetupError):
                    cec.resolve_ffi_lib(root, None, False)

    def test_python_public_imports_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            example = Path(tmp)
            path = example / "consumer.py"
            path.write_text("from cipherrep import init\n", encoding="utf-8")
            cec.check_python_static(example)
            path.write_text("from cipherrep import _ffi\n", encoding="utf-8")
            with self.assertRaises(cec.ConsumerFailure):
                cec.check_python_static(example)

    def test_compact_js_imports_and_reexports_check_specifiers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            example = Path(tmp)
            path = example / "consumer.mjs"
            (example / cec.JS_INSTALLED_SCRIPT).write_text('import "@cipherrep/sdk-v0";', encoding="utf-8")
            good = 'import{x}from"' + cec.JS_SDK_IMPORT + '";'
            path.write_text(good, encoding="utf-8")
            cec.check_js_static(example)
            for statement in (
                'import{x}from"../../sdk/wasm-ts/src/transport.mjs";',
                'export * from "../../sdk/wasm-ts/src/transport.mjs";',
            ):
                path.write_text(good + "\n" + statement, encoding="utf-8")
                with self.assertRaises(cec.ConsumerFailure):
                    cec.check_js_static(example)


    def test_python_module_alias_private_member_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            example = Path(tmp)
            path = example / "consumer.py"
            path.write_text("import cipherrep as cr\ncr.init\n", encoding="utf-8")
            cec.check_python_static(example)
            for code in ("import cipherrep as cr\ncr._ffi\n", "import cipherrep\ncipherrep._ffi\n"):
                path.write_text(code, encoding="utf-8")
                with self.assertRaises(cec.ConsumerFailure):
                    cec.check_python_static(example)

    def test_js_literal_import_forms_are_checked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            example = Path(tmp)
            path = example / "consumer.mjs"
            (example / cec.JS_INSTALLED_SCRIPT).write_text('import "@cipherrep/sdk-v0";', encoding="utf-8")
            good = 'import "' + cec.JS_SDK_IMPORT + '";'
            path.write_text(good, encoding="utf-8")
            cec.check_js_static(example)
            forbidden = "../../sdk/wasm-ts/src/transport.mjs"
            for statement in (
                'import(`' + forbidden + '`);',
                'import/**/"' + forbidden + '";',
                'import {"a-b" as c} from "' + forbidden + '";',
            ):
                with self.subTest(statement=statement):
                    path.write_text(good + "\n" + statement, encoding="utf-8")
                    with self.assertRaises(cec.ConsumerFailure):
                        cec.check_js_static(example)
            path.write_text('import/**/"' + cec.JS_SDK_IMPORT + '";', encoding="utf-8")
            cec.check_js_static(example)

    def test_c_public_headers_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            example = Path(tmp)
            main_c = example / "main.c"
            good = "#include <cipherrep.h>\n#include <stdio.h>\nint main(void) { return 0; }\n"
            main_c.write_text(good, encoding="utf-8")
            cec.check_c_static(example)

            for bad in (
                '#include "../../sdk/c/cipherrep.h"\nint main(void) { return 0; }\n',
                '#include "cipherrep.h"\nint main(void) { return 0; }\n',
                '#include <../cipherrep.h>\nint main(void) { return 0; }\n',
                '#include <cipherrep.h>\n#include <unistd.h>\nint main(void) { return 0; }\n',
                '#include <cipherrep.h>\n#include SOME_MACRO\nint main(void) { return 0; }\n',
                '#include <stdio.h>\nint main(void) { return 0; }\n',
                '#include <cipherrep.h>\n/* cipherrep_verifier */\nint main(void) { return 0; }\n',
            ):
                with self.subTest(bad=bad):
                    main_c.write_text(bad, encoding="utf-8")
                    with self.assertRaises(cec.ConsumerFailure):
                        cec.check_c_static(example)

    def test_python_and_go_consumers_use_typed_apis(self) -> None:
        py_text = (ROOT / "examples/python-consumer/consumer.py").read_text(encoding="utf-8")
        self.assertNotIn("conformance_run", py_text)
        for api in ("evaluate_pipeline", "evaluate_retention", "evaluate_diversity", "lifecycle_replay"):
            self.assertIn(api, py_text)

        go_text = (ROOT / "examples/go-consumer/main.go").read_text(encoding="utf-8")
        self.assertNotIn("ConformanceRun", go_text)
        for api in ("EvaluatePipeline", "EvaluateRetention", "EvaluateDiversity", "LifecycleReplay"):
            self.assertIn(api, go_text)


class CheckExternalConsumersTests(unittest.TestCase):
    ffi_lib: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.ffi_lib = cec.resolve_ffi_lib(ROOT, None, skip_build=False)

    def _make_temp_repo(self, *, with_crates: bool = False) -> Path:
        tmp = Path(tempfile.mkdtemp(prefix="tcec-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        repo = tmp / "repo"
        repo.mkdir()
        shutil.copytree(
            ROOT / "examples",
            repo / "examples",
            ignore=shutil.ignore_patterns("target", "Cargo.lock", "__pycache__", "node_modules"),
        )
        shutil.copytree(
            ROOT / "sdk",
            repo / "sdk",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        shutil.copy2(ROOT / "THIRD-PARTY-NOTICES.md", repo)
        if with_crates:
            (repo / "crates").symlink_to(ROOT / "crates", target_is_directory=True)
            (repo / "Cargo.toml").symlink_to(ROOT / "Cargo.toml")
            (repo / "Cargo.lock").symlink_to(ROOT / "Cargo.lock")
        return repo

    def _mutate(self, repo: Path, rel: str, old: str, new: str) -> None:
        p = repo / rel
        text = p.read_text(encoding="utf-8")
        self.assertIn(old, text, f"mutation anchor {old!r} not found in {rel}")
        p.write_text(text.replace(old, new, 1), encoding="utf-8")

    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", str(TOOLS / "check_external_consumers.py"), *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_baseline_all_five_consumers_pass_in_clean_temp_dirs(self) -> None:
        proc = self._run_cli("--skip-build", "--ffi-lib", str(self.ffi_lib))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        for name in ("rust", "python", "go", "js", "c"):
            self.assertIn(f"PASS [{name}]", proc.stdout)
        self.assertIn("PASS [js] mode=MOCK backend=rust-wasm", proc.stdout)
        self.assertIn("diversity=CONTINUE", proc.stdout)
        self.assertIn("5/5 external consumer(s)", proc.stdout)

    def test_missing_and_corrupt_wasm_fail_closed(self) -> None:
        repo = self._make_temp_repo()
        wasm = repo / "sdk/wasm-ts/pkg/cipherrep_wasm_bg.wasm"
        wasm.unlink()

        missing = self._run_cli("--root", str(repo), "--consumers", "js")
        self.assertEqual(missing.returncode, 2, missing.stdout + missing.stderr)
        self.assertIn("missing sdk/wasm-ts/pkg/cipherrep_wasm_bg.wasm", missing.stderr)

        wasm.write_bytes(b"invalid wasm")
        corrupt = self._run_cli("--root", str(repo), "--consumers", "js")
        self.assertEqual(corrupt.returncode, 1, corrupt.stdout + corrupt.stderr)
        self.assertIn("CAPABILITY_UNAVAILABLE", corrupt.stderr)
        self.assertEqual(corrupt.stdout, "")

    def test_package_without_wasm_export_fails_installed_consumer(self) -> None:
        repo = self._make_temp_repo()
        self._mutate(
            repo,
            "sdk/wasm-ts/package.json",
            '"./wasm": "./pkg/cipherrep_wasm_bg.wasm",',
            "",
        )
        proc = self._run_cli("--root", str(repo), "--consumers", "js", "--skip-build")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("ERR_PACKAGE_PATH_NOT_EXPORTED", proc.stderr)

    def test_package_shipping_tests_is_rejected(self) -> None:
        repo = self._make_temp_repo()
        self._mutate(repo, "sdk/wasm-ts/package.json", '"src/",', '"src/", "test/",')
        proc = self._run_cli("--root", str(repo), "--consumers", "js", "--skip-build")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("unexpected files ['test/parity.test.mjs', 'test/sdk.test.mjs']", proc.stderr)

    def test_pack_without_build_output_fails(self) -> None:
        repo = self._make_temp_repo()
        (repo / "sdk/wasm-ts/pkg/cipherrep_wasm.d.ts").unlink()
        proc = self._run_cli("--root", str(repo), "--consumers", "js", "--skip-build")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("run npm run build", proc.stderr)

    def test_planted_missing_mock_mode_fails_cli(self) -> None:
        repo = self._make_temp_repo()
        self._mutate(
            repo,
            "examples/js-consumer/consumer.mjs",
            'mode: "MOCK",',
            'mode: "LIVE",',
        )
        proc = self._run_cli(
            "--root",
            str(repo),
            "--skip-build",
            "--ffi-lib",
            str(self.ffi_lib),
            "--consumers",
            "js",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("mode", proc.stderr)

    def test_planted_valid_overclaim_fails_cli(self) -> None:
        repo = self._make_temp_repo()
        self._mutate(
            repo,
            "examples/js-consumer/consumer.mjs",
            "pipeline_status: pipeRes.status,",
            'pipeline_status: "VALID",',
        )
        proc = self._run_cli(
            "--root",
            str(repo),
            "--skip-build",
            "--ffi-lib",
            str(self.ffi_lib),
            "--consumers",
            "js",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("overclaim", proc.stderr)

    def test_planted_authorizes_claim_true_overclaim_fails_cli(self) -> None:
        repo = self._make_temp_repo()
        self._mutate(
            repo,
            "examples/python-consumer/consumer.py",
            '"authorizes_claim": False,',
            '"authorizes_claim": True,',
        )
        proc = self._run_cli(
            "--root",
            str(repo),
            "--skip-build",
            "--ffi-lib",
            str(self.ffi_lib),
            "--consumers",
            "python",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("overclaim", proc.stderr)

    def test_planted_d3_d4_unblocked_fails(self) -> None:
        repo = self._make_temp_repo()
        self._mutate(
            repo,
            "examples/python-consumer/consumer.py",
            '"d3_d4_blocked": True,',
            '"d3_d4_blocked": False,',
        )
        proc = self._run_cli(
            "--root",
            str(repo),
            "--skip-build",
            "--ffi-lib",
            str(self.ffi_lib),
            "--consumers",
            "python",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("d3_d4_blocked", proc.stderr)

    def test_planted_evidence_not_preserved_fails(self) -> None:
        repo = self._make_temp_repo()
        self._mutate(
            repo,
            "examples/go-consumer/main.go",
            "EvidencePreserved:             evidencePreserved,",
            "EvidencePreserved:             false,",
        )
        proc = self._run_cli(
            "--root",
            str(repo),
            "--skip-build",
            "--ffi-lib",
            str(self.ffi_lib),
            "--consumers",
            "go",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("evidence_preserved", proc.stderr)

    def test_go_module_without_its_header_fails_vendor_build(self) -> None:
        repo = self._make_temp_repo()
        (repo / "sdk/go/cipherrep/cipherrep.h").unlink()
        proc = self._run_cli(
            "--root",
            str(repo),
            "--skip-build",
            "--ffi-lib",
            str(self.ffi_lib),
            "--consumers",
            "go",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("cipherrep.h", proc.stderr)

    def test_go_pkgconfig_build_uses_the_installed_pc_file(self) -> None:
        repo = self._make_temp_repo()
        link = repo / "sdk/go/cipherrep/link_pkgconfig.go"
        self._mutate(repo, str(link.relative_to(repo)), "pkg-config: cipherrep", "pkg-config: cipherrep-absent")
        proc = self._run_cli(
            "--root",
            str(repo),
            "--skip-build",
            "--ffi-lib",
            str(self.ffi_lib),
            "--consumers",
            "go",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("go pkg-config build", proc.stderr)

    def test_go_consumer_needs_only_the_shared_library(self) -> None:
        lib_dir = self._make_temp_repo().parent / "shared-only"
        lib_dir.mkdir()
        lib = lib_dir / self.ffi_lib.name
        args = ("--skip-build", "--ffi-lib", str(lib), "--consumers", "go")

        missing = self._run_cli(*args)
        self.assertEqual(missing.returncode, 2, missing.stdout + missing.stderr)

        shutil.copy2(self.ffi_lib, lib)
        proc = self._run_cli(*args)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS [go]", proc.stdout)

    def test_python_package_without_its_marker_fails(self) -> None:
        repo = self._make_temp_repo()
        (repo / "sdk/python/cipherrep/py.typed").unlink()
        proc = self._run_cli(
            "--root",
            str(repo),
            "--skip-build",
            "--ffi-lib",
            str(self.ffi_lib),
            "--consumers",
            "python",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("python wheel build", proc.stderr)

    def test_python_wheel_shipping_tests_is_rejected(self) -> None:
        tmp = self._make_temp_repo().parent
        wheel = tmp / "cipherrep-0.1.0-py3-none-any.whl"
        with zipfile.ZipFile(wheel, "w") as archive:
            for name in ("__init__.py", "py.typed", "_native/lib.so", "test_sdk.py"):
                archive.writestr(f"cipherrep/{name}", "")
        with self.assertRaises(cec.ConsumerFailure) as ctx:
            cec.check_python_wheel(wheel, "lib.so")
        self.assertIn("test_sdk.py", str(ctx.exception))

    def test_planted_rust_deep_import_fails_static_guard(self) -> None:
        repo = self._make_temp_repo(with_crates=True)
        self._mutate(
            repo,
            "examples/rust-consumer/Cargo.toml",
            'cipherrep-sdk = { path = "../../crates/cipherrep-sdk" }',
            'cipherrep-sdk = { path = "../../crates/cipherrep-sdk" }\ncipherrep-verifier = { path = "../../crates/cipherrep-verifier" }',
        )
        proc = self._run_cli(
            "--root",
            str(repo),
            "--skip-build",
            "--consumers",
            "rust",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("cipherrep-sdk", proc.stderr)

    def test_rust_missing_workspace_section_rejected(self) -> None:
        repo = self._make_temp_repo(with_crates=True)
        self._mutate(repo, "examples/rust-consumer/Cargo.toml", "[workspace]\n", "")
        with self.assertRaises(cec.ConsumerFailure) as ctx:
            cec.check_rust_static(repo / "examples" / "rust-consumer")
        self.assertIn("[workspace]", str(ctx.exception))

    def test_planted_python_deep_import_fails_static_guard(self) -> None:
        repo = self._make_temp_repo()
        self._mutate(
            repo,
            "examples/python-consumer/consumer.py",
            "import cipherrep as cr",
            "import cipherrep as cr\nimport cipherrep._ffi",
        )
        proc = self._run_cli(
            "--root",
            str(repo),
            "--skip-build",
            "--ffi-lib",
            str(self.ffi_lib),
            "--consumers",
            "python",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("deep import", proc.stderr)

    def test_planted_js_deep_import_fails_static_guard(self) -> None:
        repo = self._make_temp_repo()
        self._mutate(
            repo,
            "examples/js-consumer/consumer.mjs",
            'from "../../sdk/wasm-ts/src/index.mjs";',
            'from "../../crates/cipherrep-verifier/src/lib.rs";',
        )
        proc = self._run_cli(
            "--root",
            str(repo),
            "--skip-build",
            "--ffi-lib",
            str(self.ffi_lib),
            "--consumers",
            "js",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("forbidden", proc.stderr)

    def test_planted_runtime_crash_and_invalid_json_fail_closed(self) -> None:
        repo = self._make_temp_repo()
        self._mutate(
            repo,
            "examples/js-consumer/consumer.mjs",
            "console.log(JSON.stringify(summary));",
            'console.log("not-json");',
        )
        bad_json = self._run_cli(
            "--root",
            str(repo),
            "--skip-build",
            "--ffi-lib",
            str(self.ffi_lib),
            "--consumers",
            "js",
        )
        self.assertEqual(bad_json.returncode, 1)
        self.assertIn("valid JSON", bad_json.stderr)

        self._mutate(
            repo,
            "examples/js-consumer/consumer.mjs",
            'console.log("not-json");',
            'throw new Error("planted crash");',
        )
        crash = self._run_cli(
            "--root",
            str(repo),
            "--skip-build",
            "--ffi-lib",
            str(self.ffi_lib),
            "--consumers",
            "js",
        )
        self.assertEqual(crash.returncode, 1)

    def test_invalid_cli_args_and_missing_ffi_lib_return_setup_error(self) -> None:
        bad_consumer = self._run_cli("--consumers", "ruby")
        self.assertEqual(bad_consumer.returncode, 2)

        missing_lib = self._run_cli(
            "--skip-build",
            "--ffi-lib",
            "/nonexistent/libcipherrep_ffi.so",
            "--consumers",
            "python",
        )
        self.assertEqual(missing_lib.returncode, 2)

    def test_planted_diversity_valid_overclaim_fails_cli(self) -> None:
        repo = self._make_temp_repo()
        self._mutate(
            repo,
            "examples/js-consumer/consumer.mjs",
            "diversity_gate: divPass.status,",
            'diversity_gate: "VALID",',
        )
        proc = self._run_cli(
            "--root",
            str(repo),
            "--skip-build",
            "--ffi-lib",
            str(self.ffi_lib),
            "--consumers",
            "js",
        )
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("overclaim", proc.stderr)

    def test_planted_c_consumer_static_and_overclaim_failures(self) -> None:
        repo = self._make_temp_repo()
        self._mutate(
            repo,
            "examples/c-consumer/main.c",
            "\n#include <cipherrep.h>\n",
            '\n#include "../../sdk/c/cipherrep.h"\n',
        )
        static_fail = self._run_cli(
            "--root",
            str(repo),
            "--skip-build",
            "--ffi-lib",
            str(self.ffi_lib),
            "--consumers",
            "c",
        )
        self.assertEqual(static_fail.returncode, 1, static_fail.stdout + static_fail.stderr)
        self.assertIn("forbidden include", static_fail.stderr)

        repo2 = self._make_temp_repo()
        self._mutate(
            repo2,
            "examples/c-consumer/main.c",
            '\\"authorizes_claim\\":false,',
            '\\"authorizes_claim\\":true,',
        )
        overclaim = self._run_cli(
            "--root",
            str(repo2),
            "--skip-build",
            "--ffi-lib",
            str(self.ffi_lib),
            "--consumers",
            "c",
        )
        self.assertEqual(overclaim.returncode, 1, overclaim.stdout + overclaim.stderr)
        self.assertIn("overclaim", overclaim.stderr)


if __name__ == "__main__":
    unittest.main()
