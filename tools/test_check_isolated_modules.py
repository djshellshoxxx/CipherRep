#!/usr/bin/env python3
"""Unit and planted-failure mutation tests for tools/check_isolated_modules.py.

Run: python3 -I tools/test_check_isolated_modules.py
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parent
ROOT = TOOLS.parent
sys.path.insert(0, str(TOOLS))

import check_isolated_modules as cim  # noqa: E402


class CheckIsolatedModulesTests(unittest.TestCase):
    def _make_temp_repo(self, *, include_optional: bool = False) -> Path:
        tmp = Path(tempfile.mkdtemp(prefix="tcim-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        repo = tmp / "repo"
        repo.mkdir()
        shutil.copy2(ROOT / "Cargo.toml", repo / "Cargo.toml")
        shutil.copy2(ROOT / "Cargo.lock", repo / "Cargo.lock")
        (repo / "crates").mkdir()
        allowed = set(cim.TARGET_CLOSURES["cipherrep-sdk"])
        for cname in allowed:
            shutil.copytree(
                ROOT / "crates" / cname,
                repo / "crates" / cname,
                ignore=shutil.ignore_patterns("target"),
            )
        if include_optional:
            for cname in cim.FORBIDDEN_OPTIONAL_CRATES:
                src = ROOT / "crates" / cname
                if src.is_dir():
                    shutil.copytree(
                        src,
                        repo / "crates" / cname,
                        ignore=shutil.ignore_patterns("target"),
                    )
        return repo

    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", str(TOOLS / "check_isolated_modules.py"), *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )

    def test_baseline_all_five_targets_pass_in_isolated_temp_dirs(self) -> None:
        proc = self._run_cli()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        for target in cim.TARGET_CLOSURES:
            self.assertIn(f"PASS [{target}]", proc.stdout)
        self.assertIn("5/5 isolated module closure(s)", proc.stdout)

    def test_planted_forbidden_optional_crate_dep_fails_closed(self) -> None:
        repo = self._make_temp_repo(include_optional=True)
        toml_p = repo / "crates" / "cipherrep-reputation" / "Cargo.toml"
        toml_p.write_text(
            toml_p.read_text(encoding="utf-8")
            + '\n[dependencies.cipherrep-ffi]\npath = "../cipherrep-ffi"\n',
            encoding="utf-8",
        )
        proc = self._run_cli("--root", str(repo), "--targets", "cipherrep-reputation")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("forbidden optional crate", proc.stderr)

    def test_planted_undeclared_workspace_dep_fails_closed(self) -> None:
        repo = self._make_temp_repo()
        toml_p = repo / "crates" / "cipherrep-reputation" / "Cargo.toml"
        toml_p.write_text(
            toml_p.read_text(encoding="utf-8").replace(
                'cipherrep-types = { path = "../cipherrep-types" }',
                'cipherrep-types = { path = "../cipherrep-types" }\ncipherrep-verifier = { path = "../cipherrep-verifier" }',
                1,
            ),
            encoding="utf-8",
        )
        proc = self._run_cli("--root", str(repo), "--targets", "cipherrep-reputation")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("undeclared workspace crate", proc.stderr)

    def test_extraction_copies_only_selected_crate_directories(self) -> None:
        # Inspect the actual staged workspace before Cargo runs. This does not
        # depend on a deliberately unresolved Rust symbol or a compiler error.
        target = "cipherrep-types"
        omitted = "cipherrep-ffi"
        with tempfile.TemporaryDirectory(prefix="tcim-copy-") as tmp:
            repo = Path(tmp) / "repo"
            for name in (target, omitted):
                crate = repo / "crates" / name
                (crate / "src").mkdir(parents=True)
                (crate / "Cargo.toml").write_text(
                    f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n',
                    encoding="utf-8",
                )
                (crate / "src" / "lib.rs").write_text(
                    "pub const VALUE: u8 = 1;\n", encoding="utf-8"
                )
            (repo / "Cargo.toml").write_text(
                f'[workspace]\nmembers = ["crates/{target}", "crates/{omitted}"]\n',
                encoding="utf-8",
            )
            (repo / "Cargo.lock").write_text(
                "version = 4\n"
                + "".join(
                    f'\n[[package]]\nname = "{name}"\nversion = "0.1.0"\n'
                    for name in (target, omitted)
                ),
                encoding="utf-8",
            )

            class StagedWorkspaceChecked(Exception):
                pass

            def inspect_before_cargo(cmd: list[str], cwd: Path, label: str) -> None:
                self.assertEqual({p.name for p in (cwd / "crates").iterdir()}, {target})
                self.assertTrue((cwd / "crates" / target / "src" / "lib.rs").is_file())
                self.assertFalse((cwd / "crates" / omitted).exists())
                raise StagedWorkspaceChecked

            with patch.object(cim, "_run_cargo", side_effect=inspect_before_cargo):
                with self.assertRaises(StagedWorkspaceChecked):
                    cim.verify_target(repo, target)

    def test_planted_hidden_source_reference_fails_build_in_isolated_ws(self) -> None:
        # This is a compiler-failure check; the staging test above independently
        # verifies which crate directories were actually copied.
        repo = self._make_temp_repo(include_optional=True)
        lib_rs = repo / "crates" / "cipherrep-types" / "src" / "lib.rs"
        lib_rs.write_text(
            lib_rs.read_text(encoding="utf-8")
            + "\npub fn leak() { let _ = cipherrep_ffi::cipherrep_sdk_version(); }\n",
            encoding="utf-8",
        )
        proc = self._run_cli("--root", str(repo), "--targets", "cipherrep-types")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)

    def test_planted_failing_unit_test_fails_closed(self) -> None:
        repo = self._make_temp_repo()
        lib_rs = repo / "crates" / "cipherrep-types" / "src" / "lib.rs"
        lib_rs.write_text(
            lib_rs.read_text(encoding="utf-8")
            + '\n#[cfg(test)]\nmod planted_fail { #[test] fn boom() { assert_eq!(1, 2); } }\n',
            encoding="utf-8",
        )
        proc = self._run_cli("--root", str(repo), "--targets", "cipherrep-types")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)

    def test_planted_failure_in_any_sdk_integration_test_fails_closed(self) -> None:
        repo = self._make_temp_repo()
        new_test = repo / "crates" / "cipherrep-sdk" / "tests" / "planted_later.rs"
        new_test.write_text("#[test]\nfn boom() { assert_eq!(1, 2); }\n", encoding="utf-8")
        proc = self._run_cli("--root", str(repo), "--targets", "cipherrep-sdk")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("integration", proc.stderr)

    def test_planted_unlocked_external_dep_fails_locked_build(self) -> None:
        repo = self._make_temp_repo()
        toml_p = repo / "crates" / "cipherrep-types" / "Cargo.toml"
        toml_p.write_text(
            toml_p.read_text(encoding="utf-8") + '\n[dependencies]\nserde = "1.0.230"\n',
            encoding="utf-8",
        )
        proc = self._run_cli("--root", str(repo), "--targets", "cipherrep-types")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)

    def test_invalid_cli_args_and_missing_root_return_setup_error(self) -> None:
        bad_target = self._run_cli("--targets", "cipherrep-nonexistent")
        self.assertEqual(bad_target.returncode, 2)

        missing_root = self._run_cli("--root", "/nonexistent/cipherrep-repo")
        self.assertEqual(missing_root.returncode, 2)

    def test_w4_aud_014_target_cfg_dependencies_fail_closed(self) -> None:
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            with self.subTest(section=section):
                repo = self._make_temp_repo(include_optional=True)
                toml_p = repo / "crates" / "cipherrep-types" / "Cargo.toml"
                toml_p.write_text(
                    toml_p.read_text(encoding="utf-8")
                    + f"\n[target.'cfg(unix)'.{section}]\ncipherrep-reputation = {{ path = \"../cipherrep-reputation\" }}\n",
                    encoding="utf-8",
                )
                proc = self._run_cli("--root", str(repo), "--targets", "cipherrep-types")
                self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                self.assertIn("undeclared workspace crate", proc.stderr)

    def test_w4_aud_014_multiline_members_manifest_succeeds(self) -> None:
        repo = self._make_temp_repo()
        root_toml = repo / "Cargo.toml"
        src = root_toml.read_text(encoding="utf-8")
        # Reformat members = [...] across multiple lines
        lines = [
            "members = [",
            '  "crates/cipherrep-types",',
            '  "crates/cipherrep-reputation",',
            '  "crates/cipherrep-verifier",',
            '  "crates/cipherrep-lifecycle",',
            '  "crates/cipherrep-sdk",',
            "]",
        ]
        import re

        updated, count = re.subn(
            r"(?ms)^members\s*=\s*\[.*?\]\s*$",
            "\n".join(lines),
            src,
            count=1,
        )
        self.assertEqual(count, 1)
        root_toml.write_text(updated, encoding="utf-8")
        proc = self._run_cli("--root", str(repo), "--targets", "cipherrep-types")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS [cipherrep-types]", proc.stdout)

    def test_w4_aud_014_symlink_inside_crate_fails_closed(self) -> None:
        repo = self._make_temp_repo()
        outside = repo / "secret-outside.txt"
        outside.write_text("secret", encoding="utf-8")
        link = repo / "crates" / "cipherrep-types" / "src" / "leaked.txt"
        link.symlink_to(outside)
        proc = self._run_cli("--root", str(repo), "--targets", "cipherrep-types")
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("symlink", proc.stderr.lower())


if __name__ == "__main__":
    unittest.main()
