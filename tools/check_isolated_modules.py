#!/usr/bin/env python3
"""CR-ENG-001 MOD-03 / MOD-04 / MOD-12 isolated module extraction harness (stdlib only, fail-closed).

Proves each pure crate and `cipherrep-sdk` can be extracted, built, and tested in a
brand-new isolated temporary workspace strictly outside the repository containing ONLY
itself and its declared transitive workspace dependencies — with NO `cipherrep-ffi`,
NO `cipherrep-wasm`, NO `cipherrep-refapp`, NO `cipherrep-conformance`, and NO `experimental/`.

Targets checked by default:
  1. cipherrep-types      (closure: cipherrep-types)
  2. cipherrep-reputation (closure: cipherrep-types, cipherrep-reputation)
  3. cipherrep-verifier   (closure: cipherrep-types, cipherrep-verifier)
  4. cipherrep-lifecycle  (closure: cipherrep-types, cipherrep-lifecycle)
  5. cipherrep-sdk        (closure: cipherrep-types, cipherrep-reputation,
                           cipherrep-verifier, cipherrep-lifecycle, cipherrep-sdk;
                           proves MOD-12 optional-module removal of FFI/WASM/RefApp/Conformance)

Note on `cipherrep-sdk` integration tests: `tests/sdk_contract.rs` includes two tests
(`error_model_matches_contract_v0_json_verbatim` and
`conformance_run_matches_all_checked_in_fixtures`) that read repo-level paths
`../../sdk/contracts/contract.v0.json` and `../../tests/fixtures`. In the isolated
workspace (which intentionally omits all repo files outside the 5 extracted crates),
`cipherrep-sdk` runs:
  - `cargo build --workspace --locked --offline`
  - `cargo test --workspace --locked --offline --lib`
  - `cargo test -p cipherrep-sdk --locked --offline --test <each file> -- --skip ...`
    for every `tests/*.rs` except SDK_REPO_DEPENDENT_TEST_FILES, which read repo fixtures.

Exit codes: 0 pass; 1 isolation/dependency/build/test failure; 2 setup/usage error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

TARGET_CLOSURES: dict[str, tuple[str, ...]] = {
    "cipherrep-types": ("cipherrep-types",),
    "cipherrep-reputation": ("cipherrep-types", "cipherrep-reputation"),
    "cipherrep-verifier": ("cipherrep-types", "cipherrep-verifier"),
    "cipherrep-lifecycle": ("cipherrep-types", "cipherrep-lifecycle"),
    "cipherrep-sdk": (
        "cipherrep-types",
        "cipherrep-reputation",
        "cipherrep-verifier",
        "cipherrep-lifecycle",
        "cipherrep-sdk",
    ),
}

FORBIDDEN_OPTIONAL_CRATES = frozenset({
    "cipherrep-ffi",
    "cipherrep-wasm",
    "cipherrep-refapp",
    "cipherrep-conformance",
})

SDK_REPO_DEPENDENT_TESTS = (
    "error_model_matches_contract_v0_json_verbatim",
    "conformance_run_matches_all_checked_in_fixtures",
)

# SDK integration test files that read repo-level fixtures as a whole; they run in the normal
# workspace test step, not in the extracted workspace.
SDK_REPO_DEPENDENT_TEST_FILES = ("typed_fixture_parity", "shared_parity")

TEST_SUMMARY_RE = re.compile(
    r"test result:\s+(ok|FAILED)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed;\s+(\d+)\s+ignored;"
)


class SetupError(Exception):
    """Setup or environment error (exit 2)."""


class IsolationFailure(Exception):
    """Dependency, isolation, build, or test failure (exit 1)."""


def _make_external_tempdir(root: Path, target: str) -> tempfile.TemporaryDirectory[str]:
    tmp = tempfile.TemporaryDirectory(prefix=f"cipherrep-mod03-{target}-")
    tmp_resolved = Path(tmp.name).resolve()
    if tmp_resolved.is_relative_to(root.resolve()):
        tmp.cleanup()
        raise SetupError(f"temp dir {tmp_resolved} must be outside repository root {root}")
    return tmp


def _run_cargo(cmd: list[str], cwd: Path, label: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.pop("CARGO_TARGET_DIR", None)
    try:
        proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise SetupError(f"{label}: cannot execute {cmd[0]}: {exc}") from exc
    if proc.returncode != 0:
        raise IsolationFailure(
            f"{label}: command {' '.join(cmd)} failed (exit {proc.returncode})\n"
            f"stdout:\n{proc.stdout.strip()}\nstderr:\n{proc.stderr.strip()}"
        )
    return proc


def _check_dep_table(
    root: Path,
    target: str,
    cname: str,
    manifest_path: Path,
    section_label: str,
    deps: object,
    allowed: set[str],
) -> None:
    if not isinstance(deps, dict):
        return
    for dep_name, spec in deps.items():
        pkg_name = spec.get("package", dep_name) if isinstance(spec, dict) else dep_name
        if pkg_name in FORBIDDEN_OPTIONAL_CRATES:
            raise IsolationFailure(
                f"{target}: {cname} [{section_label}] depends on forbidden optional crate {pkg_name!r}"
            )
        if pkg_name.startswith("cipherrep-") and pkg_name not in allowed:
            raise IsolationFailure(
                f"{target}: {cname} [{section_label}] depends on undeclared workspace crate {pkg_name!r} "
                f"(allowed closure: {sorted(allowed)})"
            )
        if isinstance(spec, dict) and "path" in spec:
            dep_path = (manifest_path.parent / spec["path"]).resolve()
            expected_parent = (root / "crates").resolve()
            if not dep_path.is_relative_to(expected_parent):
                raise IsolationFailure(
                    f"{target}: {cname} [{section_label}] path dep {dep_name!r} escapes crates/: {spec['path']}"
                )
            dep_dir_name = dep_path.relative_to(expected_parent).parts[0]
            if dep_dir_name not in allowed:
                raise IsolationFailure(
                    f"{target}: {cname} [{section_label}] path dep {dep_name!r} points to {dep_dir_name!r} "
                    f"outside closure {sorted(allowed)}"
                )


def _check_declared_dependencies(root: Path, target: str, closure: tuple[str, ...]) -> None:
    allowed = set(closure)
    for cname in closure:
        manifest_path = root / "crates" / cname / "Cargo.toml"
        if not manifest_path.is_file():
            raise SetupError(f"missing crate manifest: {manifest_path}")
        try:
            doc = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            raise IsolationFailure(f"{cname}: unreadable/invalid Cargo.toml: {exc}") from exc

        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            _check_dep_table(root, target, cname, manifest_path, section, doc.get(section), allowed)

        target_table = doc.get("target") or {}
        if isinstance(target_table, dict):
            for cfg_key, cfg_doc in target_table.items():
                if not isinstance(cfg_doc, dict):
                    continue
                for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                    _check_dep_table(
                        root,
                        target,
                        cname,
                        manifest_path,
                        f"target.{cfg_key}.{section}",
                        cfg_doc.get(section),
                        allowed,
                    )


def _slice_cargo_lock(lock_text: str, closure: tuple[str, ...]) -> str:
    """Slice root Cargo.lock to the exact transitive lockfile closure for `closure`."""
    blocks = lock_text.split("\n[[package]]\n")
    if len(blocks) < 2:
        raise SetupError("Cargo.lock has unexpected format (no [[package]] sections)")
    header = blocks[0]
    pkg_blocks: dict[tuple[str, str], tuple[str, dict[str, object]]] = {}
    by_name: dict[str, list[tuple[str, str]]] = {}
    for raw_block in blocks[1:]:
        full_block = "[[package]]\n" + raw_block.strip()
        try:
            parsed = tomllib.loads(full_block)["package"][0]
        except (tomllib.TOMLDecodeError, KeyError, IndexError) as exc:
            raise SetupError(f"failed to parse Cargo.lock block: {exc}") from exc
        key = (str(parsed["name"]), str(parsed["version"]))
        pkg_blocks[key] = (full_block, parsed)
        by_name.setdefault(key[0], []).append(key)

    for cname in closure:
        if cname not in by_name:
            raise IsolationFailure(f"crate {cname!r} not found in Cargo.lock")

    seen: set[tuple[str, str]] = set()
    stack: list[tuple[str, str]] = []
    for cname in closure:
        stack.extend(by_name[cname])

    while stack:
        key = stack.pop()
        if key in seen:
            continue
        if key not in pkg_blocks:
            raise IsolationFailure(f"lockfile transitive dependency {key!r} missing from Cargo.lock")
        seen.add(key)
        _, pkg = pkg_blocks[key]
        for dep in pkg.get("dependencies", []):
            if not isinstance(dep, str):
                continue
            parts = dep.split()
            dname = parts[0]
            if dname in FORBIDDEN_OPTIONAL_CRATES:
                raise IsolationFailure(f"lockfile closure pulled in forbidden crate {dname!r}")
            if len(parts) >= 2:
                stack.append((dname, parts[1]))
            else:
                stack.extend(by_name.get(dname, []))

    kept = "\n\n".join(pkg_blocks[k][0] for k in sorted(seen))
    return header.rstrip() + "\n\n" + kept + "\n"


def _build_isolated_manifest(root_toml_text: str, closure: tuple[str, ...]) -> str:
    members_lit = ", ".join(f'"crates/{c}"' for c in closure)
    rewritten, count = re.subn(
        r'(?ms)^members\s*=\s*\[(?:[^\[\]]|"[^"]*"|\'[^\']*\')*\](?=[ \t]*(?:#[^\n]*)?$)',
        f"members = [{members_lit}]",
        root_toml_text,
        count=1,
    )
    if count != 1:
        raise SetupError("failed to rewrite `members = [...]` in root Cargo.toml")
    return rewritten


def _parse_test_counts(output: str, label: str) -> tuple[int, int, int]:
    matches = TEST_SUMMARY_RE.findall(output)
    if not matches:
        raise IsolationFailure(f"{label}: no Cargo test summary line found in output:\n{output}")
    passed = 0
    failed = 0
    ignored = 0
    for status, p, f, ign in matches:
        p_i, f_i, ign_i = int(p), int(f), int(ign)
        if status != "ok" or f_i != 0:
            raise IsolationFailure(f"{label}: tests failed ({f_i} failed):\n{output}")
        passed += p_i
        failed += f_i
        ignored += ign_i
    if passed == 0:
        raise IsolationFailure(f"{label}: 0 tests passed (fail closed)")
    return passed, failed, ignored


def verify_target(root: Path, target: str) -> dict[str, object]:
    closure = TARGET_CLOSURES[target]
    root_toml_path = root / "Cargo.toml"
    root_lock_path = root / "Cargo.lock"
    if not root_toml_path.is_file() or not root_lock_path.is_file():
        raise SetupError(f"missing Cargo.toml or Cargo.lock under {root}")

    _check_declared_dependencies(root, target, closure)

    root_toml_text = root_toml_path.read_text(encoding="utf-8")
    root_lock_text = root_lock_path.read_text(encoding="utf-8")
    iso_toml = _build_isolated_manifest(root_toml_text, closure)
    iso_lock = _slice_cargo_lock(root_lock_text, closure)

    with _make_external_tempdir(root, target) as tmp_dir:
        iso_root = Path(tmp_dir)
        (iso_root / "Cargo.toml").write_text(iso_toml, encoding="utf-8")
        (iso_root / "Cargo.lock").write_text(iso_lock, encoding="utf-8")
        crates_dir = iso_root / "crates"
        crates_dir.mkdir(parents=True, exist_ok=True)
        for cname in closure:
            src_crate = root / "crates" / cname
            if not src_crate.is_dir():
                raise SetupError(f"missing crate directory {src_crate}")
            if src_crate.is_symlink():
                raise IsolationFailure(f"{target}: crate directory {src_crate} is a symlink (forbidden)")
            for dirpath, dirnames, filenames in os.walk(src_crate, followlinks=False):
                if "target" in dirnames:
                    dirnames.remove("target")
                dp = Path(dirpath)
                for entry in (*dirnames, *filenames):
                    p = dp / entry
                    if p.is_symlink():
                        raise IsolationFailure(
                            f"{target}: forbidden symlink inside crate {cname}: {p.relative_to(src_crate)}"
                        )
            shutil.copytree(
                src_crate,
                crates_dir / cname,
                symlinks=True,
                ignore=shutil.ignore_patterns("target"),
            )

        # Confirm workspace members inside isolated temp dir equal exact closure and omit optional crates.
        meta_proc = _run_cargo(
            ["cargo", "metadata", "--format-version", "1", "--locked", "--offline"],
            iso_root,
            f"{target} metadata",
        )
        meta = json.loads(meta_proc.stdout)
        pkgs = {p["id"]: p for p in meta["packages"]}
        ws_names = {pkgs[cid]["name"] for cid in meta["workspace_members"]}
        if ws_names != set(closure):
            raise IsolationFailure(
                f"{target}: isolated workspace_members {sorted(ws_names)} != expected {sorted(closure)}"
            )
        all_names = {p["name"] for p in meta["packages"]}
        leaked = sorted(all_names & FORBIDDEN_OPTIONAL_CRATES)
        if leaked:
            raise IsolationFailure(f"{target}: forbidden optional crates leaked into graph: {leaked}")

        if target == "cipherrep-sdk":
            _run_cargo(
                ["cargo", "build", "--workspace", "--locked", "--offline"],
                iso_root,
                f"{target} build",
            )
            lib_proc = _run_cargo(
                ["cargo", "test", "--workspace", "--locked", "--offline", "--lib"],
                iso_root,
                f"{target} --lib tests",
            )
            lib_p, lib_f, lib_ign = _parse_test_counts(lib_proc.stdout + lib_proc.stderr, f"{target} --lib")

            # Every integration test file, so that new ones are picked up.
            names = sorted(
                p.stem
                for p in (crates_dir / target / "tests").glob("*.rs")
                if p.stem not in SDK_REPO_DEPENDENT_TEST_FILES
            )
            if "sdk_contract" not in names:
                raise IsolationFailure(f"{target}: tests/sdk_contract.rs is missing (fail closed)")
            int_cmd = ["cargo", "test", "-p", target, "--locked", "--offline"]
            for name in names:
                int_cmd.extend(["--test", name])
            int_cmd.append("--")
            for skipped in SDK_REPO_DEPENDENT_TESTS:
                int_cmd.extend(["--skip", skipped])
            int_proc = _run_cargo(int_cmd, iso_root, f"{target} integration tests")
            int_p, int_f, int_ign = _parse_test_counts(
                int_proc.stdout + int_proc.stderr, f"{target} integration"
            )
            return {
                "target": target,
                "closure": list(closure),
                "mode": f"build + --lib + {','.join(names)} (skipping repo-dependent tests: {len(SDK_REPO_DEPENDENT_TESTS)} functions, {len(SDK_REPO_DEPENDENT_TEST_FILES)} files)",
                "passed": lib_p + int_p,
                "failed": lib_f + int_f,
                "ignored": lib_ign + int_ign,
            }

        test_proc = _run_cargo(
            ["cargo", "test", "--workspace", "--locked", "--offline"],
            iso_root,
            f"{target} workspace tests",
        )
        passed, failed, ignored = _parse_test_counts(
            test_proc.stdout + test_proc.stderr, f"{target} workspace"
        )
        return {
            "target": target,
            "closure": list(closure),
            "mode": "full --workspace --locked --offline",
            "passed": passed,
            "failed": failed,
            "ignored": ignored,
        }


def run_all(root: Path, targets: tuple[str, ...] = tuple(TARGET_CLOSURES)) -> list[dict[str, object]]:
    if not root.is_dir():
        raise SetupError(f"root directory does not exist: {root}")
    results: list[dict[str, object]] = []
    for target in targets:
        results.append(verify_target(root, target))
    return results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="CR-ENG-001 MOD-03/04/12 isolated module extraction & test harness."
    )
    ap.add_argument("--root", default=str(ROOT), help="repository root (default: this repo)")
    ap.add_argument(
        "--targets",
        default=",".join(TARGET_CLOSURES),
        help=f"comma-separated targets (default: {','.join(TARGET_CLOSURES)})",
    )
    args = ap.parse_args(argv)

    selected = tuple(t.strip() for t in args.targets.split(",") if t.strip())
    if not selected or any(t not in TARGET_CLOSURES for t in selected):
        print(
            f"check_isolated_modules.py: invalid --targets {args.targets!r}; expected subset of {tuple(TARGET_CLOSURES)}",
            file=sys.stderr,
        )
        return 2

    root = Path(args.root).resolve()
    try:
        results = run_all(root, targets=selected)
    except SetupError as exc:
        print(f"SETUP ERROR: {exc}", file=sys.stderr)
        return 2
    except IsolationFailure as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    for r in results:
        print(
            f"PASS [{r['target']}] closure={','.join(r['closure'])} "
            f"passed={r['passed']} failed={r['failed']} ignored={r['ignored']} "
            f"({r['mode']})"
        )
    print(f"PASS: verified {len(results)}/{len(results)} isolated module closure(s) outside repository")
    return 0


if __name__ == "__main__":
    sys.exit(main())
