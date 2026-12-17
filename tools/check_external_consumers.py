#!/usr/bin/env python3
"""CR-ENG-002 MOD-05 external consumer verification harness (stdlib only, fail-closed).

Builds `cipherrep-ffi` (unless `--skip-build` is passed) and verifies every
external consumer in `examples/` (`rust`, `python`, `go`, `js`) inside a fresh
temporary directory strictly outside the repository using only declared public
SDK dependencies:

  1. Static boundary check: rejects deep imports into internal crates/modules
     (`cipherrep-verifier`, `cipherrep-types`, `cipherrep._ffi`, etc.) and checks
     standalone manifest hygiene (`[workspace]`, `UNLICENSED`, `publish = false`).
  2. Clean-temp-dir isolation: copies each consumer into a fresh
     `tempfile.TemporaryDirectory()` outside the repo, stages only the declared
     SDK package / compiled `libcipherrep_ffi` artifact, rewrites only the
     declared dependency reference, and builds + runs the consumer.
  3. Output & overclaim verification: parses JSON stdout and fails closed on any
     build/runtime error, missing assertion (`mode == "MOCK"`, `d3_d4_blocked`,
     `evidence_preserved`, `replay_detected`, etc.), or unexpected `VALID` /
     `authorizes_claim: true` overclaim.

Exit codes: 0 pass; 1 consumer/verification failure; 2 setup/usage error.
"""

from __future__ import annotations

import argparse
import ast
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
CONSUMERS = ("rust", "python", "go", "js")

FORBIDDEN_RUST_CRATES = (
    "cipherrep-types",
    "cipherrep-reputation",
    "cipherrep-verifier",
    "cipherrep-lifecycle",
    "cipherrep-conformance",
    "cipherrep-ffi",
)

FORBIDDEN_SUBSTRINGS = (
    "cipherrep_types",
    "cipherrep_reputation",
    "cipherrep_verifier",
    "cipherrep_lifecycle",
    "cipherrep_conformance",
    "cipherrep_ffi",
    "crates/cipherrep-types",
    "crates/cipherrep-reputation",
    "crates/cipherrep-verifier",
    "crates/cipherrep-lifecycle",
    "crates/cipherrep-conformance",
    "crates/cipherrep-ffi",
)

JS_IMPORT_RE = re.compile(
    r"""(?:import\s+[^;]*?\s+from\s+|import\s*\(\s*)["']([^"']+)["']""",
    re.DOTALL,
)


class SetupError(Exception):
    """Setup or environment error (exit 2)."""


class ConsumerFailure(Exception):
    """Static check, build, runtime, or assertion failure (exit 1)."""


def default_ffi_lib_name() -> str:
    if sys.platform == "darwin":
        return "libcipherrep_ffi.dylib"
    if sys.platform == "win32":
        return "cipherrep_ffi.dll"
    return "libcipherrep_ffi.so"


def resolve_ffi_lib(root: Path, ffi_lib_arg: str | None, skip_build: bool) -> Path:
    if ffi_lib_arg:
        lib_path = Path(ffi_lib_arg).resolve()
        if not lib_path.is_file():
            raise SetupError(f"--ffi-lib does not exist: {lib_path}")
        return lib_path

    if not skip_build:
        try:
            proc = subprocess.run(
                ["cargo", "build", "-p", "cipherrep-ffi", "--locked"],
                cwd=str(root),
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError as exc:
            raise SetupError(f"cannot run cargo to build cipherrep-ffi: {exc}") from exc
        if proc.returncode != 0:
            raise ConsumerFailure(
                f"cargo build -p cipherrep-ffi --locked failed:\n{proc.stderr.strip()}"
            )

    lib_name = default_ffi_lib_name()
    for profile in ("debug", "release"):
        candidate = (root / "target" / profile / lib_name).resolve()
        if candidate.is_file():
            return candidate
    raise SetupError(
        f"compiled FFI library {lib_name} not found under {root / 'target'}; "
        "build cipherrep-ffi or pass --ffi-lib"
    )


def _scan_forbidden_substrings(path: Path, text: str) -> None:
    for token in FORBIDDEN_SUBSTRINGS:
        if token in text:
            raise ConsumerFailure(f"{path.name}: forbidden internal reference {token!r}")


def check_rust_static(example_dir: Path) -> None:
    cargo_toml = example_dir / "Cargo.toml"
    main_rs = example_dir / "src" / "main.rs"
    if not cargo_toml.is_file() or not main_rs.is_file():
        raise ConsumerFailure(f"rust-consumer missing Cargo.toml or src/main.rs in {example_dir}")

    raw_toml = cargo_toml.read_text(encoding="utf-8")
    try:
        doc = tomllib.loads(raw_toml)
    except tomllib.TOMLDecodeError as exc:
        raise ConsumerFailure(f"rust-consumer Cargo.toml invalid TOML: {exc}") from exc

    if "workspace" not in doc or not isinstance(doc["workspace"], dict):
        raise ConsumerFailure("rust-consumer Cargo.toml must declare standalone [workspace]")

    pkg = doc.get("package") or {}
    if pkg.get("edition") != "2024":
        raise ConsumerFailure(f"rust-consumer edition must be '2024', got {pkg.get('edition')!r}")
    if pkg.get("license") != "UNLICENSED":
        raise ConsumerFailure(f"rust-consumer license must be 'UNLICENSED', got {pkg.get('license')!r}")
    if pkg.get("publish") is not False:
        raise ConsumerFailure(f"rust-consumer publish must be false, got {pkg.get('publish')!r}")

    deps = doc.get("dependencies") or {}
    if set(deps.keys()) != {"cipherrep-sdk"}:
        raise ConsumerFailure(
            f"rust-consumer must depend ONLY on cipherrep-sdk, got {sorted(deps.keys())}"
        )
    if doc.get("dev-dependencies") or doc.get("build-dependencies"):
        raise ConsumerFailure("rust-consumer must not declare dev-dependencies or build-dependencies")

    sdk_dep = deps.get("cipherrep-sdk")
    if not isinstance(sdk_dep, dict) or sdk_dep.get("path") != "../../crates/cipherrep-sdk":
        raise ConsumerFailure(
            f"rust-consumer cipherrep-sdk dependency must have path='../../crates/cipherrep-sdk', got {sdk_dep!r}"
        )

    for rs_file in sorted(example_dir.rglob("*.rs")):
        text = rs_file.read_text(encoding="utf-8")
        _scan_forbidden_substrings(rs_file, text)
        for crate in FORBIDDEN_RUST_CRATES:
            if crate in text:
                raise ConsumerFailure(f"{rs_file.name}: forbidden crate reference {crate!r}")


def check_python_static(example_dir: Path) -> None:
    consumer_py = example_dir / "consumer.py"
    if not consumer_py.is_file():
        raise ConsumerFailure(f"python-consumer missing consumer.py in {example_dir}")
    text = consumer_py.read_text(encoding="utf-8")
    _scan_forbidden_substrings(consumer_py, text)

    try:
        tree = ast.parse(text, filename=str(consumer_py))
    except SyntaxError as exc:
        raise ConsumerFailure(f"python-consumer syntax error: {exc}") from exc

    allowed_stdlib = set(sys.stdlib_module_names) | {"__future__"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "cipherrep":
                    continue
                if alias.name.startswith("cipherrep."):
                    raise ConsumerFailure(f"python-consumer forbidden deep import: {alias.name}")
                top = alias.name.split(".", 1)[0]
                if top not in allowed_stdlib:
                    raise ConsumerFailure(f"python-consumer non-stdlib import: {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod == "cipherrep" and node.level == 0:
                continue
            if mod.startswith("cipherrep.") or node.level > 0:
                raise ConsumerFailure(f"python-consumer forbidden deep/relative import: {mod!r}")
            top = mod.split(".", 1)[0]
            if top not in allowed_stdlib:
                raise ConsumerFailure(f"python-consumer non-stdlib from-import: {mod}")


def check_go_static(example_dir: Path) -> None:
    go_mod = example_dir / "go.mod"
    main_go = example_dir / "main.go"
    if not go_mod.is_file() or not main_go.is_file():
        raise ConsumerFailure(f"go-consumer missing go.mod or main.go in {example_dir}")

    mod_text = go_mod.read_text(encoding="utf-8")
    expected_req = "require github.com/djshellshoxxx/CipherRep/sdk/go/cipherrep v0.0.0"
    expected_rep = "replace github.com/djshellshoxxx/CipherRep/sdk/go/cipherrep => ../../sdk/go/cipherrep"
    if expected_req not in mod_text:
        raise ConsumerFailure("go-consumer go.mod must require github.com/djshellshoxxx/CipherRep/sdk/go/cipherrep")
    if expected_rep not in mod_text:
        raise ConsumerFailure("go-consumer go.mod must replace cipherrep => ../../sdk/go/cipherrep")

    for line in mod_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        if stripped.startswith(("module ", "go ", ")", "require (", "replace (")):
            continue
        if stripped not in (expected_req, expected_rep):
            raise ConsumerFailure(f"go-consumer go.mod contains unexpected directive: {stripped!r}")

    go_text = main_go.read_text(encoding="utf-8")
    _scan_forbidden_substrings(main_go, go_text)
    if '"github.com/djshellshoxxx/CipherRep/sdk/go/cipherrep"' not in go_text:
        raise ConsumerFailure("go-consumer main.go must import the public Go cipherrep package")


def check_js_static(example_dir: Path) -> None:
    consumer_mjs = example_dir / "consumer.mjs"
    if not consumer_mjs.is_file():
        raise ConsumerFailure(f"js-consumer missing consumer.mjs in {example_dir}")
    text = consumer_mjs.read_text(encoding="utf-8")
    _scan_forbidden_substrings(consumer_mjs, text)

    imports = JS_IMPORT_RE.findall(text)
    if not imports:
        raise ConsumerFailure("js-consumer consumer.mjs must import ../../sdk/wasm-ts/src/index.mjs")
    for spec in imports:
        if spec != "../../sdk/wasm-ts/src/index.mjs":
            raise ConsumerFailure(f"js-consumer forbidden import specifier: {spec!r}")


def verify_consumer_summary(consumer_name: str, stdout_text: str) -> dict[str, object]:
    stripped = stdout_text.strip()
    if not stripped:
        raise ConsumerFailure(f"{consumer_name}: consumer produced empty stdout")
    try:
        data = json.loads(stripped)
    except ValueError as exc:
        raise ConsumerFailure(f"{consumer_name}: stdout is not valid JSON: {exc}\nstdout={stripped!r}") from exc
    if not isinstance(data, dict):
        raise ConsumerFailure(f"{consumer_name}: JSON summary must be an object")

    # Fail closed immediately on any overclaim.
    if data.get("authorizes_claim") is not False:
        raise ConsumerFailure(f"{consumer_name}: overclaim: authorizes_claim must be false, got {data.get('authorizes_claim')!r}")
    if data.get("r0_pass_authorizes_claim") is not False:
        raise ConsumerFailure(
            f"{consumer_name}: overclaim: r0_pass_authorizes_claim must be false, got {data.get('r0_pass_authorizes_claim')!r}"
        )
    for gate_key in ("version_gate", "policy_binding", "freshness", "pipeline_status"):
        if data.get(gate_key) == "VALID":
            raise ConsumerFailure(f"{consumer_name}: overclaim: {gate_key} emitted VALID instead of CONTINUE")

    expected_exact: dict[str, object] = {
        "consumer": consumer_name,
        "mode": "MOCK",
        "authorizes_claim": False,
        "version_gate": "CONTINUE",
        "policy_id": "market-trade-v1",
        "r0_pass_status": "VALID",
        "r0_pass_mock": True,
        "r0_pass_authorizes_claim": False,
        "r0_fail_reason": "POLICY_MISMATCH",
        "policy_binding": "CONTINUE",
        "freshness": "CONTINUE",
        "replay_detected": True,
        "lifecycle_next_state": "consumed",
        "lifecycle_double_consume_blocked": True,
        "pipeline_status": "CONTINUE",
        "conversational_purged": True,
        "evidence_preserved": True,
        "d3_d4_blocked": True,
        "verify_presentation_code": "CAPABILITY_UNAVAILABLE",
        "validate_credential_code": "CAPABILITY_UNAVAILABLE",
    }
    for key, want in expected_exact.items():
        if key not in data:
            raise ConsumerFailure(f"{consumer_name}: missing required summary field {key!r}")
        got = data[key]
        if type(got) is not type(want) or got != want:
            raise ConsumerFailure(f"{consumer_name}: field {key!r} expected {want!r}, got {got!r}")
    return data


def _make_external_tempdir(root: Path, consumer_name: str) -> tempfile.TemporaryDirectory[str]:
    tmp = tempfile.TemporaryDirectory(prefix=f"cipherrep-mod05-{consumer_name}-")
    tmp_resolved = Path(tmp.name).resolve()
    if tmp_resolved.is_relative_to(root.resolve()):
        tmp.cleanup()
        raise SetupError(f"temp dir {tmp_resolved} must be outside repository root {root}")
    return tmp


def _run_cmd(cmd: list[str], cwd: Path, env: dict[str, str], label: str) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise SetupError(f"{label}: cannot execute {cmd[0]}: {exc}") from exc
    if proc.returncode != 0:
        raise ConsumerFailure(
            f"{label}: command {' '.join(cmd)} failed (exit {proc.returncode})\n"
            f"stdout: {proc.stdout.strip()}\nstderr: {proc.stderr.strip()}"
        )
    return proc


def run_rust_consumer(root: Path, _ffi_lib: Path) -> dict[str, object]:
    example_dir = root / "examples" / "rust-consumer"
    check_rust_static(example_dir)
    sdk_dir = (root / "crates" / "cipherrep-sdk").resolve()
    if not sdk_dir.is_dir():
        raise SetupError(f"missing cipherrep-sdk directory at {sdk_dir}")

    with _make_external_tempdir(root, "rust") as tmp_dir:
        tmp_path = Path(tmp_dir)
        consumer_dir = tmp_path / "rust-consumer"
        shutil.copytree(
            example_dir,
            consumer_dir,
            ignore=shutil.ignore_patterns("target", "Cargo.lock"),
        )
        cargo_toml = consumer_dir / "Cargo.toml"
        toml_text = cargo_toml.read_text(encoding="utf-8")
        rewritten = toml_text.replace("../../crates/cipherrep-sdk", sdk_dir.as_posix(), 1)
        if rewritten == toml_text:
            raise ConsumerFailure("rust-consumer: failed to rewrite cipherrep-sdk path")
        cargo_toml.write_text(rewritten, encoding="utf-8")

        env = os.environ.copy()
        env.pop("CARGO_TARGET_DIR", None)
        _run_cmd(["cargo", "build", "--offline"], consumer_dir, env, "rust build")
        bin_name = "cipherrep-rust-consumer.exe" if sys.platform == "win32" else "cipherrep-rust-consumer"
        bin_path = consumer_dir / "target" / "debug" / bin_name
        if not bin_path.is_file():
            raise ConsumerFailure(f"rust-consumer: compiled binary missing at {bin_path}")
        proc = _run_cmd([str(bin_path)], consumer_dir, {"PATH": env.get("PATH", "")}, "rust run")
        return verify_consumer_summary("rust", proc.stdout)


def run_python_consumer(root: Path, ffi_lib: Path) -> dict[str, object]:
    example_dir = root / "examples" / "python-consumer"
    check_python_static(example_dir)
    sdk_pkg_src = root / "sdk" / "python" / "cipherrep"
    if not sdk_pkg_src.is_dir():
        raise SetupError(f"missing Python SDK package at {sdk_pkg_src}")

    with _make_external_tempdir(root, "python") as tmp_dir:
        tmp_path = Path(tmp_dir)
        consumer_dir = tmp_path / "python-consumer"
        shutil.copytree(example_dir, consumer_dir, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))

        staged_sdk = tmp_path / "sdk_pkg"
        shutil.copytree(
            sdk_pkg_src,
            staged_sdk / "cipherrep",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "test_*.py"),
        )
        lib_dir = tmp_path / "lib"
        lib_dir.mkdir(parents=True, exist_ok=True)
        staged_lib = lib_dir / ffi_lib.name
        shutil.copy2(ffi_lib, staged_lib)

        env = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHONPATH": str(staged_sdk),
            "CIPHERREP_FFI_LIB": str(staged_lib),
        }
        proc = _run_cmd([sys.executable, str(consumer_dir / "consumer.py")], consumer_dir, env, "python run")
        return verify_consumer_summary("python", proc.stdout)


def run_go_consumer(root: Path, ffi_lib: Path) -> dict[str, object]:
    example_dir = root / "examples" / "go-consumer"
    check_go_static(example_dir)
    go_sdk_src = root / "sdk" / "go" / "cipherrep"
    c_header = root / "sdk" / "c" / "cipherrep.h"
    if not go_sdk_src.is_dir() or not c_header.is_file():
        raise SetupError("missing Go SDK or sdk/c/cipherrep.h")

    with _make_external_tempdir(root, "go") as tmp_dir:
        tmp_path = Path(tmp_dir)
        consumer_dir = tmp_path / "go-consumer"
        shutil.copytree(example_dir, consumer_dir)

        staged_go_sdk = tmp_path / "staged-sdk" / "go" / "cipherrep"
        shutil.copytree(
            go_sdk_src,
            staged_go_sdk,
            ignore=shutil.ignore_patterns("*_test.go"),
        )
        staged_c_dir = tmp_path / "staged-sdk" / "c"
        staged_c_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(c_header, staged_c_dir / "cipherrep.h")

        lib_dir = tmp_path / "lib"
        lib_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ffi_lib, lib_dir / ffi_lib.name)

        go_mod = consumer_dir / "go.mod"
        mod_text = go_mod.read_text(encoding="utf-8")
        rewritten = mod_text.replace("../../sdk/go/cipherrep", "../staged-sdk/go/cipherrep", 1)
        if rewritten == mod_text:
            raise ConsumerFailure("go-consumer: failed to rewrite go.mod replace directive")
        go_mod.write_text(rewritten, encoding="utf-8")

        env = os.environ.copy()
        env["CGO_ENABLED"] = "1"
        env["CGO_LDFLAGS"] = f"-L{lib_dir} -lcipherrep_ffi -Wl,-rpath,{lib_dir}"
        bin_name = "cipherrep-go-consumer.exe" if sys.platform == "win32" else "cipherrep-go-consumer"
        bin_path = tmp_path / bin_name
        _run_cmd(["go", "build", "-o", str(bin_path), "."], consumer_dir, env, "go build")
        proc = _run_cmd([str(bin_path)], consumer_dir, {"PATH": env.get("PATH", "")}, "go run")
        return verify_consumer_summary("go", proc.stdout)


def run_js_consumer(root: Path, _ffi_lib: Path) -> dict[str, object]:
    example_dir = root / "examples" / "js-consumer"
    check_js_static(example_dir)
    wasm_src = root / "sdk" / "wasm-ts" / "src" / "index.mjs"
    wasm_pkg = root / "sdk" / "wasm-ts" / "package.json"
    if not wasm_src.is_file() or not wasm_pkg.is_file():
        raise SetupError("missing sdk/wasm-ts/src/index.mjs or package.json")

    with _make_external_tempdir(root, "js") as tmp_dir:
        tmp_path = Path(tmp_dir)
        consumer_dir = tmp_path / "js-consumer"
        shutil.copytree(example_dir, consumer_dir, ignore=shutil.ignore_patterns("node_modules"))

        staged_wasm = tmp_path / "wasm-ts"
        (staged_wasm / "src").mkdir(parents=True, exist_ok=True)
        shutil.copy2(wasm_pkg, staged_wasm / "package.json")
        shutil.copy2(wasm_src, staged_wasm / "src" / "index.mjs")

        consumer_mjs = consumer_dir / "consumer.mjs"
        js_text = consumer_mjs.read_text(encoding="utf-8")
        rewritten = js_text.replace("../../sdk/wasm-ts/src/index.mjs", "../wasm-ts/src/index.mjs", 1)
        if rewritten == js_text:
            raise ConsumerFailure("js-consumer: failed to rewrite SDK import path")
        consumer_mjs.write_text(rewritten, encoding="utf-8")

        env = {"PATH": os.environ.get("PATH", "")}
        proc = _run_cmd(["node", str(consumer_mjs)], consumer_dir, env, "js run")
        return verify_consumer_summary("js", proc.stdout)


RUNNERS = {
    "rust": run_rust_consumer,
    "python": run_python_consumer,
    "go": run_go_consumer,
    "js": run_js_consumer,
}


def run_all(
    root: Path,
    *,
    consumers: tuple[str, ...] = CONSUMERS,
    skip_build: bool = False,
    ffi_lib_arg: str | None = None,
) -> dict[str, dict[str, object]]:
    if not root.is_dir():
        raise SetupError(f"root directory does not exist: {root}")
    needs_ffi = any(c in ("python", "go") for c in consumers)
    ffi_lib = resolve_ffi_lib(root, ffi_lib_arg, skip_build) if needs_ffi else Path()
    results: dict[str, dict[str, object]] = {}
    for name in consumers:
        results[name] = RUNNERS[name](root, ffi_lib)
    return results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="CR-ENG-002 MOD-05 clean-temp-directory external consumer verification harness."
    )
    ap.add_argument("--root", default=str(ROOT), help="repository root (default: this repo)")
    ap.add_argument(
        "--skip-build",
        action="store_true",
        help="skip `cargo build -p cipherrep-ffi --locked` and use existing build / --ffi-lib",
    )
    ap.add_argument("--ffi-lib", help="explicit path to compiled libcipherrep_ffi shared library")
    ap.add_argument(
        "--consumers",
        default=",".join(CONSUMERS),
        help="comma-separated subset of consumers to verify (rust,python,go,js)",
    )
    args = ap.parse_args(argv)

    selected = tuple(c.strip() for c in args.consumers.split(",") if c.strip())
    if not selected or any(c not in RUNNERS for c in selected):
        print(
            f"check_external_consumers.py: invalid --consumers {args.consumers!r}; expected subset of {CONSUMERS}",
            file=sys.stderr,
        )
        return 2

    root = Path(args.root).resolve()
    try:
        results = run_all(
            root,
            consumers=selected,
            skip_build=args.skip_build,
            ffi_lib_arg=args.ffi_lib,
        )
    except SetupError as exc:
        print(f"SETUP ERROR: {exc}", file=sys.stderr)
        return 2
    except ConsumerFailure as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    for name in selected:
        summary = results[name]
        print(
            f"PASS [{name}] mode={summary['mode']} "
            f"pipeline={summary['pipeline_status']} "
            f"d3_d4_blocked={summary['d3_d4_blocked']} "
            f"evidence_preserved={summary['evidence_preserved']}"
        )
    print(f"PASS: verified {len(selected)}/{len(selected)} external consumer(s) in isolated temp directories")
    return 0


if __name__ == "__main__":
    sys.exit(main())
