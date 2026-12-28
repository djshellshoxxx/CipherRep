#!/usr/bin/env python3
"""CR-ENG-002 MOD-05 external consumer verification harness (stdlib only, fail-closed).

Builds `cipherrep-ffi` (unless `--skip-build` is passed) and verifies every
external consumer in `examples/` (`rust`, `python`, `go`, `js`, `c`) inside a
fresh temporary directory strictly outside the repository using only declared
public SDK dependencies:

  1. Static boundary check: rejects deep imports into internal crates/modules
     (`cipherrep-verifier`, `cipherrep-types`, `cipherrep._ffi`, quoted local C
     includes, etc.) and checks standalone manifest hygiene (`[workspace]`,
     `UNLICENSED`, `publish = false`).
  2. Clean-temp-dir isolation: copies each consumer into a fresh
     `tempfile.TemporaryDirectory()` outside the repo, stages only the declared
     SDK package / compiled native and WASM artifacts, rewrites only the
     declared dependency reference, and builds + runs the consumer. The Rust
     consumer builds against the extracted SDK source bundle, the Python
     consumer against the wheel installed in a fresh venv, the Go consumer from
     a vendored copy of the module (with and without the pkg-config tag), the
     JS consumers against the packed and installed npm tarball, and the C
     consumer against the installed native prefix via `pkg-config`.
  3. Output & overclaim verification: parses JSON stdout and fails closed on any
     build/runtime error, missing assertion (`mode == "MOCK"`, `d3_d4_blocked`,
     `evidence_preserved`, `replay_detected`, `diversity_gate`,
     `lifecycle_replay_final_state`, etc.), or unexpected `VALID` /
     `authorizes_claim: true` overclaim.

Exit codes: 0 pass; 1 consumer/verification failure; 2 setup/usage error.
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from pathlib import Path

# `python3 -I` does not add the script directory to sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_isolated_modules  # noqa: E402
import install_native  # noqa: E402
import package_rust_sdk  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CONSUMERS = ("rust", "python", "go", "js", "c")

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

# Recognize literal side-effect, named, dynamic imports and re-exports in the
# maintained consumer examples. This is a static source check, not a JS sandbox.
_JS_GAP = r"(?:\s|/\*.*?\*/|//[^\r\n]*(?:\r?\n|$))*"
_JS_BINDINGS = r"(?:\{[^}]*\}|[^{};\"'\x60])*?"
JS_IMPORT_RE = re.compile(
    rf"""(?:\bimport{_JS_GAP}(?:\({_JS_GAP}|{_JS_BINDINGS}\bfrom\b{_JS_GAP})?|\bexport{_JS_GAP}(?:\*[^;"']*?|\{{[^}}]*\}}){_JS_GAP}from\b{_JS_GAP})(?P<quote>["'\x60])(?P<specifier>[^"'\x60]+)(?P=quote)""",
    re.DOTALL,
)


def _js_import_specifiers(text: str) -> list[str]:
    return [match.group("specifier") for match in JS_IMPORT_RE.finditer(text)]


JS_SDK_IMPORT = "../../sdk/wasm-ts/src/index.mjs"
WASM_RUNTIME_FILES = (
    "package.json",
    "src/index.mjs",
    "src/transport.mjs",
    "pkg/cipherrep_wasm.js",
    "pkg/cipherrep_wasm_bg.wasm",
    "pkg/THIRD-PARTY-NOTICES.md",
)
JS_PACKAGE_NAME = "@cipherrep/sdk-v0"
JS_INSTALLED_SCRIPT = "installed.mjs"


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
                ["cargo", "build", "-p", "cipherrep-ffi", "--locked", "--message-format=json-render-diagnostics"],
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

        # Bind consumers to the artifact Cargo reported for this build, rather
        # than guessing a target directory that may contain an older library.
        manifest = (root / "crates" / "cipherrep-ffi" / "Cargo.toml").resolve()
        lib_name = default_ffi_lib_name()
        artifacts = set()
        for line in proc.stdout.splitlines():
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(message, dict) or message.get("reason") != "compiler-artifact":
                continue
            target = message.get("target", {})
            manifest_path = message.get("manifest_path")
            if (target.get("name") != "cipherrep_ffi"
                    or "cdylib" not in target.get("crate_types", [])
                    or not isinstance(manifest_path, str)
                    or (root / manifest_path).resolve() != manifest):
                continue
            for filename in message.get("filenames", []):
                candidate = (root / filename).resolve()
                if candidate.name == lib_name and candidate.is_file():
                    artifacts.add(candidate)
        if len(artifacts) != 1:
            raise SetupError("cargo did not report exactly one existing cipherrep-ffi shared library")
        return next(iter(artifacts))

    # --skip-build explicitly opts into an existing artifact; respect the
    # environment's target directory rather than falling back to the default.
    lib_name = default_ffi_lib_name()
    target_dir = (root / os.environ.get("CARGO_TARGET_DIR", "target")).resolve()
    for profile in ("debug", "release"):
        candidate = (target_dir / profile / lib_name).resolve()
        if candidate.is_file():
            return candidate
    raise SetupError(
        f"compiled FFI library {lib_name} not found under {target_dir}; "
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
    sdk_aliases = {
        alias.asname or alias.name
        for node in ast.walk(tree) if isinstance(node, ast.Import)
        for alias in node.names if alias.name == "cipherrep"
    }
    for node in ast.walk(tree):
        if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                and node.value.id in sdk_aliases and node.attr.startswith("_")):
            raise ConsumerFailure(f"python-consumer forbidden private member: {node.attr}")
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
                for alias in node.names:
                    if alias.name.startswith("_"):
                        raise ConsumerFailure(f"python-consumer forbidden private import: {alias.name}")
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

    imports = _js_import_specifiers(text)
    for spec in imports:
        if spec not in (JS_SDK_IMPORT, "node:fs/promises"):
            raise ConsumerFailure(f"js-consumer forbidden import specifier: {spec!r}")
    if JS_SDK_IMPORT not in imports:
        raise ConsumerFailure(f"js-consumer consumer.mjs must import {JS_SDK_IMPORT}")

    installed_mjs = example_dir / JS_INSTALLED_SCRIPT
    if not installed_mjs.is_file():
        raise ConsumerFailure(f"js-consumer missing {JS_INSTALLED_SCRIPT} in {example_dir}")
    installed_text = installed_mjs.read_text(encoding="utf-8")
    _scan_forbidden_substrings(installed_mjs, installed_text)
    for spec in _js_import_specifiers(installed_text):
        if spec not in (JS_PACKAGE_NAME, "node:fs/promises", "node:module"):
            raise ConsumerFailure(f"js-consumer forbidden import specifier: {spec!r}")


C_ALLOWED_STDLIB_HEADERS = frozenset({
    "errno.h",
    "inttypes.h",
    "limits.h",
    "stdbool.h",
    "stddef.h",
    "stdint.h",
    "stdio.h",
    "stdlib.h",
    "string.h",
})
_C_INCLUDE_LINE_RE = re.compile(r"^\s*#\s*include\b(.*)$")
_C_ANGLE_INCLUDE_RE = re.compile(r"^\s*<(?P<header>[^<>\"\s]+)>\s*(?://.*|/\*.*\*/)?\s*$")


def check_c_static(example_dir: Path) -> None:
    main_c = example_dir / "main.c"
    if not main_c.is_file():
        raise ConsumerFailure(f"c-consumer missing main.c in {example_dir}")

    source_files = sorted(list(example_dir.rglob("*.c")) + list(example_dir.rglob("*.h")))
    saw_cipherrep_header = False
    for src_file in source_files:
        text = src_file.read_text(encoding="utf-8")
        _scan_forbidden_substrings(src_file, text)
        for line in text.splitlines():
            inc_match = _C_INCLUDE_LINE_RE.match(line)
            if not inc_match:
                continue
            angle = _C_ANGLE_INCLUDE_RE.match(inc_match.group(1))
            if not angle:
                raise ConsumerFailure(
                    f"c-consumer forbidden include directive in {src_file.name}: {line.strip()!r}"
                )
            header = angle.group("header")
            if "/" in header or "\\" in header or ".." in header:
                raise ConsumerFailure(
                    f"c-consumer forbidden path include in {src_file.name}: <{header}>"
                )
            if header == "cipherrep.h":
                if src_file == main_c:
                    saw_cipherrep_header = True
                continue
            if header not in C_ALLOWED_STDLIB_HEADERS:
                raise ConsumerFailure(
                    f"c-consumer forbidden header include in {src_file.name}: <{header}>"
                )
    if not saw_cipherrep_header:
        raise ConsumerFailure("c-consumer main.c must include <cipherrep.h>")


def check_js_tarball(tarball: Path) -> None:
    with tarfile.open(tarball) as tar:
        names = {m.name.removeprefix("package/") for m in tar.getmembers()}
    missing = sorted(set(WASM_RUNTIME_FILES) - names)
    if missing:
        raise ConsumerFailure(f"js package tarball is missing {missing}")
    extra = sorted(
        n for n in names
        if not n.startswith(("src/", "pkg/")) and n not in ("package.json", "README.md")
    )
    if extra:
        raise ConsumerFailure(f"js package tarball has unexpected files {extra}")


def check_python_wheel(wheel: Path, lib_name: str) -> None:
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
    required = {"cipherrep/__init__.py", "cipherrep/py.typed", f"cipherrep/_native/{lib_name}"}
    missing = sorted(required - names)
    if missing:
        raise ConsumerFailure(f"python wheel is missing {missing}")
    tests = sorted(n for n in names if Path(n).name.startswith("test_") or n.endswith("_test.py"))
    if tests:
        raise ConsumerFailure(f"python wheel ships test files {tests}")


def verify_installed_summary(stdout_text: str) -> None:
    expected = {
        "backend": "rust-wasm",
        "verify_presentation_code": "CAPABILITY_UNAVAILABLE",
    }
    try:
        data = json.loads(stdout_text)
    except ValueError as exc:
        raise ConsumerFailure(f"js installed package: stdout is not valid JSON: {exc}") from exc
    if data != expected:
        raise ConsumerFailure(f"js installed package: expected {expected!r}, got {data!r}")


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
    for gate_key in ("version_gate", "policy_binding", "freshness", "pipeline_status", "diversity_gate"):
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
        "lifecycle_replay_final_state": "revoked",
        "pipeline_status": "CONTINUE",
        "diversity_gate": "CONTINUE",
        "conversational_purged": True,
        "evidence_preserved": True,
        "d3_d4_blocked": True,
        "verify_presentation_code": "CAPABILITY_UNAVAILABLE",
        "validate_credential_code": "CAPABILITY_UNAVAILABLE",
    }
    if consumer_name == "js":
        expected_exact["backend"] = "rust-wasm"
    for key, want in expected_exact.items():
        if key not in data:
            raise ConsumerFailure(f"{consumer_name}: missing required summary field {key!r}")
        got = data[key]
        if type(got) is not type(want) or got != want:
            raise ConsumerFailure(f"{consumer_name}: field {key!r} expected {want!r}, got {got!r}")
    return data


def _make_external_tempdir(root: Path, consumer_name: str) -> tempfile.TemporaryDirectory[str]:
    try:
        return check_isolated_modules._make_external_tempdir(root, f"mod05-{consumer_name}")
    except check_isolated_modules.SetupError as exc:
        raise SetupError(str(exc)) from exc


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
    with _make_external_tempdir(root, "rust") as tmp_dir:
        tmp_path = Path(tmp_dir)
        consumer_dir = tmp_path / "rust-consumer"
        shutil.copytree(
            example_dir,
            consumer_dir,
            ignore=shutil.ignore_patterns("target", "Cargo.lock"),
        )
        try:
            bundle = package_rust_sdk.write_bundle(root, tmp_path / "dist")
        except check_isolated_modules.SetupError as exc:
            raise SetupError(f"rust sdk bundle: {exc}") from exc
        except check_isolated_modules.IsolationFailure as exc:
            raise ConsumerFailure(f"rust sdk bundle: {exc}") from exc
        with tarfile.open(bundle) as tar:
            tar.extractall(tmp_path / "sdk-bundle", filter="data")
        sdk_dir = tmp_path / "sdk-bundle" / bundle.name.removesuffix(".tar.gz") / "crates/cipherrep-sdk"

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
    project = root / "sdk" / "python"
    if not (project / "pyproject.toml").is_file():
        raise SetupError(f"missing Python SDK project at {project}")
    missing = [m for m in ("pip", "venv", "ensurepip") if importlib.util.find_spec(m) is None]
    if missing:
        raise SetupError(f"python consumer: {sys.executable} lacks {', '.join(missing)}")

    with _make_external_tempdir(root, "python") as tmp_dir:
        tmp_path = Path(tmp_dir)
        consumer_dir = tmp_path / "python-consumer"
        shutil.copytree(example_dir, consumer_dir, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))

        env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(tmp_path / "home"),
            "PIP_CONFIG_FILE": os.devnull,
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        dist = tmp_path / "dist"
        _run_cmd(
            [sys.executable, "-m", "pip", "wheel", "--no-index", "--no-deps",
             "--wheel-dir", str(dist), str(project)],
            tmp_path, {**env, "CIPHERREP_FFI_LIB": str(ffi_lib)}, "python wheel build",
        )
        wheels = list(dist.glob("*.whl"))
        if len(wheels) != 1:
            raise ConsumerFailure(f"python wheel build: expected one wheel, got {wheels}")
        check_python_wheel(wheels[0], default_ffi_lib_name())

        venv = tmp_path / "venv"
        _run_cmd([sys.executable, "-m", "venv", str(venv)], tmp_path, env, "python venv")
        python = venv / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
        _run_cmd(
            [str(python), "-m", "pip", "install", "--no-index", "--no-deps", str(wheels[0])],
            tmp_path, env, "python wheel install",
        )
        # No PYTHONPATH or CIPHERREP_FFI_LIB: only the installed wheel is visible.
        run_env = {"PATH": env["PATH"]}
        proc = _run_cmd([str(python), "-I", str(consumer_dir / "consumer.py")], consumer_dir, run_env, "python run")
        return verify_consumer_summary("python", proc.stdout)


def build_go_pkgconfig(consumer_dir: Path, tmp_path: Path, ffi_lib: Path, env: dict[str, str]) -> None:
    """Build and run the Go consumer against an installed prefix, with no CGO_LDFLAGS."""
    if sys.platform != "linux" or shutil.which("pkg-config") is None:
        raise SetupError("go consumer: the cipherrep_pkgconfig build needs Linux and pkg-config")
    prefix = tmp_path / "prefix"
    try:
        # This build links the shared library: no static archive or static-link flags.
        install_native.install(prefix, ffi_lib.parent, "", "prebuilt", shared_only=True)
    except (install_native.SetupError, OSError) as exc:
        raise SetupError(f"go consumer: native install: {exc}") from exc
    env = {k: v for k, v in env.items() if k != "CGO_LDFLAGS"}
    env["PKG_CONFIG_PATH"] = str(prefix / "lib" / "pkgconfig")
    bin_path = tmp_path / "cipherrep-go-consumer-pkgconfig"
    _run_cmd(
        ["go", "build", "-mod=vendor", "-tags", "cipherrep_pkgconfig", "-o", str(bin_path), "."],
        consumer_dir, env, "go pkg-config build",
    )
    run_env = {"PATH": env.get("PATH", ""), "LD_LIBRARY_PATH": str(prefix / "lib")}
    proc = _run_cmd([str(bin_path)], consumer_dir, run_env, "go pkg-config run")
    verify_consumer_summary("go", proc.stdout)


def run_go_consumer(root: Path, ffi_lib: Path) -> dict[str, object]:
    example_dir = root / "examples" / "go-consumer"
    check_go_static(example_dir)
    go_sdk_src = root / "sdk" / "go" / "cipherrep"
    if not go_sdk_src.is_dir():
        raise SetupError(f"missing Go SDK module at {go_sdk_src}")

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
        env.update({"CGO_ENABLED": "1", "GOFLAGS": "", "GOPROXY": "off", "GOWORK": "off"})
        env["CGO_LDFLAGS"] = f"-L{lib_dir} -lcipherrep_ffi -Wl,-rpath,{lib_dir}"
        bin_name = "cipherrep-go-consumer.exe" if sys.platform == "win32" else "cipherrep-go-consumer"
        bin_path = tmp_path / bin_name
        # Vendoring keeps only package directories, so this fails if the module
        # needs a file from outside itself.
        _run_cmd(["go", "mod", "vendor"], consumer_dir, env, "go vendor")
        _run_cmd(["go", "build", "-mod=vendor", "-o", str(bin_path), "."], consumer_dir, env, "go build")
        proc = _run_cmd([str(bin_path)], consumer_dir, {"PATH": env.get("PATH", "")}, "go run")
        build_go_pkgconfig(consumer_dir, tmp_path, ffi_lib, env)
        return verify_consumer_summary("go", proc.stdout)


def run_js_consumer(root: Path, _ffi_lib: Path) -> dict[str, object]:
    example_dir = root / "examples" / "js-consumer"
    check_js_static(example_dir)
    sdk_dir = root / "sdk" / "wasm-ts"
    for rel in WASM_RUNTIME_FILES:
        if not (sdk_dir / rel).is_file():
            raise SetupError(f"missing sdk/wasm-ts/{rel}; see sdk/wasm-ts/README.md for the WASM build")

    with _make_external_tempdir(root, "js") as tmp_dir:
        tmp_path = Path(tmp_dir)
        consumer_dir = tmp_path / "examples" / "js-consumer"
        shutil.copytree(example_dir, consumer_dir, ignore=shutil.ignore_patterns("node_modules"))

        env = {"PATH": os.environ.get("PATH", "")}
        npm_env = {
            **env,
            "HOME": str(tmp_path / "home"),
            "npm_config_cache": str(tmp_path / "npm-cache"),
            "npm_config_update_notifier": "false",
        }
        pack_dir = tmp_path / "pack"
        pack_dir.mkdir()
        _run_cmd(
            ["npm", "pack", "--offline", "--pack-destination", str(pack_dir)],
            sdk_dir, npm_env, "js pack",
        )
        tarballs = list(pack_dir.glob("*.tgz"))
        if len(tarballs) != 1:
            raise ConsumerFailure(f"js pack: expected one tarball, got {tarballs}")
        check_js_tarball(tarballs[0])
        (consumer_dir / "package.json").write_text('{"private": true}\n', encoding="utf-8")
        _run_cmd(
            ["npm", "install", "--offline", "--no-audit", "--no-fund", str(tarballs[0])],
            consumer_dir, npm_env, "js install",
        )
        # consumer.mjs imports by relative path; give it the installed files only.
        shutil.copytree(consumer_dir / "node_modules" / JS_PACKAGE_NAME, tmp_path / "sdk" / "wasm-ts")

        proc = _run_cmd(["node", str(consumer_dir / "consumer.mjs")], consumer_dir, env, "js run")
        summary = verify_consumer_summary("js", proc.stdout)
        installed = _run_cmd(
            ["node", str(consumer_dir / JS_INSTALLED_SCRIPT)], consumer_dir, env, "js installed run"
        )
        verify_installed_summary(installed.stdout)
        return summary


def run_c_consumer(root: Path, ffi_lib: Path) -> dict[str, object]:
    example_dir = root / "examples" / "c-consumer"
    check_c_static(example_dir)
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if sys.platform != "linux" or shutil.which("pkg-config") is None or cc is None:
        raise SetupError("c consumer: requires Linux, pkg-config, and a C11 compiler")

    with _make_external_tempdir(root, "c") as tmp_dir:
        tmp_path = Path(tmp_dir)
        consumer_dir = tmp_path / "c-consumer"
        shutil.copytree(example_dir, consumer_dir)

        prefix = tmp_path / "prefix"
        try:
            install_native.install(prefix, ffi_lib.parent, "", "prebuilt", shared_only=True)
        except (install_native.SetupError, OSError) as exc:
            raise SetupError(f"c consumer: native install: {exc}") from exc

        base_path = os.environ.get("PATH", "")
        pkg_env = {"PATH": base_path, "PKG_CONFIG_PATH": str(prefix / "lib" / "pkgconfig")}
        cflags_proc = _run_cmd(
            ["pkg-config", "--cflags", "cipherrep"], consumer_dir, pkg_env, "c pkg-config cflags"
        )
        libs_proc = _run_cmd(
            ["pkg-config", "--libs", "cipherrep"], consumer_dir, pkg_env, "c pkg-config libs"
        )
        cflags = shlex.split(cflags_proc.stdout)
        libs = shlex.split(libs_proc.stdout)

        bin_path = tmp_path / "cipherrep-c-consumer"
        build_env = {"PATH": base_path}
        _run_cmd(
            [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", *cflags, "main.c", *libs, "-o", str(bin_path)],
            consumer_dir,
            build_env,
            "c build",
        )
        run_env = {"PATH": base_path, "LD_LIBRARY_PATH": str(prefix / "lib")}
        proc = _run_cmd([str(bin_path)], consumer_dir, run_env, "c run")
        return verify_consumer_summary("c", proc.stdout)


RUNNERS = {
    "rust": run_rust_consumer,
    "python": run_python_consumer,
    "go": run_go_consumer,
    "js": run_js_consumer,
    "c": run_c_consumer,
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
    needs_ffi = any(c in ("python", "go", "c") for c in consumers)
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
        help="comma-separated subset of consumers to verify (rust,python,go,js,c)",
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
        backend = f" backend={summary['backend']}" if name == "js" else ""
        print(
            f"PASS [{name}] mode={summary['mode']}{backend} "
            f"pipeline={summary['pipeline_status']} "
            f"diversity={summary['diversity_gate']} "
            f"d3_d4_blocked={summary['d3_d4_blocked']} "
            f"evidence_preserved={summary['evidence_preserved']}"
        )
    print(f"PASS: verified {len(selected)}/{len(selected)} external consumer(s) in isolated temp directories")
    return 0


if __name__ == "__main__":
    sys.exit(main())
