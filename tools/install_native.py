#!/usr/bin/env python3
"""Install the CipherRep C ABI into a local prefix (stdlib only, Linux only).

PROVISIONAL / NONCRYPTOGRAPHIC. UNLICENSED: the installed files are for local
use and are not for redistribution. Nothing is downloaded or published.

Writes under --prefix:
  include/cipherrep.h
  lib/libcipherrep_ffi.so, lib/libcipherrep_ffi.a
  lib/pkgconfig/cipherrep.pc
  lib/cmake/CipherRep/CipherRepConfig.cmake, CipherRepConfigVersion.cmake
  share/cipherrep/LICENSE-STATUS, THIRD-PARTY-NOTICES.md, manifest.json

The .pc and CMake files locate the libraries relative to themselves, so the
prefix can be moved.

Exit codes: 0 pass; 1 build failure; 2 setup/usage error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHARED_LIB = "libcipherrep_ffi.so"
STATIC_LIB = "libcipherrep_ffi.a"
NATIVE_LIBS_RE = re.compile(r"native-static-libs:[ \t]*(.*)")

LICENSE_STATUS = """UNLICENSED, not for redistribution.
No license has been selected by the owner.
CipherRep is a PROVISIONAL, NONCRYPTOGRAPHIC reference protocol.
"""

# Before 1.0 only the same minor version is treated as compatible.
CMAKE_VERSION_FILE = """set(PACKAGE_VERSION "@VERSION@")
if(PACKAGE_FIND_VERSION VERSION_GREATER PACKAGE_VERSION)
  set(PACKAGE_VERSION_COMPATIBLE FALSE)
elseif(PACKAGE_FIND_VERSION AND NOT PACKAGE_FIND_VERSION MATCHES "^@MAJOR_MINOR_RE@([.]|$)")
  set(PACKAGE_VERSION_COMPATIBLE FALSE)
else()
  set(PACKAGE_VERSION_COMPATIBLE TRUE)
  if(PACKAGE_FIND_VERSION VERSION_EQUAL PACKAGE_VERSION)
    set(PACKAGE_VERSION_EXACT TRUE)
  endif()
endif()
"""


class SetupError(Exception):
    """Setup, usage or environment error (exit 2)."""


class BuildFailure(Exception):
    """Cargo build failure (exit 1)."""


def workspace_version() -> str:
    doc = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    return str(doc["workspace"]["package"]["version"])


def _artifact_dir(messages: str) -> Path:
    """Directory holding both libraries, as named by cargo's JSON build messages."""
    for line in messages.splitlines():
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        if not isinstance(doc, dict) or doc.get("reason") != "compiler-artifact":
            continue
        if doc.get("target", {}).get("name") != "cipherrep_ffi":
            continue
        paths = {Path(f).name: Path(f) for f in doc.get("filenames", [])}
        if SHARED_LIB in paths and STATIC_LIB in paths:
            if paths[SHARED_LIB].parent == paths[STATIC_LIB].parent:
                return paths[SHARED_LIB].parent
    raise BuildFailure(f"cargo did not report {SHARED_LIB} and {STATIC_LIB}")


def build_ffi(profile: str) -> tuple[str, Path]:
    """Build cipherrep-ffi.

    Returns the libraries its static archive needs and the directory cargo wrote
    the libraries to.
    """
    cmd = ["cargo", "rustc", "-p", "cipherrep-ffi", "--lib", "--locked", "--offline"]
    cmd.append("--message-format=json-render-diagnostics")
    # The flags are parsed from stderr, so CARGO_TERM_COLOR must not reach them.
    cmd += ["--color", "never"]
    if profile == "release":
        cmd.append("--release")
    cmd += ["--", "--print", "native-static-libs"]
    try:
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise SetupError(f"cannot run cargo: {exc}") from exc
    if proc.returncode != 0:
        raise BuildFailure(f"{' '.join(cmd)} failed:\n{proc.stderr.strip()}")
    found = NATIVE_LIBS_RE.findall(proc.stderr)
    if not found:
        raise BuildFailure(f"cargo did not report native-static-libs:\n{proc.stderr.strip()}")
    return found[-1].strip(), _artifact_dir(proc.stdout)


def _write(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Replace rather than truncate: a running process may have the old file
    # mapped, and an existing symlink must not be written through.
    path.unlink(missing_ok=True)
    path.write_bytes(data)
    path.chmod(mode)


def _render(template: str, values: dict[str, str]) -> bytes:
    text = (ROOT / "sdk/c/packaging" / template).read_text(encoding="utf-8")
    for key, value in values.items():
        text = text.replace(f"@{key}@", value)
    return text.encode("utf-8")


def install(
    prefix: Path, lib_dir: Path, native_libs: str, profile: str, *, shared_only: bool = False
) -> Path:
    """Write the prefix and return the manifest path.

    shared_only needs no static archive, and leaves out it and the CMake files,
    which name it.
    """
    for name in (SHARED_LIB,) if shared_only else (SHARED_LIB, STATIC_LIB):
        if not (lib_dir / name).is_file():
            raise SetupError(f"missing {name} in {lib_dir}")
    version = workspace_version()
    major_minor = ".".join(version.split(".")[:2])
    version_file = CMAKE_VERSION_FILE.replace("@VERSION@", version).replace(
        "@MAJOR_MINOR_RE@", major_minor.replace(".", "[.]")
    )

    files: dict[str, tuple[bytes, int]] = {
        "include/cipherrep.h": ((ROOT / "sdk/c/cipherrep.h").read_bytes(), 0o644),
        f"lib/{SHARED_LIB}": ((lib_dir / SHARED_LIB).read_bytes(), 0o755),
        "lib/pkgconfig/cipherrep.pc": (
            _render("cipherrep.pc.in", {"VERSION": version, "LIBS_PRIVATE": native_libs}),
            0o644,
        ),
        "share/cipherrep/LICENSE-STATUS": (LICENSE_STATUS.encode("utf-8"), 0o644),
        "share/cipherrep/THIRD-PARTY-NOTICES.md": (
            (ROOT / "THIRD-PARTY-NOTICES.md").read_bytes(),
            0o644,
        ),
    }
    if not shared_only:
        config = _render(
            "CipherRepConfig.cmake.in",
            {"STATIC_LINK_LIBRARIES": ";".join(native_libs.split())},
        )
        files[f"lib/{STATIC_LIB}"] = ((lib_dir / STATIC_LIB).read_bytes(), 0o644)
        files["lib/cmake/CipherRep/CipherRepConfig.cmake"] = (config, 0o644)
        files["lib/cmake/CipherRep/CipherRepConfigVersion.cmake"] = (
            version_file.encode("utf-8"),
            0o644,
        )
    manifest = {
        "name": "cipherrep",
        "version": version,
        "status": "PROVISIONAL / NONCRYPTOGRAPHIC",
        "license": "UNLICENSED",
        "redistribution": "not permitted",
        "profile": profile,
        "sha256": {rel: hashlib.sha256(data).hexdigest() for rel, (data, _) in files.items()},
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    files["share/cipherrep/manifest.json"] = (manifest_bytes, 0o644)

    for rel, (data, mode) in files.items():
        _write(prefix / rel, data, mode)
    return prefix / "share/cipherrep/manifest.json"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Install the CipherRep C ABI into a local prefix.")
    ap.add_argument("--prefix", required=True, help="install prefix directory")
    ap.add_argument("--profile", choices=("release", "debug"), default="release")
    ap.add_argument(
        "--lib-dir",
        help=f"directory holding prebuilt {SHARED_LIB} and {STATIC_LIB} (skips the build)",
    )
    ap.add_argument(
        "--native-static-libs",
        help="with --lib-dir: flags the static archive needs, written as =FLAGS (default: ask cargo)",
    )
    args = ap.parse_args(argv)

    if sys.platform != "linux":
        print(f"install_native.py: only Linux is handled, not {sys.platform!r}", file=sys.stderr)
        return 2
    if args.native_static_libs is not None and not args.lib_dir:
        print("install_native.py: --native-static-libs requires --lib-dir", file=sys.stderr)
        return 2

    prefix = Path(args.prefix).resolve()
    try:
        native_libs, built_dir = args.native_static_libs, None
        if native_libs is None:
            native_libs, built_dir = build_ffi(args.profile)
        if args.lib_dir:
            lib_dir, profile = Path(args.lib_dir).resolve(), "prebuilt"
        else:
            lib_dir, profile = built_dir, args.profile
        manifest = install(prefix, lib_dir, native_libs, profile)
    except (SetupError, OSError) as exc:
        print(f"SETUP ERROR: {exc}", file=sys.stderr)
        return 2
    except BuildFailure as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print(f"Installed CipherRep C ABI to {prefix} (UNLICENSED, PROVISIONAL / NONCRYPTOGRAPHIC)")
    print(f"Manifest: {manifest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
