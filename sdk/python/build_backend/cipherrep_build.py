"""In-tree PEP 517 wheel backend for the CipherRep Python binding (stdlib only).

PROVISIONAL / NONCRYPTOGRAPHIC, UNLICENSED. The wheel bundles the native
library for the platform that built it. It makes no manylinux claim.

The library is CIPHERREP_FFI_LIB when set, otherwise a release build of
cipherrep-ffi from the surrounding workspace. sdist and editable installs are
not provided.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import sysconfig
import tomllib
import zipfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
PACKAGE = "cipherrep"
NOTICES = "THIRD-PARTY-NOTICES.md"


def _library_name() -> str:
    # Must match the names cipherrep._ffi looks for.
    if sys.platform == "darwin":
        return "libcipherrep_ffi.dylib"
    if sys.platform == "win32":
        return "cipherrep_ffi.dll"
    return "libcipherrep_ffi.so"


def _find_up(relative: str) -> Path:
    for parent in PROJECT.parents:
        if (parent / relative).exists():
            return parent / relative
    raise RuntimeError(f"cannot find {relative} above {PROJECT}; build from a repository checkout")


def _built_library(messages: str) -> Path:
    """The shared library, at the path cargo's JSON build messages name."""
    for line in messages.splitlines():
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        if not isinstance(doc, dict) or doc.get("reason") != "compiler-artifact":
            continue
        if doc.get("target", {}).get("name") != "cipherrep_ffi":
            continue
        for filename in doc.get("filenames", []):
            if Path(filename).name == _library_name():
                return Path(filename)
    raise RuntimeError(f"cargo did not report {_library_name()}")


def _native_library() -> Path:
    override = os.environ.get("CIPHERREP_FFI_LIB")
    if override:
        library = Path(override).resolve()
        if not library.is_file():
            raise RuntimeError(f"CIPHERREP_FFI_LIB does not exist: {library}")
        return library
    root = _find_up("crates/cipherrep-ffi").parents[1]
    command = ["cargo", "build", "--release", "--locked", "--offline", "-p", "cipherrep-ffi"]
    # Cargo settings can move the output, so take its path from cargo itself.
    command.append("--message-format=json-render-diagnostics")
    built = subprocess.run(command, cwd=root, check=True, stdout=subprocess.PIPE, text=True)
    library = _built_library(built.stdout)
    if not library.is_file():
        raise RuntimeError(f"cargo build did not produce {library}")
    return library


def _metadata(project: dict) -> bytes:
    lines = [
        "Metadata-Version: 2.1",
        f"Name: {project['name']}",
        f"Version: {project['version']}",
        f"Summary: {project['description']}",
        f"License: {project['license']['text']}",
        f"Requires-Python: {project['requires-python']}",
        *(f"Classifier: {classifier}" for classifier in project["classifiers"]),
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def _record_line(name: str, data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
    return f"{name},sha256={digest.decode('ascii')},{len(data)}"


def get_requires_for_build_wheel(config_settings=None) -> list[str]:
    return []


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None) -> str:
    project = tomllib.loads((PROJECT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    dist_info = f"{project['name']}-{project['version']}.dist-info"
    platform = sysconfig.get_platform().replace("-", "_").replace(".", "_")
    tag = f"py3-none-{platform}"

    files: dict[str, bytes] = {}
    for source in sorted((PROJECT / PACKAGE).rglob("*.py")):
        if source.name.startswith("test_") or source.name.endswith("_test.py"):
            continue
        files[source.relative_to(PROJECT).as_posix()] = source.read_bytes()
    files[f"{PACKAGE}/py.typed"] = (PROJECT / PACKAGE / "py.typed").read_bytes()
    files[f"{PACKAGE}/_native/{_library_name()}"] = _native_library().read_bytes()
    files[f"{dist_info}/METADATA"] = _metadata(project)
    files[f"{dist_info}/WHEEL"] = (
        f"Wheel-Version: 1.0\nGenerator: cipherrep_build\nRoot-Is-Purelib: false\nTag: {tag}\n"
    ).encode("utf-8")
    files[f"{dist_info}/{NOTICES}"] = _find_up(NOTICES).read_bytes()

    record = f"{dist_info}/RECORD"
    lines = [_record_line(name, data) for name, data in files.items()]
    files[record] = ("\n".join([*lines, f"{record},,"]) + "\n").encode("utf-8")

    filename = f"{project['name']}-{project['version']}-{tag}.whl"
    with zipfile.ZipFile(Path(wheel_directory) / filename, "w") as wheel:
        for name, data in files.items():
            info = zipfile.ZipInfo(name)  # fixed timestamp, so rebuilds match
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            wheel.writestr(info, data)
    return filename


def build_sdist(sdist_directory, config_settings=None) -> str:
    raise RuntimeError("cipherrep has no sdist: build the wheel from a repository checkout")
