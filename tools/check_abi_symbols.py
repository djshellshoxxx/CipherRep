#!/usr/bin/env python3
"""Symbol-set check of a built libcipherrep_ffi against the header and bindings (stdlib only).

tools/check_ffi_header.py compares the header with the Rust source. This covers the artifacts:
  - the library's defined dynamic symbols equal the header prototypes, both directions
  - every function sdk/python/cipherrep and sdk/go/cipherrep reference is in the library

Symbols are read with `nm -D`, so the library has to be an ELF shared object (Linux).
It compares names only, not signatures, and says nothing about the ABI version value.

Usage: python3 -I tools/check_abi_symbols.py --lib PATH [--header PATH] [--root DIR]
Exit: 0 pass, 1 findings, 2 setup error.
"""
import argparse
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY_PACKAGE = "sdk/python/cipherrep"
GO_MODULE = "sdk/go/cipherrep"


class Fatal(Exception):
    pass


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    # ctypes.Structure and dataclasses look their module up by name.
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


header_check = _load("check_ffi_header", ROOT / "tools" / "check_ffi_header.py")


def library_symbols(lib):
    try:
        proc = subprocess.run(["nm", "-D", "--defined-only", str(lib)],
                              capture_output=True, text=True, check=False)
    except OSError as exc:
        raise Fatal(f"cannot run nm: {exc}")
    if proc.returncode != 0:
        raise Fatal(f"nm failed on {lib}: {proc.stderr.strip()}")
    return {line.split()[-1].split("@")[0] for line in proc.stdout.splitlines() if line.strip()}


class _Function:
    argtypes = ()
    restype = None

    def __init__(self, result=0):
        self.result = result

    def __call__(self, *args):
        return self.result


class _Recorder:
    """Stands in for the CDLL so that _ffi binds by itself, loops and f-strings included."""

    def __init__(self, abi_version):
        self.functions = {"cr_abi_version": _Function(abi_version)}

    def __getattr__(self, name):
        return self.functions.setdefault(name, _Function())


def python_references(root):
    package = Path(root) / PY_PACKAGE
    ffi = _load("_cipherrep_ffi_under_check", package / "_ffi.py")
    recorder = _Recorder(ffi.CR_ABI_VERSION)
    ffi._bind(recorder, Path("recorder"))
    names = set(recorder.functions)
    for path in package.glob("*.py"):
        if not path.name.startswith("test_"):
            names.update(re.findall(r"\blib\.(cr_\w+)", path.read_text(encoding="utf-8")))
    return names


def go_references(root):
    names = set()
    for path in (Path(root) / GO_MODULE).glob("*.go"):
        if path.name.endswith("_test.go"):
            continue
        # C.cr_*_t are types; every other C.cr_* is a function.
        names.update(n for n in re.findall(r"\bC\.(cr_\w+)", path.read_text(encoding="utf-8"))
                     if not n.endswith("_t"))
    return names


def check(lib, root=ROOT, header=None):
    """Return (findings, (header functions, library symbols, Python names, Go names))."""
    root = Path(root)
    header = Path(header) if header else root / header_check.HEADER
    findings = []
    try:
        declared = set(header_check.parse_header(header.read_text(encoding="utf-8"), findings)[1])
        python = python_references(root)
        go = go_references(root)
    except (OSError, UnicodeDecodeError, SyntaxError, AttributeError) as exc:
        raise Fatal(f"cannot read input: {exc!r}")
    exported = library_symbols(lib)

    for label, parsed in (("header functions", declared), ("library symbols", exported),
                          ("Python references", python), ("Go references", go)):
        if not parsed:
            findings.append(f"parsed no {label}")
    for name in sorted(declared - exported):
        findings.append(f"symbol {name}: declared in the header, missing from the library")
    for name in sorted(exported - declared):
        findings.append(f"symbol {name}: exported by the library, not declared in the header")
    for label, names in ((PY_PACKAGE, python), (GO_MODULE, go)):
        for name in sorted(names - exported):
            findings.append(f"symbol {name}: referenced by {label}, missing from the library")
    return findings, (len(declared), len(exported), len(python), len(go))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Built library versus header and binding symbol check.")
    ap.add_argument("--lib", required=True, help="built libcipherrep_ffi shared object")
    ap.add_argument("--header", help="default: sdk/c/cipherrep.h under --root")
    ap.add_argument("--root", default=str(ROOT))
    args = ap.parse_args(argv)
    try:
        findings, counts = check(args.lib, args.root, args.header)
    except Fatal as exc:
        print(f"check_abi_symbols.py: {exc}", file=sys.stderr)
        return 2
    for finding in findings:
        print(f"FAIL {finding}")
    print("check_abi_symbols: %d header function(s), %d symbol(s), %d Python and %d Go reference(s), "
          "%d finding(s)" % (*counts, len(findings)))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
