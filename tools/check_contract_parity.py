#!/usr/bin/env python3
"""Contract to binding parity check (noncryptographic, stdlib only).

validate_sdk_contracts.py reads no binding source. This tool compares the operations in
sdk/contracts/contract.v0.json with the public functions each binding declares, by name
only; it does not compare parameter or result shapes.

`symbols` maps an operation to the names that implement it per target. `helperSymbols`
lists the other public names per target. Findings:
  * a declared name is not in the binding's source
  * a public name in the source is in neither list, or a name is in both
  * lib.rs has an inline `pub mod` that RUST_INLINE_MODS does not list with that body
  * index.mjs has an `export *`, whose names are not read
  * an operation has no rust symbol
  * a target doc row says "not implemented" for an operation with a symbol, or does not
    say it for an operation without one (the evm stub is not checked for this)
  * the C header and the Rust FFI exports differ, or index.mjs and index.d.ts differ
  * the refapp SDK_CONTRACT_VERSION literal differs from contractVersion
An unreadable source or an empty extraction is a finding.

Usage: python3 -I tools/check_contract_parity.py [--root DIR]
Exit: 0 pass, 1 findings.
"""
import argparse
import ast
import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUST_LIB = "crates/cipherrep-sdk/src/lib.rs"
C_HEADER = "sdk/c/cipherrep.h"
FFI_SRC = "crates/cipherrep-ffi/src"
PYTHON_INIT = "sdk/python/cipherrep/__init__.py"
GO_DIR = "sdk/go/cipherrep"
WASM_JS = "sdk/wasm-ts/src/index.mjs"
WASM_DTS = "sdk/wasm-ts/src/index.d.ts"
EVM_SOL = "sdk/evm/ICipherRepVerifier.sol"
RUNNER = "crates/cipherrep-refapp/src/runner.rs"
# Inline public modules of lib.rs that are outside the contract, with the whole body each may have.
RUST_INLINE_MODS = {
    "strict_json": "pub use crate::json::{JsonValue as StrictJson, parse_strict_json};",
}


def _load_validator():
    spec = importlib.util.spec_from_file_location("validate_sdk_contracts",
                                                  ROOT / "tools" / "validate_sdk_contracts.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


vc = _load_validator()


def read(root, rel, findings):
    try:
        return (root / rel).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        findings.append(f"{rel}: unreadable: {exc}")
        return ""


def strip_comments(text):
    return re.sub(r"/\*.*?\*/|//[^\n]*", " ", text, flags=re.S)


def block_body(text, start):
    """Text between the brace that ends just before start and its match."""
    depth = 1
    for i in range(start, len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if not depth:
            return text[start:i]
    return text[start:]


def rust_names(root, findings):
    text = read(root, RUST_LIB, findings)
    # Column 0 only: methods are wrappers around these free functions.
    names = set(re.findall(r"^pub (?:async )?(?:const )?(?:unsafe )?fn (\w+)", text, re.M))
    for body in re.findall(r"^pub use ([^;]+);", text, re.M):
        leaves = re.split(r"[{},]", body) if "{" in body else [body]
        for leaf in leaves:
            name = leaf.split(" as ")[-1].split("::")[-1].strip()
            if re.fullmatch(r"[a-z_]\w*", name):
                names.add(name)
    code = strip_comments(text)
    for m in re.finditer(r"^(?:#\[[^\]]*\]\s*)*pub mod (\w+)\s*\{", code, re.M):
        body = " ".join(block_body(code, m.end()).split())
        if RUST_INLINE_MODS.get(m[1]) != body:
            findings.append(f"{RUST_LIB}: inline pub mod {m[1]} is not listed in RUST_INLINE_MODS"
                            " with this body")
    return names


def c_names(root, findings):
    header = set(re.findall(r"\b(cr_\w+)\s*\(", strip_comments(read(root, C_HEADER, findings))))
    exports = set()
    for path in sorted((root / FFI_SRC).glob("*.rs")):
        source = read(root, path.relative_to(root).as_posix(), findings)
        exports.update(re.findall(r'extern "C" fn (cr_\w+)', source))
    for name in sorted(header - exports):
        findings.append(f"{C_HEADER}: {name} has no export in {FFI_SRC}")
    for name in sorted(exports - header):
        findings.append(f"{FFI_SRC}: {name} is not declared in {C_HEADER}")
    return header


def python_names(root, findings):
    try:
        tree = ast.parse(read(root, PYTHON_INIT, findings))
    except SyntaxError as exc:
        findings.append(f"{PYTHON_INIT}: does not parse: {exc}")
        return set()
    names = {n.name for n in tree.body
             if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and not n.name.startswith("_")}
    exported = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "__all__" for t in node.targets):
            exported = set(ast.literal_eval(node.value))
    for name in sorted(names - exported):
        findings.append(f"{PYTHON_INIT}: public function {name} is not in __all__")
    # An imported or assigned name is public too. Lower case marks a function.
    return names | {name for name in exported if name[:1].islower()}


def go_names(root, findings):
    names = set()
    for path in sorted((root / GO_DIR).glob("*.go")):
        if path.name.endswith("_test.go"):
            continue
        source = read(root, path.relative_to(root).as_posix(), findings)
        names.update(re.findall(r"^func (?:\([^)]*\) )?([A-Z]\w*)[(\[]", source, re.M))
    return names


def wasm_names(root, findings):
    declared = r"^export (?:declare )?(?:async )?function (\w+)"
    # Lower case marks a function value; constants start upper case.
    variable = r"^export (?:declare )?(?:const|let|var) ([a-z]\w*)"
    js = strip_comments(read(root, WASM_JS, findings))
    names = set(re.findall(declared, js, re.M)) | set(re.findall(variable, js, re.M))
    if re.search(r"^export\s*\*", js, re.M):
        findings.append(f"{WASM_JS}: `export *` hides the exported names; list them")
    for body in re.findall(r"^export \{([^}]*)\}", js, re.M):
        for leaf in body.split(","):
            name = leaf.split(" as ")[-1].strip()
            # Functions are camelCase; classes and constants start upper case.
            if name[:1].islower():
                names.add(name)
    dts = strip_comments(read(root, WASM_DTS, findings))
    types = set(re.findall(declared, dts, re.M)) | set(re.findall(variable, dts, re.M))
    for name in sorted(names - types):
        findings.append(f"{WASM_DTS}: missing declaration for {name}")
    for name in sorted(types - names):
        findings.append(f"{WASM_JS}: {name} is declared in index.d.ts but not exported")
    return names


def evm_names(root, findings):
    return set(re.findall(r"\bfunction (\w+)\s*\(", strip_comments(read(root, EVM_SOL, findings))))


EXTRACTORS = {
    "rust": (RUST_LIB, rust_names),
    "c-abi": (C_HEADER, c_names),
    "python": (PYTHON_INIT, python_names),
    "go": (GO_DIR, go_names),
    "wasm-typescript": (WASM_JS, wasm_names),
    "evm": (EVM_SOL, evm_names),
}


def check_symbols(root, contract, findings):
    op_ids = [op.get("id") for op in contract.get("operations", [])]
    symbols = contract.get("symbols", {})
    helpers = contract.get("helperSymbols", {})
    for oid in sorted(set(symbols) - set(op_ids)):
        findings.append(f"{vc.CONTRACT_REL}: symbols names unknown operation {oid!r}")
    for tgt in sorted(({t for per in symbols.values() for t in per} | set(helpers)) - set(EXTRACTORS)):
        findings.append(f"{vc.CONTRACT_REL}: unknown symbol target {tgt!r}")
    for oid in op_ids:
        if not symbols.get(oid, {}).get("rust"):
            findings.append(f"{vc.CONTRACT_REL}: operation {oid} has no rust symbol")

    for target, (source, extract) in EXTRACTORS.items():
        found = extract(root, findings)
        if not found:
            findings.append(f"{source}: no public names extracted for {target}")
            continue
        operation = {name for per in symbols.values() for name in per.get(target, [])}
        helper = set(helpers.get(target, []))
        for name in sorted(operation - found):
            findings.append(f"{source}: declared operation symbol {name} not found")
        for name in sorted(helper - found):
            findings.append(f"{source}: stale helper symbol {name}")
        for name in sorted(operation & helper):
            findings.append(f"{vc.CONTRACT_REL}: {target} name {name} is both a symbol and a helper")
        for name in sorted(found - operation - helper):
            findings.append(f"{source}: public name {name} is not in symbols or helperSymbols")

    for target, fname in vc.TARGETS.items():
        if target == "evm":
            continue
        rel = f"{vc.TARGET_DIR_REL}/{fname}"
        rows = {m.group(1): m.group(2) for m in vc.ROW_RE.finditer(read(root, rel, findings))}
        for oid in op_ids:
            missing = not symbols.get(oid, {}).get(target)
            if missing != ("not implemented" in rows.get(oid, "")):
                want = "must" if missing else "must not"
                findings.append(f"{rel}: row for `{oid}` {want} say 'not implemented'")


def check_refapp_version(root, contract, findings):
    # refapp does not read the contract at build time, so its literal is compared here.
    found = re.findall(r'^pub const SDK_CONTRACT_VERSION: &str = "([^"]*)";',
                       read(root, RUNNER, findings), re.M)
    want = contract.get("contractVersion")
    if found != [want]:
        findings.append(f"{RUNNER}: SDK_CONTRACT_VERSION {found} does not equal contractVersion {want!r}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument("--root", default=str(ROOT), help="repository root to check")
    root = Path(parser.parse_args(argv).root).resolve()
    findings = []
    contract = vc.load_json(root / vc.CONTRACT_REL, vc.CONTRACT_REL, findings)
    if contract is not None:
        check_symbols(root, contract, findings)
        check_refapp_version(root, contract, findings)
    for f in findings:
        print(f"FINDING: {f}")
    print(f"checked contract parity; {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
