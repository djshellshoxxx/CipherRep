#!/usr/bin/env python3
"""Drift check between sdk/c/cipherrep.h and the Rust C ABI (stdlib only).

The header is written by hand, and the C harness only compiles what it calls. Compared:
  - exported functions (#[no_mangle] extern "C") and header prototypes: both directions,
    parameter types in order and return type
  - #[repr(C)] structs and header struct definitions: both directions, field names, types and order;
    opaque header typedefs need a Rust struct of the matching name
  - CR_* constants: every Rust `pub const CR_*` is #defined with the same value; header-only
    defines must be CR_ERR_* or CR_STATUS_*
  - CR_ERR_* numbers against contract.v0.json order and cipherrep-sdk error.rs, and CR_STATUS_*
    against error.rs
CrFooBar maps to cr_foo_bar_t. A Rust u8 may be declared `bool` in C. Declarations the parser
does not understand are findings, as is parsing nothing.

Usage: python3 -I tools/check_ffi_header.py [--root DIR]
Exit: 0 pass, 1 findings, 2 setup error.
"""
import argparse
import importlib.util
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADER = "sdk/c/cipherrep.h"
FFI_SRC = "crates/cipherrep-ffi/src"
CONTRACT = "sdk/contracts/contract.v0.json"
SDK_ERROR = "crates/cipherrep-sdk/src/error.rs"
C_TYPES = {
    "void": "c_void", "char": "c_char", "bool": "bool", "size_t": "usize",
    "uint8_t": "u8", "uint16_t": "u16", "uint32_t": "u32", "uint64_t": "u64",
    "int8_t": "i8", "int16_t": "i16", "int32_t": "i32", "int64_t": "i64",
}


def _load_boundaries():
    spec = importlib.util.spec_from_file_location("check_module_boundaries",
                                                  ROOT / "tools" / "check_module_boundaries.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mb = _load_boundaries()


def rust_struct_to_c(name):
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower() + "_t"


def _int(text):
    text = text.replace("_", "").rstrip("uUlL")
    try:
        return int(text, 0)
    except ValueError:
        return None


# ---- C header ------------------------------------------------------------------------

def _c_declaration(text, structs, findings):
    """(canonical type, name) for `[const] base [const] (* [const])* name [N]`, or None."""
    m = re.fullmatch(r"\s*(const\s+)?(?:struct\s+)?(\w+)(\s+const\b)?((?:\s*\*(?:\s*const\b)?)*)"
                     r"\s*\b(\w+)\s*(?:\[\s*(\w+)\s*\])?\s*", text)
    base = m and (C_TYPES.get(m.group(2)) or structs.get(m.group(2)))
    if not base:
        findings.append(f"{HEADER}: unsupported declaration {' '.join(text.split())!r}")
        return None
    canon = base
    const = bool(m.group(1) or m.group(3))
    for star in re.findall(r"\*(\s*const\b)?", m.group(4)):
        canon = f"*{'const' if const else 'mut'} {canon}"
        const = bool(star)
    if m.group(6):
        canon = f"[{canon}; {m.group(6)}]"
    return canon, m.group(5)


def _statements(text):
    """Split on ';' outside braces."""
    depth, cur = 0, []
    for ch in text:
        depth += {"{": 1, "}": -1}.get(ch, 0)
        if ch == ";" and depth == 0:
            yield "".join(cur).strip()
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        yield "".join(cur).strip()


def parse_header(text, findings):
    """(defines, functions, structs, opaque) from the header."""
    text = re.sub(r"/\*.*?\*/|//[^\n]*", " ", text, flags=re.S)
    text = text.replace("\\\n", " ")
    text = re.sub(r"#\s*ifdef\s+__cplusplus.*?#\s*endif", " ", text, flags=re.S)
    defines = {}
    for name, value in re.findall(r"^[ \t]*#[ \t]*define[ \t]+(CR_\w+)[ \t]+(\S+)", text, re.M):
        defines[name] = _int(value.strip("()"))
        if defines[name] is None:
            findings.append(f"{HEADER}: {name} is not an integer literal")
    text = re.sub(r"^[ \t]*#[^\n]*", " ", text, flags=re.M)

    aliases, bodies, protos = {}, {}, []
    for stmt in _statements(text):
        struct = re.fullmatch(r"typedef\s+struct\s+\w+\s*(?:\{(.*)\})?\s*(\w+)", stmt, re.S)
        proto = re.fullmatch(r"(.*?\b)(cr_\w+)\s*\((.*)\)", stmt, re.S)
        if struct:
            body, alias = struct.groups()
            aliases[alias] = "".join(p.title() for p in alias.removesuffix("_t").split("_"))
            if body is not None:
                bodies[alias] = body
        elif proto and "(" not in proto.group(3):
            protos.append(proto.groups())
        elif stmt:
            findings.append(f"{HEADER}: unsupported declaration {' '.join(stmt.split())[:80]!r}")

    structs = {}
    for alias, body in bodies.items():
        fields = [_c_declaration(f, aliases, findings) for f in body.split(";") if f.strip()]
        structs[alias] = [(name, ty) for ty, name in filter(None, fields)]
    functions = {}
    for ret, name, params in protos:
        ret = ret.strip()
        returns = "()" if ret == "void" else (_c_declaration(ret + " r", aliases, findings) or ("?",))[0]
        args = [] if params.strip() in ("", "void") else [
            (_c_declaration(p, aliases, findings) or ("?",))[0] for p in params.split(",")]
        if name in functions:
            findings.append(f"{HEADER}: {name} declared twice")
        functions[name] = (args, returns)
    return defines, functions, structs, set(aliases) - set(bodies)


# ---- Rust ------------------------------------------------------------------------------

def _rust_type(tokens):
    texts = [t[1] for t in tokens]
    if not texts:
        return "()"
    if texts[0] == "*" and len(texts) > 2 and texts[1] in ("const", "mut"):
        return f"*{texts[1]} {_rust_type(tokens[2:])}"
    if texts[0] == "[" and texts[-1] == "]" and ";" in texts:
        semi = len(texts) - 1 - texts[::-1].index(";")
        return f"[{_rust_type(tokens[1:semi])}; {''.join(texts[semi + 1:-1])}]"
    if "::" in texts and all(t == "::" or t.isidentifier() for t in texts):
        return texts[-1]
    return "".join(texts)


def _split_commas(tokens):
    depth, cur = 0, []
    for i, tok in enumerate(tokens):
        if tok[1] in ("(", "[", "{", "<"):
            depth += 1
        elif tok[1] in (")", "]", "}") or (tok[1] == ">" and tokens[i - 1][1] != "-"):
            depth -= 1
        if tok[1] == "," and depth == 0:
            yield cur
            cur = []
        else:
            cur.append(tok)
    if cur:
        yield cur


def _attributes(tokens, i):
    """Attribute texts and qualifiers written before the keyword at index i."""
    attrs, words = [], []
    j = i - 1
    while j >= 0:
        kind, text, _ = tokens[j]
        if text == "]" and kind == "PUNCT":
            depth, k = 0, j
            while k >= 0:
                depth += {"]": 1, "[": -1}.get(tokens[k][1], 0) if tokens[k][0] == "PUNCT" else 0
                if depth == 0:
                    break
                k -= 1
            if k < 1 or tokens[k - 1][1] != "#":
                break
            attrs.append("".join(t[1] for t in tokens[k + 1:j]))
            j = k - 2
        elif text in ("pub", "unsafe", "extern", "crate", "(", ")") or kind == "STRING":
            words.append(text)
            j -= 1
        else:
            break
    return attrs, words


def _attribute_drop(tokens):
    """Field tokens without leading attributes and visibility."""
    i = 0
    while i < len(tokens):
        if tokens[i][1] == "#":
            i = mb._find_matching(tokens, i + 1, "[", "]") + 1
        elif tokens[i][1] == "pub":
            i += 1
            if i < len(tokens) and tokens[i][1] == "(":
                i = mb._find_matching(tokens, i, "(", ")") + 1
        else:
            break
    return tokens[i:]


def parse_rust(sources, findings):
    """(constants, exports, repr_c_structs, all_struct_names) from [(rel, text)]."""
    constants, exports, structs, names = {}, {}, {}, set()
    for rel, text in sources:
        raw = mb.tokenize_rust(text)
        tokens = [t for t, is_test in zip(raw, mb.mark_cfg_test_tokens(raw)) if not is_test]
        n = len(tokens)
        for i, (kind, word, line) in enumerate(tokens):
            if kind != "IDENT" or i + 1 >= n:
                continue
            nxt = tokens[i + 1][1]
            where = f"{rel}:{line}"
            if word == "const" and nxt.startswith("CR_"):
                end = next((j for j in range(i, n) if tokens[j][1] == ";"), n)
                eq = next((j for j in range(i, end) if tokens[j][1] == "="), end)
                if "pub" in _attributes(tokens, i)[1]:
                    constants[nxt] = _int("".join(t[1] for t in tokens[eq + 1:end]))
                    if constants[nxt] is None:
                        findings.append(f"{where}: {nxt} is not an integer literal")
            elif word in ("struct", "enum", "union") and tokens[i + 1][0] == "IDENT":
                attrs = _attributes(tokens, i)[0]
                repr_c = any(a.startswith("repr(") and "C" in re.split(r"[(),]", a) for a in attrs)
                if word == "struct":
                    names.add(nxt)
                if not repr_c:
                    continue
                if word != "struct" or i + 2 >= n or tokens[i + 2][1] != "{":
                    findings.append(f"{where}: unsupported #[repr(C)] {word} {nxt}")
                    continue
                end = mb._find_matching(tokens, i + 2, "{", "}")
                fields = []
                for field in _split_commas(tokens[i + 3:end]):
                    field = _attribute_drop(field)
                    if len(field) > 2 and field[1][1] == ":":
                        fields.append((field[0][1], _rust_type(field[2:])))
                    elif field:
                        findings.append(f"{where}: unsupported field in {nxt}")
                structs[nxt] = fields
            elif word == "fn":
                attrs, words = _attributes(tokens, i)
                if "extern" not in words or not any("no_mangle" in a or "export_name" in a for a in attrs):
                    continue
                if tokens[i + 1][0] != "IDENT" or i + 2 >= n or tokens[i + 2][1] != "(":
                    findings.append(f"{where}: unsupported export (generic or macro-generated)")
                    continue
                if any("export_name" in a for a in attrs):
                    findings.append(f"{where}: {nxt} uses export_name, which is not supported")
                close = mb._find_matching(tokens, i + 2, "(", ")")
                args = [_rust_type(p[next((k + 1 for k, t in enumerate(p) if t[1] == ":"), 0):])
                        for p in _split_commas(tokens[i + 3:close])]
                body = next((j for j in range(close, n) if tokens[j][1] in ("{", "where")), n)
                returns = _rust_type(tokens[close + 3:body]) if body > close + 1 else "()"
                exports[nxt] = (args, returns)
    return constants, exports, structs, names


# ---- comparison ------------------------------------------------------------------------

def _same(rust, c):
    return rust == c or (rust == "u8" and c == "bool")


def _screaming(name):
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).upper()


def sdk_numbers(text):
    """(error codes, status codes) as {NAME: number} from the numeric_code functions."""
    codes, statuses = {}, {}
    for body in re.findall(r"fn numeric_code\b.*?\n    }", text, re.S):
        arms = {_screaming(n): int(v) for n, v in re.findall(r"Self::(\w+)\s*=>\s*(\d+)", body)}
        if "INVALID_ENCODING" in arms:
            codes = arms
        elif "CONTINUE" in arms:
            statuses = arms
    return codes, statuses


def _compare_numbers(prefix, header, expected, source, findings):
    for name in sorted(set(header) | set(expected)):
        if header.get(name) != expected.get(name):
            findings.append(f"{prefix}{name}: header has {header.get(name)}, {source} has {expected.get(name)}")


def check(root):
    """Return (findings, (function count, struct count, constant count))."""
    root = Path(root)
    findings = []
    try:
        header_text = (root / HEADER).read_text(encoding="utf-8")
        sources = [(p.relative_to(root).as_posix(), p.read_text(encoding="utf-8"))
                   for p in sorted((root / FFI_SRC).rglob("*.rs"))]
        contract = json.loads((root / CONTRACT).read_text(encoding="utf-8"))
        codes = [c["code"] for c in contract["errorModel"]["codes"]]
        sdk_codes, sdk_statuses = sdk_numbers((root / SDK_ERROR).read_text(encoding="utf-8"))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise mb.Fatal(f"cannot read input: {exc!r}")

    defines, prototypes, c_structs, opaque = parse_header(header_text, findings)
    constants, exports, r_structs, struct_names = parse_rust(sources, findings)
    for label, parsed in (("header functions", prototypes), ("header structs", c_structs),
                          ("header constants", defines), ("Rust exports", exports),
                          ("Rust structs", r_structs), ("Rust constants", constants),
                          ("contract codes", codes), ("SDK error codes", sdk_codes),
                          ("SDK status codes", sdk_statuses)):
        if not parsed:
            findings.append(f"parsed no {label}")

    for name in sorted(set(exports) - set(prototypes)):
        findings.append(f"function {name}: exported by Rust, not declared in {HEADER}")
    for name in sorted(set(prototypes) - set(exports)):
        findings.append(f"function {name}: declared in {HEADER}, not exported by Rust")
    for name in sorted(set(exports) & set(prototypes)):
        (r_args, r_ret), (c_args, c_ret) = exports[name], prototypes[name]
        if len(r_args) != len(c_args):
            findings.append(f"function {name}: Rust takes {len(r_args)} parameter(s), header {len(c_args)}")
        for index, (r, c) in enumerate(zip(r_args, c_args), 1):
            if not _same(r, c):
                findings.append(f"function {name}: parameter {index} is {r} in Rust, {c} in header")
        if not _same(r_ret, c_ret):
            findings.append(f"function {name}: returns {r_ret} in Rust, {c_ret} in header")

    rust_by_c = {rust_struct_to_c(n): n for n in r_structs}
    for alias in sorted(set(rust_by_c) - set(c_structs)):
        findings.append(f"struct {rust_by_c[alias]}: #[repr(C)] in Rust, no {alias} definition in {HEADER}")
    for alias in sorted(set(c_structs) - set(rust_by_c)):
        findings.append(f"struct {alias}: defined in {HEADER}, no matching #[repr(C)] struct in Rust")
    for alias in sorted(set(c_structs) & set(rust_by_c)):
        r_fields, c_fields = r_structs[rust_by_c[alias]], c_structs[alias]
        if len(r_fields) != len(c_fields) or any(
                rn != cn or not _same(rt, ct) for (rn, rt), (cn, ct) in zip(r_fields, c_fields)):
            findings.append(f"struct {alias}: fields differ; Rust {r_fields}, header {c_fields}")
    opaque_names = {rust_struct_to_c(n) for n in struct_names}
    for alias in sorted(opaque - opaque_names):
        findings.append(f"opaque type {alias}: no Rust struct of the matching name")

    for name, value in sorted(constants.items()):
        if defines.get(name) != value:
            findings.append(f"constant {name}: Rust has {value}, header has {defines.get(name)}")
    for name in sorted(set(defines) - set(constants)):
        if not name.startswith(("CR_ERR_", "CR_STATUS_")):
            findings.append(f"constant {name}: defined only in {HEADER}")

    header_errors = {n.removeprefix("CR_ERR_"): v for n, v in defines.items()
                     if n.startswith("CR_ERR_") and v is not None and v > 0}
    header_statuses = {n.removeprefix("CR_STATUS_"): v for n, v in defines.items() if n.startswith("CR_STATUS_")}
    _compare_numbers("CR_ERR_", header_errors, {c: i for i, c in enumerate(codes, 1)}, CONTRACT, findings)
    _compare_numbers("CR_ERR_", header_errors, sdk_codes, SDK_ERROR, findings)
    _compare_numbers("CR_STATUS_", header_statuses, sdk_statuses, SDK_ERROR, findings)
    return findings, (len(prototypes), len(c_structs), len(defines))


def main(argv=None):
    ap = argparse.ArgumentParser(description="C header versus Rust FFI drift check.")
    ap.add_argument("--root", default=str(ROOT))
    args = ap.parse_args(argv)
    try:
        findings, counts = check(args.root)
    except mb.Fatal as exc:
        print(f"check_ffi_header.py: {exc}", file=sys.stderr)
        return 2
    for finding in findings:
        print(f"FAIL {finding}")
    print("check_ffi_header: %d function(s), %d struct(s), %d constant(s), %d finding(s)"
          % (*counts, len(findings)))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
