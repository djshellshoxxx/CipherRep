#!/usr/bin/env python3
"""Module-boundary checker for the Rust workspace (stdlib only).

Input: `cargo metadata --format-version 1 --locked` (or --metadata-json FILE for tests),
the layer map crates/layers.json, THIRD-PARTY-NOTICES.md, and Rust crate sources.
Layer map is PROVISIONAL (crates/README.md; ADR-0010 is not on this branch).
Intent: CR-ENG-001 MOD-02 / CR-ENG-002 rules, see R1-R13 in the scratchpad record
R3-LANE-FI.md. Only mechanically checkable rules are enforced; the rest are printed as
NOT AUTOMATED on every run.

Rule codes:
  B1 cycle in workspace graph (normal, build and dev edges)
  B2 workspace crate without a known layer, unknown layer name, or stale layers.json entry
  B3 forbidden layer edge. Allowed: contract->nothing; domain->contract; adapter->contract,domain; composition->contract,domain,adapter; tooling->contract,domain,adapter,composition
  B4 path dependency outside the workspace
  B5 domain crate with a normal/build dependency on a denied platform/network/random crate
  B6 contract crate with a normal/build external dependency not in contract_external_allowlist
  B7 git source, or workspace dependency with no version constraint (R9)
  N1 external package in the graph not listed (name+version) in THIRD-PARTY-NOTICES.md
  N2 notices class (runtime|dev-only) differs from graph class
  S1 R7 #[path = "..."] containing .. or absolute path, or include!/include_str!/include_bytes! escaping crate root (strict on src/**/*.rs; #[cfg(test)] fixture reads in tests/ ignored)
  S2 R12 contract/domain src/**/*.rs (excluding #[cfg(test)], comments, and literals) referencing ambient capabilities (std::net, std::fs, std::env, std::process, std::thread, std::os, std::io::{stdin,stdout,stderr}, std::time::SystemTime, std::time::Instant, SystemTime::now, use std as, extern crate std, Path filesystem probing, println!, eprintln!, print!, eprint!, dbg!)

Usage: check_module_boundaries.py [--metadata-json FILE] [--layers FILE] [--notices FILE] [--source-root DIR] [--skip-source-scan]
Exit: 0 pass; 1 violations; 2 setup error (cargo metadata failed, unreadable input).
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LAYERS = ROOT / "crates" / "layers.json"
DEFAULT_NOTICES = ROOT / "THIRD-PARTY-NOTICES.md"
LAYERS = ("contract", "domain", "adapter", "composition", "tooling")
ALLOWED = {
    "contract": frozenset(),
    "domain": frozenset({"contract"}),
    "adapter": frozenset({"contract", "domain"}),
    "composition": frozenset({"contract", "domain", "adapter"}),
    "tooling": frozenset({"contract", "domain", "adapter", "composition"}),
}
RUNTIME_KINDS = frozenset({"normal", "build"})
AMBIENT_STD_MODULES = frozenset({"net", "fs", "env", "process", "thread", "os"})
AMBIENT_IO_ITEMS = frozenset({"stdin", "stdout", "stderr"})
AMBIENT_PATH_METHODS = frozenset({
    "exists",
    "try_exists",
    "metadata",
    "symlink_metadata",
    "read_dir",
    "canonicalize",
    "is_file",
    "is_dir",
    "is_symlink",
    "read_link",
})
AMBIENT_TIME_TYPES = frozenset({"SystemTime", "Instant"})
AMBIENT_MACROS = frozenset({"println", "eprintln", "print", "eprint", "dbg"})
# Keywords that open an item, which ends at ';' or its brace block.
ITEM_KEYWORDS = frozenset({
    "async", "const", "enum", "extern", "fn", "impl", "let", "macro_rules", "mod",
    "static", "struct", "trait", "type", "union", "unsafe", "use",
})
INCLUDE_MACROS = frozenset({"include", "include_str", "include_bytes"})
NOT_AUTOMATED = [
    "R3 contract std/foundational allowlist beyond layers.json contract_external_allowlist (manifest intent)",
    "R5/R6 port-level adapter scoping and entrypoint-only composition semantics (layer-level edges automated in B3)",
    "R7 publicInterfaces manifest enforcement (no publicInterfaces in manifests; #[path]/include escapes automated in S1)",
    "R10 manifest-to-cargo dependency parity (cargo metadata is the single source here)",
    "R11 license decision (tools/check_licenses.py; UNLICENSED is an owner decision)",
    "R12 indirect/runtime capability audit beyond static source scan S2 and domain dependency deny list B5",
    "R13 target claims and MOD-07 evidence records",
]


class Fatal(Exception):
    """Setup error: exit 2."""


def load_metadata(path):
    if path:
        try:
            return json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise Fatal(f"cannot read metadata {path}: {e}")
    try:
        proc = subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked"],
                              cwd=str(ROOT), capture_output=True, text=True, check=False)
    except OSError as e:
        raise Fatal(f"cannot run cargo: {e}")
    if proc.returncode != 0:
        raise Fatal(f"cargo metadata failed: {proc.stderr.strip()[-300:]}")
    return json.loads(proc.stdout)


def load_layers(path):
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise Fatal(f"cannot read layers {path}: {e}")
    for key in ("layers", "contract_external_allowlist", "domain_external_deny"):
        if key not in doc:
            raise Fatal(f"layers file {path} lacks key {key!r}")
    if not isinstance(doc["layers"], dict):
        raise Fatal(f"layers file {path}: 'layers' must be an object")
    return doc


def parse_notices(text):
    """(name, version) -> 'runtime' | 'dev-only' from the notices table rows."""
    rows = {}
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3:
            continue
        name, version, cls = cells[0], cells[1], cells[2]
        if cls in ("runtime", "dev-only"):
            rows[(name, version)] = cls
    return rows


def eval_cfg(expr):
    """Evaluate a cargo target cfg(...) string. True/False when decidable from the
    combinators any/all/not alone; None (unknown) for predicates such as target_os = "linux".
    Only a definite False makes an edge inactive, so unknowns stay fail-closed (edge active)."""
    s = expr.strip()
    if s.startswith("cfg(") and s.endswith(")"):
        s = s[4:-1].strip()
    pos = 0

    def parse():
        nonlocal pos
        while pos < len(s) and s[pos] == " ":
            pos += 1
        start = pos
        while pos < len(s) and (s[pos].isalnum() or s[pos] in "_-"):
            pos += 1
        ident = s[start:pos]
        if pos < len(s) and s[pos] == "(":
            pos += 1
            args = []
            while True:
                while pos < len(s) and s[pos] == " ":
                    pos += 1
                if pos < len(s) and s[pos] == ")":
                    pos += 1
                    break
                args.append(parse())
                while pos < len(s) and s[pos] == " ":
                    pos += 1
                if pos < len(s) and s[pos] == ",":
                    pos += 1
            if ident == "any":
                if True in args:
                    return True
                return False if all(x is False for x in args) else None
            if ident == "all":
                if False in args:
                    return False
                return True if all(x is True for x in args) else None
            if ident == "not":
                return None if not args or args[0] is None else (not args[0])
            return None
        # key = "value" or bare ident: unknown to this evaluator
        while pos < len(s) and s[pos] not in ",)":
            pos += 1
        return None

    try:
        return parse()
    except (IndexError, ValueError):
        return None


def _kinds(dep):
    """Edge kinds that are active for this dependency. A target-gated edge is dropped only
    when eval_cfg proves it false (e.g. cfg(any()) never builds)."""
    ks = set()
    for dk in dep.get("dep_kinds") or []:
        target = dk.get("target")
        if target is not None and eval_cfg(target) is False:
            continue
        ks.add(dk.get("kind") or "normal")
    return ks


def check(meta, layers, notices):
    """Return (violations[(code, msg)], notes[str]). Pure: no I/O."""
    v, notes = [], []
    pkgs = {p["id"]: p for p in meta["packages"]}
    ws = set(meta["workspace_members"])
    name = {i: pkgs[i]["name"] for i in pkgs}
    ws_names = {name[i] for i in ws}
    layer_of = layers["layers"]

    # B2 layer coverage
    for n in sorted(ws_names):
        if n not in layer_of:
            v.append(("B2", f"{n}: no layer in crates/layers.json (fail closed)"))
        elif layer_of[n] not in LAYERS:
            v.append(("B2", f"{n}: unknown layer {layer_of[n]!r}"))
    for n in sorted(set(layer_of) - ws_names):
        v.append(("B2", f"{n}: layers.json entry is not a workspace crate (stale)"))

    # adjacency from the resolve graph (all kinds)
    adj = {}
    for node in meta["resolve"]["nodes"]:
        adj[node["id"]] = [(d["pkg"], k) for d in node.get("deps") or []
                           for k in [_kinds(d)] if k]

    # B1 cycles over workspace members, all edge kinds incl. dev
    ws_adj = {s: [t for t, _ in adj.get(s, []) if t in ws] for s in ws}
    cyclic = set()
    for s in ws:
        seen, stack = set(), list(ws_adj[s])
        while stack:
            x = stack.pop()
            if x == s:
                cyclic.add(name[s])
                break
            if x in seen:
                continue
            seen.add(x)
            stack.extend(ws_adj.get(x, []))
    for n in sorted(cyclic):
        v.append(("B1", f"{n}: lies on a dependency cycle (dev edges included)"))

    deny = set(layers["domain_external_deny"])
    contract_ok = set(layers["contract_external_allowlist"])
    for s in sorted(ws, key=lambda i: name[i]):
        sn, sl = name[s], layer_of.get(name[s])
        for t, kinds in adj.get(s, []):
            tn = name[t]
            if t in ws:
                tl = layer_of.get(tn)
                if sl in ALLOWED and tl in LAYERS and tl not in ALLOWED[sl]:
                    v.append(("B3", f"{sn} ({sl}) -> {tn} ({tl}) {sorted(kinds)} is forbidden"))
                continue
            tp = pkgs[t]
            if tp["source"] is None:
                v.append(("B4", f"{sn} -> {tn} {tp['version']}: path dependency outside workspace "
                                f"({tp['manifest_path']})"))
                continue
            if sl == "domain" and tn in deny and kinds & RUNTIME_KINDS:
                v.append(("B5", f"{sn} (domain) -> {tn}: denied capability/platform crate"))
            if sl == "contract" and kinds & RUNTIME_KINDS and tn not in contract_ok:
                v.append(("B6", f"{sn} (contract) -> {tn}: not in contract_external_allowlist"))

    # B7 sources and version constraints (R9)
    for p in meta["packages"]:
        if p.get("source") and p["source"].startswith("git+"):
            v.append(("B7", f"{p['name']} {p['version']}: git source {p['source']} not allowlisted"))
    for s in ws:
        for d in pkgs[s].get("dependencies", []):
            if d.get("source") and d.get("req") in (None, "", "*"):
                v.append(("B7", f"{name[s]} -> {d['name']}: external dependency has no version constraint"))

    # external closure: runtime = reachable via normal/build edges from workspace roots
    seen_rt, frontier = set(ws), list(ws)
    while frontier:
        x = frontier.pop()
        for t, kinds in adj.get(x, []):
            if kinds & RUNTIME_KINDS and t not in seen_rt:
                seen_rt.add(t)
                frontier.append(t)
    runtime = seen_rt - ws
    everything, frontier = set(ws), list(ws)
    while frontier:
        x = frontier.pop()
        for t, _ in adj.get(x, []):
            if t not in everything:
                everything.add(t)
                frontier.append(t)
    ext = {t for t in everything - ws if pkgs[t]["source"] is not None}

    # N1/N2 notices coverage and class
    notice_rows = notices
    for t in sorted(ext, key=lambda i: (name[i], pkgs[i]["version"])):
        key = (name[t], pkgs[t]["version"])
        cls = "runtime" if t in runtime else "dev-only"
        notes.append(f"external {key[0]} {key[1]} class={cls}")
        if key not in notice_rows:
            v.append(("N1", f"{key[0]} {key[1]} ({cls}) not listed in THIRD-PARTY-NOTICES.md"))
        elif notice_rows[key] != cls:
            v.append(("N2", f"{key[0]} {key[1]}: notices say {notice_rows[key]}, graph says {cls}"))
    return v, notes


def tokenize_rust(text):
    """Tokenize Rust source into [(kind, text, line)], stripping whitespace and comments."""
    tokens = []
    n = len(text)
    i = 0
    line = 1
    while i < n:
        ch = text[i]
        if ch.isspace():
            if ch == "\n":
                line += 1
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            start_line = line
            i += 2
            depth = 1
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if text[i] == "\n":
                        line += 1
                    i += 1
            _ = start_line
            continue

        # Raw string literals: r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_prefix = None
        if text[i:i + 2] in ("br", "cr"):
            raw_prefix = i + 2
        elif ch == "r":
            raw_prefix = i + 1
        if raw_prefix is not None:
            j = raw_prefix
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                start = i
                start_line = line
                i = j + 1
                closing = '"' + ("#" * hashes)
                while i < n:
                    if text.startswith(closing, i):
                        i += len(closing)
                        break
                    if text[i] == "\n":
                        line += 1
                    i += 1
                tokens.append(("STRING", text[start:i], start_line))
                continue

        # Byte / C string literals and normal string literals
        if text[i:i + 2] in ('b"', 'c"') or ch == '"':
            start = i
            start_line = line
            i += 2 if ch in ("b", "c") else 1
            while i < n:
                c = text[i]
                if c == "\\":
                    if i + 1 < n and text[i + 1] == "\n":
                        line += 1
                    i += 2
                elif c == '"':
                    i += 1
                    break
                else:
                    if c == "\n":
                        line += 1
                    i += 1
            tokens.append(("STRING", text[start:i], start_line))
            continue

        # Byte char literal b'...'
        if text[i:i + 2] == "b'":
            start = i
            start_line = line
            if i + 2 < n and text[i + 2] == "\\":
                j = i + 3
                while j < n and text[j] not in ("'", "\n"):
                    j += 1
                if j < n and text[j] == "'":
                    i = j + 1
                    tokens.append(("CHAR", text[start:i], start_line))
                    continue
            elif i + 3 < n and text[i + 2] not in ("'", "\\", "\n") and text[i + 3] == "'":
                i += 4
                tokens.append(("CHAR", text[start:i], start_line))
                continue

        # Char literal '...' vs lifetime 'a
        if ch == "'":
            start = i
            start_line = line
            if i + 1 < n and text[i + 1] == "\\":
                j = i + 2
                if j < n and text[j] == "u" and j + 1 < n and text[j + 1] == "{":
                    j += 2
                    while j < n and text[j] not in ("}", "'", "\n"):
                        j += 1
                    if j < n and text[j] == "}":
                        j += 1
                elif j < n and text[j] == "x":
                    j += 3
                elif j < n:
                    j += 1
                if j < n and text[j] == "'":
                    i = j + 1
                    tokens.append(("CHAR", text[start:i], start_line))
                    continue
            elif i + 2 < n and text[i + 1] not in ("'", "\\", "\n", "\r") and text[i + 2] == "'":
                i += 3
                tokens.append(("CHAR", text[start:i], start_line))
                continue
            tokens.append(("PUNCT", "'", line))
            i += 1
            continue

        # Raw identifier r#ident (normalize to ident)
        if text[i:i + 2] == "r#" and i + 2 < n and (text[i + 2].isalpha() or text[i + 2] == "_"):
            i += 2
            start = i
            while i < n and (text[i].isalnum() or text[i] == "_"):
                i += 1
            tokens.append(("IDENT", text[start:i], line))
            continue

        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (text[i].isalnum() or text[i] == "_"):
                i += 1
            tokens.append(("IDENT", text[start:i], line))
            continue

        if text[i:i + 2] == "::":
            tokens.append(("PUNCT", "::", line))
            i += 2
            continue

        tokens.append(("PUNCT", ch, line))
        i += 1
    return tokens


def decode_rust_string(raw):
    """Extract the string value from a tokenized Rust string literal, failing closed on bad escapes."""
    s = raw
    if s.startswith(("br", "cr")):
        s = s[1:]
    elif s.startswith(('b"', 'c"')):
        s = s[1:]
    if s.startswith("r"):
        idx = 1
        while idx < len(s) and s[idx] == "#":
            idx += 1
        hashes = idx - 1
        return s[idx + 1 : len(s) - 1 - hashes]
    inner = s[1:-1]
    out = []
    i = 0
    escapes = {"\\": "\\", '"': '"', "'": "'", "n": "\n", "r": "\r", "t": "\t", "0": "\0"}
    while i < len(inner):
        if inner[i] != "\\":
            out.append(inner[i])
            i += 1
            continue
        if i + 1 >= len(inner):
            raise ValueError(f"trailing backslash in Rust string literal: {raw!r}")
        nxt = inner[i + 1]
        if nxt in escapes:
            out.append(escapes[nxt])
            i += 2
        elif nxt == "\n":
            i += 2
            while i < len(inner) and inner[i] in (" ", "\t"):
                i += 1
        elif nxt == "\r" and i + 2 < len(inner) and inner[i + 2] == "\n":
            i += 3
            while i < len(inner) and inner[i] in (" ", "\t"):
                i += 1
        elif nxt == "x":
            if i + 3 >= len(inner):
                raise ValueError(f"truncated \\x escape in Rust string literal: {raw!r}")
            hex_part = inner[i + 2 : i + 4]
            if not all(c in "0123456789abcdefABCDEF" for c in hex_part):
                raise ValueError(f"invalid \\x escape {hex_part!r} in Rust string literal: {raw!r}")
            out.append(chr(int(hex_part, 16)))
            i += 4
        elif nxt == "u":
            if i + 2 >= len(inner) or inner[i + 2] != "{":
                raise ValueError(f"malformed \\u escape in Rust string literal: {raw!r}")
            close = inner.find("}", i + 3)
            if close == -1:
                raise ValueError(f"unterminated \\u{{...}} escape in Rust string literal: {raw!r}")
            hex_part = inner[i + 3 : close]
            if not (1 <= len(hex_part) <= 6) or not all(c in "0123456789abcdefABCDEF" for c in hex_part):
                raise ValueError(f"invalid \\u{{...}} escape {hex_part!r} in Rust string literal: {raw!r}")
            cp = int(hex_part, 16)
            if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF:
                raise ValueError(f"invalid Unicode scalar value U+{cp:X} in Rust string literal: {raw!r}")
            out.append(chr(cp))
            i = close + 1
        else:
            raise ValueError(f"unsupported escape \\{nxt} in Rust string literal: {raw!r}")
    return "".join(out)


def _find_matching(tokens, open_idx, open_ch, close_ch):
    depth = 0
    for j in range(open_idx, len(tokens)):
        if tokens[j][0] == "PUNCT" and tokens[j][1] == open_ch:
            depth += 1
        elif tokens[j][0] == "PUNCT" and tokens[j][1] == close_ch:
            depth -= 1
            if depth == 0:
                return j
    return len(tokens) - 1


def _eval_cfg_when_test_false(tokens):
    """Evaluate cfg predicate tokens with `test = False` (sound 3-valued logic)."""
    pos = 0
    n = len(tokens)

    def parse_expr():
        nonlocal pos
        if pos >= n:
            return None
        kind, text, _ = tokens[pos]
        if kind != "IDENT":
            return None
        pos += 1
        if pos < n and tokens[pos][:2] == ("PUNCT", "("):
            pos += 1
            args = []
            while pos < n and tokens[pos][:2] != ("PUNCT", ")"):
                args.append(parse_expr())
                if pos < n and tokens[pos][:2] == ("PUNCT", ","):
                    pos += 1
                elif pos < n and tokens[pos][:2] != ("PUNCT", ")"):
                    return None
            if pos < n and tokens[pos][:2] == ("PUNCT", ")"):
                pos += 1
            if text == "all":
                if False in args:
                    return False
                return True if all(a is True for a in args) else None
            if text == "any":
                if True in args:
                    return True
                return False if all(a is False for a in args) else None
            if text == "not":
                if len(args) != 1 or args[0] is None:
                    return None
                return not args[0]
            return None
        # key = "value" or bare ident
        if pos < n and tokens[pos][:2] == ("PUNCT", "="):
            pos += 1
            if pos < n:
                pos += 1
            return None
        if text == "test":
            return False
        return None

    val = parse_expr()
    if pos != n:
        return None
    return val


def _is_cfg_test(inner_tokens):
    texts = [t[1] for t in inner_tokens]
    if texts == ["cfg", "(", "test", ")"]:
        return True
    if not (len(texts) >= 6 and texts[0] == "cfg" and texts[1] == "(" and texts[-1] == ")"):
        return False
    body = inner_tokens[2:-1]
    if not (body[0][:2] == ("IDENT", "all") and body[1][:2] == ("PUNCT", "(") and body[-1][:2] == ("PUNCT", ")")):
        return False
    if not any(t[:2] == ("IDENT", "test") for t in body):
        return False
    return _eval_cfg_when_test_false(body) is False


def _is_item_start(tokens, p):
    n = len(tokens)
    if p < n and tokens[p][:2] == ("IDENT", "pub"):
        p += 1
        if p < n and tokens[p][:2] == ("PUNCT", "("):
            p = _find_matching(tokens, p, "(", ")") + 1
    if p >= n or tokens[p][0] != "IDENT" or tokens[p][1] not in ITEM_KEYWORDS:
        return False
    # A field may be named by a contextual keyword, e.g. `union: u8`.
    return not (p + 1 < n and tokens[p + 1][:2] == ("PUNCT", ":"))


def _end_of_marked(tokens, p):
    """Index just past the element that starts at p, for #[cfg(test)] exemption.

    Fields, variants, match arms and parameters also end at ',' or the enclosing closer.
    Ending early only scans more code, so ambiguous cases end early."""
    n = len(tokens)
    item = _is_item_start(tokens, p)
    depth = 0  # parentheses and brackets
    angle = 0
    while p < n:
        kind, text, _ = tokens[p]
        if kind == "PUNCT":
            if text in ("(", "["):
                depth += 1
            elif text in (")", "]"):
                if depth == 0:
                    return p
                depth -= 1
            elif text == "}" and depth == 0:
                return p
            elif text == "{" and depth == 0:
                return _find_matching(tokens, p, "{", "}") + 1
            elif text == ";" and depth == 0:
                return p + 1
            elif not item and depth == 0:
                if text == ",":
                    return p + 1
                if text == "<":
                    angle += 1
                elif text == ">" and tokens[p - 1][:2] not in (("PUNCT", "="), ("PUNCT", "-")):
                    if angle == 0:
                        return p
                    angle -= 1
        p += 1
    return n


def mark_cfg_test_tokens(tokens):
    """Return a list[bool] marking tokens belonging to #[cfg(test)] items."""
    n = len(tokens)
    marked = [False] * n
    i = 0
    while i < n:
        if (
            tokens[i][:2] == ("PUNCT", "#")
            and i + 1 < n
            and tokens[i + 1][:2] == ("PUNCT", "[")
        ):
            attr_end = _find_matching(tokens, i + 1, "[", "]")
            if _is_cfg_test(tokens[i + 2 : attr_end]):
                start = i
                p = attr_end + 1
                while (
                    p + 1 < n
                    and tokens[p][:2] == ("PUNCT", "#")
                    and tokens[p + 1][:2] == ("PUNCT", "[")
                ):
                    p = _find_matching(tokens, p + 1, "[", "]") + 1
                p = _end_of_marked(tokens, p)
                for k in range(start, min(p, n)):
                    marked[k] = True
                i = p
                continue
        i += 1
    return marked


def _is_escaping_path(val, rs_path, crate_dir):
    if not val:
        return True, "empty path"
    if val.startswith(("/", "\\")) or (len(val) >= 2 and val[1] == ":" and val[0].isalpha()):
        return True, "absolute path"
    if ".." in val.replace("\\", "/").split("/"):
        # For #[path = "..."] any '..' is forbidden; for include*! check crate_dir containment too.
        resolved = (rs_path.parent / val).resolve()
        if not resolved.is_relative_to(crate_dir.resolve()):
            return True, "escapes crate root"
        return True, "contains '..'"
    resolved = (rs_path.parent / val).resolve()
    if not resolved.is_relative_to(crate_dir.resolve()):
        return True, "escapes crate root"
    return False, None


def _scan_s1_file(cname, crate_dir, rs_path, tokens, in_cfg_test):
    v = []
    rel = rs_path.relative_to(crate_dir).as_posix()
    in_tests_dir = rs_path.relative_to(crate_dir).parts[0] == "tests"
    n = len(tokens)
    crate_resolved = crate_dir.resolve()
    i = 0
    while i < n:
        # 1. Attribute #[path = "..."] or #![path = "..."]
        if tokens[i][:2] == ("PUNCT", "#"):
            bracket_idx = None
            if i + 1 < n and tokens[i + 1][:2] == ("PUNCT", "["):
                bracket_idx = i + 1
            elif i + 2 < n and tokens[i + 1][:2] == ("PUNCT", "!") and tokens[i + 2][:2] == ("PUNCT", "["):
                bracket_idx = i + 2
            if bracket_idx is not None:
                attr_end = _find_matching(tokens, bracket_idx, "[", "]")
                for j in range(bracket_idx + 1, attr_end - 1):
                    if (
                        tokens[j][:2] == ("IDENT", "path")
                        and tokens[j + 1][:2] == ("PUNCT", "=")
                        and tokens[j + 2][0] == "STRING"
                        and (j == bracket_idx + 1 or tokens[j - 1][:2] not in (("PUNCT", "::"), ("PUNCT", ".")))
                    ):
                        try:
                            val = decode_rust_string(tokens[j + 2][1])
                        except ValueError as exc:
                            v.append(("S1", f"{cname}: {rel}:{tokens[j][2]}: undecodable #[path] literal ({exc})"))
                            continue
                        bad, reason = _is_escaping_path(val, rs_path, crate_dir)
                        if bad:
                            v.append(("S1", f"{cname}: {rel}:{tokens[j][2]}: forbidden #[path = {val!r}] ({reason})"))
                i = attr_end + 1
                continue

        # 2. Macro include!(...) / include_str!(...) / include_bytes!(...)
        if (
            tokens[i][0] == "IDENT"
            and tokens[i][1] in INCLUDE_MACROS
            and i + 2 < n
            and tokens[i + 1][:2] == ("PUNCT", "!")
            and tokens[i + 2][0] == "PUNCT"
            and tokens[i + 2][1] in ("(", "[", "{")
        ):
            open_ch = tokens[i + 2][1]
            close_ch = { "(": ")", "[": "]", "{": "}" }[open_ch]
            end_idx = _find_matching(tokens, i + 2, open_ch, close_ch)
            if in_tests_dir and in_cfg_test[i]:
                i = end_idx + 1
                continue
            inner = tokens[i + 3 : end_idx]
            macro = tokens[i][1]
            line = tokens[i][2]
            if len(inner) == 1 and inner[0][0] == "STRING":
                try:
                    val = decode_rust_string(inner[0][1])
                except ValueError as exc:
                    v.append(("S1", f"{cname}: {rel}:{line}: {macro}! undecodable path literal ({exc})"))
                    i = end_idx + 1
                    continue
                if not val or val.startswith(("/", "\\")) or (len(val) >= 2 and val[1] == ":" and val[0].isalpha()):
                    v.append(("S1", f"{cname}: {rel}:{line}: {macro}!({val!r}) uses empty/absolute path"))
                else:
                    resolved = (rs_path.parent / val).resolve()
                    if not resolved.is_relative_to(crate_resolved):
                        v.append(("S1", f"{cname}: {rel}:{line}: {macro}!({val!r}) escapes crate root"))
            else:
                v.append(("S1", f"{cname}: {rel}:{line}: {macro}! uses non-literal path (fail closed)"))
            i = end_idx + 1
            continue
        i += 1
    return v


def _self_imports(group_tokens):
    """`self` entries naming the module of a brace group itself (not of a nested group)."""
    depth = 0
    for i, (kind, text, line) in enumerate(group_tokens):
        if (kind, text) == ("PUNCT", "{"):
            depth += 1
        elif (kind, text) == ("PUNCT", "}"):
            depth -= 1
        elif depth == 0 and (kind, text) == ("IDENT", "self"):
            if i == 0 or group_tokens[i - 1][:2] == ("PUNCT", ","):
                yield line


def _scan_std_group(cname, layer, rel, group_tokens, base_line):
    v = []
    # Split group_tokens by top-level ','
    items = []
    cur = []
    depth = 0
    for tok in group_tokens:
        if tok[0] == "PUNCT" and tok[1] == "{":
            depth += 1
        elif tok[0] == "PUNCT" and tok[1] == "}":
            depth -= 1
        elif tok[0] == "PUNCT" and tok[1] == "," and depth == 0:
            if cur:
                items.append(cur)
                cur = []
            continue
        cur.append(tok)
    if cur:
        items.append(cur)

    for item in items:
        k0, t0, l0 = item[0]
        if k0 == "IDENT" and t0 in AMBIENT_STD_MODULES:
            v.append(("S2", f"{cname} ({layer}): {rel}:{l0}: forbidden ambient capability std::{t0}"))
        elif (k0, t0) == ("PUNCT", "*"):
            v.append(("S2", f"{cname} ({layer}): {rel}:{l0}: forbidden wildcard import std::*"))
        elif (k0, t0) == ("IDENT", "self"):
            v.append(("S2", f"{cname} ({layer}): {rel}:{l0}: forbidden std::self alias"))
        elif (k0, t0) == ("IDENT", "io"):
            if len(item) == 1 or (len(item) >= 2 and item[1][:2] == ("IDENT", "as")):
                v.append(("S2", f"{cname} ({layer}): {rel}:{l0}: forbidden std::io import"))
            elif len(item) >= 3 and item[1][:2] == ("PUNCT", "::"):
                k2, t2, l2 = item[2]
                if k2 == "IDENT" and t2 in AMBIENT_IO_ITEMS:
                    v.append(("S2", f"{cname} ({layer}): {rel}:{l2}: forbidden ambient I/O capability std::io::{t2}"))
                elif (k2, t2) == ("PUNCT", "*"):
                    v.append(("S2", f"{cname} ({layer}): {rel}:{l2}: forbidden wildcard import std::io::*"))
                elif (k2, t2) == ("PUNCT", "{"):
                    for tl in _self_imports(item[3:-1]):
                        v.append(("S2", f"{cname} ({layer}): {rel}:{tl}: forbidden std::io import"))
                    for tk, tt, tl in item[3:]:
                        if (tk == "IDENT" and tt in AMBIENT_IO_ITEMS) or (tk, tt) == ("PUNCT", "*"):
                            v.append(("S2", f"{cname} ({layer}): {rel}:{tl}: forbidden ambient I/O capability std::io::{tt}"))
        elif (k0, t0) == ("IDENT", "time"):
            if len(item) == 1 or (len(item) >= 2 and item[1][:2] == ("IDENT", "as")):
                v.append(("S2", f"{cname} ({layer}): {rel}:{l0}: forbidden std::time import"))
            elif len(item) >= 3 and item[1][:2] == ("PUNCT", "::"):
                k2, t2, l2 = item[2]
                if k2 == "IDENT" and t2 in AMBIENT_TIME_TYPES:
                    v.append(("S2", f"{cname} ({layer}): {rel}:{l2}: forbidden clock capability std::time::{t2}"))
                elif (k2, t2) == ("PUNCT", "*"):
                    v.append(("S2", f"{cname} ({layer}): {rel}:{l2}: forbidden wildcard import std::time::*"))
                elif (k2, t2) == ("PUNCT", "{"):
                    for tl in _self_imports(item[3:-1]):
                        v.append(("S2", f"{cname} ({layer}): {rel}:{tl}: forbidden std::time import"))
                    for tk, tt, tl in item[3:]:
                        if (tk == "IDENT" and tt in AMBIENT_TIME_TYPES) or (tk, tt) == ("PUNCT", "*"):
                            v.append(("S2", f"{cname} ({layer}): {rel}:{tl}: forbidden clock capability std::time::{tt}"))
    return v


def _scan_s2_file(cname, layer, crate_dir, rs_path, tokens, in_cfg_test):
    v = []
    rel = rs_path.relative_to(crate_dir).as_posix()
    code = [
        tok
        for tok, is_test in zip(tokens, in_cfg_test)
        if not is_test and tok[0] not in ("STRING", "CHAR")
    ]
    n = len(code)
    i = 0
    while i < n:
        kind, text, line = code[i]
        # Ambient macros: println!, eprintln!, print!, eprint!, dbg!
        if kind == "IDENT" and text in AMBIENT_MACROS and i + 1 < n and code[i + 1][:2] == ("PUNCT", "!"):
            v.append(("S2", f"{cname} ({layer}): {rel}:{line}: forbidden capability macro {text}!"))
            i += 2
            continue
        # extern crate std [as ...]
        if (
            (kind, text) == ("IDENT", "extern")
            and i + 2 < n
            and code[i + 1][:2] == ("IDENT", "crate")
            and code[i + 2][:2] == ("IDENT", "std")
        ):
            v.append(("S2", f"{cname} ({layer}): {rel}:{line}: forbidden extern crate std"))
            i += 3
            continue
        # use std as <alias> (or bare std as <alias>)
        if (kind, text) == ("IDENT", "std") and i + 1 < n and code[i + 1][:2] == ("IDENT", "as"):
            v.append(("S2", f"{cname} ({layer}): {rel}:{line}: forbidden std module alias"))
            i += 2
            continue
        # Bare SystemTime::now(...)
        if (
            (kind, text) == ("IDENT", "SystemTime")
            and i + 2 < n
            and code[i + 1][:2] == ("PUNCT", "::")
            and code[i + 2][:2] == ("IDENT", "now")
        ):
            v.append(("S2", f"{cname} ({layer}): {rel}:{line}: forbidden clock capability SystemTime::now"))
            i += 3
            continue
        # Path::exists / Path::metadata / Path::read_dir / Path::canonicalize / .exists() / etc.
        if (
            (kind, text) == ("IDENT", "Path")
            and i + 2 < n
            and code[i + 1][:2] == ("PUNCT", "::")
            and code[i + 2][0] == "IDENT"
            and code[i + 2][1] in AMBIENT_PATH_METHODS
        ):
            v.append(("S2", f"{cname} ({layer}): {rel}:{line}: forbidden filesystem probe Path::{code[i + 2][1]}"))
            i += 3
            continue
        if (
            (kind, text) == ("PUNCT", ".")
            and i + 2 < n
            and code[i + 1][0] == "IDENT"
            and code[i + 1][1] in AMBIENT_PATH_METHODS
            and code[i + 2][:2] == ("PUNCT", "(")
        ):
            v.append(("S2", f"{cname} ({layer}): {rel}:{line}: forbidden filesystem probe .{code[i + 1][1]}()"))
            i += 3
            continue
        # std::... paths
        if (kind, text) == ("IDENT", "std") and i + 2 < n and code[i + 1][:2] == ("PUNCT", "::"):
            nk, nt, nl = code[i + 2]
            if nk == "IDENT" and nt in AMBIENT_STD_MODULES:
                v.append(("S2", f"{cname} ({layer}): {rel}:{nl}: forbidden ambient capability std::{nt}"))
                i += 3
                continue
            if (nk, nt) == ("PUNCT", "*"):
                v.append(("S2", f"{cname} ({layer}): {rel}:{nl}: forbidden wildcard import std::*"))
                i += 3
                continue
            if (nk, nt) == ("PUNCT", "{"):
                end_g = _find_matching(code, i + 2, "{", "}")
                v.extend(_scan_std_group(cname, layer, rel, code[i + 3 : end_g], nl))
                i = end_g + 1
                continue
            if (nk, nt) == ("IDENT", "io"):
                if i + 4 < n and code[i + 3][:2] == ("PUNCT", "::"):
                    tk, tt, tl = code[i + 4]
                    if tk == "IDENT" and tt in AMBIENT_IO_ITEMS:
                        v.append(("S2", f"{cname} ({layer}): {rel}:{tl}: forbidden ambient I/O capability std::io::{tt}"))
                        i += 5
                        continue
                    if (tk, tt) == ("PUNCT", "*"):
                        v.append(("S2", f"{cname} ({layer}): {rel}:{tl}: forbidden wildcard import std::io::*"))
                        i += 5
                        continue
                    if (tk, tt) == ("PUNCT", "{"):
                        end_g = _find_matching(code, i + 4, "{", "}")
                        for gl in _self_imports(code[i + 5 : end_g]):
                            v.append(("S2", f"{cname} ({layer}): {rel}:{gl}: forbidden std::io import"))
                        for gk, gt, gl in code[i + 5 : end_g]:
                            if (gk == "IDENT" and gt in AMBIENT_IO_ITEMS) or (gk, gt) == ("PUNCT", "*"):
                                v.append(("S2", f"{cname} ({layer}): {rel}:{gl}: forbidden ambient I/O capability std::io::{gt}"))
                        i = end_g + 1
                        continue
                elif i + 3 < n and code[i + 3][:2] in (("PUNCT", ";"), ("IDENT", "as")):
                    v.append(("S2", f"{cname} ({layer}): {rel}:{nl}: forbidden std::io import"))
                    i += 4
                    continue
            if (nk, nt) == ("IDENT", "time"):
                if i + 4 < n and code[i + 3][:2] == ("PUNCT", "::"):
                    tk, tt, tl = code[i + 4]
                    if tk == "IDENT" and tt in AMBIENT_TIME_TYPES:
                        v.append(("S2", f"{cname} ({layer}): {rel}:{tl}: forbidden clock capability std::time::{tt}"))
                        i += 5
                        continue
                    if (tk, tt) == ("PUNCT", "*"):
                        v.append(("S2", f"{cname} ({layer}): {rel}:{tl}: forbidden wildcard import std::time::*"))
                        i += 5
                        continue
                    if (tk, tt) == ("PUNCT", "{"):
                        end_g = _find_matching(code, i + 4, "{", "}")
                        for gl in _self_imports(code[i + 5 : end_g]):
                            v.append(("S2", f"{cname} ({layer}): {rel}:{gl}: forbidden std::time import"))
                        for gk, gt, gl in code[i + 5 : end_g]:
                            if (gk == "IDENT" and gt in AMBIENT_TIME_TYPES) or (gk, gt) == ("PUNCT", "*"):
                                v.append(("S2", f"{cname} ({layer}): {rel}:{gl}: forbidden clock capability std::time::{gt}"))
                        i = end_g + 1
                        continue
                elif i + 3 < n and code[i + 3][:2] in (("PUNCT", ";"), ("IDENT", "as")):
                    v.append(("S2", f"{cname} ({layer}): {rel}:{nl}: forbidden std::time import"))
                    i += 4
                    continue
        i += 1
    return v


def check_sources(source_root, meta, layers):
    """Run S1 (R7) and S2 (R12) source scans across workspace crates under source_root."""
    source_root = Path(source_root)
    if not source_root.is_dir():
        raise Fatal(f"--source-root is not a directory: {source_root}")

    pkgs = {p["id"]: p for p in meta["packages"]}
    ws = set(meta["workspace_members"])
    ws_root_str = meta.get("workspace_root")
    ws_root = Path(ws_root_str) if ws_root_str else None
    layer_of = layers["layers"]

    violations = []
    scanned_crates = 0
    for cid in sorted(ws, key=lambda i: pkgs[i]["name"]):
        pkg = pkgs[cid]
        cname = pkg["name"]
        mpath = Path(pkg["manifest_path"])
        if ws_root is not None:
            try:
                rel_crate = mpath.parent.relative_to(ws_root)
                crate_dir = source_root / rel_crate
            except ValueError:
                crate_dir = source_root / "crates" / cname
        else:
            crate_dir = source_root / "crates" / cname

        if not crate_dir.is_dir():
            continue
        scanned_crates += 1
        layer = layer_of.get(cname)
        rs_files = sorted(
            p for p in crate_dir.rglob("*.rs")
            if "target" not in p.relative_to(crate_dir).parts
        )
        for rs_path in rs_files:
            try:
                text = rs_path.read_text(encoding="utf-8")
            except OSError as e:
                raise Fatal(f"cannot read Rust source {rs_path}: {e}")
            tokens = tokenize_rust(text)
            in_cfg_test = mark_cfg_test_tokens(tokens)
            violations.extend(_scan_s1_file(cname, crate_dir, rs_path, tokens, in_cfg_test))
            rel_parts = rs_path.relative_to(crate_dir).parts
            if layer in ("contract", "domain") and rel_parts and rel_parts[0] == "src":
                violations.extend(_scan_s2_file(cname, layer, crate_dir, rs_path, tokens, in_cfg_test))

    if scanned_crates == 0:
        raise Fatal(f"no workspace crate directories found under source root {source_root}")
    return violations


def main(argv=None):
    ap = argparse.ArgumentParser(description="Workspace module-boundary checker (MOD-02, PROVISIONAL layers).")
    ap.add_argument("--metadata-json", help="cargo metadata JSON (default: run cargo metadata --locked)")
    ap.add_argument("--layers", default=str(DEFAULT_LAYERS))
    ap.add_argument("--notices", default=str(DEFAULT_NOTICES))
    ap.add_argument("--source-root", help="workspace root for S1/S2 Rust source scan (default: repo root unless --metadata-json is used)")
    ap.add_argument("--skip-source-scan", action="store_true", help="skip S1/S2 source scans (for synthetic metadata-only runs)")
    args = ap.parse_args(argv)
    try:
        meta = load_metadata(args.metadata_json)
        layers = load_layers(args.layers)
        try:
            notices = parse_notices(Path(args.notices).read_text(encoding="utf-8"))
        except OSError as e:
            raise Fatal(f"cannot read notices {args.notices}: {e}")
        violations, notes = check(meta, layers, notices)
        if not args.skip_source_scan:
            src_root = None
            if args.source_root is not None:
                src_root = Path(args.source_root)
            elif args.metadata_json is None:
                src_root = ROOT
            if src_root is not None:
                violations.extend(check_sources(src_root, meta, layers))
    except Fatal as e:
        print(f"check_module_boundaries.py: {e}", file=sys.stderr)
        return 2
    print(f"layer map status: {layers.get('status', 'UNSTATED')} ({layers.get('source', '')})")
    for n in notes:
        print(f"NOTE {n}")
    for code, msg in violations:
        print(f"FAIL {code} {msg}")
    for item in NOT_AUTOMATED:
        print(f"NOT AUTOMATED {item}")
    if violations:
        print(f"FAIL: {len(violations)} boundary violation(s)")
        return 1
    print("PASS: module boundaries satisfy the automated rules")
    return 0


if __name__ == "__main__":
    sys.exit(main())
