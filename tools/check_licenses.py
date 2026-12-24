#!/usr/bin/env python3
"""License and notice consistency checker (stdlib only).

Inputs: `cargo metadata --all-features --format-version 1 --locked` (or --metadata-json FILE),
Cargo.lock, THIRD-PARTY-NOTICES.md, tools/license-policy.json.

Rules:
  - Every external package's SPDX expression must be satisfiable from the allowlist:
    OR passes if any branch passes, AND needs all, `X WITH Y` is not allowlisted.
    Anything else (GPL/AGPL/LGPL/SSPL/BUSL/'Clear' variants, unknown ids, missing license,
    unparseable expression) is NEEDS-OWNER-REVIEW and fails the check.
  - Workspace crates whose license is UNLICENSED (or missing) are OWNER-DECISION items.
    They are reported separately and do not fail. No license is selected here.
  - Every external Cargo.lock package must be listed at its locked version in
    THIRD-PARTY-NOTICES.md (NOT LISTED / STALE NOTICE VERSION fail). Notice rows for
    packages not in Cargo.lock fail (STALE notice row).

With --legacy-slash-or, Cargo's old 'A/B' form is read as 'A OR B' and a NOTE is printed for each
such package. Without the flag it stays unparseable.

Usage: check_licenses.py [--manifest-path FILE | --metadata-json FILE] [--lock FILE]
                         [--notices FILE] [--policy FILE] [--legacy-slash-or]
Exit: 0 pass (owner decisions may be listed); 1 failures; 2 setup error.
"""
import argparse
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOCK = ROOT / "Cargo.lock"
DEFAULT_NOTICES = ROOT / "THIRD-PARTY-NOTICES.md"
DEFAULT_POLICY = ROOT / "tools" / "license-policy.json"
TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")
BOOL_OPS = {"AND", "OR"}
LEGACY_SLASH_RE = re.compile(r"[A-Za-z0-9.+-]+(/[A-Za-z0-9.+-]+)+")


class Fatal(Exception):
    """Setup error: exit 2."""


# ---- SPDX expression evaluation -------------------------------------------------------

def _parse(expr):
    """Parse an SPDX license expression into nested tuples. Raises ValueError if malformed."""
    toks = TOKEN_RE.findall(expr)
    pos = 0

    def peek():
        return toks[pos] if pos < len(toks) else None

    def take():
        nonlocal pos
        t = peek()
        if t is None:
            raise ValueError("unexpected end of expression")
        pos += 1
        return t

    def atom():
        t = take()
        if t == "(":
            node = or_expr()
            if take() != ")":
                raise ValueError("missing ')'")
            return node
        if t in (")",) or t in BOOL_OPS or t == "WITH":
            raise ValueError(f"unexpected {t!r}")
        if peek() == "WITH":
            take()
            exc = take()
            if exc in (")", "(") or exc in BOOL_OPS:
                raise ValueError("WITH needs an exception id")
            return ("with", t, exc)
        return ("leaf", t)

    def and_expr():
        node = atom()
        parts = [node]
        while peek() == "AND":
            take()
            parts.append(atom())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def or_expr():
        node = and_expr()
        parts = [node]
        while peek() == "OR":
            take()
            parts.append(and_expr())
        return parts[0] if len(parts) == 1 else ("or", parts)

    tree = or_expr()
    if pos != len(toks):
        raise ValueError(f"trailing tokens from {toks[pos]!r}")
    return tree


def _leaf_ok(tok, allowlist):
    return tok in allowlist


def _eval(node, allowlist):
    """Return (ok, bad_terms) for a parsed node."""
    kind = node[0]
    if kind == "leaf":
        ok = _leaf_ok(node[1], allowlist)
        return ok, [] if ok else [node[1]]
    if kind == "with":
        term = f"{node[1]} WITH {node[2]}"
        return False, [term]
    results = [_eval(child, allowlist) for child in node[1]]
    if kind == "or":
        ok = any(r[0] for r in results)
        bad = [b for r in results for b in r[1]]
        return ok, [] if ok else bad
    ok = all(r[0] for r in results)
    bad = [b for r in results for b in r[1]]
    return ok, bad


def evaluate(expr, allowlist):
    """(ok, bad_terms) for an SPDX expression. ValueError if the expression is malformed."""
    return _eval(_parse(expr), set(allowlist))


def review_family(term, policy):
    for p in policy.get("review_prefixes", []):
        if term.startswith(p):
            return p.rstrip("-")
    for c in policy.get("review_contains", []):
        if c in term:
            return f"contains {c!r}"
    return None


# ---- Cargo.lock / notices -------------------------------------------------------------

def parse_notices(text):
    """[(name, version)] for notices table rows in Cargo.lock scope: every '## ' section
    except Python sections (those are pinned in tools/requirements.txt, not Cargo.lock)."""
    rows = []
    in_scope = True
    for line in text.splitlines():
        if line.startswith("## "):
            in_scope = "python" not in line.lower()
            continue
        if not in_scope or not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 2 and re.match(r"^\d", cells[1]):
            rows.append((cells[0], cells[1]))
    return rows


def lock_external(lock_doc):
    """[(name, version)] for Cargo.lock packages that come from a registry or git source."""
    out = []
    for pkg in lock_doc.get("package", []):
        src = pkg.get("source", "")
        if src.startswith(("registry+", "git+", "sparse+")):
            out.append((pkg["name"], pkg["version"]))
    return out


# ---- core check ------------------------------------------------------------------------

def check(meta, lock_doc, notice_rows, policy, legacy_slash_notes=None):
    """Return (failures, owner_decisions, info). Pure: no I/O.

    Passing a list as legacy_slash_notes enables the 'A/B' reading and collects one note per use."""
    failures, owner, info = [], [], []
    allow = policy["allowlist"]
    ws = set(meta["workspace_members"])
    meta_pkgs = {}
    for p in meta["packages"]:
        meta_pkgs.setdefault((p["name"], p["version"]), p)
    unlicensed_values = set(policy.get("workspace_unlicensed_values", []))

    for pkg in meta["packages"]:
        if pkg["id"] in ws:
            lic = pkg.get("license")
            if lic is None or lic in unlicensed_values:
                owner.append(f"OWNER-DECISION workspace crate {pkg['name']} {pkg['version']}: "
                             f"license {lic or 'missing'} (owner has not chosen a license; none selected here)")

    externals = lock_external(lock_doc)
    ext_set = set(externals)
    for name, version in sorted(externals):
        pkg = meta_pkgs.get((name, version))
        if pkg is None:
            failures.append(f"NO-METADATA {name} {version}: in Cargo.lock but not in cargo metadata")
            continue
        lic = pkg.get("license")
        if not lic:
            failures.append(f"NEEDS-OWNER-REVIEW {name} {version}: missing license")
            continue
        expr = lic
        if legacy_slash_notes is not None and LEGACY_SLASH_RE.fullmatch(lic):
            expr = lic.replace("/", " OR ")
            legacy_slash_notes.append(f"{name} {version}: legacy {lic!r} read as {expr!r}")
        try:
            ok, bad = evaluate(expr, allow)
        except ValueError as e:
            failures.append(f"NEEDS-OWNER-REVIEW {name} {version}: {lic!r} unparseable ({e})")
            continue
        if ok:
            info.append(f"ALLOWED {name} {version}: {lic}")
        else:
            notes = []
            for term in bad:
                fam = review_family(term, policy)
                notes.append(f"{term} ({fam})" if fam else term)
            failures.append(f"NEEDS-OWNER-REVIEW {name} {version}: {lic}: disallowed term(s) "
                            f"{', '.join(notes)}")

    listed = set(notice_rows)
    by_name = {}  # name -> listed versions, for STALE NOTICE VERSION messages
    for n, v in notice_rows:
        by_name.setdefault(n, set()).add(v)
    for name, version in sorted(ext_set):
        if (name, version) in listed:
            continue
        if name in by_name:
            failures.append(f"STALE NOTICE VERSION {name}: notices list {', '.join(sorted(by_name[name]))}, "
                            f"Cargo.lock has {version}")
        else:
            failures.append(f"NOT LISTED {name} {version}: missing from THIRD-PARTY-NOTICES.md")
    for name, version in sorted(listed - ext_set):
        failures.append(f"STALE notice row {name} {version}: not in Cargo.lock")
    return failures, owner, info


# ---- CLI -------------------------------------------------------------------------------

def load_metadata(path, manifest_path=None):
    if path:
        try:
            return json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise Fatal(f"cannot read metadata {path}: {e}")
    try:
        cmd = ["cargo", "metadata", "--all-features", "--format-version", "1", "--locked"]
        if manifest_path:
            cmd += ["--manifest-path", str(manifest_path)]
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, check=False)
    except OSError as e:
        raise Fatal(f"cannot run cargo: {e}")
    if proc.returncode != 0:
        raise Fatal(f"cargo metadata failed: {proc.stderr.strip()[-300:]}")
    return json.loads(proc.stdout)


def main(argv=None):
    ap = argparse.ArgumentParser(description="License and THIRD-PARTY-NOTICES consistency checker.")
    ap.add_argument("--metadata-json", help="cargo metadata JSON (default: cargo metadata --locked)")
    ap.add_argument("--manifest-path", help="Cargo.toml to resolve (default: the root workspace)")
    ap.add_argument("--legacy-slash-or", action="store_true", help="read 'A/B' licenses as 'A OR B'")
    ap.add_argument("--lock", default=str(DEFAULT_LOCK))
    ap.add_argument("--notices", default=str(DEFAULT_NOTICES))
    ap.add_argument("--policy", default=str(DEFAULT_POLICY))
    args = ap.parse_args(argv)
    try:
        meta = load_metadata(args.metadata_json, args.manifest_path)
        try:
            lock_doc = tomllib.loads(Path(args.lock).read_text(encoding="utf-8"))
            policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
            notices = parse_notices(Path(args.notices).read_text(encoding="utf-8"))
        except (OSError, ValueError, tomllib.TOMLDecodeError) as e:
            raise Fatal(f"cannot read input: {e}")
        if "allowlist" not in policy:
            raise Fatal(f"policy {args.policy} lacks 'allowlist'")
    except Fatal as e:
        print(f"check_licenses.py: {e}", file=sys.stderr)
        return 2
    slash_notes = [] if args.legacy_slash_or else None
    failures, owner, info = check(meta, lock_doc, notices, policy, slash_notes)
    for line in slash_notes or []:
        print(f"NOTE {line}")
    for line in info:
        print(f"OK {line}")
    for line in owner:
        print(line)
    for line in failures:
        print(f"FAIL {line}")
    print(f"license check: {len(info)} allowed, {len(owner)} owner-decision item(s), "
          f"{len(failures)} failure(s)")
    if failures:
        return 1
    print("PASS: licenses and notices consistent with policy")
    return 0


if __name__ == "__main__":
    sys.exit(main())
