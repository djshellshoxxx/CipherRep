#!/usr/bin/env python3
"""Isolation, manifest and license checks for every directory under experimental/ (stdlib only).

The root gates see only the root workspace; this covers what sits beside it. Rules, per
experimental/<name>/:
  E1 each Cargo workspace declares its own [workspace]; members are publish=false and UNLICENSED
  E2 Cargo.lock, README.md, SECURITY_STATUS.md, THIRD-PARTY-NOTICES.md, cipherrep.module.json exist
     (a nested workspace needs Cargo.lock and THIRD-PARTY-NOTICES.md)
  E3 README.md and SECURITY_STATUS.md say experimental-unqualified; README.md links the CDL
     homepage and project index
  E4 the manifest passes the CR-ENG-002 schema, references existing paths, and declares qualification experimental-unqualified
  E5 cargo metadata --locked resolves, and no path dependency leaves the directory
  E6 no Cargo.toml, go.mod, go.work or package.json outside experimental/ points into it
  E7 tools/check_licenses.py rules pass for each workspace (legacy 'A/B' read as OR, with a NOTE)
Anything in experimental/ that is not a module directory is a finding.

Usage: python3 -I tools/check_experimental.py [--root DIR]
Exit: 0 pass, 1 findings, 2 setup error.
"""
import argparse
import importlib.util
import json
import os
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQUIRED_FILES = ("Cargo.lock", "README.md", "SECURITY_STATUS.md", "THIRD-PARTY-NOTICES.md",
                  "cipherrep.module.json")
NESTED_REQUIRED_FILES = ("Cargo.lock", "THIRD-PARTY-NOTICES.md")
QUALIFICATION = "experimental-unqualified"
CDL_HOME = "https://djshellshoxxx.github.io/circuitdriftlabs/"
SKIP_DIRS = frozenset({"target", "node_modules"})


def _load_tool(name):
    # `python3 -I` leaves tools/ off sys.path.
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cl = _load_tool("check_licenses")
vm = _load_tool("validate_manifests")


def _files(top, names, skip=()):
    for dirpath, dirnames, filenames in os.walk(top):
        here = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames
                             if d not in SKIP_DIRS and not d.startswith(".") and here / d not in skip)
        for f in sorted(filenames):
            if f in names:
                yield here / f


def _toml(path, rel, findings):
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        findings.append(f"{rel}: unreadable TOML: {exc}")
        return None


def _check_documents(mdir, rel, findings):
    for name in ("README.md", "SECURITY_STATUS.md"):
        path = mdir / name
        if path.is_file() and QUALIFICATION not in path.read_text(encoding="utf-8"):
            findings.append(f"E3 {rel}/{name}: does not say {QUALIFICATION}")
    readme = mdir / "README.md"
    if readme.is_file():
        text = readme.read_text(encoding="utf-8")
        for link in (CDL_HOME, CDL_HOME + "#projects"):
            if not re.search(re.escape(link) + r"(?=[)\s>\"']|$)", text):
                findings.append(f"E3 {rel}/README.md: missing link {link}")


def _check_manifest(mdir, rel, schema, findings):
    path = mdir / "cipherrep.module.json"
    if not path.is_file():
        return
    mrel = f"E4 {rel}/{path.name}"
    doc = vm.load_json_strict(path, mrel, findings)
    if doc is None:
        return
    before = len(findings)
    vm.check_schema(doc, schema, schema, mrel, findings)
    if len(findings) != before:
        return
    vm.check_manifest_semantics(doc, mrel, findings)
    vm.check_paths_exist(doc, mdir, mrel, findings)
    if doc["qualification"] != QUALIFICATION:
        findings.append(f"{mrel}: qualification {doc['qualification']!r} must be {QUALIFICATION!r}")


def _check_workspace(wdir, mdir, rel, policy, findings, notes):
    """E1, E5 and E7 for one Cargo workspace. Returns the member manifest paths."""
    try:
        meta = cl.load_metadata(None, wdir / "Cargo.toml")
    except cl.Fatal as exc:
        findings.append(f"E5 {rel}: {exc}")
        return set()
    members = set()
    for pkg in meta["packages"]:
        manifest = Path(pkg["manifest_path"]).resolve()
        if pkg["source"] is None and not manifest.is_relative_to(mdir.resolve()):
            findings.append(f"E5 {rel}: path dependency {pkg['name']} leaves the directory ({manifest})")
        if pkg["id"] in meta["workspace_members"]:
            members.add(manifest)
            if pkg.get("publish") != []:
                findings.append(f"E1 {rel}: package {pkg['name']} must set publish = false")
            if pkg.get("license") != "UNLICENSED":
                findings.append(f"E1 {rel}: package {pkg['name']} license must be UNLICENSED")
    lock = wdir / "Cargo.lock"
    notices = wdir / "THIRD-PARTY-NOTICES.md"
    if lock.is_file() and notices.is_file():
        lock_doc = _toml(lock, f"E7 {rel}/Cargo.lock", findings)
        if lock_doc is not None:
            slash = []
            failures, _, _ = cl.check(meta, lock_doc, cl.parse_notices(notices.read_text(encoding="utf-8")),
                                      policy, slash)
            findings.extend(f"E7 {rel}: {f}" for f in failures)
            notes.extend(f"{rel}: {n}" for n in slash)
    return members


def check_module(root, mdir, schema, policy, findings, notes):
    rel = mdir.relative_to(root).as_posix()
    for name in REQUIRED_FILES:
        if not (mdir / name).is_file():
            findings.append(f"E2 {rel}: missing {name}")
    _check_documents(mdir, rel, findings)
    _check_manifest(mdir, rel, schema, findings)

    if not (mdir / "Cargo.toml").is_file():
        findings.append(f"E2 {rel}: missing Cargo.toml")
        return
    members, plain = set(), []
    for manifest in _files(mdir, {"Cargo.toml"}):
        wdir = manifest.parent
        wrel = wdir.relative_to(root).as_posix()
        doc = _toml(manifest, f"E1 {wrel}/Cargo.toml", findings)
        if doc is None:
            continue
        if "workspace" not in doc:
            plain.append(manifest)
            if wdir == mdir:
                findings.append(f"E1 {wrel}: Cargo.toml has no [workspace] of its own")
            continue
        if wdir != mdir:
            for name in NESTED_REQUIRED_FILES:
                if not (wdir / name).is_file():
                    findings.append(f"E2 {wrel}: missing {name}")
        members |= _check_workspace(wdir, mdir, wrel, policy, findings, notes)
    for manifest in plain:
        if manifest.parent != mdir and manifest.resolve() not in members:
            findings.append(f"E1 {manifest.relative_to(root).as_posix()}: not a member of any checked workspace")


def _cargo_paths(node, key=None):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _cargo_paths(v, k)
    elif isinstance(node, list):
        for v in node:
            yield from _cargo_paths(v, key)
    elif isinstance(node, str) and key in ("path", "members", "default-members"):
        yield node


def _references(path):
    """Strings in a build manifest that can name a path or module."""
    if path.name == "Cargo.toml":
        yield from _cargo_paths(tomllib.loads(path.read_text(encoding="utf-8")))
    elif path.name == "package.json":
        stack = [json.loads(path.read_text(encoding="utf-8"))]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)
            elif isinstance(node, str):
                yield node
    else:
        for line in path.read_text(encoding="utf-8").splitlines():
            yield from re.sub(r"(^|\s)//.*", "", line).split()


def check_outside(root, findings):
    target = (root / "experimental").resolve()
    for path in _files(root, {"Cargo.toml", "go.mod", "go.work", "package.json"}, skip={root / "experimental"}):
        rel = path.relative_to(root).as_posix()
        try:
            refs = list(_references(path))
        except (OSError, ValueError) as exc:
            findings.append(f"E6 {rel}: unreadable: {exc}")
            continue
        for ref in refs:
            value = ref.removeprefix("file:").removeprefix("link:")
            local = value.startswith(".") or path.name == "Cargo.toml"
            resolved = (path.parent / value).resolve() if local else None
            if "/experimental/" in value or value.startswith("experimental/") or (
                    resolved is not None and resolved.is_relative_to(target)):
                findings.append(f"E6 {rel}: refers into experimental/ ({ref})")


def check(root):
    """Return (findings, notes, module_count)."""
    root = Path(root).resolve()
    exp = root / "experimental"
    if not exp.is_dir():
        raise cl.Fatal(f"{exp} is not a directory")
    try:
        schema = json.loads((ROOT / vm.SCHEMA_REL).read_text(encoding="utf-8"))
        policy = json.loads((ROOT / "tools" / "license-policy.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise cl.Fatal(f"cannot read schema or policy: {exc}")
    findings, notes, count = [], [], 0
    for entry in sorted(exp.iterdir()):
        if entry.is_symlink() or not entry.is_dir():
            findings.append(f"experimental/{entry.name}: not a module directory")
            continue
        count += 1
        check_module(root, entry, schema, policy, findings, notes)
    check_outside(root, findings)
    return findings, notes, count


def main(argv=None):
    ap = argparse.ArgumentParser(description="Checks for the isolated experimental/ directories.")
    ap.add_argument("--root", default=str(ROOT))
    args = ap.parse_args(argv)
    try:
        findings, notes, count = check(args.root)
    except cl.Fatal as exc:
        print(f"check_experimental.py: {exc}", file=sys.stderr)
        return 2
    for note in notes:
        print(f"NOTE {note}")
    for finding in findings:
        print(f"FAIL {finding}")
    print(f"check_experimental: {count} module(s), {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
