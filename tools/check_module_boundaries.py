#!/usr/bin/env python3
"""Module-boundary checker for the Rust workspace (stdlib only).

Input: `cargo metadata --format-version 1 --locked` (or --metadata-json FILE for tests),
the layer map crates/layers.json, and THIRD-PARTY-NOTICES.md. Layer map is PROVISIONAL
(crates/README.md; ADR-0010 is not on this branch). Intent: CR-ENG-001 MOD-02 / CR-ENG-002 rules,
see R1-R13 in the scratchpad record R3-LANE-FI.md. Only mechanically checkable rules are enforced;
the rest are printed as NOT AUTOMATED on every run.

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

Usage: check_module_boundaries.py [--metadata-json FILE] [--layers FILE] [--notices FILE]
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
NOT_AUTOMATED = [
    "R3 contract std/foundational allowlist beyond layers.json contract_external_allowlist (manifest intent)",
    "R5/R6 port-level adapter scoping and entrypoint-only composition semantics (layer-level edges automated in B3)",
    "R7 deep imports and publicInterfaces (no publicInterfaces in manifests)",
    "R10 manifest-to-cargo dependency parity (cargo metadata is the single source here)",
    "R11 license decision (tools/check_licenses.py; UNLICENSED is an owner decision)",
    "R12 source-level capability scan (std::net, SystemTime, env::var); only dependency deny list automated",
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


def main(argv=None):
    ap = argparse.ArgumentParser(description="Workspace module-boundary checker (MOD-02, PROVISIONAL layers).")
    ap.add_argument("--metadata-json", help="cargo metadata JSON (default: run cargo metadata --locked)")
    ap.add_argument("--layers", default=str(DEFAULT_LAYERS))
    ap.add_argument("--notices", default=str(DEFAULT_NOTICES))
    args = ap.parse_args(argv)
    try:
        meta = load_metadata(args.metadata_json)
        layers = load_layers(args.layers)
        try:
            notices = parse_notices(Path(args.notices).read_text(encoding="utf-8"))
        except OSError as e:
            raise Fatal(f"cannot read notices {args.notices}: {e}")
    except Fatal as e:
        print(f"check_module_boundaries.py: {e}", file=sys.stderr)
        return 2
    violations, notes = check(meta, layers, notices)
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
