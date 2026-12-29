#!/usr/bin/env python3
"""Machine-readable specification traceability checker (stdlib only, fail closed).

Validates the PROVISIONAL registries under spec/schemas/:
  - spec/schemas/meta/{requirements,trust-assumptions,traceability}.schema.json
  - spec/schemas/registry/{requirements,trust-assumptions,traceability}.v0.json

Checks (all fail closed):
  1. Strict JSON parsing (rejects duplicate object keys) and Draft 2020-12 $schema/$id conventions.
  2. Stability guard: rejects "normative" in meta-schema stability enums and in all registry/entry fields.
  3. Every spec/ADR/security source citation (`path:line` or `path:start-end`) resolves to an existing
     file with valid 1-based inclusive line bounds.
  4. Unique IDs across requirements, trust assumptions, and traceability links, plus exact 1-to-1
     bijection between requirements.v0.json and traceability.v0.json.
  5. Every trust_assumption ref in requirements exists in trust-assumptions.v0.json.
  6. Every profile exists in tests/fixtures/schema/fixture-v0.1.schema.json; every fixture ID exists
     under tests/fixtures/ and its profile is listed in the link's profiles array.
  7. Every rust_modules entry resolves to an existing regular file under crates/.
  8. Every blocking_decisions ID (D1-D5, OD-*, B*) exists in docs/decision-register.md,
     docs/owner-decisions.md, or spec/schemas/.
  9. Enforcement-status invariants:
       - implemented_mock requires non-empty fixtures and non-empty rust_modules
       - partially_implemented_mock requires non-empty blocking_decisions and (fixtures or rust_modules)
       - blocked / out_of_scope_crypto require non-empty blocking_decisions
       - link.blocking_decisions must equal requirement.blocking_decisions
  10. Active specification coverage: every required active spec and ADR-0007..0009 has >=1 requirement.

Usage: python3 -I tools/check_traceability.py [--root DIR]
Exit: 0 clean, 1 findings, 2 setup error.
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ID_BASE = "https://circuitdriftlabs.invalid/cipherrep/schemas/v0/"
SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema"
ALLOWED_STABILITY = frozenset({"provisional", "proposed"})
ALLOWED_MODALITY = frozenset({"MUST", "MUST_NOT", "SHOULD", "MAY", "POLICY_RULE"})
ALLOWED_ENFORCEMENT = frozenset({
    "implemented_mock",
    "partially_implemented_mock",
    "blocked",
    "out_of_scope_crypto",
})
ALLOWED_ROLES = frozenset({
    "holder",
    "rater",
    "issuer",
    "aggregator",
    "custodian",
    "verifier",
    "registry",
    "network",
    "system",
})
ALLOWED_MITIGATION = frozenset({"mock_only", "policy_only", "blocked", "residual_risk"})

REQUIRED_COVERED_DOCS = (
    "spec/protocol.md",
    "spec/reputation-arithmetic-v0.md",
    "spec/identifiers-and-policy.md",
    "spec/verifier-outcomes.md",
    "spec/versioning-and-compatibility.md",
    "spec/lifecycle-contracts.md",
    "spec/native-issuance-policy.md",
    "spec/relationship-diversity-confidence.md",
    "docs/adr/0007-native-ratings-only.md",
    "docs/adr/0008-product-policy-defaults.md",
    "docs/adr/0009-relationship-diversity-weighting.md",
)

SOURCE_REF_RE = re.compile(
    r"^(spec/[a-z0-9-]+\.md|docs/adr/[0-9]{4}-[a-z0-9-]+\.md|security/[a-z0-9-]+\.md):([0-9]+)(?:-([0-9]+))?$"
)
REQ_ID_RE = re.compile(r"^REQ-[A-Z0-9]+-[0-9]{2}$")
TA_ID_RE = re.compile(r"^TA-[0-9]{2}$")
DECISION_RE = re.compile(r"^(D[1-5]|OD-[A-Z]+[0-9]+|B[0-9]+[a-z]?)$")
RUST_MOD_RE = re.compile(r"^crates/[a-z0-9-]+/src/[a-z0-9_/]+\.rs$")

META_FILES = (
    "spec/schemas/meta/requirements.schema.json",
    "spec/schemas/meta/trust-assumptions.schema.json",
    "spec/schemas/meta/traceability.schema.json",
)
REGISTRY_FILES = (
    "spec/schemas/registry/requirements.v0.json",
    "spec/schemas/registry/trust-assumptions.v0.json",
    "spec/schemas/registry/traceability.v0.json",
)


def _no_dup_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate object key {k!r}")
        out[k] = v
    return out


def load_strict_json(path: Path, rel: str, findings: list[str]):
    if not path.is_file():
        findings.append(f"{rel}: missing required file")
        return None
    try:
        text = path.read_text(encoding="utf-8")
        return json.loads(text, object_pairs_hook=_no_dup_pairs)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        findings.append(f"{rel}: strict JSON load failed: {exc}")
        return None


def _check_header(doc, rel: str, expected_id_rel: str, findings: list[str]):
    if not isinstance(doc, dict):
        findings.append(f"{rel}: top-level value must be an object")
        return False
    if doc.get("$schema") != SCHEMA_DRAFT:
        findings.append(f"{rel}: $schema {doc.get('$schema')!r} != {SCHEMA_DRAFT!r}")
    want_id = ID_BASE + expected_id_rel
    if doc.get("$id") != want_id:
        findings.append(f"{rel}: $id {doc.get('$id')!r} != {want_id!r}")
    return True


def _check_meta_schema(doc, rel: str, findings: list[str]):
    defs = doc.get("$defs")
    stab = defs.get("stability") if isinstance(defs, dict) else None
    enum = stab.get("enum") if isinstance(stab, dict) else None
    if not isinstance(enum, list) or not enum:
        findings.append(f"{rel}: missing $defs.stability.enum")
        return
    if "normative" in enum:
        findings.append(f"{rel}: meta-schema stability enum must reject 'normative'")
    if set(enum) != ALLOWED_STABILITY:
        findings.append(f"{rel}: meta-schema stability enum {enum!r} != {sorted(ALLOWED_STABILITY)!r}")


def _check_source_ref(ref, root: Path, where: str, line_cache: dict[str, int | None], findings: list[str]) -> str | None:
    if not isinstance(ref, str):
        findings.append(f"{where}: source must be a string")
        return None
    m = SOURCE_REF_RE.fullmatch(ref)
    if not m:
        findings.append(f"{where}: malformed source reference {ref!r}")
        return None
    fpath, s_str, e_str = m.group(1), m.group(2), m.group(3)
    start = int(s_str)
    end = int(e_str) if e_str is not None else start
    if fpath not in line_cache:
        full = root / fpath
        if full.is_file():
            line_cache[fpath] = len(full.read_text(encoding="utf-8").splitlines())
        else:
            line_cache[fpath] = None
    total = line_cache[fpath]
    if total is None:
        findings.append(f"{where}: source file {fpath!r} does not exist")
        return None
    if not (1 <= start <= end <= total):
        findings.append(f"{where}: source {ref!r} line range out of bounds (file has {total} lines)")
        return fpath
    return fpath


def _load_known_decisions(root: Path, findings: list[str]) -> set[str]:
    known: set[str] = set()
    dr = root / "docs/decision-register.md"
    if dr.is_file():
        known.update(re.findall(r"^\|\s*(D[1-5])\s*\|", dr.read_text(encoding="utf-8"), flags=re.MULTILINE))
    else:
        findings.append("docs/decision-register.md: missing decision register")

    od = root / "docs/owner-decisions.md"
    if od.is_file():
        known.update(re.findall(r"^###\s+(OD-[A-Z]+[0-9]+):", od.read_text(encoding="utf-8"), flags=re.MULTILINE))
    else:
        findings.append("docs/owner-decisions.md: missing owner decision register")

    # Blockers B<n>[a-z]? recorded across spec/schemas/README.md, outcomes.v0.json, and record skeletons.
    sdir = root / "spec/schemas"
    if sdir.is_dir():
        for p in sorted(sdir.rglob("*")):
            if p.is_file() and p.suffix in (".md", ".json"):
                text = p.read_text(encoding="utf-8")
                known.update(re.findall(r"\b(B[0-9]+[a-z]?)\b", text))
                # Expand ranges like B4-B8 in spec/schemas/README.md
                for a, b in re.findall(r"\bB([0-9]+)-B([0-9]+)\b", text):
                    for n in range(int(a), int(b) + 1):
                        known.add(f"B{n}")
    return known


def _load_fixtures(root: Path, findings: list[str]) -> tuple[set[str], dict[str, str]]:
    schema_path = root / "tests/fixtures/schema/fixture-v0.1.schema.json"
    schema_doc = load_strict_json(schema_path, "tests/fixtures/schema/fixture-v0.1.schema.json", findings)
    profiles: set[str] = set()
    if isinstance(schema_doc, dict):
        try:
            profiles = set(schema_doc["properties"]["profile"]["enum"])
        except (KeyError, TypeError):
            findings.append("tests/fixtures/schema/fixture-v0.1.schema.json: missing properties.profile.enum")

    fixtures: dict[str, str] = {}
    fdir = root / "tests/fixtures"
    if fdir.is_dir():
        for p in sorted(fdir.rglob("*.json")):
            if "schema" in p.relative_to(fdir).parts:
                continue
            try:
                doc = json.loads(p.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(doc, dict) and isinstance(doc.get("fixture_id"), str) and isinstance(doc.get("profile"), str):
                fixtures[doc["fixture_id"]] = doc["profile"]
    return profiles, fixtures


def _check_stability(value, where: str, findings: list[str]):
    if value == "normative":
        findings.append(f"{where}: stability 'normative' is forbidden until an accepted ADR")
    elif value not in ALLOWED_STABILITY:
        findings.append(f"{where}: invalid stability {value!r} (expected one of {sorted(ALLOWED_STABILITY)})")


def _check_decisions(items, where: str, known_decisions: set[str], findings: list[str]) -> list[str]:
    if not isinstance(items, list):
        findings.append(f"{where}: blocking_decisions must be a list")
        return []
    seen = set()
    out = []
    for d in items:
        if not isinstance(d, str) or not DECISION_RE.fullmatch(d):
            findings.append(f"{where}: malformed decision id {d!r}")
            continue
        if d in seen:
            findings.append(f"{where}: duplicate decision id {d!r}")
            continue
        seen.add(d)
        if d not in known_decisions:
            findings.append(f"{where}: unknown blocking decision id {d!r}")
        out.append(d)
    return out


def check(root: Path) -> tuple[list[str], dict[str, int]]:
    root = Path(root).resolve()
    findings: list[str] = []
    stats = {"meta_schemas": 0, "requirements": 0, "trust_assumptions": 0, "links": 0}

    for rel in META_FILES:
        doc = load_strict_json(root / rel, rel, findings)
        if doc is None:
            continue
        id_rel = rel.removeprefix("spec/schemas/")
        if _check_header(doc, rel, id_rel, findings):
            _check_meta_schema(doc, rel, findings)
            stats["meta_schemas"] += 1

    reqs_doc = load_strict_json(root / REGISTRY_FILES[0], REGISTRY_FILES[0], findings)
    ta_doc = load_strict_json(root / REGISTRY_FILES[1], REGISTRY_FILES[1], findings)
    trace_doc = load_strict_json(root / REGISTRY_FILES[2], REGISTRY_FILES[2], findings)
    if reqs_doc is None or ta_doc is None or trace_doc is None:
        return findings, stats

    for doc, rel, reg_id in (
        (reqs_doc, REGISTRY_FILES[0], "requirements"),
        (ta_doc, REGISTRY_FILES[1], "trust-assumptions"),
        (trace_doc, REGISTRY_FILES[2], "traceability"),
    ):
        id_rel = rel.removeprefix("spec/schemas/")
        if not _check_header(doc, rel, id_rel, findings):
            continue
        if doc.get("registry_id") != reg_id:
            findings.append(f"{rel}: registry_id {doc.get('registry_id')!r} != {reg_id!r}")
        if doc.get("registry_version") != "0":
            findings.append(f"{rel}: registry_version {doc.get('registry_version')!r} != '0'")
        _check_stability(doc.get("stability"), rel, findings)

    known_decisions = _load_known_decisions(root, findings)
    known_profiles, fixture_to_profile = _load_fixtures(root, findings)
    line_cache: dict[str, int | None] = {}

    # 1. Trust assumptions
    ta_ids: set[str] = set()
    assumptions = ta_doc.get("assumptions")
    if not isinstance(assumptions, list) or not assumptions:
        findings.append("trust-assumptions.v0.json: assumptions must be a non-empty list")
        assumptions = []
    for idx, entry in enumerate(assumptions):
        where = f"trust-assumptions.v0.json:assumptions[{idx}]"
        if not isinstance(entry, dict):
            findings.append(f"{where}: entry must be an object")
            continue
        tid = entry.get("id")
        if not isinstance(tid, str) or not TA_ID_RE.fullmatch(tid):
            findings.append(f"{where}: invalid id {tid!r}")
        elif tid in ta_ids:
            findings.append(f"{where}: duplicate trust assumption id {tid!r}")
        else:
            ta_ids.add(tid)
        where = f"trust-assumptions.v0.json:{tid or idx}"
        _check_stability(entry.get("stability"), where, findings)
        if entry.get("role") not in ALLOWED_ROLES:
            findings.append(f"{where}: invalid role {entry.get('role')!r}")
        _check_source_ref(entry.get("source"), root, where, line_cache, findings)
        for text_key in ("statement", "failure_impact"):
            val = entry.get(text_key)
            if not isinstance(val, str) or not val.strip():
                findings.append(f"{where}: {text_key} must be a non-empty string")
        mit = entry.get("mitigation_status")
        if mit not in ALLOWED_MITIGATION:
            findings.append(f"{where}: invalid mitigation_status {mit!r}")
        decs = _check_decisions(entry.get("blocking_decisions"), where, known_decisions, findings)
        if mit == "blocked" and not decs:
            findings.append(f"{where}: mitigation_status 'blocked' requires non-empty blocking_decisions")
    stats["trust_assumptions"] = len(ta_ids)

    # 2. Requirements
    req_map: dict[str, dict] = {}
    covered_docs: set[str] = set()
    referenced_tas: set[str] = set()
    reqs = reqs_doc.get("requirements")
    if not isinstance(reqs, list) or not reqs:
        findings.append("requirements.v0.json: requirements must be a non-empty list")
        reqs = []
    for idx, entry in enumerate(reqs):
        where = f"requirements.v0.json:requirements[{idx}]"
        if not isinstance(entry, dict):
            findings.append(f"{where}: entry must be an object")
            continue
        rid = entry.get("id")
        if not isinstance(rid, str) or not REQ_ID_RE.fullmatch(rid):
            findings.append(f"{where}: invalid id {rid!r}")
            continue
        if rid in req_map:
            findings.append(f"{where}: duplicate requirement id {rid!r}")
            continue
        where = f"requirements.v0.json:{rid}"
        _check_stability(entry.get("stability"), where, findings)
        src_file = _check_source_ref(entry.get("source"), root, where, line_cache, findings)
        if src_file:
            covered_docs.add(src_file)
        if entry.get("modality") not in ALLOWED_MODALITY:
            findings.append(f"{where}: invalid modality {entry.get('modality')!r}")
        if not isinstance(entry.get("summary"), str) or not entry["summary"].strip():
            findings.append(f"{where}: summary must be a non-empty string")
        enf = entry.get("enforcement_status")
        if enf not in ALLOWED_ENFORCEMENT:
            findings.append(f"{where}: invalid enforcement_status {enf!r}")
        decs = _check_decisions(entry.get("blocking_decisions"), where, known_decisions, findings)
        if enf in ("partially_implemented_mock", "blocked", "out_of_scope_crypto") and not decs:
            findings.append(f"{where}: enforcement_status {enf!r} requires non-empty blocking_decisions")
        tas = entry.get("trust_assumptions")
        if not isinstance(tas, list):
            findings.append(f"{where}: trust_assumptions must be a list")
        else:
            seen_ta = set()
            for ta in tas:
                if not isinstance(ta, str) or ta not in ta_ids:
                    findings.append(f"{where}: unknown trust assumption reference {ta!r}")
                elif ta in seen_ta:
                    findings.append(f"{where}: duplicate trust assumption reference {ta!r}")
                else:
                    seen_ta.add(ta)
                    referenced_tas.add(ta)
        req_map[rid] = entry
    stats["requirements"] = len(req_map)

    for required_doc in REQUIRED_COVERED_DOCS:
        if required_doc not in covered_docs:
            findings.append(f"requirements.v0.json: required active specification {required_doc!r} has no traced requirement")

    for unused_ta in sorted(ta_ids - referenced_tas):
        findings.append(f"trust-assumptions.v0.json:{unused_ta}: unreferenced trust assumption")

    # 3. Traceability links
    link_map: dict[str, dict] = {}
    links = trace_doc.get("links")
    if not isinstance(links, list) or not links:
        findings.append("traceability.v0.json: links must be a non-empty list")
        links = []
    for idx, entry in enumerate(links):
        where = f"traceability.v0.json:links[{idx}]"
        if not isinstance(entry, dict):
            findings.append(f"{where}: entry must be an object")
            continue
        rid = entry.get("requirement_id")
        if not isinstance(rid, str) or not REQ_ID_RE.fullmatch(rid):
            findings.append(f"{where}: invalid requirement_id {rid!r}")
            continue
        if rid in link_map:
            findings.append(f"{where}: duplicate link for requirement_id {rid!r}")
            continue
        where = f"traceability.v0.json:{rid}"
        _check_stability(entry.get("stability"), where, findings)

        profs = entry.get("profiles")
        prof_set: set[str] = set()
        if not isinstance(profs, list):
            findings.append(f"{where}: profiles must be a list")
        else:
            for p in profs:
                if not isinstance(p, str) or p not in known_profiles:
                    findings.append(f"{where}: unknown profile {p!r}")
                elif p in prof_set:
                    findings.append(f"{where}: duplicate profile {p!r}")
                else:
                    prof_set.add(p)

        fxs = entry.get("fixtures")
        fx_seen: set[str] = set()
        if not isinstance(fxs, list):
            findings.append(f"{where}: fixtures must be a list")
            fxs = []
        else:
            for fid in fxs:
                if not isinstance(fid, str) or fid not in fixture_to_profile:
                    findings.append(f"{where}: unknown fixture id {fid!r}")
                elif fid in fx_seen:
                    findings.append(f"{where}: duplicate fixture id {fid!r}")
                else:
                    fx_seen.add(fid)
                    fx_prof = fixture_to_profile[fid]
                    if fx_prof not in prof_set:
                        findings.append(
                            f"{where}: fixture {fid!r} belongs to profile {fx_prof!r}, missing from link.profiles {sorted(prof_set)!r}"
                        )

        mods = entry.get("rust_modules")
        mod_seen: set[str] = set()
        if not isinstance(mods, list):
            findings.append(f"{where}: rust_modules must be a list")
            mods = []
        else:
            crates_root = (root / "crates").resolve()
            for mpath in mods:
                if not isinstance(mpath, str) or not RUST_MOD_RE.fullmatch(mpath):
                    findings.append(f"{where}: invalid rust_modules path {mpath!r}")
                    continue
                if mpath in mod_seen:
                    findings.append(f"{where}: duplicate rust_modules path {mpath!r}")
                    continue
                mod_seen.add(mpath)
                resolved = (root / mpath).resolve()
                if not resolved.is_relative_to(crates_root) or not resolved.is_file():
                    findings.append(f"{where}: rust_modules path {mpath!r} does not exist")

        decs = _check_decisions(entry.get("blocking_decisions"), where, known_decisions, findings)
        if not fx_seen and not mod_seen and not decs:
            findings.append(f"{where}: link must cite at least one fixture, rust_module, or blocking_decision")

        if rid not in req_map:
            findings.append(f"{where}: dangling link references unknown requirement {rid!r}")
        else:
            req = req_map[rid]
            req_decs = req.get("blocking_decisions") if isinstance(req.get("blocking_decisions"), list) else []
            if sorted(decs) != sorted(req_decs):
                findings.append(
                    f"{where}: blocking_decisions {sorted(decs)!r} != requirement {sorted(req_decs)!r}"
                )
            enf = req.get("enforcement_status")
            if enf == "implemented_mock":
                if not fx_seen:
                    findings.append(f"{where}: implemented_mock requirement must cite >=1 fixture")
                if not mod_seen:
                    findings.append(f"{where}: implemented_mock requirement must cite >=1 rust_modules file")
            elif enf == "partially_implemented_mock":
                if not fx_seen and not mod_seen:
                    findings.append(f"{where}: partially_implemented_mock requirement must cite >=1 fixture or rust_module")
        link_map[rid] = entry

    for rid in sorted(set(req_map) - set(link_map)):
        findings.append(f"traceability.v0.json: missing traceability link for requirement {rid!r}")

    stats["links"] = len(link_map)
    return findings, stats


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check machine-readable specification traceability registries.")
    ap.add_argument("--root", default=str(ROOT), help="repository root (default: this repo)")
    args = ap.parse_args(argv)
    root = Path(args.root)
    if not root.is_dir():
        print(f"check_traceability.py: --root is not a directory: {root}", file=sys.stderr)
        return 2
    findings, stats = check(root)
    for f in findings:
        print(f"FAIL {f}")
    print(
        f"check_traceability: meta={stats['meta_schemas']} requirements={stats['requirements']} "
        f"trust_assumptions={stats['trust_assumptions']} links={stats['links']}; {len(findings)} finding(s)"
    )
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
