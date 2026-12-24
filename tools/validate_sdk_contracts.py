#!/usr/bin/env python3
"""SDK contract validator (noncryptographic, stdlib only).

Checks the language-neutral SDK contract under sdk/contracts/:
  * contract.v0.json validates against contract.v0.schema.json with a stdlib subset of
    JSON Schema. Supported
    keywords: type, required, properties, additionalProperties(false), items, enum,
    const, pattern, minLength, minItems, additionalProperties(schema), $ref into #/$defs. Duplicate JSON keys fail.
  * every error code referenced by an operation exists in the errorModel, and every
    errorModel code is either in the reason list of spec/verifier-outcomes.md or is
    flagged "proposed": true. Explicit spec status mappings are cross-checked.
  * every operation has status blocked|unblocked; blocked items name blocking decisions
    drawn from blockedDecisions (D3, D4, D5, B1, B2). A decision whose status is UNDEFINED
    cannot block anything. opaque-bytes fields are x-blocked, and any operation whose
    inputs/outputs transitively reference such a type must be blocked by all of them.
  * every operation carries the CR-ENG-002 interface fields (crEng002). UNDECIDED values
    name an owner or blocker; BLOCKED values name blockers the operation is blocked by.
  * ownership.zeroization.blockedItem and serialization.canonicalBytes.blockedBy resolve.
  * targetOverrides only narrow an operation (add blockers); the effective status per
    target is checked against that target's operation table row.
  * every target doc in sdk/contracts/targets/ has the required sections and one table row
    per operation whose status and blocker cells match the effective contract status. A
    non-evm target doc must not claim that no crate, package, module or header exists.
  * the error code and operation tables in sdk/API_SPEC.md match the contract.
Exit status is 1 on any finding (fail closed). Use --root DIR to validate a copy, for
mutation tests. Contains no cryptographic code.
"""
import argparse
import json
import re
import sys
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parent.parent
CONTRACT_REL = "sdk/contracts/contract.v0.json"
SCHEMA_REL = "sdk/contracts/contract.v0.schema.json"
README_REL = "sdk/contracts/README.md"
API_SPEC_REL = "sdk/API_SPEC.md"
TARGET_DIR_REL = "sdk/contracts/targets"
OUTCOMES_REL = "spec/verifier-outcomes.md"

STATUSES = ("VALID", "INVALID", "UNSUPPORTED", "STALE", "INDETERMINATE")
CATEGORIES = ("INVALID_INPUT", "UNSUPPORTED", "STALE", "INDETERMINATE", "CONFLICT", "CAPABILITY_UNAVAILABLE")
GATE_STATUSES = ("CONTINUE",)  # a passed gate; never a verifier status
MAPPING_STATUSES = ("explicit-in-spec", "implied-by-status-definition", "undecided", "sdk-only")
MATURITY_LABELS = ("CONTRACT-ONLY", "PROVISIONAL")
REQUIRED_OPERATIONS = (
    "init", "negotiate_version", "load_policy", "evaluate_policy", "verify_presentation",
    "validate_credential", "lifecycle_apply_event", "conformance_run", "handle_release",
    "check_policy_binding", "check_freshness", "evaluate_pipeline", "evaluate_retention",
    "evaluate_diversity", "lifecycle_replay",
)
REQUIRED_ERRORS = {
    "lifecycle_apply_event": ("AUTHORIZATION_ALREADY_CONSUMED",),  # spec/lifecycle-contracts.md: MUST NOT consume twice
}
CRENG_KEYS = (
    "preconditions", "cancellation", "concurrency", "resourceLimits",
    "sideEffects", "atomicity", "retrySemantics", "unknownOutcomeRecovery",
)
TARGETS = {
    "rust": "rust.md",
    "wasm-typescript": "wasm-typescript.md",
    "python": "python.md",
    "go": "go.md",
    "c-abi": "c-abi.md",
    "evm": "evm.md",
}
TARGET_SECTIONS = (
    "## Packaging", "## Type mapping", "## Error mapping", "## Memory and ownership",
    "## Init and lifetime", "## Async model", "## Supported platforms", "## Blocked",
    "## Conformance harness",
)
README_SECTIONS = ("## Architecture", "## Stability policy", "## Dependency diagram")
BLOCKERS = ("D3", "D4", "D5", "B1", "B2")
PRIMITIVE_TYPES = ("string", "string?", "integer", "boolean", "bytes", "opaque-bytes", "opaque-handle")

# Explicit or definition-implied status mappings. Source: spec/verifier-outcomes.md
# (provisional additions section, plus status definitions for UNSUPPORTED_VERSION and
# TRUST_DATA_UNAVAILABLE). A contract entry that disagrees with these is a finding.
SPEC_MAPPINGS = {
    "UNSUPPORTED_CRITICAL_FIELD": "UNSUPPORTED",
    "INVALID_TRANSITION": "INVALID",
    "NOT_YET_VALID": "INVALID",
    "REPLAYED_CHALLENGE": "INVALID",
    "EXPIRED_PRESENTATION": "STALE",
    "STALE_SNAPSHOT": "STALE",
    "AUDIENCE_MISMATCH": "INVALID",
    "POLICY_MISMATCH": "INVALID",
    "UNSUPPORTED_SUITE": "UNSUPPORTED",
    "UNSUPPORTED_VERSION": "UNSUPPORTED",
    "TRUST_DATA_UNAVAILABLE": "INDETERMINATE",
}

_TYPE_CHECKS = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


def _no_duplicate_keys(pairs):
    keys = [k for k, _ in pairs]
    dups = sorted({k for k in keys if keys.count(k) > 1})
    if dups:
        raise ValueError("duplicate JSON keys: " + ", ".join(dups))
    return dict(pairs)


def load_json(path, rel, findings):
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        findings.append(f"{rel}: unreadable: {exc}")
        return None
    try:
        return json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except ValueError as exc:
        findings.append(f"{rel}: invalid JSON: {exc}")
        return None


def spec_reason_codes(text):
    """Reason codes named by spec/verifier-outcomes.md (suggested list + backticked codes)."""
    codes = set()
    for line in text.splitlines():
        if line.startswith("Suggested reason codes:"):
            body = line.split(":", 1)[1]
            codes.update(t.strip().rstrip(".") for t in body.split(",") if t.strip())
    codes.update(re.findall(r"`([A-Z][A-Z_]+)`", text))
    codes.discard("CONTINUE")  # fixture-only gate status, not a reason code
    return codes


def check_schema(value, schema, root, where, findings):
    """Stdlib subset of JSON Schema validation (see module docstring)."""
    if "$ref" in schema:
        ref = schema["$ref"]
        target = root.get("$defs", {}).get(ref[len("#/$defs/"):]) if ref.startswith("#/$defs/") else None
        if target is None:
            findings.append(f"schema: unresolvable $ref {ref!r}")
            return
        check_schema(value, target, root, where, findings)
        return
    types = schema.get("type")
    if types is not None:
        names = types if isinstance(types, list) else [types]
        if not any(_TYPE_CHECKS[n](value) for n in names):
            findings.append(f"{where}: expected {'|'.join(names)}, got {type(value).__name__}")
            return
    if "enum" in schema and value not in schema["enum"]:
        findings.append(f"{where}: value {value!r} not in enum")
    if "const" in schema and value != schema["const"]:
        findings.append(f"{where}: expected const {schema['const']!r}")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            findings.append(f"{where}: shorter than minLength {schema['minLength']}")
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            findings.append(f"{where}: {value!r} does not match pattern {schema['pattern']}")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            findings.append(f"{where}: fewer than minItems {schema['minItems']}")
        if "items" in schema:
            for i, item in enumerate(value):
                check_schema(item, schema["items"], root, f"{where}[{i}]", findings)
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                findings.append(f"{where}: missing required key '{key}'")
        props = schema.get("properties", {})
        for key, sub in value.items():
            if key in props:
                check_schema(sub, props[key], root, f"{where}.{key}", findings)
            elif schema.get("additionalProperties") is False:
                findings.append(f"{where}: unexpected key '{key}'")
            elif isinstance(schema.get("additionalProperties"), dict):
                check_schema(sub, schema["additionalProperties"], root, f"{where}.{key}", findings)


def check_type_expr(expr, type_names, where, findings):
    if expr in PRIMITIVE_TYPES:
        return
    if expr.startswith("enum:"):
        vals = expr[len("enum:"):].split("|")
        if not all(re.fullmatch(r"[A-Za-z0-9_-]+", v) for v in vals):
            findings.append(f"{where}: malformed enum type {expr!r}")
        return
    if expr.startswith("ref:"):
        if expr[len("ref:"):] not in type_names:
            findings.append(f"{where}: dangling type reference {expr!r}")
        return
    if expr.startswith("list:"):
        check_type_expr(expr[len("list:"):], type_names, where, findings)
        return
    findings.append(f"{where}: unknown type expression {expr!r}")


def check_blockers(ids, where, decisions, findings):
    if not isinstance(ids, list) or not ids:
        findings.append(f"{where}: blocked item must name a blocking decision ({'/'.join(BLOCKERS)})")
        return
    for b in ids:
        if b not in BLOCKERS:
            findings.append(f"{where}: unknown blocking decision {b!r}")
        elif (decisions.get(b) or {}).get("status") == "UNDEFINED":
            findings.append(f"{where}: blocking decision {b} is UNDEFINED and cannot block anything")


def bracket_tokens(text):
    """Tokens of the first [...] group in a CR-ENG-002 value, or None."""
    m = re.search(r"\[([^\]]*)\]", text)
    return None if m is None else [t.strip() for t in m.group(1).split(",") if t.strip()]


def type_refs(expr):
    if expr.startswith("ref:"):
        return [expr[len("ref:"):]]
    if expr.startswith("list:"):
        return type_refs(expr[len("list:"):])
    return []


def closure_blockers(types, tname, seen=None):
    """x-blocked decisions reachable from a type through ref:/list: edges."""
    seen = set() if seen is None else seen
    if tname in seen or tname not in types:
        return set()
    seen.add(tname)
    out = set()
    for fdef in types[tname].get("fields", {}).values():
        ftype = fdef.get("type", "")
        if ftype in ("opaque-bytes", "list:opaque-bytes"):
            out.update(fdef.get("x-blocked", []))
        for ref in type_refs(ftype):
            out |= closure_blockers(types, ref, seen)
    return out


def effective_status(contract, target, oid):
    """(status, blockers) for an operation as seen by one target, after targetOverrides."""
    op = next(o for o in contract["operations"] if o.get("id") == oid)
    status, blockers = op.get("status"), list(op.get("blockedBy", []))
    ov = contract.get("targetOverrides", {}).get(target, {}).get(oid)
    if ov:
        status = "blocked"
        blockers = blockers + [b for b in ov.get("blockedBy", []) if b not in blockers]
    return status, blockers


def check_creng(op, where, findings):
    creng = op.get("crEng002", {})
    for key in CRENG_KEYS:
        value = creng.get(key)
        if not isinstance(value, str) or not value:
            findings.append(f"{where}.crEng002.{key}: missing or empty")
            continue
        if value.startswith("UNDECIDED"):
            tokens = bracket_tokens(value) or []
            if not any(t.startswith("owner:") or t in BLOCKERS for t in tokens):
                findings.append(f"{where}.crEng002.{key}: UNDECIDED must name a blocker or owner in [...]")
        elif value.startswith("BLOCKED"):
            tokens = bracket_tokens(value)
            if op.get("status") != "blocked" or not tokens or not all(t in op.get("blockedBy", []) for t in tokens):
                findings.append(f"{where}.crEng002.{key}: BLOCKED must name blockers the operation is blocked by")


def check_error_model(contract, spec_codes, findings):
    codes = {}
    model = contract.get("errorModel", {})
    if model.get("gateStatuses") != list(GATE_STATUSES):
        findings.append(f"{CONTRACT_REL}: errorModel.gateStatuses must equal {list(GATE_STATUSES)}")
    for gate in GATE_STATUSES:
        if gate in model.get("verifierStatuses", []):
            findings.append(f"{CONTRACT_REL}: gate status {gate} must not be in errorModel.verifierStatuses")
    entries = model.get("codes", [])
    for i, entry in enumerate(entries):
        code = entry.get("code")
        where = f"errorModel.codes[{i}] ({code})"
        if code in codes:
            findings.append(f"{where}: duplicate error code")
        codes[code] = entry
        if entry.get("category") not in CATEGORIES:
            findings.append(f"{where}: category {entry.get('category')!r} not in CR-ENG-002 set")
        status = entry.get("verifierStatus")
        mapping = entry.get("mappingStatus")
        if status is not None and status not in STATUSES:
            findings.append(f"{where}: verifierStatus {status!r} not an outcome status")
        if mapping not in MAPPING_STATUSES:
            findings.append(f"{where}: mappingStatus {mapping!r} unknown")
        if status is None and mapping not in ("undecided", "sdk-only"):
            findings.append(f"{where}: null verifierStatus requires mappingStatus undecided or sdk-only")
        if status is not None and mapping in ("undecided", "sdk-only"):
            findings.append(f"{where}: verifierStatus set but mappingStatus is {mapping}")
        if code in SPEC_MAPPINGS and status != SPEC_MAPPINGS[code]:
            findings.append(
                f"{where}: status {status!r} contradicts spec/verifier-outcomes.md ({SPEC_MAPPINGS[code]})"
            )
        if entry.get("proposed") is False and code not in spec_codes:
            findings.append(
                f"{where}: unknown error code: not in {OUTCOMES_REL} reason list and not flagged proposed"
            )
        if entry.get("proposed") is True and code in spec_codes and mapping == "sdk-only":
            findings.append(f"{where}: sdk-only code shadows a verifier reason code")
    return codes


def check_contract(root, findings):
    schema = load_json(root / SCHEMA_REL, SCHEMA_REL, findings)
    contract = load_json(root / CONTRACT_REL, CONTRACT_REL, findings)
    outcomes = None
    try:
        outcomes = (root / OUTCOMES_REL).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        findings.append(f"{OUTCOMES_REL}: unreadable: {exc}")
    if contract is None or schema is None:
        return None
    check_schema(contract, schema, schema, CONTRACT_REL, findings)
    if outcomes is None:
        return contract
    spec_codes = spec_reason_codes(outcomes)
    decisions = contract.get("blockedDecisions", {})

    if set(decisions) != set(BLOCKERS):
        findings.append(f"{CONTRACT_REL}: blockedDecisions keys must equal {'/'.join(BLOCKERS)}")
    for rel in contract.get("sourceSpecs", []):
        if not (root / rel).exists():
            findings.append(f"{CONTRACT_REL}: sourceSpecs path missing: {rel}")
    if contract.get("maturity") not in MATURITY_LABELS:
        findings.append(f"{CONTRACT_REL}: top-level maturity must be CONTRACT-ONLY or PROVISIONAL")

    codes = check_error_model(contract, spec_codes, findings)

    types = contract.get("types", {})
    for tname, tdef in types.items():
        for fname, fdef in tdef.get("fields", {}).items():
            where = f"{CONTRACT_REL}: types.{tname}.{fname}"
            check_type_expr(fdef.get("type", ""), types, where, findings)
            if fdef.get("type") in ("opaque-bytes", "list:opaque-bytes"):
                check_blockers(fdef.get("x-blocked"), where + " (opaque-bytes)", decisions, findings)

    verifier_enum = "enum:" + "|".join(STATUSES)
    target_enum = "enum:" + "|".join(TARGETS)
    for tname, fname, want, label in (
        ("ConformanceResult", "status", verifier_enum, "ConformanceResult.status must be the verifier status enum"),
        ("ConformanceRequest", "target", target_enum, "ConformanceRequest.target must be the target enum"),
    ):
        got = types.get(tname, {}).get("fields", {}).get(fname, {}).get("type")
        if got != want:
            findings.append(f"{CONTRACT_REL}: {label} (got {got!r})")

    ops = contract.get("operations", [])
    op_ids = [op.get("id") for op in ops]
    for missing in sorted(set(REQUIRED_OPERATIONS) - set(op_ids)):
        findings.append(f"{CONTRACT_REL}: required operation missing: {missing}")
    for dup in sorted({i for i in op_ids if op_ids.count(i) > 1}):
        findings.append(f"{CONTRACT_REL}: duplicate operation id {dup}")
    for op in ops:
        oid = op.get("id")
        where = f"{CONTRACT_REL}: operation {oid}"
        status = op.get("status")
        if status not in ("blocked", "unblocked"):
            findings.append(f"{where}: status must be blocked or unblocked, got {status!r}")
        if status == "blocked":
            check_blockers(op.get("blockedBy"), where, decisions, findings)
        elif op.get("blockedBy"):
            findings.append(f"{where}: unblocked operation must have empty blockedBy")
        if op.get("maturity") not in MATURITY_LABELS:
            findings.append(f"{where}: maturity must be CONTRACT-ONLY or PROVISIONAL")
        required = set()
        for field in ("inputs", "outputs"):
            for pname, ptype in op.get(field, {}).items():
                pwhere = f"{where}.{field}.{pname}"
                check_type_expr(ptype, types, pwhere, findings)
                if ptype == "opaque-bytes":
                    findings.append(f"{pwhere}: opaque-bytes must be wrapped in a types field with x-blocked")
                for tref in type_refs(ptype):
                    required |= closure_blockers(types, tref)
        if required:
            if status == "unblocked":
                findings.append(f"{where}: references x-blocked types ({', '.join(sorted(required))}) and must be blocked")
            for missing_dec in sorted(required - set(op.get("blockedBy", []))):
                findings.append(f"{where}: missing x-blocked decision {missing_dec}")
        for ref in op.get("errors", []):
            if ref not in codes:
                findings.append(f"{where}: references unknown error code {ref!r}")
        for required_code in REQUIRED_ERRORS.get(oid, ()):
            if required_code not in op.get("errors", []):
                findings.append(f"{where}: must reference {required_code} (spec/lifecycle-contracts.md)")
        check_creng(op, where, findings)

    blocked_item_ids = {item.get("id") for item in contract.get("blockedItems", [])}
    for item in contract.get("blockedItems", []):
        check_blockers(item.get("blockedBy"), f"{CONTRACT_REL}: blockedItems[{item.get('id')}]", decisions, findings)
    zblock = contract.get("ownership", {}).get("zeroization", {}).get("blockedItem")
    if zblock not in blocked_item_ids:
        findings.append(f"{CONTRACT_REL}: ownership.zeroization.blockedItem {zblock!r} is not a blockedItems id")
    check_blockers(contract.get("serialization", {}).get("canonicalBytes", {}).get("blockedBy"),
                   f"{CONTRACT_REL}: serialization.canonicalBytes", decisions, findings)

    overrides = contract.get("targetOverrides", {})
    for tgt, per_op in overrides.items():
        if tgt not in TARGETS:
            findings.append(f"{CONTRACT_REL}: targetOverrides names unknown target {tgt!r}")
        for oid, ov in per_op.items():
            if oid not in op_ids:
                findings.append(f"{CONTRACT_REL}: targetOverrides.{tgt} names unknown operation {oid!r}")
            check_blockers(ov.get("blockedBy"), f"{CONTRACT_REL}: targetOverrides.{tgt}.{oid}", decisions, findings)

    if sorted(contract.get("targets", [])) != sorted(TARGETS):
        findings.append(f"{CONTRACT_REL}: targets must equal {sorted(TARGETS)}")
    return contract


STALE_ABSENCE_RE = re.compile(r"No (crate|package|module|header)\b[^.]*exists")
ROW_RE = re.compile(r"^\|\s*`([a-z_]+)`\s*\|([^|\n]*)\|([^|\n]*)\|\s*$", re.M)


def check_targets(root, contract, findings):
    op_ids = [op.get("id") for op in (contract or {}).get("operations", [])]
    if not op_ids:
        op_ids = list(REQUIRED_OPERATIONS)
    for name, fname in TARGETS.items():
        rel = f"{TARGET_DIR_REL}/{fname}"
        path = root / rel
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            findings.append(f"{rel}: target doc missing for target {name}")
            continue
        for section in TARGET_SECTIONS:
            if not re.search(rf"^{re.escape(section)}\b", text, re.M):
                findings.append(f"{rel}: missing section '{section}'")
        rows = {m.group(1): (m.group(2).strip(), m.group(3).strip()) for m in ROW_RE.finditer(text)}
        for oid in op_ids:
            if oid not in rows:
                findings.append(f"{rel}: does not cover operation `{oid}` (no table row)")
                continue
            if contract is None:
                continue
            want_status, want_blockers = effective_status(contract, name, oid)
            cell_status, cell_blockers = rows[oid]
            if not cell_status.startswith(want_status):
                findings.append(f"{rel}: row for `{oid}` status {cell_status!r} does not match contract ({want_status})")
            if want_status == "blocked":
                got = {t.strip() for t in cell_blockers.split(",") if t.strip()}
                if got != set(want_blockers):
                    findings.append(f"{rel}: row for `{oid}` blockers {sorted(got)} do not match contract {sorted(want_blockers)}")
            elif cell_blockers != "none" or want_blockers:
                findings.append(f"{rel}: row for `{oid}` must show no blockers")
        if name != "evm" and STALE_ABSENCE_RE.search(text):
            findings.append(f"{rel}: claims that a shipped crate, package, module or header does not exist")
        if "CONTRACT-ONLY" not in text:
            findings.append(f"{rel}: must state maturity label CONTRACT-ONLY")


def check_readme(root, findings):
    try:
        text = (root / README_REL).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        findings.append(f"{README_REL}: missing")
        return
    for section in README_SECTIONS:
        if not re.search(rf"^{re.escape(section)}\b", text, re.M):
            findings.append(f"{README_REL}: missing section '{section}'")
    if "```mermaid" not in text:
        findings.append(f"{README_REL}: missing Mermaid dependency diagram")


API_CODE_ROW_RE = re.compile(r"^\| `([A-Z_]+)` \| `([A-Z_]+)` \| (?:`([A-Z_]+)`|`null` \([^)]*\)) \|", re.M)
API_OP_ROW_RE = re.compile(r"^\| `([a-z_]+)` \| ([a-z]+) \| ([^|\n]+?) \|", re.M)


def markdown_section(text, heading):
    """Body under the heading line that starts with `heading`, up to the next heading."""
    m = re.search(rf"^{re.escape(heading)}[^\n]*\n(.*?)(?=^#|\Z)", text, re.M | re.S)
    return "" if m is None else m.group(1)


def check_api_spec(root, contract, findings):
    """The hand-copied tables in sdk/API_SPEC.md must match the contract."""
    try:
        text = (root / API_SPEC_REL).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        findings.append(f"{API_SPEC_REL}: unreadable: {exc}")
        return
    want = [(e.get("code"), e.get("category"), e.get("verifierStatus"))
            for e in contract.get("errorModel", {}).get("codes", [])]
    got = [(code, category, status or None) for code, category, status
           in API_CODE_ROW_RE.findall(markdown_section(text, "### Contract error codes"))]
    if got != want:
        differing = sorted({str(row[0]) for row in set(got) ^ set(want)})
        findings.append(f"{API_SPEC_REL}: error code table differs from errorModel.codes "
                        f"({', '.join(differing) or 'order or duplicate rows'})")
    heading = f"## Operations (PROVISIONAL, contract {contract.get('contractVersion')})"
    rows = API_OP_ROW_RE.findall(markdown_section(text, heading))
    listed = sorted((oid, status, blockers) for oid, status, blockers in rows)
    expected = sorted((op.get("id"), op.get("status"), ", ".join(op.get("blockedBy", [])) or "none")
                      for op in contract.get("operations", []))
    if listed != expected:
        differing = sorted({str(row[0]) for row in set(listed) ^ set(expected)})
        findings.append(f"{API_SPEC_REL}: table under '{heading}' differs from the contract operations "
                        f"({', '.join(differing) or 'duplicate rows'})")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument("--root", default=str(DEFAULT_ROOT), help="repository root to validate")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    findings = []
    contract = check_contract(root, findings)
    check_targets(root, contract, findings)
    check_readme(root, findings)
    if contract is not None:
        check_api_spec(root, contract, findings)
    for f in findings:
        print(f"FINDING: {f}")
    n_ops = len((contract or {}).get("operations", []))
    n_codes = len((contract or {}).get("errorModel", {}).get("codes", []))
    print(f"validated {n_ops} operations, {n_codes} error codes, {len(TARGETS)} target docs; "
          f"{len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
