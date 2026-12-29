#!/usr/bin/env python3
"""Validate the machine-readable registries under spec/schemas/ (noncryptographic).

Requires the pinned jsonschema from tools/requirements.txt (install into a venv).

Checks:
  1. every *.schema.json under spec/schemas/ is a valid Draft 2020-12 schema;
  2. outcomes.v0.json and state-machines.v0.json validate against their meta-schemas;
  3. registry <-> spec cross-checks (verifier-outcomes.md status set, suggested and
     provisional reason codes, explicit outcome mappings);
  4. every status/reason in tests/fixtures expected results exists in the registry,
     with a matching outcome mapping, and fixtures_using is current (regenerate with
     --write-registry-counts; a stale count without that flag is a finding);
  5. TABLE-DRIVEN SIMULATOR: every P05-lifecycle fixture is replayed against
     state-machines.v0.json and compared with its expectation. This script does not
     read tools/check_fixtures.* and shares no code with it;
  6. machine edges/states/terminal sets are compared with the mermaid diagrams in
     spec/protocol-state-machines.md;
  7. record skeletons under spec/schemas/records/ name exactly the members of the logical
     record table in spec/message-contracts.md, carry x-blocked on every member, and invent no
     type/bounds keys (crypto fields stay untyped);
  8. per-profile input schemas under spec/schemas/profiles/ accept every well-formed fixture
     input and reject every INVALID_ENCODING fixture input; cross-property rules JSON Schema
     cannot express run as SEMANTIC_RULES in the validator; lifecycle machine/event enums must
     equal the provisional registry machines/events.

Uncovered fixture profiles are listed, not failed, unless --strict.
Exit status 1 on any finding (fail closed). All registry facts are PROVISIONAL.
"""
import argparse
import contextlib
import importlib.metadata
import io
import json
import re
import shutil
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_DIR = Path("spec/schemas")
CONTINUE = "CONTINUE"
ID_BASE = "https://circuitdriftlabs.invalid/cipherrep/schemas/v0/"
SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema"
# Name conflicts recorded in outcomes.v0.json aliases_conflicts. Must stay present and UNRESOLVED.
REQUIRED_CONFLICTS = {
    "C1": ("REVOKED", "REVOKED_CREDENTIAL"),
    "C2": ("INDETERMINATE",),
    "C3": ("POLICY_MISMATCH", "INVALID_ENCODING"),
    "C4": ("INVALID_TRANSITION", "INVALID_ENCODING"),
}
MACHINE_LIST_KEYS = ("states", "events", "edges", "terminal", "transition_failures")
# Provisional machines outside P05-lifecycle (e.g. CR-COM-001 messaging_retention): structurally
# validated in check_state_machines but not bound to spec/protocol-state-machines.md or P05 enums.
EXTERNAL_PROVISIONAL_MACHINES = frozenset({"messaging_retention"})

try:
    from jsonschema import Draft202012Validator
except ImportError:
    print("FINDING [setup] jsonschema not importable; run: pip install -r tools/requirements.txt")
    sys.exit(1)


class Report:
    def __init__(self):
        self.findings = []

    def add(self, category, where, msg):
        self.findings.append((category, where, msg))
        print(f"FINDING [{category}] {where}: {msg}")


def check_pin(root, rep):
    """Assert the installed jsonschema equals the exact pin in tools/requirements.txt (fail closed)."""
    req = root / "tools/requirements.txt"
    try:
        text = req.read_text(encoding="utf-8")
    except OSError as exc:
        rep.add("setup", "tools/requirements.txt", f"cannot read pin file: {exc}")
        return
    pins = re.findall(r"^\s*jsonschema==([A-Za-z0-9.+!_-]+)\s*$", text, flags=re.MULTILINE)
    if len(pins) != 1:
        rep.add("setup", "tools/requirements.txt", f"expected exactly one 'jsonschema==' pin, found {len(pins)}")
        return
    try:
        installed = importlib.metadata.version("jsonschema")
    except importlib.metadata.PackageNotFoundError:
        rep.add("setup", "jsonschema", "not installed; run: pip install -r tools/requirements.txt")
        return
    if installed != pins[0]:
        rep.add("setup", "jsonschema", f"installed {installed} != pinned {pins[0]} in tools/requirements.txt")


def load_json(path, rep):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        rep.add("parse", str(path), f"cannot load JSON: {exc}")
        return None


def parse_mermaid(text):
    """Return {machine_label_lower: {"states": set, "edges": set, "initial": str|None}}."""
    machines, label, cur = {}, None, None
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("```mermaid"):
            cur = {"states": set(), "edges": set(), "initial": None}
            continue
        if cur is not None:
            if s.startswith("```"):
                machines[label] = cur
                cur, label = None, None
                continue
            m = re.fullmatch(r"(\[\*\]|[A-Za-z_]\w*)\s*-->\s*(\[\*\]|[A-Za-z_]\w*)", s)
            if m:
                a, b = m.group(1).lower(), m.group(2).lower()
                if a == "[*]":
                    cur["initial"] = b
                    cur["states"].add(b)
                else:
                    cur["edges"].add((a, b))
                    cur["states"].update((a, b))
        elif re.fullmatch(r"[A-Za-z]+:", s):
            label = s[:-1].lower()
    return machines


def simulate(machines, lifecycle_input):
    """Replay one lifecycle input. Returns ("CONTINUE", final_state) or ("INVALID", reason)."""
    if not isinstance(lifecycle_input, dict) or not set(lifecycle_input) <= {"machine", "events"}:
        return ("INVALID", "INVALID_ENCODING")
    machine_id = lifecycle_input.get("machine")
    if not isinstance(machine_id, str):  # list/dict ids are unhashable: encoding error, not a lookup
        return ("INVALID", "INVALID_ENCODING")
    machine = machines.get(machine_id)
    if (machine is None or machine["status"] != "provisional"
            or machine["edges"] is None or machine_id in EXTERNAL_PROVISIONAL_MACHINES):
        return ("INVALID", "INVALID_ENCODING")  # unknown, undecided, or non-P05 machine
    events = lifecycle_input.get("events")
    if not isinstance(events, list):
        return ("INVALID", "INVALID_ENCODING")
    edge_map = {(e["from"], e["event"]): e["to"] for e in machine["edges"]}
    fail_map = {(f["from"], f["event"]): f["reason"] for f in machine["transition_failures"]}
    state = machine["initial"]
    for ev in events:
        if not isinstance(ev, str) or ev not in machine["events"]:
            return ("INVALID", "INVALID_ENCODING")  # unknown event token
        key = (state, ev)
        if key in edge_map:
            state = edge_map[key]
            continue
        return ("INVALID", fail_map.get(key, machine["default_failure_reason"]))
    return (CONTINUE, state)


def check_spec_outcomes(root, rep, statuses, reasons):
    spec = (root / "spec/verifier-outcomes.md")
    if not spec.exists():
        rep.add("spec", "spec/verifier-outcomes.md", "missing spec file")
        return {}
    text = spec.read_text(encoding="utf-8").splitlines()
    spec_statuses = set()
    for line in text[:15]:
        m = re.match(r"^- \*\*([A-Z]+):\*\*", line)
        if m:
            spec_statuses.add(m.group(1))
    if spec_statuses != set(statuses):
        rep.add("spec", "spec/verifier-outcomes.md:3-9",
                f"status set {sorted(spec_statuses)} != registry {sorted(statuses)}")
    for line in text:
        if line.startswith("Suggested reason codes:"):
            for code in line.split(":", 1)[1].strip().rstrip(".").split(","):
                code = code.strip()
                if code and code not in reasons:
                    rep.add("spec", "spec/verifier-outcomes.md:11", f"suggested code {code} missing from registry")
    spec_map, in_prov = {}, False
    for lineno, line in enumerate(text, 1):
        if line.startswith("## Provisional additions"):
            in_prov = True
            continue
        if not in_prov:
            continue
        m = re.match(r"^- `([A-Z_]+)` \((?:outcome )?([A-Z]+)\)", line)
        if m:
            spec_map[m.group(1)] = (m.group(2), lineno)
            continue
        for clause in line.split(";"):
            tgt = re.search(r"maps? to (?:the )?([A-Z]+)", clause)
            if tgt:
                for code in re.findall(r"`([A-Z_]+)`", clause):
                    spec_map[code] = (tgt.group(1), lineno)
    for code, (outcome, lineno) in spec_map.items():
        if code not in reasons:
            rep.add("spec", f"spec/verifier-outcomes.md:{lineno}", f"spec code {code} missing from registry")
        elif reasons[code]["status"] != outcome:
            rep.add("mapping", f"spec/verifier-outcomes.md:{lineno}",
                    f"{code} spec maps to {outcome}, registry status={reasons[code]['status']}")
    return spec_map


def check_state_machines(root, rep, sm, reasons):
    machines = {m["id"]: m for m in sm["machines"]}
    mer_text = (root / "spec/protocol-state-machines.md").read_text(encoding="utf-8")
    mer = parse_mermaid(mer_text)
    for mid, m in machines.items():
        where = f"state-machines:{mid}"
        if m.get("status") == "undecided":
            continue  # skeleton: nothing to simulate or compare
        if m.get("status") != "provisional":
            rep.add("machine", where, f"status {m.get('status')!r} not provisional or undecided")
            continue
        bad = [k for k in MACHINE_LIST_KEYS if not isinstance(m.get(k), list)]
        if bad:
            rep.add("machine", where, f"provisional machine has non-list members {bad}")
            continue
        if len(set(m["states"])) != len(m["states"]):
            rep.add("machine", where, "duplicate states")
        states = set(m["states"])
        if m["initial"] not in states:
            rep.add("machine", where, f"initial {m['initial']} not a state")
        seen = set()
        for e in m["edges"]:
            if e["from"] not in states or e["to"] not in states:
                rep.add("machine", where, f"edge {e['from']}->{e['to']} references unknown state")
            if e["event"] not in m["events"]:
                rep.add("machine", where, f"edge event {e['event']} not in events")
            if (e["from"], e["event"]) in seen:
                rep.add("machine", where, f"non-deterministic: duplicate ({e['from']}, {e['event']})")
            seen.add((e["from"], e["event"]))
        out_states = {e["from"] for e in m["edges"]}
        expected_terminal = sorted(s for s in states if s not in out_states)
        if sorted(m["terminal"]) != expected_terminal:
            rep.add("machine", where,
                    f"terminal {sorted(m['terminal'])} != states without outgoing edge {expected_terminal}")
        if set(m["events"]) != {e["event"] for e in m["edges"]}:
            rep.add("machine", where, "events set differs from edge event set")
        for f in m["transition_failures"]:
            if f["from"] not in states or f["event"] not in m["events"]:
                rep.add("machine", where, f"transition_failure {f['from']}/{f['event']} unknown state or event")
            if f["reason"] not in reasons:
                rep.add("machine", where, f"transition_failure reason {f['reason']} not in registry")
        if m["default_failure_reason"] not in reasons:
            rep.add("machine", where, "default_failure_reason not in registry")
        if mid in EXTERNAL_PROVISIONAL_MACHINES:
            # Structurally verified above (states, events, edges, determinism, terminal set,
            # failure reasons); defined outside spec/protocol-state-machines.md mermaid diagrams.
            continue
        if mid not in mer:
            rep.add("mermaid", where, "no mermaid diagram for this machine")
            continue
        reg_edges = {(e["from"], e["to"]) for e in m["edges"]}
        for a, b in sorted(reg_edges - mer[mid]["edges"]):
            rep.add("machine", where, f"illegal edge {a}->{b}: not in protocol-state-machines.md mermaid")
        for a, b in sorted(mer[mid]["edges"] - reg_edges):
            rep.add("machine", where, f"mermaid edge {a}->{b} missing from registry")
        if states != mer[mid]["states"]:
            rep.add("machine", where, f"states {sorted(states)} != mermaid {sorted(mer[mid]['states'])}")
        if m["initial"] != mer[mid]["initial"]:
            rep.add("machine", where, f"initial {m['initial']} != mermaid {mer[mid]['initial']}")
    return machines


PROFILE_DIR = SCHEMA_DIR / "profiles"
RECORD_DIR = SCHEMA_DIR / "records"
# Cross-property constraints JSON Schema 2020-12 cannot express, checked in the validator on the
# fixture input after schema validation. Each returns a list of failure messages (empty = ok).
def _sem_freshness(inp):
    pres = inp.get("presentation") if isinstance(inp, dict) else None
    if not isinstance(pres, dict):
        return []
    iss, exp = pres.get("issued_at"), pres.get("expires_at")
    if type(iss) is int and type(exp) is int and exp <= iss:
        return ["presentation.expires_at must be > issued_at: validity is half-open [issued_at, expires_at) (spec/identifiers-and-policy.md:11)"]
    return []


def _sem_pipeline(inp):
    if not isinstance(inp, dict):
        return []
    return _sem_freshness(inp.get("freshness"))


def _sem_retention(inp):
    if not isinstance(inp, dict):
        return []
    errs = []
    sent_at, now, read_at = inp.get("sent_at"), inp.get("now"), inp.get("read_at")
    if type(sent_at) is int and type(now) is int and now < sent_at:
        errs.append("now must be >= sent_at (CR-COM-001 temporal order)")
    if type(sent_at) is int and type(read_at) is int and read_at < sent_at:
        errs.append("read_at must be >= sent_at (CR-COM-001 temporal order)")
    if type(now) is int and type(read_at) is int and read_at > now:
        errs.append("read_at must be <= now (CR-COM-001 temporal order)")
    return errs


SEMANTIC_RULES = {
    "P02-freshness": _sem_freshness,
    "P10-pipeline": _sem_pipeline,
    "CR-COM-retention": _sem_retention,
}
# skeleton file under spec/schemas/records/ -> logical record name in spec/message-contracts.md.
# "credential" is the task label; the spec names this record RatingCredential (message-contracts.md:8).
RECORD_SKELETONS = {
    "authorization.skeleton.schema.json": "Authorization",
    "encrypted-contribution.skeleton.schema.json": "EncryptedContribution",
    "aggregate-snapshot.skeleton.schema.json": "AggregateSnapshot",
    "reputation-presentation.skeleton.schema.json": "ReputationPresentation",
    "credential.skeleton.schema.json": "RatingCredential",
}
# member keys allowed in a skeleton: no types, bounds, formats, enums or patterns (none decided)
SKELETON_MEMBER_KEYS = {"x-blocked", "description"}


def spec_record_members(root, rep):
    """Parse the logical record table in spec/message-contracts.md into {record: [member, ...]}."""
    out = {}
    text = (root / "spec/message-contracts.md").read_text(encoding="utf-8")
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) != 2 or cells[0] == "Record" or cells[0].startswith("-"):
            continue
        out[cells[0]] = [m.strip() for m in cells[1].split(",") if m.strip()]
    if not out:
        rep.add("record", "spec/message-contracts.md", "no logical record table parsed")
    return out


def check_record_skeletons(root, rep, members):
    rdir = root / RECORD_DIR
    for p in sorted(rdir.glob("*.skeleton.schema.json")):
        if p.name not in RECORD_SKELETONS:
            rep.add("record", str(p.relative_to(root)), "skeleton not mapped to a spec record (RECORD_SKELETONS)")
    checked = 0
    for fname, rec in RECORD_SKELETONS.items():
        p = rdir / fname
        rel = str(p.relative_to(root))
        if not p.exists():
            rep.add("record", rel, "missing record skeleton")
            continue
        doc = load_json(p, rep)
        if not isinstance(doc, dict):
            continue
        if rec not in members:
            rep.add("record", rel, f"record {rec} not in spec/message-contracts.md table")
            continue
        want = set(members[rec])
        props = doc.get("properties", {})
        if set(doc.get("required", [])) != want or set(props) != want:
            rep.add("record", rel, f"members {sorted(props)} / required {sorted(doc.get('required', []))} "
                                   f"!= message-contracts {rec} {sorted(want)}")
        for name, sch in props.items():
            where = f"{rel}:{name}"
            if not isinstance(sch, dict):
                rep.add("record", where, "member schema is not an object")
                continue
            note = sch.get("x-blocked")
            if not isinstance(note, str) or not note.strip():
                rep.add("record", where, "missing x-blocked annotation naming the blocking decision")
            extra = sorted(set(sch) - SKELETON_MEMBER_KEYS)
            if extra:
                rep.add("record", where, f"invented constraint keys {extra}: skeleton members stay untyped")
        checked += 1
    return checked


def check_lifecycle_enums(rel, doc, sm, rep):
    """P05 lifecycle input enums must equal the P05 provisional registry machines and their event tokens."""
    prov = [
        m for m in sm["machines"]
        if m.get("status") == "provisional" and m["id"] not in EXTERNAL_PROVISIONAL_MACHINES
    ]
    want_machines = {m["id"] for m in prov}
    want_events = {e for m in prov for e in m.get("events", [])}
    try:
        got_machines = set(doc["properties"]["machine"]["enum"])
        got_events = set(doc["properties"]["events"]["items"]["enum"])
    except (KeyError, TypeError):
        rep.add("profile-schema", rel, "lifecycle machine/events enum missing")
        return
    if got_machines != want_machines:
        rep.add("profile-schema", rel, f"machine enum {sorted(got_machines)} != provisional registry {sorted(want_machines)}")
    if got_events != want_events:
        rep.add("profile-schema", rel, f"events enum {sorted(got_events)} != provisional registry {sorted(want_events)}")


def check_retention_states(fixture_docs, sm, rep):
    """Verify messaging_retention exists as provisional and CR-COM-retention final_state is in its state set."""
    ret_m = next((m for m in sm["machines"] if m.get("id") == "messaging_retention"), None)
    if ret_m is None or ret_m.get("status") != "provisional":
        rep.add("machine", "state-machines:messaging_retention", "missing provisional messaging_retention machine")
        return
    valid_states = set(ret_m.get("states") or [])
    for where, fx in fixture_docs:
        if fx.get("profile") != "CR-COM-retention":
            continue
        exp = fx.get("expected") if isinstance(fx.get("expected"), dict) else {}
        fs = exp.get("final_state")
        if fs is not None and fs not in valid_states:
            rep.add("fixture", where, f"expected.final_state {fs!r} not in messaging_retention states {sorted(valid_states)}")


def check_profile_inputs(root, rep, fixture_docs, profiles, sm):
    """Each profile input schema: accepts well-formed fixture inputs, rejects INVALID_ENCODING ones."""
    pdir = root / PROFILE_DIR
    validators, stats = {}, {}
    for prof in profiles:
        p = pdir / f"{prof}.input.schema.json"
        rel = str(p.relative_to(root))
        if not p.exists():
            rep.add("profile-schema", rel, "missing input schema for profile")
            continue
        doc = load_json(p, rep)
        if not isinstance(doc, dict):
            continue
        validators[prof] = Draft202012Validator(doc)
        stats[prof] = Counter()
        if prof == "P05-lifecycle":
            check_lifecycle_enums(rel, doc, sm, rep)
        if prof == "CR-COM-retention":
            check_retention_states(fixture_docs, sm, rep)
    for where, fx in fixture_docs:
        prof = fx.get("profile")
        if prof not in validators:
            continue
        exp = fx.get("expected") if isinstance(fx.get("expected"), dict) else {}
        inp = fx.get("input")
        failures = [(("/".join(str(x) for x in e.absolute_path) or "<input>"), e.message[:160])
                    for e in sorted(validators[prof].iter_errors(inp), key=lambda e: list(e.absolute_path))]
        failures += [("<semantic>", m) for m in SEMANTIC_RULES.get(prof, lambda _i: [])(inp)]
        s = stats[prof]
        s["total"] += 1
        if exp.get("reason") == "INVALID_ENCODING":
            s["invalid_encoding"] += 1
            if failures:
                s["rejected"] += 1
            else:
                rep.add("profile-schema", where, "INVALID_ENCODING fixture passes its input schema: schema too loose or fixture mislabelled")
        else:
            s["well_formed"] += 1
            if failures:
                loc, msg = failures[0]
                rep.add("profile-schema", where, f"well-formed fixture (expected {exp.get('status')}) rejected at {loc}: {msg}")
            else:
                s["accepted"] += 1
    return stats


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--root", default=str(ROOT), help="repository root (default: this repo)")
    ap.add_argument("--strict", action="store_true", help="fail on uncovered fixture profiles")
    ap.add_argument("--selftest", action="store_true", help="run mutation regression cases on scratch copies")
    ap.add_argument("--write-registry-counts", action="store_true",
                    help="regenerate outcomes.v0.json fixtures_using from tests/fixtures (sorted ids, 2-space JSON); "
                         "without it, a stale count is a finding")
    args = ap.parse_args(argv)
    if args.selftest:
        return run_selftest()
    root = Path(args.root).resolve()
    rep = Report()
    sdir = root / SCHEMA_DIR

    check_pin(root, rep)

    # 1. metaschema-check every schema; every JSON under spec/schemas must parse
    schema_files = sorted(sdir.rglob("*.schema.json"))
    for p in sorted(sdir.rglob("*.json")):
        load_json(p, rep)
    for p in schema_files:
        doc = load_json(p, rep)
        if doc is None:
            continue
        try:
            Draft202012Validator.check_schema(doc)
        except Exception as exc:  # jsonschema.SchemaError
            rep.add("metaschema", str(p.relative_to(root)), str(exc).splitlines()[0])

    # 2. registries against their meta-schemas
    meta_dir = sdir / "meta"
    outcomes_doc = load_json(sdir / "registry/outcomes.v0.json", rep) if (sdir / "registry/outcomes.v0.json").exists() else None
    sm_doc = load_json(sdir / "registry/state-machines.v0.json", rep) if (sdir / "registry/state-machines.v0.json").exists() else None
    if outcomes_doc is None or sm_doc is None:
        for name in ("outcomes.v0.json", "state-machines.v0.json"):
            if not (sdir / "registry" / name).exists():
                rep.add("registry", f"spec/schemas/registry/{name}", "missing registry file")
        return finish(rep, root, counts=None)
    meta_before = len(rep.findings)
    pairs = [(outcomes_doc, meta_dir / "registry-outcomes.schema.json", "outcomes.v0.json"),
             (sm_doc, meta_dir / "state-machine.schema.json", "state-machines.v0.json")]
    for reg_name, meta_name in (
        ("requirements.v0.json", "requirements.schema.json"),
        ("trust-assumptions.v0.json", "trust-assumptions.schema.json"),
        ("traceability.v0.json", "traceability.schema.json"),
    ):
        reg_path = sdir / "registry" / reg_name
        if not reg_path.exists():
            rep.add("registry", f"spec/schemas/registry/{reg_name}", "missing registry file")
            continue
        reg_doc = load_json(reg_path, rep)
        if reg_doc is not None:
            pairs.append((reg_doc, meta_dir / meta_name, reg_name))
    for doc, meta_path, name in pairs:
        meta = load_json(meta_path, rep)
        if meta is None:
            continue
        for err in sorted(Draft202012Validator(meta).iter_errors(doc), key=lambda e: list(e.absolute_path)):
            path = "/".join(str(x) for x in err.absolute_path) or "<root>"
            rep.add("registry-schema", f"registry/{name}:{path}", err.message[:200])

    # 2b. every registry and meta-schema carries $schema and $id under ID_BASE (record §f)
    for p in sorted(list(sdir.glob("registry/*.json")) + list(meta_dir.glob("*.json"))
                    + list(sdir.glob("profiles/*.json")) + list(sdir.glob("records/*.json"))):
        doc = load_json(p, rep)
        if not isinstance(doc, dict):
            continue
        rel = str(p.relative_to(root))
        if doc.get("$schema") != SCHEMA_DRAFT:
            rep.add("id", rel, f"$schema {doc.get('$schema')!r} != {SCHEMA_DRAFT}")
        want = ID_BASE + str(p.relative_to(sdir)).replace("\\", "/")
        if doc.get("$id") != want:
            rep.add("id", rel, f"$id {doc.get('$id')!r} != {want!r}")

    # fail closed: a registry that violates its meta-schema is not semantically checked (no KeyError)
    meta_failed = any(f[0] == "registry-schema" for f in rep.findings[meta_before:])

    # semantic registry checks
    if meta_failed:
        return finish(rep, root, counts=None)
    statuses = {s["id"] for s in outcomes_doc["statuses"]}
    fixture_only = {s["id"] for s in outcomes_doc["fixture_only_statuses"]}
    reasons = {}
    for r in outcomes_doc["reasons"]:
        if r["code"] in reasons:
            rep.add("registry", "outcomes.v0.json", f"duplicate reason {r['code']}")
        reasons[r["code"]] = r
    for c in outcomes_doc["aliases_conflicts"]:
        for mem in c["members"]:
            if mem not in reasons and mem not in statuses:
                rep.add("registry", f"conflict {c['id']}", f"member {mem} not in registry")
    conflicts = {c.get("id"): c for c in outcomes_doc["aliases_conflicts"]}
    for cid, members in REQUIRED_CONFLICTS.items():
        c = conflicts.get(cid)
        if c is None:
            rep.add("conflict", f"outcomes.v0.json:{cid}", "required name conflict record missing (must not be silently removed)")
        elif set(c.get("members", [])) != set(members):
            rep.add("conflict", f"outcomes.v0.json:{cid}", f"members {c.get('members')} != recorded {list(members)}")
        elif not str(c.get("resolution", "")).startswith("UNRESOLVED"):
            rep.add("conflict", f"outcomes.v0.json:{cid}", f"resolution {c.get('resolution')!r} must stay UNRESOLVED*")
    for r in reasons.values():
        prop = r.get("proposed_status")
        if prop is not None and (prop not in statuses or prop == "VALID"):
            rep.add("proposal", f"outcomes.v0.json:{r['code']}", f"proposed_status {prop} not a failure status")
    spec_map = check_spec_outcomes(root, rep, statuses, reasons)
    for code, r in reasons.items():
        if r["status"] is not None and r["status"] not in statuses:
            rep.add("registry", code, f"status {r['status']} not a status")

    machines = check_state_machines(root, rep, sm_doc, reasons)

    # 4. fixtures
    fixture_dir = root / "tests/fixtures"
    fixture_files = sorted(p for p in fixture_dir.rglob("*.json") if "schema" not in p.relative_to(fixture_dir).parts)
    used_by = defaultdict(list)
    profile_count = Counter()
    lifecycle = []
    fixture_docs = []
    mapping_pending = 0
    for p in fixture_files:
        fx = load_json(p, rep)
        if not isinstance(fx, dict):
            continue
        where = str(p.relative_to(root))
        if not isinstance(fx.get("profile"), str):  # unhashable/non-string profile: finding, not a Counter key
            rep.add("fixture", where, f"profile {fx.get('profile')!r} is not a string")
            continue
        fixture_docs.append((where, fx))
        exp = fx.get("expected", {})
        fid = fx.get("fixture_id", "?")
        profile_count[fx.get("profile")] += 1
        if not isinstance(exp, dict):
            rep.add("fixture", where, "expected is not an object")
            continue
        st, rs = exp.get("status"), exp.get("reason")
        if not isinstance(st, str) or st not in statuses | fixture_only:
            rep.add("fixture", where, f"expected.status {st!r} not in registry")
            continue
        if rs is not None and not isinstance(rs, str):
            rep.add("fixture", where, f"expected.reason {rs!r} is not a string")
            continue
        if st == CONTINUE:
            if rs is not None:
                rep.add("fixture", where, "CONTINUE must not carry a reason")
        elif st == "VALID":
            if rs is not None:
                rep.add("fixture", where, "VALID must not carry a reason")
        elif rs is None:
            rep.add("fixture", where, f"status {st} requires a reason")
        if rs is not None:
            if rs not in reasons:
                rep.add("fixture", where, f"expected.reason {rs} not in registry")
            else:
                used_by[rs].append(fid)
                r = reasons[rs]
                if r["status"] is not None:
                    if r["status"] != st:
                        rep.add("mapping", where, f"{rs} registry status {r['status']} but fixture status {st}")
                elif r["proposed_status"] is not None:
                    mapping_pending += 1
                    if r["proposed_status"] != st:
                        rep.add("mapping", where, f"{rs} proposed {r['proposed_status']} but fixture status {st}")
        if fx.get("profile") == "P05-lifecycle":
            lifecycle.append((where, fid, fx.get("input"), exp))

    regenerated = []
    for code, r in reasons.items():
        if sorted(used_by.get(code, [])) != sorted(r["fixtures_using"]):
            if args.write_registry_counts:
                # deterministic regeneration: sorted fixture ids from the fixture set, nothing hand-edited
                r["fixtures_using"] = sorted(used_by.get(code, []))
                regenerated.append(code)
                continue
            rep.add("computed", f"outcomes.v0.json:{code}",
                    f"fixtures_using stale: registry {len(r['fixtures_using'])} vs computed {len(used_by.get(code, []))}")
    if args.write_registry_counts and regenerated:
        out_path = sdir / "registry/outcomes.v0.json"
        out_path.write_text(json.dumps(outcomes_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"registry fixtures_using regenerated in {out_path.relative_to(root)}: {', '.join(regenerated)}")

    # fixture schema enums must be subsets of the registry (drift guard)
    fx_schema = load_json(fixture_dir / "schema/fixture-v0.1.schema.json", rep)
    profiles = []
    if fx_schema:
        exp_props = fx_schema["properties"]["expected"]["properties"]
        for code in exp_props["reason"]["enum"]:
            if code not in reasons:
                rep.add("fixture-schema", "tests/fixtures/schema/fixture-v0.1.schema.json", f"reason enum {code} not in registry")
        for st in exp_props["status"]["enum"]:
            if st not in statuses | fixture_only:
                rep.add("fixture-schema", "tests/fixtures/schema/fixture-v0.1.schema.json", f"status enum {st} not in registry")
        profiles = fx_schema["properties"]["profile"]["enum"]

    # 5. table-driven lifecycle simulator
    sim_ok = 0
    for where, fid, inp, exp in lifecycle:
        got = simulate(machines, inp)
        if exp["status"] == CONTINUE:
            want = (CONTINUE, exp.get("final_state"))
        else:
            want = (exp["status"], exp.get("reason"))
        if got == want:
            sim_ok += 1
        else:
            rep.add("simulator", where, f"simulated {got} but expected {want}")

    # uncovered profiles
    uncovered = []
    for prof in sorted(set(profile_count) - {"P05-lifecycle"}, key=str):
        if prof not in profiles:
            rep.add("fixture", "tests/fixtures", f"profile {prof} not in fixture schema enum")
        uncovered.append((prof, profile_count[prof]))
        if args.strict:
            rep.add("uncovered", prof, f"{profile_count[prof]} fixtures not simulated (--strict)")

    # 7. record skeletons vs spec/message-contracts.md
    record_count = check_record_skeletons(root, rep, spec_record_members(root, rep))
    # 8. per-profile input schemas vs fixtures
    profile_stats = check_profile_inputs(root, rep, fixture_docs, profiles, sm_doc)

    counts = {
        "record_skeletons": record_count,
        "profile_stats": profile_stats,
        "schemas": len(schema_files),
        "statuses": len(statuses),
        "fixture_only": len(fixture_only),
        "reasons": len(reasons),
        "conflicts": len(outcomes_doc["aliases_conflicts"]),
        "machines": len(machines),
        "simulated_machines": sum(1 for m in machines.values() if m["status"] == "provisional"),
        "skeleton_machines": sum(1 for m in machines.values() if m["status"] == "undecided"),
        "fixtures": len(fixture_files),
        "fixtures_profiled": sum(profile_count.values()),
        "mapping_pending": mapping_pending,
        "lifecycle": len(lifecycle),
        "simulated": sim_ok,
        "uncovered": uncovered,
        "spec_mapped_codes": len(spec_map),
    }
    return finish(rep, root, counts)


def _mutate_json(base, rel, fn):
    path = base / rel
    doc = json.loads(path.read_text(encoding="utf-8"))
    fn(doc)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def _mut_illegal_edge(doc):
    m = next(m for m in doc["machines"] if m["status"] == "provisional")
    for ev in m["events"]:
        if not any(e["from"] == m["initial"] and e["event"] == ev for e in m["edges"]):
            m["edges"].append({"from": m["initial"], "event": ev, "to": m["initial"]})
            return
    raise AssertionError("no free event for illegal edge")


def _mut_flip_terminal(doc):
    m = next(m for m in doc["machines"] if m["status"] == "provisional")
    if m["terminal"]:
        m["terminal"].pop()
    else:
        m["terminal"].append(m["initial"])


def _mut_snapshot_null(doc):
    m = next(m for m in doc["machines"] if m["status"] == "undecided")
    m["status"] = "provisional"  # edges stays null: must be a finding, not a crash


def _mut_conflict_resolved(doc):
    next(c for c in doc["aliases_conflicts"] if c["id"] == "C1")["resolution"] = "RESOLVED"


def _mut_drop_conflict(doc):
    doc["aliases_conflicts"] = [c for c in doc["aliases_conflicts"] if c["id"] != "C1"]


def _mut_strip_id(doc):
    doc.pop("$id", None)


def _mut_remove_reason(doc):
    doc["reasons"] = [r for r in doc["reasons"] if r["code"] != "INVALID_ENCODING"]


def _mut_proposed(code, value):
    def fn(doc):
        next(r for r in doc["reasons"] if r["code"] == code)["proposed_status"] = value
    return fn


def _mut_fixture_expected_string(base):
    fdir = base / "tests/fixtures"
    for p in sorted(fdir.rglob("*.json")):
        if "schema" in p.relative_to(fdir).parts:
            continue
        doc = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and isinstance(doc.get("expected"), dict):
            doc["expected"] = "not-an-object"
            p.write_text(json.dumps(doc), encoding="utf-8")
            return
    raise AssertionError("no fixture to mutate")


def _mut_machine_stability(mid, value):
    def fn(doc):
        next(m for m in doc["machines"] if m["id"] == mid)["stability"] = value
    return fn


def _mut_reason_stability(code, value):
    def fn(doc):
        next(r for r in doc["reasons"] if r["code"] == code)["stability"] = value
    return fn


def _mut_top_stability(value):
    def fn(doc):
        doc["stability"] = value
    return fn


def _mut_drop_key(key):
    def fn(doc):
        doc.pop(key, None)
    return fn


def _mutate_text(base, rel, old, new):
    path = base / rel
    text = path.read_text(encoding="utf-8")
    if old not in text:
        raise AssertionError(f"{old!r} not in {rel}")
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def _mut_loosen_ratings_max(doc):
    del doc["properties"]["ratings"]["items"]["maximum"]  # rating 101 then passes: must be a finding


def _mut_tighten_threshold_max(doc):
    doc["properties"]["threshold"]["maximum"] = 99  # threshold 100 well-formed fixtures then rejected


def _mut_lifecycle_extra_machine(doc):
    doc["properties"]["machine"]["enum"].append("snapshot")  # undecided machine must stay rejected


def _mut_lifecycle_machine(value):
    """Type-confused machine id (list/dict are unhashable): must be a finding or INVALID_ENCODING, never a traceback."""
    def fn(doc):
        doc["input"]["machine"] = value
    return fn


def _mut_fixture_field(key, value):
    """Type-confused top-level fixture field (non-hashable profile): must be a finding, never a traceback."""
    def fn(doc):
        doc[key] = value
    return fn


def _mut_registry_count(code):
    """Break one fixtures_using count: the validator must keep reporting drift (non-cryptographic test mutation)."""
    def fn(doc):
        for r in doc["reasons"]:
            if r["code"] == code and r["fixtures_using"]:
                r["fixtures_using"] = r["fixtures_using"][:-1]
    return fn


def _mut_record_type_invented(doc):
    doc["properties"]["version"]["type"] = "integer"  # version representation is B1: no type allowed


def _mut_record_member_dropped(doc):
    doc["required"].remove("signature")


def _mut_fresh_expiry_after_issue(doc):
    doc["input"]["presentation"]["expires_at"] = 2500  # fixture becomes valid while labelled INVALID_ENCODING


def _mut_fresh_expiry_before_issue(doc):
    doc["input"]["presentation"]["expires_at"] = 999  # issued_at is 1000: well-formed fixture now violates half-open order


def _mut_pipe_expiry_after_issue(doc):
    doc["input"]["freshness"]["presentation"]["expires_at"] = 2000


def _mut_pipe_expiry_before_issue(doc):
    doc["input"]["freshness"]["presentation"]["expires_at"] = 1000


def _mut_ret_now_before_sent(doc):
    doc["input"]["now"] = 999


def _mut_ret_loosen_ttl(doc):
    del doc["properties"]["policy"]["oneOf"][1]["properties"]["ttl"]["minimum"]


def _mut_ret_flip_terminal(doc):
    m = next(m for m in doc["machines"] if m["id"] == "messaging_retention")
    m["terminal"] = []


def _mut_div_loosen_repeat_k(doc):
    doc["properties"]["policy"]["properties"]["repeat_k"]["minimum"] = 1  # repeat_k=1 INVALID_ENCODING would pass


def _mut_div_tighten_rating_min(doc):
    doc["properties"]["contributions"]["items"]["properties"]["rating"]["minimum"] = 1  # rating=0 well-formed rejected


SELFTEST_CASES = [
    # (name, mutator(base) or None for baseline, expect_findings)
    ("baseline-clean", None, False),
    ("strip-outcomes-id", lambda b: _mutate_json(b, "spec/schemas/registry/outcomes.v0.json", _mut_strip_id), True),
    ("remove-reason", lambda b: _mutate_json(b, "spec/schemas/registry/outcomes.v0.json", _mut_remove_reason), True),
    ("drop-conflict-C1", lambda b: _mutate_json(b, "spec/schemas/registry/outcomes.v0.json", _mut_drop_conflict), True),
    ("conflict-C1-resolved", lambda b: _mutate_json(b, "spec/schemas/registry/outcomes.v0.json", _mut_conflict_resolved), True),
    ("proposed-used-VALID", lambda b: _mutate_json(b, "spec/schemas/registry/outcomes.v0.json", _mut_proposed("TRUST_DATA_UNAVAILABLE", "VALID")), True),
    ("proposed-unused-VALID", lambda b: _mutate_json(b, "spec/schemas/registry/outcomes.v0.json", _mut_proposed("INVALID_PROOF", "VALID")), True),
    ("illegal-edge", lambda b: _mutate_json(b, "spec/schemas/registry/state-machines.v0.json", _mut_illegal_edge), True),
    ("flip-terminal", lambda b: _mutate_json(b, "spec/schemas/registry/state-machines.v0.json", _mut_flip_terminal), True),
    ("skeleton-provisional-null-edges", lambda b: _mutate_json(b, "spec/schemas/registry/state-machines.v0.json", _mut_snapshot_null), True),
    ("fixture-expected-not-object", _mut_fixture_expected_string, True),
    # regression: stability promotion to normative must be rejected by the meta-schemas (B1-F1)
    ("machine-stability-normative", lambda b: _mutate_json(b, "spec/schemas/registry/state-machines.v0.json", _mut_machine_stability("authorization", "normative")), True),
    ("reason-stability-normative", lambda b: _mutate_json(b, "spec/schemas/registry/outcomes.v0.json", _mut_reason_stability("TRUST_DATA_UNAVAILABLE", "normative")), True),
    ("registry-stability-normative", lambda b: _mutate_json(b, "spec/schemas/registry/outcomes.v0.json", _mut_top_stability("normative")), True),
    # regression: a meta-schema failure must be reported as a finding, not a KeyError traceback (B1-F2)
    ("missing-reasons-key", lambda b: _mutate_json(b, "spec/schemas/registry/outcomes.v0.json", _mut_drop_key("reasons")), True),
    # regression: jsonschema pin is asserted against tools/requirements.txt (B1-F4)
    ("jsonschema-pin-mismatch", lambda b: _mutate_text(b, "tools/requirements.txt", "jsonschema==4.26.0", "jsonschema==0.0.0"), True),
    # regression: proposals live in the registry only; a non-pinned failure-status proposal is not a finding (B1-F3)
    ("proposal-registry-only", lambda b: _mutate_json(b, "spec/schemas/registry/outcomes.v0.json", _mut_proposed("TRUST_DATA_UNAVAILABLE", "UNSUPPORTED")), False),
    # profile input schemas: loosening/tightening one bound must surface as a fixture disagreement (check 8)
    ("profile-R0-ratings-loosened", lambda b: _mutate_json(b, "spec/schemas/profiles/R0-arithmetic.input.schema.json", _mut_loosen_ratings_max), True),
    ("profile-R0-threshold-tightened", lambda b: _mutate_json(b, "spec/schemas/profiles/R0-arithmetic.input.schema.json", _mut_tighten_threshold_max), True),
    ("profile-P05-undecided-machine-allowed", lambda b: _mutate_json(b, "spec/schemas/profiles/P05-lifecycle.input.schema.json", _mut_lifecycle_extra_machine), True),
    # record skeletons: no invented types (B1 blocks version); members must match message-contracts.md
    ("record-type-invented", lambda b: _mutate_json(b, "spec/schemas/records/authorization.skeleton.schema.json", _mut_record_type_invented), True),
    ("record-member-dropped", lambda b: _mutate_json(b, "spec/schemas/records/authorization.skeleton.schema.json", _mut_record_member_dropped), True),
    # regression (B2-R1): expires_at > issued_at is enforced by the validator, not a KNOWN_SCHEMA_GAPS entry
    ("fresh-invalid-order-accepted", lambda b: _mutate_json(b, "tests/fixtures/freshness/fresh-expires-before-issued.json", _mut_fresh_expiry_after_issue), True),
    ("fresh-wellformed-order-broken", lambda b: _mutate_json(b, "tests/fixtures/freshness/fresh-within-bounds.json", _mut_fresh_expiry_before_issue), True),
    # regression (B3): type-confused lifecycle machine ids must not crash the simulator (list and dict are unhashable)
    ("lifecycle-machine-list-wellformed", lambda b: _mutate_json(b, "tests/fixtures/lifecycle/life-auth-issue-consume.json", _mut_lifecycle_machine(["authorization"])), True),
    ("lifecycle-machine-dict-wellformed", lambda b: _mutate_json(b, "tests/fixtures/lifecycle/life-auth-issue-consume.json", _mut_lifecycle_machine({"id": "authorization"})), True),
    ("lifecycle-machine-list-invalid", lambda b: _mutate_json(b, "tests/fixtures/lifecycle/life-machine-not-string.json", _mut_lifecycle_machine([["authorization"]])), False),
    # regression (B3): unhashable profile value on a fixture must be a finding, not a Counter/dict-key traceback
    ("fixture-profile-list", lambda b: _mutate_json(b, "tests/fixtures/freshness/fresh-within-bounds.json", _mut_fixture_field("profile", ["P02-freshness"])), True),
    ("fixture-profile-dict", lambda b: _mutate_json(b, "tests/fixtures/lifecycle/life-machine-not-string.json", _mut_fixture_field("profile", {"id": "P05-lifecycle"})), True),
    # regression (B3): a broken fixtures_using count is reported as drift
    ("registry-count-drift", lambda b: _mutate_json(b, "spec/schemas/registry/outcomes.v0.json", _mut_registry_count("INVALID_ENCODING")), True),
    # regression (P10-pipeline & CR-COM-retention): semantic rules, schema bounds, and messaging_retention structural integrity
    ("pipe-invalid-order-accepted", lambda b: _mutate_json(b, "tests/fixtures/pipeline/pipe-encoding-expires-equals-issued.json", _mut_pipe_expiry_after_issue), True),
    ("pipe-wellformed-order-broken", lambda b: _mutate_json(b, "tests/fixtures/pipeline/pipe-all-gates-pass-continue.json", _mut_pipe_expiry_before_issue), True),
    ("retention-wellformed-order-broken", lambda b: _mutate_json(b, "tests/fixtures/retention/ret-conv-after-send-at-boundary-eligible.json", _mut_ret_now_before_sent), True),
    ("retention-ttl-loosened", lambda b: _mutate_json(b, "spec/schemas/profiles/CR-COM-retention.input.schema.json", _mut_ret_loosen_ttl), True),
    ("retention-machine-flip-terminal", lambda b: _mutate_json(b, "spec/schemas/registry/state-machines.v0.json", _mut_ret_flip_terminal), True),
    # regression (P11-diversity-confidence): schema bounds guard repeat_k >= 2 and zero/unfavorable rating eligibility
    ("diversity-repeat-k-loosened", lambda b: _mutate_json(b, "spec/schemas/profiles/P11-diversity-confidence.input.schema.json", _mut_div_loosen_repeat_k), True),
    ("diversity-zero-rating-tightened", lambda b: _mutate_json(b, "spec/schemas/profiles/P11-diversity-confidence.input.schema.json", _mut_div_tighten_rating_min), True),
    # regression (traceability registries): normative stability rejected; blocked entries require blocking_decisions
    ("trace-stability-normative", lambda b: _mutate_json(b, "spec/schemas/registry/traceability.v0.json", _mut_top_stability("normative")), True),
    ("req-blocked-missing-decision", lambda b: _mutate_json(b, "spec/schemas/registry/requirements.v0.json", lambda d: next(r for r in d["requirements"] if r["enforcement_status"] == "blocked").__setitem__("blocking_decisions", [])), True),
    ("ta-blocked-missing-decision", lambda b: _mutate_json(b, "spec/schemas/registry/trust-assumptions.v0.json", lambda d: next(a for a in d["assumptions"] if a["mitigation_status"] == "blocked").__setitem__("blocking_decisions", [])), True),
]


def run_selftest():
    """Mutation harness: each case edits a scratch copy of spec/ and tests/fixtures/ and must
    (baseline) produce 0 findings or (mutation) produce >=1 FINDING and no traceback."""
    src = ROOT
    failed = 0
    for name, mutate, expect in SELFTEST_CASES:
        with tempfile.TemporaryDirectory(prefix="vsch-") as td:
            base = Path(td)
            shutil.copytree(src / "spec", base / "spec")
            shutil.copytree(src / "tests/fixtures", base / "tests/fixtures")
            (base / "tools").mkdir()
            shutil.copy(src / "tools/requirements.txt", base / "tools/requirements.txt")
            if mutate is not None:
                mutate(base)
            buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf):
                    rc = main(["--root", str(base)])
                crashed = False
            except Exception as exc:  # any traceback is a harness failure
                rc, crashed = None, repr(exc)
        found = "FINDING" in buf.getvalue()
        ok = (not crashed) and ((rc == 1 and found) if expect else (rc == 0 and not found))
        print(f"SELFTEST {'PASS' if ok else 'FAIL'} {name}" + (f" crashed={crashed}" if crashed else ""))
        failed += 0 if ok else 1
    print(f"selftest cases={len(SELFTEST_CASES)} failed={failed}")
    return 1 if failed else 0


def finish(rep, root, counts):
    if counts:
        print(f"schemas checked: {counts['schemas']}")
        print(f"registry entries: statuses={counts['statuses']} fixture_only_statuses={counts['fixture_only']} "
              f"reasons={counts['reasons']} conflicts={counts['conflicts']} machines={counts['machines']} "
              f"(simulated={counts['simulated_machines']} skeleton={counts['skeleton_machines']})")
        print(f"spec-mapped reason codes cross-checked: {counts['spec_mapped_codes']}")
        for prof, s in counts["profile_stats"].items():
            print(f"profile input schema {prof}: fixtures={s['total']} well_formed={s['well_formed']} "
                  f"accepted={s['accepted']} invalid_encoding={s['invalid_encoding']} "
                  f"rejected={s['rejected']}")
        print(f"record skeletons checked: {counts['record_skeletons']} (crypto members untyped, x-blocked)")
        print(f"fixtures cross-checked: {counts['fixtures']} (mapping proposal-only: {counts['mapping_pending']})")
        print(f"lifecycle fixtures simulated={counts['lifecycle']} matched={counts['simulated']}")
        unc = ", ".join(f"{p}(n={n})" for p, n in counts["uncovered"]) or "none"
        print(f"uncovered profiles (listed, not failed unless --strict): {unc}")
    print(f"findings: {len(rep.findings)}")
    return 1 if rep.findings else 0


if __name__ == "__main__":
    sys.exit(main())
