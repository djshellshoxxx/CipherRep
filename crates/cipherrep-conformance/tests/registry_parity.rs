//! The Rust lifecycle and outcome vocabularies must match the machine-readable registries in
//! `spec/schemas/registry`. The registries are PROVISIONAL; this adds no code or status.

use std::path::Path;

use cipherrep_lifecycle::{Authorization, Contribution, Machine, MessagingRetention};
use cipherrep_types::{Reason, Status};
use serde_json::Value;

/// Registry reason codes that Rust deliberately does not define: each is one side of an
/// unresolved name conflict in the registry (`REVOKED` / `REVOKED_CREDENTIAL`, OD-C2).
const CONFLICTING_CODES_NOT_IN_RUST: &[&str] = &["REVOKED"];

/// Registry machines with no Rust implementation while they are undecided (B15).
const UNDECIDED_MACHINES: &[&str] = &["snapshot", "presentation"];

/// (machine id, check against that registry entry).
type MachineCheck = (&'static str, fn(&Value) -> Result<(), String>);

const MACHINES: &[MachineCheck] = &[
    ("authorization", |r| {
        check_machine::<Authorization>(r, "authorization")
    }),
    ("contribution", |r| {
        check_machine::<Contribution>(r, "contribution")
    }),
    ("messaging_retention", |r| {
        check_machine::<MessagingRetention>(r, "messaging_retention")
    }),
];

fn registry(name: &str) -> Result<Value, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/schemas/registry")
        .join(name);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn array<'a>(value: &'a Value, key: &str) -> Result<&'a Vec<Value>, String> {
    value[key]
        .as_array()
        .ok_or_else(|| format!("{key} is not an array"))
}

fn string<'a>(value: &'a Value, what: &str) -> Result<&'a str, String> {
    value
        .as_str()
        .ok_or_else(|| format!("{what} is not a string"))
}

fn strings<'a>(entries: &'a Value, key: &str) -> Result<Vec<&'a str>, String> {
    array(entries, key)?
        .iter()
        .map(|v| string(v, key))
        .collect()
}

/// Order-insensitive comparison. Sorting rather than collecting into a set keeps repeats visible.
fn same<T: Ord + std::fmt::Debug>(
    what: &str,
    mut rust: Vec<T>,
    mut declared: Vec<T>,
) -> Result<(), String> {
    rust.sort();
    declared.sort();
    if rust == declared {
        Ok(())
    } else {
        Err(format!("{what}: Rust {rust:?} != registry {declared:?}"))
    }
}

fn machine<'a>(registry: &'a Value, id: &str) -> Result<&'a Value, String> {
    array(registry, "machines")?
        .iter()
        .find(|m| m["id"] == id)
        .ok_or_else(|| format!("registry has no machine {id}"))
}

fn check_machine<M: Machine>(registry: &Value, id: &str) -> Result<(), String> {
    let entry = machine(registry, id)?;
    let what = |part: &str| format!("{id} {part}");

    same(
        &what("states"),
        M::STATES.iter().map(|&s| M::state_label(s)).collect(),
        strings(entry, "states")?,
    )?;
    same(
        &what("initial"),
        vec![M::state_label(M::INITIAL)],
        vec![string(&entry["initial"], "initial")?],
    )?;
    same(
        &what("events"),
        M::EVENTS.iter().map(|&e| M::event_label(e)).collect(),
        strings(entry, "events")?,
    )?;

    let mut edges = Vec::new();
    for edge in array(entry, "edges")? {
        edges.push((
            string(&edge["from"], "from")?,
            string(&edge["event"], "event")?,
            string(&edge["to"], "to")?,
        ));
    }
    same(
        &what("edges"),
        M::EDGES
            .iter()
            .map(|e| {
                (
                    M::state_label(e.from),
                    M::event_label(e.event),
                    M::state_label(e.to),
                )
            })
            .collect(),
        edges,
    )?;
    same(
        &what("terminal states"),
        M::STATES
            .iter()
            .filter(|&&s| M::is_terminal(s))
            .map(|&s| M::state_label(s))
            .collect(),
        strings(entry, "terminal")?,
    )?;

    let mut failures = Vec::new();
    for failure in array(entry, "transition_failures")? {
        failures.push((
            string(&failure["from"], "from")?,
            string(&failure["event"], "event")?,
            string(&failure["reason"], "reason")?,
        ));
    }
    same(
        &what("transition failures"),
        M::DUPLICATE
            .iter()
            .map(|&(s, e)| {
                (
                    M::state_label(s),
                    M::event_label(e),
                    Reason::DuplicateAuthorization.as_str(),
                )
            })
            .collect(),
        failures,
    )?;
    same(
        &what("default failure reason"),
        vec![Reason::InvalidTransition.as_str()],
        vec![string(
            &entry["default_failure_reason"],
            "default_failure_reason",
        )?],
    )
}

/// Every registry machine is either checked against Rust or still undecided with no edges.
fn check_machines(registry: &Value) -> Result<(), String> {
    for (_, check) in MACHINES {
        check(registry)?;
    }
    for id in UNDECIDED_MACHINES {
        let entry = machine(registry, id)?;
        if entry["status"] != "undecided" || !entry["edges"].is_null() {
            return Err(format!("{id} is no longer undecided and has no Rust model"));
        }
    }
    let mut declared = Vec::new();
    for entry in array(registry, "machines")? {
        declared.push(string(&entry["id"], "id")?);
    }
    let known = MACHINES
        .iter()
        .map(|&(id, _)| id)
        .chain(UNDECIDED_MACHINES.iter().copied())
        .collect();
    same("machine ids", known, declared)
}

fn check_outcomes(registry: &Value) -> Result<(), String> {
    let mut statuses = Vec::new();
    for key in ["statuses", "fixture_only_statuses"] {
        for entry in array(registry, key)? {
            statuses.push(string(&entry["id"], "id")?);
        }
    }
    same(
        "statuses",
        Status::ALL.iter().map(|s| s.as_str()).collect(),
        statuses,
    )?;

    let mut codes = Vec::new();
    for entry in array(registry, "reasons")? {
        codes.push(string(&entry["code"], "code")?);
    }
    let mut conflicting = Vec::new();
    for conflict in array(registry, "aliases_conflicts")? {
        if conflict["kind"] == "name-conflict" {
            conflicting.extend(strings(conflict, "members")?);
        }
    }
    let rust: Vec<&str> = Reason::ALL.iter().map(|r| r.as_str()).collect();
    for exempt in CONFLICTING_CODES_NOT_IN_RUST {
        if !codes.contains(exempt) || !conflicting.contains(exempt) || rust.contains(exempt) {
            return Err(format!("exemption for {exempt} is no longer needed"));
        }
    }
    codes.retain(|code| !CONFLICTING_CODES_NOT_IN_RUST.contains(code));
    same("reason codes", rust, codes)
}

#[test]
fn lifecycle_machines_match_registry() -> Result<(), String> {
    check_machines(&registry("state-machines.v0.json")?)
}

#[test]
fn outcome_vocabulary_matches_registry() -> Result<(), String> {
    check_outcomes(&registry("outcomes.v0.json")?)
}

/// Applies `edit` to an in-memory copy of a registry and expects `check` to report drift.
fn assert_drift(
    name: &str,
    check: fn(&Value) -> Result<(), String>,
    edit: fn(&mut Value) -> Option<()>,
) -> Result<(), String> {
    let mut copy = registry(name)?;
    edit(&mut copy).ok_or("edit did not apply")?;
    match check(&copy) {
        Err(_) => Ok(()),
        Ok(()) => Err(format!("{name}: drift was not detected")),
    }
}

#[test]
fn drift_is_detected() -> Result<(), String> {
    let machines = "state-machines.v0.json";
    assert_drift(machines, check_machines, |r| {
        let edges = r.pointer_mut("/machines/0/edges")?;
        edges.as_array_mut()?.pop().map(drop)
    })?;
    // Snapshot gaining edges without Rust support.
    assert_drift(machines, check_machines, |r| {
        *r.pointer_mut("/machines/2/edges")? = serde_json::json!([]);
        Some(())
    })?;
    let outcomes = "outcomes.v0.json";
    assert_drift(outcomes, check_outcomes, |r| {
        *r.pointer_mut("/reasons/0/code")? = "RENAMED".into();
        Some(())
    })?;
    // The exemption must not outlive the conflict that justifies it.
    assert_drift(outcomes, check_outcomes, |r| {
        r.pointer_mut("/aliases_conflicts")?.as_array_mut()?.clear();
        Some(())
    })
}
