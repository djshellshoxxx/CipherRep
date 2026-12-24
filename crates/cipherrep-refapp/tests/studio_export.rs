//! The checked-in Studio export reports the same gate outcome per scenario as this crate.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::PathBuf;

use cipherrep_refapp::run_all_scenarios;
use serde_json::Value;

const GATE_FIELDS: [&str; 13] = [
    "scenario_id",
    "fixture_id",
    "profile",
    "status",
    "reason",
    "arithmetic_gate",
    "lifecycle_gate",
    "pipeline_gate",
    "diversity_gate",
    "final_state",
    "gap",
    "blocking_decisions",
    "gate_pending",
];

#[test]
fn studio_export_sample_matches_the_crate_gate_fields() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let batch = run_all_scenarios(&manifest.join("../../tests/fixtures")).unwrap();
    let cli = serde_json::to_value(batch).unwrap();
    let sample = std::fs::read_to_string(manifest.join("tests/studio-export.sample.json")).unwrap();
    let studio: Value = serde_json::from_str(&sample).unwrap();

    let cli = cli["scenarios"].as_array().unwrap();
    let studio = studio["scenarios"].as_array().unwrap();
    assert_eq!(studio.len(), cli.len());

    let mut differences = Vec::new();
    for (expected, actual) in cli.iter().zip(studio) {
        for field in GATE_FIELDS.iter().chain(&["checks_passed"]) {
            if expected.get(field) != actual.get(field) {
                differences.push(format!(
                    "{} {field}: crate {:?}, sample {:?}",
                    expected["scenario_id"],
                    expected.get(field),
                    actual.get(field)
                ));
            }
        }
    }
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}
