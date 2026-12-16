//! Integration tests for the strict JSON layer and the R0 conformance run.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::Path;

use cipherrep_conformance::json::{Json, parse_strict};
use cipherrep_conformance::runner::{RunOptions, run};

#[test]
fn rejects_duplicate_keys() {
    assert!(parse_strict(r#"{"a":1,"a":2}"#).is_err());
}

#[test]
fn accepts_nested_unique_keys() {
    let v = parse_strict(r#"{"a":{"b":1},"c":[1,2]}"#).unwrap();
    assert!(matches!(v.get("a"), Some(Json::Object(_))));
}

#[test]
fn integers_within_safe_range_are_exact() {
    let v = parse_strict(r#"[9007199254740991, -9007199254740991]"#).unwrap();
    assert_eq!(
        v,
        Json::Array(vec![
            Json::Int(9_007_199_254_740_991),
            Json::Int(-9_007_199_254_740_991)
        ])
    );
}

#[test]
fn integers_outside_safe_range_are_flagged() {
    let v = parse_strict(r#"[9007199254740992, -9007199254740992]"#).unwrap();
    assert_eq!(v, Json::Array(vec![Json::UnsafeInt, Json::UnsafeInt]));
}

#[test]
fn integer_valued_float_literals_are_not_integers() {
    let v = parse_strict(r#"[1.0, 1e2]"#).unwrap();
    assert!(matches!(v, Json::Array(ref xs) if xs.iter().all(|x| matches!(x, Json::Float(_)))));
}

#[test]
fn r0_run_over_checked_in_fixtures_is_clean() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
    let opts = RunOptions {
        profiles: Some(vec!["R0-arithmetic".to_owned()]),
    };
    let report = run(&dir, &opts).unwrap();
    assert_eq!(report.checked(), 14);
    assert!(report.findings().is_empty(), "{:?}", report.findings());
}

#[test]
fn unknown_profile_filter_fails_closed() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
    let opts = RunOptions {
        profiles: Some(vec!["bogus".to_owned()]),
    };
    let report = run(&dir, &opts).unwrap();
    assert!(!report.findings().is_empty());
}

/// Scratch directory unique to this test process and tag. Removed by the caller.
fn scratch_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("cipherrep-conf-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn typoed_profile_is_flagged_even_under_profile_filter() {
    // F2 regression: a fixture whose profile is not in KNOWN_PROFILES must be a
    // finding (fail closed), not silently dropped by the --profiles filter.
    let dir = scratch_dir("typo");
    std::fs::write(
        dir.join("zz-typo.json"),
        r#"{"fixture_id":"ZZ-TYPO","profile":"R0-arithmetik","kind":"arithmetic-mock",
            "input":{"ratings":[100],"threshold":100,"minimum_count":1},
            "expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    let opts = RunOptions {
        profiles: Some(vec!["R0-arithmetic".to_owned()]),
    };
    let report = run(&dir, &opts).unwrap();
    let findings = report.findings();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(report.checked(), 1, "typo'd fixture was dropped");
    assert!(
        findings
            .iter()
            .any(|f| f.contains("zz-typo.json") && f.contains("unknown profile")),
        "{findings:?}"
    );
}

#[test]
fn other_suite_profile_is_skipped_under_filter_but_flagged_when_selected() {
    // F2 regression, other side: a known other-suite profile is outside this runner's
    // selection (skipped), but selecting it must fail closed (no evaluator here).
    let dir = scratch_dir("other");
    std::fs::write(
        dir.join("freshness.json"),
        r#"{"fixture_id":"FRESH-X","profile":"P02-freshness","kind":"freshness-mock",
            "input":{},"expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    let filtered = run(
        &dir,
        &RunOptions {
            profiles: Some(vec!["R0-arithmetic".to_owned()]),
        },
    )
    .unwrap();
    let selected = run(
        &dir,
        &RunOptions {
            profiles: Some(vec!["P02-freshness".to_owned()]),
        },
    )
    .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(filtered.checked(), 0);
    assert!(
        filtered
            .findings()
            .iter()
            .all(|f| !f.contains("freshness.json"))
    );
    assert_eq!(selected.checked(), 1);
    assert!(
        selected
            .findings()
            .iter()
            .any(|f| f.contains("freshness.json") && f.contains("no evaluator")),
        "{:?}",
        selected.findings()
    );
}

#[test]
fn duplicate_key_file_is_a_file_level_finding_provisional() {
    // F4 characterization: a parse failure (duplicate key) is a file-level finding
    // with the "strict parse failed" prefix, not a per-fixture verdict (PROVISIONAL).
    let dir = scratch_dir("dup");
    std::fs::write(
        dir.join("dup.json"),
        r#"{"fixture_id":"A","fixture_id":"B"}"#,
    )
    .unwrap();
    let report = run(&dir, &RunOptions::default()).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(report.checked(), 1);
    assert!(report.results()[0].verdict.is_none());
    assert!(
        report
            .findings()
            .iter()
            .any(|f| f.starts_with("dup.json: strict parse failed")),
        "{:?}",
        report.findings()
    );
}
