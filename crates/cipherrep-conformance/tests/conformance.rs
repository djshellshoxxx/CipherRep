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
