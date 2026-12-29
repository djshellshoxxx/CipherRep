//! Integration tests for the strict JSON layer and the R0 conformance run.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use cipherrep_conformance::json::{Json, parse_strict};
use cipherrep_conformance::runner::{Report, RunOptions, run};

/// Baseline fixture paths (relative to `tests/fixtures/`) that existed at commit 96145ed,
/// excluding the fixture schema. Pinned so that a deleted baseline fixture fails closed. Noncryptographic
/// test data. Adding fixtures is allowed; removing or renaming a baseline entry is a failure.
const BASELINE: &str = include_str!("baseline_fixtures.txt");
const BASELINE_COUNT: usize = 74;

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
}

/// Forward-slash paths of every `*.json` under `root`, skipping the root fixture schema.
/// Walks the filesystem directly, independent of the runner's collector.
fn json_files_on_disk(root: &Path) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else if path.extension().is_some_and(|e| e == "json") {
                let rel = path.strip_prefix(root).unwrap();
                let parts: Vec<String> = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
                let relative = parts.join("/");
                if relative != "schema/fixture-v0.1.schema.json" {
                    out.push(relative);
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

/// Count of `*.json` fixtures in one profile directory (top-level dir name under `root`).
fn profile_dir_count(root: &Path, profile_dir: &str) -> usize {
    let prefix = format!("{profile_dir}/");
    json_files_on_disk(root)
        .iter()
        .filter(|p| p.starts_with(&prefix))
        .count()
}

fn baseline_ids() -> Vec<&'static str> {
    BASELINE
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect()
}

/// Baseline ids that are missing from `root` or were not checked by `report`. Empty means pass.
fn missing_baseline(root: &Path, report: &Report) -> Vec<String> {
    let checked: BTreeSet<&str> = report.results().iter().map(|r| r.rel.as_str()).collect();
    baseline_ids()
        .into_iter()
        .filter(|id| !root.join(id).is_file() || !checked.contains(id))
        .map(str::to_owned)
        .collect()
}

fn copy_tree(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let to = dst.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), to).unwrap();
        }
    }
}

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
    let dir = fixtures_root();
    let opts = RunOptions {
        profiles: Some(vec!["R0-arithmetic".to_owned()]),
    };
    let report = run(&dir, &opts).unwrap();
    let expected = profile_dir_count(&dir, "arithmetic");
    assert!(expected > 0, "no arithmetic fixtures on disk (fail closed)");
    assert_eq!(report.checked(), expected);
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
fn malformed_utf8_is_a_finding_and_only_the_root_schema_is_excluded() {
    let dir = scratch_dir("utf8");
    let schema = dir.join("schema");
    let nested = dir.join("sub").join("schema");
    std::fs::create_dir_all(&schema).unwrap();
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(dir.join("a.json"), [0xff]).unwrap();
    std::fs::write(schema.join("fixture-v0.1.schema.json"), "ignored").unwrap();
    std::fs::write(
        schema.join("real.json"),
        r#"{"fixture_version":"0.1","fixture_id":"real","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"ratings":[95,95],"threshold":90,"minimum_count":2},"expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    std::fs::write(
        nested.join("fixture-v0.1.schema.json"),
        r#"{"fixture_version":"0.1","fixture_id":"fixture-v0.1.schema","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"ratings":[92,92],"threshold":90,"minimum_count":2},"expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    let opts = RunOptions {
        profiles: Some(vec!["R0-arithmetic".to_owned()]),
    };
    let report = run(&dir, &opts).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(report.checked(), 3);
    assert_eq!(report.findings().len(), 1, "{:?}", report.findings());
    assert!(report.findings()[0].contains("a.json: strict parse failed: invalid UTF-8"));
    assert!(report.results()[0].verdict.is_none());
    assert!(report.results()[1..].iter().all(|r| r.verdict.is_some()));
}

#[test]
fn nesting_limit_counts_arrays_and_objects_together() {
    let nested = |leaf: &str| format!("{}{leaf}{}", r#"{"a":["#.repeat(63), "]}".repeat(63));
    assert!(parse_strict(&nested(r#"["[{}]"]"#)).is_ok());
    assert!(parse_strict(&nested("[[]]")).is_err());
    assert!(parse_strict(&nested(r#"{"b":{}}"#)).is_err());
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
fn lifecycle_profile_is_skipped_under_filter_and_evaluated_when_selected() {
    // P05 is evaluated by this runner. Outside the selection it is skipped; selected,
    // a well-formed fixture is checked with no findings.
    let dir = scratch_dir("life");
    std::fs::write(
        dir.join("lifecycle.json"),
        r#"{"fixture_version":"0.1","fixture_id":"lifecycle","profile":"P05-lifecycle","kind":"lifecycle-mock",
            "input":{"machine":"authorization","events":["issued","consumed"]},
            "expected":{"status":"CONTINUE","final_state":"consumed"}}"#,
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
            profiles: Some(vec!["P05-lifecycle".to_owned()]),
        },
    )
    .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(filtered.checked(), 0);
    assert_eq!(selected.checked(), 1);
    assert!(selected.findings().is_empty(), "{:?}", selected.findings());
}

#[test]
fn p05_run_over_checked_in_fixtures_is_clean() {
    let dir = fixtures_root();
    let opts = RunOptions {
        profiles: Some(vec!["P05-lifecycle".to_owned()]),
    };
    let report = run(&dir, &opts).unwrap();
    let expected = profile_dir_count(&dir, "lifecycle");
    assert!(expected > 0, "no lifecycle fixtures on disk (fail closed)");
    assert_eq!(report.checked(), expected);
    assert!(report.findings().is_empty(), "{:?}", report.findings());
}

#[test]
fn p10_pipeline_run_over_checked_in_fixtures_is_clean() {
    let dir = fixtures_root();
    let opts = RunOptions {
        profiles: Some(vec!["P10-pipeline".to_owned()]),
    };
    let report = run(&dir, &opts).unwrap();
    let expected = profile_dir_count(&dir, "pipeline");
    assert!(expected > 0, "no pipeline fixtures on disk (fail closed)");
    assert_eq!(report.checked(), expected);
    assert!(report.findings().is_empty(), "{:?}", report.findings());
    for res in report.results() {
        let v = res.verdict.as_ref().unwrap();
        assert_ne!(
            v.status,
            cipherrep_types::Status::Valid,
            "P10-pipeline must never emit VALID (fixture {})",
            res.rel
        );
    }
}

#[test]
fn cr_com_retention_run_over_checked_in_fixtures_is_clean() {
    let dir = fixtures_root();
    let opts = RunOptions {
        profiles: Some(vec!["CR-COM-retention".to_owned()]),
    };
    let report = run(&dir, &opts).unwrap();
    let expected = profile_dir_count(&dir, "retention");
    assert!(expected > 0, "no retention fixtures on disk (fail closed)");
    assert_eq!(report.checked(), expected);
    assert!(report.findings().is_empty(), "{:?}", report.findings());
    for res in report.results() {
        let v = res.verdict.as_ref().unwrap();
        assert_ne!(
            v.status,
            cipherrep_types::Status::Valid,
            "CR-COM-retention must never emit VALID (fixture {})",
            res.rel
        );
    }
}

#[test]
fn p11_diversity_run_over_checked_in_fixtures_is_clean() {
    let dir = fixtures_root();
    let opts = RunOptions {
        profiles: Some(vec!["P11-diversity-confidence".to_owned()]),
    };
    let report = run(&dir, &opts).unwrap();
    let expected = profile_dir_count(&dir, "diversity");
    assert!(expected > 0, "no diversity fixtures on disk (fail closed)");
    assert_eq!(report.checked(), expected);
    assert!(report.findings().is_empty(), "{:?}", report.findings());
    for res in report.results() {
        let v = res.verdict.as_ref().unwrap();
        assert_ne!(
            v.status,
            cipherrep_types::Status::Valid,
            "P11-diversity-confidence must never emit VALID (fixture {})",
            res.rel
        );
    }
}

#[test]
fn full_run_over_all_profiles_is_clean() {
    let dir = fixtures_root();
    let report = run(&dir, &RunOptions::default()).unwrap();
    let on_disk = json_files_on_disk(&dir).len();
    assert_eq!(
        report.checked(),
        on_disk,
        "every on-disk fixture must be checked"
    );
    assert!(
        report.checked() >= BASELINE_COUNT,
        "checked {}",
        report.checked()
    );
    assert!(report.findings().is_empty(), "{:?}", report.findings());
}

#[test]
fn baseline_pin_list_is_intact() {
    assert_eq!(baseline_ids().len(), BASELINE_COUNT);
    let unique: BTreeSet<&str> = baseline_ids().into_iter().collect();
    assert_eq!(unique.len(), BASELINE_COUNT, "duplicate baseline entries");
}

#[test]
fn baseline_fixtures_are_all_present_and_checked() {
    let dir = fixtures_root();
    let report = run(&dir, &RunOptions::default()).unwrap();
    let missing = missing_baseline(&dir, &report);
    assert!(missing.is_empty(), "baseline fixtures missing: {missing:?}");
}

#[test]
fn deleted_baseline_fixture_fails_presence_check() {
    let dir = scratch_dir("del-baseline");
    let root = dir.join("fixtures");
    copy_tree(&fixtures_root(), &root);
    let victim = "arithmetic/arithmetic-empty-set-fails.json";
    std::fs::remove_file(root.join(victim)).unwrap();
    let report = run(&root, &RunOptions::default()).unwrap();
    let missing = missing_baseline(&root, &report);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(missing, vec![victim.to_owned()]);
}

#[test]
fn clean_copy_has_no_missing_baseline_and_no_findings() {
    // Control for the mutation tests below: an unmodified copy passes both checks.
    let dir = scratch_dir("clean-copy");
    let root = dir.join("fixtures");
    copy_tree(&fixtures_root(), &root);
    let report = run(&root, &RunOptions::default()).unwrap();
    let missing = missing_baseline(&root, &report);
    let findings = report.findings();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(missing.is_empty(), "{missing:?}");
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn changed_expected_status_in_copy_produces_finding() {
    // Noncryptographic mock: flip one expected.status VALID -> INVALID in a temp copy.
    let dir = scratch_dir("mut-status");
    let root = dir.join("fixtures");
    copy_tree(&fixtures_root(), &root);
    let victim = root.join("arithmetic/arithmetic-count-equals-min-valid.json");
    let text = std::fs::read_to_string(&victim).unwrap();
    assert!(
        text.contains("\"status\": \"VALID\""),
        "mutation anchor missing"
    );
    let mutated = text.replacen("\"status\": \"VALID\"", "\"status\": \"INVALID\"", 1);
    std::fs::write(&victim, mutated).unwrap();
    let report = run(&root, &RunOptions::default()).unwrap();
    let findings = report.findings();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        findings
            .iter()
            .any(|f| f.contains("arithmetic-count-equals-min-valid.json")),
        "{findings:?}"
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

#[test]
fn metadata_parity_rejects_fixture_id_stem_mismatch_and_duplicate_id() {
    let dir = scratch_dir("meta-id");
    std::fs::create_dir_all(dir.join("a")).unwrap();
    std::fs::create_dir_all(dir.join("b")).unwrap();
    std::fs::write(
        dir.join("a/same-id.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/reputation-arithmetic-v0.md:1-5","fixture_id":"same-id","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"ratings":[90,90],"threshold":90,"minimum_count":2},"expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("b/same-id.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/reputation-arithmetic-v0.md:1-5","fixture_id":"same-id","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"ratings":[95,95],"threshold":90,"minimum_count":2},"expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("wrong-name.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/reputation-arithmetic-v0.md:1-5","fixture_id":"other-id","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"ratings":[96,96],"threshold":90,"minimum_count":2},"expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    let report = run(&dir, &RunOptions::default()).unwrap();
    let findings = report.findings();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        findings
            .iter()
            .any(|f| f.contains("b/same-id.json") && f.contains("duplicate fixture_id")),
        "{findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("wrong-name.json") && f.contains("does not match file name")),
        "{findings:?}"
    );
}

#[test]
fn metadata_parity_rejects_v02_missing_malformed_and_oob_spec_ref() {
    let dir = scratch_dir("meta-specref");
    std::fs::write(
        dir.join("missing-ref.json"),
        r#"{"fixture_version":"0.2","fixture_id":"missing-ref","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"ratings":[90,90],"threshold":90,"minimum_count":2},"expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("malformed-ref.json"),
        r#"{"fixture_version":"0.2","spec_ref":"bad/path.md:1","fixture_id":"malformed-ref","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"ratings":[91,91],"threshold":90,"minimum_count":2},"expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("oob-ref.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/reputation-arithmetic-v0.md:1-999999","fixture_id":"oob-ref","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"ratings":[92,92],"threshold":90,"minimum_count":2},"expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("missing-file-ref.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/nonexistent-spec.md:1","fixture_id":"missing-file-ref","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"ratings":[93,93],"threshold":90,"minimum_count":2},"expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    let report = run(&dir, &RunOptions::default()).unwrap();
    let findings = report.findings();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        findings
            .iter()
            .any(|f| f.contains("missing-ref.json") && f.contains("requires spec_ref")),
        "{findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("malformed-ref.json") && f.contains("malformed spec_ref")),
        "{findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("oob-ref.json") && f.contains("existing line range")),
        "{findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("missing-file-ref.json") && f.contains("existing line range")),
        "{findings:?}"
    );
}

#[test]
fn metadata_parity_rejects_reason_status_coupling_and_non_r0_valid() {
    let dir = scratch_dir("meta-coupling");
    std::fs::write(
        dir.join("bad-coupling.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/versioning-and-compatibility.md:1-5","fixture_id":"bad-coupling","profile":"P06-version-gate","kind":"version-gate-mock","input":{"local":{"major":1,"known_critical":[]},"message":{"major":2,"minor":0,"critical":[]}},"expected":{"status":"INVALID","reason":"UNSUPPORTED_VERSION"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("valid-with-reason.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/reputation-arithmetic-v0.md:1-5","fixture_id":"valid-with-reason","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"ratings":[90,90],"threshold":90,"minimum_count":2},"expected":{"status":"VALID","reason":"POLICY_MISMATCH"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("gate-valid.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/versioning-and-compatibility.md:1-5","fixture_id":"gate-valid","profile":"P06-version-gate","kind":"version-gate-mock","input":{"local":{"major":1,"known_critical":[]},"message":{"major":1,"minor":0,"critical":[]}},"expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("r0-continue.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/reputation-arithmetic-v0.md:1-5","fixture_id":"r0-continue","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"ratings":[95,95],"threshold":90,"minimum_count":2},"expected":{"status":"CONTINUE"}}"#,
    )
    .unwrap();
    let report = run(&dir, &RunOptions::default()).unwrap();
    let findings = report.findings();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        findings
            .iter()
            .any(|f| f.contains("bad-coupling.json") && f.contains("requires status UNSUPPORTED")),
        "{findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("valid-with-reason.json") && f.contains("must not carry a reason")),
        "{findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("gate-valid.json") && f.contains("must never expect VALID")),
        "{findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("r0-continue.json") && f.contains("CONTINUE only allowed")),
        "{findings:?}"
    );
}

#[test]
fn metadata_parity_rejects_duplicate_fixture_even_with_reordered_keys() {
    let dir = scratch_dir("meta-dedupe");
    std::fs::write(
        dir.join("first.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/reputation-arithmetic-v0.md:1-5","fixture_id":"first","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"ratings":[90,90],"threshold":90,"minimum_count":2},"expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("second.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/reputation-arithmetic-v0.md:1-5","fixture_id":"second","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"minimum_count":2,"threshold":90,"ratings":[90,90]},"expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    let report = run(&dir, &RunOptions::default()).unwrap();
    let findings = report.findings();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].contains("second.json") && findings[0].contains("duplicates first.json"),
        "{findings:?}"
    );
}

#[test]
fn metadata_parity_rejects_kind_mismatch_and_inverted_spec_ref() {
    let dir = scratch_dir("meta-kind");
    std::fs::write(
        dir.join("bad-kind.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/reputation-arithmetic-v0.md:10-5","fixture_id":"bad-kind","profile":"R0-arithmetic","kind":"version-gate-mock","input":{"ratings":[90,90],"threshold":90,"minimum_count":2},"expected":{"status":"VALID"}}"#,
    )
    .unwrap();
    let report = run(&dir, &RunOptions::default()).unwrap();
    let findings = report.findings();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        findings
            .iter()
            .any(|f| f.contains("bad-kind.json") && f.contains("does not match profile")),
        "{findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.contains("bad-kind.json") && f.contains("existing line range")),
        "{findings:?}"
    );
}

#[test]
fn metadata_parity_preserves_distinct_unsafe_ints_in_dedupe() {
    let dir = scratch_dir("meta-unsafe-dedupe");
    std::fs::write(
        dir.join("pos-unsafe.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/reputation-arithmetic-v0.md:1-5","fixture_id":"pos-unsafe","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"ratings":[9007199254740992],"threshold":90,"minimum_count":1},"expected":{"status":"INVALID","reason":"INVALID_ENCODING"}}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("neg-unsafe.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/reputation-arithmetic-v0.md:1-5","fixture_id":"neg-unsafe","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"ratings":[-9007199254740992],"threshold":90,"minimum_count":1},"expected":{"status":"INVALID","reason":"INVALID_ENCODING"}}"#,
    )
    .unwrap();
    let report = run(&dir, &RunOptions::default()).unwrap();
    assert!(report.findings().is_empty(), "{:?}", report.findings());

    std::fs::write(
        dir.join("dup-pos-unsafe.json"),
        r#"{"fixture_version":"0.2","spec_ref":"spec/reputation-arithmetic-v0.md:1-5","fixture_id":"dup-pos-unsafe","profile":"R0-arithmetic","kind":"arithmetic-mock","input":{"minimum_count":1,"threshold":90,"ratings":[9007199254740992]},"expected":{"status":"INVALID","reason":"INVALID_ENCODING"}}"#,
    )
    .unwrap();
    let report_dup = run(&dir, &RunOptions::default()).unwrap();
    let findings = report_dup.findings();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(
        findings[0].contains("pos-unsafe.json") && findings[0].contains("duplicates"),
        "{findings:?}"
    );
}

#[test]
fn p13_claim_scope_run_over_checked_in_fixtures_is_clean() {
    let dir = fixtures_root();
    let opts = RunOptions {
        profiles: Some(vec!["P13-claim-scope".to_owned()]),
    };
    let report = run(&dir, &opts).unwrap();
    let expected = profile_dir_count(&dir, "claim-scope");
    assert!(
        expected > 0,
        "no claim-scope fixtures on disk (fail closed)"
    );
    assert_eq!(report.checked(), expected);
    assert!(report.findings().is_empty(), "{:?}", report.findings());
    for res in report.results() {
        let v = res.verdict.as_ref().expect("verdict");
        assert_ne!(
            v.status,
            cipherrep_types::Status::Valid,
            "P13-claim-scope must never emit VALID ({})",
            res.rel
        );
    }
}
