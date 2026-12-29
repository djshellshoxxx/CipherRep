//! Library integration tests for `cipherrep-refapp` (Stage R-B MOCK / NONCRYPTOGRAPHIC).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::fs;
use std::path::{Path, PathBuf};

use cipherrep_refapp::{
    MOCK_BANNER, MOCK_CRYPTO, MOCK_MODE, MOCK_SCHEMA, MockBatchEnvelope, MockEnvelope,
    MockVerifierStatus, RefAppError, SCENARIOS, SDK_CONTRACT_VERSION, render_batch,
    render_envelope, run_all_scenarios, run_check_str, run_diversity_str, run_doctor,
    run_fixture_str, run_messaging_demo, run_onboarding, run_pipeline_str, run_pseudonym_preview,
    run_scenario, run_verify_bundle_str, verify_mock_bundle_json, verify_output_safety,
    write_atomic_file,
};
use cipherrep_sdk::{ExpiryPolicy, RecordClass, RetentionAction, RetentionInput};

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
}

fn collect_all_fixtures(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("schema") {
                continue;
            }
            collect_all_fixtures(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("json") {
            out.push(path);
        }
    }
}

#[test]
fn all_25_curated_scenarios_match_demo_scenarios_spec_and_safety_rules() {
    assert_eq!(SCENARIOS.len(), 25);
    let dir = fixtures_dir();
    let batch = run_all_scenarios(&dir).unwrap();
    assert_eq!(batch.scenario_count, 25);
    assert_eq!(batch.fixture_backed_count, 20);
    assert_eq!(batch.gap_count, 5);

    let batch_human = render_batch(&batch, false).unwrap();
    assert_eq!(batch_human.lines().next(), Some(MOCK_BANNER));
    assert!(!batch_human.contains("status: VALID"));
    assert!(!batch_human.contains("status: CONTINUE"));

    let batch_json_str = render_batch(&batch, true).unwrap();
    let batch_json: serde_json::Value = serde_json::from_str(&batch_json_str).unwrap();
    assert_eq!(batch_json["schema"], MOCK_SCHEMA);
    assert_eq!(batch_json["mode"], MOCK_MODE);
    assert_eq!(batch_json["crypto"], MOCK_CRYPTO);
    assert!(batch_json["suite_id"].is_null());
    assert_eq!(batch_json["banner"], MOCK_BANNER);
    assert_eq!(batch_json["scenarios"].as_array().unwrap().len(), 25);

    // Verify DS-001 (Rule 6: arithmetic_gate: PASS, status: null, never VALID)
    let ds001 = run_scenario("DS-001", &dir).unwrap();
    assert_eq!(ds001.status, None);
    assert_eq!(ds001.arithmetic_gate.as_deref(), Some("PASS"));
    assert_eq!(
        ds001.fixture_id.as_deref(),
        Some("arithmetic-spec-pass-1800-of-20")
    );
    let ds001_human = render_envelope(&ds001, false).unwrap();
    assert_eq!(ds001_human.lines().next(), Some(MOCK_BANNER));
    assert!(ds001_human.contains("arithmetic_gate: PASS"));
    assert!(!ds001_human.contains("status:"));
    let ds001_json: serde_json::Value =
        serde_json::from_str(&render_envelope(&ds001, true).unwrap()).unwrap();
    assert!(ds001_json["status"].is_null());
    assert_eq!(ds001_json["arithmetic_gate"], "PASS");

    // Verify DS-002..DS-014 and DS-020 verifier outcomes
    let expected_outcomes: &[(&str, MockVerifierStatus, &str, bool)] = &[
        (
            "DS-002",
            MockVerifierStatus::Invalid,
            "POLICY_MISMATCH",
            true,
        ),
        (
            "DS-003",
            MockVerifierStatus::Invalid,
            "POLICY_MISMATCH",
            true,
        ),
        (
            "DS-004",
            MockVerifierStatus::Invalid,
            "POLICY_MISMATCH",
            true,
        ),
        ("DS-005", MockVerifierStatus::Stale, "STALE_SNAPSHOT", true),
        (
            "DS-006",
            MockVerifierStatus::Stale,
            "EXPIRED_PRESENTATION",
            true,
        ),
        (
            "DS-007",
            MockVerifierStatus::Invalid,
            "REPLAYED_CHALLENGE",
            true,
        ),
        ("DS-008", MockVerifierStatus::Invalid, "NOT_YET_VALID", true),
        (
            "DS-009",
            MockVerifierStatus::Unsupported,
            "UNSUPPORTED_VERSION",
            true,
        ),
        (
            "DS-010",
            MockVerifierStatus::Unsupported,
            "UNSUPPORTED_VERSION",
            true,
        ),
        (
            "DS-011",
            MockVerifierStatus::Unsupported,
            "UNSUPPORTED_CRITICAL_FIELD",
            true,
        ),
        (
            "DS-012",
            MockVerifierStatus::Unsupported,
            "UNSUPPORTED_SUITE",
            true,
        ),
        (
            "DS-013",
            MockVerifierStatus::Invalid,
            "POLICY_MISMATCH",
            true,
        ),
        (
            "DS-014",
            MockVerifierStatus::Invalid,
            "AUDIENCE_MISMATCH",
            true,
        ),
        (
            "DS-020",
            MockVerifierStatus::Invalid,
            "INVALID_ENCODING",
            false,
        ),
    ];
    for &(id, exp_status, exp_reason, expect_provisional) in expected_outcomes {
        let env = run_scenario(id, &dir).unwrap();
        assert_eq!(env.status, Some(exp_status), "{id}");
        assert_eq!(env.reason.as_deref(), Some(exp_reason), "{id}");
        assert_eq!(env.provisional_notice.is_some(), expect_provisional, "{id}");
        let rendered_h = render_envelope(&env, false).unwrap();
        assert_eq!(rendered_h.lines().next(), Some(MOCK_BANNER), "{id}");
        let rendered_j = render_envelope(&env, true).unwrap();
        verify_output_safety(&rendered_j, true).unwrap();
    }

    // Verify Rule 7 lifecycle scenarios DS-015..DS-019 (NEVER under `status`)
    for (id, final_state) in [
        ("DS-015", "revoked"),
        ("DS-018", "expired"),
        ("DS-019", "revoked"),
    ] {
        let env = run_scenario(id, &dir).unwrap();
        assert_eq!(env.status, None, "{id}");
        assert_eq!(env.lifecycle_gate.as_deref(), Some("CONTINUE"), "{id}");
        assert_eq!(env.final_state.as_deref(), Some(final_state), "{id}");
        assert_eq!(env.gap.as_deref(), Some("GAP-R"), "{id}");
    }
    for (id, reason) in [
        ("DS-016", "INVALID_TRANSITION"),
        ("DS-017", "DUPLICATE_AUTHORIZATION"),
    ] {
        let env = run_scenario(id, &dir).unwrap();
        assert_eq!(env.status, None, "{id}");
        assert_eq!(env.lifecycle_gate.as_deref(), Some("INVALID"), "{id}");
        assert_eq!(env.reason.as_deref(), Some(reason), "{id}");
        assert!(env.provisional_notice.is_some(), "{id}");
    }

    // Verify DS-021..DS-025 GAP scenarios + D3/D4 fail-closed SDK calls
    let gap_specs: &[(&str, &str, usize)] = &[
        ("DS-021", "GAP-D", 1),
        ("DS-022", "GAP-R", 1),
        ("DS-023", "GAP-C", 2),
        ("DS-024", "GAP-C", 1),
        ("DS-025", "GAP-T", 1),
    ];
    for &(id, expected_gap, expected_sdk_checks) in gap_specs {
        let env = run_scenario(id, &dir).unwrap();
        assert_eq!(env.status, None, "{id}");
        assert_eq!(env.fixture_id, None, "{id}");
        assert_eq!(env.gap.as_deref(), Some(expected_gap), "{id}");
        assert!(!env.gate_pending.is_empty(), "{id}");
        let checks = env.summary["sdk_fail_closed_checks"].as_array().unwrap();
        assert_eq!(checks.len(), expected_sdk_checks, "{id}");
        for chk in checks {
            assert_eq!(chk["failed_closed"], true, "{id}");
            assert_eq!(chk["error_code"], "CAPABILITY_UNAVAILABLE", "{id}");
        }
    }
}

#[test]
fn all_checked_in_fixtures_run_cleanly_through_sdk_and_mock_envelope() {
    let mut files = Vec::new();
    collect_all_fixtures(&fixtures_dir(), &mut files);
    files.sort();
    assert_eq!(files.len(), 204, "expected 204 conformance fixtures");

    let mut seen_p11_continue = false;
    let mut seen_p13_continue = false;
    for path in files {
        let text = fs::read_to_string(&path).unwrap();
        let env = run_fixture_str(&text)
            .unwrap_or_else(|e| panic!("fixture {} failed: {e}", path.display()));
        assert_eq!(
            env.summary.get("expected_match"),
            Some(&serde_json::json!(true))
        );
        let human = render_envelope(&env, false).unwrap();
        assert_eq!(human.lines().next(), Some(MOCK_BANNER));
        let json_str = render_envelope(&env, true).unwrap();
        let val: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(val["schema"], MOCK_SCHEMA);
        assert_eq!(val["mode"], MOCK_MODE);
        assert_eq!(val["crypto"], MOCK_CRYPTO);
        assert!(val["suite_id"].is_null());
        assert_ne!(val["status"], "VALID");
        assert_ne!(val["status"], "CONTINUE");

        if env.fixture_id.as_deref() == Some("div-balanced-20x5-continue") {
            seen_p11_continue = true;
            assert_eq!(env.status, None);
            assert_eq!(env.diversity_gate.as_deref(), Some("CONTINUE"));
            assert!(val["status"].is_null());
            assert_eq!(val["diversity_gate"], "CONTINUE");
            assert!(human.contains("diversity_gate: CONTINUE"));
            assert!(!human.contains("cp-01"), "raw counterparty_id leaked");
            assert!(!json_str.contains("cp-01"), "raw counterparty_id leaked");
        }
        if env.fixture_id.as_deref() == Some("scope-single-native-continue") {
            seen_p13_continue = true;
            assert_eq!(env.status, None);
            assert_eq!(env.pipeline_gate.as_deref(), Some("CONTINUE"));
            assert!(val["status"].is_null());
            assert_eq!(val["pipeline_gate"], "CONTINUE");
            assert!(!human.contains("auth-001"), "raw auth_ref leaked");
            assert!(!json_str.contains("auth-001"), "raw auth_ref leaked");
        }
    }
    assert!(
        seen_p11_continue,
        "expected div-balanced-20x5-continue fixture"
    );
    assert!(
        seen_p13_continue,
        "expected scope-single-native-continue fixture"
    );
}

#[test]
fn check_redacts_raw_ratings_and_enforces_rule_6() {
    let policy = r#"{
        "policy_id": "market-trade-v1",
        "domain_id": "marketplace.trade",
        "audience_id": "verifier-1",
        "allowed_suites": ["suite-a"],
        "threshold": 85,
        "minimum_count": 5,
        "max_snapshot_age": 100,
        "protocol_major": 1
    }"#;
    // Canary ratings containing distinctive integers (73, 97, 89)
    let input = r#"{"ratings": [73, 81, 97, 89, 100], "label": "synthetic-canary"}"#;

    let env = run_check_str(policy, input, 1).unwrap();
    assert_eq!(env.status, None);
    assert_eq!(env.arithmetic_gate.as_deref(), Some("PASS"));
    assert_eq!(env.summary["rating_count"], 5);
    assert_eq!(env.summary["threshold"], 85);

    let human = render_envelope(&env, false).unwrap();
    let json_str = render_envelope(&env, true).unwrap();
    for output in [&human, &json_str] {
        assert!(!output.contains("73"), "raw rating leaked: {output}");
        assert!(!output.contains("97"), "raw rating leaked: {output}");
        assert!(!output.contains("89"), "raw rating leaked: {output}");
        assert!(!output.contains("[73"), "ratings array leaked: {output}");
    }

    // Failing check returns INVALID / POLICY_MISMATCH
    let low_input = r#"{"ratings": [73, 71, 79, 82, 84]}"#;
    let fail_env = run_check_str(policy, low_input, 1).unwrap();
    assert_eq!(fail_env.status, Some(MockVerifierStatus::Invalid));
    assert_eq!(fail_env.reason.as_deref(), Some("POLICY_MISMATCH"));
    assert!(fail_env.arithmetic_gate.is_none());
    assert!(fail_env.provisional_notice.is_some());

    // Duplicate key or float in input must fail closed
    assert!(run_check_str(policy, r#"{"ratings":[90],"ratings":[90]}"#, 1).is_err());
    assert!(run_check_str(policy, r#"{"ratings":[90.0]}"#, 1).is_err());
}

#[test]
fn pipeline_reports_gate_pending_and_redacts_ratings_and_challenges() {
    let pipeline_json = r#"{
        "version": {
            "local": { "major": 1, "known_critical": ["policy-id"] },
            "message": { "major": 1, "minor": 0, "critical": ["policy-id"] }
        },
        "policy": {
            "verifier": {
                "policy_id": "market-trade-v1",
                "domain_id": "marketplace.trade",
                "allowed_suites": ["suite-a"],
                "audience_id": "verifier-1"
            },
            "presentation": {
                "policy_id": "market-trade-v1",
                "domain_id": "marketplace.trade",
                "suite_id": "suite-a",
                "audience_id": "verifier-1"
            }
        },
        "freshness": {
            "now": 1500,
            "verifier": {
                "max_snapshot_age": 100,
                "seen_challenges": ["canary-seen-challenge-9912"]
            },
            "presentation": {
                "issued_at": 1000,
                "expires_at": 2000,
                "snapshot_time": 1450,
                "challenge_id": "canary-active-challenge-7741"
            }
        },
        "lifecycle": [
            { "machine": "authorization", "events": ["issued", "consumed"] }
        ],
        "arithmetic": {
            "ratings": [73, 97, 100],
            "threshold": 90,
            "minimum_count": 3
        }
    }"#;

    let env = run_pipeline_str(pipeline_json).unwrap();
    assert_eq!(env.status, None);
    assert_eq!(env.pipeline_gate.as_deref(), Some("CONTINUE"));
    assert_eq!(
        env.gate_pending,
        vec![
            "D3-cryptographic-verification".to_owned(),
            "D4-canonical-wire".to_owned(),
        ]
    );
    assert_eq!(env.summary["rating_count"], 3);
    assert_eq!(env.summary["threshold"], 90);

    let human = render_envelope(&env, false).unwrap();
    let json_str = render_envelope(&env, true).unwrap();
    for output in [&human, &json_str] {
        assert!(!output.contains("canary-active-challenge-7741"));
        assert!(!output.contains("canary-seen-challenge-9912"));
        assert!(!output.contains("73"));
        assert!(!output.contains("97"));
    }
}

#[test]
fn messaging_demo_enforces_cr_com_001_evidence_preservation_and_disclosures() {
    // Conversational expiry & purge
    let conv_purge = run_messaging_demo(
        RetentionInput {
            record_class: RecordClass::ConversationalMessage,
            policy: ExpiryPolicy::AfterSend { ttl: 60 },
            sent_at: 1000,
            read_at: Some(1020),
            now: 1060,
            requested_action: RetentionAction::Purge,
        },
        "purge",
    )
    .unwrap();
    assert_eq!(conv_purge.status, None);
    assert_eq!(conv_purge.lifecycle_gate.as_deref(), Some("CONTINUE"));
    assert_eq!(conv_purge.final_state.as_deref(), Some("purged"));
    assert_eq!(conv_purge.summary["evidence_preserved"], false);
    assert!(
        conv_purge
            .disclosures
            .iter()
            .any(|d| d.contains("Local-only erasure"))
    );

    // ReputationEvidence purge MUST fail closed with POLICY_MISMATCH
    let ev_purge = run_messaging_demo(
        RetentionInput {
            record_class: RecordClass::ReputationEvidence,
            policy: ExpiryPolicy::NoExpiry,
            sent_at: 1000,
            read_at: None,
            now: 5000,
            requested_action: RetentionAction::Purge,
        },
        "purge",
    )
    .unwrap();
    assert_eq!(ev_purge.status, None);
    assert_eq!(ev_purge.lifecycle_gate.as_deref(), Some("INVALID"));
    assert_eq!(ev_purge.reason.as_deref(), Some("POLICY_MISMATCH"));
    assert_eq!(ev_purge.summary["evidence_preserved"], true);
}

#[test]
fn messaging_demo_confirms_only_evaluated_evidence_or_a_refused_purge() {
    let input = RetentionInput {
        record_class: RecordClass::ReputationEvidence,
        policy: ExpiryPolicy::NoExpiry,
        sent_at: 1000,
        read_at: None,
        now: 1000,
        requested_action: RetentionAction::Evaluate,
    };
    let retained = run_messaging_demo(input, "inspect").unwrap();
    assert_eq!(retained.final_state.as_deref(), Some("retained"));
    assert_eq!(retained.summary["evidence_preserved"], true);

    let message = run_messaging_demo(
        RetentionInput {
            record_class: RecordClass::ConversationalMessage,
            ..input
        },
        "inspect",
    )
    .unwrap();
    assert_eq!(message.final_state.as_deref(), Some("retained"));
    assert_eq!(message.summary["evidence_preserved"], false);

    // A rejected expiry policy is not a purge refusal or a retention confirmation.
    let rejected = run_messaging_demo(
        RetentionInput {
            policy: ExpiryPolicy::AfterSend { ttl: 60 },
            ..input
        },
        "inspect",
    )
    .unwrap();
    assert_eq!(rejected.reason.as_deref(), Some("POLICY_MISMATCH"));
    assert_eq!(rejected.summary["evidence_preserved"], false);

    let malformed = run_messaging_demo(
        RetentionInput {
            now: input.sent_at - 1,
            requested_action: RetentionAction::Purge,
            ..input
        },
        "purge",
    )
    .unwrap();
    assert_eq!(malformed.reason.as_deref(), Some("INVALID_ENCODING"));
    assert_eq!(malformed.summary["evidence_preserved"], false);
}

#[test]
fn pseudonym_preview_and_onboarding_include_required_disclosures() {
    let preview = run_pseudonym_preview("marketplace.trade", "verifier-1").unwrap();
    assert_eq!(preview.status, None);
    assert_eq!(preview.pipeline_gate.as_deref(), Some("CONTINUE"));
    assert_eq!(preview.summary["unlinkability_guaranteed"], false);
    assert!(preview.blocking_decisions.contains(&"D5".to_owned()));
    let p_human = render_envelope(&preview, false).unwrap();
    assert!(p_human.contains("D5"));
    assert!(p_human.contains("NOT guarantee unlinkability"));
    assert!(run_pseudonym_preview("", "verifier-1").is_err());

    let onboard = run_onboarding();
    assert_eq!(onboard.status, None);
    let o_human = render_envelope(&onboard, false).unwrap();
    assert_eq!(o_human.lines().next(), Some(MOCK_BANNER));
    for needle in [
        "Holder",
        "Issuer",
        "Aggregator",
        "Verifier",
        "D1",
        "D2",
        "D3",
        "D4",
        "D5",
        "Sybil",
        "traffic analysis",
        "Rating truthfulness",
    ] {
        assert!(o_human.contains(needle), "onboarding missing `{needle}`");
    }
}

#[test]
fn roundtrip_bundle_verification_atomic_out_and_doctor_library_api() {
    let dir = fixtures_dir();
    let batch = run_all_scenarios(&dir).unwrap();
    let batch_json = render_batch(&batch, true).unwrap();

    let pid = std::process::id();
    let tmp_dir = std::env::temp_dir().join(format!("cipherrep-refapp-lib-test-{pid}"));
    fs::create_dir_all(&tmp_dir).unwrap();
    let bundle_path = tmp_dir.join("scenarios.json");

    write_atomic_file(&bundle_path, batch_json.as_bytes()).unwrap();
    let loaded = fs::read_to_string(&bundle_path).unwrap();

    let verified = verify_mock_bundle_json(&loaded).unwrap();
    assert!(verified.valid_bundle);
    assert_eq!(verified.item_count, 25);
    assert_eq!(verified.schema, MOCK_SCHEMA);
    assert_eq!(verified.mode, MOCK_MODE);
    assert!(verified.banner_verified);
    assert_eq!(verified.bundle_kind, "batch");

    let verify_env = run_verify_bundle_str(&loaded).unwrap();
    assert_eq!(verify_env.status, None);
    assert_eq!(verify_env.summary["valid_bundle"], true);
    assert_eq!(verify_env.summary["item_count"], 25);
    let verify_json = render_envelope(&verify_env, true).unwrap();
    assert_eq!(verify_mock_bundle_json(&verify_json).unwrap().item_count, 1);

    // Tampered nested item in 25-item batch must fail closed
    let tampered = loaded.replacen("\"status\": null", "\"status\": \"VALID\"", 1);
    assert!(verify_mock_bundle_json(&tampered).is_err());

    // Doctor envelope verification
    let doc_env = run_doctor();
    assert_eq!(doc_env.status, None);
    assert_eq!(doc_env.summary["mode"], "MOCK");
    assert_eq!(doc_env.summary["crypto"], "none");
    assert_eq!(
        doc_env.summary["sdk_contract_version"],
        SDK_CONTRACT_VERSION
    );
    assert_eq!(doc_env.summary["capabilities"]["network"], false);
    assert_eq!(doc_env.summary["capabilities"]["ambient_clock"], false);
    assert_eq!(doc_env.summary["capabilities"]["ambient_env"], false);
    assert_eq!(
        doc_env.summary["capabilities"]["default_persistence"],
        false
    );
    assert_eq!(doc_env.summary["capabilities"]["atomic_explicit_out"], true);
    let doc_human = render_envelope(&doc_env, false).unwrap();
    assert_eq!(doc_human.lines().next(), Some(MOCK_BANNER));
    let doc_json = render_envelope(&doc_env, true).unwrap();
    verify_output_safety(&doc_json, true).unwrap();

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn diversity_enforces_redaction_closed_keys_and_non_native_eligibility() {
    let passing = serde_json::json!({
        "policy": {
            "min_unique_counterparties": 3,
            "repeat_k": 2,
            "min_repeat_counterparties": 2,
            "per_counterparty_cap": 2,
            "min_saturated_depth": 5,
            "min_total_ratings": 6
        },
        "contributions": [
            {"counterparty_id": "canary-cp-alpha-991", "rating": 93, "provenance": "native"},
            {"counterparty_id": "canary-cp-alpha-991", "rating": 87, "provenance": "native"},
            {"counterparty_id": "canary-cp-alpha-991", "rating": 79, "provenance": "native"},
            {"counterparty_id": "canary-cp-beta-882", "rating": 73, "provenance": "native"},
            {"counterparty_id": "canary-cp-beta-882", "rating": 67, "provenance": "native"},
            {"counterparty_id": "canary-cp-gamma-773", "rating": 61, "provenance": "native"}
        ]
    });

    let env = run_diversity_str(&passing.to_string()).unwrap();
    assert_eq!(env.operation, "diversity");
    assert_eq!(env.profile.as_deref(), Some("P11-diversity-confidence"));
    assert_eq!(env.status, None);
    assert_eq!(env.diversity_gate.as_deref(), Some("CONTINUE"));
    assert_eq!(
        env.blocking_decisions,
        vec!["D1".to_owned(), "D3".to_owned(), "D4".to_owned()]
    );
    assert_eq!(
        env.gate_pending,
        vec![
            "D1-eligible-set-completeness".to_owned(),
            "D3-cryptographic-verification".to_owned(),
            "D4-canonical-wire".to_owned(),
        ]
    );
    assert_eq!(env.summary["contribution_count"], 6);
    assert_eq!(env.summary["unique_counterparties"], 3);
    assert_eq!(env.summary["repeat_counterparties"], 2);
    assert_eq!(env.summary["saturated_depth"], 5);
    assert_eq!(env.summary["total_ratings"], 6);

    let human = render_envelope(&env, false).unwrap();
    let json_str = render_envelope(&env, true).unwrap();
    assert_eq!(human.lines().next(), Some(MOCK_BANNER));
    assert!(human.contains("diversity_gate: CONTINUE"));
    assert_eq!(verify_mock_bundle_json(&json_str).unwrap().item_count, 1);
    for output in [&human, &json_str] {
        for secret in [
            "canary-cp-alpha-991",
            "canary-cp-beta-882",
            "canary-cp-gamma-773",
            "93",
            "87",
            "79",
            "73",
            "67",
            "61",
        ] {
            assert!(
                !output.contains(secret),
                "secret `{secret}` leaked: {output}"
            );
        }
    }

    // Non-native provenance rejects with INVALID / INVALID_ELIGIBILITY and omits diversity_gate
    let mut external = passing.clone();
    external["contributions"][5]["provenance"] = serde_json::json!("external");
    let fail_env = run_diversity_str(&external.to_string()).unwrap();
    assert_eq!(fail_env.status, Some(MockVerifierStatus::Invalid));
    assert_eq!(fail_env.reason.as_deref(), Some("INVALID_ELIGIBILITY"));
    assert!(fail_env.diversity_gate.is_none());
    let fail_json = render_envelope(&fail_env, true).unwrap();
    assert!(!fail_json.contains("canary-cp-gamma-773"));
    assert!(!fail_json.contains("diversity_gate"));
    assert_eq!(verify_mock_bundle_json(&fail_json).unwrap().item_count, 1);

    // Unknown nested keys at top-level, policy, or contribution entry fail closed
    for path in ["", "/policy", "/contributions/0"] {
        let mut bad = passing.clone();
        bad.pointer_mut(path)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("unexpected".to_owned(), serde_json::json!(1));
        assert!(
            matches!(
                run_diversity_str(&bad.to_string()),
                Err(RefAppError::InvalidInput(_))
            ),
            "expected InvalidInput for unknown key at `{path}`"
        );
    }

    // Unknown provenance string fails closed without echoing input
    let mut unknown_prov = passing.clone();
    unknown_prov["contributions"][0]["provenance"] = serde_json::json!("bogus-prov-99");
    let err = run_diversity_str(&unknown_prov.to_string()).unwrap_err();
    assert!(matches!(err, RefAppError::InvalidInput(_)));
    assert!(!err.to_string().contains("bogus-prov-99"));
}

#[test]
fn render_batch_human_includes_pipeline_gate_and_diversity_gate() {
    let mut pipe = MockEnvelope::new("pipeline");
    pipe.scenario_id = Some("P10-001".to_owned());
    pipe.fixture_id = Some("pipe-all-gates-pass-continue".to_owned());
    pipe.pipeline_gate = Some("CONTINUE".to_owned());
    pipe.summary.insert(
        "scenario_title".to_owned(),
        serde_json::json!("Full P10 pipeline"),
    );

    let mut div = MockEnvelope::new("diversity");
    div.scenario_id = Some("P11-001".to_owned());
    div.fixture_id = Some("div-exact-boundaries-continue".to_owned());
    div.diversity_gate = Some("CONTINUE".to_owned());
    div.summary.insert(
        "scenario_title".to_owned(),
        serde_json::json!("P11 diversity"),
    );

    let batch = MockBatchEnvelope::from_scenarios(vec![pipe, div]);
    let human = render_batch(&batch, false).unwrap();
    assert!(human.contains("pipeline_gate=CONTINUE"));
    assert!(human.contains("diversity_gate=CONTINUE"));
    assert!(!human.contains("| none |"));
}
