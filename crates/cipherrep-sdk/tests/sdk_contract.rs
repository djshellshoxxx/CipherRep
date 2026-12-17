//! Integration and contract conformance tests for `cipherrep-sdk`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::path::{Path, PathBuf};

use cipherrep_sdk::{
    ClientConfig, CredentialInput, ErrorCategory, FreshnessPresentation, LifecycleEventInput,
    LifecycleMachine, MAX_SAFE_INT, OpaqueBytes, PolicyDocument, PolicyEncoding, PresentationInput,
    PresentedBindingInput, ResourceLimits, SdkErrorCode, SliceReplayStore, SnapshotRef,
    VerifierStatus, VersionClaim, check_freshness, check_policy_binding, conformance_run,
    conformance_run_bytes, evaluate_policy, handle_release, init, lifecycle_apply_event,
    lifecycle_replay, load_policy, load_policy_document, negotiate_version,
    negotiate_version_claim, policy_release, validate_credential, verify_presentation,
};

fn default_config() -> ClientConfig {
    ClientConfig {
        supported_major: 1,
        known_critical_fields: vec!["policy-id".to_owned(), "audience".to_owned()],
        capabilities: vec!["clock".to_owned(), "storage".to_owned()],
        limits: ResourceLimits::new(1024 * 1024, 10_000),
    }
}

fn sample_policy_json() -> &'static str {
    r#"{
        "policy_id": "market-trade-v1",
        "domain_id": "marketplace.trade",
        "audience_id": "verifier-1",
        "allowed_suites": ["suite-a", "suite-b"],
        "threshold": 90,
        "minimum_count": 20,
        "max_snapshot_age": 100,
        "protocol_major": 1
    }"#
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn error_model_matches_contract_v0_json_verbatim() {
    let text = std::fs::read_to_string(repo_root().join("sdk/contracts/contract.v0.json")).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    let entries = doc["errorModel"]["codes"].as_array().unwrap();
    assert_eq!(entries.len(), 22);
    assert_eq!(SdkErrorCode::ALL.len(), 22);

    for (idx, entry) in entries.iter().enumerate() {
        let code_str = entry["code"].as_str().unwrap();
        let cat_str = entry["category"].as_str().unwrap();
        let status_opt = entry["verifierStatus"].as_str();
        let proposed = entry["proposed"].as_bool().unwrap();

        let code = SdkErrorCode::from_code_str(code_str)
            .unwrap_or_else(|| panic!("missing SdkErrorCode variant for {code_str}"));
        assert_eq!(SdkErrorCode::ALL[idx], code);
        assert_eq!(code.as_str(), code_str);
        assert_eq!(code.category().as_str(), cat_str);
        assert_eq!(
            code.verifier_status().map(VerifierStatus::as_str),
            status_opt
        );
        assert_eq!(code.is_proposed(), proposed);
        assert_eq!(
            SdkErrorCode::from_numeric_code(code.numeric_code()),
            Some(code)
        );
    }
    assert_eq!(ErrorCategory::ALL.len(), 6);
}

#[test]
fn init_validates_config_and_rejects_blocked_capabilities() {
    let handle = init(default_config()).unwrap();
    assert_eq!(handle.supported_major(), 1);
    assert_eq!(handle.max_input_bytes(), 1024 * 1024);
    assert_eq!(handle.max_list_length(), 10_000);
    handle_release(handle);

    let mut bad_major = default_config();
    bad_major.supported_major = -1;
    assert_eq!(
        init(bad_major).unwrap_err().code(),
        SdkErrorCode::InvalidInput
    );

    let mut unsafe_major = default_config();
    unsafe_major.supported_major = MAX_SAFE_INT + 1;
    assert_eq!(
        init(unsafe_major).unwrap_err().code(),
        SdkErrorCode::InvalidInput
    );

    let mut bad_limit = default_config();
    bad_limit.limits.max_input_bytes = 0;
    assert_eq!(
        init(bad_limit).unwrap_err().code(),
        SdkErrorCode::InvalidInput
    );

    let mut blocked_cap = default_config();
    blocked_cap.capabilities.push("crypto-suite".to_owned());
    let err = init(blocked_cap).unwrap_err();
    assert_eq!(err.code(), SdkErrorCode::CapabilityUnavailable);
    assert_eq!(err.blockers(), &["D3", "D4"]);
}

#[test]
fn negotiate_version_enforces_major_and_critical_rules() {
    let handle = init(default_config()).unwrap();

    let ok = negotiate_version(&handle, 1, 7, &["policy-id"]).unwrap();
    assert_eq!(ok.status, VerifierStatus::Continue);
    assert_eq!(ok.reason, None);
    assert!(!ok.authorizes_claim());
    assert!(ok.to_version_decision().accepted);

    let lower = negotiate_version(&handle, 0, 9, &[]).unwrap();
    assert_eq!(lower.status, VerifierStatus::Unsupported);
    assert_eq!(lower.reason, Some(SdkErrorCode::UnsupportedVersion));

    let precedence = negotiate_version(&handle, 2, 0, &["future-ext"]).unwrap();
    assert_eq!(precedence.reason, Some(SdkErrorCode::UnsupportedVersion));

    let unknown_crit = negotiate_version(&handle, 1, 0, &["future-ext"]).unwrap();
    assert_eq!(unknown_crit.status, VerifierStatus::Unsupported);
    assert_eq!(
        unknown_crit.reason,
        Some(SdkErrorCode::UnsupportedCriticalField)
    );

    let claim = VersionClaim {
        major: 1,
        minor: 2,
        critical_fields: vec!["audience".to_owned()],
    };
    let decision = negotiate_version_claim(&handle, &claim).unwrap();
    assert!(decision.accepted);
    assert_eq!(decision.reason_code, None);

    assert_eq!(
        negotiate_version(&handle, -1, 0, &[]).unwrap_err().code(),
        SdkErrorCode::InvalidEncoding
    );
    assert_eq!(
        negotiate_version(&handle, 1, 0, &[""]).unwrap_err().code(),
        SdkErrorCode::InvalidEncoding
    );
}

#[test]
fn load_policy_enforces_strict_json_and_semantic_bounds() {
    let handle = init(default_config()).unwrap();
    let policy = load_policy(&handle, sample_policy_json()).unwrap();
    assert_eq!(policy.policy_id(), "market-trade-v1");
    assert_eq!(policy.threshold(), 90);
    assert_eq!(policy.minimum_count(), 20);
    assert_eq!(policy.max_snapshot_age(), 100);
    policy_release(policy);

    // Invalid UTF-8 bytes
    let bad_utf8 = PolicyDocument {
        encoding: PolicyEncoding::JsonUtf8,
        document: vec![0xff, 0xfe],
    };
    assert_eq!(
        load_policy_document(&handle, &bad_utf8).unwrap_err().code(),
        SdkErrorCode::InvalidEncoding
    );

    // UTF-8 BOM rejected
    let with_bom = format!("\u{FEFF}{}", sample_policy_json());
    assert_eq!(
        load_policy(&handle, &with_bom).unwrap_err().code(),
        SdkErrorCode::InvalidEncoding
    );

    // Duplicate JSON keys rejected
    let dup = r#"{"policy_id":"a","policy_id":"b","domain_id":"d","audience_id":"v","allowed_suites":[],"threshold":50,"minimum_count":1,"max_snapshot_age":0}"#;
    assert_eq!(
        load_policy(&handle, dup).unwrap_err().code(),
        SdkErrorCode::InvalidEncoding
    );

    // Float literal rejected where integer required
    let float_threshold = r#"{"policy_id":"a","domain_id":"d","audience_id":"v","allowed_suites":[],"threshold":50.0,"minimum_count":1,"max_snapshot_age":0}"#;
    assert_eq!(
        load_policy(&handle, float_threshold).unwrap_err().code(),
        SdkErrorCode::InvalidEncoding
    );

    // Unsafe integer rejected
    let unsafe_min = r#"{"policy_id":"a","domain_id":"d","audience_id":"v","allowed_suites":[],"threshold":50,"minimum_count":9007199254740992,"max_snapshot_age":0}"#;
    assert_eq!(
        load_policy(&handle, unsafe_min).unwrap_err().code(),
        SdkErrorCode::InvalidEncoding
    );

    // Semantic bounds
    let bad_threshold = r#"{"policy_id":"a","domain_id":"d","audience_id":"v","allowed_suites":[],"threshold":101,"minimum_count":1,"max_snapshot_age":0}"#;
    assert_eq!(
        load_policy(&handle, bad_threshold).unwrap_err().code(),
        SdkErrorCode::InvalidInput
    );

    let zero_min = r#"{"policy_id":"a","domain_id":"d","audience_id":"v","allowed_suites":[],"threshold":50,"minimum_count":0,"max_snapshot_age":0}"#;
    assert_eq!(
        load_policy(&handle, zero_min).unwrap_err().code(),
        SdkErrorCode::InvalidInput
    );

    let neg_age = r#"{"policy_id":"a","domain_id":"d","audience_id":"v","allowed_suites":[],"threshold":50,"minimum_count":1,"max_snapshot_age":-1}"#;
    assert_eq!(
        load_policy(&handle, neg_age).unwrap_err().code(),
        SdkErrorCode::InvalidInput
    );

    let wrong_major = r#"{"policy_id":"a","domain_id":"d","audience_id":"v","allowed_suites":[],"threshold":50,"minimum_count":1,"max_snapshot_age":0,"protocol_major":2}"#;
    assert_eq!(
        load_policy(&handle, wrong_major).unwrap_err().code(),
        SdkErrorCode::UnsupportedVersion
    );
}

#[test]
fn evaluate_policy_runs_mock_r0_and_never_authorizes_real_claim() {
    let handle = init(default_config()).unwrap();
    let policy = load_policy(&handle, sample_policy_json()).unwrap();

    let pass = evaluate_policy(&handle, &policy, &[90; 20]).unwrap();
    assert_eq!(pass.status, VerifierStatus::Valid);
    assert_eq!(pass.reason, None);
    assert!(pass.mock);
    assert!(!pass.authorizes_claim());
    assert_eq!(pass.policy_id.as_deref(), Some("market-trade-v1"));

    let mut short = vec![90_i64; 19];
    short.push(89);
    let fail = evaluate_policy(&handle, &policy, &short).unwrap();
    assert_eq!(fail.status, VerifierStatus::Invalid);
    assert_eq!(fail.reason, Some(SdkErrorCode::PolicyMismatch));
    assert!(fail.mock);

    let bad_rating = evaluate_policy(&handle, &policy, &[101; 20]).unwrap();
    assert_eq!(bad_rating.status, VerifierStatus::Invalid);
    assert_eq!(bad_rating.reason, Some(SdkErrorCode::InvalidEncoding));
}

#[test]
fn policy_binding_and_freshness_delegate_to_verifier() {
    let handle = init(default_config()).unwrap();
    let policy = load_policy(&handle, sample_policy_json()).unwrap();

    let binding = PresentedBindingInput {
        policy_id: "market-trade-v1".to_owned(),
        domain_id: "marketplace.trade".to_owned(),
        suite_id: "suite-b".to_owned(),
        audience_id: "verifier-1".to_owned(),
    };
    let ok = check_policy_binding(&handle, &policy, &binding).unwrap();
    assert_eq!(ok.status, VerifierStatus::Continue);
    assert_eq!(ok.reason, None);

    let bad_suite = PresentedBindingInput {
        suite_id: "suite-z".to_owned(),
        ..binding.clone()
    };
    let unsup = check_policy_binding(&handle, &policy, &bad_suite).unwrap();
    assert_eq!(unsup.status, VerifierStatus::Unsupported);
    assert_eq!(unsup.reason, Some(SdkErrorCode::UnsupportedSuite));

    let bad_aud = PresentedBindingInput {
        audience_id: "verifier-2".to_owned(),
        ..binding
    };
    let aud_err = check_policy_binding(&handle, &policy, &bad_aud).unwrap();
    assert_eq!(aud_err.status, VerifierStatus::Invalid);
    assert_eq!(aud_err.reason, Some(SdkErrorCode::AudienceMismatch));

    let pres = FreshnessPresentation {
        issued_at: 1000,
        expires_at: 2000,
        snapshot_time: 1450,
        challenge_id: "c-new".to_owned(),
    };
    let store = SliceReplayStore(&["c-old"]);
    let fresh = check_freshness(&handle, &policy, &pres, 1500, &store).unwrap();
    assert_eq!(fresh.status, VerifierStatus::Continue);

    let expired = check_freshness(&handle, &policy, &pres, 2000, &store).unwrap();
    assert_eq!(expired.status, VerifierStatus::Stale);
    assert_eq!(expired.reason, Some(SdkErrorCode::ExpiredPresentation));

    let replay_pres = FreshnessPresentation {
        challenge_id: "c-old".to_owned(),
        ..pres
    };
    let replayed = check_freshness(&handle, &policy, &replay_pres, 1500, &store).unwrap();
    assert_eq!(replayed.status, VerifierStatus::Invalid);
    assert_eq!(replayed.reason, Some(SdkErrorCode::ReplayedChallenge));
}

#[test]
fn lifecycle_operations_distinguish_double_consume_and_cover_four_machines() {
    let handle = init(default_config()).unwrap();

    let step1 = lifecycle_apply_event(
        &handle,
        &LifecycleEventInput {
            machine: LifecycleMachine::Authorization,
            current_state: "created".to_owned(),
            event: "issued".to_owned(),
        },
    )
    .unwrap();
    assert_eq!(step1.next_state, "issued");
    assert!(!step1.idempotent_replay);

    let step2 = lifecycle_apply_event(
        &handle,
        &LifecycleEventInput {
            machine: LifecycleMachine::Authorization,
            current_state: "issued".to_owned(),
            event: "consumed".to_owned(),
        },
    )
    .unwrap();
    assert_eq!(step2.next_state, "consumed");

    let double = lifecycle_apply_event(
        &handle,
        &LifecycleEventInput {
            machine: LifecycleMachine::Authorization,
            current_state: "consumed".to_owned(),
            event: "consumed".to_owned(),
        },
    )
    .unwrap_err();
    assert_eq!(double.code(), SdkErrorCode::AuthorizationAlreadyConsumed);
    assert_eq!(double.category(), ErrorCategory::Conflict);

    let replay_dup = lifecycle_replay(
        &handle,
        LifecycleMachine::Authorization,
        &["issued", "consumed", "consumed"],
    )
    .unwrap();
    assert_eq!(replay_dup.status, VerifierStatus::Invalid);
    assert_eq!(
        replay_dup.reason,
        Some(SdkErrorCode::DuplicateAuthorization)
    );

    let snap = lifecycle_apply_event(
        &handle,
        &LifecycleEventInput {
            machine: LifecycleMachine::Snapshot,
            current_state: "collecting".to_owned(),
            event: "committed".to_owned(),
        },
    )
    .unwrap();
    assert_eq!(snap.next_state, "committed");

    let pres = lifecycle_apply_event(
        &handle,
        &LifecycleEventInput {
            machine: LifecycleMachine::Presentation,
            current_state: "requested".to_owned(),
            event: "generated".to_owned(),
        },
    )
    .unwrap();
    assert_eq!(pres.next_state, "generated");
}

#[test]
fn blocked_crypto_operations_always_fail_closed_with_d3_d4() {
    let handle = init(default_config()).unwrap();
    let policy = load_policy(&handle, sample_policy_json()).unwrap();

    let opaque = OpaqueBytes::from_bytes(b"secret-witness-bytes".to_vec());
    let dbg = format!("{opaque:?}");
    assert!(!dbg.contains("secret-witness-bytes"));

    let p_in = PresentationInput {
        presentation: opaque.clone(),
        challenge: b"nonce".to_vec(),
        audience: "verifier-1".to_owned(),
        snapshot: SnapshotRef {
            snapshot_id: "snap-1".to_owned(),
            epoch: 1,
            policy_version: "v1".to_owned(),
        },
        now_unix_seconds: 1_700_000_000,
    };
    let vp_err = verify_presentation(&handle, &policy, &p_in).unwrap_err();
    assert_eq!(vp_err.code(), SdkErrorCode::CapabilityUnavailable);
    assert_eq!(vp_err.category(), ErrorCategory::CapabilityUnavailable);
    assert_eq!(vp_err.blockers(), &["D3", "D4"]);
    assert!(!vp_err.to_string().contains("secret-witness-bytes"));

    let c_in = CredentialInput {
        credential_bytes: opaque,
    };
    let vc_err = validate_credential(&handle, &c_in).unwrap_err();
    assert_eq!(vc_err.code(), SdkErrorCode::CapabilityUnavailable);
    assert_eq!(vc_err.blockers(), &["D3", "D4"]);
}

fn collect_fixture_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "schema") {
                continue;
            }
            collect_fixture_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "json") {
            out.push(path);
        }
    }
}

#[test]
fn conformance_run_matches_all_107_checked_in_fixtures() {
    let handle = init(default_config()).unwrap();
    let root = repo_root().join("tests/fixtures");
    let mut files = Vec::new();
    collect_fixture_files(&root, &mut files);
    files.sort();
    assert_eq!(files.len(), 107, "expected 107 fixtures in tests/fixtures");

    for path in &files {
        let bytes = std::fs::read(path).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        let raw: serde_json::Value = serde_json::from_str(text).unwrap();
        let profile = raw["profile"].as_str().unwrap();
        let expected_id = raw["fixture_id"].as_str().unwrap();
        let expected_status = raw["expected"]["status"].as_str().unwrap();
        let expected_reason = raw["expected"]["reason"].as_str();
        let expected_final = raw["expected"]["final_state"].as_str();

        let got = conformance_run_bytes(&handle, profile, &bytes)
            .unwrap_or_else(|e| panic!("fixture {} failed: {e}", path.display()));
        assert_eq!(got.fixture_id, expected_id, "{}", path.display());
        assert_eq!(got.status.as_str(), expected_status, "{}", path.display());
        assert_eq!(
            got.reason.map(SdkErrorCode::as_str),
            expected_reason,
            "{}",
            path.display()
        );
        assert_eq!(
            got.final_state.as_deref(),
            expected_final,
            "{}",
            path.display()
        );
    }

    // Negative conformance_run checks
    assert_eq!(
        conformance_run_bytes(&handle, "R0-arithmetic", &[0xff, 0xfe])
            .unwrap_err()
            .code(),
        SdkErrorCode::InvalidEncoding
    );
    assert_eq!(
        conformance_run(&handle, "UNKNOWN-profile", r#"{"fixture_id":"x"}"#)
            .unwrap_err()
            .code(),
        SdkErrorCode::CapabilityUnavailable
    );
}
