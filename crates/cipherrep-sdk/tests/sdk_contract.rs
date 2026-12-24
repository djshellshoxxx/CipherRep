//! Integration and contract conformance tests for `cipherrep-sdk`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::path::{Path, PathBuf};

use cipherrep_sdk::{
    ClientConfig, CredentialInput, DiversityContribution, DiversityPolicy, ErrorCategory,
    ExpiryPolicy, FreshnessPresentation, KNOWN_PROFILES, LifecycleEventInput, LifecycleMachine,
    MAX_SAFE_INT, OpaqueBytes, PipelineInput, PipelineLifecycleTrace, PolicyDocument,
    PolicyEncoding, PresentationInput, PresentedBindingInput, Provenance, RecordClass,
    ReplayLookup, ReplayStore, ResourceLimits, RetentionAction, RetentionInput, RetentionState,
    SdkErrorCode, SliceReplayStore, SnapshotRef, VecReplayStore, VerifierStatus, VersionClaim,
    check_freshness, check_policy_binding, conformance_run, conformance_run_bytes,
    evaluate_diversity, evaluate_pipeline, evaluate_pipeline_with_provenance, evaluate_policy,
    evaluate_retention, handle_release, init, lifecycle_apply_event, lifecycle_replay, load_policy,
    load_policy_document, negotiate_version, negotiate_version_claim, policy_release,
    validate_credential, verify_presentation,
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

    let snap_err = lifecycle_apply_event(
        &handle,
        &LifecycleEventInput {
            machine: LifecycleMachine::Snapshot,
            current_state: "collecting".to_owned(),
            event: "committed".to_owned(),
        },
    )
    .unwrap_err();
    assert_eq!(snap_err.code(), SdkErrorCode::CapabilityUnavailable);
    assert_eq!(snap_err.blockers(), &["B15"]);

    let pres_err = lifecycle_apply_event(
        &handle,
        &LifecycleEventInput {
            machine: LifecycleMachine::Presentation,
            current_state: "requested".to_owned(),
            event: "generated".to_owned(),
        },
    )
    .unwrap_err();
    assert_eq!(pres_err.code(), SdkErrorCode::CapabilityUnavailable);
    assert_eq!(pres_err.blockers(), &["B15"]);

    let snap_replay_err =
        lifecycle_replay(&handle, LifecycleMachine::Snapshot, &["committed"]).unwrap_err();
    assert_eq!(snap_replay_err.code(), SdkErrorCode::CapabilityUnavailable);
    assert_eq!(snap_replay_err.blockers(), &["B15"]);
}

#[test]
fn debug_formatting_redacts_raw_bytes_on_policy_document_and_presentation_input() {
    let secret_policy = b"super-secret-policy-payload-999".to_vec();
    let doc = PolicyDocument {
        encoding: PolicyEncoding::JsonUtf8,
        document: secret_policy.clone(),
    };
    let doc_dbg = format!("{doc:?}");
    assert!(doc_dbg.contains("[REDACTED; 31 bytes]"), "{doc_dbg}");
    assert!(
        !doc_dbg.contains("super-secret-policy-payload"),
        "{doc_dbg}"
    );
    assert!(!doc_dbg.contains("115, 117, 112"), "{doc_dbg}");

    let secret_challenge = b"secret-challenge-nonce-xyz".to_vec();
    let p_in = PresentationInput {
        presentation: OpaqueBytes::from_bytes(b"secret-witness-bytes".to_vec()),
        challenge: secret_challenge,
        audience: "verifier-1".to_owned(),
        snapshot: SnapshotRef {
            snapshot_id: "snap-1".to_owned(),
            epoch: 1,
            policy_version: "v1".to_owned(),
        },
        now_unix_seconds: 1_700_000_000,
    };
    let p_dbg = format!("{p_in:?}");
    assert!(p_dbg.contains("[REDACTED; 26 bytes]"), "{p_dbg}");
    assert!(!p_dbg.contains("secret-challenge-nonce"), "{p_dbg}");
    assert!(!p_dbg.contains("secret-witness-bytes"), "{p_dbg}");
    assert!(!p_dbg.contains("115, 101, 99"), "{p_dbg}");
}

#[test]
fn check_freshness_enforces_seen_challenges_max_list_length() {
    let mut cfg = default_config();
    cfg.limits = ResourceLimits::new(1024 * 1024, 2);
    let handle = init(cfg).unwrap();
    let policy = load_policy(&handle, sample_policy_json()).unwrap();
    let pres = FreshnessPresentation {
        issued_at: 1000,
        expires_at: 2000,
        snapshot_time: 1450,
        challenge_id: "c-new".to_owned(),
    };
    let store_over = SliceReplayStore(&["c-1", "c-2", "c-3"]);
    assert_eq!(
        check_freshness(&handle, &policy, &pres, 1500, &store_over)
            .unwrap_err()
            .code(),
        SdkErrorCode::InvalidInput
    );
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
fn conformance_run_matches_all_checked_in_fixtures() {
    assert_eq!(KNOWN_PROFILES.len(), 8);
    let handle = init(default_config()).unwrap();
    let root = repo_root().join("tests/fixtures");
    let mut files = Vec::new();
    collect_fixture_files(&root, &mut files);
    files.sort();
    assert_eq!(files.len(), 177, "expected 177 fixtures in tests/fixtures");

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
    // Missing fixture_id rejected
    assert_eq!(
        conformance_run(
            &handle,
            "R0-arithmetic",
            r#"{"profile":"R0-arithmetic","input":{"ratings":[90],"threshold":90,"minimum_count":1}}"#,
        )
        .unwrap_err()
        .code(),
        SdkErrorCode::InvalidInput
    );
    // Mismatched kind rejected
    assert_eq!(
        conformance_run(
            &handle,
            "R0-arithmetic",
            r#"{"fixture_id":"bad-kind","profile":"R0-arithmetic","kind":"lifecycle-mock","input":{"ratings":[90],"threshold":90,"minimum_count":1}}"#,
        )
        .unwrap_err()
        .code(),
        SdkErrorCode::InvalidInput
    );
    // P06 missing message.critical fails closed as INVALID_ENCODING
    let p06_no_crit = conformance_run(
        &handle,
        "P06-version-gate",
        r#"{"fixture_id":"p06-no-crit","profile":"P06-version-gate","input":{"local":{"major":1},"message":{"major":1,"minor":0}}}"#,
    )
    .unwrap();
    assert_eq!(p06_no_crit.status, VerifierStatus::Invalid);
    assert_eq!(p06_no_crit.reason, Some(SdkErrorCode::InvalidEncoding));

    // max_list_length enforced on conformance fixture lists
    let mut small_cfg = default_config();
    small_cfg.limits = ResourceLimits::new(1024 * 1024, 2);
    let small_handle = init(small_cfg).unwrap();
    assert_eq!(
        conformance_run(
            &small_handle,
            "R0-arithmetic",
            r#"{"fixture_id":"over-list","profile":"R0-arithmetic","input":{"ratings":[90,90,90],"threshold":90,"minimum_count":1}}"#,
        )
        .unwrap_err()
        .code(),
        SdkErrorCode::InvalidInput
    );
}

#[test]
fn evaluate_pipeline_enforces_precedence_and_never_emits_valid() {
    let handle = init(default_config()).unwrap();
    let policy = load_policy(&handle, sample_policy_json()).unwrap();
    let store = SliceReplayStore(&["c-old"]);

    let base_input = PipelineInput {
        version: VersionClaim {
            major: 1,
            minor: 0,
            critical_fields: vec!["policy-id".to_owned()],
        },
        presented_binding: PresentedBindingInput {
            policy_id: "market-trade-v1".to_owned(),
            domain_id: "marketplace.trade".to_owned(),
            suite_id: "suite-a".to_owned(),
            audience_id: "verifier-1".to_owned(),
        },
        presentation: FreshnessPresentation {
            issued_at: 1000,
            expires_at: 2000,
            snapshot_time: 1450,
            challenge_id: "c-new".to_owned(),
        },
        now: 1500,
        lifecycle_traces: vec![
            PipelineLifecycleTrace {
                machine: LifecycleMachine::Authorization,
                events: vec!["issued".to_owned(), "consumed".to_owned()],
            },
            PipelineLifecycleTrace {
                machine: LifecycleMachine::Contribution,
                events: vec!["validated".to_owned(), "included".to_owned()],
            },
        ],
        ratings: vec![90; 20],
    };

    // Method on ClientHandle and free function agree; all-pass yields CONTINUE, never VALID
    let ok = handle
        .evaluate_pipeline(&policy, &base_input, &store)
        .unwrap();
    assert_eq!(ok.status, VerifierStatus::Continue);
    assert_eq!(ok.reason, None);
    assert!(ok.mock);
    assert!(!ok.authorizes_claim());
    assert_eq!(
        ok.checks_passed,
        vec![
            "version_gate",
            "policy_binding",
            "freshness",
            "lifecycle",
            "mock_r0_arithmetic",
        ]
    );
    assert_eq!(
        evaluate_pipeline(&handle, &policy, &base_input, &store).unwrap(),
        ok
    );

    // Encoding check in arithmetic precedes version gate failure
    let mut bad_enc = base_input.clone();
    bad_enc.version.major = 9;
    bad_enc.ratings[0] = 101;
    let enc_res = handle.evaluate_pipeline(&policy, &bad_enc, &store).unwrap();
    assert_eq!(enc_res.status, VerifierStatus::Invalid);
    assert_eq!(enc_res.reason, Some(SdkErrorCode::InvalidEncoding));

    // Version gate precedes policy/freshness/lifecycle/arithmetic
    let mut bad_ver = base_input.clone();
    bad_ver.version.major = 2;
    bad_ver.presented_binding.audience_id = "wrong-aud".to_owned();
    bad_ver.now = 2500;
    let ver_res = handle.evaluate_pipeline(&policy, &bad_ver, &store).unwrap();
    assert_eq!(ver_res.status, VerifierStatus::Unsupported);
    assert_eq!(ver_res.reason, Some(SdkErrorCode::UnsupportedVersion));

    // Lifecycle duplicate authorization precedes arithmetic failure
    let mut dup_auth = base_input.clone();
    dup_auth.lifecycle_traces[0]
        .events
        .push("consumed".to_owned());
    dup_auth.ratings = vec![10; 20];
    let lc_res = handle
        .evaluate_pipeline(&policy, &dup_auth, &store)
        .unwrap();
    assert_eq!(lc_res.status, VerifierStatus::Invalid);
    assert_eq!(lc_res.reason, Some(SdkErrorCode::DuplicateAuthorization));

    // Arithmetic failure surfaces when all earlier gates pass
    let mut low_arith = base_input;
    low_arith.ratings[19] = 89;
    let arith_res = handle
        .evaluate_pipeline(&policy, &low_arith, &store)
        .unwrap();
    assert_eq!(arith_res.status, VerifierStatus::Invalid);
    assert_eq!(arith_res.reason, Some(SdkErrorCode::PolicyMismatch));
}

#[test]
fn evaluate_retention_enforces_cr_com_001_evidence_separation_and_boundaries() {
    let handle = init(default_config()).unwrap();

    // Conversational message: AfterSend half-open boundary + purge
    let before = handle
        .evaluate_retention(&RetentionInput {
            record_class: RecordClass::ConversationalMessage,
            policy: ExpiryPolicy::AfterSend { ttl: 60 },
            sent_at: 1000,
            read_at: None,
            now: 1059,
            requested_action: RetentionAction::Evaluate,
        })
        .unwrap();
    assert_eq!(before.status, VerifierStatus::Continue);
    assert_eq!(before.reason, None);
    assert_eq!(before.state, Some(RetentionState::Retained));
    assert!(before.mock);

    let purge_early = handle
        .evaluate_retention(&RetentionInput {
            record_class: RecordClass::ConversationalMessage,
            policy: ExpiryPolicy::AfterSend { ttl: 60 },
            sent_at: 1000,
            read_at: None,
            now: 1059,
            requested_action: RetentionAction::Purge,
        })
        .unwrap();
    assert_eq!(purge_early.status, VerifierStatus::Invalid);
    assert_eq!(purge_early.reason, Some(SdkErrorCode::InvalidTransition));
    assert_eq!(purge_early.state, None);

    let purge_at = evaluate_retention(
        &handle,
        &RetentionInput {
            record_class: RecordClass::ConversationalMessage,
            policy: ExpiryPolicy::AfterSend { ttl: 60 },
            sent_at: 1000,
            read_at: None,
            now: 1060,
            requested_action: RetentionAction::Purge,
        },
    )
    .unwrap();
    assert_eq!(purge_at.status, VerifierStatus::Continue);
    assert_eq!(purge_at.state, Some(RetentionState::Purged));

    // Safe-integer boundary no-wrap
    let safe_boundary = handle
        .evaluate_retention(&RetentionInput {
            record_class: RecordClass::ConversationalMessage,
            policy: ExpiryPolicy::AfterSend { ttl: 100 },
            sent_at: MAX_SAFE_INT,
            read_at: None,
            now: MAX_SAFE_INT,
            requested_action: RetentionAction::Evaluate,
        })
        .unwrap();
    assert_eq!(safe_boundary.status, VerifierStatus::Continue);
    assert_eq!(safe_boundary.state, Some(RetentionState::Retained));

    // Unsafe integer fails closed with INVALID_ENCODING
    let unsafe_ts = handle
        .evaluate_retention(&RetentionInput {
            record_class: RecordClass::ConversationalMessage,
            policy: ExpiryPolicy::NoExpiry,
            sent_at: MAX_SAFE_INT + 1,
            read_at: None,
            now: MAX_SAFE_INT + 1,
            requested_action: RetentionAction::Evaluate,
        })
        .unwrap();
    assert_eq!(unsafe_ts.status, VerifierStatus::Invalid);
    assert_eq!(unsafe_ts.reason, Some(SdkErrorCode::InvalidEncoding));

    // CR-COM-001 evidence separation: ReputationEvidence rejects expiry policy and purge
    let ev_ok = handle
        .evaluate_retention(&RetentionInput {
            record_class: RecordClass::ReputationEvidence,
            policy: ExpiryPolicy::NoExpiry,
            sent_at: 1000,
            read_at: None,
            now: 5000,
            requested_action: RetentionAction::Evaluate,
        })
        .unwrap();
    assert_eq!(ev_ok.status, VerifierStatus::Continue);
    assert_eq!(ev_ok.state, Some(RetentionState::Retained));

    let ev_expiry = handle
        .evaluate_retention(&RetentionInput {
            record_class: RecordClass::ReputationEvidence,
            policy: ExpiryPolicy::AfterRead { ttl: 30 },
            sent_at: 1000,
            read_at: Some(1010),
            now: 5000,
            requested_action: RetentionAction::Evaluate,
        })
        .unwrap();
    assert_eq!(ev_expiry.status, VerifierStatus::Invalid);
    assert_eq!(ev_expiry.reason, Some(SdkErrorCode::PolicyMismatch));
    assert_eq!(ev_expiry.state, None);

    let ev_purge = handle
        .evaluate_retention(&RetentionInput {
            record_class: RecordClass::ReputationEvidence,
            policy: ExpiryPolicy::NoExpiry,
            sent_at: 1000,
            read_at: None,
            now: 5000,
            requested_action: RetentionAction::Purge,
        })
        .unwrap();
    assert_eq!(ev_purge.status, VerifierStatus::Invalid);
    assert_eq!(ev_purge.reason, Some(SdkErrorCode::PolicyMismatch));
    assert_eq!(ev_purge.state, None);
}

#[test]
fn evaluate_diversity_enforces_native_provenance_thresholds_and_limits() {
    let handle = init(default_config()).unwrap();

    let native = |cp: &str, rating: i64| DiversityContribution {
        counterparty_id: cp.to_owned(),
        rating,
        provenance: Provenance::Native,
    };

    let policy = DiversityPolicy {
        min_unique_counterparties: 2,
        repeat_k: 2,
        min_repeat_counterparties: 2,
        per_counterparty_cap: 3,
        min_saturated_depth: 5,
        min_total_ratings: 5,
    };

    // 1. Pass -> CONTINUE (NEVER VALID), exact metrics, method == free function
    let pass_contribs = vec![
        native("cp-a", 95),
        native("cp-a", 90),
        native("cp-a", 85),
        native("cp-b", 80),
        native("cp-b", 75),
    ];
    let pass = handle.evaluate_diversity(&pass_contribs, &policy).unwrap();
    assert_eq!(pass.status, VerifierStatus::Continue);
    assert_ne!(pass.status, VerifierStatus::Valid);
    assert_eq!(pass.reason, None);
    assert_eq!(pass.unique_counterparties, 2);
    assert_eq!(pass.repeat_counterparties, 2);
    assert_eq!(pass.saturated_depth, 5);
    assert_eq!(pass.total_ratings, 5);
    assert!(pass.mock);
    assert!(!pass.authorizes_claim());
    assert_eq!(
        evaluate_diversity(&handle, &pass_contribs, &policy).unwrap(),
        pass
    );

    // 2. Non-native provenance -> INVALID / INVALID_ELIGIBILITY with zeroed metrics
    for prov in [
        Provenance::Imported,
        Provenance::Legacy,
        Provenance::External,
        Provenance::Wrapped,
    ] {
        let mut mixed = pass_contribs.clone();
        mixed.push(DiversityContribution {
            counterparty_id: "cp-c".to_owned(),
            rating: 90,
            provenance: prov,
        });
        let res = handle.evaluate_diversity(&mixed, &policy).unwrap();
        assert_eq!(res.status, VerifierStatus::Invalid);
        assert_eq!(res.reason, Some(SdkErrorCode::InvalidEligibility));
        assert_eq!(res.unique_counterparties, 0);
        assert_eq!(res.repeat_counterparties, 0);
        assert_eq!(res.saturated_depth, 0);
        assert_eq!(res.total_ratings, 0);
    }

    // 3. Concentrated (1 counterparty x 20 ratings) -> INVALID / POLICY_MISMATCH
    let concentrated: Vec<_> = (0..20).map(|_| native("cp-only", 95)).collect();
    let conc_res = handle.evaluate_diversity(&concentrated, &policy).unwrap();
    assert_eq!(conc_res.status, VerifierStatus::Invalid);
    assert_eq!(conc_res.reason, Some(SdkErrorCode::PolicyMismatch));
    assert_eq!(conc_res.unique_counterparties, 1);
    assert_eq!(conc_res.repeat_counterparties, 1);
    assert_eq!(conc_res.saturated_depth, 3);
    assert_eq!(conc_res.total_ratings, 20);

    // 4. Unsafe integer policy bound -> INVALID / INVALID_ENCODING
    let unsafe_pol = DiversityPolicy {
        min_total_ratings: MAX_SAFE_INT + 1,
        ..policy
    };
    let unsafe_res = handle
        .evaluate_diversity(&pass_contribs, &unsafe_pol)
        .unwrap();
    assert_eq!(unsafe_res.status, VerifierStatus::Invalid);
    assert_eq!(unsafe_res.reason, Some(SdkErrorCode::InvalidEncoding));
    assert_eq!(unsafe_res.total_ratings, 0);

    // 5. ResourceLimits: max_list_length and max_input_bytes enforced fail-closed
    let mut small_cfg = default_config();
    // init charges its own labels against the same limit, so keep them out of 16 bytes.
    small_cfg.known_critical_fields = Vec::new();
    small_cfg.capabilities = Vec::new();
    small_cfg.limits = ResourceLimits::new(16, 2);
    let small_handle = init(small_cfg).unwrap();

    // Exceeding max_list_length (3 > 2)
    let three = vec![native("a", 90), native("b", 90), native("c", 90)];
    assert_eq!(
        small_handle
            .evaluate_diversity(&three, &policy)
            .unwrap_err()
            .code(),
        SdkErrorCode::InvalidInput
    );

    // Single counterparty_id exceeding max_input_bytes (17 > 16)
    let long_single = vec![native("12345678901234567", 90)];
    assert_eq!(
        small_handle
            .evaluate_diversity(&long_single, &policy)
            .unwrap_err()
            .code(),
        SdkErrorCode::InvalidInput
    );

    // Provenance labels count too: 2 + 2 id bytes plus 2 * "native" is exactly 16.
    let at_limit = vec![native("ab", 90), native("cd", 90)];
    assert!(small_handle.evaluate_diversity(&at_limit, &policy).is_ok());
    let over_by_one = vec![native("abc", 90), native("cd", 90)];
    assert_eq!(
        small_handle
            .evaluate_diversity(&over_by_one, &policy)
            .unwrap_err()
            .code(),
        SdkErrorCode::InvalidInput
    );

    // Cumulative counterparty_ids exceeding max_input_bytes (10 + 10 = 20 > 16)
    let long_cum = vec![native("1234567890", 90), native("abcdefghij", 90)];
    assert_eq!(
        small_handle
            .evaluate_diversity(&long_cum, &policy)
            .unwrap_err()
            .code(),
        SdkErrorCode::InvalidInput
    );

    // Conformance run enforces max_list_length on P11 contributions array
    let mut list_cfg = default_config();
    list_cfg.limits = ResourceLimits::new(4096, 2);
    let list_handle = init(list_cfg).unwrap();
    assert_eq!(
        conformance_run(
            &list_handle,
            "P11-diversity-confidence",
            r#"{"fixture_id":"div-over-list","profile":"P11-diversity-confidence","kind":"diversity-mock","input":{"policy":{"min_unique_counterparties":1,"repeat_k":2,"min_repeat_counterparties":0,"per_counterparty_cap":2,"min_saturated_depth":1,"min_total_ratings":1},"contributions":[{"counterparty_id":"a","rating":90,"provenance":"native"},{"counterparty_id":"b","rating":90,"provenance":"native"},{"counterparty_id":"c","rating":90,"provenance":"native"}]}}"#,
        )
        .unwrap_err()
        .code(),
        SdkErrorCode::InvalidInput
    );
}

#[test]
fn diversity_contribution_debug_redacts_counterparty_id_w4_aud_015() {
    let contrib = DiversityContribution {
        counterparty_id: "secret-counterparty-id-42".to_owned(),
        rating: 88,
        provenance: Provenance::Native,
    };
    let dbg = format!("{contrib:?}");
    assert!(
        dbg.contains("[REDACTED; 25 bytes]"),
        "expected redacted byte-length marker, got: {dbg}"
    );
    assert!(
        !dbg.contains("secret-counterparty-id-42"),
        "counterparty_id leaked in Debug output: {dbg}"
    );
}

#[test]
fn evaluate_pipeline_rejects_empty_seen_challenges_and_validates_ratings_before_b15_w4_aud_015() {
    let handle = init(default_config()).unwrap();
    let policy = load_policy(&handle, sample_policy_json()).unwrap();

    let base_input = PipelineInput {
        version: VersionClaim {
            major: 1,
            minor: 0,
            critical_fields: vec!["policy-id".to_owned()],
        },
        presented_binding: PresentedBindingInput {
            policy_id: "market-trade-v1".to_owned(),
            domain_id: "marketplace.trade".to_owned(),
            suite_id: "suite-a".to_owned(),
            audience_id: "verifier-1".to_owned(),
        },
        presentation: FreshnessPresentation {
            issued_at: 1000,
            expires_at: 2000,
            snapshot_time: 1450,
            challenge_id: "c-new".to_owned(),
        },
        now: 1500,
        lifecycle_traces: vec![],
        ratings: vec![90; 20],
    };

    // Empty entry in SliceReplayStore / VecReplayStore fails closed with INVALID / INVALID_ENCODING.
    let empty_slice = SliceReplayStore(&[""]);
    let res_empty = evaluate_pipeline(&handle, &policy, &base_input, &empty_slice).unwrap();
    assert_eq!(res_empty.status, VerifierStatus::Invalid);
    assert_eq!(res_empty.reason, Some(SdkErrorCode::InvalidEncoding));

    let mixed_slice = SliceReplayStore(&["c-old", ""]);
    let res_mixed = evaluate_pipeline(&handle, &policy, &base_input, &mixed_slice).unwrap();
    assert_eq!(res_mixed.status, VerifierStatus::Invalid);
    assert_eq!(res_mixed.reason, Some(SdkErrorCode::InvalidEncoding));

    let empty_vec = VecReplayStore(vec![String::new()]);
    let res_vec = evaluate_pipeline(&handle, &policy, &base_input, &empty_vec).unwrap();
    assert_eq!(res_vec.status, VerifierStatus::Invalid);
    assert_eq!(res_vec.reason, Some(SdkErrorCode::InvalidEncoding));

    // Invalid ratings encoding must be reported BEFORE B15 CapabilityUnavailable.
    let store = SliceReplayStore(&["c-old"]);
    let bad_rating_with_b15 = PipelineInput {
        lifecycle_traces: vec![PipelineLifecycleTrace {
            machine: LifecycleMachine::Snapshot,
            events: vec!["committed".to_owned()],
        }],
        ratings: vec![101],
        ..base_input.clone()
    };
    let res_prec = evaluate_pipeline(&handle, &policy, &bad_rating_with_b15, &store).unwrap();
    assert_eq!(res_prec.status, VerifierStatus::Invalid);
    assert_eq!(res_prec.reason, Some(SdkErrorCode::InvalidEncoding));

    // Valid ratings + B15 trace still fails closed with CapabilityUnavailable (B15).
    let valid_rating_with_b15 = PipelineInput {
        lifecycle_traces: vec![PipelineLifecycleTrace {
            machine: LifecycleMachine::Snapshot,
            events: vec!["committed".to_owned()],
        }],
        ..base_input
    };
    let err_b15 = evaluate_pipeline(&handle, &policy, &valid_rating_with_b15, &store).unwrap_err();
    assert_eq!(err_b15.code(), SdkErrorCode::CapabilityUnavailable);
    assert_eq!(err_b15.blockers(), &["B15"]);
}

#[test]
fn load_policy_rejects_unrecognized_members() {
    let handle = init(default_config()).unwrap();
    let with = |extra: &str| {
        let base = sample_policy_json().trim_end().trim_end_matches('}');
        format!("{base}, {extra}}}")
    };
    for extra in [
        r#""accepted_issuers": ["issuer-1"]"#,
        r#""revocation_policy": "required""#,
        r#""critical": ["future-ext"]"#,
        r#""treshold": 100"#,
    ] {
        let err = load_policy(&handle, &with(extra)).unwrap_err();
        assert_eq!(err.code(), SdkErrorCode::InvalidInput, "{extra}");
    }

    // All eight members, and the seven required ones without protocol_major.
    assert!(load_policy(&handle, sample_policy_json()).is_ok());
    let seven = sample_policy_json().replace(",\n        \"protocol_major\": 1", "");
    assert!(!seven.contains("protocol_major"));
    assert!(load_policy(&handle, &seven).is_ok());

    // Duplicate keys still fail strict parsing; the member check precedes protocol_major.
    let dup = with(r#""treshold": 1, "treshold": 2"#);
    assert_eq!(
        load_policy(&handle, &dup).unwrap_err().code(),
        SdkErrorCode::InvalidEncoding
    );
    let wrong_major =
        with(r#""critical": []"#).replace(r#""protocol_major": 1"#, r#""protocol_major": 2"#);
    assert_eq!(
        load_policy(&handle, &wrong_major).unwrap_err().code(),
        SdkErrorCode::InvalidInput
    );
}

fn handle_with_limits(max_input_bytes: i64, max_list_length: i64) -> cipherrep_sdk::ClientHandle {
    let mut cfg = default_config();
    cfg.known_critical_fields = Vec::new();
    cfg.capabilities = Vec::new();
    cfg.limits = ResourceLimits::new(max_input_bytes, max_list_length);
    init(cfg).unwrap()
}

/// `run(limit)` must succeed at `cost` bytes and fail with `INVALID_INPUT` one byte below.
fn assert_byte_boundary(
    name: &str,
    cost: i64,
    run: impl Fn(&cipherrep_sdk::ClientHandle) -> Result<(), cipherrep_sdk::SdkError>,
) {
    let at = run(&handle_with_limits(cost, 100));
    assert!(at.is_ok(), "{name} at the limit: {at:?}");
    let over = run(&handle_with_limits(cost - 1, 100)).unwrap_err();
    assert_eq!(
        over.code(),
        SdkErrorCode::InvalidInput,
        "{name} over the limit"
    );
}

#[test]
fn max_input_bytes_bounds_every_operation_with_caller_strings() {
    let loader = init(default_config()).unwrap();
    let policy = load_policy(&loader, sample_policy_json()).unwrap();
    let binding = PresentedBindingInput {
        policy_id: "market-trade-v1".to_owned(),   // 15
        domain_id: "marketplace.trade".to_owned(), // 17
        suite_id: "suite-a".to_owned(),            // 7
        audience_id: "verifier-1".to_owned(),      // 10
    };
    let presentation = FreshnessPresentation {
        issued_at: 1000,
        expires_at: 2000,
        snapshot_time: 1450,
        challenge_id: "c-new".to_owned(), // 5
    };
    // An empty seen entry costs one byte.
    let seen = SliceReplayStore(&["c-old", "c-1"]); // 8

    // Empty labels cost one byte each, so many short labels add up.
    assert_byte_boundary("negotiate_version", 6, |h| {
        negotiate_version(h, 1, 0, &["a", "b", "cd", "ef"]).map(drop)
    });
    assert_byte_boundary("check_policy_binding", 49, |h| {
        check_policy_binding(h, &policy, &binding).map(drop)
    });
    assert_byte_boundary("check_freshness", 13, |h| {
        check_freshness(h, &policy, &presentation, 1500, &seen).map(drop)
    });
    assert_byte_boundary("lifecycle_apply_event", 26, |h| {
        lifecycle_apply_event(
            h,
            &LifecycleEventInput {
                machine: LifecycleMachine::Authorization, // 13
                current_state: "created".to_owned(),      // 7
                event: "issued".to_owned(),               // 6
            },
        )
        .map(drop)
    });
    assert_byte_boundary("lifecycle_replay", 27, |h| {
        lifecycle_replay(h, LifecycleMachine::Authorization, &["issued", "consumed"]).map(drop)
    });
    assert_byte_boundary("evaluate_retention", 27, |h| {
        evaluate_retention(
            h,
            &RetentionInput {
                record_class: RecordClass::ConversationalMessage, // 22
                policy: ExpiryPolicy::NoExpiry,
                sent_at: 0,
                read_at: None,
                now: 1,
                requested_action: RetentionAction::Purge, // 5
            },
        )
        .map(drop)
    });

    let input = PipelineInput {
        version: VersionClaim {
            major: 1,
            minor: 0,
            critical_fields: vec!["x".to_owned()], // 1
        },
        presented_binding: binding.clone(), // 49
        presentation: presentation.clone(), // 5
        now: 1500,
        lifecycle_traces: vec![PipelineLifecycleTrace {
            machine: LifecycleMachine::Authorization, // 13
            events: vec!["issued".to_owned()],        // 6
        }],
        ratings: vec![90; 20],
    };
    assert_byte_boundary("evaluate_pipeline", 82, |h| {
        evaluate_pipeline(h, &policy, &input, &seen).map(drop)
    });
}

#[test]
fn init_charges_critical_fields_and_capabilities_against_max_input_bytes() {
    let mut cfg = default_config(); // "policy-id" 9, "audience" 8, "clock" 5, "storage" 7
    cfg.limits = ResourceLimits::new(29, 10);
    assert!(init(cfg.clone()).is_ok());
    cfg.limits = ResourceLimits::new(28, 10);
    assert_eq!(init(cfg).unwrap_err().code(), SdkErrorCode::InvalidInput);
}

#[test]
fn pipeline_caps_lifecycle_events_across_all_traces() {
    let handle = handle_with_limits(1024, 7);
    let policy = load_policy(&init(default_config()).unwrap(), sample_policy_json()).unwrap();
    let trace = PipelineLifecycleTrace {
        machine: LifecycleMachine::Authorization,
        events: vec!["issued".to_owned(), "consumed".to_owned()],
    };
    let mut input = PipelineInput {
        version: VersionClaim {
            major: 1,
            minor: 0,
            critical_fields: Vec::new(),
        },
        presented_binding: PresentedBindingInput {
            policy_id: "p".to_owned(),
            domain_id: "d".to_owned(),
            suite_id: "s".to_owned(),
            audience_id: "a".to_owned(),
        },
        presentation: FreshnessPresentation {
            issued_at: 1,
            expires_at: 2,
            snapshot_time: 1,
            challenge_id: "c".to_owned(),
        },
        now: 1,
        lifecycle_traces: vec![trace.clone(); 3],
        ratings: Vec::new(),
    };
    let store = SliceReplayStore(&[]);
    assert!(evaluate_pipeline(&handle, &policy, &input, &store).is_ok());
    // Seven traces of two events pass every per-trace check but total 14 events.
    input.lifecycle_traces = vec![trace; 7];
    assert_eq!(
        evaluate_pipeline(&handle, &policy, &input, &store)
            .unwrap_err()
            .code(),
        SdkErrorCode::InvalidInput
    );
}

/// Store that fails every lookup, or answers "seen" to everything.
struct FixedStore(ReplayLookup);

impl ReplayStore for FixedStore {
    fn has_seen(&self, _challenge_id: &str) -> bool {
        self.0 == ReplayLookup::Seen
    }

    fn lookup(&self, _challenge_id: &str) -> ReplayLookup {
        self.0
    }
}

#[test]
fn replay_store_answers_agree_between_freshness_and_pipeline() {
    let handle = init(default_config()).unwrap();
    let policy = load_policy(&handle, sample_policy_json()).unwrap();
    let input = PipelineInput {
        version: VersionClaim {
            major: 1,
            minor: 0,
            critical_fields: Vec::new(),
        },
        presented_binding: PresentedBindingInput {
            policy_id: "market-trade-v1".to_owned(),
            domain_id: "marketplace.trade".to_owned(),
            suite_id: "suite-a".to_owned(),
            audience_id: "verifier-1".to_owned(),
        },
        presentation: FreshnessPresentation {
            issued_at: 1000,
            expires_at: 2000,
            snapshot_time: 1450,
            challenge_id: "c-new".to_owned(),
        },
        now: 1500,
        lifecycle_traces: Vec::new(),
        ratings: vec![90; 20],
    };
    let both = |now: i64, store: &dyn ReplayStore| {
        let fresh = check_freshness(&handle, &policy, &input.presentation, now, store);
        let timed = PipelineInput {
            now,
            ..input.clone()
        };
        [fresh, evaluate_pipeline(&handle, &policy, &timed, store)]
    };

    for res in both(1500, &FixedStore(ReplayLookup::Unavailable)) {
        let err = res.unwrap_err();
        assert_eq!(err.code(), SdkErrorCode::CapabilityUnavailable);
        assert!(err.blockers().is_empty());
    }
    // An earlier rejection still wins: the failing store is not consulted.
    for res in both(2000, &FixedStore(ReplayLookup::Unavailable)) {
        let res = res.unwrap();
        assert_eq!(res.status, VerifierStatus::Stale);
        assert_eq!(res.reason, Some(SdkErrorCode::ExpiredPresentation));
    }
    for res in both(1500, &FixedStore(ReplayLookup::Seen)) {
        let res = res.unwrap();
        assert_eq!(res.reason, Some(SdkErrorCode::ReplayedChallenge));
    }
    for res in both(1500, &SliceReplayStore(&["c-old", ""])) {
        let res = res.unwrap();
        assert_eq!(res.status, VerifierStatus::Invalid);
        assert_eq!(res.reason, Some(SdkErrorCode::InvalidEncoding));
    }
    for res in both(1500, &VecReplayStore(vec![String::new()])) {
        assert_eq!(res.unwrap().reason, Some(SdkErrorCode::InvalidEncoding));
    }
}

#[test]
fn pipeline_with_provenance_counts_only_native_ratings() {
    let handle = init(default_config()).unwrap();
    let policy = load_policy(&handle, sample_policy_json()).unwrap();
    let store = SliceReplayStore(&[]);
    let input = PipelineInput {
        version: VersionClaim {
            major: 1,
            minor: 0,
            critical_fields: Vec::new(),
        },
        presented_binding: PresentedBindingInput {
            policy_id: "market-trade-v1".to_owned(),
            domain_id: "marketplace.trade".to_owned(),
            suite_id: "suite-a".to_owned(),
            audience_id: "verifier-1".to_owned(),
        },
        presentation: FreshnessPresentation {
            issued_at: 1000,
            expires_at: 2000,
            snapshot_time: 1450,
            challenge_id: "c-new".to_owned(),
        },
        now: 1500,
        lifecycle_traces: Vec::new(),
        ratings: vec![95; 20],
    };
    let run = |input: &PipelineInput, provenance: &[Provenance]| {
        evaluate_pipeline_with_provenance(&handle, &policy, input, provenance, &store).unwrap()
    };
    let native = vec![Provenance::Native; 20];

    let pass = run(&input, &native);
    assert_eq!(pass.status, VerifierStatus::Continue);
    assert!(pass.mock);
    assert_eq!(
        pass.checks_passed,
        [
            "version_gate",
            "policy_binding",
            "freshness",
            "native_provenance",
            "mock_r0_arithmetic"
        ]
    );
    let plain = evaluate_pipeline(&handle, &policy, &input, &store).unwrap();
    assert!(!plain.checks_passed.iter().any(|c| c == "native_provenance"));

    for &other in Provenance::ALL.iter().filter(|p| !p.is_native()) {
        let mut mixed = native.clone();
        mixed[19] = other;
        for labels in [vec![other; 20], mixed] {
            let res = run(&input, &labels);
            assert_eq!(res.status, VerifierStatus::Invalid, "{other:?}");
            assert_eq!(res.reason, Some(SdkErrorCode::InvalidEligibility));
            assert!(res.checks_passed.is_empty());
        }
    }

    for wrong_length in [&native[..19], &[]] {
        let res = run(&input, wrong_length);
        assert_eq!(res.reason, Some(SdkErrorCode::InvalidEncoding));
    }

    // Provenance is judged before the threshold, and lifecycle before provenance.
    let imported = vec![Provenance::Imported; 20];
    let mut low = input.clone();
    low.ratings = vec![10; 20];
    assert_eq!(
        run(&low, &native).reason,
        Some(SdkErrorCode::PolicyMismatch)
    );
    assert_eq!(
        run(&low, &imported).reason,
        Some(SdkErrorCode::InvalidEligibility)
    );
    low.lifecycle_traces = vec![PipelineLifecycleTrace {
        machine: LifecycleMachine::Authorization,
        events: vec!["consumed".to_owned()],
    }];
    assert_eq!(
        run(&low, &imported).reason,
        Some(SdkErrorCode::InvalidTransition)
    );
}

#[test]
fn load_policy_messages_name_the_faulty_member() {
    let client = init(default_config()).unwrap();
    let sample: serde_json::Value = serde_json::from_str(sample_policy_json()).unwrap();
    let fail = |member: &str, value: Option<serde_json::Value>| {
        let mut doc = sample.clone();
        match value {
            Some(value) => doc[member] = value,
            None => {
                doc.as_object_mut().unwrap().remove(member);
            }
        }
        load_policy(&client, &doc.to_string()).unwrap_err()
    };

    for (member, expected_type) in [
        ("policy_id", "a string"),
        ("domain_id", "a string"),
        ("audience_id", "a string"),
        ("allowed_suites", "an array of strings"),
        ("threshold", "an exact I-JSON safe integer"),
        ("minimum_count", "an exact I-JSON safe integer"),
        ("max_snapshot_age", "an exact I-JSON safe integer"),
    ] {
        let missing = fail(member, None);
        assert_eq!(missing.code(), SdkErrorCode::InvalidInput);
        assert!(missing.message().contains(member), "{}", missing.message());

        let wrong = fail(member, Some(serde_json::json!({"secret-value": 1})));
        assert_eq!(wrong.code(), SdkErrorCode::InvalidEncoding);
        assert_eq!(wrong.message(), format!("{member} must be {expected_type}"));
    }

    for member in ["policy_id", "domain_id", "audience_id"] {
        let empty = fail(member, Some(serde_json::json!("")));
        assert_eq!(empty.code(), SdkErrorCode::InvalidInput);
        assert_eq!(empty.message(), format!("{member} must be non-empty"));
    }
}
