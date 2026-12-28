//! Standalone external Rust consumer for `cipherrep-sdk` (NONCRYPTOGRAPHIC / MOCK).
//!
//! Uses only public `cipherrep_sdk` interfaces and prints a machine-readable JSON
//! summary with `"mode": "MOCK"`. Never authorizes real claims; D3/D4 operations
//! always fail closed with `CAPABILITY_UNAVAILABLE`.

use std::process::ExitCode;

use cipherrep_sdk::{
    ClientConfig, CredentialInput, DiversityContribution, DiversityPolicy, ErrorCategory,
    ExpiryPolicy, FreshnessPresentation, LifecycleEventInput, LifecycleMachine, OpaqueBytes,
    PipelineInput, PipelineLifecycleTrace, PresentationInput, PresentedBindingInput, Provenance,
    RecordClass, ResourceLimits, RetentionAction, RetentionInput, RetentionState, SdkErrorCode,
    SliceReplayStore, SnapshotRef, VerifierStatus, VersionClaim, check_freshness,
    check_policy_binding, evaluate_diversity, evaluate_pipeline, evaluate_policy,
    evaluate_retention, handle_release, init, lifecycle_apply_event, lifecycle_replay, load_policy,
    negotiate_version, policy_release, validate_credential, verify_presentation,
};

fn require(cond: bool, msg: &str) -> Result<(), String> {
    if cond {
        Ok(())
    } else {
        Err(msg.to_owned())
    }
}

fn run() -> Result<String, String> {
    let config = ClientConfig {
        supported_major: 1,
        known_critical_fields: vec!["policy-id".to_owned(), "audience".to_owned()],
        capabilities: vec!["clock".to_owned(), "storage".to_owned()],
        limits: ResourceLimits::new(1024 * 1024, 10_000),
    };
    let handle = init(config).map_err(|e| format!("init failed: {e}"))?;

    let ver = negotiate_version(&handle, 1, 0, &["policy-id"])
        .map_err(|e| format!("negotiate_version failed: {e}"))?;
    require(
        ver.status == VerifierStatus::Continue && ver.reason.is_none(),
        "version gate did not return CONTINUE",
    )?;
    require(!ver.authorizes_claim(), "version gate must never authorize a claim")?;

    let policy_json = r#"{
        "policy_id": "market-trade-v1",
        "domain_id": "marketplace.trade",
        "audience_id": "verifier-1",
        "allowed_suites": ["suite-a", "suite-b"],
        "threshold": 90,
        "minimum_count": 20,
        "max_snapshot_age": 100,
        "protocol_major": 1
    }"#;
    let policy = load_policy(&handle, policy_json).map_err(|e| format!("load_policy failed: {e}"))?;
    require(
        policy.policy_id() == "market-trade-v1",
        "unexpected loaded policy_id",
    )?;

    // MOCK R0 pass & fail
    let r0_pass = evaluate_policy(&handle, &policy, &[90; 20])
        .map_err(|e| format!("evaluate_policy pass failed: {e}"))?;
    require(
        r0_pass.status == VerifierStatus::Valid && r0_pass.mock && !r0_pass.authorizes_claim(),
        "expected MOCK R0 pass with mock=true and authorizes_claim=false",
    )?;

    let mut short_ratings = vec![90_i64; 19];
    short_ratings.push(89);
    let r0_fail = evaluate_policy(&handle, &policy, &short_ratings)
        .map_err(|e| format!("evaluate_policy fail failed: {e}"))?;
    require(
        r0_fail.status == VerifierStatus::Invalid
            && r0_fail.reason == Some(SdkErrorCode::PolicyMismatch)
            && r0_fail.mock,
        "expected MOCK R0 fail with POLICY_MISMATCH",
    )?;

    // Policy binding
    let binding = PresentedBindingInput {
        policy_id: "market-trade-v1".to_owned(),
        domain_id: "marketplace.trade".to_owned(),
        suite_id: "suite-a".to_owned(),
        audience_id: "verifier-1".to_owned(),
    };
    let bind_res = check_policy_binding(&handle, &policy, &binding)
        .map_err(|e| format!("check_policy_binding failed: {e}"))?;
    require(
        bind_res.status == VerifierStatus::Continue && !bind_res.authorizes_claim(),
        "policy binding did not return CONTINUE",
    )?;

    // Freshness + replay detection
    let store = SliceReplayStore(&["c-old"]);
    let fresh_pres = FreshnessPresentation {
        issued_at: 1000,
        expires_at: 2000,
        snapshot_time: 1450,
        challenge_id: "c-new".to_owned(),
    };
    let fresh_res = check_freshness(&handle, &policy, &fresh_pres, 1500, &store)
        .map_err(|e| format!("check_freshness failed: {e}"))?;
    require(
        fresh_res.status == VerifierStatus::Continue && !fresh_res.authorizes_claim(),
        "freshness check did not return CONTINUE",
    )?;

    let replay_pres = FreshnessPresentation {
        challenge_id: "c-old".to_owned(),
        ..fresh_pres.clone()
    };
    let replay_res = check_freshness(&handle, &policy, &replay_pres, 1500, &store)
        .map_err(|e| format!("check_freshness replay failed: {e}"))?;
    let replay_detected = replay_res.status == VerifierStatus::Invalid
        && replay_res.reason == Some(SdkErrorCode::ReplayedChallenge);
    require(replay_detected, "replay detection failed")?;

    // Lifecycle apply event + double-consume rejection
    let step1 = lifecycle_apply_event(
        &handle,
        &LifecycleEventInput {
            machine: LifecycleMachine::Authorization,
            current_state: "created".to_owned(),
            event: "issued".to_owned(),
        },
    )
    .map_err(|e| format!("lifecycle step1 failed: {e}"))?;
    require(step1.next_state == "issued", "expected state 'issued'")?;

    let step2 = lifecycle_apply_event(
        &handle,
        &LifecycleEventInput {
            machine: LifecycleMachine::Authorization,
            current_state: "issued".to_owned(),
            event: "consumed".to_owned(),
        },
    )
    .map_err(|e| format!("lifecycle step2 failed: {e}"))?;
    require(step2.next_state == "consumed", "expected state 'consumed'")?;

    let double_err = lifecycle_apply_event(
        &handle,
        &LifecycleEventInput {
            machine: LifecycleMachine::Authorization,
            current_state: "consumed".to_owned(),
            event: "consumed".to_owned(),
        },
    )
    .err()
    .ok_or_else(|| "double consume unexpectedly succeeded".to_owned())?;
    let double_blocked = double_err.code() == SdkErrorCode::AuthorizationAlreadyConsumed;
    require(double_blocked, "expected AUTHORIZATION_ALREADY_CONSUMED")?;

    // Lifecycle replay (contribution valid path + authorization double-consume rejection)
    let replay_ok = lifecycle_replay(
        &handle,
        LifecycleMachine::Contribution,
        &["validated", "included", "revoked"],
    )
    .map_err(|e| format!("lifecycle_replay contribution failed: {e}"))?;
    require(
        replay_ok.status == VerifierStatus::Continue
            && replay_ok.reason.is_none()
            && replay_ok.final_state.as_deref() == Some("revoked"),
        "lifecycle_replay contribution trace did not reach 'revoked'",
    )?;
    let replay_final_state = replay_ok
        .final_state
        .as_deref()
        .ok_or_else(|| "missing lifecycle_replay final_state".to_owned())?;

    let replay_dup = lifecycle_replay(
        &handle,
        LifecycleMachine::Authorization,
        &["issued", "consumed", "consumed"],
    )
    .map_err(|e| format!("lifecycle_replay double-consume failed: {e}"))?;
    require(
        replay_dup.status == VerifierStatus::Invalid
            && replay_dup.reason == Some(SdkErrorCode::DuplicateAuthorization)
            && replay_dup.final_state.is_none(),
        "lifecycle_replay double-consume was not rejected with DUPLICATE_AUTHORIZATION",
    )?;

    // Noncryptographic P10 pipeline (must emit CONTINUE, never VALID)
    let pipeline_in = PipelineInput {
        version: VersionClaim {
            major: 1,
            minor: 0,
            critical_fields: vec!["policy-id".to_owned()],
        },
        presented_binding: binding,
        presentation: fresh_pres,
        now: 1500,
        lifecycle_traces: vec![PipelineLifecycleTrace {
            machine: LifecycleMachine::Authorization,
            events: vec!["issued".to_owned(), "consumed".to_owned()],
        }],
        ratings: vec![90; 20],
    };
    let pipe_res = evaluate_pipeline(&handle, &policy, &pipeline_in, &store)
        .map_err(|e| format!("evaluate_pipeline failed: {e}"))?;
    require(
        pipe_res.status == VerifierStatus::Continue
            && pipe_res.mock
            && !pipe_res.authorizes_claim(),
        "evaluate_pipeline must emit CONTINUE with mock=true and authorizes_claim=false",
    )?;

    // P11 counterparty diversity & native-provenance eligibility (CONTINUE, never VALID)
    let div_policy = DiversityPolicy {
        min_unique_counterparties: 3,
        repeat_k: 2,
        min_repeat_counterparties: 2,
        per_counterparty_cap: 2,
        min_saturated_depth: 5,
        min_total_ratings: 6,
    };
    let div_contributions = vec![
        DiversityContribution {
            counterparty_id: "cp-a".to_owned(),
            rating: 90,
            provenance: Provenance::Native,
        },
        DiversityContribution {
            counterparty_id: "cp-a".to_owned(),
            rating: 85,
            provenance: Provenance::Native,
        },
        DiversityContribution {
            counterparty_id: "cp-a".to_owned(),
            rating: 80,
            provenance: Provenance::Native,
        },
        DiversityContribution {
            counterparty_id: "cp-b".to_owned(),
            rating: 75,
            provenance: Provenance::Native,
        },
        DiversityContribution {
            counterparty_id: "cp-b".to_owned(),
            rating: 70,
            provenance: Provenance::Native,
        },
        DiversityContribution {
            counterparty_id: "cp-c".to_owned(),
            rating: 65,
            provenance: Provenance::Native,
        },
    ];
    let div_pass = evaluate_diversity(&handle, &div_contributions, &div_policy)
        .map_err(|e| format!("evaluate_diversity pass failed: {e}"))?;
    require(
        div_pass.status == VerifierStatus::Continue
            && div_pass.reason.is_none()
            && div_pass.mock
            && !div_pass.authorizes_claim()
            && div_pass.unique_counterparties == 3
            && div_pass.repeat_counterparties == 2
            && div_pass.saturated_depth == 5
            && div_pass.total_ratings == 6,
        "evaluate_diversity did not return expected CONTINUE metrics",
    )?;

    let mut div_ext_contribs = div_contributions;
    div_ext_contribs.push(DiversityContribution {
        counterparty_id: "cp-ext".to_owned(),
        rating: 100,
        provenance: Provenance::External,
    });
    let div_ext = evaluate_diversity(&handle, &div_ext_contribs, &div_policy)
        .map_err(|e| format!("evaluate_diversity external failed: {e}"))?;
    require(
        div_ext.status == VerifierStatus::Invalid
            && div_ext.reason == Some(SdkErrorCode::InvalidEligibility)
            && div_ext.mock
            && !div_ext.authorizes_claim(),
        "evaluate_diversity did not reject external provenance with INVALID_ELIGIBILITY",
    )?;

    // CR-COM-001 retention: conversational message expires & purges, ReputationEvidence preserved
    let conv_purge = evaluate_retention(
        &handle,
        &RetentionInput {
            record_class: RecordClass::ConversationalMessage,
            policy: ExpiryPolicy::AfterSend { ttl: 60 },
            sent_at: 1000,
            read_at: Some(1020),
            now: 1061,
            requested_action: RetentionAction::Purge,
        },
    )
    .map_err(|e| format!("evaluate_retention conv failed: {e}"))?;
    let conversational_purged = conv_purge.status == VerifierStatus::Continue
        && conv_purge.state == Some(RetentionState::Purged);
    require(conversational_purged, "expected conversational message purge")?;

    let ev_eval = evaluate_retention(
        &handle,
        &RetentionInput {
            record_class: RecordClass::ReputationEvidence,
            policy: ExpiryPolicy::NoExpiry,
            sent_at: 1000,
            read_at: None,
            now: 5000,
            requested_action: RetentionAction::Evaluate,
        },
    )
    .map_err(|e| format!("evaluate_retention evidence eval failed: {e}"))?;
    let ev_purge = evaluate_retention(
        &handle,
        &RetentionInput {
            record_class: RecordClass::ReputationEvidence,
            policy: ExpiryPolicy::NoExpiry,
            sent_at: 1000,
            read_at: None,
            now: 5000,
            requested_action: RetentionAction::Purge,
        },
    )
    .map_err(|e| format!("evaluate_retention evidence purge failed: {e}"))?;
    let evidence_preserved = ev_eval.status == VerifierStatus::Continue
        && ev_eval.state == Some(RetentionState::Retained)
        && ev_purge.status == VerifierStatus::Invalid
        && ev_purge.reason == Some(SdkErrorCode::PolicyMismatch)
        && ev_purge.state.is_none();
    require(evidence_preserved, "ReputationEvidence was not preserved")?;

    // Blocked D3/D4 cryptographic operations must fail closed with CAPABILITY_UNAVAILABLE
    let vp_err = verify_presentation(
        &handle,
        &policy,
        &PresentationInput {
            presentation: OpaqueBytes::from_bytes(b"opaque-presentation".to_vec()),
            challenge: b"nonce".to_vec(),
            audience: "verifier-1".to_owned(),
            snapshot: SnapshotRef {
                snapshot_id: "snap-1".to_owned(),
                epoch: 1,
                policy_version: "v1".to_owned(),
            },
            now_unix_seconds: 1_700_000_000,
        },
    )
    .err()
    .ok_or_else(|| "verify_presentation unexpectedly succeeded".to_owned())?;
    require(
        vp_err.code() == SdkErrorCode::CapabilityUnavailable
            && vp_err.category() == ErrorCategory::CapabilityUnavailable
            && vp_err.blockers() == ["D3", "D4"],
        "verify_presentation must fail closed with CAPABILITY_UNAVAILABLE (D3, D4)",
    )?;

    let vc_err = validate_credential(
        &handle,
        &CredentialInput {
            credential_bytes: OpaqueBytes::from_bytes(b"opaque-credential".to_vec()),
        },
    )
    .err()
    .ok_or_else(|| "validate_credential unexpectedly succeeded".to_owned())?;
    require(
        vc_err.code() == SdkErrorCode::CapabilityUnavailable
            && vc_err.category() == ErrorCategory::CapabilityUnavailable
            && vc_err.blockers() == ["D3", "D4"],
        "validate_credential must fail closed with CAPABILITY_UNAVAILABLE (D3, D4)",
    )?;

    let policy_id = policy.policy_id().to_owned();
    policy_release(policy);
    handle_release(handle);

    let summary = format!(
        "{{\
\"consumer\":\"rust\",\
\"mode\":\"MOCK\",\
\"authorizes_claim\":false,\
\"version_gate\":\"{}\",\
\"policy_id\":\"{}\",\
\"r0_pass_status\":\"{}\",\
\"r0_pass_mock\":{},\
\"r0_pass_authorizes_claim\":{},\
\"r0_fail_reason\":\"{}\",\
\"policy_binding\":\"{}\",\
\"freshness\":\"{}\",\
\"replay_detected\":{},\
\"lifecycle_next_state\":\"{}\",\
\"lifecycle_double_consume_blocked\":{},\
\"lifecycle_replay_final_state\":\"{}\",\
\"pipeline_status\":\"{}\",\
\"diversity_gate\":\"{}\",\
\"conversational_purged\":{},\
\"evidence_preserved\":{},\
\"d3_d4_blocked\":true,\
\"verify_presentation_code\":\"{}\",\
\"validate_credential_code\":\"{}\"\
}}",
        ver.status.as_str(),
        policy_id,
        r0_pass.status.as_str(),
        r0_pass.mock,
        r0_pass.authorizes_claim(),
        r0_fail
            .reason
            .map_or("NONE", SdkErrorCode::as_str),
        bind_res.status.as_str(),
        fresh_res.status.as_str(),
        replay_detected,
        step2.next_state,
        double_blocked,
        replay_final_state,
        pipe_res.status.as_str(),
        div_pass.status.as_str(),
        conversational_purged,
        evidence_preserved,
        vp_err.code().as_str(),
        vc_err.code().as_str(),
    );
    Ok(summary)
}

fn main() -> ExitCode {
    match run() {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("rust-consumer error: {err}");
            ExitCode::FAILURE
        }
    }
}
