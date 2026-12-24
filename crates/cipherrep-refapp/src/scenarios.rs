//! Curated Stage R-B demo scenarios `DS-001` through `DS-025` (`docs/reference-app/demo-scenarios.md`).
//!
//! - `DS-001`..`DS-020` execute checked-in fixtures strictly through `cipherrep-sdk::conformance_run`
//!   and verify the exact expected verdict while enforcing Stage R-B Rules 1–7.
//! - `DS-021`..`DS-025` report explicit `GAP-D`, `GAP-R`, `GAP-C`, `GAP-T` outputs and invoke the
//!   D3/D4 fail-closed SDK operations (`verify_presentation` and/or `validate_credential`) to prove
//!   cryptographic paths fail closed.

use std::path::Path;

use cipherrep_sdk::{
    CredentialInput, OpaqueBytes, PresentationInput, SdkErrorCode, SnapshotRef, VerifierStatus,
    conformance_run, handle_release, init, load_policy, policy_release, validate_credential,
    verify_presentation,
};

use crate::envelope::{MockBatchEnvelope, MockEnvelope, RefAppError};
use crate::runner::{
    DEFAULT_MAX_INPUT_BYTES, default_client_config, envelope_from_conformance, find_fixture_by_id,
};
use crate::storage::read_bounded_utf8;

/// How a curated scenario is evaluated in Stage R-B.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScenarioKind {
    /// Backed by a checked-in noncryptographic conformance fixture.
    FixtureBacked {
        /// Exact `fixture_id` in `tests/fixtures/`.
        fixture_id: &'static str,
        /// Expected profile label.
        profile: &'static str,
        /// Expected SDK verdict status.
        expected_status: VerifierStatus,
        /// Expected SDK reason code, if any.
        expected_reason: Option<SdkErrorCode>,
        /// Expected lifecycle final state, if any.
        expected_final_state: Option<&'static str>,
        /// Optional GAP code for lifecycle scenarios whose verifier mapping is open (`GAP-R`).
        verifier_mapping_gap: Option<&'static str>,
    },
    /// Unimplemented cryptographic, completeness, revocation, or trust-root scenario (GAP).
    Gap {
        /// GAP identifier (`GAP-D`, `GAP-R`, `GAP-C`, `GAP-T`).
        gap_id: &'static str,
        /// Blocking owner decisions (e.g. `&["D1"]`, `&["D3", "D4"]`).
        blocking_decisions: &'static [&'static str],
        /// Pending gates reported under `gate_pending`.
        gate_pending: &'static [&'static str],
        /// Suggested reason/outcome label from `spec/verifier-outcomes.md` (reference only).
        suggested_outcome: &'static str,
        /// Whether to verify fail-closed `verify_presentation`.
        check_verify_presentation: bool,
        /// Whether to verify fail-closed `validate_credential`.
        check_validate_credential: bool,
    },
}

/// Metadata and expected behavior for a single curated demo scenario (`DS-001`..`DS-025`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScenarioSpec {
    /// Scenario identifier (`DS-001`..`DS-025`).
    pub id: &'static str,
    /// Human-readable title from `docs/reference-app/demo-scenarios.md`.
    pub title: &'static str,
    /// Explanatory note on protocol boundary.
    pub note: &'static str,
    /// Fixture-backed or GAP evaluation specification.
    pub kind: ScenarioKind,
}

/// Complete catalog of all 25 curated scenarios from `docs/reference-app/demo-scenarios.md`.
pub const SCENARIOS: &[ScenarioSpec] = &[
    ScenarioSpec {
        id: "DS-001",
        title: "Threshold met (boundary)",
        note: "R0 arithmetic boundary (sum 1800, count 20, T=90, M=20). Emits arithmetic_gate: PASS with no verifier status (rule 6). Not a proof.",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "arithmetic-spec-pass-1800-of-20",
            profile: "R0-arithmetic",
            expected_status: VerifierStatus::Valid,
            expected_reason: None,
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-002",
        title: "Threshold not met (one point short)",
        note: "Sum 1799 < 1800 fails R0 threshold check. POLICY_MISMATCH mapping is PROVISIONAL.",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "arithmetic-spec-fail-1799-of-20",
            profile: "R0-arithmetic",
            expected_status: VerifierStatus::Invalid,
            expected_reason: Some(SdkErrorCode::PolicyMismatch),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-003",
        title: "Minimum count not met",
        note: "Single rating fails N >= M (M=20). POLICY_MISMATCH mapping is PROVISIONAL.",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "arithmetic-min-count-not-met",
            profile: "R0-arithmetic",
            expected_status: VerifierStatus::Invalid,
            expected_reason: Some(SdkErrorCode::PolicyMismatch),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-004",
        title: "Empty set",
        note: "Zero ratings fails N >= M with M >= 1. POLICY_MISMATCH mapping is PROVISIONAL.",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "arithmetic-empty-set-fails",
            profile: "R0-arithmetic",
            expected_status: VerifierStatus::Invalid,
            expected_reason: Some(SdkErrorCode::PolicyMismatch),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-005",
        title: "Stale snapshot",
        note: "Snapshot older than max_snapshot_age returns STALE / STALE_SNAPSHOT.",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "fresh-snapshot-too-old",
            profile: "P02-freshness",
            expected_status: VerifierStatus::Stale,
            expected_reason: Some(SdkErrorCode::StaleSnapshot),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-006",
        title: "Expired presentation",
        note: "Half-open validity window [issued_at, expires_at): now == expires_at returns STALE / EXPIRED_PRESENTATION.",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "fresh-expiry-boundary-expired",
            profile: "P02-freshness",
            expected_status: VerifierStatus::Stale,
            expected_reason: Some(SdkErrorCode::ExpiredPresentation),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-007",
        title: "Replayed challenge",
        note: "Challenge already present in verifier replay store returns INVALID / REPLAYED_CHALLENGE (PROVISIONAL).",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "fresh-replayed-challenge",
            profile: "P02-freshness",
            expected_status: VerifierStatus::Invalid,
            expected_reason: Some(SdkErrorCode::ReplayedChallenge),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-008",
        title: "Presentation dated in the future",
        note: "issued_at > now returns INVALID / NOT_YET_VALID (PROVISIONAL); clock-skew tolerance is undecided.",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "fresh-not-yet-valid",
            profile: "P02-freshness",
            expected_status: VerifierStatus::Invalid,
            expected_reason: Some(SdkErrorCode::NotYetValid),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-009",
        title: "Unsupported version, higher major",
        note: "Message major 2 vs local major 1 returns UNSUPPORTED / UNSUPPORTED_VERSION (exact-major reading is PROVISIONAL).",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "gate-unknown-major-higher",
            profile: "P06-version-gate",
            expected_status: VerifierStatus::Unsupported,
            expected_reason: Some(SdkErrorCode::UnsupportedVersion),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-010",
        title: "Unsupported version, lower major (no downgrade)",
        note: "Message major below local major is rejected with UNSUPPORTED / UNSUPPORTED_VERSION (no downgrade).",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "gate-unknown-major-lower-no-downgrade",
            profile: "P06-version-gate",
            expected_status: VerifierStatus::Unsupported,
            expected_reason: Some(SdkErrorCode::UnsupportedVersion),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-011",
        title: "Unknown critical field",
        note: "Unknown critical extension fails closed with UNSUPPORTED / UNSUPPORTED_CRITICAL_FIELD (PROVISIONAL).",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "gate-unknown-critical-field",
            profile: "P06-version-gate",
            expected_status: VerifierStatus::Unsupported,
            expected_reason: Some(SdkErrorCode::UnsupportedCriticalField),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-012",
        title: "Unsupported suite",
        note: "Suite identifier not in verifier allow-list returns UNSUPPORTED / UNSUPPORTED_SUITE (suite selection is open, D3).",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "policy-suite-not-allowed",
            profile: "P02-policy-binding",
            expected_status: VerifierStatus::Unsupported,
            expected_reason: Some(SdkErrorCode::UnsupportedSuite),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-013",
        title: "Policy mismatch (policy id)",
        note: "Presented policy_id differs from verifier-pinned policy_id -> INVALID / POLICY_MISMATCH.",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "policy-id-mismatch",
            profile: "P02-policy-binding",
            expected_status: VerifierStatus::Invalid,
            expected_reason: Some(SdkErrorCode::PolicyMismatch),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-014",
        title: "Audience mismatch",
        note: "Presented audience_id differs from verifier audience_id -> INVALID / AUDIENCE_MISMATCH.",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "policy-audience-mismatch",
            profile: "P02-policy-binding",
            expected_status: VerifierStatus::Invalid,
            expected_reason: Some(SdkErrorCode::AudienceMismatch),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-015",
        title: "Authorization issued then revoked",
        note: "Lifecycle gate accepts issued -> revoked (lifecycle_gate: CONTINUE, final_state: revoked). Verifier mapping is GAP-R pending D5.",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "life-auth-issue-revoke",
            profile: "P05-lifecycle",
            expected_status: VerifierStatus::Continue,
            expected_reason: None,
            expected_final_state: Some("revoked"),
            verifier_mapping_gap: Some("GAP-R"),
        },
    },
    ScenarioSpec {
        id: "DS-016",
        title: "Revoke after expiry is refused",
        note: "Terminal expired state absorbs revoked -> lifecycle_gate: INVALID / INVALID_TRANSITION (PROVISIONAL; never under status).",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "life-auth-expire-then-revoke",
            profile: "P05-lifecycle",
            expected_status: VerifierStatus::Invalid,
            expected_reason: Some(SdkErrorCode::InvalidTransition),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-017",
        title: "Authorization consumed twice",
        note: "Double consume on authorization machine -> lifecycle_gate: INVALID / DUPLICATE_AUTHORIZATION (PROVISIONAL; never under status).",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "life-auth-double-consume",
            profile: "P05-lifecycle",
            expected_status: VerifierStatus::Invalid,
            expected_reason: Some(SdkErrorCode::DuplicateAuthorization),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-018",
        title: "Authorization expires unused",
        note: "Lifecycle gate accepts issued -> expired (lifecycle_gate: CONTINUE, final_state: expired). Verifier mapping is GAP-R pending D5.",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "life-auth-issue-expire",
            profile: "P05-lifecycle",
            expected_status: VerifierStatus::Continue,
            expected_reason: None,
            expected_final_state: Some("expired"),
            verifier_mapping_gap: Some("GAP-R"),
        },
    },
    ScenarioSpec {
        id: "DS-019",
        title: "Included contribution later revoked",
        note: "Lifecycle gate accepts validated -> included -> revoked (lifecycle_gate: CONTINUE, final_state: revoked). Verifier mapping is GAP-R pending D5.",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "life-contrib-included-revoked",
            profile: "P05-lifecycle",
            expected_status: VerifierStatus::Continue,
            expected_reason: None,
            expected_final_state: Some("revoked"),
            verifier_mapping_gap: Some("GAP-R"),
        },
    },
    ScenarioSpec {
        id: "DS-020",
        title: "Rating out of range",
        note: "Rating 101 outside [0, 100] fails closed with INVALID / INVALID_ENCODING.",
        kind: ScenarioKind::FixtureBacked {
            fixture_id: "arithmetic-rating-out-of-range-high",
            profile: "R0-arithmetic",
            expected_status: VerifierStatus::Invalid,
            expected_reason: Some(SdkErrorCode::InvalidEncoding),
            expected_final_state: None,
            verifier_mapping_gap: None,
        },
    },
    ScenarioSpec {
        id: "DS-021",
        title: "Omitted rating (incomplete snapshot)",
        note: "Blocked by D1 (canonical eligible-set completeness). Mock cannot detect omitted ratings; cryptographic path fails closed pending D3/D4.",
        kind: ScenarioKind::Gap {
            gap_id: "GAP-D",
            blocking_decisions: &["D1", "D3", "D4"],
            gate_pending: &[
                "D1-eligible-set-completeness",
                "D3-cryptographic-verification",
                "D4-canonical-wire",
            ],
            suggested_outcome: "INCOMPLETE_SNAPSHOT",
            check_verify_presentation: true,
            check_validate_credential: false,
        },
    },
    ScenarioSpec {
        id: "DS-022",
        title: "Credential revoked",
        note: "Blocked by D5 (revocation policy and revocation trust source); credential validation fails closed pending D3/D4.",
        kind: ScenarioKind::Gap {
            gap_id: "GAP-R",
            blocking_decisions: &["D5", "D3", "D4"],
            gate_pending: &[
                "D5-revocation-and-freshness-policy",
                "D3-cryptographic-verification",
                "D4-canonical-wire",
            ],
            suggested_outcome: "REVOKED_CREDENTIAL",
            check_verify_presentation: false,
            check_validate_credential: true,
        },
    },
    ScenarioSpec {
        id: "DS-023",
        title: "Invalid signature or proof",
        note: "Blocked by D3 (suite) and D4 (canonical wire encoding). Mock output may never stand in for signature or ZK proof verification.",
        kind: ScenarioKind::Gap {
            gap_id: "GAP-C",
            blocking_decisions: &["D3", "D4"],
            gate_pending: &["D3-cryptographic-verification", "D4-canonical-wire"],
            suggested_outcome: "INVALID_SIGNATURE / INVALID_PROOF",
            check_verify_presentation: true,
            check_validate_credential: true,
        },
    },
    ScenarioSpec {
        id: "DS-024",
        title: "Aggregate does not match committed set",
        note: "Blocked by D1 (completeness) and D3 (homomorphic/commitment proof suite); presentation verification fails closed pending D3/D4.",
        kind: ScenarioKind::Gap {
            gap_id: "GAP-C",
            blocking_decisions: &["D1", "D3", "D4"],
            gate_pending: &[
                "D1-eligible-set-completeness",
                "D3-cryptographic-verification",
                "D4-canonical-wire",
            ],
            suggested_outcome: "AGGREGATE_MISMATCH",
            check_verify_presentation: true,
            check_validate_credential: false,
        },
    },
    ScenarioSpec {
        id: "DS-025",
        title: "Trust data unavailable",
        note: "Blocked by D2 (trust model and custodian deployment). Must not be coerced to VALID or INVALID; cryptographic verification fails closed pending D3/D4.",
        kind: ScenarioKind::Gap {
            gap_id: "GAP-T",
            blocking_decisions: &["D2", "D3", "D4"],
            gate_pending: &[
                "D2-trust-model-and-custodians",
                "D3-cryptographic-verification",
                "D4-canonical-wire",
            ],
            suggested_outcome: "INDETERMINATE / TRUST_DATA_UNAVAILABLE",
            check_verify_presentation: true,
            check_validate_credential: false,
        },
    },
];

/// Look up a curated scenario specification by ID (`DS-001`..`DS-025`, case-insensitive).
#[must_use]
pub fn find_scenario(id: &str) -> Option<&'static ScenarioSpec> {
    SCENARIOS
        .iter()
        .find(|spec| spec.id.eq_ignore_ascii_case(id))
}

/// Execute a single curated scenario (`DS-001`..`DS-025`) strictly through `cipherrep-sdk`.
///
/// # Errors
/// Returns [`RefAppError`] if the scenario ID is unknown, a fixture is missing/mismatched,
/// or a D3/D4 fail-closed SDK check unexpectedly fails to fail closed.
pub fn run_scenario(id: &str, fixtures_dir: &Path) -> Result<MockEnvelope, RefAppError> {
    let Some(spec) = find_scenario(id) else {
        return Err(RefAppError::NotFound(format!(
            "unknown scenario `{id}` (expected DS-001..DS-025)"
        )));
    };
    execute_spec(spec, fixtures_dir)
}

/// Execute all 25 curated scenarios (`DS-001`..`DS-025`) in order.
///
/// # Errors
/// Returns [`RefAppError`] if any scenario fails fixture verification or safety checks.
pub fn run_all_scenarios(fixtures_dir: &Path) -> Result<MockBatchEnvelope, RefAppError> {
    let mut results = Vec::with_capacity(SCENARIOS.len());
    for spec in SCENARIOS {
        results.push(execute_spec(spec, fixtures_dir)?);
    }
    Ok(MockBatchEnvelope::from_scenarios(results))
}

fn execute_spec(spec: &ScenarioSpec, fixtures_dir: &Path) -> Result<MockEnvelope, RefAppError> {
    match spec.kind {
        ScenarioKind::FixtureBacked {
            fixture_id,
            profile,
            expected_status,
            expected_reason,
            expected_final_state,
            verifier_mapping_gap,
        } => {
            let path = find_fixture_by_id(fixtures_dir, fixture_id)?;
            let max_bytes = usize::try_from(DEFAULT_MAX_INPUT_BYTES).unwrap_or(1024 * 1024);
            let fixture_json = read_bounded_utf8(&path, max_bytes, "scenario fixture file")?;

            let handle = init(default_client_config(1, Vec::new()))?;
            let res = conformance_run(&handle, profile, &fixture_json);
            handle_release(handle);
            let verdict = res?;

            if verdict.fixture_id != fixture_id
                || verdict.status != expected_status
                || verdict.reason != expected_reason
                || verdict.final_state.as_deref() != expected_final_state
            {
                return Err(RefAppError::ExpectationMismatch(format!(
                    "scenario {} fixture `{fixture_id}` diverged from documented expectation",
                    spec.id
                )));
            }

            let mut env = envelope_from_conformance(
                "run-scenario",
                profile,
                fixture_id,
                verdict.status,
                verdict.reason,
                verdict.final_state.as_deref(),
            )?;
            env.scenario_id = Some(spec.id.to_owned());
            if let Some(gap_id) = verifier_mapping_gap {
                env.gap = Some(gap_id.to_owned());
            }
            env.summary
                .insert("scenario_title".to_owned(), serde_json::json!(spec.title));
            env.summary
                .insert("note".to_owned(), serde_json::json!(spec.note));
            env.summary
                .insert("expected_match".to_owned(), serde_json::json!(true));
            Ok(env)
        }
        ScenarioKind::Gap {
            gap_id,
            blocking_decisions,
            gate_pending,
            suggested_outcome,
            check_verify_presentation,
            check_validate_credential,
        } => {
            let sdk_checks = verify_crypto_operations_fail_closed(
                spec.id,
                check_verify_presentation,
                check_validate_credential,
            )?;

            let mut env = MockEnvelope::new("run-scenario");
            env.scenario_id = Some(spec.id.to_owned());
            env.status = None; // GAP scenarios are NEVER coerced to VALID or faked as passes.
            env.gap = Some(gap_id.to_owned());
            env.blocking_decisions = blocking_decisions.iter().map(|&s| s.to_owned()).collect();
            env.gate_pending = gate_pending.iter().map(|&s| s.to_owned()).collect();
            env.disclosures.push(format!(
                "GAP ({gap_id}): scenario {} is blocked pending owner decision(s) {} and cannot pass in Stage R-B.",
                spec.id,
                blocking_decisions.join(", ")
            ));
            env.summary
                .insert("scenario_title".to_owned(), serde_json::json!(spec.title));
            env.summary
                .insert("note".to_owned(), serde_json::json!(spec.note));
            env.summary.insert(
                "suggested_outcome".to_owned(),
                serde_json::json!(suggested_outcome),
            );
            env.summary.insert(
                "sdk_fail_closed_checks".to_owned(),
                serde_json::Value::Array(sdk_checks),
            );
            Ok(env)
        }
    }
}

/// Invoke `cipherrep-sdk::verify_presentation` and/or `validate_credential` with synthetic opaque
/// payloads and confirm they ALWAYS fail closed with `CAPABILITY_UNAVAILABLE` citing `D3` and `D4`.
fn verify_crypto_operations_fail_closed(
    scenario_id: &str,
    check_verify: bool,
    check_validate: bool,
) -> Result<Vec<serde_json::Value>, RefAppError> {
    let handle = init(default_client_config(1, Vec::new()))?;
    let policy_json = serde_json::json!({
        "policy_id": "mock-gap-policy-v0",
        "domain_id": "marketplace.trade",
        "audience_id": "verifier-1",
        "allowed_suites": ["mock-suite-unselected"],
        "threshold": 90,
        "minimum_count": 20,
        "max_snapshot_age": 100,
        "protocol_major": 1
    })
    .to_string();
    let policy = match load_policy(&handle, &policy_json) {
        Ok(p) => p,
        Err(err) => {
            handle_release(handle);
            return Err(RefAppError::Sdk(err));
        }
    };

    let mut records = Vec::new();

    if check_verify {
        let pres_input = PresentationInput {
            presentation: OpaqueBytes::from_bytes(b"mock-synthetic-opaque-presentation".to_vec()),
            challenge: b"mock-synthetic-challenge".to_vec(),
            audience: "verifier-1".to_owned(),
            snapshot: SnapshotRef {
                snapshot_id: format!("mock-snap-{scenario_id}"),
                epoch: 1,
                policy_version: "v0-mock".to_owned(),
            },
            now_unix_seconds: 1_700_000_000,
        };
        match verify_presentation(&handle, &policy, &pres_input) {
            Err(err) if err.code() == SdkErrorCode::CapabilityUnavailable => {
                records.push(serde_json::json!({
                    "sdk_operation": "verify_presentation",
                    "failed_closed": true,
                    "error_code": err.code().as_str(),
                    "blockers": err.blockers(),
                }));
            }
            _ => {
                policy_release(policy);
                handle_release(handle);
                return Err(RefAppError::SafetyGuardViolation(
                    "verify_presentation did not fail closed with CAPABILITY_UNAVAILABLE",
                ));
            }
        }
    }

    if check_validate {
        let cred_input = CredentialInput {
            credential_bytes: OpaqueBytes::from_bytes(b"mock-synthetic-opaque-credential".to_vec()),
        };
        match validate_credential(&handle, &cred_input) {
            Err(err) if err.code() == SdkErrorCode::CapabilityUnavailable => {
                records.push(serde_json::json!({
                    "sdk_operation": "validate_credential",
                    "failed_closed": true,
                    "error_code": err.code().as_str(),
                    "blockers": err.blockers(),
                }));
            }
            _ => {
                policy_release(policy);
                handle_release(handle);
                return Err(RefAppError::SafetyGuardViolation(
                    "validate_credential did not fail closed with CAPABILITY_UNAVAILABLE",
                ));
            }
        }
    }

    policy_release(policy);
    handle_release(handle);
    Ok(records)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn scenario_catalog_is_complete_and_sequential_ds001_to_ds025() {
        assert_eq!(SCENARIOS.len(), 25);
        for (idx, spec) in SCENARIOS.iter().enumerate() {
            let expected_id = format!("DS-{:03}", idx + 1);
            assert_eq!(spec.id, expected_id);
        }
        assert!(find_scenario("ds-001").is_some());
        assert!(find_scenario("DS-025").is_some());
        assert!(find_scenario("DS-026").is_none());
        assert!(run_scenario("DS-999", Path::new(".")).is_err());
    }
}
