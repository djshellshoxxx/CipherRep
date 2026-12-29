//! Noncryptographic reference application operations executed strictly through `cipherrep-sdk`.
//!
//! Zero network access, zero telemetry, zero ambient clock reads, and privacy-redacted summaries
//! (never logs raw `ratings` arrays, `counterparty_id` values, `challenge_id` values, or
//! `seen_challenges` lists).

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use cipherrep_sdk::{
    ClientConfig, DiversityContribution, DiversityPolicy, ExpiryPolicy, FreshnessPresentation,
    LifecycleMachine, PipelineInput, PipelineLifecycleTrace, PresentedBindingInput, Provenance,
    RecordClass, ResourceLimits, RetentionAction, RetentionInput, RetentionState, SdkErrorCode,
    VecReplayStore, VerifierStatus, VersionClaim, check_policy_binding, conformance_run,
    evaluate_diversity, evaluate_pipeline, evaluate_policy, evaluate_retention, handle_release,
    init, load_policy, policy_release,
};

use crate::envelope::{
    MOCK_CRYPTO, MOCK_MODE, MOCK_SCHEMA, MockEnvelope, MockVerifierStatus, RefAppError,
    provisional_notice_for, verify_mock_bundle_json,
};
use crate::json::{StrictJson, parse_strict_json};

/// Default explicit resource limits for Stage R-B synthetic inputs.
pub const DEFAULT_MAX_INPUT_BYTES: i64 = 1024 * 1024;

/// Default maximum list length for Stage R-B synthetic inputs.
pub const DEFAULT_MAX_LIST_LENGTH: i64 = 10_000;

/// Construct an explicit, non-global [`ClientConfig`] for `cipherrep-sdk::init`.
#[must_use]
pub fn default_client_config(
    supported_major: i64,
    known_critical_fields: Vec<String>,
) -> ClientConfig {
    ClientConfig {
        supported_major,
        known_critical_fields,
        capabilities: vec!["clock".to_owned(), "storage".to_owned()],
        limits: ResourceLimits::new(DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_LIST_LENGTH),
    }
}

/// Resolve the conformance fixtures directory using an explicit path or relative workspace fallback.
#[must_use]
pub fn resolve_fixtures_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir.to_path_buf();
    }
    let direct = Path::new("tests/fixtures");
    if direct.is_dir() {
        return direct.to_path_buf();
    }
    let from_crate_dir = Path::new("../../tests/fixtures");
    if from_crate_dir.is_dir() {
        return from_crate_dir.to_path_buf();
    }
    direct.to_path_buf()
}

/// Locate a single conformance fixture file by `fixture_id` recursively under `fixtures_dir`.
///
/// Skips any `schema` subdirectory and fails closed if the fixture is missing or ambiguous.
///
/// # Errors
/// - [`RefAppError::Io`] if `fixtures_dir` cannot be read.
/// - [`RefAppError::NotFound`] if no matching fixture exists.
/// - [`RefAppError::InvalidInput`] if `fixture_id` is empty or matches multiple fixture files.
pub fn find_fixture_by_id(fixtures_dir: &Path, fixture_id: &str) -> Result<PathBuf, RefAppError> {
    if fixture_id.is_empty()
        || fixture_id.contains('/')
        || fixture_id.contains('\\')
        || fixture_id.contains("..")
    {
        return Err(RefAppError::InvalidInput(
            "fixture_id must be a non-empty identifier without path separators".to_owned(),
        ));
    }
    if !fixtures_dir.is_dir() {
        return Err(RefAppError::Io(
            "fixtures directory does not exist or is not a directory".to_owned(),
        ));
    }

    let mut json_files = Vec::new();
    collect_fixture_files(fixtures_dir, &mut json_files)?;
    json_files.sort();

    let expected_stem = format!("{fixture_id}.json");
    let mut matches = Vec::new();
    for path in json_files {
        if path.file_name().and_then(|n| n.to_str()) == Some(expected_stem.as_str()) {
            matches.push(path);
        }
    }

    match matches.len() {
        0 => Err(RefAppError::NotFound(format!(
            "fixture_id `{fixture_id}` not found in fixtures directory"
        ))),
        1 => match matches.into_iter().next() {
            Some(p) => Ok(p),
            None => Err(RefAppError::NotFound(format!(
                "fixture_id `{fixture_id}` not found"
            ))),
        },
        _ => Err(RefAppError::InvalidInput(format!(
            "fixture_id `{fixture_id}` matched multiple files"
        ))),
    }
}

fn collect_fixture_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), RefAppError> {
    let entries = fs::read_dir(dir)
        .map_err(|_| RefAppError::Io("unable to read fixtures directory".to_owned()))?;
    for entry_res in entries {
        let entry = entry_res
            .map_err(|_| RefAppError::Io("unable to read fixtures directory entry".to_owned()))?;
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("schema") {
                continue;
            }
            collect_fixture_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("json") {
            out.push(path);
        }
    }
    Ok(())
}

/// Resolve a `fixture-id-or-path` argument and execute the fixture through `cipherrep-sdk`.
///
/// # Errors
/// Returns [`RefAppError`] if the fixture cannot be found, read, parsed, or fails expectation check.
pub fn run_fixture_target(
    target: &(impl AsRef<OsStr> + ?Sized),
    fixtures_dir: &Path,
) -> Result<MockEnvelope, RefAppError> {
    let candidate = Path::new(target);
    // A fixture ID is always text, so anything else can only name a file.
    let id = target
        .as_ref()
        .to_str()
        .filter(|t| !candidate.is_file() && !t.ends_with(".json") && !t.contains('/'));
    let path = match id {
        Some(id) => find_fixture_by_id(fixtures_dir, id)?,
        None if candidate.is_file() => candidate.to_path_buf(),
        None => {
            return Err(RefAppError::NotFound(format!(
                "fixture file `{}` does not exist",
                candidate.display()
            )));
        }
    };
    let max_bytes = usize::try_from(DEFAULT_MAX_INPUT_BYTES).unwrap_or(1024 * 1024);
    let text = crate::storage::read_bounded_utf8(&path, max_bytes, "fixture file")?;
    run_fixture_str(&text)
}

/// Execute a single conformance fixture JSON document through `cipherrep-sdk::conformance_run`
/// and wrap the result in a Stage R-B [`MockEnvelope`] enforcing rules 1–7 and privacy redaction.
///
/// # Errors
/// Returns [`RefAppError`] if JSON parsing, SDK execution, or fixture expectation verification fails.
pub fn run_fixture_str(fixture_json: &str) -> Result<MockEnvelope, RefAppError> {
    let max_bytes = usize::try_from(DEFAULT_MAX_INPUT_BYTES).unwrap_or(1024 * 1024);
    if fixture_json.len() > max_bytes {
        return Err(RefAppError::InvalidInput(format!(
            "fixture input exceeds maximum allowed input size ({max_bytes} bytes)"
        )));
    }
    let doc =
        parse_strict_json(fixture_json).map_err(|msg| RefAppError::InvalidInput(msg.to_owned()))?;
    let profile = doc
        .get("profile")
        .and_then(StrictJson::as_str)
        .ok_or_else(|| {
            RefAppError::InvalidInput("fixture JSON missing string `profile` field".to_owned())
        })?;

    let handle = init(default_client_config(1, Vec::new()))?;
    let res = conformance_run(&handle, "", fixture_json);
    handle_release(handle);
    let verdict = res?;

    let expected_match = verify_fixture_expected(&doc, &verdict)?;

    let mut env = envelope_from_conformance(
        "run-fixture",
        profile,
        &verdict.fixture_id,
        verdict.status,
        verdict.reason,
        verdict.final_state.as_deref(),
    )?;

    if let Some(matched) = expected_match {
        env.summary
            .insert("expected_match".to_owned(), serde_json::json!(matched));
    }
    populate_redacted_fixture_summary(&doc, profile, &mut env);
    Ok(env)
}

/// Convert a conformance verdict into a rule-compliant `MockEnvelope` (Rules 1–7).
pub(crate) fn envelope_from_conformance(
    operation: &str,
    profile: &str,
    fixture_id: &str,
    status: VerifierStatus,
    reason: Option<SdkErrorCode>,
    final_state: Option<&str>,
) -> Result<MockEnvelope, RefAppError> {
    let mut env = MockEnvelope::new(operation);
    env.fixture_id = Some(fixture_id.to_owned());
    env.profile = Some(profile.to_owned());
    env.provisional_notice = provisional_notice_for(reason, Some(profile));

    match profile {
        "R0-arithmetic" => {
            if status == VerifierStatus::Valid {
                // Rule 6: NEVER emit status: VALID on arithmetic-only path.
                env.status = None;
                env.arithmetic_gate = Some("PASS".to_owned());
                env.checks_passed.push("mock_r0_arithmetic".to_owned());
                env.blocking_decisions = vec!["D1".to_owned(), "D3".to_owned(), "D4".to_owned()];
                env.gate_pending = vec![
                    "D1-eligible-set-completeness".to_owned(),
                    "D3-cryptographic-verification".to_owned(),
                    "D4-canonical-wire".to_owned(),
                ];
                env.disclosures.push(
                    "R0 arithmetic pass only (arithmetic_gate: PASS); not a cryptographic VALID proof."
                        .to_owned(),
                );
            } else {
                env.status = MockVerifierStatus::from_sdk_non_passing(status);
                env.reason = reason.map(|r| r.as_str().to_owned());
            }
        }
        "P05-lifecycle" | "CR-COM-retention" => {
            // Rule 7: lifecycle/retention results NEVER print under `status`.
            env.status = None;
            match status {
                VerifierStatus::Continue => {
                    env.lifecycle_gate = Some("CONTINUE".to_owned());
                    env.final_state = final_state.map(str::to_owned);
                    if profile == "P05-lifecycle" {
                        env.blocking_decisions = vec!["D5".to_owned()];
                        env.gate_pending = vec!["D5-revocation-and-freshness-policy".to_owned()];
                        env.disclosures.push(
                            "CONTINUE is a fixture-only lifecycle gate status, not a verifier outcome; verifier mapping remains GAP-R pending D5."
                                .to_owned(),
                        );
                    } else {
                        env.blocking_decisions = vec!["D3".to_owned(), "D5".to_owned()];
                        env.gate_pending = vec![
                            "D3-cryptographic-verification".to_owned(),
                            "D5-revocation-and-freshness-policy".to_owned(),
                        ];
                        env.disclosures.push(
                            "Local-only erasure: CR-COM-001 local retention transitions do not guarantee remote deletion or forensic erasure."
                                .to_owned(),
                        );
                    }
                }
                VerifierStatus::Invalid => {
                    env.lifecycle_gate = Some("INVALID".to_owned());
                    env.reason = reason.map(|r| r.as_str().to_owned());
                }
                _ => {
                    return Err(RefAppError::SafetyGuardViolation(
                        "unexpected lifecycle/retention verdict status",
                    ));
                }
            }
        }
        "P10-pipeline" | "P06-version-gate" | "P02-policy-binding" | "P02-freshness" => {
            if status == VerifierStatus::Continue {
                // Rule 7 / roadmap: CONTINUE never appears in `status`.
                env.status = None;
                env.pipeline_gate = Some("CONTINUE".to_owned());
                env.blocking_decisions = vec!["D3".to_owned(), "D4".to_owned()];
                env.gate_pending = vec![
                    "D3-cryptographic-verification".to_owned(),
                    "D4-canonical-wire".to_owned(),
                ];
                env.disclosures.push(
                    "Noncryptographic gate CONTINUE only; full cryptographic verification remains blocked by D3 and D4."
                        .to_owned(),
                );
            } else {
                env.status = MockVerifierStatus::from_sdk_non_passing(status);
                env.reason = reason.map(|r| r.as_str().to_owned());
            }
        }
        "P11-diversity-confidence" => {
            if status == VerifierStatus::Continue {
                // Rule 7: CONTINUE never appears in `status`, NEVER `status: VALID`.
                env.status = None;
                env.diversity_gate = Some("CONTINUE".to_owned());
                env.checks_passed
                    .push("mock_p11_diversity_confidence".to_owned());
                env.blocking_decisions = vec!["D1".to_owned(), "D3".to_owned(), "D4".to_owned()];
                env.gate_pending = vec![
                    "D1-eligible-set-completeness".to_owned(),
                    "D3-cryptographic-verification".to_owned(),
                    "D4-canonical-wire".to_owned(),
                ];
                env.disclosures.push(
                    "PROVISIONAL P11 diversity gate CONTINUE only (never VALID); candidate metrics are not calibrated fraud probabilities and do not prove non-collusion."
                        .to_owned(),
                );
            } else {
                env.status = MockVerifierStatus::from_sdk_non_passing(status);
                env.reason = reason.map(|r| r.as_str().to_owned());
            }
        }
        "P13-claim-scope" => {
            if status == VerifierStatus::Continue {
                // Rule 7: CONTINUE never appears in `status`, NEVER `status: VALID`.
                env.status = None;
                env.pipeline_gate = Some("CONTINUE".to_owned());
                env.checks_passed.push("mock_p13_claim_scope".to_owned());
                env.blocking_decisions = vec!["D1".to_owned(), "D3".to_owned(), "D4".to_owned()];
                env.gate_pending = vec![
                    "D1-eligible-set-completeness".to_owned(),
                    "D3-cryptographic-verification".to_owned(),
                    "D4-canonical-wire".to_owned(),
                ];
                env.disclosures.push(
                    "PROVISIONAL P13 claim-scope gate CONTINUE only (never VALID); local metadata checksum does not prove cryptographic authenticity or complete-set inclusion (D1/D3/D4/OD-C9 open)."
                        .to_owned(),
                );
            } else {
                env.status = MockVerifierStatus::from_sdk_non_passing(status);
                env.reason = reason.map(|r| r.as_str().to_owned());
            }
        }
        _ => {
            return Err(RefAppError::InvalidInput(format!(
                "unsupported fixture profile `{profile}`"
            )));
        }
    }

    Ok(env)
}

fn verify_fixture_expected(
    doc: &StrictJson,
    verdict: &cipherrep_sdk::ConformanceResult,
) -> Result<Option<bool>, RefAppError> {
    let Some(exp) = doc.get("expected") else {
        return Ok(None);
    };
    let Some(exp_status) = exp.get("status").and_then(StrictJson::as_str) else {
        return Err(RefAppError::InvalidInput(
            "fixture `expected` block missing string `status`".to_owned(),
        ));
    };
    let exp_reason = exp.get("reason").and_then(StrictJson::as_str);
    let exp_final = exp.get("final_state").and_then(StrictJson::as_str);

    let got_status = verdict.status.as_str();
    let got_reason = verdict.reason.map(SdkErrorCode::as_str);
    let got_final = verdict.final_state.as_deref();

    if got_status != exp_status || got_reason != exp_reason || got_final != exp_final {
        return Err(RefAppError::ExpectationMismatch(format!(
            "fixture `{}` expected ({exp_status}, {exp_reason:?}, {exp_final:?}) but SDK returned ({got_status}, {got_reason:?}, {got_final:?})",
            verdict.fixture_id
        )));
    }
    Ok(Some(true))
}

/// Populate strictly privacy-redacted metadata from a fixture document.
///
/// NEVER copies `ratings` arrays, `counterparty_id` values, `challenge_id`, or `seen_challenges`.
fn populate_redacted_fixture_summary(doc: &StrictJson, profile: &str, env: &mut MockEnvelope) {
    let Some(input) = doc.get("input") else {
        return;
    };
    match profile {
        "R0-arithmetic" => {
            if let Some(arr) = input.get("ratings").and_then(StrictJson::as_array) {
                env.summary
                    .insert("rating_count".to_owned(), serde_json::json!(arr.len()));
            }
            if let Some(t) = input.get("threshold").and_then(StrictJson::as_int) {
                env.summary
                    .insert("threshold".to_owned(), serde_json::json!(t));
            }
            if let Some(m) = input.get("minimum_count").and_then(StrictJson::as_int) {
                env.summary
                    .insert("minimum_count".to_owned(), serde_json::json!(m));
            }
        }
        "P05-lifecycle" => {
            if let Some(m) = input.get("machine").and_then(StrictJson::as_str) {
                env.summary
                    .insert("machine".to_owned(), serde_json::json!(m));
            }
            if let Some(ev) = input.get("events").and_then(StrictJson::as_array) {
                env.summary
                    .insert("event_count".to_owned(), serde_json::json!(ev.len()));
            }
        }
        "P10-pipeline" => {
            if let Some(arith) = input.get("arithmetic") {
                if let Some(arr) = arith.get("ratings").and_then(StrictJson::as_array) {
                    env.summary
                        .insert("rating_count".to_owned(), serde_json::json!(arr.len()));
                }
                if let Some(t) = arith.get("threshold").and_then(StrictJson::as_int) {
                    env.summary
                        .insert("threshold".to_owned(), serde_json::json!(t));
                }
                if let Some(m) = arith.get("minimum_count").and_then(StrictJson::as_int) {
                    env.summary
                        .insert("minimum_count".to_owned(), serde_json::json!(m));
                }
            }
            if let Some(lc) = input.get("lifecycle").and_then(StrictJson::as_array) {
                env.summary.insert(
                    "lifecycle_trace_count".to_owned(),
                    serde_json::json!(lc.len()),
                );
            }
        }
        "CR-COM-retention" => {
            if let Some(rc) = input.get("record_class").and_then(StrictJson::as_str) {
                env.summary
                    .insert("record_class".to_owned(), serde_json::json!(rc));
            }
            if let Some(act) = input.get("requested_action").and_then(StrictJson::as_str) {
                env.summary
                    .insert("requested_action".to_owned(), serde_json::json!(act));
            }
        }
        "P11-diversity-confidence" => {
            if let Some(arr) = input.get("contributions").and_then(StrictJson::as_array) {
                env.summary.insert(
                    "contribution_count".to_owned(),
                    serde_json::json!(arr.len()),
                );
            }
            if let Some(pol) = input.get("policy") {
                for key in [
                    "min_unique_counterparties",
                    "repeat_k",
                    "min_repeat_counterparties",
                    "per_counterparty_cap",
                    "min_saturated_depth",
                    "min_total_ratings",
                ] {
                    if let Some(val) = pol.get(key).and_then(StrictJson::as_int) {
                        env.summary.insert(key.to_owned(), serde_json::json!(val));
                    }
                }
            }
        }
        "P13-claim-scope" => {
            if let Some(arr) = input.get("contributions").and_then(StrictJson::as_array) {
                env.summary.insert(
                    "contribution_count".to_owned(),
                    serde_json::json!(arr.len()),
                );
            }
            if let Some(decl) = input.get("declared") {
                if let Some(cnt) = decl.get("expected_count").and_then(StrictJson::as_int) {
                    env.summary
                        .insert("expected_count".to_owned(), serde_json::json!(cnt));
                }
                if let Some(iss) = decl.get("accepted_issuers").and_then(StrictJson::as_array) {
                    env.summary.insert(
                        "accepted_issuer_count".to_owned(),
                        serde_json::json!(iss.len()),
                    );
                }
            }
        }
        _ => {}
    }
}

/// Evaluate mock R0 ratings against a local policy JSON document strictly through `cipherrep-sdk`.
///
/// Privacy rule: never logs the raw `ratings` array; emits only `rating_count`, `threshold`,
/// and `minimum_count`.
///
/// # Errors
/// Returns [`RefAppError`] on malformed policy/input JSON or SDK validation failure.
pub fn run_check_str(
    policy_json: &str,
    input_json: &str,
    supported_major: i64,
) -> Result<MockEnvelope, RefAppError> {
    let max_bytes = usize::try_from(DEFAULT_MAX_INPUT_BYTES).unwrap_or(1024 * 1024);
    if policy_json.len() > max_bytes || input_json.len() > max_bytes {
        return Err(RefAppError::InvalidInput(format!(
            "check input exceeds maximum allowed input size ({max_bytes} bytes)"
        )));
    }
    let handle = init(default_client_config(supported_major, Vec::new()))?;
    let policy = match load_policy(&handle, policy_json) {
        Ok(p) => p,
        Err(err) => {
            handle_release(handle);
            return Err(RefAppError::Sdk(err));
        }
    };

    let input_doc = match parse_strict_json(input_json) {
        Ok(d) => d,
        Err(msg) => {
            policy_release(policy);
            handle_release(handle);
            return Err(RefAppError::InvalidInput(msg.to_owned()));
        }
    };

    if !input_doc.has_only_keys(&["ratings", "label"]) {
        policy_release(policy);
        handle_release(handle);
        return Err(RefAppError::InvalidInput(
            "check input must be a JSON object with `ratings` (and optional `label`)".to_owned(),
        ));
    }

    let Some(ratings_arr) = input_doc.get("ratings").and_then(StrictJson::as_array) else {
        policy_release(policy);
        handle_release(handle);
        return Err(RefAppError::InvalidInput(
            "check input missing `ratings` array".to_owned(),
        ));
    };

    let mut ratings = Vec::with_capacity(ratings_arr.len());
    for item in ratings_arr {
        let Some(val) = item.as_int() else {
            policy_release(policy);
            handle_release(handle);
            return Err(RefAppError::InvalidInput(
                "every entry in `ratings` must be an exact I-JSON safe integer".to_owned(),
            ));
        };
        ratings.push(val);
    }

    let input_label = match input_doc.get("label") {
        None => None,
        Some(StrictJson::Str(s)) if !s.is_empty() => Some(s.clone()),
        Some(_) => {
            policy_release(policy);
            handle_release(handle);
            return Err(RefAppError::InvalidInput(
                "optional `label` must be a non-empty string".to_owned(),
            ));
        }
    };

    let policy_id = policy.policy_id().to_owned();
    let domain_id = policy.domain_id().to_owned();
    let audience_id = policy.audience_id().to_owned();
    let threshold = policy.threshold();
    let minimum_count = policy.minimum_count();

    let eval_res = evaluate_policy(&handle, &policy, &ratings);
    policy_release(policy);
    handle_release(handle);
    let outcome = eval_res?;

    let mut env = MockEnvelope::new("check");
    env.profile = Some("R0-arithmetic".to_owned());
    env.provisional_notice = provisional_notice_for(outcome.reason, Some("R0-arithmetic"));

    if outcome.status == VerifierStatus::Valid {
        // Rule 6: arithmetic-only pass emits `arithmetic_gate: PASS` and `status: null`.
        env.status = None;
        env.arithmetic_gate = Some("PASS".to_owned());
        env.checks_passed = outcome.checks_passed;
        env.blocking_decisions = vec!["D1".to_owned(), "D3".to_owned(), "D4".to_owned()];
        env.gate_pending = vec![
            "D1-eligible-set-completeness".to_owned(),
            "D3-cryptographic-verification".to_owned(),
            "D4-canonical-wire".to_owned(),
        ];
        env.disclosures.push(
            "MOCK R0 arithmetic gate passed; does not prove completeness, eligibility, or cryptographic validity."
                .to_owned(),
        );
    } else {
        env.status = MockVerifierStatus::from_sdk_non_passing(outcome.status);
        env.reason = outcome.reason.map(|r| r.as_str().to_owned());
    }

    // Privacy rule: emit counts and thresholds only, NEVER the raw `ratings` array.
    env.summary
        .insert("policy_id".to_owned(), serde_json::json!(policy_id));
    env.summary
        .insert("domain_id".to_owned(), serde_json::json!(domain_id));
    env.summary
        .insert("audience_id".to_owned(), serde_json::json!(audience_id));
    env.summary
        .insert("rating_count".to_owned(), serde_json::json!(ratings.len()));
    env.summary
        .insert("threshold".to_owned(), serde_json::json!(threshold));
    env.summary
        .insert("minimum_count".to_owned(), serde_json::json!(minimum_count));
    if let Some(lbl) = input_label {
        env.summary
            .insert("input_label".to_owned(), serde_json::json!(lbl));
    }

    Ok(env)
}

/// Evaluate a full P10 noncryptographic verification pipeline JSON document strictly through
/// `cipherrep-sdk::evaluate_pipeline`.
///
/// Accepts either a standalone pipeline input object (`version`, `policy`, `freshness`,
/// optional `lifecycle`, `arithmetic`) or a `P10-pipeline` fixture document wrapping `input`.
/// Never logs raw `ratings`, `challenge_id`, or `seen_challenges`.
///
/// # Errors
/// Returns [`RefAppError`] on malformed JSON, missing required fields, or SDK error.
pub fn run_pipeline_str(pipeline_json: &str) -> Result<MockEnvelope, RefAppError> {
    let max_bytes = usize::try_from(DEFAULT_MAX_INPUT_BYTES).unwrap_or(1024 * 1024);
    if pipeline_json.len() > max_bytes {
        return Err(RefAppError::InvalidInput(format!(
            "pipeline input exceeds maximum allowed input size ({max_bytes} bytes)"
        )));
    }
    let root = parse_strict_json(pipeline_json)
        .map_err(|msg| RefAppError::InvalidInput(msg.to_owned()))?;

    let (fixture_id, input_obj) = match root.get("input") {
        Some(inner) => {
            if let Some(prof) = root.get("profile").and_then(StrictJson::as_str)
                && prof != "P10-pipeline"
            {
                return Err(RefAppError::InvalidInput(format!(
                    "pipeline input fixture has profile `{prof}`, expected `P10-pipeline`"
                )));
            }
            let fid = root
                .get("fixture_id")
                .and_then(StrictJson::as_str)
                .map(str::to_owned);
            (fid, inner)
        }
        None => (None, &root),
    };

    if !input_obj.has_only_keys(&["version", "policy", "freshness", "lifecycle", "arithmetic"]) {
        return Err(RefAppError::InvalidInput(
            "pipeline input object contains unexpected keys or is not an object".to_owned(),
        ));
    }

    // 1. Version section
    let version = require_closed_obj(input_obj, "version", &["local", "message"])?;
    let local = require_closed_obj(version, "local", &["major", "known_critical"])?;
    let message = require_closed_obj(version, "message", &["major", "minor", "critical"])?;
    let local_major = require_int(local, "major")?;
    let known_critical = optional_str_list(local, "known_critical")?;
    let msg_major = require_int(message, "major")?;
    let msg_minor = require_int(message, "minor")?;
    let msg_critical = require_str_list(message, "critical")?;

    // 2. Policy section
    let policy_sec = require_closed_obj(input_obj, "policy", &["verifier", "presentation"])?;
    let pv = require_closed_obj(
        policy_sec,
        "verifier",
        &["policy_id", "domain_id", "allowed_suites", "audience_id"],
    )?;
    let pp = require_closed_obj(
        policy_sec,
        "presentation",
        &["policy_id", "domain_id", "suite_id", "audience_id"],
    )?;
    let v_policy_id = require_str(pv, "policy_id")?;
    let v_domain_id = require_str(pv, "domain_id")?;
    let v_audience_id = require_str(pv, "audience_id")?;
    let allowed_suites = require_str_list(pv, "allowed_suites")?;

    let presented_binding = PresentedBindingInput {
        policy_id: require_str(pp, "policy_id")?.to_owned(),
        domain_id: require_str(pp, "domain_id")?.to_owned(),
        suite_id: require_str(pp, "suite_id")?.to_owned(),
        audience_id: require_str(pp, "audience_id")?.to_owned(),
    };

    // 3. Freshness section
    let freshness =
        require_closed_obj(input_obj, "freshness", &["now", "verifier", "presentation"])?;
    let now = require_int(freshness, "now")?;
    let fv = require_closed_obj(
        freshness,
        "verifier",
        &["max_snapshot_age", "seen_challenges"],
    )?;
    let fp = require_closed_obj(
        freshness,
        "presentation",
        &["issued_at", "expires_at", "snapshot_time", "challenge_id"],
    )?;
    let max_snapshot_age = require_int(fv, "max_snapshot_age")?;
    let seen_challenges = require_str_list(fv, "seen_challenges")?;
    let presentation = FreshnessPresentation {
        issued_at: require_int(fp, "issued_at")?,
        expires_at: require_int(fp, "expires_at")?,
        snapshot_time: require_int(fp, "snapshot_time")?,
        challenge_id: require_str(fp, "challenge_id")?.to_owned(),
    };

    // 4. Optional lifecycle traces
    let mut lifecycle_traces = Vec::new();
    if let Some(lc_val) = input_obj.get("lifecycle") {
        let Some(entries) = lc_val.as_array() else {
            return Err(RefAppError::InvalidInput(
                "pipeline `lifecycle` field must be an array".to_owned(),
            ));
        };
        for entry in entries {
            if !entry.has_only_keys(&["machine", "events"]) {
                return Err(RefAppError::InvalidInput(
                    "pipeline lifecycle entry contains unexpected keys or is not an object"
                        .to_owned(),
                ));
            }
            let machine_str = require_str(entry, "machine")?;
            let Some(machine) = LifecycleMachine::from_label(machine_str) else {
                return Err(RefAppError::InvalidInput(format!(
                    "unknown lifecycle machine `{machine_str}`"
                )));
            };
            let events = require_str_list(entry, "events")?;
            lifecycle_traces.push(PipelineLifecycleTrace { machine, events });
        }
    }

    // 5. Arithmetic section
    let arith = require_closed_obj(
        input_obj,
        "arithmetic",
        &["ratings", "threshold", "minimum_count"],
    )?;
    let threshold = require_int(arith, "threshold")?;
    let minimum_count = require_int(arith, "minimum_count")?;
    let Some(ratings_arr) = arith.get("ratings").and_then(StrictJson::as_array) else {
        return Err(RefAppError::InvalidInput(
            "pipeline `arithmetic.ratings` must be an array".to_owned(),
        ));
    };
    let mut ratings = Vec::with_capacity(ratings_arr.len());
    for item in ratings_arr {
        let Some(r) = item.as_int() else {
            return Err(RefAppError::InvalidInput(
                "every entry in `arithmetic.ratings` must be an exact I-JSON safe integer"
                    .to_owned(),
            ));
        };
        ratings.push(r);
    }

    let handle = init(default_client_config(local_major, known_critical))?;
    let verifier_policy_json = serde_json::json!({
        "policy_id": v_policy_id,
        "domain_id": v_domain_id,
        "audience_id": v_audience_id,
        "allowed_suites": allowed_suites,
        "threshold": threshold,
        "minimum_count": minimum_count,
        "max_snapshot_age": max_snapshot_age,
        "protocol_major": local_major,
    })
    .to_string();

    let policy = match load_policy(&handle, &verifier_policy_json) {
        Ok(p) => p,
        Err(err) => {
            handle_release(handle);
            return Err(RefAppError::Sdk(err));
        }
    };

    let rating_count = ratings.len();
    let lifecycle_trace_count = lifecycle_traces.len();
    let pipeline_input = PipelineInput {
        version: VersionClaim {
            major: msg_major,
            minor: msg_minor,
            critical_fields: msg_critical,
        },
        presented_binding,
        presentation,
        now,
        lifecycle_traces,
        ratings,
    };
    let store = VecReplayStore(seen_challenges);

    let eval_res = evaluate_pipeline(&handle, &policy, &pipeline_input, &store);
    policy_release(policy);
    handle_release(handle);
    let outcome = eval_res?;

    let mut env = MockEnvelope::new("pipeline");
    env.fixture_id = fixture_id;
    env.profile = Some("P10-pipeline".to_owned());
    env.provisional_notice = provisional_notice_for(outcome.reason, Some("P10-pipeline"));

    if outcome.status == VerifierStatus::Continue {
        env.status = None;
        env.pipeline_gate = Some("CONTINUE".to_owned());
        env.checks_passed = outcome.checks_passed;
        env.blocking_decisions = vec!["D3".to_owned(), "D4".to_owned()];
        env.gate_pending = vec![
            "D3-cryptographic-verification".to_owned(),
            "D4-canonical-wire".to_owned(),
        ];
        env.disclosures.push(
            "All noncryptographic P10 gates returned CONTINUE (never VALID); cryptographic verification and canonical wire checks remain blocked by D3 and D4."
                .to_owned(),
        );
    } else {
        env.status = MockVerifierStatus::from_sdk_non_passing(outcome.status);
        env.reason = outcome.reason.map(|r| r.as_str().to_owned());
    }

    // Privacy rule: emit counts and policy metadata only; NEVER raw ratings or challenge IDs.
    env.summary
        .insert("policy_id".to_owned(), serde_json::json!(v_policy_id));
    env.summary
        .insert("domain_id".to_owned(), serde_json::json!(v_domain_id));
    env.summary
        .insert("audience_id".to_owned(), serde_json::json!(v_audience_id));
    env.summary
        .insert("rating_count".to_owned(), serde_json::json!(rating_count));
    env.summary
        .insert("threshold".to_owned(), serde_json::json!(threshold));
    env.summary
        .insert("minimum_count".to_owned(), serde_json::json!(minimum_count));
    env.summary.insert(
        "lifecycle_trace_count".to_owned(),
        serde_json::json!(lifecycle_trace_count),
    );

    Ok(env)
}

/// Evaluate a P11 relationship-diversity and native-issuance JSON document strictly through
/// `cipherrep-sdk::evaluate_diversity`.
///
/// Accepts either a standalone `P11-diversity-confidence` input object (`policy`, `contributions`)
/// or a `P11-diversity-confidence` fixture document wrapping `input`.
/// Privacy rule: never logs raw `counterparty_id` values or individual ratings; emits only
/// candidate aggregate counts (`unique_counterparties`, `repeat_counterparties`,
/// `saturated_depth`, `total_ratings`), `contribution_count`, and policy thresholds.
///
/// # Errors
/// Returns [`RefAppError`] on oversized input, malformed I-JSON, unknown/missing fields, unknown
/// provenance label, or SDK error.
pub fn run_diversity_str(diversity_json: &str) -> Result<MockEnvelope, RefAppError> {
    let max_bytes = usize::try_from(DEFAULT_MAX_INPUT_BYTES).unwrap_or(1024 * 1024);
    if diversity_json.len() > max_bytes {
        return Err(RefAppError::InvalidInput(format!(
            "diversity input exceeds maximum allowed input size ({max_bytes} bytes)"
        )));
    }
    let root = parse_strict_json(diversity_json)
        .map_err(|msg| RefAppError::InvalidInput(msg.to_owned()))?;

    let (fixture_id, input_obj) = match root.get("input") {
        Some(inner) => {
            if let Some(prof) = root.get("profile").and_then(StrictJson::as_str)
                && prof != "P11-diversity-confidence"
            {
                return Err(RefAppError::InvalidInput(format!(
                    "diversity input fixture has profile `{prof}`, expected `P11-diversity-confidence`"
                )));
            }
            let fid = root
                .get("fixture_id")
                .and_then(StrictJson::as_str)
                .map(str::to_owned);
            (fid, inner)
        }
        None => (None, &root),
    };

    if !input_obj.has_only_keys(&["policy", "contributions"]) {
        return Err(RefAppError::InvalidInput(
            "diversity input object contains unexpected keys or is not an object".to_owned(),
        ));
    }

    let pol = require_closed_obj(
        input_obj,
        "policy",
        &[
            "min_unique_counterparties",
            "repeat_k",
            "min_repeat_counterparties",
            "per_counterparty_cap",
            "min_saturated_depth",
            "min_total_ratings",
        ],
    )?;
    let policy = DiversityPolicy {
        min_unique_counterparties: require_int(pol, "min_unique_counterparties")?,
        repeat_k: require_int(pol, "repeat_k")?,
        min_repeat_counterparties: require_int(pol, "min_repeat_counterparties")?,
        per_counterparty_cap: require_int(pol, "per_counterparty_cap")?,
        min_saturated_depth: require_int(pol, "min_saturated_depth")?,
        min_total_ratings: require_int(pol, "min_total_ratings")?,
    };

    let Some(items) = input_obj
        .get("contributions")
        .and_then(StrictJson::as_array)
    else {
        return Err(RefAppError::InvalidInput(
            "diversity `contributions` field must be an array".to_owned(),
        ));
    };
    let mut contributions = Vec::with_capacity(items.len());
    for item in items {
        if !item.has_only_keys(&["counterparty_id", "rating", "provenance"]) {
            return Err(RefAppError::InvalidInput(
                "diversity contribution entry contains unexpected keys or is not an object"
                    .to_owned(),
            ));
        }
        let counterparty_id = require_str(item, "counterparty_id")?.to_owned();
        let rating = require_int(item, "rating")?;
        let prov_str = require_str(item, "provenance")?;
        let Some(provenance) = Provenance::from_label(prov_str) else {
            return Err(RefAppError::InvalidInput(
                "contribution `provenance` must be one of `native`, `imported`, `legacy`, `external`, or `wrapped`"
                    .to_owned(),
            ));
        };
        contributions.push(DiversityContribution {
            counterparty_id,
            rating,
            provenance,
        });
    }

    let contribution_count = contributions.len();
    let handle = init(default_client_config(1, Vec::new()))?;
    let eval_res = evaluate_diversity(&handle, &contributions, &policy);
    handle_release(handle);
    let outcome = eval_res?;

    let mut env = MockEnvelope::new("diversity");
    env.fixture_id = fixture_id;
    env.profile = Some("P11-diversity-confidence".to_owned());
    env.provisional_notice =
        provisional_notice_for(outcome.reason, Some("P11-diversity-confidence"));

    if outcome.status == VerifierStatus::Continue {
        // Rule 7: CONTINUE never appears in `status`, NEVER `status: VALID`.
        env.status = None;
        env.diversity_gate = Some("CONTINUE".to_owned());
        env.checks_passed
            .push("mock_p11_diversity_confidence".to_owned());
        env.blocking_decisions = vec!["D1".to_owned(), "D3".to_owned(), "D4".to_owned()];
        env.gate_pending = vec![
            "D1-eligible-set-completeness".to_owned(),
            "D3-cryptographic-verification".to_owned(),
            "D4-canonical-wire".to_owned(),
        ];
        env.disclosures.push(
            "PROVISIONAL P11 diversity gate CONTINUE only (never VALID); candidate metrics are not calibrated fraud probabilities and do not prove non-collusion."
                .to_owned(),
        );
    } else {
        env.status = MockVerifierStatus::from_sdk_non_passing(outcome.status);
        env.reason = outcome.reason.map(|r| r.as_str().to_owned());
    }

    // Privacy rule: emit aggregate counts and thresholds only; NEVER raw counterparty_id or ratings.
    env.summary.insert(
        "contribution_count".to_owned(),
        serde_json::json!(contribution_count),
    );
    env.summary.insert(
        "min_unique_counterparties".to_owned(),
        serde_json::json!(policy.min_unique_counterparties),
    );
    env.summary
        .insert("repeat_k".to_owned(), serde_json::json!(policy.repeat_k));
    env.summary.insert(
        "min_repeat_counterparties".to_owned(),
        serde_json::json!(policy.min_repeat_counterparties),
    );
    env.summary.insert(
        "per_counterparty_cap".to_owned(),
        serde_json::json!(policy.per_counterparty_cap),
    );
    env.summary.insert(
        "min_saturated_depth".to_owned(),
        serde_json::json!(policy.min_saturated_depth),
    );
    env.summary.insert(
        "min_total_ratings".to_owned(),
        serde_json::json!(policy.min_total_ratings),
    );
    env.summary.insert(
        "unique_counterparties".to_owned(),
        serde_json::json!(outcome.unique_counterparties),
    );
    env.summary.insert(
        "repeat_counterparties".to_owned(),
        serde_json::json!(outcome.repeat_counterparties),
    );
    env.summary.insert(
        "saturated_depth".to_owned(),
        serde_json::json!(outcome.saturated_depth),
    );
    env.summary.insert(
        "total_ratings".to_owned(),
        serde_json::json!(outcome.total_ratings),
    );

    Ok(env)
}

/// Evaluate CR-COM-001 messaging retention vs `ReputationEvidence` preservation via
/// `cipherrep-sdk::evaluate_retention`.
///
/// # Errors
/// Returns [`RefAppError`] if SDK initialization or evaluation fails.
pub fn run_messaging_demo(
    input: RetentionInput,
    cli_action_label: &str,
) -> Result<MockEnvelope, RefAppError> {
    let handle = init(default_client_config(1, Vec::new()))?;
    let res = evaluate_retention(&handle, &input);
    handle_release(handle);
    let retention = res?;

    let mut env = MockEnvelope::new("messaging-demo");
    env.profile = Some("CR-COM-retention".to_owned());
    env.status = None; // Rule 7: lifecycle/retention results never print under `status`.
    env.provisional_notice = provisional_notice_for(retention.reason, Some("CR-COM-retention"));

    match retention.status {
        VerifierStatus::Continue => {
            env.lifecycle_gate = Some("CONTINUE".to_owned());
            env.final_state = retention.state.map(|s| s.as_str().to_owned());
        }
        VerifierStatus::Invalid => {
            env.lifecycle_gate = Some("INVALID".to_owned());
            env.reason = retention.reason.map(|r| r.as_str().to_owned());
        }
        _ => {
            return Err(RefAppError::SafetyGuardViolation(
                "unexpected retention status returned by cipherrep-sdk",
            ));
        }
    }

    env.blocking_decisions = vec!["D3".to_owned(), "D5".to_owned()];
    env.gate_pending = vec![
        "D3-cryptographic-verification".to_owned(),
        "D5-revocation-and-freshness-policy".to_owned(),
    ];
    env.disclosures = vec![
        "Local-only erasure: conversational message expiry and purge operate strictly on local copies and cannot force remote deletion, prevent prior capture/screenshots by a peer, or guarantee forensic erasure on storage media."
            .to_owned(),
        "CR-COM-001 evidence separation: ReputationEvidence records (signed ratings, aggregate snapshots, dispute and recovery evidence) are strictly preserved and can never be silently expired or purged by conversational expiry timers."
            .to_owned(),
        "Noncryptographic Stage R-B posture: no transport encryption or forward-secrecy ratchet is active here (blocked by D3)."
            .to_owned(),
    ];

    let policy_label = match input.policy {
        ExpiryPolicy::NoExpiry => "no-expiry".to_owned(),
        ExpiryPolicy::AfterSend { ttl } => format!("after-send:{ttl}"),
        ExpiryPolicy::AfterRead { ttl } => format!("after-read:{ttl}"),
    };
    // A message outcome says nothing about the separate evidence ledger.
    let evidence_preserved = input.record_class == RecordClass::ReputationEvidence
        && match input.requested_action {
            RetentionAction::Evaluate => {
                retention.status == VerifierStatus::Continue
                    && retention.state == Some(RetentionState::Retained)
                    && retention.reason.is_none()
            }
            RetentionAction::Purge => {
                retention.status == VerifierStatus::Invalid
                    && retention.reason == Some(SdkErrorCode::PolicyMismatch)
                    && retention.state.is_none()
            }
        };

    env.summary.insert(
        "record_class".to_owned(),
        serde_json::json!(input.record_class.as_str()),
    );
    env.summary
        .insert("policy".to_owned(), serde_json::json!(policy_label));
    env.summary
        .insert("sent_at".to_owned(), serde_json::json!(input.sent_at));
    env.summary
        .insert("read_at".to_owned(), serde_json::json!(input.read_at));
    env.summary
        .insert("now".to_owned(), serde_json::json!(input.now));
    env.summary.insert(
        "requested_action".to_owned(),
        serde_json::json!(cli_action_label),
    );
    env.summary.insert(
        "sdk_action".to_owned(),
        serde_json::json!(input.requested_action.as_str()),
    );
    env.summary.insert(
        "evidence_preserved".to_owned(),
        serde_json::json!(evidence_preserved),
    );

    Ok(env)
}

/// Validate opaque `domain_id` and `audience_id` binding through `cipherrep-sdk` and emit an
/// explicit selective-disclosure & non-unlinkability disclosure (D5 open).
///
/// # Errors
/// Returns [`RefAppError`] if `domain_id` or `audience_id` is rejected by `cipherrep-sdk`.
pub fn run_pseudonym_preview(
    domain_id: &str,
    audience_id: &str,
) -> Result<MockEnvelope, RefAppError> {
    let handle = init(default_client_config(1, Vec::new()))?;
    let policy_json = serde_json::json!({
        "policy_id": "mock-pseudonym-preview-v0",
        "domain_id": domain_id,
        "audience_id": audience_id,
        "allowed_suites": ["mock-suite-preview"],
        "threshold": 0,
        "minimum_count": 1,
        "max_snapshot_age": 0,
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

    let matched_binding = PresentedBindingInput {
        policy_id: "mock-pseudonym-preview-v0".to_owned(),
        domain_id: domain_id.to_owned(),
        suite_id: "mock-suite-preview".to_owned(),
        audience_id: audience_id.to_owned(),
    };
    let same_ctx = check_policy_binding(&handle, &policy, &matched_binding);

    let other_binding = PresentedBindingInput {
        policy_id: "mock-pseudonym-preview-v0".to_owned(),
        domain_id: domain_id.to_owned(),
        suite_id: "mock-suite-preview".to_owned(),
        audience_id: format!("{audience_id}::other-verifier"),
    };
    let cross_ctx = check_policy_binding(&handle, &policy, &other_binding);

    policy_release(policy);
    handle_release(handle);

    let same_res = same_ctx?;
    let cross_res = cross_ctx?;

    let mut env = MockEnvelope::new("pseudonym-preview");
    env.profile = Some("P02-policy-binding".to_owned());
    env.status = None;
    if same_res.status == VerifierStatus::Continue {
        env.pipeline_gate = Some("CONTINUE".to_owned());
        env.checks_passed = same_res.checks_passed;
    } else {
        env.status = MockVerifierStatus::from_sdk_non_passing(same_res.status);
        env.reason = same_res.reason.map(|r| r.as_str().to_owned());
    }
    env.gap = Some("GAP-R".to_owned());
    env.blocking_decisions = vec!["D3".to_owned(), "D4".to_owned(), "D5".to_owned()];
    env.gate_pending = vec![
        "D3-cryptographic-verification".to_owned(),
        "D4-canonical-wire".to_owned(),
        "D5-revocation-and-freshness-policy".to_owned(),
    ];
    env.provisional_notice = provisional_notice_for(cross_res.reason, Some("P02-policy-binding"));
    env.disclosures = vec![
        "Open owner decision D5: cross-verifier unlinkability is only a draft SHOULD goal (spec/protocol.md section 9), NOT an achieved property."
            .to_owned(),
        "Opaque domain_id and audience_id strings perform exact verifier binding checks only and do NOT guarantee unlinkability, anonymity, or correlation resistance."
            .to_owned(),
        "Selective disclosure boundary: Stage R-B is noncryptographic MOCK logic with no cryptographic pseudonym derivation, zero-knowledge proof, or hidden commitments (blocked by D3 and D4)."
            .to_owned(),
    ];

    env.summary
        .insert("domain_id".to_owned(), serde_json::json!(domain_id));
    env.summary
        .insert("audience_id".to_owned(), serde_json::json!(audience_id));
    env.summary.insert(
        "same_audience_binding_gate".to_owned(),
        serde_json::json!(same_res.status.as_str()),
    );
    env.summary.insert(
        "cross_audience_rejection".to_owned(),
        serde_json::json!(format!(
            "{} / {}",
            cross_res.status.as_str(),
            cross_res.reason.map_or("NONE", SdkErrorCode::as_str)
        )),
    );
    env.summary.insert(
        "unlinkability_guaranteed".to_owned(),
        serde_json::json!(false),
    );
    env.summary.insert(
        "pseudonym_derivation".to_owned(),
        serde_json::json!("not-implemented (blocked by D3, D4, D5)"),
    );

    Ok(env)
}

/// SDK contract version (`sdk/contracts/contract.v0.json`) reported by [`run_doctor`].
pub const SDK_CONTRACT_VERSION: &str = "0.2.0";

/// Verify a previously exported `refapp-mock-v0` JSON bundle and wrap the structured result in a
/// Stage R-B [`MockEnvelope`].
///
/// # Errors
/// Returns [`RefAppError`] if strict I-JSON parsing or anti-overclaim invariants fail.
pub fn run_verify_bundle_str(bundle_json: &str) -> Result<MockEnvelope, RefAppError> {
    let verified = verify_mock_bundle_json(bundle_json)?;
    let mut env = MockEnvelope::new("verify-bundle");
    env.status = None;
    env.checks_passed = vec![
        "strict_i_json".to_owned(),
        "mock_envelope_invariants".to_owned(),
        "anti_overclaim_guard".to_owned(),
    ];
    env.summary.insert(
        "valid_bundle".to_owned(),
        serde_json::json!(verified.valid_bundle),
    );
    env.summary.insert(
        "item_count".to_owned(),
        serde_json::json!(verified.item_count),
    );
    env.summary
        .insert("schema".to_owned(), serde_json::json!(verified.schema));
    env.summary
        .insert("mode".to_owned(), serde_json::json!(verified.mode));
    env.summary.insert(
        "banner_verified".to_owned(),
        serde_json::json!(verified.banner_verified),
    );
    env.summary.insert(
        "bundle_kind".to_owned(),
        serde_json::json!(verified.bundle_kind),
    );
    env.disclosures.push(
        "Bundle verification checks Stage R-B refapp-mock-v0 JSON invariants, mandatory MOCK banner, and anti-overclaim rules only; it performs NO cryptographic signature or proof verification."
            .to_owned(),
    );
    Ok(env)
}

/// Emit structured noncryptographic diagnostics, explicit capability inventory, open decision
/// gates (`D1`–`D5`, `UNLICENSED`), and non-goals without reading ambient environment, clock,
/// network, or filesystem.
#[must_use]
pub fn run_doctor() -> MockEnvelope {
    let mut env = MockEnvelope::new("doctor");
    env.status = None;
    env.blocking_decisions = vec![
        "D1".to_owned(),
        "D2".to_owned(),
        "D3".to_owned(),
        "D4".to_owned(),
        "D5".to_owned(),
        "UNLICENSED".to_owned(),
    ];
    env.gate_pending = vec![
        "D1-eligible-set-completeness".to_owned(),
        "D2-trust-model-and-custodians".to_owned(),
        "D3-cryptographic-verification".to_owned(),
        "D4-canonical-wire".to_owned(),
        "D5-revocation-and-freshness-policy".to_owned(),
        "L-license-selection-UNLICENSED".to_owned(),
    ];
    env.checks_passed = vec![
        "noncryptographic_boundary".to_owned(),
        "zero_ambient_capabilities".to_owned(),
        "atomic_explicit_out_ready".to_owned(),
    ];
    env.disclosures = vec![
        "Stage R-B is MOCK / NONCRYPTOGRAPHIC; no signatures, commitments, zero-knowledge proofs, or key material exist."
            .to_owned(),
        "Zero ambient capabilities: no network access, no ambient clock reads, no environment variable reads, and no default persistence (disk writes occur only to explicit --out <FILE> via atomic sibling temp + sync_all + rename)."
            .to_owned(),
        "Open decision gates D1-D5 and license status UNLICENSED block production or cryptographic claims."
            .to_owned(),
    ];
    env.summary
        .insert("schema".to_owned(), serde_json::json!(MOCK_SCHEMA));
    env.summary
        .insert("mode".to_owned(), serde_json::json!(MOCK_MODE));
    env.summary
        .insert("crypto".to_owned(), serde_json::json!(MOCK_CRYPTO));
    env.summary.insert(
        "sdk_contract_version".to_owned(),
        serde_json::json!(SDK_CONTRACT_VERSION),
    );
    env.summary.insert(
        "capabilities".to_owned(),
        serde_json::json!({
            "network": false,
            "ambient_clock": false,
            "ambient_env": false,
            "default_persistence": false,
            "atomic_explicit_out": true
        }),
    );
    env.summary.insert(
        "open_decision_gates".to_owned(),
        serde_json::json!(["D1", "D2", "D3", "D4", "D5", "UNLICENSED"]),
    );
    env.summary.insert(
        "non_goals".to_owned(),
        serde_json::json!([
            "Sybil resistance",
            "Global traffic analysis / network anonymity",
            "Rating truthfulness",
            "Production identity or cryptography"
        ]),
    );
    env
}

// Keep the standalone pipeline's nested input schema closed like the SDK P10 decoder.
fn require_closed_obj<'a>(
    obj: &'a StrictJson,
    key: &str,
    allowed: &[&str],
) -> Result<&'a StrictJson, RefAppError> {
    match obj.get(key) {
        Some(v @ StrictJson::Object(_)) if v.has_only_keys(allowed) => Ok(v),
        Some(StrictJson::Object(_)) => Err(RefAppError::InvalidInput(format!(
            "field `{key}` contains unexpected keys"
        ))),
        Some(_) => Err(RefAppError::InvalidInput(format!(
            "field `{key}` must be a JSON object"
        ))),
        None => Err(RefAppError::InvalidInput(format!(
            "missing required object field `{key}`"
        ))),
    }
}

fn require_str<'a>(obj: &'a StrictJson, key: &str) -> Result<&'a str, RefAppError> {
    match obj.get(key) {
        Some(StrictJson::Str(s)) => Ok(s.as_str()),
        Some(_) => Err(RefAppError::InvalidInput(format!(
            "field `{key}` must be a string"
        ))),
        None => Err(RefAppError::InvalidInput(format!(
            "missing required string field `{key}`"
        ))),
    }
}

fn require_int(obj: &StrictJson, key: &str) -> Result<i64, RefAppError> {
    match obj.get(key) {
        Some(StrictJson::Int(v)) => Ok(*v),
        Some(_) => Err(RefAppError::InvalidInput(format!(
            "field `{key}` must be an exact I-JSON safe integer"
        ))),
        None => Err(RefAppError::InvalidInput(format!(
            "missing required integer field `{key}`"
        ))),
    }
}

fn require_str_list(obj: &StrictJson, key: &str) -> Result<Vec<String>, RefAppError> {
    let Some(val) = obj.get(key) else {
        return Err(RefAppError::InvalidInput(format!(
            "missing required string array field `{key}`"
        )));
    };
    parse_str_array(val, key)
}

fn optional_str_list(obj: &StrictJson, key: &str) -> Result<Vec<String>, RefAppError> {
    match obj.get(key) {
        None => Ok(Vec::new()),
        Some(val) => parse_str_array(val, key),
    }
}

fn parse_str_array(val: &StrictJson, key: &str) -> Result<Vec<String>, RefAppError> {
    let Some(items) = val.as_array() else {
        return Err(RefAppError::InvalidInput(format!(
            "field `{key}` must be an array of strings"
        )));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            StrictJson::Str(s) => out.push(s.clone()),
            _ => {
                return Err(RefAppError::InvalidInput(format!(
                    "every item in `{key}` must be a string"
                )));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;
    use crate::format::render_envelope;

    #[test]
    fn find_fixture_by_id_rejects_path_traversal_and_empty() {
        let dir = Path::new(".");
        assert!(find_fixture_by_id(dir, "").is_err());
        assert!(find_fixture_by_id(dir, "../Cargo.toml").is_err());
        assert!(find_fixture_by_id(dir, "a/b").is_err());
        assert!(find_fixture_by_id(dir, "a\\b").is_err());
    }

    #[test]
    fn run_fixture_str_redacts_challenge_and_ratings_values() {
        let fresh_fixture = r#"{
            "fixture_id": "unit-fresh-redact",
            "profile": "P02-freshness",
            "input": {
                "now": 1500,
                "verifier": {
                    "max_snapshot_age": 100,
                    "seen_challenges": ["secret-seen-challenge-9001"]
                },
                "presentation": {
                    "issued_at": 1000,
                    "expires_at": 2000,
                    "snapshot_time": 1450,
                    "challenge_id": "secret-seen-challenge-9001"
                }
            },
            "expected": {
                "status": "INVALID",
                "reason": "REPLAYED_CHALLENGE"
            }
        }"#;
        let env = run_fixture_str(fresh_fixture).unwrap();
        assert_eq!(env.status, Some(MockVerifierStatus::Invalid));
        assert_eq!(env.reason.as_deref(), Some("REPLAYED_CHALLENGE"));
        let h = render_envelope(&env, false).unwrap();
        let j = render_envelope(&env, true).unwrap();
        assert!(!h.contains("secret-seen-challenge-9001"));
        assert!(!j.contains("secret-seen-challenge-9001"));

        let arith_fixture = r#"{
            "fixture_id": "unit-arith-redact",
            "profile": "R0-arithmetic",
            "input": {
                "ratings": [77, 93, 100],
                "threshold": 90,
                "minimum_count": 3
            },
            "expected": {
                "status": "VALID"
            }
        }"#;
        let env_a = run_fixture_str(arith_fixture).unwrap();
        assert_eq!(env_a.status, None);
        assert_eq!(env_a.arithmetic_gate.as_deref(), Some("PASS"));
        assert_eq!(env_a.summary["rating_count"], 3);
        let ha = render_envelope(&env_a, false).unwrap();
        let ja = render_envelope(&env_a, true).unwrap();
        assert!(!ha.contains("77"));
        assert!(!ha.contains("93"));
        assert!(!ja.contains("77"));
        assert!(!ja.contains("93"));
    }

    #[test]
    fn pipeline_requires_closed_nested_objects() {
        // Keep unit fixtures inside this crate; the shared corpus is exercised
        // independently by the conformance suite.
        let fixture = serde_json::json!({
            "fixture_id": "unit-closed-pipeline",
            "profile": "P10-pipeline",
            "input": {
                "version": {
                    "local": {"major": 1, "known_critical": ["policy-id", "audience"]},
                    "message": {"major": 1, "minor": 0, "critical": ["policy-id"]}
                },
                "policy": {
                    "verifier": {
                        "policy_id": "market-trade-v1", "domain_id": "marketplace.trade",
                        "allowed_suites": ["suite-a"], "audience_id": "verifier-1"
                    },
                    "presentation": {
                        "policy_id": "market-trade-v1", "domain_id": "marketplace.trade",
                        "suite_id": "suite-a", "audience_id": "verifier-1"
                    }
                },
                "freshness": {
                    "now": 1500,
                    "verifier": {"max_snapshot_age": 100, "seen_challenges": ["c-old"]},
                    "presentation": {
                        "issued_at": 1000, "expires_at": 2000,
                        "snapshot_time": 1450, "challenge_id": "c-new"
                    }
                },
                "lifecycle": [{"machine": "authorization", "events": ["issued", "consumed"]}],
                "arithmetic": {"ratings": [95, 90, 85], "threshold": 90, "minimum_count": 3}
            }
        });
        assert!(run_pipeline_str(&fixture.to_string()).is_ok());
        assert!(run_pipeline_str(&fixture["input"].to_string()).is_ok());
        for path in [
            "/input/version",
            "/input/version/local",
            "/input/version/message",
            "/input/policy",
            "/input/policy/verifier",
            "/input/policy/presentation",
            "/input/freshness",
            "/input/freshness/verifier",
            "/input/freshness/presentation",
            "/input/lifecycle/0",
            "/input/arithmetic",
        ] {
            let mut changed = fixture.clone();
            changed
                .pointer_mut(path)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert(
                    "unused_note".to_owned(),
                    serde_json::Value::String("note".to_owned()),
                );
            let result = run_pipeline_str(&changed.to_string());
            assert!(
                matches!(result, Err(RefAppError::InvalidInput(_))),
                "{path}"
            );
        }
    }

    #[test]
    fn run_fixture_str_fails_closed_on_expectation_mismatch() {
        let bad_expected = r#"{
            "fixture_id": "unit-bad-expected",
            "profile": "R0-arithmetic",
            "input": { "ratings": [50], "threshold": 90, "minimum_count": 1 },
            "expected": { "status": "VALID" }
        }"#;
        let err = run_fixture_str(bad_expected).unwrap_err();
        assert!(matches!(err, RefAppError::ExpectationMismatch(_)));
    }
}
