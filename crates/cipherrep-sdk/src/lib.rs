//! Portable noncryptographic Rust SDK for CipherRep (`sdk/contracts/contract.v0.json`).
//!
//! Layer: `adapter` (PROVISIONAL; ADR-0010 Decision 3).
//!
//! # Noncryptographic Scope & Open Decisions
//!
//! This crate implements the unblocked noncryptographic operations of
//! `sdk/contracts/contract.v0.json` by delegating to `cipherrep-reputation`,
//! `cipherrep-verifier`, and `cipherrep-lifecycle`:
//! - Pure Rust: no network, no environment reads, no clock reads, no filesystem I/O, no global state.
//! - `evaluate_policy` performs MOCK R0 arithmetic only (`mock: true`) and never authorizes a real claim.
//! - `verify_presentation` and `validate_credential` **always fail closed** with
//!   [`SdkErrorCode::CapabilityUnavailable`] citing open owner decisions `D3` and `D4`.
//! - Secret zeroization hooks are blocked by `D3`; public privacy/freshness/revocation claims are blocked by `D5`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod conformance;
pub mod error;
mod json;
mod lifecycle;
mod limits;
pub mod types;

use cipherrep_lifecycle::{
    ExpiryPolicy as CoreExpiryPolicy, RecordClass as CoreRecordClass,
    RetentionAction as CoreRetentionAction, RetentionState as CoreRetentionState,
    evaluate_retention as core_evaluate_retention,
};
use cipherrep_reputation::{
    DiversityContribution as CoreDiversityContribution, DiversityPolicy as CoreDiversityPolicy,
    MOCK_MAX_N, Provenance as CoreProvenance, SCALE_MAX, SCALE_MIN, check_native_provenance,
    evaluate, evaluate_diversity as core_evaluate_diversity,
};
use cipherrep_types::{Outcome, Reason, Status};
use cipherrep_verifier::{
    ChallengeStore, Identifier, Instant, LocalVersion, MessageVersion, Presentation,
    PresentedBinding, VerifierGateInput, VerifierPolicy, check_freshness as core_check_freshness,
    check_noncrypto_pipeline, check_policy_binding as core_check_policy_binding,
    check_version_gate,
};

use std::cell::Cell;

pub use crate::conformance::KNOWN_PROFILES;
pub use crate::error::{ErrorCategory, SdkError, SdkErrorCode, VerifierStatus};
pub use crate::json::{MAX_SAFE_INT, MIN_SAFE_INT, is_safe_int};
pub use crate::types::{
    ClientConfig, ClientHandle, ConformanceResult, CredentialInput, DiversityContribution,
    DiversityPolicy, DiversityResult, ExpiryPolicy, FreshnessPresentation, LifecycleEventInput,
    LifecycleMachine, LifecycleReplayResult, LifecycleResult, OpaqueBytes, PipelineInput,
    PipelineLifecycleTrace, PolicyDocument, PolicyEncoding, PolicyHandle, PresentationInput,
    PresentedBindingInput, Provenance, RecordClass, ReplayLookup, ReplayStore, ResourceLimits,
    RetentionAction, RetentionInput, RetentionResult, RetentionState, SliceReplayStore,
    SnapshotRef, VecReplayStore, VerificationResult, VersionClaim, VersionDecision,
};

use crate::json::{JsonValue, parse_strict};
use crate::limits::ByteBudget;

/// Capabilities blocked until open owner decisions D3 and D4 are resolved.
const BLOCKED_CAPABILITIES: &[&str] = &[
    "crypto-suite",
    "verify-presentation",
    "validate-credential",
    "zeroization",
    "zk-proof",
    "signature",
];

/// Blockers for cryptographic operations (`verify_presentation`, `validate_credential`).
pub const CRYPTO_BLOCKERS: &[&str] = &["D3", "D4"];

/// Every member name a policy document may carry. Unknown names are rejected so a
/// misspelled or unsupported constraint is never silently left unenforced.
const POLICY_MEMBERS: [&str; 8] = [
    "policy_id",
    "domain_id",
    "audience_id",
    "allowed_suites",
    "threshold",
    "minimum_count",
    "max_snapshot_age",
    "protocol_major",
];

/// Create a verifier client handle from explicit configuration.
///
/// No global state, environment variables, clock, or storage are read implicitly.
///
/// # Errors
/// - [`SdkErrorCode::InvalidInput`] if configuration values violate I-JSON safe integer bounds,
///   list or byte limits, or contain empty identifiers.
/// - [`SdkErrorCode::CapabilityUnavailable`] if a D3/D4-blocked cryptographic capability is requested.
pub fn init(config: ClientConfig) -> Result<ClientHandle, SdkError> {
    if !is_safe_int(config.supported_major) || config.supported_major < 0 {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "supported_major must be a non-negative I-JSON safe integer",
        ));
    }
    if !is_safe_int(config.limits.max_input_bytes) || config.limits.max_input_bytes < 1 {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "limits.max_input_bytes must be a positive I-JSON safe integer",
        ));
    }
    if !is_safe_int(config.limits.max_list_length) || config.limits.max_list_length < 0 {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "limits.max_list_length must be a non-negative I-JSON safe integer",
        ));
    }
    let max_input_bytes = usize::try_from(config.limits.max_input_bytes).map_err(|_| {
        SdkError::new(
            SdkErrorCode::InvalidInput,
            "limits.max_input_bytes exceeds platform usize capacity",
        )
    })?;
    let max_list_length = usize::try_from(config.limits.max_list_length).map_err(|_| {
        SdkError::new(
            SdkErrorCode::InvalidInput,
            "limits.max_list_length exceeds platform usize capacity",
        )
    })?;
    if config.known_critical_fields.len() > max_list_length {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "known_critical_fields length exceeds limits.max_list_length",
        ));
    }
    if config.capabilities.len() > max_list_length {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "capabilities length exceeds limits.max_list_length",
        ));
    }
    let supported_major = u64::try_from(config.supported_major).map_err(|_| {
        SdkError::new(
            SdkErrorCode::InvalidInput,
            "supported_major must be non-negative",
        )
    })?;
    let handle = ClientHandle {
        supported_major,
        known_critical_fields: config.known_critical_fields,
        capabilities: config.capabilities,
        max_input_bytes,
        max_list_length,
    };
    let mut budget = ByteBudget::new(&handle);
    for label in handle
        .known_critical_fields
        .iter()
        .chain(&handle.capabilities)
    {
        budget.charge(label)?;
    }
    if handle.known_critical_fields.iter().any(String::is_empty) {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "known_critical_fields entries must be non-empty strings",
        ));
    }
    for cap in &handle.capabilities {
        if cap.is_empty() {
            return Err(SdkError::new(
                SdkErrorCode::InvalidInput,
                "capability labels must be non-empty strings",
            ));
        }
        if BLOCKED_CAPABILITIES.contains(&cap.as_str()) {
            return Err(SdkError::blocked_by(
                SdkErrorCode::CapabilityUnavailable,
                CRYPTO_BLOCKERS,
                "requested capability is blocked pending D3 and D4",
            ));
        }
    }
    Ok(handle)
}

/// Explicitly release a [`ClientHandle`]. In Rust, dropping the handle has the same effect.
pub fn handle_release(handle: ClientHandle) {
    drop(handle);
}

/// Explicitly release a [`PolicyHandle`]. In Rust, dropping the handle has the same effect.
pub fn policy_release(policy: PolicyHandle) {
    drop(policy);
}

/// Accept or reject an incoming protocol version and critical field list.
///
/// Enforces exact major match (checked before critical fields) and rejects unknown
/// critical fields at every minor version. Returns [`VerifierStatus::Continue`] on
/// gate pass (never an authorization) or [`VerifierStatus::Unsupported`] on rejection.
///
/// # Errors
/// - [`SdkErrorCode::InvalidEncoding`] if `major`/`minor` are negative or outside I-JSON safe range,
///   or if any critical field label is empty.
/// - [`SdkErrorCode::InvalidInput`] if `critical.len()` exceeds `max_list_length` or the
///   labels exceed `max_input_bytes`.
pub fn negotiate_version(
    handle: &ClientHandle,
    major: i64,
    minor: i64,
    critical: &[&str],
) -> Result<VerificationResult, SdkError> {
    if critical.len() > handle.max_list_length {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "critical field list exceeds configured max_list_length",
        ));
    }
    let mut budget = ByteBudget::new(handle);
    for label in critical {
        budget.charge(label)?;
    }
    if !is_safe_int(major) || major < 0 || !is_safe_int(minor) || minor < 0 {
        return Err(SdkError::new(
            SdkErrorCode::InvalidEncoding,
            "version major and minor must be non-negative I-JSON safe integers",
        ));
    }
    let msg_major = u64::try_from(major)
        .map_err(|_| SdkError::new(SdkErrorCode::InvalidEncoding, "major must be non-negative"))?;
    let msg_minor = u64::try_from(minor)
        .map_err(|_| SdkError::new(SdkErrorCode::InvalidEncoding, "minor must be non-negative"))?;
    let known: Vec<Identifier<'_>> = handle
        .known_critical_fields
        .iter()
        .filter_map(|s| Identifier::new(s.as_str()))
        .collect();
    let mut crit_ids = Vec::with_capacity(critical.len());
    for &c in critical {
        let Some(id) = Identifier::new(c) else {
            return Err(SdkError::new(
                SdkErrorCode::InvalidEncoding,
                "critical field labels must be non-empty strings",
            ));
        };
        crit_ids.push(id);
    }
    let local = LocalVersion::new(handle.supported_major, &known);
    let message = MessageVersion::new(msg_major, msg_minor, &crit_ids);
    let outcome = check_version_gate(&local, &message);
    let status = VerifierStatus::from_core_status(outcome.status);
    let reason = outcome.reason.map(SdkErrorCode::from_core_reason);
    let checks_passed = if matches!(status, VerifierStatus::Continue) {
        vec!["version_gate".to_owned()]
    } else {
        Vec::new()
    };
    Ok(VerificationResult {
        status,
        reason,
        policy_id: None,
        checks_passed,
        mock: true,
    })
}

/// Struct-based convenience wrapper returning [`VersionDecision`] per `contract.v0.json`.
///
/// # Errors
/// Returns the same errors as [`negotiate_version`].
pub fn negotiate_version_claim(
    handle: &ClientHandle,
    claim: &VersionClaim,
) -> Result<VersionDecision, SdkError> {
    let refs: Vec<&str> = claim.critical_fields.iter().map(String::as_str).collect();
    let res = negotiate_version(handle, claim.major, claim.minor, &refs)?;
    Ok(res.to_version_decision())
}

/// Parse and bind a UTF-8 I-JSON policy document from raw bytes.
///
/// # Errors
/// - [`SdkErrorCode::InvalidEncoding`] on invalid UTF-8 or malformed I-JSON.
/// - Same errors as [`load_policy`].
pub fn load_policy_document(
    handle: &ClientHandle,
    doc: &PolicyDocument,
) -> Result<PolicyHandle, SdkError> {
    let PolicyEncoding::JsonUtf8 = doc.encoding;
    if doc.document.len() > handle.max_input_bytes {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "policy document exceeds configured max_input_bytes",
        ));
    }
    let text = std::str::from_utf8(&doc.document).map_err(|_| {
        SdkError::new(
            SdkErrorCode::InvalidEncoding,
            "policy document is not valid UTF-8",
        )
    })?;
    load_policy(handle, text)
}

/// Parse and bind a strict I-JSON policy document to a verifier instance.
///
/// Required JSON object fields:
/// - `policy_id`, `domain_id`, `audience_id`: non-empty strings
/// - `allowed_suites`: array of non-empty strings (may be empty)
/// - `threshold`: exact integer in `0..=100`
/// - `minimum_count`: exact integer `>= 1` within I-JSON safe range
/// - `max_snapshot_age`: exact integer `>= 0` within I-JSON safe range
///
/// Optional field:
/// - `protocol_major`: exact non-negative integer; if present and not equal to
///   `handle.supported_major()`, returns [`SdkErrorCode::UnsupportedVersion`].
///
/// Any other member is rejected.
///
/// # Errors
/// - [`SdkErrorCode::InvalidEncoding`] on invalid JSON, UTF-8 BOM, duplicate object keys,
///   non-object top-level, float/unsafe-integer literals, or wrong field types.
/// - [`SdkErrorCode::InvalidInput`] on unrecognized members, empty IDs, size/list limit
///   overflow, or out-of-range `threshold` / `minimum_count` / `max_snapshot_age`.
/// - [`SdkErrorCode::UnsupportedVersion`] if optional `protocol_major` disagrees with `handle`.
pub fn load_policy(handle: &ClientHandle, policy_json: &str) -> Result<PolicyHandle, SdkError> {
    if policy_json.len() > handle.max_input_bytes {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "policy JSON exceeds configured max_input_bytes",
        ));
    }
    let doc = parse_strict(policy_json).map_err(|()| {
        SdkError::new(
            SdkErrorCode::InvalidEncoding,
            "policy JSON failed strict I-JSON parsing",
        )
    })?;
    if !matches!(doc, JsonValue::Object(_)) {
        return Err(SdkError::new(
            SdkErrorCode::InvalidEncoding,
            "policy document top-level value must be a JSON object",
        ));
    }
    if !doc.has_only_keys(&POLICY_MEMBERS) {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "policy document contains an unrecognized member",
        ));
    }

    if let Some(major_val) = doc.get("protocol_major") {
        let JsonValue::Int(major) = major_val else {
            return Err(SdkError::new(
                SdkErrorCode::InvalidEncoding,
                "protocol_major must be an exact I-JSON safe integer",
            ));
        };
        let Ok(major_u64) = u64::try_from(*major) else {
            return Err(SdkError::new(
                SdkErrorCode::InvalidInput,
                "protocol_major must be non-negative",
            ));
        };
        if major_u64 != handle.supported_major {
            return Err(SdkError::new(
                SdkErrorCode::UnsupportedVersion,
                "policy protocol_major does not match client supported_major",
            ));
        }
    }

    let policy_id = require_non_empty_string(&doc, "policy_id")?;
    let domain_id = require_non_empty_string(&doc, "domain_id")?;
    let audience_id = require_non_empty_string(&doc, "audience_id")?;
    let allowed_suites = require_suite_list(&doc, "allowed_suites", handle.max_list_length)?;

    let threshold = require_exact_int(&doc, "threshold")?;
    if !(SCALE_MIN..=SCALE_MAX).contains(&threshold) {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "threshold must be within 0..=100",
        ));
    }

    let minimum_count = require_exact_int(&doc, "minimum_count")?;
    if minimum_count < 1 {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "minimum_count must be at least 1",
        ));
    }

    let max_age_i64 = require_exact_int(&doc, "max_snapshot_age")?;
    let max_snapshot_age = u64::try_from(max_age_i64).map_err(|_| {
        SdkError::new(
            SdkErrorCode::InvalidInput,
            "max_snapshot_age must be non-negative",
        )
    })?;

    Ok(PolicyHandle {
        policy_id,
        domain_id,
        audience_id,
        allowed_suites,
        threshold,
        minimum_count,
        max_snapshot_age,
    })
}

fn require_non_empty_string(doc: &JsonValue, key: &str) -> Result<String, SdkError> {
    match doc.get(key) {
        Some(JsonValue::Str(s)) if !s.is_empty() => Ok(s.clone()),
        Some(JsonValue::Str(_)) => Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "policy identifier field must be non-empty",
        )),
        Some(_) => Err(SdkError::new(
            SdkErrorCode::InvalidEncoding,
            "policy identifier field must be a string",
        )),
        None => Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "missing required policy identifier field",
        )),
    }
}

fn require_exact_int(doc: &JsonValue, key: &str) -> Result<i64, SdkError> {
    match doc.get(key) {
        Some(JsonValue::Int(v)) => Ok(*v),
        Some(_) => Err(SdkError::new(
            SdkErrorCode::InvalidEncoding,
            "policy numeric field must be an exact I-JSON safe integer",
        )),
        None => Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "missing required policy numeric field",
        )),
    }
}

fn require_suite_list(
    doc: &JsonValue,
    key: &str,
    max_list_length: usize,
) -> Result<Vec<String>, SdkError> {
    let Some(val) = doc.get(key) else {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "missing required allowed_suites field",
        ));
    };
    let JsonValue::Array(items) = val else {
        return Err(SdkError::new(
            SdkErrorCode::InvalidEncoding,
            "allowed_suites must be an array of strings",
        ));
    };
    if items.len() > max_list_length {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "allowed_suites length exceeds configured max_list_length",
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            JsonValue::Str(s) if !s.is_empty() => out.push(s.clone()),
            JsonValue::Str(_) => {
                return Err(SdkError::new(
                    SdkErrorCode::InvalidInput,
                    "allowed_suites entries must be non-empty strings",
                ));
            }
            _ => {
                return Err(SdkError::new(
                    SdkErrorCode::InvalidEncoding,
                    "allowed_suites entries must be strings",
                ));
            }
        }
    }
    Ok(out)
}

/// Evaluate the noncryptographic MOCK R0 reputation arithmetic policy over `ratings`.
///
/// Clearly tagged `mock: true`. Does NOT verify proofs, signatures, commitments,
/// or eligibility, and NEVER authorizes a real CipherRep claim by itself.
///
/// # Errors
/// - [`SdkErrorCode::InvalidInput`] if `ratings.len()` exceeds `max_list_length`.
pub fn evaluate_policy(
    handle: &ClientHandle,
    policy: &PolicyHandle,
    ratings: &[i64],
) -> Result<VerificationResult, SdkError> {
    if ratings.len() > handle.max_list_length {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "ratings length exceeds configured max_list_length",
        ));
    }
    let outcome = evaluate(ratings, policy.threshold, policy.minimum_count);
    let status = VerifierStatus::from_core_status(outcome.status);
    let reason = outcome.reason.map(SdkErrorCode::from_core_reason);
    let checks_passed = if matches!(status, VerifierStatus::Valid) {
        vec!["mock_r0_arithmetic".to_owned()]
    } else {
        Vec::new()
    };
    Ok(VerificationResult {
        status,
        reason,
        policy_id: Some(policy.policy_id.clone()),
        checks_passed,
        mock: true,
    })
}

/// Check presentation policy binding against a loaded [`PolicyHandle`].
///
/// Delegates to `cipherrep-verifier::check_policy_binding` with provisional check
/// precedence: suite allow-list, domain, policy, audience. Returns
/// [`VerifierStatus::Continue`] on gate pass (never an authorization).
///
/// # Errors
/// - [`SdkErrorCode::InvalidInput`] if the presented identifiers together exceed
///   `max_input_bytes`.
///
/// Every input within that limit returns `Ok(VerificationResult)`; malformed empty
/// presented identifiers map to `INVALID / INVALID_ENCODING` matching P02 fixtures.
pub fn check_policy_binding(
    handle: &ClientHandle,
    policy: &PolicyHandle,
    presented: &PresentedBindingInput,
) -> Result<VerificationResult, SdkError> {
    let mut budget = ByteBudget::new(handle);
    charge_binding(&mut budget, presented)?;
    let (Some(v_pol), Some(v_dom), Some(v_aud)) = (
        Identifier::new(&policy.policy_id),
        Identifier::new(&policy.domain_id),
        Identifier::new(&policy.audience_id),
    ) else {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "loaded policy contains empty identifier",
        ));
    };
    let suites: Vec<Identifier<'_>> = policy
        .allowed_suites
        .iter()
        .filter_map(|s| Identifier::new(s.as_str()))
        .collect();
    let (Some(p_pol), Some(p_dom), Some(p_suite), Some(p_aud)) = (
        Identifier::new(&presented.policy_id),
        Identifier::new(&presented.domain_id),
        Identifier::new(&presented.suite_id),
        Identifier::new(&presented.audience_id),
    ) else {
        return Ok(VerificationResult {
            status: VerifierStatus::Invalid,
            reason: Some(SdkErrorCode::InvalidEncoding),
            policy_id: Some(policy.policy_id.clone()),
            checks_passed: Vec::new(),
            mock: true,
        });
    };
    let verifier = VerifierPolicy::new(v_pol, v_dom, v_aud, &suites);
    let binding = PresentedBinding::new(p_pol, p_dom, p_suite, p_aud);
    let outcome = core_check_policy_binding(&verifier, &binding);
    let status = VerifierStatus::from_core_status(outcome.status);
    let reason = outcome.reason.map(SdkErrorCode::from_core_reason);
    let checks_passed = if matches!(status, VerifierStatus::Continue) {
        vec!["policy_binding".to_owned()]
    } else {
        Vec::new()
    };
    Ok(VerificationResult {
        status,
        reason,
        policy_id: Some(policy.policy_id.clone()),
        checks_passed,
        mock: true,
    })
}

fn charge_binding(
    budget: &mut ByteBudget,
    presented: &PresentedBindingInput,
) -> Result<(), SdkError> {
    budget.charge(&presented.policy_id)?;
    budget.charge(&presented.domain_id)?;
    budget.charge(&presented.suite_id)?;
    budget.charge(&presented.audience_id)
}

/// Adapts a [`ReplayStore`] to the core's yes/no store and remembers a failed lookup.
struct ReplayStoreBridge<'a, S: ReplayStore + ?Sized> {
    store: &'a S,
    failed: Cell<bool>,
}

impl<'a, S: ReplayStore + ?Sized> ReplayStoreBridge<'a, S> {
    fn new(store: &'a S) -> Self {
        Self {
            store,
            failed: Cell::new(false),
        }
    }

    /// Discard the core outcome if the store could not answer.
    fn check_available(&self) -> Result<(), SdkError> {
        if self.failed.get() {
            return Err(SdkError::new(
                SdkErrorCode::CapabilityUnavailable,
                "replay store is unavailable",
            ));
        }
        Ok(())
    }
}

impl<S: ReplayStore + ?Sized> ChallengeStore for ReplayStoreBridge<'_, S> {
    fn has_seen(&self, challenge: Identifier<'_>) -> bool {
        match self.store.lookup(challenge.as_str()) {
            ReplayLookup::Unseen => false,
            ReplayLookup::Seen => true,
            // Answer "seen" so the core cannot pass; the caller then gets an error.
            ReplayLookup::Unavailable => {
                self.failed.set(true);
                true
            }
        }
    }
}

/// Check presentation freshness and replay against caller-supplied `now` and `store`.
///
/// Delegates to `cipherrep-verifier::check_freshness`. Does not read any system clock
/// or mutate `store`. Returns [`VerifierStatus::Continue`] on gate pass (never an authorization).
///
/// # Errors
/// Returns `Ok(VerificationResult)` with `INVALID / INVALID_ENCODING` if timestamps are
/// outside I-JSON safe range / negative, `expires_at <= issued_at`, `challenge_id` is empty,
/// or the store reports [`ReplayStore::has_malformed_entry`].
/// - [`SdkErrorCode::CapabilityUnavailable`] if the store answers
///   [`ReplayLookup::Unavailable`]. The store is only consulted when every earlier
///   freshness check passed.
/// - [`SdkErrorCode::InvalidInput`] if the store reports more entries than `max_list_length`,
///   or `challenge_id` plus [`ReplayStore::seen_bytes`] exceed `max_input_bytes`.
pub fn check_freshness<S: ReplayStore + ?Sized>(
    handle: &ClientHandle,
    policy: &PolicyHandle,
    presentation: &FreshnessPresentation,
    now: i64,
    store: &S,
) -> Result<VerificationResult, SdkError> {
    if let Some(seen_len) = store.seen_len()
        && seen_len > handle.max_list_length
    {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "seen_challenges length exceeds configured max_list_length",
        ));
    }
    let mut budget = ByteBudget::new(handle);
    if let Some(seen_bytes) = store.seen_bytes() {
        budget.charge_cost(seen_bytes)?;
    }
    budget.charge(&presentation.challenge_id)?;

    let invalid_enc = || VerificationResult {
        status: VerifierStatus::Invalid,
        reason: Some(SdkErrorCode::InvalidEncoding),
        policy_id: Some(policy.policy_id.clone()),
        checks_passed: Vec::new(),
        mock: true,
    };

    if store.has_malformed_entry() {
        return Ok(invalid_enc());
    }
    if !is_safe_int(now)
        || !is_safe_int(presentation.issued_at)
        || !is_safe_int(presentation.expires_at)
        || !is_safe_int(presentation.snapshot_time)
    {
        return Ok(invalid_enc());
    }
    let (Some(now_inst), Some(iat), Some(exp), Some(snap), Some(cid)) = (
        Instant::new(now),
        Instant::new(presentation.issued_at),
        Instant::new(presentation.expires_at),
        Instant::new(presentation.snapshot_time),
        Identifier::new(&presentation.challenge_id),
    ) else {
        return Ok(invalid_enc());
    };
    let Some(pres) = Presentation::new(iat, exp, snap, cid) else {
        return Ok(invalid_enc());
    };
    let bridge = ReplayStoreBridge::new(store);
    let outcome = core_check_freshness(now_inst, &pres, policy.max_snapshot_age, &bridge);
    bridge.check_available()?;
    let status = VerifierStatus::from_core_status(outcome.status);
    let reason = outcome.reason.map(SdkErrorCode::from_core_reason);
    let checks_passed = if matches!(status, VerifierStatus::Continue) {
        vec!["freshness".to_owned()]
    } else {
        Vec::new()
    };
    Ok(VerificationResult {
        status,
        reason,
        policy_id: Some(policy.policy_id.clone()),
        checks_passed,
        mock: true,
    })
}

/// Apply one explicit lifecycle event to a state machine instance (`contract.v0.json#lifecycle_apply_event`).
///
/// Delegates `authorization` and `contribution` directly to `cipherrep-lifecycle`.
/// Rejects a second consume of an authorization with [`SdkErrorCode::AuthorizationAlreadyConsumed`].
///
/// # Errors
/// - [`SdkErrorCode::InvalidInput`] if `current_state` or `event` is unknown or exceeds size bounds.
/// - [`SdkErrorCode::InvalidTransition`] if the event is not a valid edge from `current_state`.
/// - [`SdkErrorCode::AuthorizationAlreadyConsumed`] if `consumed` is applied to an already `consumed` authorization.
pub fn lifecycle_apply_event(
    handle: &ClientHandle,
    event: &LifecycleEventInput,
) -> Result<LifecycleResult, SdkError> {
    let mut budget = ByteBudget::new(handle);
    budget.charge(event.machine.as_str())?;
    budget.charge(&event.current_state)?;
    budget.charge(&event.event)?;
    lifecycle::apply_event(event)
}

/// Replay a sequence of lifecycle events from the machine's initial state.
///
/// Uses `DUPLICATE_AUTHORIZATION` for authorization double-consume to match `P05-lifecycle` verdicts.
///
/// # Errors
/// - [`SdkErrorCode::InvalidInput`] if `events.len()` exceeds `max_list_length`, or the
///   machine label plus events exceed `max_input_bytes`.
pub fn lifecycle_replay(
    handle: &ClientHandle,
    machine: LifecycleMachine,
    events: &[&str],
) -> Result<LifecycleReplayResult, SdkError> {
    if events.len() > handle.max_list_length {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "lifecycle event list exceeds configured max_list_length",
        ));
    }
    let mut budget = ByteBudget::new(handle);
    budget.charge(machine.as_str())?;
    for event in events {
        budget.charge(event)?;
    }
    lifecycle::replay_events(machine, events)
}

/// Verify a cryptographic presentation (**BLOCKED BY D3 AND D4 — ALWAYS FAILS CLOSED**).
///
/// Never parses `input.presentation` and never returns `VALID`.
///
/// # Errors
/// Always returns [`SdkErrorCode::CapabilityUnavailable`] citing blockers `D3` and `D4`.
pub fn verify_presentation(
    _handle: &ClientHandle,
    _policy: &PolicyHandle,
    _input: &PresentationInput,
) -> Result<VerificationResult, SdkError> {
    Err(SdkError::blocked_by(
        SdkErrorCode::CapabilityUnavailable,
        CRYPTO_BLOCKERS,
        "verify_presentation is blocked pending owner decisions D3 (cryptographic suite) and D4 (canonical wire encoding)",
    ))
}

/// Validate a cryptographic credential (**BLOCKED BY D3 AND D4 — ALWAYS FAILS CLOSED**).
///
/// Never parses `input.credential_bytes` and never returns `VALID`.
///
/// # Errors
/// Always returns [`SdkErrorCode::CapabilityUnavailable`] citing blockers `D3` and `D4`.
pub fn validate_credential(
    _handle: &ClientHandle,
    _input: &CredentialInput,
) -> Result<VerificationResult, SdkError> {
    Err(SdkError::blocked_by(
        SdkErrorCode::CapabilityUnavailable,
        CRYPTO_BLOCKERS,
        "validate_credential is blocked pending owner decisions D3 (cryptographic suite) and D4 (canonical wire encoding)",
    ))
}

/// Execute a single noncryptographic conformance fixture JSON document.
///
/// Passing an empty `profile` selects the profile declared inside `fixture_json`.
///
/// # Errors
/// - [`SdkErrorCode::InvalidInput`] on size limit violation or profile mismatch.
/// - [`SdkErrorCode::InvalidEncoding`] on malformed strict I-JSON.
/// - [`SdkErrorCode::CapabilityUnavailable`] on unknown/unsupported profile.
pub fn conformance_run(
    handle: &ClientHandle,
    profile: &str,
    fixture_json: &str,
) -> Result<ConformanceResult, SdkError> {
    if profile.len() > handle.max_input_bytes {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "profile exceeds configured max_input_bytes",
        ));
    }
    conformance::run_fixture(handle, profile, fixture_json)
}

/// Execute a single noncryptographic conformance fixture from raw UTF-8 bytes.
///
/// # Errors
/// - [`SdkErrorCode::InvalidEncoding`] if `fixture_bytes` is not valid UTF-8.
/// - Same errors as [`conformance_run`].
pub fn conformance_run_bytes(
    handle: &ClientHandle,
    profile: &str,
    fixture_bytes: &[u8],
) -> Result<ConformanceResult, SdkError> {
    if fixture_bytes.len() > handle.max_input_bytes {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "fixture_bytes exceeds configured max_input_bytes",
        ));
    }
    let text = std::str::from_utf8(fixture_bytes).map_err(|_| {
        SdkError::new(
            SdkErrorCode::InvalidEncoding,
            "fixture payload is not valid UTF-8",
        )
    })?;
    conformance_run(handle, profile, text)
}

/// Evaluate the full P10 noncryptographic verification pipeline against a loaded [`PolicyHandle`]
/// and caller-supplied replay store [`ReplayStore`].
///
/// Validates all sub-stage encodings up front (fail-closed encoding precedence), then delegates
/// deterministic gate ordering and non-overclaim normalization to
/// `cipherrep-verifier::check_noncrypto_pipeline`:
/// 1. Version gate (P06) against `handle` (`supported_major`, `known_critical_fields`)
/// 2. Policy binding (P02) against `policy`
/// 3. Freshness and replay (P02) against `policy.max_snapshot_age()`, `input.now`, and `store`
/// 4. Optional lifecycle precondition traces (P05) in declaration order
/// 5. Mock R0 arithmetic threshold against `policy.threshold()` and `policy.minimum_count()`
///
/// **Non-overclaim invariant:** When every noncryptographic gate passes, returns
/// [`VerifierStatus::Continue`] with `reason: None` and `mock: true` — NEVER
/// [`VerifierStatus::Valid`]. Cryptographic checks remain blocked by D1/D3/D4.
///
/// Rating provenance is not checked here; see [`evaluate_pipeline_with_provenance`].
///
/// The lifecycle gate checks that each trace is a legal path from the initial state. It
/// does not judge whether the final state is eligible: a legal trace ending in a state
/// such as `revoked` or `rejected` passes.
///
/// # Errors
/// - [`SdkErrorCode::InvalidInput`] if list inputs or the lifecycle events of all traces
///   together exceed `handle.max_list_length()`, if the caller strings together exceed
///   `handle.max_input_bytes()`, or if the loaded policy contains an empty identifier.
/// - [`SdkErrorCode::CapabilityUnavailable`] for a `snapshot` or `presentation` trace
///   (blocker B15), or if the store answers [`ReplayLookup::Unavailable`].
pub fn evaluate_pipeline<S: ReplayStore + ?Sized>(
    handle: &ClientHandle,
    policy: &PolicyHandle,
    input: &PipelineInput,
    store: &S,
) -> Result<VerificationResult, SdkError> {
    pipeline_inner(handle, policy, input, None, store)
}

/// [`evaluate_pipeline`] with the native-only provenance rule applied to the counted ratings
/// (`spec/native-issuance-policy.md`, PROVISIONAL).
///
/// `provenance[i]` describes `input.ratings[i]`. The labels are caller-declared and are not
/// proven; the result stays `mock: true` and is never [`VerifierStatus::Valid`].
///
/// The rule runs after the lifecycle gate and before the arithmetic gate: any non-native
/// label yields `INVALID / INVALID_ELIGIBILITY`. A passing result lists `native_provenance`
/// in `checks_passed`. A `provenance` length different from the ratings length yields
/// `INVALID / INVALID_ENCODING`.
///
/// # Errors
/// Returns the same errors as [`evaluate_pipeline`].
pub fn evaluate_pipeline_with_provenance<S: ReplayStore + ?Sized>(
    handle: &ClientHandle,
    policy: &PolicyHandle,
    input: &PipelineInput,
    provenance: &[Provenance],
    store: &S,
) -> Result<VerificationResult, SdkError> {
    pipeline_inner(handle, policy, input, Some(provenance), store)
}

fn pipeline_inner<S: ReplayStore + ?Sized>(
    handle: &ClientHandle,
    policy: &PolicyHandle,
    input: &PipelineInput,
    provenance: Option<&[Provenance]>,
    store: &S,
) -> Result<VerificationResult, SdkError> {
    if input.version.critical_fields.len() > handle.max_list_length {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "version critical_fields exceeds configured max_list_length",
        ));
    }
    if input.lifecycle_traces.len() > handle.max_list_length {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "lifecycle_traces length exceeds configured max_list_length",
        ));
    }
    let total_events = input
        .lifecycle_traces
        .iter()
        .try_fold(0_usize, |total, trace| {
            total.checked_add(trace.events.len())
        });
    if total_events.is_none_or(|total| total > handle.max_list_length) {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "lifecycle event count exceeds configured max_list_length",
        ));
    }
    if input.ratings.len() > handle.max_list_length {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "ratings length exceeds configured max_list_length",
        ));
    }
    if let Some(seen_len) = store.seen_len()
        && seen_len > handle.max_list_length
    {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "seen_challenges length exceeds configured max_list_length",
        ));
    }
    let mut budget = ByteBudget::new(handle);
    for field in &input.version.critical_fields {
        budget.charge(field)?;
    }
    charge_binding(&mut budget, &input.presented_binding)?;
    budget.charge(&input.presentation.challenge_id)?;
    if let Some(seen_bytes) = store.seen_bytes() {
        budget.charge_cost(seen_bytes)?;
    }
    for trace in &input.lifecycle_traces {
        budget.charge(trace.machine.as_str())?;
        for event in &trace.events {
            budget.charge(event)?;
        }
    }

    let (Some(v_pol), Some(v_dom), Some(v_aud)) = (
        Identifier::new(&policy.policy_id),
        Identifier::new(&policy.domain_id),
        Identifier::new(&policy.audience_id),
    ) else {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "loaded policy contains empty identifier",
        ));
    };

    let invalid_enc = || VerificationResult {
        status: VerifierStatus::Invalid,
        reason: Some(SdkErrorCode::InvalidEncoding),
        policy_id: Some(policy.policy_id.clone()),
        checks_passed: Vec::new(),
        mock: true,
    };

    // 1. Validate version encoding (P06)
    if !is_safe_int(input.version.major)
        || input.version.major < 0
        || !is_safe_int(input.version.minor)
        || input.version.minor < 0
    {
        return Ok(invalid_enc());
    }
    let (Ok(msg_major), Ok(msg_minor)) = (
        u64::try_from(input.version.major),
        u64::try_from(input.version.minor),
    ) else {
        return Ok(invalid_enc());
    };
    let known: Vec<Identifier<'_>> = handle
        .known_critical_fields
        .iter()
        .filter_map(|s| Identifier::new(s.as_str()))
        .collect();
    let mut critical = Vec::with_capacity(input.version.critical_fields.len());
    for field in &input.version.critical_fields {
        let Some(id) = Identifier::new(field.as_str()) else {
            return Ok(invalid_enc());
        };
        critical.push(id);
    }

    // 2. Validate policy binding encoding (P02)
    let suites: Vec<Identifier<'_>> = policy
        .allowed_suites
        .iter()
        .filter_map(|s| Identifier::new(s.as_str()))
        .collect();
    let (Some(p_pol), Some(p_dom), Some(p_suite), Some(p_aud)) = (
        Identifier::new(&input.presented_binding.policy_id),
        Identifier::new(&input.presented_binding.domain_id),
        Identifier::new(&input.presented_binding.suite_id),
        Identifier::new(&input.presented_binding.audience_id),
    ) else {
        return Ok(invalid_enc());
    };

    // 3. Validate freshness & replay-store encoding (P02)
    if store.has_malformed_entry() {
        return Ok(invalid_enc());
    }
    if !is_safe_int(input.now)
        || !is_safe_int(input.presentation.issued_at)
        || !is_safe_int(input.presentation.expires_at)
        || !is_safe_int(input.presentation.snapshot_time)
    {
        return Ok(invalid_enc());
    }
    let (Some(now), Some(iat), Some(exp), Some(snap), Some(cid)) = (
        Instant::new(input.now),
        Instant::new(input.presentation.issued_at),
        Instant::new(input.presentation.expires_at),
        Instant::new(input.presentation.snapshot_time),
        Identifier::new(&input.presentation.challenge_id),
    ) else {
        return Ok(invalid_enc());
    };
    let Some(presentation) = Presentation::new(iat, exp, snap, cid) else {
        return Ok(invalid_enc());
    };

    // 4. Validate arithmetic encoding bounds (R0) BEFORE B15 lifecycle rejection
    if !(SCALE_MIN..=SCALE_MAX).contains(&policy.threshold) || policy.minimum_count < 1 {
        return Ok(invalid_enc());
    }
    let Ok(n) = u64::try_from(input.ratings.len()) else {
        return Ok(invalid_enc());
    };
    if n > MOCK_MAX_N {
        return Ok(invalid_enc());
    }
    if input
        .ratings
        .iter()
        .any(|r| !is_safe_int(*r) || !(SCALE_MIN..=SCALE_MAX).contains(r))
    {
        return Ok(invalid_enc());
    }
    if provenance.is_some_and(|p| p.len() != input.ratings.len()) {
        return Ok(invalid_enc());
    }

    // 5. Validate optional lifecycle traces (P05) up front
    let mut lifecycle_outcomes = Vec::with_capacity(input.lifecycle_traces.len());
    for trace in &input.lifecycle_traces {
        let refs: Vec<&str> = trace.events.iter().map(String::as_str).collect();
        let res = lifecycle::replay_events(trace.machine, &refs)?;
        match (res.status, res.reason) {
            (VerifierStatus::Continue, None) => {
                lifecycle_outcomes.push(Outcome::new(Status::Continue, None));
            }
            (VerifierStatus::Invalid, Some(SdkErrorCode::DuplicateAuthorization)) => {
                lifecycle_outcomes.push(Outcome::invalid(Reason::DuplicateAuthorization));
            }
            (VerifierStatus::Invalid, Some(SdkErrorCode::InvalidTransition)) => {
                lifecycle_outcomes.push(Outcome::invalid(Reason::InvalidTransition));
            }
            _ => return Ok(invalid_enc()),
        }
    }

    // The core runs these after its own gates and stops at the first rejection, so
    // provenance follows lifecycle and precedes arithmetic.
    if let Some(labels) = provenance {
        lifecycle_outcomes.push(check_native_provenance(
            labels.iter().map(|&p| core_provenance(p)),
        ));
    }

    let verifier_input = VerifierGateInput {
        local_version: LocalVersion::new(handle.supported_major, &known),
        message_version: MessageVersion::new(msg_major, msg_minor, &critical),
        verifier_policy: VerifierPolicy::new(v_pol, v_dom, v_aud, &suites),
        presented_binding: PresentedBinding::new(p_pol, p_dom, p_suite, p_aud),
        now,
        presentation,
        max_snapshot_age: policy.max_snapshot_age,
    };
    let bridge = ReplayStoreBridge::new(store);
    let outcome = check_noncrypto_pipeline(&verifier_input, &bridge, lifecycle_outcomes, || {
        evaluate(&input.ratings, policy.threshold, policy.minimum_count)
    });
    bridge.check_available()?;

    let status = VerifierStatus::from_core_status(outcome.status);
    let reason = outcome.reason.map(SdkErrorCode::from_core_reason);
    let checks_passed = if matches!(status, VerifierStatus::Continue) {
        let mut passed = vec![
            "version_gate".to_owned(),
            "policy_binding".to_owned(),
            "freshness".to_owned(),
        ];
        if !input.lifecycle_traces.is_empty() {
            passed.push("lifecycle".to_owned());
        }
        if provenance.is_some() {
            passed.push("native_provenance".to_owned());
        }
        passed.push("mock_r0_arithmetic".to_owned());
        passed
    } else {
        Vec::new()
    };

    Ok(VerificationResult {
        status,
        reason,
        policy_id: Some(policy.policy_id.clone()),
        checks_passed,
        mock: true,
    })
}

/// Evaluate CR-COM-001 message expiry and evidence retention rules (`CR-COM-retention`, PROVISIONAL).
///
/// Delegates to `cipherrep-lifecycle::evaluate_retention`. Strictly enforces CR-COM-001
/// evidence separation: attaching expiry policies or requesting conversational purge on
/// [`RecordClass::ReputationEvidence`] fails closed with `INVALID / POLICY_MISMATCH`.
/// Never emits [`VerifierStatus::Valid`].
///
/// # Errors
/// - [`SdkErrorCode::InvalidInput`] if the record class and action labels together exceed
///   `max_input_bytes`.
///
/// Every other typed input returns `Ok(RetentionResult)`; out-of-range I-JSON safe integers
/// map to `INVALID / INVALID_ENCODING` matching `CR-COM-retention` fixtures.
pub fn evaluate_retention(
    handle: &ClientHandle,
    input: &RetentionInput,
) -> Result<RetentionResult, SdkError> {
    let invalid_enc = || RetentionResult {
        status: VerifierStatus::Invalid,
        reason: Some(SdkErrorCode::InvalidEncoding),
        state: None,
        mock: true,
    };
    let mut budget = ByteBudget::new(handle);
    budget.charge(input.record_class.as_str())?;
    budget.charge(input.requested_action.as_str())?;
    if !is_safe_int(input.sent_at)
        || !is_safe_int(input.now)
        || input.read_at.is_some_and(|r| !is_safe_int(r))
    {
        return Ok(invalid_enc());
    }
    let core_policy = match input.policy {
        ExpiryPolicy::NoExpiry => CoreExpiryPolicy::NoExpiry,
        ExpiryPolicy::AfterSend { ttl } => {
            if !is_safe_int(ttl) {
                return Ok(invalid_enc());
            }
            CoreExpiryPolicy::AfterSend { ttl }
        }
        ExpiryPolicy::AfterRead { ttl } => {
            if !is_safe_int(ttl) {
                return Ok(invalid_enc());
            }
            CoreExpiryPolicy::AfterRead { ttl }
        }
    };
    let core_class = match input.record_class {
        RecordClass::ConversationalMessage => CoreRecordClass::ConversationalMessage,
        RecordClass::ReputationEvidence => CoreRecordClass::ReputationEvidence,
    };
    let core_action = match input.requested_action {
        RetentionAction::Evaluate => CoreRetentionAction::Evaluate,
        RetentionAction::Purge => CoreRetentionAction::Purge,
    };

    let out = core_evaluate_retention(
        core_class,
        core_policy,
        input.sent_at,
        input.read_at,
        input.now,
        core_action,
    );
    let state = out.state.map(|s| match s {
        CoreRetentionState::Retained => RetentionState::Retained,
        CoreRetentionState::ExpiredPurgeEligible => RetentionState::ExpiredPurgeEligible,
        CoreRetentionState::Purged => RetentionState::Purged,
    });
    Ok(RetentionResult {
        status: VerifierStatus::from_core_status(out.outcome.status),
        reason: out.outcome.reason.map(SdkErrorCode::from_core_reason),
        state,
        mock: true,
    })
}

fn core_provenance(provenance: Provenance) -> CoreProvenance {
    match provenance {
        Provenance::Native => CoreProvenance::Native,
        Provenance::Imported => CoreProvenance::Imported,
        Provenance::Legacy => CoreProvenance::Legacy,
        Provenance::External => CoreProvenance::External,
        Provenance::Wrapped => CoreProvenance::Wrapped,
    }
}

/// Evaluate `P11-diversity-confidence` candidate relationship-diversity metrics and
/// native-issuance eligibility (`spec/relationship-diversity-confidence.md`,
/// `spec/native-issuance-policy.md`, PROVISIONAL).
///
/// Delegates to `cipherrep-reputation::evaluate_diversity`. Enforces configured
/// [`ResourceLimits::max_list_length`] on `contributions.len()` and
/// [`ResourceLimits::max_input_bytes`] on the total `counterparty_id` and provenance label bytes.
///
/// **Non-overclaim invariant:** Candidate metrics (`U`, `R_k`, `D`, `T`) are NOT calibrated
/// fraud probabilities and NEVER prove non-collusion. Passing evaluations return
/// [`VerifierStatus::Continue`] (`reason: None`, `mock: true`) — NEVER [`VerifierStatus::Valid`].
///
/// # Errors
/// - [`SdkErrorCode::InvalidInput`] if `contributions.len()` exceeds `handle.max_list_length()`
///   or if identifier and provenance label bytes exceed `handle.max_input_bytes()`.
pub fn evaluate_diversity(
    handle: &ClientHandle,
    contributions: &[DiversityContribution],
    policy: &DiversityPolicy,
) -> Result<DiversityResult, SdkError> {
    if contributions.len() > handle.max_list_length {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "contributions length exceeds configured max_list_length",
        ));
    }
    let mut budget = ByteBudget::new(handle);
    for contrib in contributions {
        budget.charge(&contrib.counterparty_id)?;
        budget.charge(contrib.provenance.as_str())?;
    }

    let invalid_enc = || DiversityResult {
        status: VerifierStatus::Invalid,
        reason: Some(SdkErrorCode::InvalidEncoding),
        unique_counterparties: 0,
        repeat_counterparties: 0,
        saturated_depth: 0,
        total_ratings: 0,
        mock: true,
    };
    if !is_safe_int(policy.min_unique_counterparties)
        || !is_safe_int(policy.repeat_k)
        || !is_safe_int(policy.min_repeat_counterparties)
        || !is_safe_int(policy.per_counterparty_cap)
        || !is_safe_int(policy.min_saturated_depth)
        || !is_safe_int(policy.min_total_ratings)
    {
        return Ok(invalid_enc());
    }

    let core_policy = CoreDiversityPolicy {
        min_unique_counterparties: policy.min_unique_counterparties,
        repeat_k: policy.repeat_k,
        min_repeat_counterparties: policy.min_repeat_counterparties,
        per_counterparty_cap: policy.per_counterparty_cap,
        min_saturated_depth: policy.min_saturated_depth,
        min_total_ratings: policy.min_total_ratings,
    };

    let mut core_contribs = Vec::with_capacity(contributions.len());
    for contrib in contributions {
        if !is_safe_int(contrib.rating) {
            return Ok(invalid_enc());
        }
        let core_prov = core_provenance(contrib.provenance);
        core_contribs.push(CoreDiversityContribution {
            counterparty_id: contrib.counterparty_id.as_str(),
            rating: contrib.rating,
            provenance: core_prov,
        });
    }

    let eval = core_evaluate_diversity(&core_contribs, &core_policy);
    Ok(DiversityResult {
        status: VerifierStatus::from_core_status(eval.outcome.status),
        reason: eval.outcome.reason.map(SdkErrorCode::from_core_reason),
        unique_counterparties: eval.unique_counterparties,
        repeat_counterparties: eval.repeat_counterparties,
        saturated_depth: eval.saturated_depth,
        total_ratings: eval.total_ratings,
        mock: true,
    })
}

impl ClientHandle {
    /// Evaluate the full P10 noncryptographic verification pipeline against `policy` and `store`.
    ///
    /// Delegates to [`evaluate_pipeline`]. Always returns [`VerifierStatus::Continue`] (never
    /// [`VerifierStatus::Valid`]) when all noncryptographic gates pass.
    ///
    /// # Errors
    /// Returns the same errors as [`evaluate_pipeline`].
    pub fn evaluate_pipeline<S: ReplayStore + ?Sized>(
        &self,
        policy: &PolicyHandle,
        input: &PipelineInput,
        store: &S,
    ) -> Result<VerificationResult, SdkError> {
        evaluate_pipeline(self, policy, input, store)
    }

    /// Evaluate CR-COM-001 message expiry and evidence retention rules.
    ///
    /// Delegates to [`evaluate_retention`]. Never returns [`VerifierStatus::Valid`].
    ///
    /// # Errors
    /// Returns the same errors as [`evaluate_retention`].
    pub fn evaluate_retention(&self, input: &RetentionInput) -> Result<RetentionResult, SdkError> {
        evaluate_retention(self, input)
    }

    /// Evaluate `P11-diversity-confidence` candidate metrics and native-issuance eligibility.
    ///
    /// Delegates to [`evaluate_diversity`]. Never returns [`VerifierStatus::Valid`].
    ///
    /// # Errors
    /// Returns the same errors as [`evaluate_diversity`].
    pub fn evaluate_diversity(
        &self,
        contributions: &[DiversityContribution],
        policy: &DiversityPolicy,
    ) -> Result<DiversityResult, SdkError> {
        evaluate_diversity(self, contributions, policy)
    }
}
