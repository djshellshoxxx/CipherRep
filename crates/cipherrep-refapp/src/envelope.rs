//! Stage R-B mock output envelopes, error types, and anti-overclaim safety guard.
//!
//! Enforces `docs/reference-app/architecture.md` section 5.1 (rules 1–7):
//! - Dedicated Rust types (`MockEnvelope`, `MockBatchEnvelope`) separate from any future real-mode type.
//! - Compile-time `NullSuite` guarantees `"suite_id": null` on every mock envelope.
//! - Compile-time `MockVerifierStatus` omits `VALID` and `CONTINUE`, preventing accidental emission under `status`.
//! - Runtime `verify_output_safety` guard blocks printing any output missing the `MOCK` banner or claiming `VALID`.

use std::collections::BTreeMap;
use std::fmt;

use cipherrep_sdk::{SdkError, SdkErrorCode, VerifierStatus};
use serde::ser::{Serialize, SerializeStruct, Serializer};

use crate::json::{StrictJson, parse_strict_json};

/// Mandatory first line of every human-readable output (`architecture.md` §5.1, rule 1).
pub const MOCK_BANNER: &str =
    "MOCK OUTPUT: NOT A CIPHERREP PROOF. NO CRYPTOGRAPHY. SYNTHETIC DATA.";

/// Machine-readable schema identifier for Stage R-B mock outputs (`architecture.md` §5.1, rule 2).
pub const MOCK_SCHEMA: &str = "refapp-mock-v0";

/// Mode identifier for Stage R-B mock outputs.
pub const MOCK_MODE: &str = "MOCK";

/// Cryptographic posture identifier for Stage R-B mock outputs.
pub const MOCK_CRYPTO: &str = "none";

/// Zero-sized marker type that always serializes to JSON `null`.
///
/// Guarantees at compile time that a `MockEnvelope` can never carry a non-null `suite_id`
/// (`architecture.md` §5.1, rules 2–4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct NullSuite;

impl Serialize for NullSuite {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_none()
    }
}

/// Verifier outcome statuses permitted under the `status` field in Stage R-B mock output.
///
/// Intentionally excludes `VALID` (rule 6: arithmetic-only pass uses `arithmetic_gate: PASS`,
/// never `status: VALID`) and `CONTINUE` (rule 7 / `roadmap.md`: gate-only `CONTINUE` never
/// appears under `status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MockVerifierStatus {
    /// Well-supported protocol instance violated a check.
    Invalid,
    /// Required version, suite, critical extension, or feature is unknown.
    Unsupported,
    /// Presentation or snapshot is outside accepted freshness bounds.
    Stale,
    /// Required trusted information is unavailable, not proven false.
    Indeterminate,
}

impl MockVerifierStatus {
    /// Canonical uppercase wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "INVALID",
            Self::Unsupported => "UNSUPPORTED",
            Self::Stale => "STALE",
            Self::Indeterminate => "INDETERMINATE",
        }
    }

    /// Convert a non-passing `VerifierStatus` into a `MockVerifierStatus`.
    ///
    /// Returns `None` for `VerifierStatus::Valid` and `VerifierStatus::Continue`, which are
    /// forbidden in the `status` field of Stage R-B outputs.
    #[must_use]
    pub const fn from_sdk_non_passing(status: VerifierStatus) -> Option<Self> {
        match status {
            VerifierStatus::Invalid => Some(Self::Invalid),
            VerifierStatus::Unsupported => Some(Self::Unsupported),
            VerifierStatus::Stale => Some(Self::Stale),
            VerifierStatus::Indeterminate => Some(Self::Indeterminate),
            VerifierStatus::Valid | VerifierStatus::Continue => None,
        }
    }
}

impl fmt::Display for MockVerifierStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for MockVerifierStatus {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Reference application error type (static/safe diagnostics; never formats raw ratings or challenges).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefAppError {
    /// Invalid CLI arguments or unknown flag/subcommand.
    Usage(String),
    /// Missing or unreadable input file, or failure writing explicit `--out` path.
    Io(String),
    /// Strict I-JSON or input schema parse failure.
    InvalidInput(String),
    /// Unknown scenario ID or missing conformance fixture.
    NotFound(String),
    /// Underlying `cipherrep-sdk` error.
    Sdk(SdkError),
    /// Fixture verdict did not match the fixture's expected verdict.
    ExpectationMismatch(String),
    /// Output failed mandatory Stage R-B anti-overclaim safety verification (`architecture.md` §5.1, rule 5).
    SafetyGuardViolation(&'static str),
}

impl RefAppError {
    /// Suggested process exit code for this error class.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => 2,
            Self::SafetyGuardViolation(_) => 3,
            Self::Io(_)
            | Self::InvalidInput(_)
            | Self::NotFound(_)
            | Self::Sdk(_)
            | Self::ExpectationMismatch(_) => 1,
        }
    }
}

impl fmt::Display for RefAppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) => write!(f, "usage error: {msg}"),
            Self::Io(msg) => write!(f, "i/o error: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::Sdk(err) => write!(f, "sdk error: {err}"),
            Self::ExpectationMismatch(msg) => write!(f, "expectation mismatch: {msg}"),
            Self::SafetyGuardViolation(msg) => write!(f, "safety guard violation: {msg}"),
        }
    }
}

impl std::error::Error for RefAppError {}

impl From<SdkError> for RefAppError {
    fn from(value: SdkError) -> Self {
        Self::Sdk(value)
    }
}

/// Dedicated Stage R-B machine-readable mock output envelope (`schema = "refapp-mock-v0"`).
///
/// Separate Rust type from any future real-mode envelope so the compiler rejects mixing them.
#[derive(Debug, Clone, PartialEq)]
pub struct MockEnvelope {
    /// Always `"refapp-mock-v0"`.
    pub schema: &'static str,
    /// Always `"MOCK"`.
    pub mode: &'static str,
    /// Always `"none"`.
    pub crypto: &'static str,
    /// Always serialized as JSON `null`.
    pub suite_id: NullSuite,
    /// Always [`MOCK_BANNER`].
    pub banner: &'static str,
    /// Reference application operation name (e.g. `"run-scenario"`, `"check"`).
    pub operation: String,
    /// Curated scenario identifier (`DS-001`..`DS-025`), when applicable.
    pub scenario_id: Option<String>,
    /// Conformance fixture identifier, when driven by a fixture.
    pub fixture_id: Option<String>,
    /// Fixture or evaluation profile label (e.g. `"R0-arithmetic"`, `"P05-lifecycle"`).
    pub profile: Option<String>,
    /// Non-passing verifier status (`INVALID`, `UNSUPPORTED`, `STALE`, `INDETERMINATE`), or `None`
    /// (`null` in JSON) for passing arithmetic, lifecycle, retention, pipeline-continue, onboarding, or GAP outputs.
    pub status: Option<MockVerifierStatus>,
    /// Reason code from the fixed vocabulary when rejected.
    pub reason: Option<String>,
    /// Arithmetic-only gate field (`"PASS"` on passing R0 threshold check; rule 6).
    pub arithmetic_gate: Option<String>,
    /// Lifecycle/retention gate field (`"CONTINUE"` or `"INVALID"`; rule 7).
    pub lifecycle_gate: Option<String>,
    /// Non-lifecycle gate/pipeline pass field (`"CONTINUE"` when noncrypto checks do not reject).
    pub pipeline_gate: Option<String>,
    /// P11 diversity-confidence gate field (`"CONTINUE"` when noncrypto native-provenance and diversity thresholds pass; never `status: VALID`).
    pub diversity_gate: Option<String>,
    /// Final state label for accepted lifecycle or retention runs.
    pub final_state: Option<String>,
    /// GAP identifier (`GAP-D`, `GAP-R`, `GAP-C`, `GAP-T`) when blocked by open owner decisions.
    pub gap: Option<String>,
    /// Open owner decision identifiers blocking full verification (e.g. `D1`, `D3`, `D4`).
    pub blocking_decisions: Vec<String>,
    /// Pending cryptographic, completeness, revocation, or trust gates.
    pub gate_pending: Vec<String>,
    /// Noncryptographic checks passed during this evaluation.
    pub checks_passed: Vec<String>,
    /// Present whenever output relies on a PROVISIONAL reason code or mapping.
    pub provisional_notice: Option<String>,
    /// Explicit non-overclaim, privacy, or local-only erasure disclosures.
    pub disclosures: Vec<String>,
    /// Redacted summary metadata (counts and thresholds only; never raw ratings or challenges).
    pub summary: BTreeMap<String, serde_json::Value>,
}

impl MockEnvelope {
    /// Construct a base `MockEnvelope` with mandatory Stage R-B safety fields pre-populated.
    #[must_use]
    pub fn new(operation: impl Into<String>) -> Self {
        Self {
            schema: MOCK_SCHEMA,
            mode: MOCK_MODE,
            crypto: MOCK_CRYPTO,
            suite_id: NullSuite,
            banner: MOCK_BANNER,
            operation: operation.into(),
            scenario_id: None,
            fixture_id: None,
            profile: None,
            status: None,
            reason: None,
            arithmetic_gate: None,
            lifecycle_gate: None,
            pipeline_gate: None,
            diversity_gate: None,
            final_state: None,
            gap: None,
            blocking_decisions: Vec::new(),
            gate_pending: Vec::new(),
            checks_passed: Vec::new(),
            provisional_notice: None,
            disclosures: Vec::new(),
            summary: BTreeMap::new(),
        }
    }
}

impl Serialize for MockEnvelope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut field_count = 7usize; // schema, mode, crypto, suite_id, banner, operation, status
        if self.scenario_id.is_some() {
            field_count += 1;
        }
        if self.fixture_id.is_some() {
            field_count += 1;
        }
        if self.profile.is_some() {
            field_count += 1;
        }
        if self.reason.is_some() {
            field_count += 1;
        }
        if self.arithmetic_gate.is_some() {
            field_count += 1;
        }
        if self.lifecycle_gate.is_some() {
            field_count += 1;
        }
        if self.pipeline_gate.is_some() {
            field_count += 1;
        }
        if self.diversity_gate.is_some() {
            field_count += 1;
        }
        if self.final_state.is_some() {
            field_count += 1;
        }
        if self.gap.is_some() {
            field_count += 1;
        }
        if !self.blocking_decisions.is_empty() {
            field_count += 1;
        }
        if !self.gate_pending.is_empty() {
            field_count += 1;
        }
        if !self.checks_passed.is_empty() {
            field_count += 1;
        }
        if self.provisional_notice.is_some() {
            field_count += 1;
        }
        if !self.disclosures.is_empty() {
            field_count += 1;
        }
        if !self.summary.is_empty() {
            field_count += 1;
        }

        let mut st = serializer.serialize_struct("MockEnvelope", field_count)?;
        st.serialize_field("schema", self.schema)?;
        st.serialize_field("mode", self.mode)?;
        st.serialize_field("crypto", self.crypto)?;
        st.serialize_field("suite_id", &self.suite_id)?;
        st.serialize_field("banner", self.banner)?;
        st.serialize_field("operation", &self.operation)?;
        if let Some(ref v) = self.scenario_id {
            st.serialize_field("scenario_id", v)?;
        }
        if let Some(ref v) = self.fixture_id {
            st.serialize_field("fixture_id", v)?;
        }
        if let Some(ref v) = self.profile {
            st.serialize_field("profile", v)?;
        }
        // Always serialize `status` explicitly (null when omitted in human output; rules 6 & 7).
        st.serialize_field("status", &self.status)?;
        if let Some(ref v) = self.reason {
            st.serialize_field("reason", v)?;
        }
        if let Some(ref v) = self.arithmetic_gate {
            st.serialize_field("arithmetic_gate", v)?;
        }
        if let Some(ref v) = self.lifecycle_gate {
            st.serialize_field("lifecycle_gate", v)?;
        }
        if let Some(ref v) = self.pipeline_gate {
            st.serialize_field("pipeline_gate", v)?;
        }
        if let Some(ref v) = self.diversity_gate {
            st.serialize_field("diversity_gate", v)?;
        }
        if let Some(ref v) = self.final_state {
            st.serialize_field("final_state", v)?;
        }
        if let Some(ref v) = self.gap {
            st.serialize_field("gap", v)?;
        }
        if !self.blocking_decisions.is_empty() {
            st.serialize_field("blocking_decisions", &self.blocking_decisions)?;
        }
        if !self.gate_pending.is_empty() {
            st.serialize_field("gate_pending", &self.gate_pending)?;
        }
        if !self.checks_passed.is_empty() {
            st.serialize_field("checks_passed", &self.checks_passed)?;
        }
        if let Some(ref v) = self.provisional_notice {
            st.serialize_field("provisional_notice", v)?;
        }
        if !self.disclosures.is_empty() {
            st.serialize_field("disclosures", &self.disclosures)?;
        }
        if !self.summary.is_empty() {
            st.serialize_field("summary", &self.summary)?;
        }
        st.end()
    }
}

/// Batch envelope for `run-scenario --all` carrying the mandatory `refapp-mock-v0` header.
#[derive(Debug, Clone, PartialEq)]
pub struct MockBatchEnvelope {
    /// Always `"refapp-mock-v0"`.
    pub schema: &'static str,
    /// Always `"MOCK"`.
    pub mode: &'static str,
    /// Always `"none"`.
    pub crypto: &'static str,
    /// Always serialized as JSON `null`.
    pub suite_id: NullSuite,
    /// Always [`MOCK_BANNER`].
    pub banner: &'static str,
    /// Operation name (`"run-scenario"`).
    pub operation: String,
    /// Total scenario count executed.
    pub scenario_count: usize,
    /// Count of fixture-backed scenarios executed.
    pub fixture_backed_count: usize,
    /// Count of GAP scenarios reported.
    pub gap_count: usize,
    /// Per-scenario `MockEnvelope` entries in order `DS-001`..`DS-025`.
    pub scenarios: Vec<MockEnvelope>,
}

impl MockBatchEnvelope {
    /// Construct a `MockBatchEnvelope` from ordered scenario envelopes.
    #[must_use]
    pub fn from_scenarios(scenarios: Vec<MockEnvelope>) -> Self {
        let scenario_count = scenarios.len();
        let fixture_backed_count = scenarios.iter().filter(|s| s.fixture_id.is_some()).count();
        let gap_count = scenarios
            .iter()
            .filter(|s| s.fixture_id.is_none() && s.gap.is_some())
            .count();
        Self {
            schema: MOCK_SCHEMA,
            mode: MOCK_MODE,
            crypto: MOCK_CRYPTO,
            suite_id: NullSuite,
            banner: MOCK_BANNER,
            operation: "run-scenario".to_owned(),
            scenario_count,
            fixture_backed_count,
            gap_count,
            scenarios,
        }
    }
}

impl Serialize for MockBatchEnvelope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("MockBatchEnvelope", 10)?;
        st.serialize_field("schema", self.schema)?;
        st.serialize_field("mode", self.mode)?;
        st.serialize_field("crypto", self.crypto)?;
        st.serialize_field("suite_id", &self.suite_id)?;
        st.serialize_field("banner", self.banner)?;
        st.serialize_field("operation", &self.operation)?;
        st.serialize_field("scenario_count", &self.scenario_count)?;
        st.serialize_field("fixture_backed_count", &self.fixture_backed_count)?;
        st.serialize_field("gap_count", &self.gap_count)?;
        st.serialize_field("scenarios", &self.scenarios)?;
        st.end()
    }
}

/// Return a provisional-code disclosure notice when `reason` (or `profile`) relies on a
/// PROVISIONAL reason code or mapping from `spec/verifier-outcomes.md`.
#[must_use]
pub fn provisional_notice_for(
    reason: Option<SdkErrorCode>,
    profile: Option<&str>,
) -> Option<String> {
    let code = match reason {
        Some(c) => c,
        None => {
            return match profile {
                Some("CR-COM-retention") => Some(
                    "PROVISIONAL: CR-COM-001 messaging retention profile is provisional and unreviewed."
                        .to_owned(),
                ),
                Some("P10-pipeline") => Some(
                    "PROVISIONAL: P10 noncryptographic pipeline check precedence is provisional (spec/verifier-outcomes.md)."
                        .to_owned(),
                ),
                Some("P11-diversity-confidence") => Some(
                    "PROVISIONAL: P11-diversity-confidence candidate metrics (U, R_k, D, T) are provisional, not calibrated fraud probabilities, and never prove non-collusion."
                        .to_owned(),
                ),
                _ => None,
            };
        }
    };

    match code {
        SdkErrorCode::UnsupportedCriticalField => Some(
            "PROVISIONAL reason code: UNSUPPORTED_CRITICAL_FIELD is a provisional addition in spec/verifier-outcomes.md."
                .to_owned(),
        ),
        SdkErrorCode::InvalidTransition => Some(
            "PROVISIONAL reason code: INVALID_TRANSITION is a provisional addition in spec/verifier-outcomes.md."
                .to_owned(),
        ),
        SdkErrorCode::NotYetValid => Some(
            "PROVISIONAL reason code: NOT_YET_VALID is a provisional addition in spec/verifier-outcomes.md; clock-skew tolerance is undecided."
                .to_owned(),
        ),
        SdkErrorCode::ReplayedChallenge => Some(
            "PROVISIONAL reason code: REPLAYED_CHALLENGE is a provisional addition in spec/verifier-outcomes.md; challenge store lifetime is undecided."
                .to_owned(),
        ),
        SdkErrorCode::DuplicateAuthorization => Some(
            "PROVISIONAL mapping: DUPLICATE_AUTHORIZATION lifecycle mapping is provisional pending owner review."
                .to_owned(),
        ),
        SdkErrorCode::PolicyMismatch => Some(
            "PROVISIONAL mapping: POLICY_MISMATCH mapping is provisional in spec/verifier-outcomes.md."
                .to_owned(),
        ),
        SdkErrorCode::AudienceMismatch => Some(
            "PROVISIONAL mapping: AUDIENCE_MISMATCH outcome mapping is provisional in spec/verifier-outcomes.md."
                .to_owned(),
        ),
        SdkErrorCode::ExpiredPresentation => Some(
            "PROVISIONAL mapping: EXPIRED_PRESENTATION -> STALE mapping is provisional in spec/verifier-outcomes.md."
                .to_owned(),
        ),
        SdkErrorCode::StaleSnapshot => Some(
            "PROVISIONAL mapping: STALE_SNAPSHOT -> STALE mapping is provisional in spec/verifier-outcomes.md."
                .to_owned(),
        ),
        SdkErrorCode::UnsupportedSuite => Some(
            "PROVISIONAL mapping: UNSUPPORTED_SUITE -> UNSUPPORTED mapping is provisional in spec/verifier-outcomes.md; suite selection is open (D3)."
                .to_owned(),
        ),
        SdkErrorCode::UnsupportedVersion => Some(
            "PROVISIONAL reading: exact-major matching for UNSUPPORTED_VERSION is provisional pending multi-major decision."
                .to_owned(),
        ),
        SdkErrorCode::CapabilityUnavailable
        | SdkErrorCode::InvalidInput
        | SdkErrorCode::AuthorizationAlreadyConsumed => Some(
            "PROVISIONAL SDK code: proposed in sdk/contracts/contract.v0.json and pending owner review."
                .to_owned(),
        ),
        SdkErrorCode::InvalidEncoding
        | SdkErrorCode::InvalidSignature
        | SdkErrorCode::InvalidProof
        | SdkErrorCode::InvalidEligibility
        | SdkErrorCode::AggregateMismatch
        | SdkErrorCode::IncompleteSnapshot
        | SdkErrorCode::RevokedCredential
        | SdkErrorCode::TrustDataUnavailable => None,
    }
}

/// Self-check safety guard invoked before emitting any rendered output (`architecture.md` §5.1, rule 5).
///
/// Rejects:
/// - Human-readable output whose first line is not [`MOCK_BANNER`], or that emits `status: VALID`
///   or `status: CONTINUE`.
/// - JSON output missing `schema == "refapp-mock-v0"`, `mode == "MOCK"`, `crypto == "none"`,
///   `suite_id == null`, or `banner == MOCK_BANNER`, or carrying `status == "VALID"` or
///   `status == "CONTINUE"` anywhere in the envelope or nested `scenarios`.
///
/// # Errors
/// Returns [`RefAppError::SafetyGuardViolation`] if any anti-overclaim invariant is broken.
pub fn verify_output_safety(rendered: &str, is_json: bool) -> Result<(), RefAppError> {
    if !is_json {
        let Some(first_line) = rendered.lines().next() else {
            return Err(RefAppError::SafetyGuardViolation(
                "human output is empty and missing mandatory MOCK banner",
            ));
        };
        if first_line != MOCK_BANNER {
            return Err(RefAppError::SafetyGuardViolation(
                "human output missing mandatory MOCK banner on line 1",
            ));
        }
        for line in rendered.lines() {
            let trimmed = line.trim();
            if trimmed == "status: VALID"
                || trimmed.starts_with("status: VALID ")
                || trimmed == "status: CONTINUE"
                || trimmed.starts_with("status: CONTINUE ")
                || trimmed.contains("\"status\": \"VALID\"")
                || trimmed.contains("\"status\":\"VALID\"")
                || trimmed.contains("\"status\": \"CONTINUE\"")
                || trimmed.contains("\"status\":\"CONTINUE\"")
            {
                return Err(RefAppError::SafetyGuardViolation(
                    "human output attempted to emit forbidden status value (VALID or CONTINUE)",
                ));
            }
        }
        return Ok(());
    }

    let doc: serde_json::Value = serde_json::from_str(rendered).map_err(|_| {
        RefAppError::SafetyGuardViolation("JSON output failed serialization safety parse")
    })?;
    validate_json_envelope_value(&doc)
}

fn validate_json_envelope_value(doc: &serde_json::Value) -> Result<(), RefAppError> {
    let Some(obj) = doc.as_object() else {
        return Err(RefAppError::SafetyGuardViolation(
            "JSON output root must be an object",
        ));
    };
    if obj.get("schema").and_then(serde_json::Value::as_str) != Some(MOCK_SCHEMA) {
        return Err(RefAppError::SafetyGuardViolation(
            "JSON envelope missing schema=\"refapp-mock-v0\"",
        ));
    }
    if obj.get("mode").and_then(serde_json::Value::as_str) != Some(MOCK_MODE) {
        return Err(RefAppError::SafetyGuardViolation(
            "JSON envelope missing mode=\"MOCK\"",
        ));
    }
    if obj.get("crypto").and_then(serde_json::Value::as_str) != Some(MOCK_CRYPTO) {
        return Err(RefAppError::SafetyGuardViolation(
            "JSON envelope missing crypto=\"none\"",
        ));
    }
    match obj.get("suite_id") {
        Some(serde_json::Value::Null) => {}
        _ => {
            return Err(RefAppError::SafetyGuardViolation(
                "JSON envelope must set suite_id to null in Stage R-B mock mode",
            ));
        }
    }
    if obj.get("banner").and_then(serde_json::Value::as_str) != Some(MOCK_BANNER) {
        return Err(RefAppError::SafetyGuardViolation(
            "JSON envelope missing mandatory MOCK banner",
        ));
    }
    if let Some(status_val) = obj.get("status") {
        match status_val {
            serde_json::Value::Null => {}
            serde_json::Value::String(s)
                if matches!(
                    s.as_str(),
                    "INVALID" | "UNSUPPORTED" | "STALE" | "INDETERMINATE"
                ) => {}
            _ => {
                return Err(RefAppError::SafetyGuardViolation(
                    "JSON envelope emitted forbidden status value (VALID or CONTINUE)",
                ));
            }
        }
    }
    if let Some(scenarios) = obj.get("scenarios") {
        let Some(items) = scenarios.as_array() else {
            return Err(RefAppError::SafetyGuardViolation(
                "JSON batch envelope scenarios field must be an array",
            ));
        };
        for item in items {
            validate_json_envelope_value(item)?;
        }
    }
    Ok(())
}

/// Structured result returned by [`verify_mock_bundle_json`] for valid `refapp-mock-v0` bundles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleVerification {
    /// Always `true` when strict I-JSON and anti-overclaim invariants pass.
    pub valid_bundle: bool,
    /// Number of verified `MockEnvelope` items (`1` for single envelope, `N` for batch).
    pub item_count: usize,
    /// Verified envelope schema identifier (`"refapp-mock-v0"`).
    pub schema: String,
    /// Verified execution mode (`"MOCK"`).
    pub mode: String,
    /// Always `true` when the mandatory `MOCK_BANNER` matched on root and all nested items.
    pub banner_verified: bool,
    /// Bundle shape (`"single"` or `"batch"`).
    pub bundle_kind: &'static str,
}

/// Parse and verify a previously exported `refapp-mock-v0` JSON bundle (single [`MockEnvelope`]
/// or [`MockBatchEnvelope`]) using strict I-JSON parsing and fail-closed anti-overclaim checks.
///
/// Rejects UTF-8 BOM, duplicate JSON object keys, trailing garbage, non-object roots, and any
/// integrity or anti-overclaim violation (including nested items in batch `scenarios`):
/// - `"schema"` must equal `"refapp-mock-v0"`
/// - `"mode"` must equal `"MOCK"`
/// - `"crypto"` must equal `"none"`
/// - `"suite_id"` must be `null`
/// - `"banner"` must equal exact [`MOCK_BANNER`]
/// - `"status"` (when present) must never be `"VALID"` or `"CONTINUE"` (only `null` or
///   `INVALID` / `UNSUPPORTED` / `STALE` / `INDETERMINATE`)
///
/// # Errors
/// Returns [`RefAppError::InvalidInput`] on strict I-JSON syntax/schema failures or
/// [`RefAppError::SafetyGuardViolation`] on anti-overclaim / envelope invariant violations.
pub fn verify_mock_bundle_json(bundle_json: &str) -> Result<BundleVerification, RefAppError> {
    let doc =
        parse_strict_json(bundle_json).map_err(|msg| RefAppError::InvalidInput(msg.to_owned()))?;
    let (item_count, is_batch) = verify_strict_bundle_node(&doc, 0)?;
    Ok(BundleVerification {
        valid_bundle: true,
        item_count,
        schema: MOCK_SCHEMA.to_owned(),
        mode: MOCK_MODE.to_owned(),
        banner_verified: true,
        bundle_kind: if is_batch { "batch" } else { "single" },
    })
}

fn verify_strict_bundle_node(
    node: &StrictJson,
    depth: usize,
) -> Result<(usize, bool), RefAppError> {
    if depth > 8 {
        return Err(RefAppError::InvalidInput(
            "bundle nesting depth exceeds Stage R-B limit".to_owned(),
        ));
    }
    if !matches!(node, StrictJson::Object(_)) {
        return Err(RefAppError::SafetyGuardViolation(
            "JSON bundle envelope must be an object",
        ));
    }
    if node.get("schema").and_then(StrictJson::as_str) != Some(MOCK_SCHEMA) {
        return Err(RefAppError::SafetyGuardViolation(
            "JSON envelope missing schema=\"refapp-mock-v0\"",
        ));
    }
    if node.get("mode").and_then(StrictJson::as_str) != Some(MOCK_MODE) {
        return Err(RefAppError::SafetyGuardViolation(
            "JSON envelope missing mode=\"MOCK\"",
        ));
    }
    if node.get("crypto").and_then(StrictJson::as_str) != Some(MOCK_CRYPTO) {
        return Err(RefAppError::SafetyGuardViolation(
            "JSON envelope missing crypto=\"none\"",
        ));
    }
    match node.get("suite_id") {
        Some(StrictJson::Null) => {}
        _ => {
            return Err(RefAppError::SafetyGuardViolation(
                "JSON envelope must set suite_id to null in Stage R-B mock mode",
            ));
        }
    }
    if node.get("banner").and_then(StrictJson::as_str) != Some(MOCK_BANNER) {
        return Err(RefAppError::SafetyGuardViolation(
            "JSON envelope missing mandatory MOCK banner",
        ));
    }
    if let Some(op_val) = node.get("operation") {
        match op_val {
            StrictJson::Str(s) if !s.is_empty() => {}
            _ => {
                return Err(RefAppError::InvalidInput(
                    "JSON envelope `operation` must be a non-empty string".to_owned(),
                ));
            }
        }
    }
    if let Some(status_val) = node.get("status") {
        match status_val {
            StrictJson::Null => {}
            StrictJson::Str(s)
                if matches!(
                    s.as_str(),
                    "INVALID" | "UNSUPPORTED" | "STALE" | "INDETERMINATE"
                ) => {}
            _ => {
                return Err(RefAppError::SafetyGuardViolation(
                    "JSON envelope emitted forbidden status value (VALID or CONTINUE)",
                ));
            }
        }
    }

    if let Some(scenarios_val) = node.get("scenarios") {
        let Some(items) = scenarios_val.as_array() else {
            return Err(RefAppError::SafetyGuardViolation(
                "JSON batch envelope scenarios field must be an array",
            ));
        };
        if let Some(sc_val) = node.get("scenario_count") {
            let Some(sc) = sc_val.as_int().and_then(|n| usize::try_from(n).ok()) else {
                return Err(RefAppError::InvalidInput(
                    "batch bundle `scenario_count` must be a non-negative integer".to_owned(),
                ));
            };
            if sc != items.len() {
                return Err(RefAppError::InvalidInput(
                    "batch bundle `scenario_count` does not match `scenarios` length".to_owned(),
                ));
            }
        }
        for count_key in ["fixture_backed_count", "gap_count"] {
            if let Some(c_val) = node.get(count_key) {
                let Some(cnt) = c_val.as_int().and_then(|n| usize::try_from(n).ok()) else {
                    return Err(RefAppError::InvalidInput(format!(
                        "batch bundle `{count_key}` must be a non-negative integer"
                    )));
                };
                if cnt > items.len() {
                    return Err(RefAppError::InvalidInput(format!(
                        "batch bundle `{count_key}` exceeds `scenarios` length"
                    )));
                }
            }
        }

        let mut total_items = 0usize;
        for item in items {
            let (sub_count, _) = verify_strict_bundle_node(item, depth + 1)?;
            total_items = total_items.saturating_add(sub_count);
        }
        return Ok((total_items, true));
    }

    Ok((1, false))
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

    #[test]
    fn mock_envelope_serializes_required_fields_and_nulls() {
        let mut env = MockEnvelope::new("check");
        env.arithmetic_gate = Some("PASS".to_owned());
        let json_str = serde_json::to_string_pretty(&env).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(v["schema"], MOCK_SCHEMA);
        assert_eq!(v["mode"], MOCK_MODE);
        assert_eq!(v["crypto"], MOCK_CRYPTO);
        assert!(v["suite_id"].is_null());
        assert_eq!(v["banner"], MOCK_BANNER);
        assert!(v["status"].is_null());
        assert_eq!(v["arithmetic_gate"], "PASS");
        verify_output_safety(&json_str, true).unwrap();
    }

    #[test]
    fn safety_guard_rejects_missing_banner_and_forbidden_statuses() {
        // Missing banner with arithmetic_gate: PASS must fail closed
        let no_banner = "operation: check\narithmetic_gate: PASS\n";
        let err = verify_output_safety(no_banner, false).unwrap_err();
        assert_eq!(err.exit_code(), 3);

        // Human output with status: VALID even with banner must fail closed
        let human_valid = format!("{MOCK_BANNER}\nstatus: VALID\n");
        let err = verify_output_safety(&human_valid, false).unwrap_err();
        assert_eq!(err.exit_code(), 3);

        // Human output with status: CONTINUE must fail closed
        let human_cont = format!("{MOCK_BANNER}\nstatus: CONTINUE\n");
        assert!(verify_output_safety(&human_cont, false).is_err());

        // JSON with status: VALID must fail closed
        let json_valid = serde_json::json!({
            "schema": MOCK_SCHEMA,
            "mode": MOCK_MODE,
            "crypto": MOCK_CRYPTO,
            "suite_id": null,
            "banner": MOCK_BANNER,
            "status": "VALID"
        })
        .to_string();
        assert!(verify_output_safety(&json_valid, true).is_err());

        // JSON with non-null suite_id must fail closed
        let json_suite = serde_json::json!({
            "schema": MOCK_SCHEMA,
            "mode": MOCK_MODE,
            "crypto": MOCK_CRYPTO,
            "suite_id": "suite-a",
            "banner": MOCK_BANNER,
            "status": null
        })
        .to_string();
        assert!(verify_output_safety(&json_suite, true).is_err());

        // JSON without banner must fail closed
        let json_no_banner = serde_json::json!({
            "schema": MOCK_SCHEMA,
            "mode": MOCK_MODE,
            "crypto": MOCK_CRYPTO,
            "suite_id": null,
            "arithmetic_gate": "PASS"
        })
        .to_string();
        assert!(verify_output_safety(&json_no_banner, true).is_err());
    }

    #[test]
    fn mock_verifier_status_excludes_valid_and_continue() {
        assert_eq!(
            MockVerifierStatus::from_sdk_non_passing(VerifierStatus::Valid),
            None
        );
        assert_eq!(
            MockVerifierStatus::from_sdk_non_passing(VerifierStatus::Continue),
            None
        );
        assert_eq!(
            MockVerifierStatus::from_sdk_non_passing(VerifierStatus::Invalid),
            Some(MockVerifierStatus::Invalid)
        );
        assert_eq!(
            MockVerifierStatus::from_sdk_non_passing(VerifierStatus::Unsupported),
            Some(MockVerifierStatus::Unsupported)
        );
        assert_eq!(
            MockVerifierStatus::from_sdk_non_passing(VerifierStatus::Stale),
            Some(MockVerifierStatus::Stale)
        );
        assert_eq!(
            MockVerifierStatus::from_sdk_non_passing(VerifierStatus::Indeterminate),
            Some(MockVerifierStatus::Indeterminate)
        );
    }

    #[test]
    fn verify_mock_bundle_json_accepts_valid_single_and_batch_and_rejects_tampering() {
        let mut env = MockEnvelope::new("check");
        env.arithmetic_gate = Some("PASS".to_owned());
        let single_json = serde_json::to_string_pretty(&env).unwrap();
        let single_res = verify_mock_bundle_json(&single_json).unwrap();
        assert!(single_res.valid_bundle);
        assert_eq!(single_res.item_count, 1);
        assert_eq!(single_res.schema, MOCK_SCHEMA);
        assert_eq!(single_res.mode, MOCK_MODE);
        assert!(single_res.banner_verified);
        assert_eq!(single_res.bundle_kind, "single");

        let mut env2 = MockEnvelope::new("run-scenario");
        env2.status = Some(MockVerifierStatus::Invalid);
        let batch = MockBatchEnvelope::from_scenarios(vec![env, env2]);
        let batch_json = serde_json::to_string_pretty(&batch).unwrap();
        let batch_res = verify_mock_bundle_json(&batch_json).unwrap();
        assert!(batch_res.valid_bundle);
        assert_eq!(batch_res.item_count, 2);
        assert_eq!(batch_res.bundle_kind, "batch");

        // Tamper checks
        let tampered_mode = single_json.replace("\"mode\": \"MOCK\"", "\"mode\": \"REAL\"");
        assert!(verify_mock_bundle_json(&tampered_mode).is_err());

        let tampered_schema =
            single_json.replace("\"schema\": \"refapp-mock-v0\"", "\"schema\": \"v1\"");
        assert!(verify_mock_bundle_json(&tampered_schema).is_err());

        let tampered_crypto =
            single_json.replace("\"crypto\": \"none\"", "\"crypto\": \"zk-snark\"");
        assert!(verify_mock_bundle_json(&tampered_crypto).is_err());

        let tampered_suite = single_json.replace("\"suite_id\": null", "\"suite_id\": \"suite-a\"");
        assert!(verify_mock_bundle_json(&tampered_suite).is_err());

        let tampered_banner = single_json.replace(MOCK_BANNER, "TAMPERED BANNER");
        assert!(verify_mock_bundle_json(&tampered_banner).is_err());

        let forged_valid = single_json.replace("\"status\": null", "\"status\": \"VALID\"");
        assert!(verify_mock_bundle_json(&forged_valid).is_err());

        let forged_continue = single_json.replace("\"status\": null", "\"status\": \"CONTINUE\"");
        assert!(verify_mock_bundle_json(&forged_continue).is_err());

        // Duplicate key or trailing garbage must fail closed
        let dup_key = format!(
            "{{\"mode\":\"MOCK\",\"mode\":\"MOCK\",\"schema\":\"{MOCK_SCHEMA}\",\"crypto\":\"none\",\"suite_id\":null,\"banner\":\"{MOCK_BANNER}\"}}"
        );
        assert!(verify_mock_bundle_json(&dup_key).is_err());
        let trailing = format!("{single_json} trailing");
        assert!(verify_mock_bundle_json(&trailing).is_err());

        // Tampered nested item inside batch must fail closed
        let tampered_nested = batch_json.replacen("\"status\": null", "\"status\": \"VALID\"", 1);
        assert!(verify_mock_bundle_json(&tampered_nested).is_err());
    }
}
