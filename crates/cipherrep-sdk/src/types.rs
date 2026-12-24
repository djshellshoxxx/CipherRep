//! Public contract types and opaque handles for `cipherrep-sdk`.
//!
//! Contract types are the only public types; internal domain types from
//! `cipherrep-verifier`, `cipherrep-reputation`, and `cipherrep-lifecycle` are
//! never re-exported.

use crate::error::{SdkErrorCode, VerifierStatus};
use crate::limits::cost;

/// Explicit deployment-defined resource bounds (`contract.v0.json#ResourceLimits`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Maximum input payload length in bytes (must be `>= 1` and within I-JSON safe range).
    pub max_input_bytes: i64,
    /// Maximum list/array element count (must be `>= 0` and within I-JSON safe range).
    pub max_list_length: i64,
}

impl ResourceLimits {
    /// Construct explicit resource limits.
    #[must_use]
    pub const fn new(max_input_bytes: i64, max_list_length: i64) -> Self {
        Self {
            max_input_bytes,
            max_list_length,
        }
    }
}

/// Explicit configuration passed to [`crate::init`]. No defaults are read from environment or globals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// Exact protocol major version supported by this verifier instance (non-negative safe integer).
    pub supported_major: i64,
    /// Known critical extension field names understood by this verifier instance.
    pub known_critical_fields: Vec<String>,
    /// Caller-declared capability labels (clock, entropy, storage, or noncryptographic mock modes).
    pub capabilities: Vec<String>,
    /// Explicit resource limits for inputs and lists.
    pub limits: ResourceLimits,
}

/// Opaque verifier client handle created by [`crate::init`].
///
/// Not `Clone` per `sdk/contracts/targets/rust.md`. Holds explicit configuration
/// with zero global state.
#[derive(Debug)]
pub struct ClientHandle {
    pub(crate) supported_major: u64,
    pub(crate) known_critical_fields: Vec<String>,
    pub(crate) capabilities: Vec<String>,
    pub(crate) max_input_bytes: usize,
    pub(crate) max_list_length: usize,
}

impl ClientHandle {
    /// Supported protocol major version owned by this handle.
    #[must_use]
    pub const fn supported_major(&self) -> u64 {
        self.supported_major
    }

    /// Configured maximum input size in bytes.
    #[must_use]
    pub const fn max_input_bytes(&self) -> usize {
        self.max_input_bytes
    }

    /// Configured maximum list length.
    #[must_use]
    pub const fn max_list_length(&self) -> usize {
        self.max_list_length
    }

    /// Declared capabilities on this handle.
    #[must_use]
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }
}

/// Opaque immutable policy handle created by [`crate::load_policy`].
///
/// Not `Clone` per `sdk/contracts/targets/rust.md`. Safe to read concurrently
/// once loaded (`Send + Sync`).
#[derive(Debug)]
pub struct PolicyHandle {
    pub(crate) policy_id: String,
    pub(crate) domain_id: String,
    pub(crate) audience_id: String,
    pub(crate) allowed_suites: Vec<String>,
    pub(crate) threshold: i64,
    pub(crate) minimum_count: i64,
    pub(crate) max_snapshot_age: u64,
}

impl PolicyHandle {
    /// Bound policy identifier.
    #[must_use]
    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }

    /// Bound domain identifier.
    #[must_use]
    pub fn domain_id(&self) -> &str {
        &self.domain_id
    }

    /// Bound verifier audience identifier.
    #[must_use]
    pub fn audience_id(&self) -> &str {
        &self.audience_id
    }

    /// Allowed cryptographic suite labels for policy binding checks.
    #[must_use]
    pub fn allowed_suites(&self) -> &[String] {
        &self.allowed_suites
    }

    /// R0 threshold (`0..=100`).
    #[must_use]
    pub const fn threshold(&self) -> i64 {
        self.threshold
    }

    /// R0 minimum rating count (`>= 1`).
    #[must_use]
    pub const fn minimum_count(&self) -> i64 {
        self.minimum_count
    }

    /// Maximum acceptable snapshot age (non-negative ticks).
    #[must_use]
    pub const fn max_snapshot_age(&self) -> u64 {
        self.max_snapshot_age
    }
}

/// Opaque wire bytes blocked pending owner decisions D3 and D4.
///
/// SDK code never parses or inspects these bytes before D3 and D4 are decided.
#[derive(Clone, PartialEq, Eq)]
pub struct OpaqueBytes {
    inner: Vec<u8>,
}

impl OpaqueBytes {
    /// Wrap raw bytes without parsing or interpreting them.
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self { inner: bytes }
    }

    /// Byte length of the opaque buffer.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// True if the opaque buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl std::fmt::Debug for OpaqueBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OpaqueBytes([redacted; {} bytes])", self.inner.len())
    }
}

/// Incoming protocol version header (`contract.v0.json#VersionClaim`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionClaim {
    /// Incoming protocol major version.
    pub major: i64,
    /// Incoming protocol minor version.
    pub minor: i64,
    /// Critical extension field names carried by the message.
    pub critical_fields: Vec<String>,
}

/// Decision returned by [`crate::negotiate_version_claim`] (`contract.v0.json#VersionDecision`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionDecision {
    /// True only when exact major matched and every critical field was known.
    pub accepted: bool,
    /// Rejection reason when `accepted` is `false`.
    pub reason_code: Option<SdkErrorCode>,
}

/// Supported policy document encoding (`contract.v0.json#PolicyDocument`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyEncoding {
    /// UTF-8 I-JSON document (`json-utf8`).
    JsonUtf8,
}

/// Raw policy document passed to [`crate::load_policy_document`].
#[derive(Clone, PartialEq, Eq)]
pub struct PolicyDocument {
    /// Wire encoding of `document`.
    pub encoding: PolicyEncoding,
    /// Raw UTF-8 encoded JSON bytes.
    pub document: Vec<u8>,
}

impl std::fmt::Debug for PolicyDocument {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyDocument")
            .field("encoding", &self.encoding)
            .field(
                "document",
                &format_args!("[REDACTED; {} bytes]", self.document.len()),
            )
            .finish()
    }
}

/// Presentation-side policy binding fields checked against a [`PolicyHandle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedBindingInput {
    /// Policy identifier carried by the presentation.
    pub policy_id: String,
    /// Domain identifier carried by the presentation.
    pub domain_id: String,
    /// Suite identifier carried by the presentation.
    pub suite_id: String,
    /// Audience identifier carried by the presentation.
    pub audience_id: String,
}

/// Answer of a [`ReplayStore`] to a single challenge lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReplayLookup {
    /// The challenge has not been accepted before.
    Unseen,
    /// The challenge was already accepted.
    Seen,
    /// The store could not answer. The operation returns no verdict.
    Unavailable,
}

/// Caller-supplied read-only challenge replay store for [`crate::check_freshness`].
///
/// The SDK holds no global state; recording accepted challenges is the caller's job.
pub trait ReplayStore {
    /// True if `challenge_id` has already been accepted by this verifier.
    fn has_seen(&self, challenge_id: &str) -> bool;

    /// Look up `challenge_id`. Stores that can fail override this and return
    /// [`ReplayLookup::Unavailable`]; the SDK calls this method, not [`Self::has_seen`].
    fn lookup(&self, challenge_id: &str) -> ReplayLookup {
        if self.has_seen(challenge_id) {
            ReplayLookup::Seen
        } else {
            ReplayLookup::Unseen
        }
    }

    /// True if the store holds an entry that is not a challenge identifier (an empty
    /// string). Checks then return `INVALID / INVALID_ENCODING`.
    fn has_malformed_entry(&self) -> bool {
        false
    }

    /// Optional known count of seen challenges for [`ResourceLimits::max_list_length`] enforcement.
    ///
    /// In-memory list stores ([`SliceReplayStore`], [`VecReplayStore`]) report `Some(len)`.
    fn seen_len(&self) -> Option<usize> {
        None
    }

    /// Optional byte-budget cost of the seen challenges for
    /// [`ResourceLimits::max_input_bytes`] enforcement: the sum of each entry's UTF-8
    /// length, an empty entry counting as one byte.
    ///
    /// In-memory list stores report `Some`; a store returning `None` is not charged.
    fn seen_bytes(&self) -> Option<usize> {
        None
    }
}

/// Simple slice-backed [`ReplayStore`] for deterministic checks and tests.
#[derive(Debug, Clone, Copy)]
pub struct SliceReplayStore<'a>(pub &'a [&'a str]);

impl ReplayStore for SliceReplayStore<'_> {
    fn has_seen(&self, challenge_id: &str) -> bool {
        self.0.contains(&challenge_id)
    }

    fn seen_len(&self) -> Option<usize> {
        Some(self.0.len())
    }

    fn seen_bytes(&self) -> Option<usize> {
        Some(total_cost(self.0.iter().copied()))
    }

    fn has_malformed_entry(&self) -> bool {
        self.0.iter().any(|entry| entry.is_empty())
    }
}

/// Owned vector-backed [`ReplayStore`].
#[derive(Debug, Clone, Default)]
pub struct VecReplayStore(pub Vec<String>);

impl ReplayStore for VecReplayStore {
    fn has_seen(&self, challenge_id: &str) -> bool {
        self.0.iter().any(|seen| seen == challenge_id)
    }

    fn seen_len(&self) -> Option<usize> {
        Some(self.0.len())
    }

    fn seen_bytes(&self) -> Option<usize> {
        Some(total_cost(self.0.iter().map(String::as_str)))
    }

    fn has_malformed_entry(&self) -> bool {
        self.0.iter().any(String::is_empty)
    }
}

fn total_cost<'a>(entries: impl Iterator<Item = &'a str>) -> usize {
    entries.map(cost).fold(0, usize::saturating_add)
}

/// Presentation timing and challenge fields checked by [`crate::check_freshness`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshnessPresentation {
    /// Issuance time tick (non-negative safe integer).
    pub issued_at: i64,
    /// Expiry time tick (strictly greater than `issued_at`).
    pub expires_at: i64,
    /// Snapshot timestamp tick (non-negative safe integer).
    pub snapshot_time: i64,
    /// Non-empty challenge identifier.
    pub challenge_id: String,
}

/// Reference to an authenticated snapshot (`contract.v0.json#SnapshotRef`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRef {
    /// Snapshot identifier.
    pub snapshot_id: String,
    /// Snapshot epoch number.
    pub epoch: i64,
    /// Bound policy version label.
    pub policy_version: String,
}

/// Input to blocked operation [`crate::verify_presentation`] (`contract.v0.json#PresentationInput`).
#[derive(Clone, PartialEq, Eq)]
pub struct PresentationInput {
    /// Opaque presentation payload (blocked by D3, D4).
    pub presentation: OpaqueBytes,
    /// Verifier-issued challenge bytes.
    pub challenge: Vec<u8>,
    /// Verifier audience label.
    pub audience: String,
    /// Referenced snapshot metadata.
    pub snapshot: SnapshotRef,
    /// Caller-supplied current Unix timestamp.
    pub now_unix_seconds: i64,
}

impl std::fmt::Debug for PresentationInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PresentationInput")
            .field("presentation", &self.presentation)
            .field(
                "challenge",
                &format_args!("[REDACTED; {} bytes]", self.challenge.len()),
            )
            .field("audience", &self.audience)
            .field("snapshot", &self.snapshot)
            .field("now_unix_seconds", &self.now_unix_seconds)
            .finish()
    }
}

/// Input to blocked operation [`crate::validate_credential`] (`contract.v0.json#CredentialInput`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialInput {
    /// Opaque credential bytes (blocked by D3, D4).
    pub credential_bytes: OpaqueBytes,
}

/// Verifier result returned as a value (never coerced to a boolean).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationResult {
    /// Primary outcome status (`VALID`, `INVALID`, `UNSUPPORTED`, `STALE`, `INDETERMINATE`, or gate-only `CONTINUE`).
    pub status: VerifierStatus,
    /// Optional reason code when rejected or non-passing.
    pub reason: Option<SdkErrorCode>,
    /// Policy identifier associated with this check, if applicable.
    pub policy_id: Option<String>,
    /// Names of checks passed by this call.
    pub checks_passed: Vec<String>,
    /// True when produced by noncryptographic mock evaluation.
    ///
    /// A result with `mock == true` NEVER authorizes a real CipherRep claim.
    pub mock: bool,
}

impl VerificationResult {
    /// True ONLY when `status == VerifierStatus::Valid` AND `mock == false`.
    ///
    /// Always `false` in v0 because cryptographic verification is blocked by D3/D4.
    #[must_use]
    pub const fn authorizes_claim(&self) -> bool {
        matches!(self.status, VerifierStatus::Valid) && !self.mock
    }

    /// Convert a version-gate result into a contract [`VersionDecision`].
    #[must_use]
    pub const fn to_version_decision(&self) -> VersionDecision {
        VersionDecision {
            accepted: matches!(self.status, VerifierStatus::Continue),
            reason_code: self.reason,
        }
    }
}

/// Closed set of the four lifecycle state machines (`contract.v0.json#LifecycleEvent`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LifecycleMachine {
    /// Authorization lifecycle (`created -> issued -> consumed | expired | revoked`).
    Authorization,
    /// Contribution lifecycle (`submitted -> validated -> included | rejected; included -> superseded | revoked`).
    Contribution,
    /// Snapshot lifecycle (`collecting -> committed -> active -> superseded | expired`).
    Snapshot,
    /// Presentation lifecycle (`requested -> generated -> verified | rejected | expired`).
    Presentation,
}

impl LifecycleMachine {
    /// Canonical lowercase label matching `contract.v0.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authorization => "authorization",
            Self::Contribution => "contribution",
            Self::Snapshot => "snapshot",
            Self::Presentation => "presentation",
        }
    }

    /// Parse from the canonical lowercase label.
    #[must_use]
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "authorization" => Some(Self::Authorization),
            "contribution" => Some(Self::Contribution),
            "snapshot" => Some(Self::Snapshot),
            "presentation" => Some(Self::Presentation),
            _ => None,
        }
    }
}

/// Single explicit lifecycle event request (`contract.v0.json#LifecycleEvent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleEventInput {
    /// Target lifecycle state machine.
    pub machine: LifecycleMachine,
    /// Current state label.
    pub current_state: String,
    /// Explicit event label to apply.
    pub event: String,
}

/// Result of applying a single explicit lifecycle event (`contract.v0.json#LifecycleResult`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleResult {
    /// Resulting state label after the explicit transition.
    pub next_state: String,
    /// Always `false` in v0 (idempotent replay policy is UNDECIDED in `contract.v0.json`).
    pub idempotent_replay: bool,
}

/// Result of replaying a sequence of lifecycle events from the machine's initial state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleReplayResult {
    /// Gate status (`CONTINUE` when all events succeeded, `INVALID` on refusal).
    pub status: VerifierStatus,
    /// Refusal reason when `status == VerifierStatus::Invalid`.
    pub reason: Option<SdkErrorCode>,
    /// Final state label when `status == VerifierStatus::Continue`.
    pub final_state: Option<String>,
}

/// Single lifecycle precondition trace checked in stage 4 of [`ClientHandle::evaluate_pipeline`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineLifecycleTrace {
    /// Target lifecycle state machine.
    pub machine: LifecycleMachine,
    /// Sequence of event labels replayed from the machine's initial state.
    pub events: Vec<String>,
}

/// Typed input to [`ClientHandle::evaluate_pipeline`] (`P10-pipeline`, PROVISIONAL).
///
/// Combines incoming protocol version, presented policy binding, freshness presentation,
/// caller-supplied evaluation tick, optional lifecycle traces, and synthetic R0 ratings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineInput {
    /// Incoming protocol version header checked against the client handle (P06).
    pub version: VersionClaim,
    /// Binding fields carried by the presentation checked against the loaded policy (P02).
    pub presented_binding: PresentedBindingInput,
    /// Presentation timing window and challenge checked against `now` and replay store (P02).
    pub presentation: FreshnessPresentation,
    /// Caller-supplied current tick (non-negative I-JSON safe integer; no ambient clock).
    pub now: i64,
    /// Optional lifecycle precondition traces checked in order (P05).
    pub lifecycle_traces: Vec<PipelineLifecycleTrace>,
    /// Synthetic ratings evaluated against the loaded policy's R0 threshold and minimum count.
    pub ratings: Vec<i64>,
}

/// Record class separating private conversational messages from required reputation evidence
/// (`CR-COM-retention`, PROVISIONAL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordClass {
    /// Private conversational message eligible for participant-configured local expiry.
    ConversationalMessage,
    /// Signed ratings, aggregate snapshots, dispute records, or recovery material.
    /// Must never be expired or purged by conversational expiry policies (CR-COM-001).
    ReputationEvidence,
}

impl RecordClass {
    /// Canonical lowercase wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConversationalMessage => "conversational_message",
            Self::ReputationEvidence => "reputation_evidence",
        }
    }

    /// Parse from canonical lowercase wire label.
    #[must_use]
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "conversational_message" => Some(Self::ConversationalMessage),
            "reputation_evidence" => Some(Self::ReputationEvidence),
            _ => None,
        }
    }
}

/// Participant-configured local expiry policy (`CR-COM-retention`, PROVISIONAL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExpiryPolicy {
    /// Record does not expire automatically.
    NoExpiry,
    /// Record expires at half-open boundary `now >= sent_at + ttl`.
    AfterSend {
        /// Non-negative time-to-live in abstract ticks (I-JSON safe integer).
        ttl: i64,
    },
    /// Record expires at half-open boundary `now >= read_at + ttl` once read.
    AfterRead {
        /// Non-negative time-to-live in abstract ticks after `read_at` (I-JSON safe integer).
        ttl: i64,
    },
}

/// Action requested against a record during retention evaluation (`CR-COM-retention`, PROVISIONAL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetentionAction {
    /// Inspect the record's retention state without executing a local purge.
    Evaluate,
    /// Request local removal of an expired conversational message.
    Purge,
}

impl RetentionAction {
    /// Canonical lowercase wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Evaluate => "evaluate",
            Self::Purge => "purge",
        }
    }

    /// Parse from canonical lowercase wire label.
    #[must_use]
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "evaluate" => Some(Self::Evaluate),
            "purge" => Some(Self::Purge),
            _ => None,
        }
    }
}

/// Resulting state of the CR-COM-001 messaging retention state machine (PROVISIONAL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetentionState {
    /// Local record is actively retained.
    Retained,
    /// Conversational message has reached or passed expiry and is eligible for local purge.
    ExpiredPurgeEligible,
    /// Expired conversational message has been locally purged. Terminal.
    Purged,
}

impl RetentionState {
    /// Canonical lowercase wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Retained => "retained",
            Self::ExpiredPurgeEligible => "expired_purge_eligible",
            Self::Purged => "purged",
        }
    }

    /// Parse from canonical lowercase wire label.
    #[must_use]
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "retained" => Some(Self::Retained),
            "expired_purge_eligible" => Some(Self::ExpiredPurgeEligible),
            "purged" => Some(Self::Purged),
            _ => None,
        }
    }
}

/// Typed input to [`ClientHandle::evaluate_retention`] (`CR-COM-retention`, PROVISIONAL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RetentionInput {
    /// Record class separating conversational messages from reputation evidence.
    pub record_class: RecordClass,
    /// Participant-configured local expiry policy.
    pub policy: ExpiryPolicy,
    /// Tick when the record was sent or created (non-negative I-JSON safe integer).
    pub sent_at: i64,
    /// Optional tick when a conversational message was read (non-negative I-JSON safe integer).
    pub read_at: Option<i64>,
    /// Caller-supplied current evaluation tick (non-negative I-JSON safe integer; no ambient clock).
    pub now: i64,
    /// Requested retention action (`Evaluate` or `Purge`).
    pub requested_action: RetentionAction,
}

/// Result of [`ClientHandle::evaluate_retention`] (`CR-COM-retention`, PROVISIONAL).
///
/// Noncryptographic local retention outcome. Never emits [`VerifierStatus::Valid`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RetentionResult {
    /// Gate status (`CONTINUE` on acceptance, `INVALID` on rejection).
    pub status: VerifierStatus,
    /// Rejection reason when `status == VerifierStatus::Invalid`.
    pub reason: Option<SdkErrorCode>,
    /// Resulting retention state, present iff `status == VerifierStatus::Continue`.
    pub state: Option<RetentionState>,
    /// Always `true` in v0 (noncryptographic local retention model).
    pub mock: bool,
}

/// Issuance provenance of a reputation contribution (`P11-diversity-confidence`, PROVISIONAL).
///
/// Only [`Provenance::Native`] is eligible for CipherRep aggregates (`spec/native-issuance-policy.md`).
/// Non-native provenances fail closed with `INVALID / INVALID_ELIGIBILITY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Provenance {
    /// Native CipherRep rating credential issued for a newly eligible event.
    Native,
    /// Imported historical score or CSV rating (ineligible).
    Imported,
    /// Converted legacy review or credential (ineligible).
    Legacy,
    /// External marketplace stars or ratings API score (ineligible).
    External,
    /// Wrapped or re-signed external rating (ineligible).
    Wrapped,
}

impl Provenance {
    /// All known provenance variants in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::Native,
        Self::Imported,
        Self::Legacy,
        Self::External,
        Self::Wrapped,
    ];

    /// Canonical lowercase wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Imported => "imported",
            Self::Legacy => "legacy",
            Self::External => "external",
            Self::Wrapped => "wrapped",
        }
    }

    /// Parse from canonical lowercase wire label.
    #[must_use]
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "native" => Some(Self::Native),
            "imported" => Some(Self::Imported),
            "legacy" => Some(Self::Legacy),
            "external" => Some(Self::External),
            "wrapped" => Some(Self::Wrapped),
            _ => None,
        }
    }

    /// Returns `true` iff this provenance is native CipherRep issuance.
    #[must_use]
    pub const fn is_native(self) -> bool {
        matches!(self, Self::Native)
    }
}

/// Single rating contribution evaluated by [`crate::evaluate_diversity`]
/// (`P11-diversity-confidence`, PROVISIONAL).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct DiversityContribution {
    /// Opaque non-empty counterparty identifier (compared verbatim with no normalization).
    pub counterparty_id: String,
    /// Rating on the inclusive `0..=100` integer scale (zero/unfavorable ratings counted).
    pub rating: i64,
    /// Issuance provenance; only [`Provenance::Native`] is eligible.
    pub provenance: Provenance,
}

impl std::fmt::Debug for DiversityContribution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DiversityContribution")
            .field(
                "counterparty_id",
                &format_args!("[REDACTED; {} bytes]", self.counterparty_id.len()),
            )
            .field("rating", &self.rating)
            .field("provenance", &self.provenance)
            .finish()
    }
}

/// Candidate policy thresholds for [`crate::evaluate_diversity`]
/// (`P11-diversity-confidence`, PROVISIONAL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DiversityPolicy {
    /// Minimum distinct native counterparties (`u_min >= 1`).
    pub min_unique_counterparties: i64,
    /// Repeat threshold (`k >= 2`) for `R_k`.
    pub repeat_k: i64,
    /// Minimum repeat counterparties (`r_min >= 0`).
    pub min_repeat_counterparties: i64,
    /// Maximum contribution per counterparty (`cap >= 1`) toward saturated depth `D`.
    pub per_counterparty_cap: i64,
    /// Minimum saturated depth (`d_min >= 1`).
    pub min_saturated_depth: i64,
    /// Minimum total native ratings (`t_min >= 1`).
    pub min_total_ratings: i64,
}

/// Result of [`crate::evaluate_diversity`] (`P11-diversity-confidence`, PROVISIONAL).
///
/// Candidate integer metrics (`U`, `R_k`, `D`, `T`) are NOT calibrated fraud probabilities
/// and NEVER prove non-collusion. Never emits [`VerifierStatus::Valid`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DiversityResult {
    /// Gate status (`CONTINUE` on pass, `INVALID` on rejection). Never `VALID`.
    pub status: VerifierStatus,
    /// Rejection reason when `status == VerifierStatus::Invalid`.
    pub reason: Option<SdkErrorCode>,
    /// Breadth `U`: distinct native counterparties (zeroed on encoding/eligibility rejection).
    pub unique_counterparties: u64,
    /// Repeat coverage `R_k`: native counterparties with at least `repeat_k` native ratings.
    pub repeat_counterparties: u64,
    /// Saturated depth `D = sum_i min(n_i, per_counterparty_cap)`.
    pub saturated_depth: u64,
    /// Total native ratings `T = sum_i n_i`.
    pub total_ratings: u64,
    /// Always `true` in v0 (noncryptographic candidate metric evaluation).
    pub mock: bool,
}

impl DiversityResult {
    /// Always `false`: noncryptographic diversity checks never authorize a real CipherRep claim.
    #[must_use]
    pub const fn authorizes_claim(&self) -> bool {
        false
    }
}

/// Per-fixture conformance verdict (`contract.v0.json#ConformanceResult`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConformanceResult {
    /// Fixture identifier extracted from the fixture JSON document.
    pub fixture_id: String,
    /// Observed status matching `cipherrep-conformance`.
    pub status: VerifierStatus,
    /// Observed reason code, if any.
    pub reason: Option<SdkErrorCode>,
    /// Observed final state (set for accepted `P05-lifecycle` and `CR-COM-retention` fixtures).
    pub final_state: Option<String>,
}
