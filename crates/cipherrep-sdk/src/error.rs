//! Closed SDK error vocabulary and verifier status model from `sdk/contracts/contract.v0.json`.
//!
//! All error messages are static string slices so untrusted input or future
//! secret material is never formatted into error text.

use std::fmt;

use cipherrep_types::{Reason, Status};

/// CR-ENG-002 error categories (PROVISIONAL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCategory {
    /// Malformed or semantically invalid input.
    InvalidInput,
    /// Unsupported protocol version, suite, or critical extension.
    Unsupported,
    /// Presentation or snapshot is outside freshness bounds.
    Stale,
    /// Required trusted data is unavailable.
    Indeterminate,
    /// State conflict such as duplicate consume or replayed challenge.
    Conflict,
    /// Capability unavailable or blocked by open owner decisions (e.g. D3/D4).
    CapabilityUnavailable,
}

impl ErrorCategory {
    /// Canonical string label for this category.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "INVALID_INPUT",
            Self::Unsupported => "UNSUPPORTED",
            Self::Stale => "STALE",
            Self::Indeterminate => "INDETERMINATE",
            Self::Conflict => "CONFLICT",
            Self::CapabilityUnavailable => "CAPABILITY_UNAVAILABLE",
        }
    }

    /// Stable numeric code for FFI bindings (`1..=6`).
    #[must_use]
    pub const fn numeric_code(self) -> i32 {
        match self {
            Self::InvalidInput => 1,
            Self::Unsupported => 2,
            Self::Stale => 3,
            Self::Indeterminate => 4,
            Self::Conflict => 5,
            Self::CapabilityUnavailable => 6,
        }
    }

    /// All categories in contract declaration order.
    pub const ALL: &'static [Self] = &[
        Self::InvalidInput,
        Self::Unsupported,
        Self::Stale,
        Self::Indeterminate,
        Self::Conflict,
        Self::CapabilityUnavailable,
    ];
}

impl fmt::Display for ErrorCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Primary verifier outcome status (`spec/verifier-outcomes.md`).
///
/// Only [`VerifierStatus::Valid`] (from a non-mock cryptographic verification,
/// currently blocked by D3/D4) authorizes a positive claim.
/// [`VerifierStatus::Continue`] is strictly a fixture/gate-only status meaning
/// "this gate did not reject; later checks pending" and MUST NEVER authorize a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerifierStatus {
    /// All required checks pass (in v0, only produced by mock R0 arithmetic with `mock = true`).
    Valid,
    /// A well-supported protocol instance violates a check.
    Invalid,
    /// Required version, suite, critical extension, or policy feature is unknown.
    Unsupported,
    /// Proof or required trust/snapshot material is outside accepted freshness bounds.
    Stale,
    /// Required trusted information is unavailable, not proven false.
    Indeterminate,
    /// Gate/fixture-only: this gate did not reject; later checks pending. Never an authorization.
    Continue,
}

impl VerifierStatus {
    /// Canonical uppercase wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "VALID",
            Self::Invalid => "INVALID",
            Self::Unsupported => "UNSUPPORTED",
            Self::Stale => "STALE",
            Self::Indeterminate => "INDETERMINATE",
            Self::Continue => "CONTINUE",
        }
    }

    /// Stable numeric code for FFI bindings (`1..=6`).
    #[must_use]
    pub const fn numeric_code(self) -> i32 {
        match self {
            Self::Valid => 1,
            Self::Invalid => 2,
            Self::Unsupported => 3,
            Self::Stale => 4,
            Self::Indeterminate => 5,
            Self::Continue => 6,
        }
    }

    /// Parse from the canonical uppercase wire label.
    #[must_use]
    pub fn from_label(label: &str) -> Option<Self> {
        match label {
            "VALID" => Some(Self::Valid),
            "INVALID" => Some(Self::Invalid),
            "UNSUPPORTED" => Some(Self::Unsupported),
            "STALE" => Some(Self::Stale),
            "INDETERMINATE" => Some(Self::Indeterminate),
            "CONTINUE" => Some(Self::Continue),
            _ => None,
        }
    }

    /// Convert from internal contract crate status.
    #[must_use]
    pub(crate) fn from_core_status(status: Status) -> Self {
        match status {
            Status::Valid => Self::Valid,
            Status::Invalid => Self::Invalid,
            Status::Unsupported => Self::Unsupported,
            Status::Stale => Self::Stale,
            Status::Indeterminate => Self::Indeterminate,
            Status::Continue => Self::Continue,
            _ => Self::Invalid,
        }
    }
}

impl fmt::Display for VerifierStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed set of all 22 contract error and reason codes (`sdk/contracts/contract.v0.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SdkErrorCode {
    /// Malformed or wrongly typed encoding.
    InvalidEncoding,
    /// Cryptographic signature check failed.
    InvalidSignature,
    /// Cryptographic proof check failed.
    InvalidProof,
    /// Eligibility check failed.
    InvalidEligibility,
    /// Duplicate authorization or contribution (verifier reason code).
    DuplicateAuthorization,
    /// Aggregate does not match committed set.
    AggregateMismatch,
    /// Snapshot is incomplete.
    IncompleteSnapshot,
    /// Policy, threshold, domain, or minimum count not met.
    PolicyMismatch,
    /// Presentation audience does not match verifier audience.
    AudienceMismatch,
    /// Presentation has expired.
    ExpiredPresentation,
    /// Credential has been revoked.
    RevokedCredential,
    /// Protocol major version is unsupported.
    UnsupportedVersion,
    /// Suite is not on the verifier allow-list.
    UnsupportedSuite,
    /// A critical field is not understood.
    UnsupportedCriticalField,
    /// Snapshot age exceeds maximum accepted age.
    StaleSnapshot,
    /// Required trust data is unavailable.
    TrustDataUnavailable,
    /// Lifecycle event is not an edge from the current state.
    InvalidTransition,
    /// Presentation or snapshot is dated after the verifier's current time.
    NotYetValid,
    /// Challenge was already accepted by this verifier.
    ReplayedChallenge,
    /// Caller-supplied SDK argument failed validation (PROPOSED, sdk-only).
    InvalidInput,
    /// Requested capability or operation is unavailable or blocked (PROPOSED, sdk-only).
    CapabilityUnavailable,
    /// Authorization was already consumed and cannot be consumed twice (PROPOSED).
    AuthorizationAlreadyConsumed,
}

impl SdkErrorCode {
    /// All 22 error codes in `sdk/contracts/contract.v0.json` declaration order.
    pub const ALL: &'static [Self] = &[
        Self::InvalidEncoding,
        Self::InvalidSignature,
        Self::InvalidProof,
        Self::InvalidEligibility,
        Self::DuplicateAuthorization,
        Self::AggregateMismatch,
        Self::IncompleteSnapshot,
        Self::PolicyMismatch,
        Self::AudienceMismatch,
        Self::ExpiredPresentation,
        Self::RevokedCredential,
        Self::UnsupportedVersion,
        Self::UnsupportedSuite,
        Self::UnsupportedCriticalField,
        Self::StaleSnapshot,
        Self::TrustDataUnavailable,
        Self::InvalidTransition,
        Self::NotYetValid,
        Self::ReplayedChallenge,
        Self::InvalidInput,
        Self::CapabilityUnavailable,
        Self::AuthorizationAlreadyConsumed,
    ];

    /// Canonical string code matching `sdk/contracts/contract.v0.json`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidEncoding => "INVALID_ENCODING",
            Self::InvalidSignature => "INVALID_SIGNATURE",
            Self::InvalidProof => "INVALID_PROOF",
            Self::InvalidEligibility => "INVALID_ELIGIBILITY",
            Self::DuplicateAuthorization => "DUPLICATE_AUTHORIZATION",
            Self::AggregateMismatch => "AGGREGATE_MISMATCH",
            Self::IncompleteSnapshot => "INCOMPLETE_SNAPSHOT",
            Self::PolicyMismatch => "POLICY_MISMATCH",
            Self::AudienceMismatch => "AUDIENCE_MISMATCH",
            Self::ExpiredPresentation => "EXPIRED_PRESENTATION",
            Self::RevokedCredential => "REVOKED_CREDENTIAL",
            Self::UnsupportedVersion => "UNSUPPORTED_VERSION",
            Self::UnsupportedSuite => "UNSUPPORTED_SUITE",
            Self::UnsupportedCriticalField => "UNSUPPORTED_CRITICAL_FIELD",
            Self::StaleSnapshot => "STALE_SNAPSHOT",
            Self::TrustDataUnavailable => "TRUST_DATA_UNAVAILABLE",
            Self::InvalidTransition => "INVALID_TRANSITION",
            Self::NotYetValid => "NOT_YET_VALID",
            Self::ReplayedChallenge => "REPLAYED_CHALLENGE",
            Self::InvalidInput => "INVALID_INPUT",
            Self::CapabilityUnavailable => "CAPABILITY_UNAVAILABLE",
            Self::AuthorizationAlreadyConsumed => "AUTHORIZATION_ALREADY_CONSUMED",
        }
    }

    /// Parse a canonical contract error code string.
    #[must_use]
    pub fn from_code_str(code: &str) -> Option<Self> {
        match code {
            "INVALID_ENCODING" => Some(Self::InvalidEncoding),
            "INVALID_SIGNATURE" => Some(Self::InvalidSignature),
            "INVALID_PROOF" => Some(Self::InvalidProof),
            "INVALID_ELIGIBILITY" => Some(Self::InvalidEligibility),
            "DUPLICATE_AUTHORIZATION" => Some(Self::DuplicateAuthorization),
            "AGGREGATE_MISMATCH" => Some(Self::AggregateMismatch),
            "INCOMPLETE_SNAPSHOT" => Some(Self::IncompleteSnapshot),
            "POLICY_MISMATCH" => Some(Self::PolicyMismatch),
            "AUDIENCE_MISMATCH" => Some(Self::AudienceMismatch),
            "EXPIRED_PRESENTATION" => Some(Self::ExpiredPresentation),
            "REVOKED_CREDENTIAL" => Some(Self::RevokedCredential),
            "UNSUPPORTED_VERSION" => Some(Self::UnsupportedVersion),
            "UNSUPPORTED_SUITE" => Some(Self::UnsupportedSuite),
            "UNSUPPORTED_CRITICAL_FIELD" => Some(Self::UnsupportedCriticalField),
            "STALE_SNAPSHOT" => Some(Self::StaleSnapshot),
            "TRUST_DATA_UNAVAILABLE" => Some(Self::TrustDataUnavailable),
            "INVALID_TRANSITION" => Some(Self::InvalidTransition),
            "NOT_YET_VALID" => Some(Self::NotYetValid),
            "REPLAYED_CHALLENGE" => Some(Self::ReplayedChallenge),
            "INVALID_INPUT" => Some(Self::InvalidInput),
            "CAPABILITY_UNAVAILABLE" => Some(Self::CapabilityUnavailable),
            "AUTHORIZATION_ALREADY_CONSUMED" => Some(Self::AuthorizationAlreadyConsumed),
            _ => None,
        }
    }

    /// CR-ENG-002 category for this error code (PROVISIONAL).
    #[must_use]
    pub const fn category(self) -> ErrorCategory {
        match self {
            Self::InvalidEncoding
            | Self::InvalidSignature
            | Self::InvalidProof
            | Self::InvalidEligibility
            | Self::AggregateMismatch
            | Self::PolicyMismatch
            | Self::AudienceMismatch
            | Self::RevokedCredential
            | Self::InvalidTransition
            | Self::NotYetValid
            | Self::InvalidInput => ErrorCategory::InvalidInput,

            Self::UnsupportedVersion | Self::UnsupportedSuite | Self::UnsupportedCriticalField => {
                ErrorCategory::Unsupported
            }

            Self::ExpiredPresentation | Self::StaleSnapshot => ErrorCategory::Stale,

            Self::IncompleteSnapshot | Self::TrustDataUnavailable => ErrorCategory::Indeterminate,

            Self::DuplicateAuthorization
            | Self::ReplayedChallenge
            | Self::AuthorizationAlreadyConsumed => ErrorCategory::Conflict,

            Self::CapabilityUnavailable => ErrorCategory::CapabilityUnavailable,
        }
    }

    /// Verifier status mapped by `sdk/contracts/contract.v0.json`, or `None` if undecided/sdk-only.
    #[must_use]
    pub const fn verifier_status(self) -> Option<VerifierStatus> {
        match self {
            Self::InvalidEncoding
            | Self::InvalidSignature
            | Self::InvalidProof
            | Self::InvalidEligibility
            | Self::DuplicateAuthorization
            | Self::AggregateMismatch
            | Self::PolicyMismatch
            | Self::AudienceMismatch
            | Self::InvalidTransition
            | Self::NotYetValid
            | Self::ReplayedChallenge => Some(VerifierStatus::Invalid),

            Self::UnsupportedVersion | Self::UnsupportedSuite | Self::UnsupportedCriticalField => {
                Some(VerifierStatus::Unsupported)
            }

            Self::ExpiredPresentation | Self::StaleSnapshot => Some(VerifierStatus::Stale),

            Self::TrustDataUnavailable => Some(VerifierStatus::Indeterminate),

            Self::IncompleteSnapshot
            | Self::RevokedCredential
            | Self::InvalidInput
            | Self::CapabilityUnavailable
            | Self::AuthorizationAlreadyConsumed => None,
        }
    }

    /// True if this error code is flagged `"proposed": true` in `contract.v0.json`.
    #[must_use]
    pub const fn is_proposed(self) -> bool {
        matches!(
            self,
            Self::InvalidInput | Self::CapabilityUnavailable | Self::AuthorizationAlreadyConsumed
        )
    }

    /// Stable numeric code (`1..=22`) matching the C ABI table in `sdk/c/cipherrep.h`.
    #[must_use]
    pub const fn numeric_code(self) -> i32 {
        match self {
            Self::InvalidEncoding => 1,
            Self::InvalidSignature => 2,
            Self::InvalidProof => 3,
            Self::InvalidEligibility => 4,
            Self::DuplicateAuthorization => 5,
            Self::AggregateMismatch => 6,
            Self::IncompleteSnapshot => 7,
            Self::PolicyMismatch => 8,
            Self::AudienceMismatch => 9,
            Self::ExpiredPresentation => 10,
            Self::RevokedCredential => 11,
            Self::UnsupportedVersion => 12,
            Self::UnsupportedSuite => 13,
            Self::UnsupportedCriticalField => 14,
            Self::StaleSnapshot => 15,
            Self::TrustDataUnavailable => 16,
            Self::InvalidTransition => 17,
            Self::NotYetValid => 18,
            Self::ReplayedChallenge => 19,
            Self::InvalidInput => 20,
            Self::CapabilityUnavailable => 21,
            Self::AuthorizationAlreadyConsumed => 22,
        }
    }

    /// Reverse lookup from C ABI numeric code (`1..=22`).
    #[must_use]
    pub const fn from_numeric_code(code: i32) -> Option<Self> {
        match code {
            1 => Some(Self::InvalidEncoding),
            2 => Some(Self::InvalidSignature),
            3 => Some(Self::InvalidProof),
            4 => Some(Self::InvalidEligibility),
            5 => Some(Self::DuplicateAuthorization),
            6 => Some(Self::AggregateMismatch),
            7 => Some(Self::IncompleteSnapshot),
            8 => Some(Self::PolicyMismatch),
            9 => Some(Self::AudienceMismatch),
            10 => Some(Self::ExpiredPresentation),
            11 => Some(Self::RevokedCredential),
            12 => Some(Self::UnsupportedVersion),
            13 => Some(Self::UnsupportedSuite),
            14 => Some(Self::UnsupportedCriticalField),
            15 => Some(Self::StaleSnapshot),
            16 => Some(Self::TrustDataUnavailable),
            17 => Some(Self::InvalidTransition),
            18 => Some(Self::NotYetValid),
            19 => Some(Self::ReplayedChallenge),
            20 => Some(Self::InvalidInput),
            21 => Some(Self::CapabilityUnavailable),
            22 => Some(Self::AuthorizationAlreadyConsumed),
            _ => None,
        }
    }

    /// Convert from internal `cipherrep_types::Reason`.
    #[must_use]
    pub(crate) fn from_core_reason(reason: Reason) -> Self {
        match reason {
            Reason::InvalidEncoding => Self::InvalidEncoding,
            Reason::InvalidSignature => Self::InvalidSignature,
            Reason::InvalidProof => Self::InvalidProof,
            Reason::InvalidEligibility => Self::InvalidEligibility,
            Reason::AggregateMismatch => Self::AggregateMismatch,
            Reason::PolicyMismatch => Self::PolicyMismatch,
            Reason::IncompleteSnapshot => Self::IncompleteSnapshot,
            Reason::DuplicateAuthorization => Self::DuplicateAuthorization,
            Reason::UnsupportedVersion => Self::UnsupportedVersion,
            Reason::UnsupportedCriticalField => Self::UnsupportedCriticalField,
            Reason::InvalidTransition => Self::InvalidTransition,
            Reason::UnsupportedSuite => Self::UnsupportedSuite,
            Reason::AudienceMismatch => Self::AudienceMismatch,
            Reason::ExpiredPresentation => Self::ExpiredPresentation,
            Reason::StaleSnapshot => Self::StaleSnapshot,
            Reason::NotYetValid => Self::NotYetValid,
            Reason::ReplayedChallenge => Self::ReplayedChallenge,
            Reason::RevokedCredential => Self::RevokedCredential,
            Reason::TrustDataUnavailable => Self::TrustDataUnavailable,
            _ => Self::InvalidEncoding,
        }
    }
}

impl fmt::Display for SdkErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured SDK error returned by operations that cannot produce a result.
///
/// Messages are static literals and never contain caller-provided values or secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdkError {
    code: SdkErrorCode,
    blocked_by: &'static [&'static str],
    message: &'static str,
}

impl SdkError {
    /// Create a non-blocked error with a static non-secret diagnostic message.
    #[must_use]
    pub const fn new(code: SdkErrorCode, message: &'static str) -> Self {
        Self {
            code,
            blocked_by: &[],
            message,
        }
    }

    /// Create an error recording open owner decision blockers (e.g. `&["D3", "D4"]`).
    #[must_use]
    pub const fn blocked_by(
        code: SdkErrorCode,
        blockers: &'static [&'static str],
        message: &'static str,
    ) -> Self {
        Self {
            code,
            blocked_by: blockers,
            message,
        }
    }

    /// Closed contract error code.
    #[must_use]
    pub const fn code(&self) -> SdkErrorCode {
        self.code
    }

    /// CR-ENG-002 category (PROVISIONAL).
    #[must_use]
    pub const fn category(&self) -> ErrorCategory {
        self.code.category()
    }

    /// Mapped verifier status, if defined in `contract.v0.json`.
    #[must_use]
    pub const fn verifier_status(&self) -> Option<VerifierStatus> {
        self.code.verifier_status()
    }

    /// Open decision IDs blocking this operation, if any.
    #[must_use]
    pub const fn blockers(&self) -> &'static [&'static str] {
        self.blocked_by
    }

    /// Safe static description (never contains secret material or user input).
    #[must_use]
    pub const fn message(&self) -> &'static str {
        self.message
    }
}

impl fmt::Display for SdkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.blocked_by.is_empty() {
            write!(
                f,
                "{} [{}]: {}",
                self.code.as_str(),
                self.category().as_str(),
                self.message
            )
        } else {
            write!(
                f,
                "{} [{}] (blocked by {}): {}",
                self.code.as_str(),
                self.category().as_str(),
                self.blocked_by.join(", "),
                self.message
            )
        }
    }
}

impl std::error::Error for SdkError {}

#[cfg(test)]
mod tests {
    use super::*;

    // The core enums are non-exhaustive here, so the conversions keep a wildcard arm.
    // These tests fail when a new core value would fall into it.
    #[test]
    fn every_core_reason_maps_to_its_own_code_and_status() {
        for &reason in Reason::ALL {
            let code = SdkErrorCode::from_core_reason(reason);
            assert_eq!(code.as_str(), reason.as_str());
            assert_eq!(
                code.verifier_status().map(VerifierStatus::as_str),
                reason.provisional_status().map(Status::as_str),
                "{reason}"
            );
        }
    }

    #[test]
    fn every_core_status_maps_to_its_own_status() {
        for &status in Status::ALL {
            assert_eq!(
                VerifierStatus::from_core_status(status).as_str(),
                status.as_str()
            );
        }
    }
}
