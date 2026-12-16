//! Contract vocabulary for the CipherRep mock conformance profiles.
//!
//! Noncryptographic: these are status and reason labels only. Layer `contract`
//! (PROVISIONAL). No I/O, no global state, no dependencies.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fmt;
use std::str::FromStr;

/// Error returned when a label is not part of the vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnknownLabel {
    /// Name of the vocabulary that rejected the label.
    pub vocabulary: &'static str,
}

impl fmt::Display for UnknownLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown {} label", self.vocabulary)
    }
}

impl std::error::Error for UnknownLabel {}

macro_rules! vocab_enum {
    (
        $(#[$meta:meta])*
        $name:ident, $vocab:literal, { $( $(#[$vmeta:meta])* $variant:ident => $label:literal ),+ $(,)? }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $( $(#[$vmeta])* $variant, )+
        }

        impl $name {
            /// Canonical wire label for this value.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $( Self::$variant => $label, )+
                }
            }

            /// All values in declaration order.
            pub const ALL: &'static [Self] = &[ $( Self::$variant, )+ ];
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = UnknownLabel;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $( $label => Ok(Self::$variant), )+
                    _ => Err(UnknownLabel { vocabulary: $vocab }),
                }
            }
        }
    };
}

vocab_enum! {
    /// Primary verifier status (spec/verifier-outcomes.md).
    Status, "status", {
        /// Cryptographic verification, trusted policy and freshness all pass.
        Valid => "VALID",
        /// A well-supported protocol instance violates a check.
        Invalid => "INVALID",
        /// Required version, suite, critical extension or policy feature is unknown.
        Unsupported => "UNSUPPORTED",
        /// Proof or required trust/snapshot material is outside freshness bounds.
        Stale => "STALE",
        /// Required trusted information is unavailable, not proven false.
        Indeterminate => "INDETERMINATE",
        /// Fixture-only: a gate did not reject; later checks pending. Never an authorization.
        Continue => "CONTINUE",
    }
}

vocab_enum! {
    /// Reason codes (spec/verifier-outcomes.md, fixture schema enum).
    Reason, "reason", {
        /// Malformed or wrongly typed encoding.
        InvalidEncoding => "INVALID_ENCODING",
        /// Signature check failed.
        InvalidSignature => "INVALID_SIGNATURE",
        /// Proof check failed.
        InvalidProof => "INVALID_PROOF",
        /// Eligibility check failed.
        InvalidEligibility => "INVALID_ELIGIBILITY",
        /// Aggregate does not match the committed set.
        AggregateMismatch => "AGGREGATE_MISMATCH",
        /// Policy, threshold or minimum count not met.
        PolicyMismatch => "POLICY_MISMATCH",
        /// Snapshot is incomplete.
        IncompleteSnapshot => "INCOMPLETE_SNAPSHOT",
        /// Duplicate authorization or contribution.
        DuplicateAuthorization => "DUPLICATE_AUTHORIZATION",
        /// Version is unsupported.
        UnsupportedVersion => "UNSUPPORTED_VERSION",
        /// A critical field is not understood.
        UnsupportedCriticalField => "UNSUPPORTED_CRITICAL_FIELD",
        /// Lifecycle event is not an edge of the state machine.
        InvalidTransition => "INVALID_TRANSITION",
        /// Suite is not on the allow-list.
        UnsupportedSuite => "UNSUPPORTED_SUITE",
        /// Audience does not match.
        AudienceMismatch => "AUDIENCE_MISMATCH",
        /// Presentation has expired.
        ExpiredPresentation => "EXPIRED_PRESENTATION",
        /// Snapshot is outside its accepted age.
        StaleSnapshot => "STALE_SNAPSHOT",
        /// Presentation or snapshot is dated after the verifier's current time.
        NotYetValid => "NOT_YET_VALID",
        /// Challenge was already accepted by this verifier.
        ReplayedChallenge => "REPLAYED_CHALLENGE",
        /// Credential has been revoked.
        RevokedCredential => "REVOKED_CREDENTIAL",
        /// Required trust data is unavailable.
        TrustDataUnavailable => "TRUST_DATA_UNAVAILABLE",
    }
}

/// A status with an optional reason. Reason is absent for VALID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Outcome {
    /// Primary status.
    pub status: Status,
    /// Reason code, if any.
    pub reason: Option<Reason>,
}

impl Outcome {
    /// Build an outcome from a status and optional reason.
    #[must_use]
    pub const fn new(status: Status, reason: Option<Reason>) -> Self {
        Self { status, reason }
    }

    /// VALID with no reason.
    #[must_use]
    pub const fn valid() -> Self {
        Self::new(Status::Valid, None)
    }

    /// INVALID with the given reason.
    #[must_use]
    pub const fn invalid(reason: Reason) -> Self {
        Self::new(Status::Invalid, Some(reason))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_round_trips_all_labels() {
        for &s in Status::ALL {
            assert_eq!(s.as_str().parse::<Status>(), Ok(s));
        }
    }

    #[test]
    fn reason_round_trips_all_labels() {
        for &r in Reason::ALL {
            assert_eq!(r.as_str().parse::<Reason>(), Ok(r));
        }
    }

    #[test]
    fn unknown_labels_rejected() {
        assert!("valid".parse::<Status>().is_err());
        assert!("".parse::<Reason>().is_err());
    }
}
