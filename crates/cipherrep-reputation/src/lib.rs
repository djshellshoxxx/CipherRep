//! Exact integer arithmetic for the R0 reputation threshold and P11 diversity-confidence profiles.
//!
//! Noncryptographic. Implements spec/reputation-arithmetic-v0.md (`R0-arithmetic`:
//! `N >= M`, `S >= T * N`, `0 <= S <= 100 * N`, `N = 0` fails, integer-only, checked)
//! and PROVISIONAL candidate metrics for `P11-diversity-confidence`
//! (spec/relationship-diversity-confidence.md, spec/native-issuance-policy.md).
//! Layer `domain` (PROVISIONAL). Total functions: never panic, never wrap.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod diversity;
pub mod scope;

pub use diversity::{
    DiversityContribution, DiversityEvaluation, DiversityPolicy, Provenance,
    check_native_provenance, evaluate_diversity,
};
pub use scope::{
    ClaimScopeContribution, ClaimScopeDeclared, ClaimScopeEvaluation, MOCK_FNV1A64_OFFSET_BASIS,
    MOCK_FNV1A64_PRIME, MOCK_SCOPE_DIGEST_PREFIX, compute_mock_set_digest, evaluate_claim_scope,
    is_lower_hex_bounded,
};

use cipherrep_types::{Outcome, Reason, Status};

/// Lowest legal rating and threshold.
pub const SCALE_MIN: i64 = 0;
/// Highest legal rating and threshold.
pub const SCALE_MAX: i64 = 100;
/// MOCK PLACEHOLDER: 2^32 - 1. This is not a suite bound; a later suite must pin N.
pub const MOCK_MAX_N: u64 = (1 << 32) - 1;

/// Evaluate the R0 arithmetic profile.
///
/// `ratings` are the committed eligible ratings, `threshold` is T on the 0..=100
/// scale, `minimum_count` is M (must be at least 1). Malformed inputs map to
/// `INVALID/INVALID_ENCODING`; a failed count or threshold maps to
/// `INVALID/POLICY_MISMATCH`.
///
/// PROVISIONAL (not normative): `minimum_count = 0` maps to `INVALID/INVALID_ENCODING`.
/// spec/reputation-arithmetic-v0.md states only `M >= 1` as a precondition and does not
/// name the reason for `M = 0`; this mapping is a DECISION in R4-LANE-C.md, not yet
/// approved. See crates/README.md.
#[must_use]
pub fn evaluate(ratings: &[i64], threshold: i64, minimum_count: i64) -> Outcome {
    let malformed = Outcome::invalid(Reason::InvalidEncoding);

    if !(SCALE_MIN..=SCALE_MAX).contains(&threshold) {
        return malformed;
    }
    let Ok(min_n) = u64::try_from(minimum_count) else {
        return malformed;
    };
    if min_n < 1 {
        return malformed;
    }
    let Ok(n) = u64::try_from(ratings.len()) else {
        return malformed;
    };
    if n > MOCK_MAX_N {
        return malformed;
    }

    let mut sum: u64 = 0;
    for &r in ratings {
        if !(SCALE_MIN..=SCALE_MAX).contains(&r) {
            return malformed;
        }
        let Ok(r) = u64::try_from(r) else {
            return malformed;
        };
        let Some(next) = sum.checked_add(r) else {
            return malformed;
        };
        sum = next;
    }

    if n < min_n {
        return Outcome::invalid(Reason::PolicyMismatch);
    }
    // Defensive: with every rating in 0..=100, S <= 100 * N always holds.
    let Some(max_sum) = n.checked_mul(100) else {
        return malformed;
    };
    if sum > max_sum {
        return malformed;
    }
    let Ok(t) = u64::try_from(threshold) else {
        return malformed;
    };
    let Some(required) = t.checked_mul(n) else {
        return malformed;
    };
    if sum < required {
        return Outcome::invalid(Reason::PolicyMismatch);
    }
    Outcome::new(Status::Valid, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(r: &[i64], t: i64, m: i64) -> Status {
        evaluate(r, t, m).status
    }

    #[test]
    fn spec_pass_1800_of_20() {
        assert_eq!(status(&[90; 20], 90, 20), Status::Valid);
    }

    #[test]
    fn spec_fail_1799_of_20() {
        let mut r = vec![90_i64; 19];
        r.push(89);
        assert_eq!(
            evaluate(&r, 90, 20),
            Outcome::invalid(Reason::PolicyMismatch)
        );
    }

    #[test]
    fn empty_set_fails_even_with_zero_threshold() {
        assert_eq!(
            evaluate(&[], 0, 1),
            Outcome::invalid(Reason::PolicyMismatch)
        );
    }

    #[test]
    fn single_100_under_min_count_fails() {
        assert_eq!(
            evaluate(&[100], 90, 20),
            Outcome::invalid(Reason::PolicyMismatch)
        );
    }

    #[test]
    fn threshold_100_requires_all_100() {
        assert_eq!(evaluate(&[100, 100, 100], 100, 3), Outcome::valid());
        assert_eq!(
            evaluate(&[100, 100, 99], 100, 3),
            Outcome::invalid(Reason::PolicyMismatch)
        );
    }

    #[test]
    fn zero_threshold_zero_ratings_passes() {
        assert_eq!(evaluate(&[0, 0], 0, 1), Outcome::valid());
    }

    #[test]
    fn minimum_count_zero_is_encoding_error() {
        assert_eq!(
            evaluate(&[90], 50, 0),
            Outcome::invalid(Reason::InvalidEncoding)
        );
    }

    #[test]
    fn out_of_range_threshold_and_rating_are_encoding_errors() {
        assert_eq!(
            evaluate(&[90], 101, 1),
            Outcome::invalid(Reason::InvalidEncoding)
        );
        assert_eq!(
            evaluate(&[90], -1, 1),
            Outcome::invalid(Reason::InvalidEncoding)
        );
        assert_eq!(
            evaluate(&[101, 90], 50, 1),
            Outcome::invalid(Reason::InvalidEncoding)
        );
        assert_eq!(
            evaluate(&[-1, 90], 50, 1),
            Outcome::invalid(Reason::InvalidEncoding)
        );
    }

    #[test]
    fn negative_minimum_count_is_encoding_error() {
        assert_eq!(
            evaluate(&[90], 50, -5),
            Outcome::invalid(Reason::InvalidEncoding)
        );
    }
}
