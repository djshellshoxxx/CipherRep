//! Property tests against an independent BigInt reference (noncryptographic).
//!
//! The reference is written here from spec/reputation-arithmetic-v0.md, not
//! derived from the crate's implementation.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use cipherrep_reputation::evaluate;
use cipherrep_types::{Outcome, Reason, Status};
use num_bigint::BigInt;
use proptest::prelude::*;

/// Independent reference: true iff the spec's acceptance conditions hold.
fn reference_pass(ratings: &[i64], t: i64, m: i64) -> bool {
    let in_range = |x: i64| (0..=100).contains(&x);
    if !in_range(t) || m < 1 || !ratings.iter().all(|&r| in_range(r)) {
        return false;
    }
    let n = BigInt::from(i64::try_from(ratings.len()).unwrap());
    let s = ratings
        .iter()
        .fold(BigInt::from(0_i64), |acc, &r| acc + BigInt::from(r));
    let zero = BigInt::from(0_i64);
    let max_s = BigInt::from(100_i64) * &n;
    let t_n = BigInt::from(t) * &n;
    n >= BigInt::from(m) && s >= zero && s <= max_s && s >= t_n
}

proptest! {
    #[test]
    fn matches_bigint_reference_in_range(
        ratings in prop::collection::vec(0_i64..=100, 0..64),
        t in 0_i64..=100,
        m in 1_i64..=70,
    ) {
        let got = evaluate(&ratings, t, m);
        prop_assert_eq!(got.status == Status::Valid, reference_pass(&ratings, t, m));
        if got.status != Status::Valid {
            prop_assert_eq!(got.reason, Some(Reason::PolicyMismatch));
        }
    }

    #[test]
    fn matches_bigint_reference_with_out_of_range_inputs(
        ratings in prop::collection::vec(-5_i64..=105, 0..32),
        t in -5_i64..=105,
        m in -2_i64..=40,
    ) {
        let got = evaluate(&ratings, t, m);
        prop_assert_eq!(got.status == Status::Valid, reference_pass(&ratings, t, m));
    }

    #[test]
    fn equality_passes_and_one_less_fails(n in 1_usize..=64, t in 1_i64..=100) {
        let exact = vec![t; n];
        prop_assert_eq!(evaluate(&exact, t, 1), Outcome::valid());

        let mut short = exact.clone();
        short[0] -= 1;
        prop_assert_eq!(evaluate(&short, t, 1), Outcome::invalid(Reason::PolicyMismatch));
    }

    #[test]
    fn adding_rating_100_never_flips_pass_to_fail(
        ratings in prop::collection::vec(0_i64..=100, 1..32),
        t in 0_i64..=100,
        m in 1_i64..=32,
    ) {
        if evaluate(&ratings, t, m).status == Status::Valid {
            let mut more = ratings.clone();
            more.push(100);
            prop_assert_eq!(evaluate(&more, t, m).status, Status::Valid);
        }
    }
}
