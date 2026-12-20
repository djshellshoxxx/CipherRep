//! Property-style tests against an independent BigInt reference (noncryptographic).
//!
//! The reference is written here from spec/reputation-arithmetic-v0.md, not
//! derived from the crate's implementation. Inputs come from a fixed-seed
//! SplitMix64 generator. It is a NONCRYPTOGRAPHIC test-vector generator, used
//! only to produce reproducible inputs; it has no security role. proptest was
//! removed (F1) because it pulls in chacha20/getrandom/rand, which the task's
//! no-crypto-dependency rule prohibits.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use cipherrep_reputation::evaluate;
use cipherrep_types::{Outcome, Reason, Status};
use num_bigint::BigInt;

/// Number of random cases per property.
const CASES: usize = 4000;

/// NONCRYPTOGRAPHIC SplitMix64 test-input generator. Fixed seed, reproducible.
struct TestRng(u64);

impl TestRng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Value in `lo..=hi` (test inputs only; modulo bias is irrelevant here).
    fn range(&mut self, lo: i64, hi: i64) -> i64 {
        let span = u64::try_from(i128::from(hi) - i128::from(lo) + 1).unwrap();
        let offset = i64::try_from(self.next_u64() % span).unwrap();
        lo + offset
    }

    fn vec(&mut self, len_lo: i64, len_hi: i64, lo: i64, hi: i64) -> Vec<i64> {
        let len = usize::try_from(self.range(len_lo, len_hi)).unwrap();
        (0..len).map(|_| self.range(lo, hi)).collect()
    }
}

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

#[test]
fn matches_bigint_reference_in_range() {
    let mut rng = TestRng(0x00C0_FFEE_0001);
    for _ in 0..CASES {
        let ratings = rng.vec(0, 63, 0, 100);
        let t = rng.range(0, 100);
        let m = rng.range(1, 70);
        let got = evaluate(&ratings, t, m);
        assert_eq!(
            got.status == Status::Valid,
            reference_pass(&ratings, t, m),
            "ratings={ratings:?} t={t} m={m}"
        );
        if got.status != Status::Valid {
            assert_eq!(got.reason, Some(Reason::PolicyMismatch));
        }
    }
}

#[test]
fn matches_bigint_reference_with_out_of_range_inputs() {
    let mut rng = TestRng(0x00C0_FFEE_0002);
    for _ in 0..CASES {
        let ratings = rng.vec(0, 31, -5, 105);
        let t = rng.range(-5, 105);
        let m = rng.range(-2, 40);
        let got = evaluate(&ratings, t, m);
        assert_eq!(
            got.status == Status::Valid,
            reference_pass(&ratings, t, m),
            "ratings={ratings:?} t={t} m={m}"
        );
    }
}

#[test]
fn equality_passes_and_one_less_fails() {
    // Exhaustive over n in 1..=64 and t in 1..=100: S = T*N exactly passes,
    // S = T*N - 1 (one rating lowered by one) fails.
    for n in 1_usize..=64 {
        for t in 1_i64..=100 {
            let exact = vec![t; n];
            assert_eq!(evaluate(&exact, t, 1), Outcome::valid(), "n={n} t={t}");

            let mut short = exact.clone();
            short[0] -= 1;
            assert_eq!(
                evaluate(&short, t, 1),
                Outcome::invalid(Reason::PolicyMismatch),
                "n={n} t={t}"
            );
        }
    }
}

#[test]
fn adding_rating_100_never_flips_pass_to_fail() {
    // Spec guarantee (T <= 100): if S >= T*N and N >= M, then S+100 >= T*(N+1)
    // and N+1 >= M, so a passing set stays passing after appending a 100.
    let mut rng = TestRng(0x00C0_FFEE_0003);
    for _ in 0..CASES {
        let ratings = rng.vec(1, 31, 0, 100);
        let t = rng.range(0, 100);
        let m = rng.range(1, 32);
        if evaluate(&ratings, t, m).status == Status::Valid {
            let mut more = ratings.clone();
            more.push(100);
            assert_eq!(
                evaluate(&more, t, m).status,
                Status::Valid,
                "ratings={ratings:?} t={t} m={m}"
            );
        }
    }
}

#[test]
fn minimum_count_zero_maps_to_invalid_encoding_provisional() {
    // F3 characterization: M = 0 is PROVISIONAL INVALID_ENCODING (spec only says M >= 1).
    assert_eq!(
        evaluate(&[100], 0, 0),
        Outcome::invalid(Reason::InvalidEncoding)
    );
}
