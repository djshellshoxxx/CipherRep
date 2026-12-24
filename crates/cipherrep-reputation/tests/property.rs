//! Property-style tests against an independent BigInt reference (noncryptographic).
//!
//! The reference is written here from spec/reputation-arithmetic-v0.md, not
//! derived from the crate's implementation. Inputs come from a fixed-seed
//! SplitMix64 generator. It is a NONCRYPTOGRAPHIC test-vector generator, used
//! only to produce reproducible inputs; it has no security role. proptest was
//! removed (F1) because it pulls in chacha20/getrandom/rand, which the task's
//! no-crypto-dependency rule prohibits.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeMap;

use cipherrep_reputation::{
    DiversityContribution, DiversityPolicy, Provenance, evaluate, evaluate_diversity,
};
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

const COUNTERPARTY_POOL: &[&str] = &[
    "cp-01", "cp-02", "cp-03", "cp-04", "cp-05", "cp-06", "cp-07", "cp-08", "cp-09", "cp-10",
    "cp-11", "cp-12", "Alice", "alice", "cp-15", "cp-16",
];

const NON_NATIVE_PROVENANCES: &[Provenance] = &[
    Provenance::Imported,
    Provenance::Legacy,
    Provenance::External,
    Provenance::Wrapped,
];

fn random_valid_policy(rng: &mut TestRng) -> DiversityPolicy {
    DiversityPolicy {
        min_unique_counterparties: rng.range(1, 16),
        repeat_k: rng.range(2, 6),
        min_repeat_counterparties: rng.range(0, 12),
        per_counterparty_cap: rng.range(1, 8),
        min_saturated_depth: rng.range(1, 40),
        min_total_ratings: rng.range(1, 50),
    }
}

fn random_native_contributions(
    rng: &mut TestRng,
    len_lo: i64,
    len_hi: i64,
) -> Vec<DiversityContribution<'static>> {
    let len = usize::try_from(rng.range(len_lo, len_hi)).unwrap();
    (0..len)
        .map(|_| {
            let cp_idx =
                usize::try_from(rng.range(0, i64::try_from(COUNTERPARTY_POOL.len() - 1).unwrap()))
                    .unwrap();
            DiversityContribution {
                counterparty_id: COUNTERPARTY_POOL[cp_idx],
                rating: rng.range(0, 100),
                provenance: Provenance::Native,
            }
        })
        .collect()
}

/// Independent BigInt reference for P11-diversity-confidence (native, well-formed inputs).
fn reference_diversity_metrics(
    contributions: &[DiversityContribution<'_>],
    repeat_k: i64,
    cap: i64,
) -> (BigInt, BigInt, BigInt, BigInt) {
    let mut counts: BTreeMap<&str, BigInt> = BTreeMap::new();
    for c in contributions {
        *counts
            .entry(c.counterparty_id)
            .or_insert_with(|| BigInt::from(0_i64)) += 1;
    }
    let u = BigInt::from(counts.len());
    let k_big = BigInt::from(repeat_k);
    let cap_big = BigInt::from(cap);
    let mut r_k = BigInt::from(0_i64);
    let mut d = BigInt::from(0_i64);
    let mut t = BigInt::from(0_i64);
    for cnt in counts.values() {
        if cnt >= &k_big {
            r_k += 1;
        }
        d += if cnt < &cap_big {
            cnt.clone()
        } else {
            cap_big.clone()
        };
        t += cnt;
    }
    (u, r_k, d, t)
}

#[test]
fn diversity_matches_reference_and_algebraic_invariants() {
    let mut rng = TestRng(0xD17E_0001);
    for _ in 0..CASES {
        let contribs = random_native_contributions(&mut rng, 0, 50);
        let policy = random_valid_policy(&mut rng);
        let got = evaluate_diversity(&contribs, &policy);

        // Non-overclaim: P11-diversity-confidence NEVER emits Status::Valid.
        assert_ne!(got.outcome.status, Status::Valid);
        assert_eq!(
            got.outcome.status == Status::Continue,
            got.outcome.reason.is_none()
        );

        let (u_ref, r_ref, d_ref, t_ref) =
            reference_diversity_metrics(&contribs, policy.repeat_k, policy.per_counterparty_cap);
        assert_eq!(BigInt::from(got.unique_counterparties), u_ref);
        assert_eq!(BigInt::from(got.repeat_counterparties), r_ref);
        assert_eq!(BigInt::from(got.saturated_depth), d_ref);
        assert_eq!(BigInt::from(got.total_ratings), t_ref);

        // Core algebraic invariants:
        //   R_k <= U <= T
        //   D <= T
        //   D <= U * cap
        let cap_u64 = u64::try_from(policy.per_counterparty_cap).unwrap();
        assert!(got.repeat_counterparties <= got.unique_counterparties);
        assert!(got.unique_counterparties <= got.total_ratings);
        assert!(got.saturated_depth <= got.total_ratings);
        assert!(got.saturated_depth <= got.unique_counterparties.saturating_mul(cap_u64));

        let expected_pass = u_ref >= BigInt::from(policy.min_unique_counterparties)
            && r_ref >= BigInt::from(policy.min_repeat_counterparties)
            && d_ref >= BigInt::from(policy.min_saturated_depth)
            && t_ref >= BigInt::from(policy.min_total_ratings);
        if expected_pass {
            assert_eq!(got.outcome, Outcome::new(Status::Continue, None));
        } else {
            assert_eq!(got.outcome, Outcome::invalid(Reason::PolicyMismatch));
        }
    }
}

#[test]
fn diversity_any_non_native_rating_always_yields_invalid_eligibility() {
    let mut rng = TestRng(0xD17E_0002);
    for _ in 0..CASES {
        let mut contribs = random_native_contributions(&mut rng, 0, 35);
        let policy = DiversityPolicy {
            min_unique_counterparties: 1,
            repeat_k: 2,
            min_repeat_counterparties: 0,
            per_counterparty_cap: 5,
            min_saturated_depth: 1,
            min_total_ratings: 1,
        };
        let prov_idx =
            usize::try_from(rng.range(0, i64::try_from(NON_NATIVE_PROVENANCES.len() - 1).unwrap()))
                .unwrap();
        let insert_at = if contribs.is_empty() {
            0
        } else {
            usize::try_from(rng.range(0, i64::try_from(contribs.len()).unwrap())).unwrap()
        };
        contribs.insert(
            insert_at,
            DiversityContribution {
                counterparty_id: "cp-non-native",
                rating: rng.range(0, 100),
                provenance: NON_NATIVE_PROVENANCES[prov_idx],
            },
        );
        let got = evaluate_diversity(&contribs, &policy);
        assert_eq!(got.outcome, Outcome::invalid(Reason::InvalidEligibility));
        assert_eq!(got.unique_counterparties, 0);
        assert_eq!(got.repeat_counterparties, 0);
        assert_eq!(got.saturated_depth, 0);
        assert_eq!(got.total_ratings, 0);
    }
}

#[test]
fn diversity_adding_new_counterparty_is_monotonic() {
    let mut rng = TestRng(0xD17E_0003);
    for _ in 0..CASES {
        let contribs = random_native_contributions(&mut rng, 0, 40);
        let policy = random_valid_policy(&mut rng);
        let before = evaluate_diversity(&contribs, &policy);

        // Brand-new counterparty not in COUNTERPARTY_POOL strictly increases U, D, T by 1
        // and never decreases R_k.
        let mut with_new = contribs.clone();
        with_new.push(DiversityContribution {
            counterparty_id: "brand-new-counterparty",
            rating: rng.range(0, 100),
            provenance: Provenance::Native,
        });
        let after = evaluate_diversity(&with_new, &policy);
        assert_eq!(
            after.unique_counterparties,
            before.unique_counterparties + 1
        );
        assert_eq!(after.saturated_depth, before.saturated_depth + 1);
        assert_eq!(after.total_ratings, before.total_ratings + 1);
        assert_eq!(after.repeat_counterparties, before.repeat_counterparties);
        if before.outcome.status == Status::Continue {
            assert_eq!(after.outcome, Outcome::new(Status::Continue, None));
        }
    }
}

#[test]
fn diversity_exact_boundary_equality_passes_and_one_below_fails() {
    let mut rng = TestRng(0xD17E_0004);
    for _ in 0..CASES {
        let contribs = random_native_contributions(&mut rng, 1, 40);
        let repeat_k = rng.range(2, 5);
        let cap = rng.range(1, 6);
        let probe_policy = DiversityPolicy {
            min_unique_counterparties: 1,
            repeat_k,
            min_repeat_counterparties: 0,
            per_counterparty_cap: cap,
            min_saturated_depth: 1,
            min_total_ratings: 1,
        };
        let m = evaluate_diversity(&contribs, &probe_policy);
        let exact = DiversityPolicy {
            min_unique_counterparties: i64::try_from(m.unique_counterparties).unwrap(),
            repeat_k,
            min_repeat_counterparties: i64::try_from(m.repeat_counterparties).unwrap(),
            per_counterparty_cap: cap,
            min_saturated_depth: i64::try_from(m.saturated_depth).unwrap(),
            min_total_ratings: i64::try_from(m.total_ratings).unwrap(),
        };
        assert_eq!(
            evaluate_diversity(&contribs, &exact).outcome,
            Outcome::new(Status::Continue, None)
        );

        let mut fail_u = exact;
        fail_u.min_unique_counterparties += 1;
        assert_eq!(
            evaluate_diversity(&contribs, &fail_u).outcome,
            Outcome::invalid(Reason::PolicyMismatch)
        );

        let mut fail_r = exact;
        fail_r.min_repeat_counterparties += 1;
        assert_eq!(
            evaluate_diversity(&contribs, &fail_r).outcome,
            Outcome::invalid(Reason::PolicyMismatch)
        );

        let mut fail_d = exact;
        fail_d.min_saturated_depth += 1;
        assert_eq!(
            evaluate_diversity(&contribs, &fail_d).outcome,
            Outcome::invalid(Reason::PolicyMismatch)
        );

        let mut fail_t = exact;
        fail_t.min_total_ratings += 1;
        assert_eq!(
            evaluate_diversity(&contribs, &fail_t).outcome,
            Outcome::invalid(Reason::PolicyMismatch)
        );
    }
}

#[test]
fn diversity_encoding_errors_precede_non_native_eligibility() {
    let mut rng = TestRng(0xD17E_0005);
    for _ in 0..1000 {
        let mut contribs = random_native_contributions(&mut rng, 0, 15);
        contribs.insert(
            0,
            DiversityContribution {
                counterparty_id: "cp-imported",
                rating: 80,
                provenance: Provenance::Imported,
            },
        );
        // Inject an encoding defect either in policy or in a trailing contribution.
        let mut policy = random_valid_policy(&mut rng);
        match rng.range(0, 7) {
            0 => policy.min_unique_counterparties = rng.range(-5, 0),
            1 => policy.repeat_k = rng.range(-5, 1),
            2 => policy.min_repeat_counterparties = rng.range(-5, -1),
            3 => policy.per_counterparty_cap = rng.range(-5, 0),
            4 => policy.min_saturated_depth = rng.range(-5, 0),
            5 => policy.min_total_ratings = rng.range(-5, 0),
            6 => contribs.push(DiversityContribution {
                counterparty_id: "",
                rating: 50,
                provenance: Provenance::Native,
            }),
            _ => contribs.push(DiversityContribution {
                counterparty_id: "cp-bad-rating",
                rating: if rng.range(0, 1) == 0 {
                    rng.range(-10, -1)
                } else {
                    rng.range(101, 120)
                },
                provenance: Provenance::Native,
            }),
        }
        let got = evaluate_diversity(&contribs, &policy);
        assert_eq!(got.outcome, Outcome::invalid(Reason::InvalidEncoding));
        assert_eq!(got.unique_counterparties, 0);
        assert_eq!(got.repeat_counterparties, 0);
        assert_eq!(got.saturated_depth, 0);
        assert_eq!(got.total_ratings, 0);
    }
}
