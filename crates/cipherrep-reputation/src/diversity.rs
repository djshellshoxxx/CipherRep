//! Exact integer relationship-diversity and native-issuance confidence evaluation
//! for the `P11-diversity-confidence` noncryptographic profile (PROVISIONAL).
//!
//! Layer `domain` (PROVISIONAL). Translates the owner-accepted policy directions in
//! `spec/relationship-diversity-confidence.md` and `spec/native-issuance-policy.md`
//! into deterministic, checked integer arithmetic with zero floats, zero I/O, and
//! zero cryptographic dependencies.
//!
//! IMPORTANT NON-OVERCLAIM INVARIANTS:
//! - These candidate metrics (`U`, `R_k`, `D`, `T`) are **PROVISIONAL** and are
//!   **not calibrated fraud probabilities**.
//! - Diversity arithmetic alone **never proves non-collusion** (a colluding ring can
//!   mimic balanced repeat patterns).
//! - [`evaluate_diversity`] **never returns `Status::Valid`**: an all-pass evaluation
//!   returns `Status::Continue` (`reason: None`), indicating only that noncryptographic
//!   native-provenance and diversity thresholds did not reject while cryptographic
//!   authenticity, completeness, and freshness checks remain pending.

use std::collections::BTreeMap;

use cipherrep_types::{Outcome, Reason, Status};

use crate::{MOCK_MAX_N, SCALE_MAX, SCALE_MIN};

/// Issuance provenance of a reputation contribution (`spec/native-issuance-policy.md`).
///
/// Only [`Provenance::Native`] is eligible for CipherRep aggregates. Converted legacy
/// reviews, imported scores, external marketplace ratings, and wrapped external ratings
/// are ineligible and fail closed with `INVALID / INVALID_ELIGIBILITY`.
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

    /// Canonical wire label for this provenance variant.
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

    /// Parse an exact wire provenance label. Unknown or differently cased labels return `None`.
    #[must_use]
    pub fn parse_label(label: &str) -> Option<Self> {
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

/// One rating contribution in a complete eligible snapshot (PROVISIONAL).
///
/// `counterparty_id` is an opaque non-empty string compared verbatim with no case
/// folding, whitespace trimming, or Unicode normalization. `rating` must be on the
/// inclusive `0..=100` integer scale so unfavorable/zero ratings are counted in the
/// complete eligible set (`spec/relationship-diversity-confidence.md:26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DiversityContribution<'a> {
    /// Opaque unique-counterparty identifier (must be non-empty).
    pub counterparty_id: &'a str,
    /// Rating on the inclusive `0..=100` integer scale (zero/unfavorable ratings included).
    pub rating: i64,
    /// Issuance provenance; only [`Provenance::Native`] is eligible.
    pub provenance: Provenance,
}

/// Candidate policy thresholds for `P11-diversity-confidence` (PROVISIONAL).
///
/// Encoding preconditions:
/// - `min_unique_counterparties >= 1` (`u_min`)
/// - `repeat_k >= 2` (`k`)
/// - `min_repeat_counterparties >= 0` (`r_min`)
/// - `per_counterparty_cap >= 1` (`cap`)
/// - `min_saturated_depth >= 1` (`d_min`)
/// - `min_total_ratings >= 1` (`t_min`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DiversityPolicy {
    /// Minimum distinct native counterparties `u_min >= 1`.
    pub min_unique_counterparties: i64,
    /// Repeat threshold `k >= 2` for `R_k` (counterparties with at least `k` native ratings).
    pub repeat_k: i64,
    /// Minimum repeat counterparties `r_min >= 0`.
    pub min_repeat_counterparties: i64,
    /// Maximum contribution per counterparty `cap >= 1` toward saturated depth `D`.
    pub per_counterparty_cap: i64,
    /// Minimum saturated depth `d_min >= 1` where `D = sum_i min(n_i, cap)`.
    pub min_saturated_depth: i64,
    /// Minimum total native ratings `t_min >= 1` where `T = sum_i n_i`.
    pub min_total_ratings: i64,
}

/// Structured output of [`evaluate_diversity`] (PROVISIONAL).
///
/// Metric counters are zeroed whenever the evaluation fails encoding validation
/// (`INVALID / INVALID_ENCODING`) or native-provenance eligibility
/// (`INVALID / INVALID_ELIGIBILITY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DiversityEvaluation {
    /// Gate outcome (`Status::Continue` with `reason: None` on pass, or `Status::Invalid`).
    /// Never `Status::Valid`.
    pub outcome: Outcome,
    /// Breadth `U`: number of distinct native counterparties.
    pub unique_counterparties: u64,
    /// Repeat coverage `R_k`: number of native counterparties with `n_i >= repeat_k`.
    pub repeat_counterparties: u64,
    /// Saturated depth `D = sum_i min(n_i, per_counterparty_cap)`.
    pub saturated_depth: u64,
    /// Total native ratings `T = sum_i n_i`.
    pub total_ratings: u64,
}

impl DiversityEvaluation {
    const fn zeroed(reason: Reason) -> Self {
        Self {
            outcome: Outcome::invalid(reason),
            unique_counterparties: 0,
            repeat_counterparties: 0,
            saturated_depth: 0,
            total_ratings: 0,
        }
    }
}

/// Native-only provenance rule (`spec/native-issuance-policy.md`, PROVISIONAL).
///
/// Returns `INVALID / INVALID_ELIGIBILITY` if any item is not [`Provenance::Native`],
/// otherwise `Status::Continue`. The labels are caller-declared: nothing here proves them.
#[must_use]
pub fn check_native_provenance<I: IntoIterator<Item = Provenance>>(items: I) -> Outcome {
    if items.into_iter().all(Provenance::is_native) {
        Outcome::new(Status::Continue, None)
    } else {
        Outcome::invalid(Reason::InvalidEligibility)
    }
}

/// Evaluate `P11-diversity-confidence` candidate metrics and native-issuance eligibility
/// (PROVISIONAL, noncryptographic).
///
/// Evaluation precedence (fail closed):
/// 1. Validate policy bounds and every contribution's encoding (`counterparty_id` non-empty,
///    `rating` in `0..=100`, contribution count `<= MOCK_MAX_N`). Violations yield
///    `INVALID / INVALID_ENCODING` with zeroed metrics.
/// 2. Enforce native-only provenance (`spec/native-issuance-policy.md`): any non-native
///    contribution (`Imported`, `Legacy`, `External`, `Wrapped`) fails closed with
///    `INVALID / INVALID_ELIGIBILITY` and zeroed metrics BEFORE threshold evaluation.
/// 3. Aggregate per-counterparty counts `n_i` over exact opaque `counterparty_id` strings
///    and compute checked integer metrics `U`, `R_k`, `D = sum_i min(n_i, cap)`, and
///    `T = sum_i n_i`.
/// 4. Evaluate `U >= u_min && R_k >= r_min && D >= d_min && T >= t_min`. Failure yields
///    `INVALID / POLICY_MISMATCH`; passing all thresholds yields `Status::Continue`
///    (`reason: None`) — NEVER `Status::Valid`.
///
/// Total function: never panics, never wraps on integer arithmetic, and never emits
/// `Status::Valid`.
#[must_use]
pub fn evaluate_diversity(
    contributions: &[DiversityContribution<'_>],
    policy: &DiversityPolicy,
) -> DiversityEvaluation {
    // 1. Policy encoding preconditions.
    let Ok(u_min) = u64::try_from(policy.min_unique_counterparties) else {
        return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
    };
    if u_min < 1 {
        return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
    }
    let Ok(repeat_k) = u64::try_from(policy.repeat_k) else {
        return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
    };
    if repeat_k < 2 {
        return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
    }
    let Ok(r_min) = u64::try_from(policy.min_repeat_counterparties) else {
        return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
    };
    let Ok(cap) = u64::try_from(policy.per_counterparty_cap) else {
        return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
    };
    if cap < 1 {
        return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
    }
    let Ok(d_min) = u64::try_from(policy.min_saturated_depth) else {
        return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
    };
    if d_min < 1 {
        return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
    }
    let Ok(t_min) = u64::try_from(policy.min_total_ratings) else {
        return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
    };
    if t_min < 1 {
        return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
    }

    // 2. Contribution list length and per-entry encoding validation BEFORE provenance/threshold checks.
    let Ok(n_len) = u64::try_from(contributions.len()) else {
        return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
    };
    if n_len > MOCK_MAX_N {
        return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
    }
    for c in contributions {
        if c.counterparty_id.is_empty() || !(SCALE_MIN..=SCALE_MAX).contains(&c.rating) {
            return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
        }
    }

    // 3. Native-issuance eligibility gate (spec/native-issuance-policy.md).
    if check_native_provenance(contributions.iter().map(|c| c.provenance))
        .reason
        .is_some()
    {
        return DiversityEvaluation::zeroed(Reason::InvalidEligibility);
    }

    // 4. Exact opaque counterparty aggregation (verbatim byte comparison, no normalization).
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    let mut total_ratings: u64 = 0;
    for c in contributions {
        let entry = counts.entry(c.counterparty_id).or_insert(0);
        let Some(next_count) = entry.checked_add(1) else {
            return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
        };
        *entry = next_count;
        let Some(next_total) = total_ratings.checked_add(1) else {
            return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
        };
        total_ratings = next_total;
    }

    let Ok(unique_counterparties) = u64::try_from(counts.len()) else {
        return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
    };
    let mut repeat_counterparties: u64 = 0;
    let mut saturated_depth: u64 = 0;
    for &count in counts.values() {
        if count >= repeat_k {
            let Some(next_r) = repeat_counterparties.checked_add(1) else {
                return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
            };
            repeat_counterparties = next_r;
        }
        let capped = count.min(cap);
        let Some(next_d) = saturated_depth.checked_add(capped) else {
            return DiversityEvaluation::zeroed(Reason::InvalidEncoding);
        };
        saturated_depth = next_d;
    }

    // 5. Threshold check — all-pass returns Status::Continue (never Status::Valid).
    let passes = unique_counterparties >= u_min
        && repeat_counterparties >= r_min
        && saturated_depth >= d_min
        && total_ratings >= t_min;
    let outcome = if passes {
        Outcome::new(Status::Continue, None)
    } else {
        Outcome::invalid(Reason::PolicyMismatch)
    };

    DiversityEvaluation {
        outcome,
        unique_counterparties,
        repeat_counterparties,
        saturated_depth,
        total_ratings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn native(cp: &str, rating: i64) -> DiversityContribution<'_> {
        DiversityContribution {
            counterparty_id: cp,
            rating,
            provenance: Provenance::Native,
        }
    }

    fn base_policy() -> DiversityPolicy {
        DiversityPolicy {
            min_unique_counterparties: 20,
            repeat_k: 2,
            min_repeat_counterparties: 20,
            per_counterparty_cap: 5,
            min_saturated_depth: 100,
            min_total_ratings: 100,
        }
    }

    #[test]
    fn balanced_20x5_passes_with_continue_never_valid() {
        let labels: Vec<String> = (1..=20).map(|i| format!("cp-{i:02}")).collect();
        let mut contribs = Vec::with_capacity(100);
        for lbl in &labels {
            for r in [80, 85, 90, 95, 100] {
                contribs.push(native(lbl.as_str(), r));
            }
        }
        let got = evaluate_diversity(&contribs, &base_policy());
        assert_eq!(got.outcome, Outcome::new(Status::Continue, None));
        assert_ne!(got.outcome.status, Status::Valid);
        assert_eq!(got.unique_counterparties, 20);
        assert_eq!(got.repeat_counterparties, 20);
        assert_eq!(got.saturated_depth, 100);
        assert_eq!(got.total_ratings, 100);
    }

    #[test]
    fn concentrated_1x100_fails_u_min_and_d_min() {
        let contribs: Vec<_> = (0..100).map(|_| native("cp-only", 95)).collect();
        let policy = DiversityPolicy {
            min_unique_counterparties: 5,
            repeat_k: 2,
            min_repeat_counterparties: 1,
            per_counterparty_cap: 5,
            min_saturated_depth: 20,
            min_total_ratings: 20,
        };
        let got = evaluate_diversity(&contribs, &policy);
        assert_eq!(got.outcome, Outcome::invalid(Reason::PolicyMismatch));
        assert_eq!(got.unique_counterparties, 1);
        assert_eq!(got.repeat_counterparties, 1);
        assert_eq!(got.saturated_depth, 5);
        assert_eq!(got.total_ratings, 100);
    }

    #[test]
    fn broad_shallow_100x1_fails_r2() {
        let labels: Vec<String> = (1..=100).map(|i| format!("cp-{i:03}")).collect();
        let contribs: Vec<_> = labels.iter().map(|lbl| native(lbl.as_str(), 90)).collect();
        let policy = DiversityPolicy {
            min_unique_counterparties: 20,
            repeat_k: 2,
            min_repeat_counterparties: 5,
            per_counterparty_cap: 5,
            min_saturated_depth: 20,
            min_total_ratings: 20,
        };
        let got = evaluate_diversity(&contribs, &policy);
        assert_eq!(got.outcome, Outcome::invalid(Reason::PolicyMismatch));
        assert_eq!(got.unique_counterparties, 100);
        assert_eq!(got.repeat_counterparties, 0);
        assert_eq!(got.saturated_depth, 100);
        assert_eq!(got.total_ratings, 100);
    }

    #[test]
    fn exact_boundaries_pass_and_one_below_fails() {
        // cp-a: 3 ratings, cp-b: 2 ratings, cp-c: 1 rating -> U=3, R_2=2, D(cap=2)=2+2+1=5, T=6.
        let contribs = [
            native("cp-a", 90),
            native("cp-a", 80),
            native("cp-a", 70),
            native("cp-b", 60),
            native("cp-b", 50),
            native("cp-c", 40),
        ];
        let exact = DiversityPolicy {
            min_unique_counterparties: 3,
            repeat_k: 2,
            min_repeat_counterparties: 2,
            per_counterparty_cap: 2,
            min_saturated_depth: 5,
            min_total_ratings: 6,
        };
        let ok = evaluate_diversity(&contribs, &exact);
        assert_eq!(ok.outcome, Outcome::new(Status::Continue, None));
        assert_eq!(ok.unique_counterparties, 3);
        assert_eq!(ok.repeat_counterparties, 2);
        assert_eq!(ok.saturated_depth, 5);
        assert_eq!(ok.total_ratings, 6);

        let mut p_u = exact;
        p_u.min_unique_counterparties = 4;
        assert_eq!(
            evaluate_diversity(&contribs, &p_u).outcome,
            Outcome::invalid(Reason::PolicyMismatch)
        );

        let mut p_r = exact;
        p_r.min_repeat_counterparties = 3;
        assert_eq!(
            evaluate_diversity(&contribs, &p_r).outcome,
            Outcome::invalid(Reason::PolicyMismatch)
        );

        let mut p_d = exact;
        p_d.min_saturated_depth = 6;
        assert_eq!(
            evaluate_diversity(&contribs, &p_d).outcome,
            Outcome::invalid(Reason::PolicyMismatch)
        );

        let mut p_t = exact;
        p_t.min_total_ratings = 7;
        assert_eq!(
            evaluate_diversity(&contribs, &p_t).outcome,
            Outcome::invalid(Reason::PolicyMismatch)
        );
    }

    #[test]
    fn unfavorable_zero_ratings_are_counted_as_eligible_native() {
        let contribs = [
            native("cp-1", 0),
            native("cp-1", 0),
            native("cp-2", 0),
            native("cp-2", 0),
        ];
        let policy = DiversityPolicy {
            min_unique_counterparties: 2,
            repeat_k: 2,
            min_repeat_counterparties: 2,
            per_counterparty_cap: 2,
            min_saturated_depth: 4,
            min_total_ratings: 4,
        };
        let got = evaluate_diversity(&contribs, &policy);
        assert_eq!(got.outcome, Outcome::new(Status::Continue, None));
        assert_eq!(got.total_ratings, 4);
    }

    #[test]
    fn cap_saturation_prevents_concentrated_counterparty_satisfying_d_min() {
        let mut contribs: Vec<_> = (0..20).map(|_| native("cp-heavy", 90)).collect();
        contribs.push(native("cp-2", 90));
        contribs.push(native("cp-3", 90));
        // U=3, R_2=1, cap=3 => D = min(20,3)+1+1 = 5 < d_min=6, even though T=22.
        let policy = DiversityPolicy {
            min_unique_counterparties: 3,
            repeat_k: 2,
            min_repeat_counterparties: 1,
            per_counterparty_cap: 3,
            min_saturated_depth: 6,
            min_total_ratings: 10,
        };
        let got = evaluate_diversity(&contribs, &policy);
        assert_eq!(got.outcome, Outcome::invalid(Reason::PolicyMismatch));
        assert_eq!(got.saturated_depth, 5);
        assert_eq!(got.total_ratings, 22);
    }

    #[test]
    fn non_native_provenances_rejected_with_invalid_eligibility_and_zeroed_metrics() {
        let policy = DiversityPolicy {
            min_unique_counterparties: 1,
            repeat_k: 2,
            min_repeat_counterparties: 0,
            per_counterparty_cap: 5,
            min_saturated_depth: 1,
            min_total_ratings: 1,
        };
        for prov in [
            Provenance::Imported,
            Provenance::Legacy,
            Provenance::External,
            Provenance::Wrapped,
        ] {
            let contribs = [
                native("cp-1", 95),
                native("cp-1", 95),
                DiversityContribution {
                    counterparty_id: "cp-2",
                    rating: 90,
                    provenance: prov,
                },
            ];
            let got = evaluate_diversity(&contribs, &policy);
            assert_eq!(got.outcome, Outcome::invalid(Reason::InvalidEligibility));
            assert_eq!(got.unique_counterparties, 0);
            assert_eq!(got.repeat_counterparties, 0);
            assert_eq!(got.saturated_depth, 0);
            assert_eq!(got.total_ratings, 0);
        }
    }

    #[test]
    fn encoding_error_precedes_non_native_provenance() {
        let policy = DiversityPolicy {
            min_unique_counterparties: 1,
            repeat_k: 2,
            min_repeat_counterparties: 0,
            per_counterparty_cap: 5,
            min_saturated_depth: 1,
            min_total_ratings: 1,
        };
        let contribs = [
            DiversityContribution {
                counterparty_id: "cp-1",
                rating: 90,
                provenance: Provenance::Imported,
            },
            native("", 90),
        ];
        let got = evaluate_diversity(&contribs, &policy);
        assert_eq!(got.outcome, Outcome::invalid(Reason::InvalidEncoding));
        assert_eq!(got.total_ratings, 0);
    }

    #[test]
    fn opaque_counterparty_id_case_whitespace_and_unicode_are_distinct() {
        let contribs = [
            native("Alice", 90),
            native("alice", 90),
            native(" Alice", 90),
            native("Alice ", 90),
            native("caf\u{00e9}", 90),
            native("cafe\u{0301}", 90),
        ];
        let policy = DiversityPolicy {
            min_unique_counterparties: 6,
            repeat_k: 2,
            min_repeat_counterparties: 0,
            per_counterparty_cap: 2,
            min_saturated_depth: 6,
            min_total_ratings: 6,
        };
        let got = evaluate_diversity(&contribs, &policy);
        assert_eq!(got.outcome, Outcome::new(Status::Continue, None));
        assert_eq!(got.unique_counterparties, 6);
        assert_eq!(got.repeat_counterparties, 0);
        assert_eq!(got.saturated_depth, 6);
        assert_eq!(got.total_ratings, 6);
    }

    #[test]
    fn empty_contributions_fails_policy_mismatch() {
        let policy = DiversityPolicy {
            min_unique_counterparties: 1,
            repeat_k: 2,
            min_repeat_counterparties: 0,
            per_counterparty_cap: 1,
            min_saturated_depth: 1,
            min_total_ratings: 1,
        };
        let got = evaluate_diversity(&[], &policy);
        assert_eq!(got.outcome, Outcome::invalid(Reason::PolicyMismatch));
        assert_eq!(got.unique_counterparties, 0);
        assert_eq!(got.repeat_counterparties, 0);
        assert_eq!(got.saturated_depth, 0);
        assert_eq!(got.total_ratings, 0);
    }

    #[test]
    fn malformed_policy_bounds_and_contributions_fail_invalid_encoding() {
        let valid_contribs = [native("cp-1", 90), native("cp-1", 80)];
        let good = DiversityPolicy {
            min_unique_counterparties: 1,
            repeat_k: 2,
            min_repeat_counterparties: 0,
            per_counterparty_cap: 2,
            min_saturated_depth: 1,
            min_total_ratings: 1,
        };
        let bad_policies = [
            DiversityPolicy {
                min_unique_counterparties: 0,
                ..good
            },
            DiversityPolicy {
                min_unique_counterparties: -1,
                ..good
            },
            DiversityPolicy {
                repeat_k: 1,
                ..good
            },
            DiversityPolicy {
                repeat_k: -2,
                ..good
            },
            DiversityPolicy {
                min_repeat_counterparties: -1,
                ..good
            },
            DiversityPolicy {
                per_counterparty_cap: 0,
                ..good
            },
            DiversityPolicy {
                min_saturated_depth: 0,
                ..good
            },
            DiversityPolicy {
                min_total_ratings: 0,
                ..good
            },
            DiversityPolicy {
                min_total_ratings: i64::MIN,
                ..good
            },
        ];
        for p in bad_policies {
            let got = evaluate_diversity(&valid_contribs, &p);
            assert_eq!(got.outcome, Outcome::invalid(Reason::InvalidEncoding));
            assert_eq!(got.total_ratings, 0);
        }

        for bad_c in [
            native("", 50),
            native("cp-1", -1),
            native("cp-1", 101),
            native("cp-1", i64::MIN),
            native("cp-1", i64::MAX),
        ] {
            let got = evaluate_diversity(&[bad_c], &good);
            assert_eq!(got.outcome, Outcome::invalid(Reason::InvalidEncoding));
            assert_eq!(got.total_ratings, 0);
        }
    }

    #[test]
    fn provenance_labels_round_trip_and_reject_unknown() {
        for &p in Provenance::ALL {
            assert_eq!(Provenance::parse_label(p.as_str()), Some(p));
            assert_eq!(p.is_native(), p == Provenance::Native);
        }
        for bad in ["", "Native", "NATIVE", "unknown", "csv", " native"] {
            assert_eq!(Provenance::parse_label(bad), None);
        }
    }

    #[test]
    fn extreme_i64_max_thresholds_fail_policy_without_overflow() {
        let contribs = [native("cp-1", 90), native("cp-1", 80)];
        let policy = DiversityPolicy {
            min_unique_counterparties: i64::MAX,
            repeat_k: i64::MAX,
            min_repeat_counterparties: i64::MAX,
            per_counterparty_cap: i64::MAX,
            min_saturated_depth: i64::MAX,
            min_total_ratings: i64::MAX,
        };
        let got = evaluate_diversity(&contribs, &policy);
        assert_eq!(got.outcome, Outcome::invalid(Reason::PolicyMismatch));
        assert_eq!(got.unique_counterparties, 1);
        assert_eq!(got.repeat_counterparties, 0);
        assert_eq!(got.saturated_depth, 2);
        assert_eq!(got.total_ratings, 2);
    }
}
