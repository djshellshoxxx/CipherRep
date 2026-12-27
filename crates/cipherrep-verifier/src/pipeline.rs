//! End-to-end noncryptographic verification pipeline (P10-pipeline, PROVISIONAL).
//!
//! Composes verifier-domain gates (P06 version gate, P02 policy binding, P02
//! freshness/replay) and optional downstream domain gate outcomes (P05 lifecycle
//! preconditions and R0 arithmetic threshold) in deterministic fail-closed order.
//!
//! NONCRYPTOGRAPHIC: this module never verifies signatures, zero-knowledge proofs,
//! ciphertexts, or snapshot completeness. Even when every noncryptographic gate
//! passes, [`check_verifier_pipeline`] and [`check_noncrypto_pipeline`] return
//! `Status::Continue` with `reason: None` and NEVER emit `Status::Valid`.
//! Cryptographic verification remains gated on open owner decisions D1/D3/D4.

use crate::freshness::{ChallengeStore, Presentation, try_check_freshness};
use crate::ident::{Identifier, Instant};
use crate::policy::{PresentedBinding, VerifierPolicy, check_policy_binding};
use crate::version::{LocalVersion, MessageVersion, check_version_gate};
use cipherrep_types::{Outcome, Reason, Status};

/// Typed inputs to the verifier-domain noncryptographic gate sequence
/// (P06 version gate -> P02 policy binding -> P02 freshness and replay).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifierGateInput<'a> {
    /// Verifier-side major version and known critical fields (P06).
    pub local_version: LocalVersion<'a>,
    /// Incoming message version header (P06).
    pub message_version: MessageVersion<'a>,
    /// Verifier-selected policy, domain, audience and suite allowlist (P02).
    pub verifier_policy: VerifierPolicy<'a>,
    /// Binding fields carried by the presentation (P02).
    pub presented_binding: PresentedBinding<'a>,
    /// Verifier current tick (injected; no clock).
    pub now: Instant,
    /// Presentation timing window and challenge (P02).
    pub presentation: Presentation<'a>,
    /// Maximum acceptable snapshot age (inclusive).
    pub max_snapshot_age: u64,
}

/// Evaluate the verifier-domain noncryptographic gates in deterministic
/// fail-closed order (PROVISIONAL):
///
/// 1. Version gate (P06: exact major match, then unknown critical fields)
/// 2. Policy binding (P02: suite allowlist -> domain -> policy -> audience)
/// 3. Freshness and replay (P02: not-yet-valid -> expired -> snapshot age -> replay)
///
/// Returns `Status::Continue` with `reason: None` only when all three gates pass.
/// Never returns `Status::Valid`.
#[must_use]
pub fn check_verifier_pipeline<S: ChallengeStore + ?Sized>(
    input: &VerifierGateInput<'_>,
    store: &S,
) -> Outcome {
    let Ok(outcome) = try_check_verifier_pipeline(input, |challenge| {
        Ok::<_, core::convert::Infallible>(store.has_seen(challenge))
    });
    outcome
}

fn try_check_verifier_pipeline<E>(
    input: &VerifierGateInput<'_>,
    lookup: impl FnOnce(Identifier<'_>) -> Result<bool, E>,
) -> Result<Outcome, E> {
    let version = check_version_gate(&input.local_version, &input.message_version);
    if version != Outcome::continue_() {
        return Ok(version);
    }
    let policy = check_policy_binding(&input.verifier_policy, &input.presented_binding);
    if policy != Outcome::continue_() {
        return Ok(policy);
    }
    try_check_freshness(
        input.now,
        &input.presentation,
        input.max_snapshot_age,
        lookup,
    )
}

/// Compose the full P10 noncryptographic verification pipeline in deterministic
/// fail-closed order (PROVISIONAL):
///
/// 1. Verifier gates via [`check_verifier_pipeline`] (P06 version -> P02 policy -> P02 freshness)
/// 2. Optional lifecycle precondition outcomes (P05: authorization and/or contribution traces);
///    every provided outcome must be `Status::Continue` with `reason: None`, otherwise fails
///    closed with the first non-continuing outcome.
/// 3. R0 arithmetic threshold outcome (`N >= M`, `S >= T * N`, ratings in `0..=100`).
///
/// **Non-overclaim invariant:** When all noncryptographic gates pass (even when the
/// R0 arithmetic gate itself returns `Status::Valid`), this pipeline ALWAYS returns
/// `Outcome::new(Status::Continue, None)` and NEVER emits `Status::Valid`.
/// Cryptographic proof, signature and completeness verification remain gated on D1/D3/D4.
#[must_use]
pub fn check_noncrypto_pipeline<S, L, A>(
    verifier: &VerifierGateInput<'_>,
    store: &S,
    lifecycle_gates: L,
    arithmetic_gate: A,
) -> Outcome
where
    S: ChallengeStore + ?Sized,
    L: IntoIterator<Item = Outcome>,
    A: FnOnce() -> Outcome,
{
    let Ok(outcome) = try_check_noncrypto_pipeline(
        verifier,
        |challenge| Ok::<_, core::convert::Infallible>(store.has_seen(challenge)),
        lifecycle_gates,
        arithmetic_gate,
    );
    outcome
}

/// Run the same gates as [`check_noncrypto_pipeline`] with a fallible replay lookup.
/// Earlier rejections never call the lookup. A failed lookup stops evaluation
/// before consuming lifecycle outcomes or invoking the arithmetic gate.
///
/// # Errors
/// Propagates the lookup error with no verifier outcome. See [`try_check_freshness`].
pub fn try_check_noncrypto_pipeline<E>(
    verifier: &VerifierGateInput<'_>,
    lookup: impl FnOnce(Identifier<'_>) -> Result<bool, E>,
    lifecycle_gates: impl IntoIterator<Item = Outcome>,
    arithmetic_gate: impl FnOnce() -> Outcome,
) -> Result<Outcome, E> {
    let verifier_outcome = try_check_verifier_pipeline(verifier, lookup)?;
    if verifier_outcome != Outcome::continue_() {
        return Ok(verifier_outcome);
    }
    for gate in lifecycle_gates {
        match gate.status {
            Status::Continue if gate.is_well_formed() => {}
            // A lifecycle gate may not claim VALID or attach a reason to a pass.
            Status::Valid | Status::Continue => {
                return Ok(Outcome::rejected(Reason::InvalidEncoding));
            }
            _ => return Ok(gate),
        }
    }
    let arith = arithmetic_gate();
    Ok(match arith.status {
        Status::Valid | Status::Continue if arith.is_well_formed() => Outcome::continue_(),
        Status::Valid | Status::Continue => Outcome::rejected(Reason::InvalidEncoding),
        _ => arith,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    struct Seen<'a>(&'a [&'a str]);

    impl ChallengeStore for Seen<'_> {
        fn has_seen(&self, challenge: Identifier<'_>) -> bool {
            self.0.iter().any(|s| *s == challenge.as_str())
        }
    }

    fn id(s: &str) -> Identifier<'_> {
        Identifier::new(s).unwrap()
    }

    fn t(v: i64) -> Instant {
        Instant::new(v).unwrap()
    }

    struct Fixture<'a> {
        known: Vec<Identifier<'a>>,
        critical: Vec<Identifier<'a>>,
        suites: Vec<Identifier<'a>>,
    }

    fn base_fixture<'a>() -> Fixture<'a> {
        Fixture {
            known: vec![id("policy-id")],
            critical: vec![id("policy-id")],
            suites: vec![id("suite-a")],
        }
    }

    fn valid_input<'a>(f: &'a Fixture<'a>) -> VerifierGateInput<'a> {
        VerifierGateInput {
            local_version: LocalVersion::new(1, &f.known),
            message_version: MessageVersion::new(1, 0, &f.critical),
            verifier_policy: VerifierPolicy::new(
                id("market-trade-v1"),
                id("marketplace.trade"),
                id("verifier-1"),
                &f.suites,
            ),
            presented_binding: PresentedBinding::new(
                id("market-trade-v1"),
                id("marketplace.trade"),
                id("suite-a"),
                id("verifier-1"),
            ),
            now: t(1500),
            presentation: Presentation::new(t(1000), t(2000), t(1450), id("c-new")).unwrap(),
            max_snapshot_age: 100,
        }
    }

    #[test]
    fn unavailable_replay_lookup_returns_no_verdict_and_stops_downstream_work() {
        let fixture = base_fixture();
        let input = valid_input(&fixture);
        let mut lifecycle_called = false;
        let mut arithmetic_called = false;
        let mut queries = Vec::new();
        let result = try_check_noncrypto_pipeline(
            &input,
            |challenge| {
                queries.push(challenge.as_str().to_owned());
                Err("store unavailable")
            },
            core::iter::once_with(|| {
                lifecycle_called = true;
                Outcome::continue_()
            }),
            || {
                arithmetic_called = true;
                Outcome::valid()
            },
        );
        assert_eq!(queries, ["c-new"]);
        assert_eq!(result, Err("store unavailable"));
        assert!(!lifecycle_called);
        assert!(!arithmetic_called);
    }

    #[test]
    fn rejected_inputs_do_not_disclose_the_challenge_to_the_lookup() {
        let f = base_fixture();
        let mut old = valid_input(&f);
        old.now = t(2000);
        let mut unknown = valid_input(&f);
        unknown.message_version = MessageVersion::new(2, 0, &f.critical);
        let mut unbound = valid_input(&f);
        unbound.presented_binding = PresentedBinding::new(
            id("market-trade-v1"),
            id("marketplace.trade"),
            id("suite-a"),
            id("elsewhere"),
        );
        for (input, reason) in [
            (old, Reason::ExpiredPresentation),
            (unknown, Reason::UnsupportedVersion),
            (unbound, Reason::AudienceMismatch),
        ] {
            let result = try_check_noncrypto_pipeline(
                &input,
                |_| Err("unexpected lookup"),
                [],
                Outcome::valid,
            );
            assert_eq!(result, Ok(Outcome::rejected(reason)));
        }
    }

    #[test]
    fn successful_lookup_preserves_the_original_verifier_outcome() {
        let f = base_fixture();
        let input = valid_input(&f);
        for seen in [true, false] {
            let store = if seen { Seen(&["c-new"]) } else { Seen(&[]) };
            let result =
                try_check_noncrypto_pipeline(&input, |_| Ok::<_, ()>(seen), [], Outcome::valid);
            let expected = if seen {
                Outcome::rejected(Reason::ReplayedChallenge)
            } else {
                Outcome::continue_()
            };
            assert_eq!(result, Ok(expected));
            assert_eq!(
                check_noncrypto_pipeline(&input, &store, [], Outcome::valid),
                expected
            );
        }
    }

    #[test]
    fn all_gates_pass_yields_continue_never_valid() {
        let f = base_fixture();
        let inp = valid_input(&f);
        let store = Seen(&["c-old"]);
        let out = check_noncrypto_pipeline(
            &inp,
            &store,
            [Outcome::new(Status::Continue, None)],
            Outcome::valid,
        );
        assert_eq!(out, Outcome::new(Status::Continue, None));
        assert_ne!(out.status, Status::Valid);
    }

    #[test]
    fn version_gate_precedes_policy_freshness_lifecycle_and_arithmetic() {
        let f = base_fixture();
        let mut inp = valid_input(&f);
        inp.message_version = MessageVersion::new(2, 0, &f.critical);
        inp.presented_binding = PresentedBinding::new(
            id("wrong-policy"),
            id("wrong-domain"),
            id("wrong-suite"),
            id("wrong-aud"),
        );
        inp.now = t(2500);
        let out = check_noncrypto_pipeline(
            &inp,
            &Seen(&["c-new"]),
            [Outcome::invalid(Reason::DuplicateAuthorization)],
            || Outcome::invalid(Reason::PolicyMismatch),
        );
        assert_eq!(
            out,
            Outcome::new(Status::Unsupported, Some(Reason::UnsupportedVersion))
        );
    }

    #[test]
    fn policy_gate_precedes_freshness_lifecycle_and_arithmetic() {
        let f = base_fixture();
        let mut inp = valid_input(&f);
        inp.presented_binding = PresentedBinding::new(
            id("market-trade-v1"),
            id("marketplace.trade"),
            id("suite-a"),
            id("verifier-2"),
        );
        inp.now = t(2500);
        let out = check_noncrypto_pipeline(
            &inp,
            &Seen(&["c-new"]),
            [Outcome::invalid(Reason::InvalidTransition)],
            || Outcome::invalid(Reason::PolicyMismatch),
        );
        assert_eq!(out, Outcome::invalid(Reason::AudienceMismatch));
    }

    #[test]
    fn freshness_gate_precedes_lifecycle_and_arithmetic() {
        let f = base_fixture();
        let mut inp = valid_input(&f);
        inp.now = t(2000);
        let out = check_noncrypto_pipeline(
            &inp,
            &Seen(&["c-new"]),
            [Outcome::invalid(Reason::InvalidTransition)],
            || Outcome::invalid(Reason::PolicyMismatch),
        );
        assert_eq!(
            out,
            Outcome::new(Status::Stale, Some(Reason::ExpiredPresentation))
        );
    }

    #[test]
    fn lifecycle_gate_precedes_arithmetic_and_short_circuits() {
        let f = base_fixture();
        let inp = valid_input(&f);
        let mut arith_called = false;
        let out = check_noncrypto_pipeline(
            &inp,
            &Seen(&[]),
            [
                Outcome::new(Status::Continue, None),
                Outcome::invalid(Reason::DuplicateAuthorization),
            ],
            || {
                arith_called = true;
                Outcome::invalid(Reason::PolicyMismatch)
            },
        );
        assert_eq!(out, Outcome::invalid(Reason::DuplicateAuthorization));
        assert!(
            !arith_called,
            "arithmetic gate must not run after lifecycle failure"
        );
    }

    #[test]
    fn arithmetic_failure_surfaces_when_earlier_gates_pass() {
        let f = base_fixture();
        let inp = valid_input(&f);
        let out = check_noncrypto_pipeline(&inp, &Seen(&[]), [], || {
            Outcome::invalid(Reason::PolicyMismatch)
        });
        assert_eq!(out, Outcome::invalid(Reason::PolicyMismatch));
    }

    #[test]
    fn malformed_passing_status_with_reason_fails_closed() {
        let f = base_fixture();
        let inp = valid_input(&f);
        let out = check_noncrypto_pipeline(&inp, &Seen(&[]), [], || {
            Outcome::new(Status::Valid, Some(Reason::PolicyMismatch))
        });
        assert_eq!(out, Outcome::invalid(Reason::InvalidEncoding));
    }

    #[test]
    fn lifecycle_gate_valid_status_fails_closed_non_overclaim() {
        let f = base_fixture();
        let inp = valid_input(&f);
        let out = check_noncrypto_pipeline(&inp, &Seen(&[]), [Outcome::valid()], Outcome::valid);
        assert_eq!(out, Outcome::invalid(Reason::InvalidEncoding));
        assert_ne!(out.status, Status::Valid);

        let out_with_reason = check_noncrypto_pipeline(
            &inp,
            &Seen(&[]),
            [Outcome::new(Status::Valid, Some(Reason::InvalidTransition))],
            Outcome::valid,
        );
        assert_eq!(out_with_reason, Outcome::invalid(Reason::InvalidEncoding));

        let out_cont_reason = check_noncrypto_pipeline(
            &inp,
            &Seen(&[]),
            [Outcome::new(
                Status::Continue,
                Some(Reason::InvalidTransition),
            )],
            Outcome::valid,
        );
        assert_eq!(out_cont_reason, Outcome::invalid(Reason::InvalidEncoding));
    }
}
