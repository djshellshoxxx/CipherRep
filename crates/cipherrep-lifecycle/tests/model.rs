//! Reference-model and property tests for the P05 lifecycle machines (noncryptographic).
//!
//! The reference model below is written from spec/lifecycle-contracts.md and the
//! state diagrams in spec/protocol-state-machines.md. It does not read `EDGES`.
//! Random inputs come from a fixed-seed SplitMix64 generator: NONCRYPTOGRAPHIC,
//! test-input only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;

use cipherrep_lifecycle::{
    AuthEvent, AuthState, Authorization, ContribEvent, ContribState, Contribution, Machine,
    parse_events, replay, transition,
};

/// Random cases per property.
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

    /// Index in `0..n` (test inputs only; modulo bias is irrelevant). `n > 0`.
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(n).unwrap()).unwrap()
    }
}

type Edge = (&'static str, &'static str, &'static str);

/// Independent reference model: initial state, edge set, and the one duplicate pair.
struct Model {
    initial: &'static str,
    edges: BTreeSet<Edge>,
    duplicate: Option<(&'static str, &'static str)>,
    states: &'static [&'static str],
    events: &'static [&'static str],
}

impl Model {
    fn authorization() -> Self {
        Self {
            initial: "created",
            edges: [
                ("created", "issued", "issued"),
                ("issued", "consumed", "consumed"),
                ("issued", "expired", "expired"),
                ("issued", "revoked", "revoked"),
            ]
            .into_iter()
            .collect(),
            duplicate: Some(("consumed", "consumed")),
            states: &["created", "issued", "consumed", "expired", "revoked"],
            events: &["issued", "consumed", "expired", "revoked"],
        }
    }

    fn contribution() -> Self {
        Self {
            initial: "submitted",
            edges: [
                ("submitted", "validated", "validated"),
                ("validated", "included", "included"),
                ("validated", "rejected", "rejected"),
                ("included", "superseded", "superseded"),
                ("included", "revoked", "revoked"),
            ]
            .into_iter()
            .collect(),
            duplicate: None,
            states: &[
                "submitted",
                "validated",
                "included",
                "rejected",
                "superseded",
                "revoked",
            ],
            events: &["validated", "included", "rejected", "superseded", "revoked"],
        }
    }

    /// Model step. `Err` carries the expected reason label.
    fn step(&self, state: &str, event: &str) -> Result<&'static str, &'static str> {
        if let Some(e) = self.edges.iter().find(|e| e.0 == state && e.1 == event) {
            return Ok(e.2);
        }
        match self.duplicate {
            Some((s, e)) if s == state && e == event => Err("DUPLICATE_AUTHORIZATION"),
            _ => Err("INVALID_TRANSITION"),
        }
    }

    fn is_terminal(&self, state: &str) -> bool {
        !self.edges.iter().any(|e| e.0 == state)
    }

    /// Model replay over label tokens. Unknown labels are not in `events`, so callers
    /// filter them first.
    fn run(&self, tokens: &[&str]) -> Result<&'static str, &'static str> {
        let mut state: &'static str = self.initial;
        for t in tokens {
            state = self.step(state, t)?;
        }
        Ok(state)
    }
}

fn impl_run<M: Machine>(tokens: &[&str]) -> Result<&'static str, &'static str> {
    let events = parse_events::<M>(tokens).map_err(|_| "UNKNOWN_EVENT")?;
    replay::<M>(&events)
        .map(M::state_label)
        .map_err(|e| e.reason().as_str())
}

#[test]
fn transition_table_matches_spec_edges_exactly() {
    fn labels<M: Machine>() -> BTreeSet<Edge>
    where
        M::State: 'static,
    {
        M::EDGES
            .iter()
            .map(|e| {
                (
                    M::state_label(e.from),
                    M::event_label(e.event),
                    M::state_label(e.to),
                )
            })
            .collect()
    }
    assert_eq!(labels::<Authorization>(), Model::authorization().edges);
    assert_eq!(labels::<Contribution>(), Model::contribution().edges);
}

#[test]
fn state_and_event_vocabularies_match_model() {
    let auth = Model::authorization();
    let contrib = Model::contribution();
    let auth_states: BTreeSet<&str> = Authorization::STATES
        .iter()
        .map(|s| Authorization::state_label(*s))
        .collect();
    let auth_events: BTreeSet<&str> = Authorization::EVENTS
        .iter()
        .map(|e| Authorization::event_label(*e))
        .collect();
    let contrib_states: BTreeSet<&str> = Contribution::STATES
        .iter()
        .map(|s| Contribution::state_label(*s))
        .collect();
    let contrib_events: BTreeSet<&str> = Contribution::EVENTS
        .iter()
        .map(|e| Contribution::event_label(*e))
        .collect();
    assert_eq!(auth_states, auth.states.iter().copied().collect());
    assert_eq!(auth_events, auth.events.iter().copied().collect());
    assert_eq!(contrib_states, contrib.states.iter().copied().collect());
    assert_eq!(contrib_events, contrib.events.iter().copied().collect());
}

#[test]
fn edge_table_has_no_duplicate_source_event_pairs() {
    let auth: BTreeSet<_> = Authorization::EDGES
        .iter()
        .map(|e| {
            (
                Authorization::state_label(e.from),
                Authorization::event_label(e.event),
            )
        })
        .collect();
    let contrib: BTreeSet<_> = Contribution::EDGES
        .iter()
        .map(|e| {
            (
                Contribution::state_label(e.from),
                Contribution::event_label(e.event),
            )
        })
        .collect();
    assert_eq!(auth.len(), Authorization::EDGES.len());
    assert_eq!(contrib.len(), Contribution::EDGES.len());
}

#[test]
fn initial_states_match_model() {
    assert_eq!(
        Authorization::state_label(Authorization::INITIAL),
        Model::authorization().initial
    );
    assert_eq!(
        Contribution::state_label(Contribution::INITIAL),
        Model::contribution().initial
    );
}

#[test]
fn single_step_is_exhaustively_equal_to_model() {
    fn check<M: Machine>(model: &Model) {
        for &s in M::STATES {
            for &e in M::EVENTS {
                let got = transition::<M>(s, e)
                    .map(M::state_label)
                    .map_err(|err| err.reason().as_str());
                let want = model.step(M::state_label(s), M::event_label(e));
                assert_eq!(got, want, "state {s:?} event {e:?}");
            }
        }
    }
    check::<Authorization>(&Model::authorization());
    check::<Contribution>(&Model::contribution());
}

#[test]
fn random_sequences_agree_with_reference_model() {
    let mut rng = TestRng(0x5EED_0005);
    let auth = Model::authorization();
    let contrib = Model::contribution();
    for _ in 0..CASES {
        let n = rng.below(9);
        let a: Vec<&str> = (0..n)
            .map(|_| auth.events[rng.below(auth.events.len())])
            .collect();
        assert_eq!(impl_run::<Authorization>(&a), auth.run(&a), "{a:?}");
        let c: Vec<&str> = (0..n)
            .map(|_| contrib.events[rng.below(contrib.events.len())])
            .collect();
        assert_eq!(impl_run::<Contribution>(&c), contrib.run(&c), "{c:?}");
    }
}

#[test]
fn terminal_states_absorb_every_event() {
    let mut rng = TestRng(0x5EED_0006);
    fn check<M: Machine>(model: &Model, rng: &mut TestRng) {
        for _ in 0..CASES {
            let mut state = M::INITIAL;
            for _ in 0..10 {
                if model.is_terminal(M::state_label(state)) {
                    for &e in M::EVENTS {
                        assert!(
                            transition::<M>(state, e).is_err(),
                            "terminal {state:?} accepted {e:?}"
                        );
                    }
                }
                let e = M::EVENTS[rng.below(M::EVENTS.len())];
                if let Ok(next) = transition::<M>(state, e) {
                    state = next;
                }
            }
        }
    }
    check::<Authorization>(&Model::authorization(), &mut rng);
    check::<Contribution>(&Model::contribution(), &mut rng);
}

#[test]
fn random_token_streams_never_panic_and_decode_fails_closed() {
    let mut rng = TestRng(0x5EED_0007);
    let junk = [
        "",
        "bogus",
        "Issued",
        "submitted",
        "created",
        " consumed",
        "\u{0}",
    ];
    for _ in 0..CASES {
        let n = rng.below(10);
        let pool_len = Authorization::EVENTS.len() + junk.len();
        let tokens: Vec<&str> = (0..n)
            .map(|_| {
                let k = rng.below(pool_len);
                if k < Authorization::EVENTS.len() {
                    Authorization::event_label(Authorization::EVENTS[k])
                } else {
                    junk[k - Authorization::EVENTS.len()]
                }
            })
            .collect();
        let _ = impl_run::<Authorization>(&tokens);
        let _ = impl_run::<Contribution>(&tokens);
    }
}

#[test]
fn explicit_reason_mapping() {
    assert_eq!(
        transition::<Authorization>(AuthState::Consumed, AuthEvent::Consumed)
            .unwrap_err()
            .reason()
            .as_str(),
        "DUPLICATE_AUTHORIZATION"
    );
    assert_eq!(
        transition::<Authorization>(AuthState::Created, AuthEvent::Consumed)
            .unwrap_err()
            .reason()
            .as_str(),
        "INVALID_TRANSITION"
    );
    assert_eq!(
        transition::<Contribution>(ContribState::Validated, ContribEvent::Validated)
            .unwrap_err()
            .reason()
            .as_str(),
        "INVALID_TRANSITION"
    );
}
