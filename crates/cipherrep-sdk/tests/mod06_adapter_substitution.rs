//! CR-ENG-001 MOD-06 independent adapter substitution tests for `cipherrep-sdk`.
//!
//! Proves that `cipherrep-sdk` and `cipherrep-verifier` execute identically when
//! substituting three independent concrete implementations of the `ReplayStore`
//! port without modifying any core or SDK source code:
//! 1. [`HashSetReplayStore`] — hash-set lookup (`O(1)` average).
//! 2. [`SortedVecReplayStore`] — sorted deduplicated vector with binary search (`O(log n)`).
//! 3. [`BoundedRingReplayStore`] — fixed-capacity FIFO ring buffer with explicit eviction.
//!
//! Covers `check_freshness`, replay detection, freshness error precedence,
//! `ResourceLimits::max_list_length` (`seen_len`) enforcement, `evaluate_pipeline`
//! (both generic static dispatch and `&dyn ReplayStore` dynamic dispatch),
//! capacity eviction semantics, and non-mutating port guarantees.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{HashSet, VecDeque};

use cipherrep_sdk::{
    ClientConfig, FreshnessPresentation, LifecycleMachine, PipelineInput, PipelineLifecycleTrace,
    PresentedBindingInput, ReplayLookup, ReplayStore, ResourceLimits, SdkErrorCode,
    SliceReplayStore, VerificationResult, VerifierStatus, VersionClaim, check_freshness,
    evaluate_pipeline, init, load_policy,
};

/// Adapter 1: hash-set-backed [`ReplayStore`] implementation.
#[derive(Debug, Default, Clone)]
struct HashSetReplayStore {
    entries: HashSet<String>,
}

impl HashSetReplayStore {
    fn from_challenges(challenges: &[&str]) -> Self {
        let mut store = Self::default();
        for &ch in challenges {
            store.record(ch);
        }
        store
    }

    fn record(&mut self, challenge_id: &str) -> bool {
        self.entries.insert(challenge_id.to_owned())
    }
}

impl ReplayStore for HashSetReplayStore {
    fn has_seen(&self, challenge_id: &str) -> bool {
        self.entries.contains(challenge_id)
    }

    fn seen_len(&self) -> Option<usize> {
        Some(self.entries.len())
    }
}

/// Adapter 2: strictly sorted deduplicated vector [`ReplayStore`] using binary search.
#[derive(Debug, Default, Clone)]
struct SortedVecReplayStore {
    entries: Vec<String>,
}

impl SortedVecReplayStore {
    fn from_challenges(challenges: &[&str]) -> Self {
        let mut store = Self::default();
        for &ch in challenges {
            store.record(ch);
        }
        store
    }

    fn record(&mut self, challenge_id: &str) -> bool {
        match self
            .entries
            .binary_search_by(|existing| existing.as_str().cmp(challenge_id))
        {
            Ok(_) => false,
            Err(idx) => {
                self.entries.insert(idx, challenge_id.to_owned());
                true
            }
        }
    }
}

impl ReplayStore for SortedVecReplayStore {
    fn has_seen(&self, challenge_id: &str) -> bool {
        self.entries
            .binary_search_by(|existing| existing.as_str().cmp(challenge_id))
            .is_ok()
    }

    fn seen_len(&self) -> Option<usize> {
        Some(self.entries.len())
    }
}

/// Adapter 3: fixed-capacity FIFO ring buffer [`ReplayStore`] enforcing eviction at capacity.
#[derive(Debug, Clone)]
struct BoundedRingReplayStore {
    capacity: usize,
    ring: VecDeque<String>,
}

impl BoundedRingReplayStore {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            ring: VecDeque::with_capacity(capacity),
        }
    }

    fn from_challenges(capacity: usize, challenges: &[&str]) -> Self {
        let mut store = Self::with_capacity(capacity);
        for &ch in challenges {
            store.record(ch);
        }
        store
    }

    /// Insert `challenge_id`, evicting the oldest entry if the ring is already at `capacity`.
    /// Returns the evicted challenge ID if eviction occurred.
    fn record(&mut self, challenge_id: &str) -> Option<String> {
        if self.capacity == 0 {
            return Some(challenge_id.to_owned());
        }
        if self.ring.iter().any(|existing| existing == challenge_id) {
            return None;
        }
        let evicted = if self.ring.len() == self.capacity {
            self.ring.pop_front()
        } else {
            None
        };
        self.ring.push_back(challenge_id.to_owned());
        evicted
    }
}

impl ReplayStore for BoundedRingReplayStore {
    fn has_seen(&self, challenge_id: &str) -> bool {
        self.ring.iter().any(|existing| existing == challenge_id)
    }

    fn seen_len(&self) -> Option<usize> {
        Some(self.ring.len())
    }
}

/// Adapter 4 (port contract check): external/remote-style store that does not report `seen_len()`.
#[derive(Debug, Clone)]
struct UncountedReplayStore {
    entries: HashSet<String>,
}

impl ReplayStore for UncountedReplayStore {
    fn has_seen(&self, challenge_id: &str) -> bool {
        self.entries.contains(challenge_id)
    }
    // Intentionally uses default `seen_len(&self) -> Option<usize> { None }`.
}

fn default_config(max_list_length: i64) -> ClientConfig {
    ClientConfig {
        supported_major: 1,
        known_critical_fields: vec!["policy-id".to_owned(), "audience".to_owned()],
        capabilities: vec!["clock".to_owned(), "storage".to_owned()],
        limits: ResourceLimits::new(1024 * 1024, max_list_length),
    }
}

fn sample_policy_json() -> &'static str {
    r#"{
        "policy_id": "market-trade-v1",
        "domain_id": "marketplace.trade",
        "audience_id": "verifier-1",
        "allowed_suites": ["suite-a", "suite-b"],
        "threshold": 90,
        "minimum_count": 2,
        "max_snapshot_age": 100,
        "protocol_major": 1
    }"#
}

fn base_pipeline_input(challenge_id: &str, now: i64) -> PipelineInput {
    PipelineInput {
        version: VersionClaim {
            major: 1,
            minor: 0,
            critical_fields: vec!["policy-id".to_owned()],
        },
        presented_binding: PresentedBindingInput {
            policy_id: "market-trade-v1".to_owned(),
            domain_id: "marketplace.trade".to_owned(),
            suite_id: "suite-a".to_owned(),
            audience_id: "verifier-1".to_owned(),
        },
        presentation: FreshnessPresentation {
            issued_at: 1000,
            expires_at: 2000,
            snapshot_time: 1450,
            challenge_id: challenge_id.to_owned(),
        },
        now,
        lifecycle_traces: vec![
            PipelineLifecycleTrace {
                machine: LifecycleMachine::Authorization,
                events: vec!["issued".to_owned(), "consumed".to_owned()],
            },
            PipelineLifecycleTrace {
                machine: LifecycleMachine::Contribution,
                events: vec!["validated".to_owned(), "included".to_owned()],
            },
        ],
        ratings: vec![90, 95],
    }
}

#[test]
fn mod06_three_concrete_adapters_produce_identical_freshness_verdicts() {
    let handle = init(default_config(100)).unwrap();
    let policy = load_policy(&handle, sample_policy_json()).unwrap();

    let seed = ["c-zeta", "c-alpha", "c-mid", "c-alpha"];
    let baseline = SliceReplayStore(&["c-zeta", "c-alpha", "c-mid"]);
    let hash_store = HashSetReplayStore::from_challenges(&seed);
    let sorted_store = SortedVecReplayStore::from_challenges(&seed);
    let ring_store = BoundedRingReplayStore::from_challenges(8, &seed);

    assert_eq!(hash_store.seen_len(), Some(3));
    assert_eq!(sorted_store.seen_len(), Some(3));
    assert_eq!(ring_store.seen_len(), Some(3));

    let scenarios: &[(
        &str,
        FreshnessPresentation,
        i64,
        VerifierStatus,
        Option<SdkErrorCode>,
    )] = &[
        (
            "fresh-challenge",
            FreshnessPresentation {
                issued_at: 1000,
                expires_at: 2000,
                snapshot_time: 1450,
                challenge_id: "c-brand-new".to_owned(),
            },
            1500,
            VerifierStatus::Continue,
            None,
        ),
        (
            "replayed-challenge-first",
            FreshnessPresentation {
                issued_at: 1000,
                expires_at: 2000,
                snapshot_time: 1450,
                challenge_id: "c-alpha".to_owned(),
            },
            1500,
            VerifierStatus::Invalid,
            Some(SdkErrorCode::ReplayedChallenge),
        ),
        (
            "replayed-challenge-last",
            FreshnessPresentation {
                issued_at: 1000,
                expires_at: 2000,
                snapshot_time: 1450,
                challenge_id: "c-zeta".to_owned(),
            },
            1500,
            VerifierStatus::Invalid,
            Some(SdkErrorCode::ReplayedChallenge),
        ),
        (
            "not-yet-valid-precedes-replay",
            FreshnessPresentation {
                issued_at: 1000,
                expires_at: 2000,
                snapshot_time: 1000,
                challenge_id: "c-alpha".to_owned(),
            },
            999,
            VerifierStatus::Invalid,
            Some(SdkErrorCode::NotYetValid),
        ),
        (
            "expired-at-half-open-boundary",
            FreshnessPresentation {
                issued_at: 1000,
                expires_at: 2000,
                snapshot_time: 1950,
                challenge_id: "c-brand-new".to_owned(),
            },
            2000,
            VerifierStatus::Stale,
            Some(SdkErrorCode::ExpiredPresentation),
        ),
        (
            "stale-snapshot-exceeds-max-age",
            FreshnessPresentation {
                issued_at: 1000,
                expires_at: 2000,
                snapshot_time: 1399,
                challenge_id: "c-brand-new".to_owned(),
            },
            1500,
            VerifierStatus::Stale,
            Some(SdkErrorCode::StaleSnapshot),
        ),
        (
            "empty-challenge-invalid-encoding",
            FreshnessPresentation {
                issued_at: 1000,
                expires_at: 2000,
                snapshot_time: 1450,
                challenge_id: String::new(),
            },
            1500,
            VerifierStatus::Invalid,
            Some(SdkErrorCode::InvalidEncoding),
        ),
    ];

    for (label, pres, now, want_status, want_reason) in scenarios {
        let r_base = check_freshness(&handle, &policy, pres, *now, &baseline).unwrap();
        let r_hash = check_freshness(&handle, &policy, pres, *now, &hash_store).unwrap();
        let r_sorted = check_freshness(&handle, &policy, pres, *now, &sorted_store).unwrap();
        let r_ring = check_freshness(&handle, &policy, pres, *now, &ring_store).unwrap();

        assert_eq!(r_base.status, *want_status, "scenario {label}");
        assert_eq!(r_base.reason, *want_reason, "scenario {label}");
        assert!(!r_base.authorizes_claim(), "scenario {label}");

        assert_eq!(r_hash, r_base, "HashSetReplayStore diverged on {label}");
        assert_eq!(r_sorted, r_base, "SortedVecReplayStore diverged on {label}");
        assert_eq!(r_ring, r_base, "BoundedRingReplayStore diverged on {label}");

        // Also verify dynamic trait-object substitution (`&dyn ReplayStore`).
        let dyn_stores: [&dyn ReplayStore; 3] = [&hash_store, &sorted_store, &ring_store];
        for (idx, store) in dyn_stores.iter().enumerate() {
            let r_dyn = check_freshness(&handle, &policy, pres, *now, *store).unwrap();
            assert_eq!(r_dyn, r_base, "dyn ReplayStore[{idx}] diverged on {label}");
        }
    }

    // Port calls must never mutate any concrete adapter.
    assert_eq!(hash_store.seen_len(), Some(3));
    assert_eq!(sorted_store.seen_len(), Some(3));
    assert_eq!(ring_store.seen_len(), Some(3));
}

#[test]
fn mod06_three_concrete_adapters_produce_identical_pipeline_verdicts() {
    let handle = init(default_config(100)).unwrap();
    let policy = load_policy(&handle, sample_policy_json()).unwrap();

    let seed = ["c-old-1", "c-old-2", "c-old-3"];
    let hash_store = HashSetReplayStore::from_challenges(&seed);
    let sorted_store = SortedVecReplayStore::from_challenges(&seed);
    let ring_store = BoundedRingReplayStore::from_challenges(10, &seed);

    let cases: Vec<(&str, PipelineInput, VerifierStatus, Option<SdkErrorCode>)> = vec![
        (
            "all-pass-continue-never-valid",
            base_pipeline_input("c-fresh", 1500),
            VerifierStatus::Continue,
            None,
        ),
        (
            "replay-detected-before-lifecycle-and-arithmetic",
            {
                let mut inp = base_pipeline_input("c-old-2", 1500);
                inp.lifecycle_traces[0].events.push("consumed".to_owned());
                inp.ratings = vec![10, 20];
                inp
            },
            VerifierStatus::Invalid,
            Some(SdkErrorCode::ReplayedChallenge),
        ),
        (
            "version-mismatch-precedes-replay",
            {
                let mut inp = base_pipeline_input("c-old-1", 1500);
                inp.version.major = 2;
                inp
            },
            VerifierStatus::Unsupported,
            Some(SdkErrorCode::UnsupportedVersion),
        ),
        (
            "policy-binding-precedes-replay",
            {
                let mut inp = base_pipeline_input("c-old-1", 1500);
                inp.presented_binding.suite_id = "suite-unknown".to_owned();
                inp
            },
            VerifierStatus::Unsupported,
            Some(SdkErrorCode::UnsupportedSuite),
        ),
        (
            "fresh-challenge-reaches-lifecycle-failure",
            {
                let mut inp = base_pipeline_input("c-fresh", 1500);
                inp.lifecycle_traces[0].events.push("consumed".to_owned());
                inp
            },
            VerifierStatus::Invalid,
            Some(SdkErrorCode::DuplicateAuthorization),
        ),
        (
            "fresh-challenge-reaches-arithmetic-failure",
            {
                let mut inp = base_pipeline_input("c-fresh", 1500);
                inp.ratings = vec![80, 85];
                inp
            },
            VerifierStatus::Invalid,
            Some(SdkErrorCode::PolicyMismatch),
        ),
    ];

    let dyn_stores: [&dyn ReplayStore; 3] = [&hash_store, &sorted_store, &ring_store];
    for (label, input, want_status, want_reason) in &cases {
        let r_hash = evaluate_pipeline(&handle, &policy, input, &hash_store).unwrap();
        let r_sorted = evaluate_pipeline(&handle, &policy, input, &sorted_store).unwrap();
        let r_ring = evaluate_pipeline(&handle, &policy, input, &ring_store).unwrap();

        assert_eq!(r_hash.status, *want_status, "case {label}");
        assert_ne!(
            r_hash.status,
            VerifierStatus::Valid,
            "pipeline must never emit VALID ({label})"
        );
        assert_eq!(r_hash.reason, *want_reason, "case {label}");
        assert!(r_hash.mock, "case {label}");
        assert!(!r_hash.authorizes_claim(), "case {label}");

        assert_eq!(
            r_sorted, r_hash,
            "SortedVecReplayStore diverged on pipeline case {label}"
        );
        assert_eq!(
            r_ring, r_hash,
            "BoundedRingReplayStore diverged on pipeline case {label}"
        );

        let expected: VerificationResult = r_hash;
        for (idx, store) in dyn_stores.iter().enumerate() {
            let r_dyn = handle.evaluate_pipeline(&policy, input, *store).unwrap();
            assert_eq!(
                r_dyn, expected,
                "dyn ReplayStore[{idx}] diverged on pipeline case {label}"
            );
        }
    }
}

#[test]
fn mod06_seen_len_limit_enforced_identically_across_all_three_adapters() {
    let tight = init(default_config(2)).unwrap();
    let policy = load_policy(&tight, sample_policy_json()).unwrap();

    let pres = FreshnessPresentation {
        issued_at: 1000,
        expires_at: 2000,
        snapshot_time: 1450,
        challenge_id: "c-new".to_owned(),
    };
    // No lifecycle traces: their events share the max_list_length of 2 across all traces.
    let pipe_in = PipelineInput {
        lifecycle_traces: Vec::new(),
        ..base_pipeline_input("c-new", 1500)
    };

    // At exact boundary `seen_len == max_list_length (2)`: all three adapters pass.
    let two = ["c-1", "c-2"];
    let h_ok = HashSetReplayStore::from_challenges(&two);
    let s_ok = SortedVecReplayStore::from_challenges(&two);
    let r_ok = BoundedRingReplayStore::from_challenges(2, &two);
    for store in [&h_ok as &dyn ReplayStore, &s_ok, &r_ok] {
        assert_eq!(store.seen_len(), Some(2));
        let fr = check_freshness(&tight, &policy, &pres, 1500, store).unwrap();
        assert_eq!(fr.status, VerifierStatus::Continue);
        let pr = evaluate_pipeline(&tight, &policy, &pipe_in, store).unwrap();
        assert_eq!(pr.status, VerifierStatus::Continue);
    }

    // Above boundary `seen_len == 3 > max_list_length (2)`: all three fail closed with InvalidInput.
    let three = ["c-1", "c-2", "c-3"];
    let h_over = HashSetReplayStore::from_challenges(&three);
    let s_over = SortedVecReplayStore::from_challenges(&three);
    let r_over = BoundedRingReplayStore::from_challenges(4, &three);
    for store in [&h_over as &dyn ReplayStore, &s_over, &r_over] {
        assert_eq!(store.seen_len(), Some(3));
        let fr_err = check_freshness(&tight, &policy, &pres, 1500, store).unwrap_err();
        assert_eq!(fr_err.code(), SdkErrorCode::InvalidInput);
        let pr_err = evaluate_pipeline(&tight, &policy, &pipe_in, store).unwrap_err();
        assert_eq!(pr_err.code(), SdkErrorCode::InvalidInput);
    }

    // An external/remote-style adapter returning `seen_len() == None` still detects replays
    // without triggering the in-memory list-length guard.
    let uncounted = UncountedReplayStore {
        entries: three.iter().map(|s| (*s).to_owned()).collect(),
    };
    assert_eq!(uncounted.seen_len(), None);
    let ok_fresh = check_freshness(&tight, &policy, &pres, 1500, &uncounted).unwrap();
    assert_eq!(ok_fresh.status, VerifierStatus::Continue);
    let mut replay_pres = pres;
    replay_pres.challenge_id = "c-2".to_owned();
    let replay_hit = check_freshness(&tight, &policy, &replay_pres, 1500, &uncounted).unwrap();
    assert_eq!(replay_hit.status, VerifierStatus::Invalid);
    assert_eq!(replay_hit.reason, Some(SdkErrorCode::ReplayedChallenge));
}

#[test]
fn mod06_bounded_ring_replay_store_enforces_fifo_capacity_eviction() {
    let handle = init(default_config(2)).unwrap();
    let policy = load_policy(&handle, sample_policy_json()).unwrap();
    let pipeline_input = |challenge| PipelineInput {
        lifecycle_traces: Vec::new(),
        ..base_pipeline_input(challenge, 1500)
    };

    let mut ring = BoundedRingReplayStore::with_capacity(2);
    assert_eq!(ring.seen_len(), Some(0));

    // Record c-1 and c-2 -> ring at capacity 2; both detected as replays.
    assert_eq!(ring.record("c-1"), None);
    assert_eq!(ring.record("c-2"), None);
    // Re-inserting an already-present challenge does not evict anything.
    assert_eq!(ring.record("c-2"), None);
    assert_eq!(ring.seen_len(), Some(2));

    for ch in ["c-1", "c-2"] {
        let p = pipeline_input(ch);
        let res = evaluate_pipeline(&handle, &policy, &p, &ring).unwrap();
        assert_eq!(res.status, VerifierStatus::Invalid);
        assert_eq!(res.reason, Some(SdkErrorCode::ReplayedChallenge));
    }

    // Recording c-3 evicts oldest entry (c-1); ring size stays bounded at 2 (within max_list_length).
    assert_eq!(ring.record("c-3"), Some("c-1".to_owned()));
    assert_eq!(ring.seen_len(), Some(2));
    assert!(!ring.has_seen("c-1"));
    assert!(ring.has_seen("c-2"));
    assert!(ring.has_seen("c-3"));

    // c-2 and c-3 remain blocked as replays in both check_freshness and evaluate_pipeline.
    for ch in ["c-2", "c-3"] {
        let pres = FreshnessPresentation {
            issued_at: 1000,
            expires_at: 2000,
            snapshot_time: 1450,
            challenge_id: ch.to_owned(),
        };
        let fr = check_freshness(&handle, &policy, &pres, 1500, &ring).unwrap();
        assert_eq!(fr.status, VerifierStatus::Invalid);
        assert_eq!(fr.reason, Some(SdkErrorCode::ReplayedChallenge));

        let pr = evaluate_pipeline(&handle, &policy, &pipeline_input(ch), &ring).unwrap();
        assert_eq!(pr.status, VerifierStatus::Invalid);
        assert_eq!(pr.reason, Some(SdkErrorCode::ReplayedChallenge));
    }

    // Evicted c-1 is no longer in the bounded ring window -> passes freshness & pipeline as CONTINUE.
    let evicted_pres = FreshnessPresentation {
        issued_at: 1000,
        expires_at: 2000,
        snapshot_time: 1450,
        challenge_id: "c-1".to_owned(),
    };
    let fr_evicted = check_freshness(&handle, &policy, &evicted_pres, 1500, &ring).unwrap();
    assert_eq!(fr_evicted.status, VerifierStatus::Continue);
    assert_eq!(fr_evicted.reason, None);

    let pr_evicted = evaluate_pipeline(&handle, &policy, &pipeline_input("c-1"), &ring).unwrap();
    assert_eq!(pr_evicted.status, VerifierStatus::Continue);
    assert_eq!(pr_evicted.reason, None);

    // Zero-capacity ring never retains challenges and never exceeds seen_len == 0.
    let mut zero_ring = BoundedRingReplayStore::with_capacity(0);
    assert_eq!(zero_ring.record("c-x"), Some("c-x".to_owned()));
    assert_eq!(zero_ring.seen_len(), Some(0));
    assert!(!zero_ring.has_seen("c-x"));
}

/// Adapter 5: a store whose backend can be unreachable.
struct FallibleReplayStore {
    backend: Option<HashSet<String>>,
}

impl ReplayStore for FallibleReplayStore {
    fn has_seen(&self, challenge_id: &str) -> bool {
        matches!(self.lookup(challenge_id), ReplayLookup::Seen)
    }

    fn lookup(&self, challenge_id: &str) -> ReplayLookup {
        match &self.backend {
            Some(entries) if entries.contains(challenge_id) => ReplayLookup::Seen,
            Some(_) => ReplayLookup::Unseen,
            None => ReplayLookup::Unavailable,
        }
    }
}

#[test]
fn mod06_fallible_adapter_outage_yields_no_verdict() {
    let handle = init(default_config(100)).unwrap();
    let policy = load_policy(&handle, sample_policy_json()).unwrap();
    let input = base_pipeline_input("c-new", 1500);

    let up = FallibleReplayStore {
        backend: Some(HashSet::new()),
    };
    let res = evaluate_pipeline(&handle, &policy, &input, &up).unwrap();
    assert_eq!(res.status, VerifierStatus::Continue);

    let down = FallibleReplayStore { backend: None };
    let err = evaluate_pipeline(&handle, &policy, &input, &down).unwrap_err();
    assert_eq!(err.code(), SdkErrorCode::CapabilityUnavailable);
    let err = check_freshness(&handle, &policy, &input.presentation, 1500, &down).unwrap_err();
    assert_eq!(err.code(), SdkErrorCode::CapabilityUnavailable);
}
