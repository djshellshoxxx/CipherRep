//! Property-style invariants for the verifier domain (noncryptographic).
//!
//! Inputs come from a fixed-seed SplitMix64 generator. It is a NONCRYPTOGRAPHIC
//! test-input generator, used only for reproducible cases; it has no security role.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use cipherrep_types::{Reason, Status};
use cipherrep_verifier::{
    ChallengeStore, Identifier, Instant, LocalVersion, MessageVersion, Presentation,
    check_freshness, check_version_gate,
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

    /// Non-negative i64 in `0..=max` (test inputs only; modulo bias is irrelevant).
    fn tick(&mut self, max: i64) -> i64 {
        let span = u64::try_from(max).unwrap().saturating_add(1);
        i64::try_from(self.next_u64() % span).unwrap()
    }
}

struct NoSeen;

impl ChallengeStore for NoSeen {
    fn has_seen(&self, _: Identifier<'_>) -> bool {
        false
    }
}

fn t(v: i64) -> Instant {
    Instant::new(v).unwrap()
}

#[test]
fn freshness_window_is_half_open() {
    let mut rng = TestRng(0x5EED_0001);
    let c = Identifier::new("c-new").unwrap();
    for _ in 0..CASES {
        // Keep expires_at < i64::MAX so `expires_at - 1` style probes stay in range.
        let issued = rng.tick(i64::MAX - 3);
        let expires = issued + 1 + rng.tick(i64::MAX - 3 - issued - 1);
        let p = Presentation::new(t(issued), t(expires), t(issued), c).unwrap();
        // Any now in [issued, expires) with a fresh snapshot is CONTINUE.
        let now = issued + rng.tick(expires - issued - 1);
        let o = check_freshness(t(now), &p, u64::MAX, &NoSeen);
        assert_eq!(
            o.status,
            Status::Continue,
            "now={now} in [{issued},{expires})"
        );
        // now == expires_at is outside the window.
        let o = check_freshness(t(expires), &p, u64::MAX, &NoSeen);
        assert_eq!(
            o.reason,
            Some(Reason::ExpiredPresentation),
            "expires={expires}"
        );
        // now < issued_at is not yet valid.
        if issued > 0 {
            let o = check_freshness(t(issued - 1), &p, u64::MAX, &NoSeen);
            assert_eq!(o.reason, Some(Reason::NotYetValid), "issued={issued}");
        }
    }
}

#[test]
fn snapshot_age_boundary_is_exact() {
    let mut rng = TestRng(0x5EED_0002);
    let c = Identifier::new("c-new").unwrap();
    for _ in 0..CASES {
        let now = rng.tick(i64::MAX - 1_000_000) + 1_000_000;
        let max_age = u64::try_from(rng.tick(999_999)).unwrap();
        let age = i64::try_from(max_age).unwrap() + 1 - rng.tick(1);
        // age is max_age (inclusive) or max_age + 1 (stale); snapshot_time = now - age.
        let snap = now - age;
        let p = Presentation::new(t(0), t(i64::MAX), t(snap), c).unwrap();
        let o = check_freshness(t(now), &p, max_age, &NoSeen);
        if age as u64 <= max_age {
            assert_eq!(o.status, Status::Continue, "age={age} max={max_age}");
        } else {
            assert_eq!(
                o.reason,
                Some(Reason::StaleSnapshot),
                "age={age} max={max_age}"
            );
        }
    }
}

#[test]
fn freshness_is_total_on_i64_edges() {
    let edges = [0_i64, 1, 2, i64::MAX - 1, i64::MAX];
    let c = Identifier::new("c").unwrap();
    for &issued in &edges {
        for &expires in &edges {
            let Some(p) = Presentation::new(t(issued), t(expires), t(0), c) else {
                continue;
            };
            for &now in &edges {
                for &snap in &edges {
                    let p2 = Presentation::new(t(issued), t(expires), t(snap), c).unwrap();
                    for max in [0_u64, u64::MAX] {
                        let _ = check_freshness(t(now), &p2, max, &NoSeen);
                    }
                }
            }
            let _ = p;
        }
    }
}

#[test]
fn version_gate_never_downgrades_or_continues_on_major_mismatch() {
    let mut rng = TestRng(0x5EED_0003);
    let known = [Identifier::new("policy-id").unwrap()];
    for _ in 0..CASES {
        let local_major = rng.next_u64();
        let msg_major = match rng.tick(2) {
            0 => local_major.wrapping_sub(1 + rng.next_u64() % 1000),
            1 => local_major.wrapping_add(1 + rng.next_u64() % 1000),
            _ => local_major,
        };
        let minor = rng.next_u64();
        let local = LocalVersion::new(local_major, &known);
        let msg = MessageVersion::new(msg_major, minor, &[]);
        let o = check_version_gate(&local, &msg);
        if msg_major == local_major {
            assert_eq!(o.status, Status::Continue);
        } else {
            // Neither a lower nor a higher major may pass, whatever the minor.
            assert_eq!(
                o.status,
                Status::Unsupported,
                "local={local_major} msg={msg_major}"
            );
            assert_eq!(o.reason, Some(Reason::UnsupportedVersion));
        }
    }
}

#[test]
fn version_gate_edges_are_total() {
    let known: [Identifier<'_>; 0] = [];
    for &major in &[0_u64, 1, u64::MAX] {
        for &minor in &[0_u64, 1, u64::MAX] {
            let local = LocalVersion::new(major, &known);
            let msg = MessageVersion::new(major, minor, &[]);
            assert_eq!(check_version_gate(&local, &msg).status, Status::Continue);
        }
    }
}
