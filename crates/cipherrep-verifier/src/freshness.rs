//! Freshness and replay (P02). Presentation valid on half-open `[issued_at, expires_at)`;
//! snapshot acceptable while `now - snapshot_time <= max_snapshot_age`.
//! Provisional order: not-yet-valid, presentation expiry, snapshot age, replay.

use crate::ident::{Identifier, Instant};
use cipherrep_types::{Outcome, Reason};

/// Read-only view of challenges this verifier has already accepted. Injected so the
/// domain holds no global state; recording a new challenge is the caller's job.
pub trait ChallengeStore {
    /// True if `challenge` was already accepted by this verifier.
    fn has_seen(&self, challenge: Identifier<'_>) -> bool;
}

/// Presentation timing and challenge. Constructed only with `issued_at < expires_at`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Presentation<'a> {
    issued_at: Instant,
    expires_at: Instant,
    snapshot_time: Instant,
    challenge_id: Identifier<'a>,
}

impl<'a> Presentation<'a> {
    /// Build a presentation; `None` unless `issued_at < expires_at`.
    #[must_use]
    pub fn new(
        issued_at: Instant,
        expires_at: Instant,
        snapshot_time: Instant,
        challenge_id: Identifier<'a>,
    ) -> Option<Self> {
        if issued_at < expires_at {
            Some(Self {
                issued_at,
                expires_at,
                snapshot_time,
                challenge_id,
            })
        } else {
            None
        }
    }
}

/// Freshness and replay gate. Returns `CONTINUE` when it does not reject.
#[must_use]
pub fn check_freshness<S: ChallengeStore + ?Sized>(
    now: Instant,
    presentation: &Presentation<'_>,
    max_snapshot_age: u64,
    store: &S,
) -> Outcome {
    let Ok(outcome) = try_check_freshness(now, presentation, max_snapshot_age, |challenge| {
        Ok::<_, core::convert::Infallible>(store.has_seen(challenge))
    });
    outcome
}

/// Check freshness using a fallible, read-only challenge lookup.
///
/// The lookup is called once, and only after the time checks pass. It returns
/// `Ok(true)` for a seen challenge and `Ok(false)` for an unseen challenge.
/// Recording an accepted challenge remains the caller's responsibility.
///
/// # Example
///
/// ```
/// use cipherrep_verifier::{Identifier, Instant, Presentation, try_check_freshness};
///
/// let tick = |n| Instant::new(n).unwrap();
/// let id = Identifier::new("synthetic-1").unwrap();
/// let input = Presentation::new(tick(1), tick(10), tick(3), id).unwrap();
/// let result = try_check_freshness(tick(4), &input, 2, |_| Err("unavailable"));
/// assert_eq!(result, Err("unavailable"));
/// ```
///
/// # Errors
/// Propagates a lookup error unchanged, without issuing a verifier outcome.
pub fn try_check_freshness<E>(
    now: Instant,
    presentation: &Presentation<'_>,
    max_snapshot_age: u64,
    lookup: impl FnOnce(Identifier<'_>) -> Result<bool, E>,
) -> Result<Outcome, E> {
    if presentation.issued_at > now || presentation.snapshot_time > now {
        return Ok(Outcome::rejected(Reason::NotYetValid));
    }
    // Half-open window: now == expires_at is already outside the presentation.
    if now >= presentation.expires_at {
        return Ok(Outcome::rejected(Reason::ExpiredPresentation));
    }
    // Both instants are non-negative and snapshot_time <= now, so this cannot
    // overflow; a failed subtraction is treated as stale (fail closed).
    let age = now
        .get()
        .checked_sub(presentation.snapshot_time.get())
        .and_then(|d| u64::try_from(d).ok());
    match age {
        Some(a) if a <= max_snapshot_age => {}
        _ => return Ok(Outcome::rejected(Reason::StaleSnapshot)),
    }
    if lookup(presentation.challenge_id)? {
        return Ok(Outcome::rejected(Reason::ReplayedChallenge));
    }
    Ok(Outcome::continue_())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use cipherrep_types::{Reason, Status};

    struct Seen<'a>(&'a [&'a str]);

    impl ChallengeStore for Seen<'_> {
        fn has_seen(&self, challenge: Identifier<'_>) -> bool {
            self.0.iter().any(|s| *s == challenge.as_str())
        }
    }

    fn t(v: i64) -> Instant {
        Instant::new(v).unwrap()
    }

    fn pres(issued: i64, expires: i64, snap: i64, challenge: &str) -> Presentation<'_> {
        Presentation::new(
            t(issued),
            t(expires),
            t(snap),
            Identifier::new(challenge).unwrap(),
        )
        .unwrap()
    }

    fn run(now: i64, p: &Presentation<'_>, max_age: u64) -> Outcome {
        check_freshness(t(now), p, max_age, &Seen(&["c-old"]))
    }

    #[test]
    fn within_bounds_continues() {
        let p = pres(1000, 2000, 1450, "c-new");
        assert_eq!(run(1500, &p, 100).status, Status::Continue);
    }

    #[test]
    fn issued_boundary_is_valid() {
        let p = pres(1000, 2000, 1000, "c-new");
        assert_eq!(run(1000, &p, 100).status, Status::Continue);
    }

    #[test]
    fn one_before_issued_is_not_yet_valid() {
        let p = pres(1000, 2000, 900, "c-new");
        let o = run(999, &p, 100);
        assert_eq!(o.status, Status::Invalid);
        assert_eq!(o.reason, Some(Reason::NotYetValid));
    }

    #[test]
    fn last_valid_instant_continues() {
        let p = pres(1000, 2000, 1950, "c-new");
        assert_eq!(run(1999, &p, 100).status, Status::Continue);
    }

    #[test]
    fn expiry_boundary_is_expired() {
        // Mutation target: `now == expires_at` must already be outside the window.
        let p = pres(1000, 2000, 1950, "c-new");
        let o = run(2000, &p, 100);
        assert_eq!(o.status, Status::Stale);
        assert_eq!(o.reason, Some(Reason::ExpiredPresentation));
    }

    #[test]
    fn expired_checked_before_stale_snapshot() {
        let p = pres(1000, 2000, 1, "c-new");
        assert_eq!(run(2500, &p, 100).reason, Some(Reason::ExpiredPresentation));
    }

    #[test]
    fn snapshot_age_boundary_is_inclusive() {
        // Mutation target: age == max_snapshot_age is still acceptable.
        let p = pres(1000, 2000, 1400, "c-new");
        assert_eq!(run(1500, &p, 100).status, Status::Continue);
    }

    #[test]
    fn snapshot_one_over_age_is_stale() {
        let p = pres(1000, 2000, 1399, "c-new");
        let o = run(1500, &p, 100);
        assert_eq!(o.status, Status::Stale);
        assert_eq!(o.reason, Some(Reason::StaleSnapshot));
    }

    #[test]
    fn snapshot_in_future_is_not_yet_valid() {
        let p = pres(1000, 2000, 1501, "c-new");
        assert_eq!(run(1500, &p, 100).reason, Some(Reason::NotYetValid));
    }

    #[test]
    fn stale_checked_before_replay() {
        let p = pres(1000, 2000, 1, "c-old");
        assert_eq!(run(1500, &p, 100).reason, Some(Reason::StaleSnapshot));
    }

    #[test]
    fn replayed_challenge_rejected() {
        let p = pres(1000, 2000, 1450, "c-old");
        let o = run(1500, &p, 100);
        assert_eq!(o.status, Status::Invalid);
        assert_eq!(o.reason, Some(Reason::ReplayedChallenge));
    }

    #[test]
    fn presentation_requires_nonempty_window() {
        assert!(
            Presentation::new(t(2000), t(1000), t(900), Identifier::new("c").unwrap()).is_none()
        );
        assert!(
            Presentation::new(t(1000), t(1000), t(900), Identifier::new("c").unwrap()).is_none()
        );
    }
}
