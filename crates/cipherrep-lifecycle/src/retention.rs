//! Noncryptographic CR-COM-001 message expiry and evidence retention state machine
//! (fixture profile `CR-COM-retention`, PROVISIONAL).
//!
//! Domain layer (PROVISIONAL; owner approval pending). Noncryptographic: pure state
//! transitions and checked integer tick comparisons only. No I/O, no clock, no storage,
//! no global state. Local expiry/purge eligibility never promises remote deletion or
//! forensic erasure (CR-COM-001).
//!
//! Provisional CR-COM-001 rules modelled here:
//! - Record classes are strictly separated: [`RecordClass::ConversationalMessage`] vs
//!   [`RecordClass::ReputationEvidence`] (signed ratings, aggregate snapshots, dispute
//!   and recovery evidence).
//! - Expiring a conversation can NEVER silently delete or invalidate required reputation
//!   evidence: attaching any expiry policy (`AfterSend` / `AfterRead`) to
//!   [`RecordClass::ReputationEvidence`], or requesting a conversational-expiry `Purge`
//!   on [`RecordClass::ReputationEvidence`], fails closed with `INVALID / POLICY_MISMATCH`
//!   (PROVISIONAL).
//! - For [`RecordClass::ConversationalMessage`]:
//!   - [`ExpiryPolicy::NoExpiry`] stays [`RetentionState::Retained`].
//!   - [`ExpiryPolicy::AfterSend`] expires at half-open boundary `now >= sent_at + ttl`.
//!   - [`ExpiryPolicy::AfterRead`] stays [`RetentionState::Retained`] while unread
//!     (`read_at` is `None`), and expires when `read_at = Some(r)` and `now >= r + ttl`.
//!   - Requesting [`RetentionAction::Purge`] succeeds (`purged`) ONLY when the message
//!     has reached [`RetentionState::ExpiredPurgeEligible`]; purging a still-retained
//!     conversational message fails closed with `INVALID / INVALID_TRANSITION`.
//! - Negative ticks, negative TTLs, `now < sent_at`, `read_at < sent_at`, `read_at > now`,
//!   or overflowing deadline arithmetic fail closed with `INVALID / INVALID_ENCODING`.
//! - Never returns `Status::Valid`: accepted evaluations return `Status::Continue` with
//!   the resulting [`RetentionState`].

use cipherrep_types::{Outcome, Reason, Status};

use crate::{Edge, Machine, transition};

/// Record class separating private conversational messages from required reputation evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordClass {
    /// Private conversational message eligible for participant-configured local expiry.
    ConversationalMessage,
    /// Signed ratings, aggregate snapshots, dispute records, or recovery material.
    /// Must never be expired or purged by conversational expiry policies (CR-COM-001).
    ReputationEvidence,
}

impl RecordClass {
    /// Canonical wire label for this record class.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConversationalMessage => "conversational_message",
            Self::ReputationEvidence => "reputation_evidence",
        }
    }

    /// Parse a record class wire label. Unknown labels return `None`.
    #[must_use]
    pub fn parse_label(label: &str) -> Option<Self> {
        match label {
            "conversational_message" => Some(Self::ConversationalMessage),
            "reputation_evidence" => Some(Self::ReputationEvidence),
            _ => None,
        }
    }
}

/// Participant-configured message expiry policy (CR-COM-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExpiryPolicy {
    /// Record does not expire automatically.
    NoExpiry,
    /// Record expires at half-open boundary `now >= sent_at + ttl`.
    AfterSend {
        /// Non-negative time-to-live in abstract ticks (time unit undecided, D4).
        ttl: i64,
    },
    /// Record expires at half-open boundary `now >= read_at + ttl` once read.
    AfterRead {
        /// Non-negative time-to-live in abstract ticks after `read_at`.
        ttl: i64,
    },
}

/// Action requested against a record at evaluation tick `now`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetentionAction {
    /// Inspect the record's retention state without executing a purge.
    Evaluate,
    /// Request local removal of an expired conversational message and its eligible keys.
    Purge,
}

impl RetentionAction {
    /// Canonical wire label for this requested action.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Evaluate => "evaluate",
            Self::Purge => "purge",
        }
    }

    /// Parse an action wire label. Unknown labels return `None`.
    #[must_use]
    pub fn parse_label(label: &str) -> Option<Self> {
        match label {
            "evaluate" => Some(Self::Evaluate),
            "purge" => Some(Self::Purge),
            _ => None,
        }
    }
}

/// States of the CR-COM-001 messaging retention state machine (PROVISIONAL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetentionState {
    /// Local record is actively retained.
    Retained,
    /// Conversational message has reached or passed expiry and is eligible for local purge.
    ExpiredPurgeEligible,
    /// Expired conversational message has been locally purged. Terminal.
    Purged,
}

impl RetentionState {
    /// Canonical wire label for this retention state.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Retained => "retained",
            Self::ExpiredPurgeEligible => "expired_purge_eligible",
            Self::Purged => "purged",
        }
    }
}

/// Events of the CR-COM-001 messaging retention state machine (PROVISIONAL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetentionEvent {
    /// Expiry boundary reached for a conversational message.
    Expire,
    /// Local purge executed on an expired, purge-eligible conversational message.
    Purge,
}

/// CR-COM-001 messaging retention machine: `retained -expire-> expired_purge_eligible -purge-> purged`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MessagingRetention;

impl Machine for MessagingRetention {
    type State = RetentionState;
    type Event = RetentionEvent;

    const INITIAL: RetentionState = RetentionState::Retained;
    const EDGES: &'static [Edge<RetentionState, RetentionEvent>] = &[
        Edge {
            from: RetentionState::Retained,
            event: RetentionEvent::Expire,
            to: RetentionState::ExpiredPurgeEligible,
        },
        Edge {
            from: RetentionState::ExpiredPurgeEligible,
            event: RetentionEvent::Purge,
            to: RetentionState::Purged,
        },
    ];
    const DUPLICATE: Option<(RetentionState, RetentionEvent)> = None;
    const STATES: &'static [RetentionState] = &[
        RetentionState::Retained,
        RetentionState::ExpiredPurgeEligible,
        RetentionState::Purged,
    ];
    const EVENTS: &'static [RetentionEvent] = &[RetentionEvent::Expire, RetentionEvent::Purge];

    fn state_label(state: RetentionState) -> &'static str {
        state.as_str()
    }

    fn event_label(event: RetentionEvent) -> &'static str {
        match event {
            RetentionEvent::Expire => "expire",
            RetentionEvent::Purge => "purge",
        }
    }
}

/// Output of [`evaluate_retention`]: a non-authorizing outcome plus resulting state on `CONTINUE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RetentionOutcome {
    /// Gate outcome (`Status::Continue` with `reason: None` on acceptance, or `Status::Invalid`).
    pub outcome: Outcome,
    /// Resulting retention state, present iff `outcome.status == Status::Continue`.
    pub state: Option<RetentionState>,
}

impl RetentionOutcome {
    const fn accepted(state: RetentionState) -> Self {
        Self {
            outcome: Outcome::new(Status::Continue, None),
            state: Some(state),
        }
    }

    const fn rejected(reason: Reason) -> Self {
        Self {
            outcome: Outcome::invalid(reason),
            state: None,
        }
    }
}

/// Pure deterministic CR-COM-001 message expiry and evidence retention evaluator (PROVISIONAL).
///
/// Total function: never panics, never wraps on arithmetic overflow, and never emits
/// `Status::Valid`.
#[must_use]
pub fn evaluate_retention(
    record_class: RecordClass,
    policy: ExpiryPolicy,
    sent_at: i64,
    read_at: Option<i64>,
    now: i64,
    requested_action: RetentionAction,
) -> RetentionOutcome {
    // 1. Validate temporal and numeric preconditions (encoding checks run first).
    if sent_at < 0 || now < 0 || now < sent_at {
        return RetentionOutcome::rejected(Reason::InvalidEncoding);
    }
    if let Some(r) = read_at
        && (r < 0 || r < sent_at || r > now)
    {
        return RetentionOutcome::rejected(Reason::InvalidEncoding);
    }

    let deadline = match policy {
        ExpiryPolicy::NoExpiry => None,
        ExpiryPolicy::AfterSend { ttl } => {
            if ttl < 0 {
                return RetentionOutcome::rejected(Reason::InvalidEncoding);
            }
            let Some(d) = sent_at.checked_add(ttl) else {
                return RetentionOutcome::rejected(Reason::InvalidEncoding);
            };
            Some(d)
        }
        ExpiryPolicy::AfterRead { ttl } => {
            if ttl < 0 {
                return RetentionOutcome::rejected(Reason::InvalidEncoding);
            }
            match read_at {
                Some(r) => {
                    let Some(d) = r.checked_add(ttl) else {
                        return RetentionOutcome::rejected(Reason::InvalidEncoding);
                    };
                    Some(d)
                }
                None => None,
            }
        }
    };

    // 2. Enforce CR-COM-001 evidence separation: conversational expiry/purge can NEVER
    // apply to reputation evidence (PROVISIONAL: maps to INVALID / POLICY_MISMATCH).
    if record_class == RecordClass::ReputationEvidence {
        if !matches!(policy, ExpiryPolicy::NoExpiry) || requested_action == RetentionAction::Purge {
            return RetentionOutcome::rejected(Reason::PolicyMismatch);
        }
        return RetentionOutcome::accepted(RetentionState::Retained);
    }

    // 3. Evaluate conversational message state via MessagingRetention transition table.
    let expired = deadline.is_some_and(|d| now >= d);
    let state = if expired {
        match transition::<MessagingRetention>(MessagingRetention::INITIAL, RetentionEvent::Expire)
        {
            Ok(s) => s,
            Err(e) => return RetentionOutcome::rejected(e.reason()),
        }
    } else {
        MessagingRetention::INITIAL
    };

    match requested_action {
        RetentionAction::Evaluate => RetentionOutcome::accepted(state),
        RetentionAction::Purge => {
            match transition::<MessagingRetention>(state, RetentionEvent::Purge) {
                Ok(next) => RetentionOutcome::accepted(next),
                Err(e) => RetentionOutcome::rejected(e.reason()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversational_no_expiry_stays_retained_and_refuses_purge() {
        let eval = evaluate_retention(
            RecordClass::ConversationalMessage,
            ExpiryPolicy::NoExpiry,
            1000,
            None,
            999_999,
            RetentionAction::Evaluate,
        );
        assert_eq!(eval, RetentionOutcome::accepted(RetentionState::Retained));

        let purge = evaluate_retention(
            RecordClass::ConversationalMessage,
            ExpiryPolicy::NoExpiry,
            1000,
            Some(1100),
            5000,
            RetentionAction::Purge,
        );
        assert_eq!(purge, RetentionOutcome::rejected(Reason::InvalidTransition));
    }

    #[test]
    fn conversational_after_send_half_open_boundaries() {
        let before = evaluate_retention(
            RecordClass::ConversationalMessage,
            ExpiryPolicy::AfterSend { ttl: 60 },
            1000,
            None,
            1059,
            RetentionAction::Evaluate,
        );
        assert_eq!(before, RetentionOutcome::accepted(RetentionState::Retained));

        let at = evaluate_retention(
            RecordClass::ConversationalMessage,
            ExpiryPolicy::AfterSend { ttl: 60 },
            1000,
            None,
            1060,
            RetentionAction::Evaluate,
        );
        assert_eq!(
            at,
            RetentionOutcome::accepted(RetentionState::ExpiredPurgeEligible)
        );

        let purge_before = evaluate_retention(
            RecordClass::ConversationalMessage,
            ExpiryPolicy::AfterSend { ttl: 60 },
            1000,
            None,
            1059,
            RetentionAction::Purge,
        );
        assert_eq!(
            purge_before,
            RetentionOutcome::rejected(Reason::InvalidTransition)
        );

        let purge_at = evaluate_retention(
            RecordClass::ConversationalMessage,
            ExpiryPolicy::AfterSend { ttl: 60 },
            1000,
            None,
            1060,
            RetentionAction::Purge,
        );
        assert_eq!(purge_at, RetentionOutcome::accepted(RetentionState::Purged));
    }

    #[test]
    fn conversational_after_read_unread_vs_read_boundaries() {
        let unread = evaluate_retention(
            RecordClass::ConversationalMessage,
            ExpiryPolicy::AfterRead { ttl: 30 },
            1000,
            None,
            50_000,
            RetentionAction::Evaluate,
        );
        assert_eq!(unread, RetentionOutcome::accepted(RetentionState::Retained));

        let unread_purge = evaluate_retention(
            RecordClass::ConversationalMessage,
            ExpiryPolicy::AfterRead { ttl: 30 },
            1000,
            None,
            50_000,
            RetentionAction::Purge,
        );
        assert_eq!(
            unread_purge,
            RetentionOutcome::rejected(Reason::InvalidTransition)
        );

        let before = evaluate_retention(
            RecordClass::ConversationalMessage,
            ExpiryPolicy::AfterRead { ttl: 30 },
            1000,
            Some(2000),
            2029,
            RetentionAction::Evaluate,
        );
        assert_eq!(before, RetentionOutcome::accepted(RetentionState::Retained));

        let at = evaluate_retention(
            RecordClass::ConversationalMessage,
            ExpiryPolicy::AfterRead { ttl: 30 },
            1000,
            Some(2000),
            2030,
            RetentionAction::Purge,
        );
        assert_eq!(at, RetentionOutcome::accepted(RetentionState::Purged));
    }

    #[test]
    fn reputation_evidence_rejects_expiry_policies_and_purge() {
        let ok = evaluate_retention(
            RecordClass::ReputationEvidence,
            ExpiryPolicy::NoExpiry,
            1000,
            None,
            5000,
            RetentionAction::Evaluate,
        );
        assert_eq!(ok, RetentionOutcome::accepted(RetentionState::Retained));

        for policy in [
            ExpiryPolicy::AfterSend { ttl: 60 },
            ExpiryPolicy::AfterRead { ttl: 30 },
        ] {
            for action in [RetentionAction::Evaluate, RetentionAction::Purge] {
                let res = evaluate_retention(
                    RecordClass::ReputationEvidence,
                    policy,
                    1000,
                    Some(1010),
                    5000,
                    action,
                );
                assert_eq!(res, RetentionOutcome::rejected(Reason::PolicyMismatch));
            }
        }

        let purge_no_expiry = evaluate_retention(
            RecordClass::ReputationEvidence,
            ExpiryPolicy::NoExpiry,
            1000,
            None,
            5000,
            RetentionAction::Purge,
        );
        assert_eq!(
            purge_no_expiry,
            RetentionOutcome::rejected(Reason::PolicyMismatch)
        );
    }

    #[test]
    fn malformed_timestamps_negative_ttl_and_overflow_fail_closed() {
        assert_eq!(
            evaluate_retention(
                RecordClass::ConversationalMessage,
                ExpiryPolicy::AfterSend { ttl: 10 },
                -1,
                None,
                10,
                RetentionAction::Evaluate,
            ),
            RetentionOutcome::rejected(Reason::InvalidEncoding)
        );
        assert_eq!(
            evaluate_retention(
                RecordClass::ConversationalMessage,
                ExpiryPolicy::AfterSend { ttl: 10 },
                1000,
                None,
                999,
                RetentionAction::Evaluate,
            ),
            RetentionOutcome::rejected(Reason::InvalidEncoding)
        );
        assert_eq!(
            evaluate_retention(
                RecordClass::ConversationalMessage,
                ExpiryPolicy::AfterRead { ttl: 10 },
                1000,
                Some(999),
                1500,
                RetentionAction::Evaluate,
            ),
            RetentionOutcome::rejected(Reason::InvalidEncoding)
        );
        assert_eq!(
            evaluate_retention(
                RecordClass::ConversationalMessage,
                ExpiryPolicy::AfterRead { ttl: 10 },
                1000,
                Some(1501),
                1500,
                RetentionAction::Evaluate,
            ),
            RetentionOutcome::rejected(Reason::InvalidEncoding)
        );
        assert_eq!(
            evaluate_retention(
                RecordClass::ConversationalMessage,
                ExpiryPolicy::AfterSend { ttl: -1 },
                1000,
                None,
                1500,
                RetentionAction::Evaluate,
            ),
            RetentionOutcome::rejected(Reason::InvalidEncoding)
        );
        assert_eq!(
            evaluate_retention(
                RecordClass::ConversationalMessage,
                ExpiryPolicy::AfterSend { ttl: 1 },
                i64::MAX,
                None,
                i64::MAX,
                RetentionAction::Evaluate,
            ),
            RetentionOutcome::rejected(Reason::InvalidEncoding)
        );
        assert_eq!(
            evaluate_retention(
                RecordClass::ConversationalMessage,
                ExpiryPolicy::AfterRead { ttl: 1 },
                10,
                Some(i64::MAX),
                i64::MAX,
                RetentionAction::Evaluate,
            ),
            RetentionOutcome::rejected(Reason::InvalidEncoding)
        );
    }

    #[test]
    fn machine_trait_table_properties() {
        assert!(MessagingRetention::is_terminal(RetentionState::Purged));
        assert!(!MessagingRetention::is_terminal(RetentionState::Retained));
        assert!(!MessagingRetention::is_terminal(
            RetentionState::ExpiredPurgeEligible
        ));
        assert_eq!(
            transition::<MessagingRetention>(RetentionState::Purged, RetentionEvent::Purge),
            Err(crate::TransitionError::InvalidTransition)
        );
    }
}
