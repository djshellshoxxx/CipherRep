//! Authorization and contribution lifecycle state machines (fixture profile P05-lifecycle).
//!
//! Domain layer (PROVISIONAL; owner approval pending). Noncryptographic: state labels
//! and transition rules only. No I/O, no clock, no global state, no persistence.
//!
//! Each machine is a separate type implementing [`Machine`]. Its transition table is
//! data (`Machine::EDGES`). [`transition`] is total: it returns the next state or a
//! [`TransitionError`] with a deterministic reason. Terminal states have no outgoing
//! edge and do not revive. Repeated states are not edges (idempotency policy undecided).
//!
//! Sources: spec/lifecycle-contracts.md (authoritative edge list),
//! spec/protocol-state-machines.md (mirrors it), spec/verifier-outcomes.md.
//! Provisional decisions are marked PROVISIONAL at each item.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fmt;

use cipherrep_types::Reason;

pub mod retention;
pub use retention::{
    ExpiryPolicy, MessagingRetention, RecordClass, RetentionAction, RetentionEvent,
    RetentionOutcome, RetentionState, evaluate_retention,
};

/// One directed edge of a machine: `from --event--> to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edge<S, E> {
    /// Source state.
    pub from: S,
    /// Event that drives the edge.
    pub event: E,
    /// Target state.
    pub to: S,
}

/// A lifecycle state machine described as data.
pub trait Machine: 'static {
    /// Typed state.
    type State: Copy + Eq + fmt::Debug + 'static;
    /// Typed event.
    type Event: Copy + Eq + fmt::Debug + 'static;

    /// Initial state before any event.
    const INITIAL: Self::State;
    /// Complete transition table. Each `(from, event)` pair appears at most once.
    const EDGES: &'static [Edge<Self::State, Self::Event>];
    /// Pair that is rejected with `DUPLICATE_AUTHORIZATION` instead of `INVALID_TRANSITION`.
    /// PROVISIONAL: only the authorization machine sets it.
    const DUPLICATE: Option<(Self::State, Self::Event)>;
    /// Every state, in declaration order.
    const STATES: &'static [Self::State];
    /// Every event, in declaration order.
    const EVENTS: &'static [Self::Event];

    /// Canonical label of a state (wire spelling used in `final_state`).
    fn state_label(state: Self::State) -> &'static str;
    /// Canonical label of an event (wire spelling used in `events`).
    fn event_label(event: Self::Event) -> &'static str;

    /// Parse an event label. Unknown labels return `None`.
    fn parse_event(label: &str) -> Option<Self::Event> {
        Self::EVENTS
            .iter()
            .copied()
            .find(|e| Self::event_label(*e) == label)
    }

    /// True when no edge leaves `state`.
    fn is_terminal(state: Self::State) -> bool {
        !Self::EDGES.iter().any(|e| e.from == state)
    }
}

/// Reasons a transition is refused. Both map onto `cipherrep_types::Reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransitionError {
    /// The event is not an edge from the current state.
    InvalidTransition,
    /// The authorization was already consumed and a second consume was attempted.
    DuplicateAuthorization,
}

impl TransitionError {
    /// Reason code for this error.
    #[must_use]
    pub const fn reason(self) -> Reason {
        match self {
            Self::InvalidTransition => Reason::InvalidTransition,
            Self::DuplicateAuthorization => Reason::DuplicateAuthorization,
        }
    }
}

impl fmt::Display for TransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason().as_str())
    }
}

impl std::error::Error for TransitionError {}

/// An event label that the machine does not define.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownEvent {
    /// Position of the offending label in the input sequence.
    pub index: usize,
}

impl fmt::Display for UnknownEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown event at index {}", self.index)
    }
}

impl std::error::Error for UnknownEvent {}

/// Total transition function. Returns the next state or the refusal reason.
///
/// # Errors
///
/// [`TransitionError::DuplicateAuthorization`] for the machine's `DUPLICATE` pair,
/// otherwise [`TransitionError::InvalidTransition`].
pub fn transition<M: Machine>(
    state: M::State,
    event: M::Event,
) -> Result<M::State, TransitionError> {
    if let Some(edge) = M::EDGES
        .iter()
        .find(|e| e.from == state && e.event == event)
    {
        return Ok(edge.to);
    }
    if M::DUPLICATE == Some((state, event)) {
        return Err(TransitionError::DuplicateAuthorization);
    }
    Err(TransitionError::InvalidTransition)
}

/// Decode event labels in order. Fails at the first label the machine does not define.
///
/// # Errors
///
/// [`UnknownEvent`] with the index of the first unknown label.
pub fn parse_events<M: Machine>(tokens: &[&str]) -> Result<Vec<M::Event>, UnknownEvent> {
    tokens
        .iter()
        .enumerate()
        .map(|(index, t)| M::parse_event(t).ok_or(UnknownEvent { index }))
        .collect()
}

/// Replay typed events from `M::INITIAL`. The first refused event decides.
///
/// # Errors
///
/// The [`TransitionError`] of the first event that is not an edge.
pub fn replay<M: Machine>(events: &[M::Event]) -> Result<M::State, TransitionError> {
    events
        .iter()
        .try_fold(M::INITIAL, |state, &event| transition::<M>(state, event))
}

/// States of the authorization machine (spec/lifecycle-contracts.md, Authorization).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthState {
    /// Created, not yet issued.
    Created,
    /// Issued and not yet used.
    Issued,
    /// Consumed. Terminal.
    Consumed,
    /// Expired unused. Terminal.
    Expired,
    /// Revoked. Terminal.
    Revoked,
}

/// Events of the authorization machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthEvent {
    /// Authorization issued.
    Issued,
    /// Authorization consumed.
    Consumed,
    /// Unused authorization expired.
    Expired,
    /// Issued authorization revoked.
    Revoked,
}

/// Authorization lifecycle: created -> issued -> consumed | expired | revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Authorization;

impl Machine for Authorization {
    type State = AuthState;
    type Event = AuthEvent;

    const INITIAL: AuthState = AuthState::Created;
    const EDGES: &'static [Edge<AuthState, AuthEvent>] = &[
        Edge {
            from: AuthState::Created,
            event: AuthEvent::Issued,
            to: AuthState::Issued,
        },
        Edge {
            from: AuthState::Issued,
            event: AuthEvent::Consumed,
            to: AuthState::Consumed,
        },
        Edge {
            from: AuthState::Issued,
            event: AuthEvent::Expired,
            to: AuthState::Expired,
        },
        Edge {
            from: AuthState::Issued,
            event: AuthEvent::Revoked,
            to: AuthState::Revoked,
        },
    ];
    const DUPLICATE: Option<(AuthState, AuthEvent)> =
        Some((AuthState::Consumed, AuthEvent::Consumed));
    const STATES: &'static [AuthState] = &[
        AuthState::Created,
        AuthState::Issued,
        AuthState::Consumed,
        AuthState::Expired,
        AuthState::Revoked,
    ];
    const EVENTS: &'static [AuthEvent] = &[
        AuthEvent::Issued,
        AuthEvent::Consumed,
        AuthEvent::Expired,
        AuthEvent::Revoked,
    ];

    fn state_label(state: AuthState) -> &'static str {
        match state {
            AuthState::Created => "created",
            AuthState::Issued => "issued",
            AuthState::Consumed => "consumed",
            AuthState::Expired => "expired",
            AuthState::Revoked => "revoked",
        }
    }

    fn event_label(event: AuthEvent) -> &'static str {
        match event {
            AuthEvent::Issued => "issued",
            AuthEvent::Consumed => "consumed",
            AuthEvent::Expired => "expired",
            AuthEvent::Revoked => "revoked",
        }
    }
}

/// States of the contribution machine (spec/lifecycle-contracts.md, Contribution).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContribState {
    /// Submitted, not yet validated.
    Submitted,
    /// Validated, not yet included.
    Validated,
    /// Included in a snapshot.
    Included,
    /// Rejected after validation. Terminal.
    Rejected,
    /// Superseded by a correction. Terminal.
    Superseded,
    /// Revoked after inclusion. Terminal.
    Revoked,
}

/// Events of the contribution machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContribEvent {
    /// Validation succeeded.
    Validated,
    /// Included in a snapshot.
    Included,
    /// Rejected after validation.
    Rejected,
    /// Superseded by an explicit correction event.
    Superseded,
    /// Revoked by an explicit event.
    Revoked,
}

/// Contribution lifecycle: submitted -> validated -> included | rejected; included -> superseded | revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Contribution;

impl Machine for Contribution {
    type State = ContribState;
    type Event = ContribEvent;

    const INITIAL: ContribState = ContribState::Submitted;
    const EDGES: &'static [Edge<ContribState, ContribEvent>] = &[
        Edge {
            from: ContribState::Submitted,
            event: ContribEvent::Validated,
            to: ContribState::Validated,
        },
        Edge {
            from: ContribState::Validated,
            event: ContribEvent::Included,
            to: ContribState::Included,
        },
        Edge {
            from: ContribState::Validated,
            event: ContribEvent::Rejected,
            to: ContribState::Rejected,
        },
        Edge {
            from: ContribState::Included,
            event: ContribEvent::Superseded,
            to: ContribState::Superseded,
        },
        Edge {
            from: ContribState::Included,
            event: ContribEvent::Revoked,
            to: ContribState::Revoked,
        },
    ];
    const DUPLICATE: Option<(ContribState, ContribEvent)> = None;
    const STATES: &'static [ContribState] = &[
        ContribState::Submitted,
        ContribState::Validated,
        ContribState::Included,
        ContribState::Rejected,
        ContribState::Superseded,
        ContribState::Revoked,
    ];
    const EVENTS: &'static [ContribEvent] = &[
        ContribEvent::Validated,
        ContribEvent::Included,
        ContribEvent::Rejected,
        ContribEvent::Superseded,
        ContribEvent::Revoked,
    ];

    fn state_label(state: ContribState) -> &'static str {
        match state {
            ContribState::Submitted => "submitted",
            ContribState::Validated => "validated",
            ContribState::Included => "included",
            ContribState::Rejected => "rejected",
            ContribState::Superseded => "superseded",
            ContribState::Revoked => "revoked",
        }
    }

    fn event_label(event: ContribEvent) -> &'static str {
        match event {
            ContribEvent::Validated => "validated",
            ContribEvent::Included => "included",
            ContribEvent::Rejected => "rejected",
            ContribEvent::Superseded => "superseded",
            ContribEvent::Revoked => "revoked",
        }
    }
}
