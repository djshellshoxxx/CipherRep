//! Lifecycle transition adapter delegating authorization and contribution to `cipherrep-lifecycle`.
//!
//! `authorization` and `contribution` delegate directly to `cipherrep_lifecycle`.
//! `snapshot` and `presentation` implement the explicit state edges from
//! `spec/lifecycle-contracts.md` for `lifecycle_apply_event`.
//!
//! Double consume of an authorization (`consumed + consumed`) maps to:
//! - [`SdkErrorCode::AuthorizationAlreadyConsumed`] in [`apply_event`] (per `contract.v0.json` R7),
//! - [`SdkErrorCode::DuplicateAuthorization`] in [`replay_p05`] (per `P05-lifecycle` fixtures).

use cipherrep_lifecycle::{
    Authorization, Contribution, Machine, TransitionError, parse_events, replay, transition,
};

use crate::error::{SdkError, SdkErrorCode, VerifierStatus};
use crate::types::{LifecycleEventInput, LifecycleMachine, LifecycleReplayResult, LifecycleResult};

/// Apply one explicit event to a lifecycle state machine instance.
pub(crate) fn apply_event(input: &LifecycleEventInput) -> Result<LifecycleResult, SdkError> {
    match input.machine {
        LifecycleMachine::Authorization => {
            apply_core_machine::<Authorization>(&input.current_state, &input.event)
        }
        LifecycleMachine::Contribution => {
            apply_core_machine::<Contribution>(&input.current_state, &input.event)
        }
        LifecycleMachine::Snapshot => apply_snapshot(&input.current_state, &input.event),
        LifecycleMachine::Presentation => apply_presentation(&input.current_state, &input.event),
    }
}

fn parse_state<M: Machine>(label: &str) -> Option<M::State> {
    M::STATES
        .iter()
        .copied()
        .find(|s| M::state_label(*s) == label)
}

fn apply_core_machine<M: Machine>(
    current_state: &str,
    event_label: &str,
) -> Result<LifecycleResult, SdkError> {
    let state = parse_state::<M>(current_state).ok_or_else(|| {
        SdkError::new(
            SdkErrorCode::InvalidInput,
            "unknown current_state for lifecycle machine",
        )
    })?;
    let event = M::parse_event(event_label).ok_or_else(|| {
        SdkError::new(
            SdkErrorCode::InvalidInput,
            "unknown event label for lifecycle machine",
        )
    })?;
    match transition::<M>(state, event) {
        Ok(next) => Ok(LifecycleResult {
            next_state: M::state_label(next).to_owned(),
            idempotent_replay: false,
        }),
        Err(TransitionError::DuplicateAuthorization) => Err(SdkError::new(
            SdkErrorCode::AuthorizationAlreadyConsumed,
            "authorization has already been consumed",
        )),
        Err(TransitionError::InvalidTransition) | Err(_) => Err(SdkError::new(
            SdkErrorCode::InvalidTransition,
            "lifecycle event is not a valid transition from current_state",
        )),
    }
}

const SNAPSHOT_STATES: &[&str] = &["collecting", "committed", "active", "superseded", "expired"];
const SNAPSHOT_EVENTS: &[&str] = &["committed", "active", "superseded", "expired"];

fn apply_snapshot(current_state: &str, event: &str) -> Result<LifecycleResult, SdkError> {
    if !SNAPSHOT_STATES.contains(&current_state) {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "unknown current_state for snapshot machine",
        ));
    }
    if !SNAPSHOT_EVENTS.contains(&event) {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "unknown event label for snapshot machine",
        ));
    }
    let next = match (current_state, event) {
        ("collecting", "committed") => "committed",
        ("committed", "active") => "active",
        ("active", "superseded") => "superseded",
        ("active", "expired") => "expired",
        _ => {
            return Err(SdkError::new(
                SdkErrorCode::InvalidTransition,
                "snapshot event is not a valid transition from current_state",
            ));
        }
    };
    Ok(LifecycleResult {
        next_state: next.to_owned(),
        idempotent_replay: false,
    })
}

const PRESENTATION_STATES: &[&str] = &["requested", "generated", "verified", "rejected", "expired"];
const PRESENTATION_EVENTS: &[&str] = &["generated", "verified", "rejected", "expired"];

fn apply_presentation(current_state: &str, event: &str) -> Result<LifecycleResult, SdkError> {
    if !PRESENTATION_STATES.contains(&current_state) {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "unknown current_state for presentation machine",
        ));
    }
    if !PRESENTATION_EVENTS.contains(&event) {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "unknown event label for presentation machine",
        ));
    }
    let next = match (current_state, event) {
        ("requested", "generated") => "generated",
        ("generated", "verified") => "verified",
        ("generated", "rejected") => "rejected",
        ("generated", "expired") => "expired",
        _ => {
            return Err(SdkError::new(
                SdkErrorCode::InvalidTransition,
                "presentation event is not a valid transition from current_state",
            ));
        }
    };
    Ok(LifecycleResult {
        next_state: next.to_owned(),
        idempotent_replay: false,
    })
}

/// Replay a sequence of events from a machine's initial state.
///
/// Uses `DUPLICATE_AUTHORIZATION` for double-consume to match P05 verifier outcomes.
pub(crate) fn replay_events(
    machine: LifecycleMachine,
    tokens: &[&str],
) -> Result<LifecycleReplayResult, SdkError> {
    match machine {
        LifecycleMachine::Authorization => Ok(replay_core::<Authorization>(tokens)),
        LifecycleMachine::Contribution => Ok(replay_core::<Contribution>(tokens)),
        LifecycleMachine::Snapshot => Ok(replay_table(
            "collecting",
            SNAPSHOT_EVENTS,
            tokens,
            apply_snapshot,
        )),
        LifecycleMachine::Presentation => Ok(replay_table(
            "requested",
            PRESENTATION_EVENTS,
            tokens,
            apply_presentation,
        )),
    }
}

pub(crate) fn replay_core<M: Machine>(tokens: &[&str]) -> LifecycleReplayResult {
    let Ok(events) = parse_events::<M>(tokens) else {
        return LifecycleReplayResult {
            status: VerifierStatus::Invalid,
            reason: Some(SdkErrorCode::InvalidEncoding),
            final_state: None,
        };
    };
    match replay::<M>(&events) {
        Ok(state) => LifecycleReplayResult {
            status: VerifierStatus::Continue,
            reason: None,
            final_state: Some(M::state_label(state).to_owned()),
        },
        Err(err) => LifecycleReplayResult {
            status: VerifierStatus::Invalid,
            reason: Some(SdkErrorCode::from_core_reason(err.reason())),
            final_state: None,
        },
    }
}

fn replay_table(
    initial: &str,
    valid_events: &[&str],
    tokens: &[&str],
    step: fn(&str, &str) -> Result<LifecycleResult, SdkError>,
) -> LifecycleReplayResult {
    if !tokens.iter().all(|t| valid_events.contains(t)) {
        return LifecycleReplayResult {
            status: VerifierStatus::Invalid,
            reason: Some(SdkErrorCode::InvalidEncoding),
            final_state: None,
        };
    }
    let mut state = initial.to_owned();
    for &tok in tokens {
        match step(&state, tok) {
            Ok(res) => state = res.next_state,
            Err(err) => {
                return LifecycleReplayResult {
                    status: VerifierStatus::Invalid,
                    reason: Some(err.code()),
                    final_state: None,
                };
            }
        }
    }
    LifecycleReplayResult {
        status: VerifierStatus::Continue,
        reason: None,
        final_state: Some(state),
    }
}
