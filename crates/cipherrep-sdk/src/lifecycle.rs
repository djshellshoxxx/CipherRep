//! Lifecycle transition adapter delegating authorization and contribution to `cipherrep-lifecycle`.
//!
//! `authorization` and `contribution` delegate directly to `cipherrep_lifecycle`.
//! `snapshot` and `presentation` are marked `"status": "undecided"` (`edges: null`,
//! decision `B15`) in `spec/schemas/registry/state-machines.v0.json` and therefore
//! fail closed with [`SdkErrorCode::CapabilityUnavailable`] citing blocker `B15`.
//!
//! Double consume of an authorization (`consumed + consumed`) maps to:
//! - [`SdkErrorCode::AuthorizationAlreadyConsumed`] in [`apply_event`] (per `contract.v0.json` R7),
//! - [`SdkErrorCode::DuplicateAuthorization`] in [`replay_events`] (per `P05-lifecycle` fixtures).

use cipherrep_lifecycle::{
    Authorization, Contribution, Machine, TransitionError, parse_events, replay, transition,
};

use crate::error::{SdkError, SdkErrorCode, VerifierStatus};
use crate::types::{LifecycleEventInput, LifecycleMachine, LifecycleReplayResult, LifecycleResult};

/// Blocker for undecided `snapshot` and `presentation` lifecycle transition tables.
const B15_BLOCKERS: &[&str] = &["B15"];

/// Apply one explicit event to a lifecycle state machine instance.
pub(crate) fn apply_event(input: &LifecycleEventInput) -> Result<LifecycleResult, SdkError> {
    match input.machine {
        LifecycleMachine::Authorization => {
            apply_core_machine::<Authorization>(&input.current_state, &input.event)
        }
        LifecycleMachine::Contribution => {
            apply_core_machine::<Contribution>(&input.current_state, &input.event)
        }
        LifecycleMachine::Snapshot => Err(SdkError::blocked_by(
            SdkErrorCode::CapabilityUnavailable,
            B15_BLOCKERS,
            "snapshot lifecycle transitions are undecided pending owner decision B15",
        )),
        LifecycleMachine::Presentation => Err(SdkError::blocked_by(
            SdkErrorCode::CapabilityUnavailable,
            B15_BLOCKERS,
            "presentation lifecycle transitions are undecided pending owner decision B15",
        )),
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
        LifecycleMachine::Snapshot => Err(SdkError::blocked_by(
            SdkErrorCode::CapabilityUnavailable,
            B15_BLOCKERS,
            "snapshot lifecycle transitions are undecided pending owner decision B15",
        )),
        LifecycleMachine::Presentation => Err(SdkError::blocked_by(
            SdkErrorCode::CapabilityUnavailable,
            B15_BLOCKERS,
            "presentation lifecycle transitions are undecided pending owner decision B15",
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
