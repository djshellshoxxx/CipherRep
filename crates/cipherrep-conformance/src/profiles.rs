//! Boundary adapters: strict typed decoding of fixture `input` objects, then the domain.
//!
//! Tooling layer (PROVISIONAL). Every decoding failure returns `None`, which the
//! runner maps to `INVALID/INVALID_ENCODING` (fail closed). Domain functions never
//! see untyped JSON. Noncryptographic: mock labels and arithmetic only.
//!
//! Provisional decoding rules (R4-LANE-C.md section 6): an absent optional list is
//! `[]`; `null` or a non-list is an encoding error; list entries must be non-empty
//! strings; integers must be exact `Json::Int` (not `Float`, not `UnsafeInt`).

use cipherrep_lifecycle::{Authorization, Contribution, Machine, parse_events, replay};
use cipherrep_reputation::evaluate;
use cipherrep_types::{Outcome, Status};
use cipherrep_verifier::{
    ChallengeStore, Identifier, Instant, LocalVersion, MessageVersion, Presentation,
    PresentedBinding, VerifierPolicy, check_freshness, check_policy_binding, check_version_gate,
};

use crate::json::Json;

/// Decode a non-negative exact integer into `u64`.
fn uint(j: Option<&Json>) -> Option<u64> {
    match j {
        Some(Json::Int(v)) => u64::try_from(*v).ok(),
        _ => None,
    }
}

/// Decode a non-negative exact integer into an [`Instant`].
fn instant(j: Option<&Json>) -> Option<Instant> {
    match j {
        Some(Json::Int(v)) => Instant::new(*v),
        _ => None,
    }
}

/// Decode a non-empty string into an [`Identifier`].
fn ident(j: Option<&Json>) -> Option<Identifier<'_>> {
    match j {
        Some(Json::Str(s)) => Identifier::new(s.as_str()),
        _ => None,
    }
}

/// Decode a list of identifiers. Absent is `[]` only when `absent_is_empty` is set.
fn ident_list(j: Option<&Json>, absent_is_empty: bool) -> Option<Vec<Identifier<'_>>> {
    match j {
        None if absent_is_empty => Some(Vec::new()),
        Some(Json::Array(items)) => items.iter().map(|i| ident(Some(i))).collect(),
        _ => None,
    }
}

/// R0 arithmetic: `{ratings, threshold, minimum_count}` through the reputation domain.
#[must_use]
pub fn r0_arithmetic(input: Option<&Json>) -> Option<Outcome> {
    let input = input?;
    let Json::Array(items) = input.get("ratings")? else {
        return None;
    };
    let Json::Int(threshold) = input.get("threshold")? else {
        return None;
    };
    let Json::Int(minimum_count) = input.get("minimum_count")? else {
        return None;
    };
    let mut ratings = Vec::with_capacity(items.len());
    for item in items {
        let Json::Int(r) = item else {
            return None;
        };
        ratings.push(*r);
    }
    Some(evaluate(&ratings, *threshold, *minimum_count))
}

/// P06 version gate: `{local: {major, known_critical}, message: {major, minor, critical}}`.
#[must_use]
pub fn p06_version_gate(input: Option<&Json>) -> Option<Outcome> {
    let input = input?;
    let local = input.get("local")?;
    let message = input.get("message")?;
    let local_major = uint(local.get("major"))?;
    let known = ident_list(local.get("known_critical"), true)?;
    let msg_major = uint(message.get("major"))?;
    let msg_minor = uint(message.get("minor"))?;
    let critical = ident_list(message.get("critical"), true)?;
    let local = LocalVersion::new(local_major, &known);
    let message = MessageVersion::new(msg_major, msg_minor, &critical);
    Some(check_version_gate(&local, &message))
}

/// P02 policy binding: `{verifier: {...}, presentation: {...}}`.
#[must_use]
pub fn p02_policy_binding(input: Option<&Json>) -> Option<Outcome> {
    let input = input?;
    let v = input.get("verifier")?;
    let p = input.get("presentation")?;
    let suites = ident_list(v.get("allowed_suites"), false)?;
    let verifier = VerifierPolicy::new(
        ident(v.get("policy_id"))?,
        ident(v.get("domain_id"))?,
        ident(v.get("audience_id"))?,
        &suites,
    );
    let presented = PresentedBinding::new(
        ident(p.get("policy_id"))?,
        ident(p.get("domain_id"))?,
        ident(p.get("suite_id"))?,
        ident(p.get("audience_id"))?,
    );
    Some(check_policy_binding(&verifier, &presented))
}

/// Read-only challenge store backed by the fixture's `seen_challenges` list.
struct SeenChallenges<'a>(&'a [Identifier<'a>]);

impl ChallengeStore for SeenChallenges<'_> {
    fn has_seen(&self, challenge: Identifier<'_>) -> bool {
        self.0.iter().any(|s| s.as_str() == challenge.as_str())
    }
}

/// P02 freshness: `{now, verifier: {max_snapshot_age, seen_challenges}, presentation: {...}}`.
#[must_use]
pub fn p02_freshness(input: Option<&Json>) -> Option<Outcome> {
    let input = input?;
    let now = instant(input.get("now"))?;
    let v = input.get("verifier")?;
    let p = input.get("presentation")?;
    let max_age = uint(v.get("max_snapshot_age"))?;
    let seen = ident_list(v.get("seen_challenges"), false)?;
    let presentation = Presentation::new(
        instant(p.get("issued_at"))?,
        instant(p.get("expires_at"))?,
        instant(p.get("snapshot_time"))?,
        ident(p.get("challenge_id"))?,
    )?;
    Some(check_freshness(
        now,
        &presentation,
        max_age,
        &SeenChallenges(&seen),
    ))
}

/// P05 lifecycle: `{machine: "authorization" | "contribution", events: list<string>}`.
///
/// Returns the outcome and, only for an accepted sequence (`CONTINUE`), the final state
/// label. Shape and label errors return `None` (encoding). Transition refusals return
/// `INVALID` with the machine's reason and no final state.
#[must_use]
pub fn p05_lifecycle(input: Option<&Json>) -> Option<(Outcome, Option<&'static str>)> {
    let input = input?;
    let Json::Str(machine) = input.get("machine")? else {
        return None;
    };
    let Json::Array(items) = input.get("events")? else {
        return None;
    };
    let tokens = items
        .iter()
        .map(|i| match i {
            Json::Str(s) => Some(s.as_str()),
            _ => None,
        })
        .collect::<Option<Vec<&str>>>()?;
    match machine.as_str() {
        "authorization" => lifecycle_run::<Authorization>(&tokens),
        "contribution" => lifecycle_run::<Contribution>(&tokens),
        _ => None,
    }
}

/// Decode labels for machine `M` (unknown label is an encoding error), then replay.
fn lifecycle_run<M: Machine>(tokens: &[&str]) -> Option<(Outcome, Option<&'static str>)> {
    let events = parse_events::<M>(tokens).ok()?;
    Some(match replay::<M>(&events) {
        Ok(state) => (
            Outcome::new(Status::Continue, None),
            Some(M::state_label(state)),
        ),
        Err(e) => (Outcome::invalid(e.reason()), None),
    })
}
