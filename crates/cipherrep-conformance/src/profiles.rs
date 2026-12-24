//! Boundary adapters: strict typed decoding of fixture `input` objects, then the domain.
//!
//! Tooling layer (PROVISIONAL). Every decoding failure returns `None`, which the
//! runner maps to `INVALID/INVALID_ENCODING` (fail closed). Domain functions never
//! see untyped JSON. Noncryptographic: mock labels and arithmetic only.
//!
//! Provisional decoding rules (R4-LANE-C.md section 6): an absent optional list is
//! `[]`; `null` or a non-list is an encoding error; list entries must be non-empty
//! strings; integers must be exact `Json::Int` (not `Float`, not `UnsafeInt`).

use cipherrep_lifecycle::{
    Authorization, Contribution, ExpiryPolicy, Machine, RecordClass, RetentionAction,
    evaluate_retention, parse_events, replay,
};
use cipherrep_reputation::{
    DiversityContribution, DiversityPolicy, MOCK_MAX_N, Provenance, SCALE_MAX, SCALE_MIN, evaluate,
    evaluate_diversity,
};
use cipherrep_types::{Outcome, Status};
use cipherrep_verifier::{
    ChallengeStore, Identifier, Instant, LocalVersion, MessageVersion, Presentation,
    PresentedBinding, VerifierGateInput, VerifierPolicy, check_freshness, check_noncrypto_pipeline,
    check_policy_binding, check_version_gate,
};

use crate::json::Json;

/// Verify that `obj` is a JSON object whose keys are all in `allowed`.
fn only_keys(obj: &Json, allowed: &[&str]) -> bool {
    match obj {
        Json::Object(members) => members.iter().all(|(k, _)| allowed.contains(&k.as_str())),
        _ => false,
    }
}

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
    if !only_keys(input, &["ratings", "threshold", "minimum_count"]) {
        return None;
    }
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
    if !only_keys(input, &["local", "message"]) {
        return None;
    }
    let local = input.get("local")?;
    let message = input.get("message")?;
    if !(only_keys(local, &["major", "known_critical"])
        && only_keys(message, &["major", "minor", "critical"]))
    {
        return None;
    }
    let local_major = uint(local.get("major"))?;
    let known = ident_list(local.get("known_critical"), true)?;
    let msg_major = uint(message.get("major"))?;
    let msg_minor = uint(message.get("minor"))?;
    let critical = ident_list(message.get("critical"), false)?;
    let local = LocalVersion::new(local_major, &known);
    let message = MessageVersion::new(msg_major, msg_minor, &critical);
    Some(check_version_gate(&local, &message))
}

/// P02 policy binding: `{verifier: {...}, presentation: {...}}`.
#[must_use]
pub fn p02_policy_binding(input: Option<&Json>) -> Option<Outcome> {
    let input = input?;
    if !only_keys(input, &["verifier", "presentation"]) {
        return None;
    }
    let v = input.get("verifier")?;
    let p = input.get("presentation")?;
    if !(only_keys(
        v,
        &["policy_id", "domain_id", "allowed_suites", "audience_id"],
    ) && only_keys(p, &["policy_id", "domain_id", "suite_id", "audience_id"]))
    {
        return None;
    }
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
    if !only_keys(input, &["now", "verifier", "presentation"]) {
        return None;
    }
    let now = instant(input.get("now"))?;
    let v = input.get("verifier")?;
    let p = input.get("presentation")?;
    if !(only_keys(v, &["max_snapshot_age", "seen_challenges"])
        && only_keys(
            p,
            &["issued_at", "expires_at", "snapshot_time", "challenge_id"],
        ))
    {
        return None;
    }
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
    if !only_keys(input, &["machine", "events"]) {
        return None;
    }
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

/// P10 end-to-end noncryptographic verification pipeline:
/// `{version, policy, freshness, lifecycle?, arithmetic}`.
///
/// Validates ALL sub-object encodings before executing any gate (fail-closed encoding
/// precedence). Delegates verifier gates, lifecycle ordering, and non-overclaim
/// normalization (`Status::Continue`, never `Status::Valid`) to
/// [`check_noncrypto_pipeline`].
#[must_use]
pub fn p10_pipeline(input: Option<&Json>) -> Option<Outcome> {
    let input = input?;
    if !only_keys(
        input,
        &["version", "policy", "freshness", "lifecycle", "arithmetic"],
    ) {
        return None;
    }

    // 1. Decode version (P06)
    let version = input.get("version")?;
    if !only_keys(version, &["local", "message"]) {
        return None;
    }
    let local = version.get("local")?;
    if !only_keys(local, &["major", "known_critical"]) {
        return None;
    }
    let message = version.get("message")?;
    if !only_keys(message, &["major", "minor", "critical"]) {
        return None;
    }
    let local_major = uint(local.get("major"))?;
    let known = ident_list(local.get("known_critical"), true)?;
    let msg_major = uint(message.get("major"))?;
    let msg_minor = uint(message.get("minor"))?;
    let critical = ident_list(message.get("critical"), false)?;

    // 2. Decode policy binding (P02)
    let policy = input.get("policy")?;
    if !only_keys(policy, &["verifier", "presentation"]) {
        return None;
    }
    let pv = policy.get("verifier")?;
    if !only_keys(
        pv,
        &["policy_id", "domain_id", "allowed_suites", "audience_id"],
    ) {
        return None;
    }
    let pp = policy.get("presentation")?;
    if !only_keys(pp, &["policy_id", "domain_id", "suite_id", "audience_id"]) {
        return None;
    }
    let suites = ident_list(pv.get("allowed_suites"), false)?;
    let verifier_policy = VerifierPolicy::new(
        ident(pv.get("policy_id"))?,
        ident(pv.get("domain_id"))?,
        ident(pv.get("audience_id"))?,
        &suites,
    );
    let presented_binding = PresentedBinding::new(
        ident(pp.get("policy_id"))?,
        ident(pp.get("domain_id"))?,
        ident(pp.get("suite_id"))?,
        ident(pp.get("audience_id"))?,
    );

    // 3. Decode freshness (P02)
    let freshness = input.get("freshness")?;
    if !only_keys(freshness, &["now", "verifier", "presentation"]) {
        return None;
    }
    let now = instant(freshness.get("now"))?;
    let fv = freshness.get("verifier")?;
    if !only_keys(fv, &["max_snapshot_age", "seen_challenges"]) {
        return None;
    }
    let fp = freshness.get("presentation")?;
    if !only_keys(
        fp,
        &["issued_at", "expires_at", "snapshot_time", "challenge_id"],
    ) {
        return None;
    }
    let max_snapshot_age = uint(fv.get("max_snapshot_age"))?;
    let seen = ident_list(fv.get("seen_challenges"), false)?;
    let presentation = Presentation::new(
        instant(fp.get("issued_at"))?,
        instant(fp.get("expires_at"))?,
        instant(fp.get("snapshot_time"))?,
        ident(fp.get("challenge_id"))?,
    )?;

    // 4. Decode optional lifecycle preconditions (P05) — all machine/event labels validated now
    let mut lifecycle_outcomes = Vec::new();
    if let Some(lc_json) = input.get("lifecycle") {
        let Json::Array(entries) = lc_json else {
            return None;
        };
        for entry in entries {
            if !only_keys(entry, &["machine", "events"]) {
                return None;
            }
            let (outcome, _) = p05_lifecycle(Some(entry))?;
            lifecycle_outcomes.push(outcome);
        }
    }

    // 5. Decode arithmetic (R0) including encoding bounds before running gates
    let arith = input.get("arithmetic")?;
    if !only_keys(arith, &["ratings", "threshold", "minimum_count"]) {
        return None;
    }
    let Json::Array(items) = arith.get("ratings")? else {
        return None;
    };
    let Json::Int(threshold) = arith.get("threshold")? else {
        return None;
    };
    let Json::Int(minimum_count) = arith.get("minimum_count")? else {
        return None;
    };
    if !(SCALE_MIN..=SCALE_MAX).contains(threshold) || *minimum_count < 1 {
        return None;
    }
    let n = u64::try_from(items.len()).ok()?;
    if n > MOCK_MAX_N {
        return None;
    }
    let mut ratings = Vec::with_capacity(items.len());
    for item in items {
        let Json::Int(r) = item else {
            return None;
        };
        if !(SCALE_MIN..=SCALE_MAX).contains(r) {
            return None;
        }
        ratings.push(*r);
    }

    let verifier_input = VerifierGateInput {
        local_version: LocalVersion::new(local_major, &known),
        message_version: MessageVersion::new(msg_major, msg_minor, &critical),
        verifier_policy,
        presented_binding,
        now,
        presentation,
        max_snapshot_age,
    };

    Some(check_noncrypto_pipeline(
        &verifier_input,
        &SeenChallenges(&seen),
        lifecycle_outcomes,
        || evaluate(&ratings, *threshold, *minimum_count),
    ))
}

/// CR-COM-001 message expiry and evidence retention evaluator adapter (PROVISIONAL).
///
/// Decodes `{record_class, policy, sent_at, read_at?, now, requested_action}` strictly
/// and delegates to [`evaluate_retention`].
#[must_use]
pub fn cr_com_retention(input: Option<&Json>) -> Option<(Outcome, Option<&'static str>)> {
    let input = input?;
    if !only_keys(
        input,
        &[
            "record_class",
            "policy",
            "sent_at",
            "read_at",
            "now",
            "requested_action",
        ],
    ) {
        return None;
    }
    let Json::Str(rc_str) = input.get("record_class")? else {
        return None;
    };
    let record_class = RecordClass::parse_label(rc_str.as_str())?;

    let Json::Str(act_str) = input.get("requested_action")? else {
        return None;
    };
    let requested_action = RetentionAction::parse_label(act_str.as_str())?;

    let Json::Int(sent_at) = input.get("sent_at")? else {
        return None;
    };
    let Json::Int(now) = input.get("now")? else {
        return None;
    };
    let read_at = match input.get("read_at") {
        None | Some(Json::Null) => None,
        Some(Json::Int(r)) => Some(*r),
        Some(_) => return None,
    };

    let policy_obj = input.get("policy")?;
    let Json::Str(mode) = policy_obj.get("mode")? else {
        return None;
    };
    let policy = match mode.as_str() {
        "no_expiry" => {
            if !only_keys(policy_obj, &["mode"]) {
                return None;
            }
            ExpiryPolicy::NoExpiry
        }
        "after_send" => {
            if !only_keys(policy_obj, &["mode", "ttl"]) {
                return None;
            }
            let Json::Int(ttl) = policy_obj.get("ttl")? else {
                return None;
            };
            ExpiryPolicy::AfterSend { ttl: *ttl }
        }
        "after_read" => {
            if !only_keys(policy_obj, &["mode", "ttl"]) {
                return None;
            }
            let Json::Int(ttl) = policy_obj.get("ttl")? else {
                return None;
            };
            ExpiryPolicy::AfterRead { ttl: *ttl }
        }
        _ => return None,
    };

    let result = evaluate_retention(
        record_class,
        policy,
        *sent_at,
        read_at,
        *now,
        requested_action,
    );
    Some((result.outcome, result.state.map(|s| s.as_str())))
}

/// P11 relationship-diversity and native-issuance confidence profile adapter (PROVISIONAL).
///
/// Decodes `{policy, contributions}` strictly and delegates to [`evaluate_diversity`].
/// Never emits `Status::Valid`; passing evaluations yield `Status::Continue`.
#[must_use]
pub fn p11_diversity_confidence(input: Option<&Json>) -> Option<Outcome> {
    let input = input?;
    if !only_keys(input, &["policy", "contributions"]) {
        return None;
    }
    let pol_obj = input.get("policy")?;
    if !only_keys(
        pol_obj,
        &[
            "min_unique_counterparties",
            "repeat_k",
            "min_repeat_counterparties",
            "per_counterparty_cap",
            "min_saturated_depth",
            "min_total_ratings",
        ],
    ) {
        return None;
    }
    let Json::Int(min_unique_counterparties) = pol_obj.get("min_unique_counterparties")? else {
        return None;
    };
    let Json::Int(repeat_k) = pol_obj.get("repeat_k")? else {
        return None;
    };
    let Json::Int(min_repeat_counterparties) = pol_obj.get("min_repeat_counterparties")? else {
        return None;
    };
    let Json::Int(per_counterparty_cap) = pol_obj.get("per_counterparty_cap")? else {
        return None;
    };
    let Json::Int(min_saturated_depth) = pol_obj.get("min_saturated_depth")? else {
        return None;
    };
    let Json::Int(min_total_ratings) = pol_obj.get("min_total_ratings")? else {
        return None;
    };
    let policy = DiversityPolicy {
        min_unique_counterparties: *min_unique_counterparties,
        repeat_k: *repeat_k,
        min_repeat_counterparties: *min_repeat_counterparties,
        per_counterparty_cap: *per_counterparty_cap,
        min_saturated_depth: *min_saturated_depth,
        min_total_ratings: *min_total_ratings,
    };

    let Json::Array(items) = input.get("contributions")? else {
        return None;
    };
    let mut contributions = Vec::with_capacity(items.len());
    for item in items {
        if !only_keys(item, &["counterparty_id", "rating", "provenance"]) {
            return None;
        }
        let Json::Str(counterparty_id) = item.get("counterparty_id")? else {
            return None;
        };
        let Json::Int(rating) = item.get("rating")? else {
            return None;
        };
        let Json::Str(prov_str) = item.get("provenance")? else {
            return None;
        };
        let provenance = Provenance::parse_label(prov_str.as_str())?;
        contributions.push(DiversityContribution {
            counterparty_id: counterparty_id.as_str(),
            rating: *rating,
            provenance,
        });
    }

    Some(evaluate_diversity(&contributions, &policy).outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_rejects_unknown_member() {
        let text = |s: &str| Json::Str(s.to_owned());
        let mut members = vec![
            ("machine".to_owned(), text("authorization")),
            ("events".to_owned(), Json::Array(vec![text("issued")])),
        ];
        assert!(p05_lifecycle(Some(&Json::Object(members.clone()))).is_some());
        members.push(("epoch".to_owned(), Json::Int(1)));
        assert!(p05_lifecycle(Some(&Json::Object(members))).is_none());
    }
}
