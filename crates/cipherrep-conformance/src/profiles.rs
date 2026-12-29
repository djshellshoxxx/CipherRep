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
    ClaimScopeContribution, ClaimScopeDeclared, DiversityContribution, DiversityPolicy, MOCK_MAX_N,
    Provenance, SCALE_MAX, SCALE_MIN, evaluate, evaluate_claim_scope, evaluate_diversity,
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

struct DecodedVersion<'a> {
    local_major: u64,
    known: Vec<Identifier<'a>>,
    msg_major: u64,
    msg_minor: u64,
    critical: Vec<Identifier<'a>>,
}

struct DecodedPolicy<'a> {
    suites: Vec<Identifier<'a>>,
    policy_id: Identifier<'a>,
    domain_id: Identifier<'a>,
    audience_id: Identifier<'a>,
    presented: PresentedBinding<'a>,
}

impl<'a> DecodedPolicy<'a> {
    fn verifier_policy(&self) -> VerifierPolicy<'_> {
        VerifierPolicy::new(
            self.policy_id,
            self.domain_id,
            self.audience_id,
            &self.suites,
        )
    }
}

struct DecodedFreshness<'a> {
    now: Instant,
    max_snapshot_age: u64,
    seen: Vec<Identifier<'a>>,
    presentation: Presentation<'a>,
}

fn decode_r0_arithmetic(input: &Json) -> Option<(Vec<i64>, i64, i64)> {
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
    Some((ratings, *threshold, *minimum_count))
}

fn decode_version_gate(input: &Json) -> Option<DecodedVersion<'_>> {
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
    Some(DecodedVersion {
        local_major: uint(local.get("major"))?,
        known: ident_list(local.get("known_critical"), true)?,
        msg_major: uint(message.get("major"))?,
        msg_minor: uint(message.get("minor"))?,
        critical: ident_list(message.get("critical"), false)?,
    })
}

fn decode_policy_binding(input: &Json) -> Option<DecodedPolicy<'_>> {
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
    Some(DecodedPolicy {
        suites: ident_list(v.get("allowed_suites"), false)?,
        policy_id: ident(v.get("policy_id"))?,
        domain_id: ident(v.get("domain_id"))?,
        audience_id: ident(v.get("audience_id"))?,
        presented: PresentedBinding::new(
            ident(p.get("policy_id"))?,
            ident(p.get("domain_id"))?,
            ident(p.get("suite_id"))?,
            ident(p.get("audience_id"))?,
        ),
    })
}

fn decode_freshness(input: &Json) -> Option<DecodedFreshness<'_>> {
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
    Some(DecodedFreshness {
        now,
        max_snapshot_age: uint(v.get("max_snapshot_age"))?,
        seen: ident_list(v.get("seen_challenges"), false)?,
        presentation: Presentation::new(
            instant(p.get("issued_at"))?,
            instant(p.get("expires_at"))?,
            instant(p.get("snapshot_time"))?,
            ident(p.get("challenge_id"))?,
        )?,
    })
}

/// R0 arithmetic: `{ratings, threshold, minimum_count}` through the reputation domain.
#[must_use]
pub fn r0_arithmetic(input: Option<&Json>) -> Option<Outcome> {
    let (ratings, threshold, minimum_count) = decode_r0_arithmetic(input?)?;
    Some(evaluate(&ratings, threshold, minimum_count))
}

/// P06 version gate: `{local: {major, known_critical}, message: {major, minor, critical}}`.
#[must_use]
pub fn p06_version_gate(input: Option<&Json>) -> Option<Outcome> {
    let v = decode_version_gate(input?)?;
    let local = LocalVersion::new(v.local_major, &v.known);
    let message = MessageVersion::new(v.msg_major, v.msg_minor, &v.critical);
    Some(check_version_gate(&local, &message))
}

/// P02 policy binding: `{verifier: {...}, presentation: {...}}`.
#[must_use]
pub fn p02_policy_binding(input: Option<&Json>) -> Option<Outcome> {
    let p = decode_policy_binding(input?)?;
    Some(check_policy_binding(&p.verifier_policy(), &p.presented))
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
    let f = decode_freshness(input?)?;
    Some(check_freshness(
        f.now,
        &f.presentation,
        f.max_snapshot_age,
        &SeenChallenges(&f.seen),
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

    // 1–3. Decode version (P06), policy binding (P02), and freshness (P02)
    let version = decode_version_gate(input.get("version")?)?;
    let policy = decode_policy_binding(input.get("policy")?)?;
    let freshness = decode_freshness(input.get("freshness")?)?;

    // 4. Decode optional lifecycle preconditions (P05) — all machine/event labels validated now
    let mut lifecycle_outcomes = Vec::new();
    if let Some(lc_json) = input.get("lifecycle") {
        let Json::Array(entries) = lc_json else {
            return None;
        };
        for entry in entries {
            let (outcome, _) = p05_lifecycle(Some(entry))?;
            lifecycle_outcomes.push(outcome);
        }
    }

    // 5. Decode arithmetic (R0) including encoding bounds before running gates
    let (ratings, threshold, minimum_count) = decode_r0_arithmetic(input.get("arithmetic")?)?;
    if !(SCALE_MIN..=SCALE_MAX).contains(&threshold)
        || minimum_count < 1
        || u64::try_from(ratings.len())
            .ok()
            .is_none_or(|n| n > MOCK_MAX_N)
        || !ratings.iter().all(|r| (SCALE_MIN..=SCALE_MAX).contains(r))
    {
        return None;
    }

    let verifier_input = VerifierGateInput {
        local_version: LocalVersion::new(version.local_major, &version.known),
        message_version: MessageVersion::new(
            version.msg_major,
            version.msg_minor,
            &version.critical,
        ),
        verifier_policy: policy.verifier_policy(),
        presented_binding: policy.presented,
        now: freshness.now,
        presentation: freshness.presentation,
        max_snapshot_age: freshness.max_snapshot_age,
    };

    Some(check_noncrypto_pipeline(
        &verifier_input,
        &SeenChallenges(&freshness.seen),
        lifecycle_outcomes,
        || evaluate(&ratings, threshold, minimum_count),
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

/// P13 noncryptographic claim-scope integrity profile adapter (PROVISIONAL).
///
/// Decodes `{declared, contributions}` strictly and delegates to [`evaluate_claim_scope`].
/// Never emits `Status::Valid`; passing evaluations yield `Status::Continue`.
#[must_use]
pub fn p13_claim_scope(input: Option<&Json>) -> Option<Outcome> {
    let input = input?;
    if !only_keys(input, &["declared", "contributions"]) {
        return None;
    }
    let decl_obj = input.get("declared")?;
    if !only_keys(
        decl_obj,
        &[
            "domain_id",
            "policy_id",
            "epoch_id",
            "accepted_issuers",
            "expected_count",
            "expected_digest",
        ],
    ) {
        return None;
    }
    let Json::Str(domain_id) = decl_obj.get("domain_id")? else {
        return None;
    };
    let Json::Str(policy_id) = decl_obj.get("policy_id")? else {
        return None;
    };
    let Json::Str(epoch_id) = decl_obj.get("epoch_id")? else {
        return None;
    };
    let Json::Array(issuer_items) = decl_obj.get("accepted_issuers")? else {
        return None;
    };
    let mut accepted_issuers = Vec::with_capacity(issuer_items.len());
    for item in issuer_items {
        let Json::Str(s) = item else {
            return None;
        };
        accepted_issuers.push(s.as_str());
    }
    let Json::Int(expected_count) = decl_obj.get("expected_count")? else {
        return None;
    };
    let Json::Str(expected_digest) = decl_obj.get("expected_digest")? else {
        return None;
    };
    let declared = ClaimScopeDeclared {
        domain_id: domain_id.as_str(),
        policy_id: policy_id.as_str(),
        epoch_id: epoch_id.as_str(),
        accepted_issuers: &accepted_issuers,
        expected_count: *expected_count,
        expected_digest: expected_digest.as_str(),
    };

    let Json::Array(items) = input.get("contributions")? else {
        return None;
    };
    let mut contributions = Vec::with_capacity(items.len());
    for item in items {
        if !only_keys(
            item,
            &[
                "domain_id",
                "policy_id",
                "epoch_id",
                "issuer_id",
                "auth_ref",
                "provenance",
                "contribution_digest",
            ],
        ) {
            return None;
        }
        let Json::Str(c_domain) = item.get("domain_id")? else {
            return None;
        };
        let Json::Str(c_policy) = item.get("policy_id")? else {
            return None;
        };
        let Json::Str(c_epoch) = item.get("epoch_id")? else {
            return None;
        };
        let Json::Str(issuer_id) = item.get("issuer_id")? else {
            return None;
        };
        let Json::Str(auth_ref) = item.get("auth_ref")? else {
            return None;
        };
        let Json::Str(prov_str) = item.get("provenance")? else {
            return None;
        };
        let provenance = Provenance::parse_label(prov_str.as_str())?;
        let Json::Str(contribution_digest) = item.get("contribution_digest")? else {
            return None;
        };
        contributions.push(ClaimScopeContribution {
            domain_id: c_domain.as_str(),
            policy_id: c_policy.as_str(),
            epoch_id: c_epoch.as_str(),
            issuer_id: issuer_id.as_str(),
            auth_ref: auth_ref.as_str(),
            provenance,
            contribution_digest: contribution_digest.as_str(),
        });
    }

    Some(evaluate_claim_scope(&declared, &contributions).outcome)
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
