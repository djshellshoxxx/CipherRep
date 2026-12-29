//! Noncryptographic conformance fixture evaluation over the Rust domain crates.
//!
//! Pure: parses caller-supplied fixture JSON text (no filesystem I/O) and
//! produces the exact `(status, reason, final_state)` verdict matching
//! `cipherrep-conformance` across all eight v0 profiles:
//! `R0-arithmetic`, `P06-version-gate`, `P02-policy-binding`,
//! `P02-freshness`, `P05-lifecycle`, `P10-pipeline`, `CR-COM-retention`,
//! and `P11-diversity-confidence`.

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

use crate::error::{SdkError, SdkErrorCode, VerifierStatus};
use crate::json::{JsonValue, parse_strict};
use crate::lifecycle::replay_core;
use crate::types::{ClientHandle, ConformanceResult};

/// Known noncryptographic conformance profile labels.
pub const KNOWN_PROFILES: &[&str] = &[
    "R0-arithmetic",
    "P06-version-gate",
    "P02-policy-binding",
    "P02-freshness",
    "P05-lifecycle",
    "P10-pipeline",
    "CR-COM-retention",
    "P11-diversity-confidence",
    "P13-claim-scope",
];

/// Required fixture `kind` for a conformance profile when `kind` is present.
fn expected_kind(profile: &str) -> Option<&'static str> {
    match profile {
        "R0-arithmetic" => Some("arithmetic-mock"),
        "P06-version-gate" => Some("version-gate-mock"),
        "P02-policy-binding" => Some("policy-binding-mock"),
        "P02-freshness" => Some("freshness-mock"),
        "P05-lifecycle" => Some("lifecycle-mock"),
        "P10-pipeline" => Some("pipeline-mock"),
        "CR-COM-retention" => Some("retention-mock"),
        "P11-diversity-confidence" => Some("diversity-mock"),
        "P13-claim-scope" => Some("claim-scope-mock"),
        _ => None,
    }
}

/// Evaluate a single fixture JSON document for `profile` (or the fixture's own
/// `profile` field when `profile` is empty).
pub(crate) fn run_fixture(
    handle: &ClientHandle,
    profile: &str,
    fixture_json: &str,
) -> Result<ConformanceResult, SdkError> {
    if fixture_json.len() > handle.max_input_bytes {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "fixture_json exceeds configured max_input_bytes",
        ));
    }
    let doc = parse_strict(fixture_json).map_err(|()| {
        SdkError::new(
            SdkErrorCode::InvalidEncoding,
            "fixture JSON failed strict I-JSON parsing",
        )
    })?;
    if !matches!(doc, JsonValue::Object(_)) {
        return Err(SdkError::new(
            SdkErrorCode::InvalidEncoding,
            "fixture document top-level value must be a JSON object",
        ));
    }

    let doc_profile = match doc.get("profile") {
        Some(JsonValue::Str(s)) => Some(s.as_str()),
        _ => None,
    };
    let effective_profile = if profile.is_empty() {
        doc_profile.ok_or_else(|| {
            SdkError::new(
                SdkErrorCode::InvalidInput,
                "missing profile in call and fixture document",
            )
        })?
    } else {
        if let Some(dp) = doc_profile
            && dp != profile
        {
            return Err(SdkError::new(
                SdkErrorCode::InvalidInput,
                "fixture document profile does not match requested profile",
            ));
        }
        profile
    };

    if !KNOWN_PROFILES.contains(&effective_profile) {
        return Err(SdkError::new(
            SdkErrorCode::CapabilityUnavailable,
            "requested conformance profile is not supported",
        ));
    }

    if let Some(kind_val) = doc.get("kind") {
        let Some(want_kind) = expected_kind(effective_profile) else {
            return Err(SdkError::new(
                SdkErrorCode::CapabilityUnavailable,
                "requested conformance profile is not supported",
            ));
        };
        match kind_val {
            JsonValue::Str(s) if s == want_kind => {}
            _ => {
                return Err(SdkError::new(
                    SdkErrorCode::InvalidInput,
                    "fixture document kind does not match profile",
                ));
            }
        }
    }

    let fixture_id = match doc.get("fixture_id") {
        Some(JsonValue::Str(s)) if !s.is_empty() => s.clone(),
        _ => {
            return Err(SdkError::new(
                SdkErrorCode::InvalidInput,
                "fixture document must carry a non-empty string fixture_id",
            ));
        }
    };

    let input = doc.get("input");
    let max_list = handle.max_list_length;
    let (status, reason, final_state) = match effective_profile {
        "R0-arithmetic" => map_outcome(eval_r0(input, max_list)?),
        "P06-version-gate" => map_outcome(eval_p06(input, max_list)?),
        "P02-policy-binding" => map_outcome(eval_p02_policy(input, max_list)?),
        "P02-freshness" => map_outcome(eval_p02_freshness(input, max_list)?),
        "P05-lifecycle" => eval_p05(input, max_list)?,
        "P10-pipeline" => map_outcome(eval_p10_pipeline(input, max_list)?),
        "CR-COM-retention" => eval_cr_com_retention(input),
        "P11-diversity-confidence" => map_outcome(eval_p11_diversity(input, max_list)?),
        "P13-claim-scope" => map_outcome(eval_p13_claim_scope(input, max_list)?),
        _ => (
            VerifierStatus::Invalid,
            Some(SdkErrorCode::InvalidEncoding),
            None,
        ),
    };

    Ok(ConformanceResult {
        fixture_id,
        status,
        reason,
        final_state,
    })
}

fn check_list_len(len: usize, max_list: usize) -> Result<(), SdkError> {
    if len > max_list {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "fixture list length exceeds configured max_list_length",
        ));
    }
    Ok(())
}

fn map_outcome(outcome: Option<Outcome>) -> (VerifierStatus, Option<SdkErrorCode>, Option<String>) {
    match outcome {
        Some(o) => (
            VerifierStatus::from_core_status(o.status),
            o.reason.map(SdkErrorCode::from_core_reason),
            None,
        ),
        None => (
            VerifierStatus::Invalid,
            Some(SdkErrorCode::InvalidEncoding),
            None,
        ),
    }
}

fn uint(j: Option<&JsonValue>) -> Option<u64> {
    match j {
        Some(JsonValue::Int(v)) => u64::try_from(*v).ok(),
        _ => None,
    }
}

fn instant(j: Option<&JsonValue>) -> Option<Instant> {
    match j {
        Some(JsonValue::Int(v)) => Instant::new(*v),
        _ => None,
    }
}

fn ident(j: Option<&JsonValue>) -> Option<Identifier<'_>> {
    match j {
        Some(JsonValue::Str(s)) => Identifier::new(s.as_str()),
        _ => None,
    }
}

fn ident_list(
    j: Option<&JsonValue>,
    absent_is_empty: bool,
    max_list: usize,
) -> Result<Option<Vec<Identifier<'_>>>, SdkError> {
    match j {
        None if absent_is_empty => Ok(Some(Vec::new())),
        Some(JsonValue::Array(items)) => {
            check_list_len(items.len(), max_list)?;
            Ok(items.iter().map(|i| ident(Some(i))).collect())
        }
        _ => Ok(None),
    }
}

fn checked_obj<'a>(input: Option<&'a JsonValue>, keys: &[&str]) -> Option<&'a JsonValue> {
    input.filter(|v| v.has_only_keys(keys))
}

struct DecodedArithmetic {
    ratings: Vec<i64>,
    threshold: i64,
    minimum_count: i64,
}

fn decode_r0(
    input: Option<&JsonValue>,
    max_list: usize,
) -> Result<Option<DecodedArithmetic>, SdkError> {
    let Some(input) = checked_obj(input, &["ratings", "threshold", "minimum_count"]) else {
        return Ok(None);
    };
    let Some(items) = input.get("ratings").and_then(JsonValue::as_array) else {
        return Ok(None);
    };
    check_list_len(items.len(), max_list)?;
    let (Some(threshold), Some(minimum_count)) = (
        input.get("threshold").and_then(JsonValue::as_int),
        input.get("minimum_count").and_then(JsonValue::as_int),
    ) else {
        return Ok(None);
    };
    if !(SCALE_MIN..=SCALE_MAX).contains(&threshold)
        || minimum_count < 1
        || !matches!(u64::try_from(items.len()), Ok(n) if n <= MOCK_MAX_N)
    {
        return Ok(None);
    }
    let Some(ratings): Option<Vec<i64>> = items
        .iter()
        .map(|i| i.as_int().filter(|r| (SCALE_MIN..=SCALE_MAX).contains(r)))
        .collect()
    else {
        return Ok(None);
    };
    Ok(Some(DecodedArithmetic {
        ratings,
        threshold,
        minimum_count,
    }))
}

fn eval_r0(input: Option<&JsonValue>, max_list: usize) -> Result<Option<Outcome>, SdkError> {
    Ok(decode_r0(input, max_list)?.map(|a| evaluate(&a.ratings, a.threshold, a.minimum_count)))
}

struct DecodedVersion<'a> {
    local_major: u64,
    known: Vec<Identifier<'a>>,
    msg_major: u64,
    msg_minor: u64,
    critical: Vec<Identifier<'a>>,
}

fn decode_p06(
    input: Option<&JsonValue>,
    max_list: usize,
) -> Result<Option<DecodedVersion<'_>>, SdkError> {
    let Some(input) = checked_obj(input, &["local", "message"]) else {
        return Ok(None);
    };
    let (Some(local), Some(message)) = (
        checked_obj(input.get("local"), &["major", "known_critical"]),
        checked_obj(input.get("message"), &["major", "minor", "critical"]),
    ) else {
        return Ok(None);
    };
    let Some(known) = ident_list(local.get("known_critical"), true, max_list)? else {
        return Ok(None);
    };
    let Some(critical) = ident_list(message.get("critical"), false, max_list)? else {
        return Ok(None);
    };
    let (Some(local_major), Some(msg_major), Some(msg_minor)) = (
        uint(local.get("major")),
        uint(message.get("major")),
        uint(message.get("minor")),
    ) else {
        return Ok(None);
    };
    Ok(Some(DecodedVersion {
        local_major,
        known,
        msg_major,
        msg_minor,
        critical,
    }))
}

fn eval_p06(input: Option<&JsonValue>, max_list: usize) -> Result<Option<Outcome>, SdkError> {
    Ok(decode_p06(input, max_list)?.map(|v| {
        check_version_gate(
            &LocalVersion::new(v.local_major, &v.known),
            &MessageVersion::new(v.msg_major, v.msg_minor, &v.critical),
        )
    }))
}

struct DecodedPolicyBinding<'a> {
    v_pol: Identifier<'a>,
    v_dom: Identifier<'a>,
    v_aud: Identifier<'a>,
    suites: Vec<Identifier<'a>>,
    presented: PresentedBinding<'a>,
}

fn decode_p02_policy(
    input: Option<&JsonValue>,
    max_list: usize,
) -> Result<Option<DecodedPolicyBinding<'_>>, SdkError> {
    let Some(input) = checked_obj(input, &["verifier", "presentation"]) else {
        return Ok(None);
    };
    let (Some(v), Some(p)) = (
        checked_obj(
            input.get("verifier"),
            &["policy_id", "domain_id", "allowed_suites", "audience_id"],
        ),
        checked_obj(
            input.get("presentation"),
            &["policy_id", "domain_id", "suite_id", "audience_id"],
        ),
    ) else {
        return Ok(None);
    };
    let Some(suites) = ident_list(v.get("allowed_suites"), false, max_list)? else {
        return Ok(None);
    };
    let (
        Some(v_pol),
        Some(v_dom),
        Some(v_aud),
        Some(p_pol),
        Some(p_dom),
        Some(p_suite),
        Some(p_aud),
    ) = (
        ident(v.get("policy_id")),
        ident(v.get("domain_id")),
        ident(v.get("audience_id")),
        ident(p.get("policy_id")),
        ident(p.get("domain_id")),
        ident(p.get("suite_id")),
        ident(p.get("audience_id")),
    )
    else {
        return Ok(None);
    };
    Ok(Some(DecodedPolicyBinding {
        v_pol,
        v_dom,
        v_aud,
        suites,
        presented: PresentedBinding::new(p_pol, p_dom, p_suite, p_aud),
    }))
}

fn eval_p02_policy(
    input: Option<&JsonValue>,
    max_list: usize,
) -> Result<Option<Outcome>, SdkError> {
    Ok(decode_p02_policy(input, max_list)?.map(|p| {
        check_policy_binding(
            &VerifierPolicy::new(p.v_pol, p.v_dom, p.v_aud, &p.suites),
            &p.presented,
        )
    }))
}

struct SeenList<'a>(&'a [Identifier<'a>]);

impl ChallengeStore for SeenList<'_> {
    fn has_seen(&self, challenge: Identifier<'_>) -> bool {
        self.0.iter().any(|s| s.as_str() == challenge.as_str())
    }
}

struct DecodedFreshness<'a> {
    now: Instant,
    max_snapshot_age: u64,
    presentation: Presentation<'a>,
    seen: Vec<Identifier<'a>>,
}

fn decode_p02_freshness(
    input: Option<&JsonValue>,
    max_list: usize,
) -> Result<Option<DecodedFreshness<'_>>, SdkError> {
    let Some(input) = checked_obj(input, &["now", "verifier", "presentation"]) else {
        return Ok(None);
    };
    let (Some(v), Some(p)) = (
        checked_obj(
            input.get("verifier"),
            &["max_snapshot_age", "seen_challenges"],
        ),
        checked_obj(
            input.get("presentation"),
            &["issued_at", "expires_at", "snapshot_time", "challenge_id"],
        ),
    ) else {
        return Ok(None);
    };
    let Some(seen) = ident_list(v.get("seen_challenges"), false, max_list)? else {
        return Ok(None);
    };
    let (Some(now), Some(max_snapshot_age), Some(iat), Some(exp), Some(snap), Some(cid)) = (
        instant(input.get("now")),
        uint(v.get("max_snapshot_age")),
        instant(p.get("issued_at")),
        instant(p.get("expires_at")),
        instant(p.get("snapshot_time")),
        ident(p.get("challenge_id")),
    ) else {
        return Ok(None);
    };
    let Some(presentation) = Presentation::new(iat, exp, snap, cid) else {
        return Ok(None);
    };
    Ok(Some(DecodedFreshness {
        now,
        max_snapshot_age,
        presentation,
        seen,
    }))
}

fn eval_p02_freshness(
    input: Option<&JsonValue>,
    max_list: usize,
) -> Result<Option<Outcome>, SdkError> {
    Ok(decode_p02_freshness(input, max_list)?.map(|f| {
        check_freshness(
            f.now,
            &f.presentation,
            f.max_snapshot_age,
            &SeenList(&f.seen),
        )
    }))
}

fn decode_p05(
    input: Option<&JsonValue>,
    max_list: usize,
) -> Result<Option<(&str, Vec<&str>)>, SdkError> {
    let Some(input) = checked_obj(input, &["machine", "events"]) else {
        return Ok(None);
    };
    let (Some(machine), Some(items)) = (
        input.get("machine").and_then(JsonValue::as_str),
        input.get("events").and_then(JsonValue::as_array),
    ) else {
        return Ok(None);
    };
    check_list_len(items.len(), max_list)?;
    let Some(tokens): Option<Vec<&str>> = items.iter().map(JsonValue::as_str).collect() else {
        return Ok(None);
    };
    Ok(Some((machine, tokens)))
}

fn eval_p05(
    input: Option<&JsonValue>,
    max_list: usize,
) -> Result<(VerifierStatus, Option<SdkErrorCode>, Option<String>), SdkError> {
    let encoding_err = (
        VerifierStatus::Invalid,
        Some(SdkErrorCode::InvalidEncoding),
        None,
    );
    let Some((machine, tokens)) = decode_p05(input, max_list)? else {
        return Ok(encoding_err);
    };
    let res = match machine {
        "authorization" => replay_core::<Authorization>(&tokens),
        "contribution" => replay_core::<Contribution>(&tokens),
        _ => return Ok(encoding_err),
    };
    Ok((res.status, res.reason, res.final_state))
}

fn lifecycle_outcome_for<M: Machine>(tokens: &[&str]) -> Option<Outcome> {
    let events = parse_events::<M>(tokens).ok()?;
    Some(match replay::<M>(&events) {
        Ok(_) => Outcome::new(Status::Continue, None),
        Err(e) => Outcome::invalid(e.reason()),
    })
}

fn eval_p05_outcome(input: &JsonValue, max_list: usize) -> Result<Option<Outcome>, SdkError> {
    let Some((machine, tokens)) = decode_p05(Some(input), max_list)? else {
        return Ok(None);
    };
    Ok(match machine {
        "authorization" => lifecycle_outcome_for::<Authorization>(&tokens),
        "contribution" => lifecycle_outcome_for::<Contribution>(&tokens),
        _ => None,
    })
}

fn eval_p10_pipeline(
    input: Option<&JsonValue>,
    max_list: usize,
) -> Result<Option<Outcome>, SdkError> {
    let Some(input) = checked_obj(
        input,
        &["version", "policy", "freshness", "lifecycle", "arithmetic"],
    ) else {
        return Ok(None);
    };
    let Some(ver) = decode_p06(input.get("version"), max_list)? else {
        return Ok(None);
    };
    let Some(pol) = decode_p02_policy(input.get("policy"), max_list)? else {
        return Ok(None);
    };
    let Some(fresh) = decode_p02_freshness(input.get("freshness"), max_list)? else {
        return Ok(None);
    };

    let mut lifecycle_outcomes = Vec::new();
    if let Some(lc_json) = input.get("lifecycle") {
        let Some(entries) = lc_json.as_array() else {
            return Ok(None);
        };
        check_list_len(entries.len(), max_list)?;
        for entry in entries {
            let Some(outcome) = eval_p05_outcome(entry, max_list)? else {
                return Ok(None);
            };
            lifecycle_outcomes.push(outcome);
        }
    }

    let Some(arith) = decode_r0(input.get("arithmetic"), max_list)? else {
        return Ok(None);
    };

    let verifier_input = VerifierGateInput {
        local_version: LocalVersion::new(ver.local_major, &ver.known),
        message_version: MessageVersion::new(ver.msg_major, ver.msg_minor, &ver.critical),
        verifier_policy: VerifierPolicy::new(pol.v_pol, pol.v_dom, pol.v_aud, &pol.suites),
        presented_binding: pol.presented,
        now: fresh.now,
        presentation: fresh.presentation,
        max_snapshot_age: fresh.max_snapshot_age,
    };

    Ok(Some(check_noncrypto_pipeline(
        &verifier_input,
        &SeenList(&fresh.seen),
        lifecycle_outcomes,
        || evaluate(&arith.ratings, arith.threshold, arith.minimum_count),
    )))
}

fn eval_cr_com_retention_opt(input: Option<&JsonValue>) -> Option<(Outcome, Option<&'static str>)> {
    let input = input?;
    if !input.has_only_keys(&[
        "record_class",
        "policy",
        "sent_at",
        "read_at",
        "now",
        "requested_action",
    ]) {
        return None;
    }
    let JsonValue::Str(rc_str) = input.get("record_class")? else {
        return None;
    };
    let record_class = RecordClass::parse_label(rc_str.as_str())?;

    let JsonValue::Str(act_str) = input.get("requested_action")? else {
        return None;
    };
    let requested_action = RetentionAction::parse_label(act_str.as_str())?;

    let JsonValue::Int(sent_at) = input.get("sent_at")? else {
        return None;
    };
    let JsonValue::Int(now) = input.get("now")? else {
        return None;
    };
    let read_at = match input.get("read_at") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Int(r)) => Some(*r),
        Some(_) => return None,
    };

    let policy_obj = input.get("policy")?;
    let JsonValue::Str(mode) = policy_obj.get("mode")? else {
        return None;
    };
    let policy = match mode.as_str() {
        "no_expiry" => {
            if !policy_obj.has_only_keys(&["mode"]) {
                return None;
            }
            ExpiryPolicy::NoExpiry
        }
        "after_send" => {
            if !policy_obj.has_only_keys(&["mode", "ttl"]) {
                return None;
            }
            let JsonValue::Int(ttl) = policy_obj.get("ttl")? else {
                return None;
            };
            ExpiryPolicy::AfterSend { ttl: *ttl }
        }
        "after_read" => {
            if !policy_obj.has_only_keys(&["mode", "ttl"]) {
                return None;
            }
            let JsonValue::Int(ttl) = policy_obj.get("ttl")? else {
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

fn eval_cr_com_retention(
    input: Option<&JsonValue>,
) -> (VerifierStatus, Option<SdkErrorCode>, Option<String>) {
    match eval_cr_com_retention_opt(input) {
        Some((outcome, state)) => (
            VerifierStatus::from_core_status(outcome.status),
            outcome.reason.map(SdkErrorCode::from_core_reason),
            state.map(str::to_owned),
        ),
        None => (
            VerifierStatus::Invalid,
            Some(SdkErrorCode::InvalidEncoding),
            None,
        ),
    }
}

fn eval_p11_diversity(
    input: Option<&JsonValue>,
    max_list: usize,
) -> Result<Option<Outcome>, SdkError> {
    let Some(input) = input else {
        return Ok(None);
    };
    if !input.has_only_keys(&["policy", "contributions"]) {
        return Ok(None);
    }
    let Some(pol_obj) = input.get("policy") else {
        return Ok(None);
    };
    if !pol_obj.has_only_keys(&[
        "min_unique_counterparties",
        "repeat_k",
        "min_repeat_counterparties",
        "per_counterparty_cap",
        "min_saturated_depth",
        "min_total_ratings",
    ]) {
        return Ok(None);
    }
    let (
        Some(JsonValue::Int(min_unique_counterparties)),
        Some(JsonValue::Int(repeat_k)),
        Some(JsonValue::Int(min_repeat_counterparties)),
        Some(JsonValue::Int(per_counterparty_cap)),
        Some(JsonValue::Int(min_saturated_depth)),
        Some(JsonValue::Int(min_total_ratings)),
    ) = (
        pol_obj.get("min_unique_counterparties"),
        pol_obj.get("repeat_k"),
        pol_obj.get("min_repeat_counterparties"),
        pol_obj.get("per_counterparty_cap"),
        pol_obj.get("min_saturated_depth"),
        pol_obj.get("min_total_ratings"),
    )
    else {
        return Ok(None);
    };
    let policy = DiversityPolicy {
        min_unique_counterparties: *min_unique_counterparties,
        repeat_k: *repeat_k,
        min_repeat_counterparties: *min_repeat_counterparties,
        per_counterparty_cap: *per_counterparty_cap,
        min_saturated_depth: *min_saturated_depth,
        min_total_ratings: *min_total_ratings,
    };

    let Some(JsonValue::Array(items)) = input.get("contributions") else {
        return Ok(None);
    };
    check_list_len(items.len(), max_list)?;

    let mut contributions = Vec::with_capacity(items.len());
    for item in items {
        if !item.has_only_keys(&["counterparty_id", "rating", "provenance"]) {
            return Ok(None);
        }
        let Some(JsonValue::Str(counterparty_id)) = item.get("counterparty_id") else {
            return Ok(None);
        };
        let Some(JsonValue::Int(rating)) = item.get("rating") else {
            return Ok(None);
        };
        let Some(JsonValue::Str(prov_str)) = item.get("provenance") else {
            return Ok(None);
        };
        let Some(provenance) = Provenance::parse_label(prov_str.as_str()) else {
            return Ok(None);
        };
        contributions.push(DiversityContribution {
            counterparty_id: counterparty_id.as_str(),
            rating: *rating,
            provenance,
        });
    }

    Ok(Some(evaluate_diversity(&contributions, &policy).outcome))
}

fn eval_p13_claim_scope(
    input: Option<&JsonValue>,
    max_list: usize,
) -> Result<Option<Outcome>, SdkError> {
    let Some(input) = input else {
        return Ok(None);
    };
    if !input.has_only_keys(&["declared", "contributions"]) {
        return Ok(None);
    }
    let Some(decl_obj) = input.get("declared") else {
        return Ok(None);
    };
    if !decl_obj.has_only_keys(&[
        "domain_id",
        "policy_id",
        "epoch_id",
        "accepted_issuers",
        "expected_count",
        "expected_digest",
    ]) {
        return Ok(None);
    }
    let (
        Some(JsonValue::Str(domain_id)),
        Some(JsonValue::Str(policy_id)),
        Some(JsonValue::Str(epoch_id)),
        Some(JsonValue::Array(issuer_items)),
        Some(JsonValue::Int(expected_count)),
        Some(JsonValue::Str(expected_digest)),
    ) = (
        decl_obj.get("domain_id"),
        decl_obj.get("policy_id"),
        decl_obj.get("epoch_id"),
        decl_obj.get("accepted_issuers"),
        decl_obj.get("expected_count"),
        decl_obj.get("expected_digest"),
    )
    else {
        return Ok(None);
    };
    check_list_len(issuer_items.len(), max_list)?;
    let mut accepted_issuers = Vec::with_capacity(issuer_items.len());
    for item in issuer_items {
        let JsonValue::Str(s) = item else {
            return Ok(None);
        };
        accepted_issuers.push(s.as_str());
    }
    let declared = ClaimScopeDeclared {
        domain_id: domain_id.as_str(),
        policy_id: policy_id.as_str(),
        epoch_id: epoch_id.as_str(),
        accepted_issuers: &accepted_issuers,
        expected_count: *expected_count,
        expected_digest: expected_digest.as_str(),
    };

    let Some(JsonValue::Array(items)) = input.get("contributions") else {
        return Ok(None);
    };
    check_list_len(items.len(), max_list)?;
    let mut contributions = Vec::with_capacity(items.len());
    for item in items {
        if !item.has_only_keys(&[
            "domain_id",
            "policy_id",
            "epoch_id",
            "issuer_id",
            "auth_ref",
            "provenance",
            "contribution_digest",
        ]) {
            return Ok(None);
        }
        let (
            Some(JsonValue::Str(c_domain)),
            Some(JsonValue::Str(c_policy)),
            Some(JsonValue::Str(c_epoch)),
            Some(JsonValue::Str(issuer_id)),
            Some(JsonValue::Str(auth_ref)),
            Some(JsonValue::Str(prov_str)),
            Some(JsonValue::Str(contribution_digest)),
        ) = (
            item.get("domain_id"),
            item.get("policy_id"),
            item.get("epoch_id"),
            item.get("issuer_id"),
            item.get("auth_ref"),
            item.get("provenance"),
            item.get("contribution_digest"),
        )
        else {
            return Ok(None);
        };
        let Some(provenance) = Provenance::parse_label(prov_str.as_str()) else {
            return Ok(None);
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

    Ok(Some(
        evaluate_claim_scope(&declared, &contributions).outcome,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_rejects_unknown_member() {
        let status = |json: &str| {
            let input = parse_strict(json).ok()?;
            eval_p05(Some(&input), 8).ok().map(|verdict| verdict.0)
        };
        assert_eq!(
            status(r#"{"machine":"authorization","events":["issued"]}"#),
            Some(VerifierStatus::Continue)
        );
        assert_eq!(
            status(r#"{"machine":"authorization","events":["issued"],"epoch":1}"#),
            Some(VerifierStatus::Invalid)
        );
    }
}
