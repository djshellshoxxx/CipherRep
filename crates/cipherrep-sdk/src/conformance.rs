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
    DiversityContribution, DiversityPolicy, MOCK_MAX_N, Provenance, SCALE_MAX, SCALE_MIN, evaluate,
    evaluate_diversity,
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

fn only_keys(obj: &JsonValue, allowed: &[&str]) -> bool {
    match obj {
        JsonValue::Object(members) => members.iter().all(|(k, _)| allowed.contains(&k.as_str())),
        _ => false,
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

fn eval_r0(input: Option<&JsonValue>, max_list: usize) -> Result<Option<Outcome>, SdkError> {
    let Some(input) = input else {
        return Ok(None);
    };
    if !only_keys(input, &["ratings", "threshold", "minimum_count"]) {
        return Ok(None);
    }
    let Some(JsonValue::Array(items)) = input.get("ratings") else {
        return Ok(None);
    };
    check_list_len(items.len(), max_list)?;
    let Some(JsonValue::Int(threshold)) = input.get("threshold") else {
        return Ok(None);
    };
    let Some(JsonValue::Int(minimum_count)) = input.get("minimum_count") else {
        return Ok(None);
    };
    let mut ratings = Vec::with_capacity(items.len());
    for item in items {
        let JsonValue::Int(r) = item else {
            return Ok(None);
        };
        ratings.push(*r);
    }
    Ok(Some(evaluate(&ratings, *threshold, *minimum_count)))
}

fn eval_p06(input: Option<&JsonValue>, max_list: usize) -> Result<Option<Outcome>, SdkError> {
    let Some(input) = input else {
        return Ok(None);
    };
    if !only_keys(input, &["local", "message"]) {
        return Ok(None);
    }
    let Some(local) = input.get("local") else {
        return Ok(None);
    };
    let Some(message) = input.get("message") else {
        return Ok(None);
    };
    if !(only_keys(local, &["major", "known_critical"])
        && only_keys(message, &["major", "minor", "critical"]))
    {
        return Ok(None);
    }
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
    let local_v = LocalVersion::new(local_major, &known);
    let msg_v = MessageVersion::new(msg_major, msg_minor, &critical);
    Ok(Some(check_version_gate(&local_v, &msg_v)))
}

fn eval_p02_policy(
    input: Option<&JsonValue>,
    max_list: usize,
) -> Result<Option<Outcome>, SdkError> {
    let Some(input) = input else {
        return Ok(None);
    };
    if !only_keys(input, &["verifier", "presentation"]) {
        return Ok(None);
    }
    let Some(v) = input.get("verifier") else {
        return Ok(None);
    };
    let Some(p) = input.get("presentation") else {
        return Ok(None);
    };
    if !(only_keys(
        v,
        &["policy_id", "domain_id", "allowed_suites", "audience_id"],
    ) && only_keys(p, &["policy_id", "domain_id", "suite_id", "audience_id"]))
    {
        return Ok(None);
    }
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
    let verifier = VerifierPolicy::new(v_pol, v_dom, v_aud, &suites);
    let presented = PresentedBinding::new(p_pol, p_dom, p_suite, p_aud);
    Ok(Some(check_policy_binding(&verifier, &presented)))
}

struct SeenList<'a>(&'a [Identifier<'a>]);

impl ChallengeStore for SeenList<'_> {
    fn has_seen(&self, challenge: Identifier<'_>) -> bool {
        self.0.iter().any(|s| s.as_str() == challenge.as_str())
    }
}

fn eval_p02_freshness(
    input: Option<&JsonValue>,
    max_list: usize,
) -> Result<Option<Outcome>, SdkError> {
    let Some(input) = input else {
        return Ok(None);
    };
    if !only_keys(input, &["now", "verifier", "presentation"]) {
        return Ok(None);
    }
    let Some(v) = input.get("verifier") else {
        return Ok(None);
    };
    let Some(p) = input.get("presentation") else {
        return Ok(None);
    };
    if !(only_keys(v, &["max_snapshot_age", "seen_challenges"])
        && only_keys(
            p,
            &["issued_at", "expires_at", "snapshot_time", "challenge_id"],
        ))
    {
        return Ok(None);
    }
    let Some(seen) = ident_list(v.get("seen_challenges"), false, max_list)? else {
        return Ok(None);
    };
    let (Some(now), Some(max_age), Some(iat), Some(exp), Some(snap), Some(cid)) = (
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
    Ok(Some(check_freshness(
        now,
        &presentation,
        max_age,
        &SeenList(&seen),
    )))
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
    let Some(input) = input else {
        return Ok(encoding_err);
    };
    if !only_keys(input, &["machine", "events"]) {
        return Ok(encoding_err);
    }
    let Some(JsonValue::Str(machine)) = input.get("machine") else {
        return Ok(encoding_err);
    };
    let Some(JsonValue::Array(items)) = input.get("events") else {
        return Ok(encoding_err);
    };
    check_list_len(items.len(), max_list)?;
    let mut tokens = Vec::with_capacity(items.len());
    for item in items {
        let JsonValue::Str(s) = item else {
            return Ok(encoding_err);
        };
        tokens.push(s.as_str());
    }
    let res = match machine.as_str() {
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
    let Some(JsonValue::Str(machine)) = input.get("machine") else {
        return Ok(None);
    };
    let Some(JsonValue::Array(items)) = input.get("events") else {
        return Ok(None);
    };
    check_list_len(items.len(), max_list)?;
    let mut tokens = Vec::with_capacity(items.len());
    for item in items {
        let JsonValue::Str(s) = item else {
            return Ok(None);
        };
        tokens.push(s.as_str());
    }
    Ok(match machine.as_str() {
        "authorization" => lifecycle_outcome_for::<Authorization>(&tokens),
        "contribution" => lifecycle_outcome_for::<Contribution>(&tokens),
        _ => None,
    })
}

fn eval_p10_pipeline(
    input: Option<&JsonValue>,
    max_list: usize,
) -> Result<Option<Outcome>, SdkError> {
    let Some(input) = input else {
        return Ok(None);
    };
    if !only_keys(
        input,
        &["version", "policy", "freshness", "lifecycle", "arithmetic"],
    ) {
        return Ok(None);
    }

    // 1. Decode version (P06)
    let Some(version) = input.get("version") else {
        return Ok(None);
    };
    if !only_keys(version, &["local", "message"]) {
        return Ok(None);
    }
    let Some(local) = version.get("local") else {
        return Ok(None);
    };
    if !only_keys(local, &["major", "known_critical"]) {
        return Ok(None);
    }
    let Some(message) = version.get("message") else {
        return Ok(None);
    };
    if !only_keys(message, &["major", "minor", "critical"]) {
        return Ok(None);
    }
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

    // 2. Decode policy binding (P02)
    let Some(policy) = input.get("policy") else {
        return Ok(None);
    };
    if !only_keys(policy, &["verifier", "presentation"]) {
        return Ok(None);
    }
    let Some(pv) = policy.get("verifier") else {
        return Ok(None);
    };
    if !only_keys(
        pv,
        &["policy_id", "domain_id", "allowed_suites", "audience_id"],
    ) {
        return Ok(None);
    }
    let Some(pp) = policy.get("presentation") else {
        return Ok(None);
    };
    if !only_keys(pp, &["policy_id", "domain_id", "suite_id", "audience_id"]) {
        return Ok(None);
    }
    let Some(suites) = ident_list(pv.get("allowed_suites"), false, max_list)? else {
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
        ident(pv.get("policy_id")),
        ident(pv.get("domain_id")),
        ident(pv.get("audience_id")),
        ident(pp.get("policy_id")),
        ident(pp.get("domain_id")),
        ident(pp.get("suite_id")),
        ident(pp.get("audience_id")),
    )
    else {
        return Ok(None);
    };
    let verifier_policy = VerifierPolicy::new(v_pol, v_dom, v_aud, &suites);
    let presented_binding = PresentedBinding::new(p_pol, p_dom, p_suite, p_aud);

    // 3. Decode freshness (P02)
    let Some(freshness) = input.get("freshness") else {
        return Ok(None);
    };
    if !only_keys(freshness, &["now", "verifier", "presentation"]) {
        return Ok(None);
    }
    let Some(fv) = freshness.get("verifier") else {
        return Ok(None);
    };
    if !only_keys(fv, &["max_snapshot_age", "seen_challenges"]) {
        return Ok(None);
    }
    let Some(fp) = freshness.get("presentation") else {
        return Ok(None);
    };
    if !only_keys(
        fp,
        &["issued_at", "expires_at", "snapshot_time", "challenge_id"],
    ) {
        return Ok(None);
    }
    let Some(seen) = ident_list(fv.get("seen_challenges"), false, max_list)? else {
        return Ok(None);
    };
    let (Some(now), Some(max_snapshot_age), Some(iat), Some(exp), Some(snap), Some(cid)) = (
        instant(freshness.get("now")),
        uint(fv.get("max_snapshot_age")),
        instant(fp.get("issued_at")),
        instant(fp.get("expires_at")),
        instant(fp.get("snapshot_time")),
        ident(fp.get("challenge_id")),
    ) else {
        return Ok(None);
    };
    let Some(presentation) = Presentation::new(iat, exp, snap, cid) else {
        return Ok(None);
    };

    // 4. Decode optional lifecycle preconditions (P05) before executing any gate
    let mut lifecycle_outcomes = Vec::new();
    if let Some(lc_json) = input.get("lifecycle") {
        let JsonValue::Array(entries) = lc_json else {
            return Ok(None);
        };
        check_list_len(entries.len(), max_list)?;
        for entry in entries {
            if !only_keys(entry, &["machine", "events"]) {
                return Ok(None);
            }
            let Some(outcome) = eval_p05_outcome(entry, max_list)? else {
                return Ok(None);
            };
            lifecycle_outcomes.push(outcome);
        }
    }

    // 5. Decode arithmetic (R0) including encoding bounds before running gates
    let Some(arith) = input.get("arithmetic") else {
        return Ok(None);
    };
    if !only_keys(arith, &["ratings", "threshold", "minimum_count"]) {
        return Ok(None);
    }
    let Some(JsonValue::Array(items)) = arith.get("ratings") else {
        return Ok(None);
    };
    check_list_len(items.len(), max_list)?;
    let Some(JsonValue::Int(threshold)) = arith.get("threshold") else {
        return Ok(None);
    };
    let Some(JsonValue::Int(minimum_count)) = arith.get("minimum_count") else {
        return Ok(None);
    };
    if !(SCALE_MIN..=SCALE_MAX).contains(threshold) || *minimum_count < 1 {
        return Ok(None);
    }
    let Ok(n) = u64::try_from(items.len()) else {
        return Ok(None);
    };
    if n > MOCK_MAX_N {
        return Ok(None);
    }
    let mut ratings = Vec::with_capacity(items.len());
    for item in items {
        let JsonValue::Int(r) = item else {
            return Ok(None);
        };
        if !(SCALE_MIN..=SCALE_MAX).contains(r) {
            return Ok(None);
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

    Ok(Some(check_noncrypto_pipeline(
        &verifier_input,
        &SeenList(&seen),
        lifecycle_outcomes,
        || evaluate(&ratings, *threshold, *minimum_count),
    )))
}

fn eval_cr_com_retention_opt(input: Option<&JsonValue>) -> Option<(Outcome, Option<&'static str>)> {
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
            if !only_keys(policy_obj, &["mode"]) {
                return None;
            }
            ExpiryPolicy::NoExpiry
        }
        "after_send" => {
            if !only_keys(policy_obj, &["mode", "ttl"]) {
                return None;
            }
            let JsonValue::Int(ttl) = policy_obj.get("ttl")? else {
                return None;
            };
            ExpiryPolicy::AfterSend { ttl: *ttl }
        }
        "after_read" => {
            if !only_keys(policy_obj, &["mode", "ttl"]) {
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
    if !only_keys(input, &["policy", "contributions"]) {
        return Ok(None);
    }
    let Some(pol_obj) = input.get("policy") else {
        return Ok(None);
    };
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
        if !only_keys(item, &["counterparty_id", "rating", "provenance"]) {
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
