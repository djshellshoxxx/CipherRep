//! Noncryptographic conformance fixture evaluation over the Rust domain crates.
//!
//! Pure: parses caller-supplied fixture JSON text (no filesystem I/O) and
//! produces the exact `(status, reason, final_state)` verdict matching
//! `cipherrep-conformance` across all seven v0 profiles:
//! `R0-arithmetic`, `P06-version-gate`, `P02-policy-binding`,
//! `P02-freshness`, `P05-lifecycle`, `P10-pipeline`, and `CR-COM-retention`.

use cipherrep_lifecycle::{
    Authorization, Contribution, ExpiryPolicy, Machine, RecordClass, RetentionAction,
    evaluate_retention, parse_events, replay,
};
use cipherrep_reputation::{MOCK_MAX_N, SCALE_MAX, SCALE_MIN, evaluate};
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
];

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

    let fixture_id = match doc.get("fixture_id") {
        Some(JsonValue::Str(s)) if !s.is_empty() => s.clone(),
        _ => "unnamed-fixture".to_owned(),
    };

    let input = doc.get("input");
    let (status, reason, final_state) = match effective_profile {
        "R0-arithmetic" => map_outcome(eval_r0(input)),
        "P06-version-gate" => map_outcome(eval_p06(input)),
        "P02-policy-binding" => map_outcome(eval_p02_policy(input)),
        "P02-freshness" => map_outcome(eval_p02_freshness(input)),
        "P05-lifecycle" => eval_p05(input),
        "P10-pipeline" => map_outcome(eval_p10_pipeline(input)),
        "CR-COM-retention" => eval_cr_com_retention(input),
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

fn ident_list(j: Option<&JsonValue>, absent_is_empty: bool) -> Option<Vec<Identifier<'_>>> {
    match j {
        None if absent_is_empty => Some(Vec::new()),
        Some(JsonValue::Array(items)) => items.iter().map(|i| ident(Some(i))).collect(),
        _ => None,
    }
}

fn eval_r0(input: Option<&JsonValue>) -> Option<Outcome> {
    let input = input?;
    let JsonValue::Array(items) = input.get("ratings")? else {
        return None;
    };
    let JsonValue::Int(threshold) = input.get("threshold")? else {
        return None;
    };
    let JsonValue::Int(minimum_count) = input.get("minimum_count")? else {
        return None;
    };
    let mut ratings = Vec::with_capacity(items.len());
    for item in items {
        let JsonValue::Int(r) = item else {
            return None;
        };
        ratings.push(*r);
    }
    Some(evaluate(&ratings, *threshold, *minimum_count))
}

fn eval_p06(input: Option<&JsonValue>) -> Option<Outcome> {
    let input = input?;
    let local = input.get("local")?;
    let message = input.get("message")?;
    let local_major = uint(local.get("major"))?;
    let known = ident_list(local.get("known_critical"), true)?;
    let msg_major = uint(message.get("major"))?;
    let msg_minor = uint(message.get("minor"))?;
    let critical = ident_list(message.get("critical"), true)?;
    let local_v = LocalVersion::new(local_major, &known);
    let msg_v = MessageVersion::new(msg_major, msg_minor, &critical);
    Some(check_version_gate(&local_v, &msg_v))
}

fn eval_p02_policy(input: Option<&JsonValue>) -> Option<Outcome> {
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

struct SeenList<'a>(&'a [Identifier<'a>]);

impl ChallengeStore for SeenList<'_> {
    fn has_seen(&self, challenge: Identifier<'_>) -> bool {
        self.0.iter().any(|s| s.as_str() == challenge.as_str())
    }
}

fn eval_p02_freshness(input: Option<&JsonValue>) -> Option<Outcome> {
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
        &SeenList(&seen),
    ))
}

fn eval_p05(input: Option<&JsonValue>) -> (VerifierStatus, Option<SdkErrorCode>, Option<String>) {
    let encoding_err = (
        VerifierStatus::Invalid,
        Some(SdkErrorCode::InvalidEncoding),
        None,
    );
    let Some(input) = input else {
        return encoding_err;
    };
    let Some(JsonValue::Str(machine)) = input.get("machine") else {
        return encoding_err;
    };
    let Some(JsonValue::Array(items)) = input.get("events") else {
        return encoding_err;
    };
    let mut tokens = Vec::with_capacity(items.len());
    for item in items {
        let JsonValue::Str(s) = item else {
            return encoding_err;
        };
        tokens.push(s.as_str());
    }
    let res = match machine.as_str() {
        "authorization" => replay_core::<Authorization>(&tokens),
        "contribution" => replay_core::<Contribution>(&tokens),
        _ => return encoding_err,
    };
    (res.status, res.reason, res.final_state)
}

fn lifecycle_outcome_for<M: Machine>(tokens: &[&str]) -> Option<Outcome> {
    let events = parse_events::<M>(tokens).ok()?;
    Some(match replay::<M>(&events) {
        Ok(_) => Outcome::new(Status::Continue, None),
        Err(e) => Outcome::invalid(e.reason()),
    })
}

fn eval_p05_outcome(input: &JsonValue) -> Option<Outcome> {
    let JsonValue::Str(machine) = input.get("machine")? else {
        return None;
    };
    let JsonValue::Array(items) = input.get("events")? else {
        return None;
    };
    let mut tokens = Vec::with_capacity(items.len());
    for item in items {
        let JsonValue::Str(s) = item else {
            return None;
        };
        tokens.push(s.as_str());
    }
    match machine.as_str() {
        "authorization" => lifecycle_outcome_for::<Authorization>(&tokens),
        "contribution" => lifecycle_outcome_for::<Contribution>(&tokens),
        _ => None,
    }
}

fn eval_p10_pipeline(input: Option<&JsonValue>) -> Option<Outcome> {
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

    // 4. Decode optional lifecycle preconditions (P05) before executing any gate
    let mut lifecycle_outcomes = Vec::new();
    if let Some(lc_json) = input.get("lifecycle") {
        let JsonValue::Array(entries) = lc_json else {
            return None;
        };
        for entry in entries {
            if !only_keys(entry, &["machine", "events"]) {
                return None;
            }
            lifecycle_outcomes.push(eval_p05_outcome(entry)?);
        }
    }

    // 5. Decode arithmetic (R0) including encoding bounds before running gates
    let arith = input.get("arithmetic")?;
    if !only_keys(arith, &["ratings", "threshold", "minimum_count"]) {
        return None;
    }
    let JsonValue::Array(items) = arith.get("ratings")? else {
        return None;
    };
    let JsonValue::Int(threshold) = arith.get("threshold")? else {
        return None;
    };
    let JsonValue::Int(minimum_count) = arith.get("minimum_count")? else {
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
        let JsonValue::Int(r) = item else {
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
        &SeenList(&seen),
        lifecycle_outcomes,
        || evaluate(&ratings, *threshold, *minimum_count),
    ))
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
