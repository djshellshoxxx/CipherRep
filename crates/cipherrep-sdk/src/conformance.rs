//! Noncryptographic conformance fixture evaluation over the Rust domain crates.
//!
//! Pure: parses caller-supplied fixture JSON text (no filesystem I/O) and
//! produces the exact `(status, reason, final_state)` verdict matching
//! `cipherrep-conformance` across all five v0 profiles:
//! `R0-arithmetic`, `P06-version-gate`, `P02-policy-binding`,
//! `P02-freshness`, and `P05-lifecycle`.

use cipherrep_lifecycle::{Authorization, Contribution};
use cipherrep_reputation::evaluate;
use cipherrep_types::Outcome;
use cipherrep_verifier::{
    ChallengeStore, Identifier, Instant, LocalVersion, MessageVersion, Presentation,
    PresentedBinding, VerifierPolicy, check_freshness, check_policy_binding, check_version_gate,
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
