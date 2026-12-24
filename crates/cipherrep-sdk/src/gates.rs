//! Typed input decoding shared by the single-gate operations and the pipeline.
//!
//! Each operation chooses how to report [`Malformed`]; the rules for what is
//! malformed are only here.

use cipherrep_types::Outcome;
use cipherrep_verifier::{Identifier, Instant, Presentation, PresentedBinding, VerifierPolicy};

use crate::error::{SdkErrorCode, VerifierStatus};
use crate::json::is_safe_int;
use crate::types::{
    FreshnessPresentation, PolicyHandle, PresentedBindingInput, VerificationResult,
};

/// An input field that cannot be decoded into its domain type.
pub(crate) struct Malformed;

fn ident(s: &str) -> Result<Identifier<'_>, Malformed> {
    Identifier::new(s).ok_or(Malformed)
}

fn instant(v: i64) -> Result<Instant, Malformed> {
    Instant::new(v).filter(|_| is_safe_int(v)).ok_or(Malformed)
}

fn version_number(v: i64) -> Result<u64, Malformed> {
    u64::try_from(v)
        .ok()
        .filter(|_| is_safe_int(v))
        .ok_or(Malformed)
}

/// Identifiers of the non-empty entries; [`crate::init`] and
/// [`crate::load_policy`] reject empty ones.
pub(crate) fn identifiers(labels: &[String]) -> Vec<Identifier<'_>> {
    labels.iter().filter_map(|s| Identifier::new(s)).collect()
}

/// Message version header: `(major, minor, critical field labels)`.
pub(crate) fn decode_message_version<'a>(
    major: i64,
    minor: i64,
    critical: &[&'a str],
) -> Result<(u64, u64, Vec<Identifier<'a>>), Malformed> {
    let major = version_number(major)?;
    let minor = version_number(minor)?;
    let critical = critical
        .iter()
        .map(|s| ident(s))
        .collect::<Result<_, _>>()?;
    Ok((major, minor, critical))
}

/// Verifier-side identifiers of a loaded policy.
pub(crate) struct PolicyIds<'a> {
    policy_id: Identifier<'a>,
    domain_id: Identifier<'a>,
    audience_id: Identifier<'a>,
    allowed_suites: Vec<Identifier<'a>>,
}

impl PolicyIds<'_> {
    pub(crate) fn verifier_policy(&self) -> VerifierPolicy<'_> {
        VerifierPolicy::new(
            self.policy_id,
            self.domain_id,
            self.audience_id,
            &self.allowed_suites,
        )
    }
}

pub(crate) fn decode_policy(policy: &PolicyHandle) -> Result<PolicyIds<'_>, Malformed> {
    Ok(PolicyIds {
        policy_id: ident(&policy.policy_id)?,
        domain_id: ident(&policy.domain_id)?,
        audience_id: ident(&policy.audience_id)?,
        allowed_suites: identifiers(&policy.allowed_suites),
    })
}

pub(crate) fn decode_binding(
    presented: &PresentedBindingInput,
) -> Result<PresentedBinding<'_>, Malformed> {
    Ok(PresentedBinding::new(
        ident(&presented.policy_id)?,
        ident(&presented.domain_id)?,
        ident(&presented.suite_id)?,
        ident(&presented.audience_id)?,
    ))
}

/// Verifier tick and presentation window: `(now, presentation)`.
pub(crate) fn decode_freshness(
    presentation: &FreshnessPresentation,
    now: i64,
) -> Result<(Instant, Presentation<'_>), Malformed> {
    let now = instant(now)?;
    let decoded = Presentation::new(
        instant(presentation.issued_at)?,
        instant(presentation.expires_at)?,
        instant(presentation.snapshot_time)?,
        ident(&presentation.challenge_id)?,
    )
    .ok_or(Malformed)?;
    Ok((now, decoded))
}

/// Facade result of a gate outcome. `checks` are reported only on `CONTINUE`.
pub(crate) fn result(
    outcome: Outcome,
    policy_id: Option<&str>,
    checks: &[&str],
) -> VerificationResult {
    let status = VerifierStatus::from_core_status(outcome.status);
    let checks_passed = if matches!(status, VerifierStatus::Continue) {
        checks.iter().map(|&c| c.to_owned()).collect()
    } else {
        Vec::new()
    };
    VerificationResult {
        status,
        reason: outcome.reason.map(SdkErrorCode::from_core_reason),
        policy_id: policy_id.map(str::to_owned),
        checks_passed,
        mock: true,
    }
}
