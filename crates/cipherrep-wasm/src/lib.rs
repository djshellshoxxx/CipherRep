//! Thin noncryptographic browser adapter over [`cipherrep_sdk`].
//!
//! JSON here is a private binding transport, not the undecided D4 protocol wire
//! format. Raw policy and fixture bytes go unchanged to the SDK strict parser.
//! Every decision is made by the Rust facade; this crate only owns handles and
//! converts JavaScript-shaped inputs/outputs. No cryptographic capability exists.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use cipherrep_sdk::{
    self as sdk, ClientConfig, ClientHandle, CredentialInput, DiversityContribution,
    DiversityPolicy, ExpiryPolicy, FreshnessPresentation, LifecycleEventInput, LifecycleMachine,
    OpaqueBytes, PipelineInput, PipelineLifecycleTrace, PolicyDocument, PolicyEncoding,
    PolicyHandle, PresentationInput, PresentedBindingInput, Provenance, RecordClass,
    ResourceLimits, RetentionAction, RetentionInput, SdkError, SdkErrorCode, SnapshotRef,
    VecReplayStore, VerificationResult,
};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

type BindingResult<T> = Result<T, SdkError>;

fn encoding() -> SdkError {
    SdkError::new(
        SdkErrorCode::InvalidEncoding,
        "binding input has invalid encoding or field types",
    )
}

fn invalid_input() -> SdkError {
    SdkError::new(
        SdkErrorCode::InvalidInput,
        "binding input has invalid field types",
    )
}

/// Coarse bound on the JSON transport, applied before decoding. It is not the
/// input budget, which the facade counts over decoded strings. The factors are
/// generous, to leave room for any request the facade would accept: a string byte
/// can take six JSON bytes plus quotes and a comma, and numeric or object list
/// items are bounded by `max_list_length` rather than by bytes.
fn check_transport(client: &ClientHandle, input: &str) -> BindingResult<()> {
    let limit = client
        .max_input_bytes()
        .saturating_mul(9)
        .saturating_add(client.max_list_length().saturating_mul(128))
        .saturating_add(4096);
    if input.len() > limit {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "binding input exceeds configured size limits",
        ));
    }
    Ok(())
}

/// Refuse an over-limit array before any of its items is decoded, so that the
/// limit error does not depend on item contents.
fn check_list(
    client: &ClientHandle,
    v: Option<&Value>,
    message: &'static str,
) -> BindingResult<()> {
    match v.and_then(Value::as_array) {
        Some(items) if items.len() > client.max_list_length() => {
            Err(SdkError::new(SdkErrorCode::InvalidInput, message))
        }
        _ => Ok(()),
    }
}

/// A member the operation does not define is malformed input, reported the same
/// way as a wrong field type. Typed callers of the facade cannot send one, and a
/// misspelled member would otherwise leave a gate unapplied.
fn only(v: &Value, allowed: &[&str]) -> BindingResult<()> {
    match v.as_object() {
        Some(members) if members.keys().any(|k| !allowed.contains(&k.as_str())) => Err(encoding()),
        _ => Ok(()),
    }
}

fn decode(input: &str) -> BindingResult<Value> {
    serde_json::from_str(input).map_err(|_| encoding())
}

fn field<'a>(v: &'a Value, name: &str) -> BindingResult<&'a Value> {
    v.get(name).ok_or_else(encoding)
}

fn text(v: &Value) -> BindingResult<String> {
    v.as_str().map(str::to_owned).ok_or_else(encoding)
}

fn string(v: &Value, name: &str) -> BindingResult<String> {
    text(field(v, name)?)
}

/// The I-JSON safe range is left to the facade, which applies its limits first.
fn integer(v: &Value) -> BindingResult<i64> {
    v.as_i64().ok_or_else(encoding)
}

fn number(v: &Value, name: &str) -> BindingResult<i64> {
    integer(field(v, name)?)
}

fn strings(v: &Value) -> BindingResult<Vec<String>> {
    v.as_array()
        .ok_or_else(encoding)?
        .iter()
        .map(text)
        .collect()
}

fn integers(v: &Value) -> BindingResult<Vec<i64>> {
    v.as_array()
        .ok_or_else(encoding)?
        .iter()
        .map(integer)
        .collect()
}

fn binding(v: &Value) -> BindingResult<PresentedBindingInput> {
    only(v, &["policyId", "domainId", "suiteId", "audienceId"])?;
    Ok(PresentedBindingInput {
        policy_id: string(v, "policyId")?,
        domain_id: string(v, "domainId")?,
        suite_id: string(v, "suiteId")?,
        audience_id: string(v, "audienceId")?,
    })
}

fn freshness(v: &Value) -> BindingResult<FreshnessPresentation> {
    only(v, &["issuedAt", "expiresAt", "snapshotTime", "challengeId"])?;
    Ok(FreshnessPresentation {
        issued_at: number(v, "issuedAt")?,
        expires_at: number(v, "expiresAt")?,
        snapshot_time: number(v, "snapshotTime")?,
        challenge_id: string(v, "challengeId")?,
    })
}

fn version(v: &Value) -> BindingResult<sdk::VersionClaim> {
    only(v, &["major", "minor", "criticalFields"])?;
    Ok(sdk::VersionClaim {
        major: number(v, "major")?,
        minor: number(v, "minor")?,
        critical_fields: strings(field(v, "criticalFields")?)?,
    })
}

fn machine(v: &Value) -> BindingResult<LifecycleMachine> {
    LifecycleMachine::from_label(v.as_str().ok_or_else(encoding)?).ok_or_else(invalid_input)
}

fn pipeline(v: &Value) -> BindingResult<PipelineInput> {
    only(
        v,
        &[
            "version",
            "presentedBinding",
            "presentation",
            "now",
            "lifecycleTraces",
            "ratings",
        ],
    )?;
    let mut traces = Vec::new();
    if let Some(items) = v.get("lifecycleTraces") {
        for trace in items.as_array().ok_or_else(encoding)? {
            only(trace, &["machine", "events"])?;
            traces.push(PipelineLifecycleTrace {
                machine: machine(field(trace, "machine")?)?,
                events: strings(field(trace, "events")?)?,
            });
        }
    }
    Ok(PipelineInput {
        version: version(field(v, "version")?)?,
        presented_binding: binding(field(v, "presentedBinding")?)?,
        presentation: freshness(field(v, "presentation")?)?,
        now: number(v, "now")?,
        lifecycle_traces: traces,
        ratings: integers(field(v, "ratings")?)?,
    })
}

fn retention(v: &Value) -> BindingResult<RetentionInput> {
    only(
        v,
        &[
            "recordClass",
            "policy",
            "sentAt",
            "readAt",
            "now",
            "requestedAction",
        ],
    )?;
    let p = field(v, "policy")?;
    only(p, &["mode", "ttl"])?;
    let policy = match string(p, "mode")?.as_str() {
        // As in the C ABI, an absent, null or zero ttl is the only one that
        // does not contradict no_expiry.
        "no_expiry" => match p.get("ttl") {
            None | Some(Value::Null) => ExpiryPolicy::NoExpiry,
            Some(ttl) if ttl.as_i64() == Some(0) => ExpiryPolicy::NoExpiry,
            Some(_) => return Err(encoding()),
        },
        "after_send" => ExpiryPolicy::AfterSend {
            ttl: number(p, "ttl")?,
        },
        "after_read" => ExpiryPolicy::AfterRead {
            ttl: number(p, "ttl")?,
        },
        _ => return Err(encoding()),
    };
    let read_at = match v.get("readAt") {
        None | Some(Value::Null) => None,
        Some(tick) => Some(integer(tick)?),
    };
    Ok(RetentionInput {
        record_class: RecordClass::from_label(&string(v, "recordClass")?).ok_or_else(encoding)?,
        policy,
        sent_at: number(v, "sentAt")?,
        read_at,
        now: number(v, "now")?,
        requested_action: RetentionAction::from_label(&string(v, "requestedAction")?)
            .ok_or_else(encoding)?,
    })
}

fn diversity(v: &Value) -> BindingResult<(Vec<DiversityContribution>, DiversityPolicy)> {
    only(v, &["contributions", "policy"])?;
    let rows = field(v, "contributions")?
        .as_array()
        .ok_or_else(encoding)?
        .iter()
        .map(|row| {
            only(row, &["counterpartyId", "rating", "provenance"])?;
            Ok(DiversityContribution {
                counterparty_id: string(row, "counterpartyId")?,
                rating: number(row, "rating")?,
                provenance: Provenance::from_label(&string(row, "provenance")?)
                    .ok_or_else(encoding)?,
            })
        })
        .collect::<BindingResult<Vec<_>>>()?;
    let p = field(v, "policy")?;
    only(
        p,
        &[
            "minUniqueCounterparties",
            "repeatK",
            "minRepeatCounterparties",
            "perCounterpartyCap",
            "minSaturatedDepth",
            "minTotalRatings",
        ],
    )?;
    Ok((
        rows,
        DiversityPolicy {
            min_unique_counterparties: number(p, "minUniqueCounterparties")?,
            repeat_k: number(p, "repeatK")?,
            min_repeat_counterparties: number(p, "minRepeatCounterparties")?,
            per_counterparty_cap: number(p, "perCounterpartyCap")?,
            min_saturated_depth: number(p, "minSaturatedDepth")?,
            min_total_ratings: number(p, "minTotalRatings")?,
        },
    ))
}

fn diversity_value(status: &str, reason: Option<&str>, metrics: [u64; 4]) -> Value {
    let [unique, repeat, depth, total] = metrics;
    json!({
        "status": status, "reason": reason, "uniqueCounterparties": unique,
        "repeatCounterparties": repeat, "saturatedDepth": depth,
        "totalRatings": total, "mock": true,
    })
}

fn error_value(e: SdkError) -> JsValue {
    JsValue::from_str(
        &json!({
            "code": e.code().as_str(), "category": e.category().as_str(),
            "message": e.message(), "blockedBy": e.blockers(),
        })
        .to_string(),
    )
}

fn verification(v: VerificationResult) -> Value {
    json!({
        "status": v.status.as_str(), "reason": v.reason.map(SdkErrorCode::as_str),
        "policyId": v.policy_id, "checksPassed": v.checks_passed,
        "mock": v.mock, "authorizesClaim": v.authorizes_claim(),
    })
}

fn invalid_verification(policy: &PolicyHandle) -> Value {
    verification(VerificationResult {
        status: sdk::VerifierStatus::Invalid,
        reason: Some(SdkErrorCode::InvalidEncoding),
        policy_id: Some(policy.policy_id().to_owned()),
        checks_passed: Vec::new(),
        mock: true,
    })
}

/// Empty entries are passed through: the facade reports them after its limits.
fn replay(v: &Value) -> BindingResult<VecReplayStore> {
    Ok(VecReplayStore(strings(field(v, "seenChallenges")?)?))
}

/// The facade's pipeline list limits, applied before any item is decoded.
fn check_pipeline_lists(client: &ClientHandle, v: &Value) -> BindingResult<()> {
    check_list(
        client,
        v.get("seenChallenges"),
        "seen_challenges length exceeds configured max_list_length",
    )?;
    let Some(input) = v.get("input") else {
        return Ok(());
    };
    check_list(
        client,
        input.get("version").and_then(|c| c.get("criticalFields")),
        "version critical_fields exceeds configured max_list_length",
    )?;
    check_list(
        client,
        input.get("ratings"),
        "ratings length exceeds configured max_list_length",
    )?;
    let traces = input.get("lifecycleTraces");
    check_list(
        client,
        traces,
        "lifecycle_traces length exceeds configured max_list_length",
    )?;
    let events = traces
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|t| t.get("events").and_then(Value::as_array))
        .map(Vec::len)
        .fold(0_usize, usize::saturating_add);
    if events > client.max_list_length() {
        return Err(SdkError::new(
            SdkErrorCode::InvalidInput,
            "lifecycle event count exceeds configured max_list_length",
        ));
    }
    Ok(())
}

/// A Rust-owned verifier handle. Generated `free()` drops the SDK handle.
#[wasm_bindgen]
pub struct WasmClient {
    inner: ClientHandle,
}

/// A Rust-owned immutable policy. Generated `free()` drops the SDK policy.
#[wasm_bindgen]
pub struct WasmPolicy {
    inner: PolicyHandle,
}

#[wasm_bindgen]
impl WasmPolicy {
    /// Read copied public policy metadata; no linear-memory pointers escape.
    pub fn details(&self) -> String {
        json!({
            "policyId": self.inner.policy_id(), "domainId": self.inner.domain_id(),
            "audienceId": self.inner.audience_id(), "allowedSuites": self.inner.allowed_suites(),
            "threshold": self.inner.threshold(), "minimumCount": self.inner.minimum_count(),
            "maxSnapshotAge": self.inner.max_snapshot_age(),
        })
        .to_string()
    }
}

#[wasm_bindgen]
impl WasmClient {
    /// Initialize from explicit camelCase binding configuration, never ambient state.
    #[wasm_bindgen(constructor)]
    pub fn new(config: &str) -> Result<WasmClient, JsValue> {
        let v = decode(config).map_err(error_value)?;
        let config = (|| {
            only(
                &v,
                &["supportedMajor", "knownCriticalFields", "capabilities", "limits"],
            )?;
            let limits = field(&v, "limits")?;
            only(limits, &["maxInputBytes", "maxListLength"])?;
            Ok(ClientConfig {
                supported_major: number(&v, "supportedMajor")?,
                known_critical_fields: match v.get("knownCriticalFields") {
                    None => Vec::new(),
                    Some(fields) => strings(fields)?,
                },
                capabilities: strings(field(&v, "capabilities")?)?,
                limits: ResourceLimits::new(
                    number(limits, "maxInputBytes")?,
                    number(limits, "maxListLength")?,
                ),
            })
        })()
        .map_err(|_: SdkError| error_value(invalid_input()))?;
        sdk::init(config)
            .map(|inner| Self { inner })
            .map_err(error_value)
    }

    /// Read copied immutable client metadata.
    pub fn details(&self) -> String {
        json!({
            "supportedMajor": self.inner.supported_major(), "capabilities": self.inner.capabilities(),
            "limits": { "maxInputBytes": self.inner.max_input_bytes(), "maxListLength": self.inner.max_list_length() },
        }).to_string()
    }

    /// Pass raw policy bytes to the facade strict parser without JS normalization.
    pub fn load_policy(&self, bytes: &[u8]) -> Result<WasmPolicy, JsValue> {
        sdk::load_policy_document(
            &self.inner,
            &PolicyDocument {
                encoding: PolicyEncoding::JsonUtf8,
                document: bytes.to_vec(),
            },
        )
        .map(|inner| WasmPolicy { inner })
        .map_err(error_value)
    }

    /// Execute a raw conformance fixture in Rust, preserving lexical JSON errors.
    pub fn conformance_run(&self, profile: &str, bytes: &[u8]) -> Result<String, JsValue> {
        sdk::conformance_run_bytes(&self.inner, profile, bytes)
            .map(|v| {
                json!({
                    "fixtureId": v.fixture_id, "status": v.status.as_str(),
                    "reason": v.reason.map(SdkErrorCode::as_str), "finalState": v.final_state,
                })
                .to_string()
            })
            .map_err(error_value)
    }

    /// Dispatch policy-free operations to the Rust facade.
    pub fn call(&self, operation: &str, input: &str) -> Result<String, JsValue> {
        self.call_inner(operation, input)
            .map(|v| v.to_string())
            .map_err(error_value)
    }

    /// Dispatch policy-bound operations to the Rust facade.
    pub fn policy_call(
        &self,
        policy: &WasmPolicy,
        operation: &str,
        input: &str,
    ) -> Result<String, JsValue> {
        self.policy_call_inner(&policy.inner, operation, input)
            .map(|v| v.to_string())
            .map_err(error_value)
    }
}

impl WasmClient {
    fn call_inner(&self, operation: &str, input: &str) -> BindingResult<Value> {
        // Blocked bytes are deliberately not decoded; the facade owns the gate.
        if operation == "validateCredential" {
            return sdk::validate_credential(
                &self.inner,
                &CredentialInput {
                    credential_bytes: OpaqueBytes::from_bytes(Vec::new()),
                },
            )
            .map(verification);
        }
        check_transport(&self.inner, input)?;
        let v = match decode(input) {
            Ok(v) => v,
            Err(_) if operation == "evaluateRetention" => {
                return Ok(
                    json!({ "status": "INVALID", "reason": "INVALID_ENCODING", "state": null, "mock": true }),
                );
            }
            Err(_) if operation == "evaluateDiversity" => {
                return Ok(diversity_value("INVALID", Some("INVALID_ENCODING"), [0; 4]));
            }
            Err(e) => return Err(e),
        };
        match operation {
            "negotiateVersion" => {
                check_list(
                    &self.inner,
                    v.get("criticalFields"),
                    "critical field list exceeds configured max_list_length",
                )?;
                let claim = version(&v)?;
                let critical: Vec<&str> =
                    claim.critical_fields.iter().map(String::as_str).collect();
                sdk::negotiate_version(&self.inner, claim.major, claim.minor, &critical)
                    .map(verification)
            }
            "lifecycleApplyEvent" => {
                only(&v, &["machine", "currentState", "event"])?;
                let event = LifecycleEventInput {
                    machine: machine(field(&v, "machine")?)?,
                    current_state: string(&v, "currentState")?,
                    event: string(&v, "event")?,
                };
                sdk::lifecycle_apply_event(&self.inner, &event).map(|r| {
                    json!({
                        "nextState": r.next_state, "idempotentReplay": r.idempotent_replay,
                    })
                })
            }
            "evaluateRetention" => {
                let Ok(input) = retention(&v) else {
                    return Ok(
                        json!({ "status": "INVALID", "reason": "INVALID_ENCODING", "state": null, "mock": true }),
                    );
                };
                sdk::evaluate_retention(&self.inner, &input).map(|r| {
                    json!({
                        "status": r.status.as_str(), "reason": r.reason.map(SdkErrorCode::as_str),
                        "state": r.state.map(|s| s.as_str()), "mock": r.mock,
                    })
                })
            }
            "lifecycleReplay" => {
                check_list(
                    &self.inner,
                    v.get("events"),
                    "lifecycle event list exceeds configured max_list_length",
                )?;
                only(&v, &["machine", "events"])?;
                let machine = machine(field(&v, "machine")?)?;
                let events = strings(field(&v, "events")?)?;
                let events: Vec<&str> = events.iter().map(String::as_str).collect();
                sdk::lifecycle_replay(&self.inner, machine, &events).map(|r| {
                    json!({
                        "status": r.status.as_str(), "reason": r.reason.map(SdkErrorCode::as_str),
                        "finalState": r.final_state,
                    })
                })
            }
            "evaluateDiversity" => {
                check_list(
                    &self.inner,
                    v.get("contributions"),
                    "contributions length exceeds configured max_list_length",
                )?;
                let Ok((rows, policy)) = diversity(&v) else {
                    return Ok(diversity_value("INVALID", Some("INVALID_ENCODING"), [0; 4]));
                };
                sdk::evaluate_diversity(&self.inner, &rows, &policy).map(|r| {
                    diversity_value(
                        r.status.as_str(),
                        r.reason.map(SdkErrorCode::as_str),
                        [
                            r.unique_counterparties,
                            r.repeat_counterparties,
                            r.saturated_depth,
                            r.total_ratings,
                        ],
                    )
                })
            }
            _ => Err(SdkError::new(
                SdkErrorCode::InvalidInput,
                "unknown binding operation",
            )),
        }
    }

    fn policy_call_inner(
        &self,
        policy: &PolicyHandle,
        operation: &str,
        input: &str,
    ) -> BindingResult<Value> {
        if operation == "verifyPresentation" {
            return sdk::verify_presentation(
                &self.inner,
                policy,
                &PresentationInput {
                    presentation: OpaqueBytes::from_bytes(Vec::new()),
                    challenge: Vec::new(),
                    audience: String::new(),
                    snapshot: SnapshotRef {
                        snapshot_id: String::new(),
                        epoch: 0,
                        policy_version: String::new(),
                    },
                    now_unix_seconds: 0,
                },
            )
            .map(verification);
        }
        check_transport(&self.inner, input)?;
        let v = match decode(input) {
            Ok(v) => v,
            Err(_)
                if matches!(
                    operation,
                    "checkPolicyBinding" | "checkFreshness" | "evaluatePipeline"
                ) =>
            {
                return Ok(invalid_verification(policy));
            }
            Err(e) => return Err(e),
        };
        match operation {
            "evaluatePolicy" => {
                if !v.is_array() {
                    return Err(invalid_input());
                }
                check_list(
                    &self.inner,
                    Some(&v),
                    "ratings exceed configured max_list_length",
                )?;
                let Ok(ratings) = integers(&v) else {
                    return Ok(invalid_verification(policy));
                };
                sdk::evaluate_policy(&self.inner, policy, &ratings).map(verification)
            }
            "checkPolicyBinding" => {
                let Ok(presented) = binding(&v) else {
                    return Ok(invalid_verification(policy));
                };
                sdk::check_policy_binding(&self.inner, policy, &presented).map(verification)
            }
            "checkFreshness" => {
                check_list(
                    &self.inner,
                    v.get("seenChallenges"),
                    "seen_challenges length exceeds configured max_list_length",
                )?;
                let Ok((presentation, now, seen)) = (|| -> BindingResult<_> {
                    only(&v, &["presentation", "now", "seenChallenges"])?;
                    Ok((
                        freshness(field(&v, "presentation")?)?,
                        number(&v, "now")?,
                        replay(&v)?,
                    ))
                })() else {
                    return Ok(invalid_verification(policy));
                };
                sdk::check_freshness(&self.inner, policy, &presentation, now, &seen)
                    .map(verification)
            }
            "evaluatePipeline" => {
                check_pipeline_lists(&self.inner, &v)?;
                let Ok((input, seen)) = (|| -> BindingResult<_> {
                    only(&v, &["input", "seenChallenges"])?;
                    Ok((pipeline(field(&v, "input")?)?, replay(&v)?))
                })() else {
                    return Ok(invalid_verification(policy));
                };
                sdk::evaluate_pipeline(&self.inner, policy, &input, &seen).map(verification)
            }
            _ => Err(SdkError::new(
                SdkErrorCode::InvalidInput,
                "unknown binding operation",
            )),
        }
    }
}
