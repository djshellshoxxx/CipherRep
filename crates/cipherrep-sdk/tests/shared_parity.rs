//! Runs `tests/sdk-parity/vectors.json` through the public typed operations.
//!
//! The C ABI (through Python and Go) and WASM run the same file. An unknown op or
//! member fails the run, so a case cannot be half-read by one target.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::path::Path;

use cipherrep_sdk::{
    ClientConfig, ClientHandle, CredentialInput, DiversityContribution, DiversityPolicy,
    ExpiryPolicy, FreshnessPresentation, LifecycleEventInput, LifecycleMachine, OpaqueBytes,
    PipelineInput, PipelineLifecycleTrace, PolicyHandle, PresentationInput, PresentedBindingInput,
    Provenance, RecordClass, ResourceLimits, RetentionAction, RetentionInput, SdkError,
    SdkErrorCode, SnapshotRef, VecReplayStore, VerificationResult, VersionClaim, check_freshness,
    check_policy_binding, evaluate_diversity, evaluate_pipeline, evaluate_policy,
    evaluate_retention, init, lifecycle_apply_event, lifecycle_replay, load_policy,
    negotiate_version, validate_credential, verify_presentation,
};
use serde_json::{Value, json};

/// The object `v`, after checking that it has no member outside `allowed`.
fn members<'a>(v: &'a Value, allowed: &[&str]) -> &'a Value {
    for key in v.as_object().expect("object").keys() {
        assert!(allowed.contains(&key.as_str()), "unknown member {key}");
    }
    v
}

fn text(v: &Value) -> String {
    v.as_str().expect("string").to_owned()
}

fn int(v: &Value) -> i64 {
    v.as_i64().expect("integer")
}

fn list(v: &Value) -> &[Value] {
    v.as_array().expect("array")
}

fn texts(v: &Value) -> Vec<String> {
    list(v).iter().map(text).collect()
}

fn ints(v: &Value) -> Vec<i64> {
    list(v).iter().map(int).collect()
}

fn client(v: &Value) -> ClientHandle {
    let v = members(
        v,
        &[
            "supportedMajor",
            "knownCriticalFields",
            "capabilities",
            "maxInputBytes",
            "maxListLength",
        ],
    );
    init(ClientConfig {
        supported_major: int(&v["supportedMajor"]),
        known_critical_fields: texts(&v["knownCriticalFields"]),
        capabilities: texts(&v["capabilities"]),
        limits: ResourceLimits::new(int(&v["maxInputBytes"]), int(&v["maxListLength"])),
    })
    .expect("case client")
}

/// Loads the case policy with a generous client, so that the case limits apply
/// only to the operation under test.
fn policy(case: &Value) -> PolicyHandle {
    let loader = init(ClientConfig {
        supported_major: 1,
        known_critical_fields: Vec::new(),
        capabilities: Vec::new(),
        limits: ResourceLimits::new(65_536, 256),
    })
    .unwrap();
    load_policy(&loader, &case["policy"].to_string()).expect("case policy")
}

fn binding(v: &Value) -> PresentedBindingInput {
    let v = members(v, &["policyId", "domainId", "suiteId", "audienceId"]);
    PresentedBindingInput {
        policy_id: text(&v["policyId"]),
        domain_id: text(&v["domainId"]),
        suite_id: text(&v["suiteId"]),
        audience_id: text(&v["audienceId"]),
    }
}

fn freshness(v: &Value) -> FreshnessPresentation {
    let v = members(v, &["issuedAt", "expiresAt", "snapshotTime", "challengeId"]);
    FreshnessPresentation {
        issued_at: int(&v["issuedAt"]),
        expires_at: int(&v["expiresAt"]),
        snapshot_time: int(&v["snapshotTime"]),
        challenge_id: text(&v["challengeId"]),
    }
}

fn machine(v: &Value) -> LifecycleMachine {
    LifecycleMachine::from_label(&text(v)).expect("machine")
}

fn pipeline(v: &Value) -> PipelineInput {
    let v = members(
        v,
        &[
            "version",
            "presentedBinding",
            "presentation",
            "now",
            "lifecycleTraces",
            "ratings",
        ],
    );
    let version = members(&v["version"], &["major", "minor", "criticalFields"]);
    PipelineInput {
        version: VersionClaim {
            major: int(&version["major"]),
            minor: int(&version["minor"]),
            critical_fields: texts(&version["criticalFields"]),
        },
        presented_binding: binding(&v["presentedBinding"]),
        presentation: freshness(&v["presentation"]),
        now: int(&v["now"]),
        lifecycle_traces: list(&v["lifecycleTraces"])
            .iter()
            .map(|t| {
                let t = members(t, &["machine", "events"]);
                PipelineLifecycleTrace {
                    machine: machine(&t["machine"]),
                    events: texts(&t["events"]),
                }
            })
            .collect(),
        ratings: ints(&v["ratings"]),
    }
}

fn retention(v: &Value) -> RetentionInput {
    let v = members(
        v,
        &[
            "recordClass",
            "policy",
            "sentAt",
            "readAt",
            "now",
            "requestedAction",
        ],
    );
    let p = members(&v["policy"], &["mode", "ttl"]);
    let policy = match text(&p["mode"]).as_str() {
        "no_expiry" => {
            assert!(p.get("ttl").is_none(), "ttl under no_expiry");
            ExpiryPolicy::NoExpiry
        }
        "after_send" => ExpiryPolicy::AfterSend {
            ttl: int(&p["ttl"]),
        },
        "after_read" => ExpiryPolicy::AfterRead {
            ttl: int(&p["ttl"]),
        },
        other => panic!("unknown expiry mode {other}"),
    };
    RetentionInput {
        record_class: RecordClass::from_label(&text(&v["recordClass"])).expect("record class"),
        policy,
        sent_at: int(&v["sentAt"]),
        read_at: v.get("readAt").filter(|t| !t.is_null()).map(int),
        now: int(&v["now"]),
        requested_action: RetentionAction::from_label(&text(&v["requestedAction"]))
            .expect("action"),
    }
}

fn diversity(v: &Value) -> (Vec<DiversityContribution>, DiversityPolicy) {
    let v = members(v, &["contributions", "policy"]);
    let rows = list(&v["contributions"])
        .iter()
        .map(|row| {
            let row = members(row, &["counterpartyId", "rating", "provenance"]);
            DiversityContribution {
                counterparty_id: text(&row["counterpartyId"]),
                rating: int(&row["rating"]),
                provenance: Provenance::from_label(&text(&row["provenance"])).expect("label"),
            }
        })
        .collect();
    let p = members(
        &v["policy"],
        &[
            "minUniqueCounterparties",
            "repeatK",
            "minRepeatCounterparties",
            "perCounterpartyCap",
            "minSaturatedDepth",
            "minTotalRatings",
        ],
    );
    let policy = DiversityPolicy {
        min_unique_counterparties: int(&p["minUniqueCounterparties"]),
        repeat_k: int(&p["repeatK"]),
        min_repeat_counterparties: int(&p["minRepeatCounterparties"]),
        per_counterparty_cap: int(&p["perCounterpartyCap"]),
        min_saturated_depth: int(&p["minSaturatedDepth"]),
        min_total_ratings: int(&p["minTotalRatings"]),
    };
    (rows, policy)
}

fn verdict(r: &VerificationResult) -> Value {
    assert!(r.mock && !r.authorizes_claim());
    json!({
        "status": r.status.as_str(), "reason": r.reason.map(SdkErrorCode::as_str),
        "checksPassed": r.checks_passed, "policyId": r.policy_id,
    })
}

fn run(case: &Value) -> Result<Value, SdkError> {
    let handle = client(&case["client"]);
    let input = &case["input"];
    let op = text(&case["op"]);
    match op.as_str() {
        "negotiate_version" => {
            let v = members(input, &["major", "minor", "criticalFields"]);
            let critical = texts(&v["criticalFields"]);
            let critical: Vec<&str> = critical.iter().map(String::as_str).collect();
            negotiate_version(&handle, int(&v["major"]), int(&v["minor"]), &critical)
                .map(|r| verdict(&r))
        }
        "load_policy" => {
            let v = members(input, &["document"]);
            load_policy(&handle, &text(&v["document"])).map(|p| {
                json!({
                    "policyId": p.policy_id(), "domainId": p.domain_id(),
                    "audienceId": p.audience_id(), "allowedSuites": p.allowed_suites(),
                    "threshold": p.threshold(), "minimumCount": p.minimum_count(),
                    "maxSnapshotAge": p.max_snapshot_age(),
                })
            })
        }
        "evaluate_policy" => {
            let v = members(input, &["ratings"]);
            evaluate_policy(&handle, &policy(case), &ints(&v["ratings"])).map(|r| verdict(&r))
        }
        "check_policy_binding" => {
            check_policy_binding(&handle, &policy(case), &binding(input)).map(|r| verdict(&r))
        }
        "check_freshness" => {
            let v = members(input, &["presentation", "now", "seenChallenges"]);
            check_freshness(
                &handle,
                &policy(case),
                &freshness(&v["presentation"]),
                int(&v["now"]),
                &VecReplayStore(texts(&v["seenChallenges"])),
            )
            .map(|r| verdict(&r))
        }
        "lifecycle_apply_event" => {
            let v = members(input, &["machine", "currentState", "event"]);
            lifecycle_apply_event(
                &handle,
                &LifecycleEventInput {
                    machine: machine(&v["machine"]),
                    current_state: text(&v["currentState"]),
                    event: text(&v["event"]),
                },
            )
            .map(|r| json!({"nextState": r.next_state, "idempotentReplay": r.idempotent_replay}))
        }
        "lifecycle_replay" => {
            let v = members(input, &["machine", "events"]);
            let events = texts(&v["events"]);
            let events: Vec<&str> = events.iter().map(String::as_str).collect();
            lifecycle_replay(&handle, machine(&v["machine"]), &events).map(|r| {
                json!({
                    "status": r.status.as_str(), "reason": r.reason.map(SdkErrorCode::as_str),
                    "finalState": r.final_state,
                })
            })
        }
        "evaluate_pipeline" => {
            let v = members(input, &["input", "seenChallenges"]);
            evaluate_pipeline(
                &handle,
                &policy(case),
                &pipeline(&v["input"]),
                &VecReplayStore(texts(&v["seenChallenges"])),
            )
            .map(|r| verdict(&r))
        }
        "evaluate_retention" => evaluate_retention(&handle, &retention(input)).map(|r| {
            assert!(r.mock);
            json!({
                "status": r.status.as_str(), "reason": r.reason.map(SdkErrorCode::as_str),
                "state": r.state.map(|s| s.as_str()),
            })
        }),
        "evaluate_diversity" => {
            let (rows, policy) = diversity(input);
            evaluate_diversity(&handle, &rows, &policy).map(|r| {
                assert!(r.mock);
                json!({
                    "status": r.status.as_str(), "reason": r.reason.map(SdkErrorCode::as_str),
                    "uniqueCounterparties": r.unique_counterparties,
                    "repeatCounterparties": r.repeat_counterparties,
                    "saturatedDepth": r.saturated_depth, "totalRatings": r.total_ratings,
                })
            })
        }
        "verify_presentation" => {
            members(input, &[]);
            let input = PresentationInput {
                presentation: OpaqueBytes::from_bytes(vec![0]),
                challenge: vec![0],
                audience: "a".to_owned(),
                snapshot: SnapshotRef {
                    snapshot_id: "s".to_owned(),
                    epoch: 0,
                    policy_version: "v".to_owned(),
                },
                now_unix_seconds: 0,
            };
            verify_presentation(&handle, &policy(case), &input).map(|r| verdict(&r))
        }
        "validate_credential" => {
            members(input, &[]);
            let input = CredentialInput {
                credential_bytes: OpaqueBytes::from_bytes(vec![0]),
            };
            validate_credential(&handle, &input).map(|r| verdict(&r))
        }
        other => panic!("unknown op {other}"),
    }
}

#[test]
fn shared_vectors_match_the_facade() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/sdk-parity/vectors.json");
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let file = members(&file, &["format", "status", "caseCount", "cases"]);
    assert_eq!(file["format"], "cipherrep.sdk-parity.v0");

    let mut executed = 0;
    let mut skipped = 0;
    let mut failures = Vec::new();
    for case in list(&file["cases"]) {
        let case = members(
            case,
            &[
                "id",
                "op",
                "client",
                "policy",
                "input",
                "expect",
                "notExpressible",
            ],
        );
        if let Some(skips) = case.get("notExpressible") {
            let skips = members(skips, &["rust", "python", "go", "wasm"]);
            if skips.get("rust").is_some() {
                skipped += 1;
                continue;
            }
        }
        let actual = run(case).unwrap_or_else(|e| {
            let mut out = json!({"error": e.code().as_str()});
            if !e.blockers().is_empty() {
                out["blockedBy"] = json!(e.blockers());
            }
            out
        });
        executed += 1;
        if actual != case["expect"] {
            failures.push(format!("{}: got {actual}", case["id"]));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(json!(executed + skipped), file["caseCount"]);
}
