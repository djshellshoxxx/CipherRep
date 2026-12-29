//! Runs the checked-in fixtures through the public typed operations.
//!
//! `conformance_run` decodes fixture JSON itself, so a passing fixture run says
//! nothing about the functions integrators call. Here each fixture is turned into
//! typed inputs and must give the same status, reason and final state. Fixtures a
//! typed signature cannot express (wrong JSON types, missing or unknown members)
//! are listed by id in `NOT_EXPRESSIBLE`, so a newly skipped fixture fails.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::path::Path;

use cipherrep_sdk::{
    ClientConfig, ClientHandle, DiversityContribution, DiversityPolicy, ExpiryPolicy,
    FreshnessPresentation, LifecycleMachine, PipelineInput, PipelineLifecycleTrace, PolicyHandle,
    PresentedBindingInput, Provenance, RecordClass, ResourceLimits, RetentionAction,
    RetentionInput, SdkError, SdkErrorCode, VecReplayStore, VerificationResult, VersionClaim,
    check_freshness, check_policy_binding, evaluate_diversity, evaluate_pipeline, evaluate_policy,
    evaluate_retention, init, lifecycle_replay, load_policy, negotiate_version,
};
use serde_json::{Value, json};

/// Fixtures with no typed equivalent.
const NOT_EXPRESSIBLE: &[&str] = &[
    "arithmetic-minimum-count-zero",
    "arithmetic-rating-boolean",
    "arithmetic-rating-not-integer",
    "arithmetic-rating-null",
    "arithmetic-rating-string-element",
    "arithmetic-ratings-not-list",
    "arithmetic-threshold-out-of-range",
    "arithmetic-unknown-member",
    "div-encoding-contributions-not-list",
    "div-encoding-unknown-provenance",
    "fresh-negative-max-age",
    "fresh-presentation-unknown-member",
    "fresh-time-not-integer",
    "fresh-unknown-member",
    "fresh-verifier-unknown-member",
    "gate-critical-non-string-entry",
    "gate-critical-not-list",
    "gate-known-critical-non-string-entry",
    "gate-known-critical-null",
    "gate-known-critical-string",
    "gate-local-unknown-member",
    "gate-major-array",
    "gate-major-boolean",
    "gate-major-null",
    "gate-major-string",
    "gate-message-unknown-member",
    "gate-minor-not-integer",
    "gate-missing-minor",
    "gate-unknown-member",
    "life-events-not-list",
    "life-machine-not-string",
    "life-unknown-member",
    "pipe-encoding-lifecycle-null",
    "policy-id-not-string",
    "policy-missing-audience",
    "policy-presentation-unknown-member",
    "policy-suite-missing",
    "policy-unknown-member",
    "policy-verifier-unknown-member",
];

/// Observed or expected `(status, reason, final_state)`.
type Verdict = (String, Option<String>, Option<String>);

fn verdict(status: &str, reason: Option<SdkErrorCode>, state: Option<&str>) -> Verdict {
    (
        status.to_owned(),
        reason.map(|r| r.as_str().to_owned()),
        state.map(str::to_owned),
    )
}

fn gate(res: &VerificationResult) -> Verdict {
    verdict(res.status.as_str(), res.reason, None)
}

fn client(major: i64, known_critical_fields: Vec<String>) -> Option<ClientHandle> {
    init(ClientConfig {
        supported_major: major,
        known_critical_fields,
        capabilities: Vec::new(),
        limits: ResourceLimits::new(1024 * 1024, 10_000),
    })
    .ok()
}

fn keys(v: &Value, allowed: &[&str]) -> Option<()> {
    v.as_object()?
        .keys()
        .all(|k| allowed.contains(&k.as_str()))
        .then_some(())
}

fn text(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

fn texts(v: &Value) -> Option<Vec<String>> {
    v.as_array()?.iter().map(text).collect()
}

fn int(v: &Value) -> Option<i64> {
    v.as_i64()
}

fn ints(v: &Value) -> Option<Vec<i64>> {
    v.as_array()?.iter().map(int).collect()
}

/// A policy loaded through the public loader from fixture values.
fn policy(
    handle: &ClientHandle,
    verifier: &Value,
    threshold: &Value,
    minimum_count: &Value,
    max_snapshot_age: &Value,
) -> Option<PolicyHandle> {
    let or = |member: &str, default: Value| verifier.get(member).cloned().unwrap_or(default);
    let doc = json!({
        "policy_id": or("policy_id", json!("p")),
        "domain_id": or("domain_id", json!("d")),
        "audience_id": or("audience_id", json!("a")),
        "allowed_suites": or("allowed_suites", json!([])),
        "threshold": threshold,
        "minimum_count": minimum_count,
        "max_snapshot_age": max_snapshot_age,
    });
    load_policy(handle, &doc.to_string()).ok()
}

fn binding(v: &Value) -> Option<PresentedBindingInput> {
    Some(PresentedBindingInput {
        policy_id: text(&v["policy_id"])?,
        domain_id: text(&v["domain_id"])?,
        suite_id: text(&v["suite_id"])?,
        audience_id: text(&v["audience_id"])?,
    })
}

fn presentation(v: &Value) -> Option<FreshnessPresentation> {
    Some(FreshnessPresentation {
        issued_at: int(&v["issued_at"])?,
        expires_at: int(&v["expires_at"])?,
        snapshot_time: int(&v["snapshot_time"])?,
        challenge_id: text(&v["challenge_id"])?,
    })
}

fn machine(v: &Value) -> Option<LifecycleMachine> {
    LifecycleMachine::from_label(v.as_str()?)
}

fn run_arithmetic(input: &Value) -> Option<Verdict> {
    let handle = client(1, Vec::new())?;
    keys(input, &["ratings", "threshold", "minimum_count"])?;
    let policy = policy(
        &handle,
        &json!({}),
        &input["threshold"],
        &input["minimum_count"],
        &json!(0),
    )?;
    let ratings = ints(&input["ratings"])?;
    Some(gate(&evaluate_policy(&handle, &policy, &ratings).unwrap()))
}

fn run_version(input: &Value) -> Option<Verdict> {
    keys(input, &["local", "message"])?;
    let (local, message) = (&input["local"], &input["message"]);
    keys(local, &["major", "known_critical"])?;
    keys(message, &["major", "minor", "critical"])?;
    let known = match local.get("known_critical") {
        None => Vec::new(),
        Some(v) => texts(v)?,
    };
    let handle = client(int(&local["major"])?, known)?;
    let critical = texts(&message["critical"])?;
    let critical: Vec<&str> = critical.iter().map(String::as_str).collect();
    let res = negotiate_version(
        &handle,
        int(&message["major"])?,
        int(&message["minor"])?,
        &critical,
    );
    // contract.v0.json: negotiate_version reports malformed input as an error.
    Some(match res {
        Ok(res) => gate(&res),
        Err(e) => verdict("INVALID", Some(e.code()), None),
    })
}

fn run_binding(input: &Value) -> Option<Verdict> {
    let handle = client(1, Vec::new())?;
    keys(input, &["verifier", "presentation"])?;
    let verifier = &input["verifier"];
    let members = ["policy_id", "domain_id", "audience_id", "allowed_suites"];
    keys(verifier, &members)?;
    keys(
        &input["presentation"],
        &["policy_id", "domain_id", "suite_id", "audience_id"],
    )?;
    // Every verifier member must be present; `policy` defaults are for freshness only.
    for member in members {
        verifier.get(member)?;
    }
    let policy = policy(&handle, verifier, &json!(0), &json!(1), &json!(0))?;
    let presented = binding(&input["presentation"])?;
    Some(gate(
        &check_policy_binding(&handle, &policy, &presented).unwrap(),
    ))
}

fn run_freshness(input: &Value) -> Option<Verdict> {
    let handle = client(1, Vec::new())?;
    keys(input, &["now", "verifier", "presentation"])?;
    let verifier = &input["verifier"];
    keys(verifier, &["max_snapshot_age", "seen_challenges"])?;
    keys(
        &input["presentation"],
        &["issued_at", "expires_at", "snapshot_time", "challenge_id"],
    )?;
    let policy = policy(
        &handle,
        &json!({}),
        &json!(0),
        &json!(1),
        &verifier["max_snapshot_age"],
    )?;
    let store = VecReplayStore(texts(&verifier["seen_challenges"])?);
    let res = check_freshness(
        &handle,
        &policy,
        &presentation(&input["presentation"])?,
        int(&input["now"])?,
        &store,
    );
    Some(gate(&res.unwrap()))
}

fn run_lifecycle(input: &Value) -> Option<Verdict> {
    let handle = client(1, Vec::new())?;
    keys(input, &["machine", "events"])?;
    let events = texts(&input["events"])?;
    let events: Vec<&str> = events.iter().map(String::as_str).collect();
    let res = lifecycle_replay(&handle, machine(&input["machine"])?, &events).unwrap();
    Some(verdict(
        res.status.as_str(),
        res.reason,
        res.final_state.as_deref(),
    ))
}

fn run_pipeline(input: &Value) -> Option<Verdict> {
    keys(
        input,
        &["version", "policy", "freshness", "lifecycle", "arithmetic"],
    )?;
    let (version, bound) = (&input["version"], &input["policy"]);
    let (fresh, arithmetic) = (&input["freshness"], &input["arithmetic"]);
    keys(version, &["local", "message"])?;
    keys(&version["local"], &["major", "known_critical"])?;
    keys(&version["message"], &["major", "minor", "critical"])?;
    keys(bound, &["verifier", "presentation"])?;
    keys(
        &bound["verifier"],
        &["policy_id", "domain_id", "allowed_suites", "audience_id"],
    )?;
    keys(
        &bound["presentation"],
        &["policy_id", "domain_id", "suite_id", "audience_id"],
    )?;
    keys(fresh, &["now", "verifier", "presentation"])?;
    keys(&fresh["verifier"], &["max_snapshot_age", "seen_challenges"])?;
    keys(
        &fresh["presentation"],
        &["issued_at", "expires_at", "snapshot_time", "challenge_id"],
    )?;
    keys(arithmetic, &["ratings", "threshold", "minimum_count"])?;

    let known = match version["local"].get("known_critical") {
        None => Vec::new(),
        Some(v) => texts(v)?,
    };
    let handle = client(int(&version["local"]["major"])?, known)?;
    let policy = policy(
        &handle,
        &bound["verifier"],
        &arithmetic["threshold"],
        &arithmetic["minimum_count"],
        &fresh["verifier"]["max_snapshot_age"],
    )?;
    let mut lifecycle_traces = Vec::new();
    if let Some(traces) = input.get("lifecycle") {
        for trace in traces.as_array()? {
            keys(trace, &["machine", "events"])?;
            lifecycle_traces.push(PipelineLifecycleTrace {
                machine: machine(&trace["machine"])?,
                events: texts(&trace["events"])?,
            });
        }
    }
    let typed = PipelineInput {
        version: VersionClaim {
            major: int(&version["message"]["major"])?,
            minor: int(&version["message"]["minor"])?,
            critical_fields: texts(&version["message"]["critical"])?,
        },
        presented_binding: binding(&bound["presentation"])?,
        presentation: presentation(&fresh["presentation"])?,
        now: int(&fresh["now"])?,
        lifecycle_traces,
        ratings: ints(&arithmetic["ratings"])?,
    };
    let store = VecReplayStore(texts(&fresh["verifier"]["seen_challenges"])?);
    Some(gate(
        &evaluate_pipeline(&handle, &policy, &typed, &store).unwrap(),
    ))
}

fn run_retention(input: &Value) -> Option<Verdict> {
    let handle = client(1, Vec::new())?;
    keys(
        input,
        &[
            "record_class",
            "policy",
            "sent_at",
            "read_at",
            "now",
            "requested_action",
        ],
    )?;
    let policy = &input["policy"];
    let policy = match policy["mode"].as_str()? {
        "no_expiry" => {
            keys(policy, &["mode"])?;
            ExpiryPolicy::NoExpiry
        }
        mode => {
            keys(policy, &["mode", "ttl"])?;
            let ttl = int(&policy["ttl"])?;
            match mode {
                "after_send" => ExpiryPolicy::AfterSend { ttl },
                "after_read" => ExpiryPolicy::AfterRead { ttl },
                _ => return None,
            }
        }
    };
    let typed = RetentionInput {
        record_class: RecordClass::from_label(input["record_class"].as_str()?)?,
        policy,
        sent_at: int(&input["sent_at"])?,
        read_at: match input.get("read_at") {
            None | Some(Value::Null) => None,
            Some(v) => Some(int(v)?),
        },
        now: int(&input["now"])?,
        requested_action: RetentionAction::from_label(input["requested_action"].as_str()?)?,
    };
    let res = evaluate_retention(&handle, &typed).unwrap();
    Some(verdict(
        res.status.as_str(),
        res.reason,
        res.state.map(|s| s.as_str()),
    ))
}

fn run_diversity(input: &Value) -> Option<Verdict> {
    let handle = client(1, Vec::new())?;
    keys(input, &["policy", "contributions"])?;
    let p = &input["policy"];
    keys(
        p,
        &[
            "min_unique_counterparties",
            "repeat_k",
            "min_repeat_counterparties",
            "per_counterparty_cap",
            "min_saturated_depth",
            "min_total_ratings",
        ],
    )?;
    let policy = DiversityPolicy {
        min_unique_counterparties: int(&p["min_unique_counterparties"])?,
        repeat_k: int(&p["repeat_k"])?,
        min_repeat_counterparties: int(&p["min_repeat_counterparties"])?,
        per_counterparty_cap: int(&p["per_counterparty_cap"])?,
        min_saturated_depth: int(&p["min_saturated_depth"])?,
        min_total_ratings: int(&p["min_total_ratings"])?,
    };
    let rows = input["contributions"]
        .as_array()?
        .iter()
        .map(|row| {
            keys(row, &["counterparty_id", "rating", "provenance"])?;
            Some(DiversityContribution {
                counterparty_id: text(&row["counterparty_id"])?,
                rating: int(&row["rating"])?,
                provenance: Provenance::from_label(row["provenance"].as_str()?)?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let res = evaluate_diversity(&handle, &rows, &policy).unwrap();
    Some(verdict(res.status.as_str(), res.reason, None))
}

/// The snapshot and presentation machines have no transition table (blocker B15).
fn is_b15(input: &Value) -> bool {
    matches!(
        machine(&input["machine"]),
        Some(LifecycleMachine::Snapshot | LifecycleMachine::Presentation)
    )
}

#[test]
fn typed_operations_agree_with_the_checked_in_fixtures() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
    let mut skipped = Vec::new();
    let mut compared = 0_usize;
    let suites = [
        (
            "arithmetic",
            run_arithmetic as fn(&Value) -> Option<Verdict>,
        ),
        ("version-gate", run_version),
        ("policy", run_binding),
        ("freshness", run_freshness),
        ("lifecycle", run_lifecycle),
        ("pipeline", run_pipeline),
        ("retention", run_retention),
        ("diversity", run_diversity),
    ];
    // A new fixture directory must be added above (or listed in CONFORMANCE_ONLY_DIRS when no
    // typed v0.2.0 SDK operation exists yet); `schema` holds no fixtures.
    let conformance_only_dirs: &[&str] = &["claim-scope"];
    let mut present: Vec<String> = std::fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.path().is_dir() && entry.file_name() != "schema")
        .map(|entry| entry.file_name().into_string().unwrap())
        .collect();
    present.sort();
    let mut covered: Vec<&str> = suites
        .iter()
        .map(|(dir, _)| *dir)
        .chain(conformance_only_dirs.iter().copied())
        .collect();
    covered.sort_unstable();
    assert_eq!(present, covered, "fixture directories");
    for (dir, run) in suites {
        for entry in std::fs::read_dir(root.join(dir)).unwrap() {
            let path = entry.unwrap().path();
            let fixture: Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let id = fixture["fixture_id"].as_str().unwrap().to_owned();
            let input = &fixture["input"];
            if dir == "lifecycle" && is_b15(input) {
                let handle = client(1, Vec::new()).unwrap();
                let err: SdkError =
                    lifecycle_replay(&handle, machine(&input["machine"]).unwrap(), &[])
                        .unwrap_err();
                assert_eq!(err.code(), SdkErrorCode::CapabilityUnavailable, "{id}");
                continue;
            }
            let Some(got) = run(input) else {
                skipped.push(id);
                continue;
            };
            let expected = &fixture["expected"];
            let want = (
                text(&expected["status"]).unwrap(),
                text(&expected["reason"]),
                text(&expected["final_state"]),
            );
            assert_eq!(got, want, "{id}");
            compared += 1;
        }
    }
    skipped.sort();
    let mut listed = NOT_EXPRESSIBLE.to_vec();
    listed.sort_unstable();
    assert_eq!(skipped, listed, "{compared} fixtures compared");
}
