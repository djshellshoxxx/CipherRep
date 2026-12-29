//! Deterministic human-readable and JSON formatters wrapped by the Stage R-B safety guard.
//!
//! Every formatted output passes through [`verify_output_safety`] before being returned.

use std::fmt::Write as _;

use crate::envelope::{
    MOCK_BANNER, MockBatchEnvelope, MockEnvelope, RefAppError, verify_output_safety,
};
use crate::onboarding::ONBOARDING_STEPS;

/// Render a single [`MockEnvelope`] as human-readable text or `refapp-mock-v0` JSON and enforce
/// the mandatory Stage R-B safety guard before returning.
///
/// # Errors
/// Returns [`RefAppError::SafetyGuardViolation`] if any anti-overclaim invariant is violated.
pub fn render_envelope(env: &MockEnvelope, as_json: bool) -> Result<String, RefAppError> {
    let rendered = if as_json {
        let mut s = serde_json::to_string_pretty(env).map_err(|_| {
            RefAppError::SafetyGuardViolation("failed to serialize MockEnvelope to JSON")
        })?;
        s.push('\n');
        s
    } else {
        format_human_envelope(env)
    };
    verify_output_safety(&rendered, as_json)?;
    Ok(rendered)
}

/// Render a [`MockBatchEnvelope`] (`run-scenario --all`) as human-readable text or `refapp-mock-v0`
/// JSON and enforce the mandatory Stage R-B safety guard before returning.
///
/// # Errors
/// Returns [`RefAppError::SafetyGuardViolation`] if any anti-overclaim invariant is violated.
pub fn render_batch(batch: &MockBatchEnvelope, as_json: bool) -> Result<String, RefAppError> {
    let rendered = if as_json {
        let mut s = serde_json::to_string_pretty(batch).map_err(|_| {
            RefAppError::SafetyGuardViolation("failed to serialize MockBatchEnvelope to JSON")
        })?;
        s.push('\n');
        s
    } else {
        format_human_batch(batch)
    };
    verify_output_safety(&rendered, as_json)?;
    Ok(rendered)
}

fn format_human_envelope(env: &MockEnvelope) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{MOCK_BANNER}");
    let _ = writeln!(out, "operation: {}", env.operation);

    if let Some(ref sid) = env.scenario_id {
        let _ = writeln!(out, "scenario_id: {sid}");
    }
    if let Some(ref fid) = env.fixture_id {
        let _ = writeln!(out, "fixture_id: {fid}");
    }
    if let Some(ref prof) = env.profile {
        let _ = writeln!(out, "profile: {prof}");
    }
    // Rules 6 & 7: omit `status` line when None (passing arithmetic, lifecycle, retention, pipeline CONTINUE, GAP).
    if let Some(status) = env.status {
        let _ = writeln!(out, "status: {}", status.as_str());
    }
    if let Some(ref gate) = env.arithmetic_gate {
        let _ = writeln!(out, "arithmetic_gate: {gate}");
    }
    if let Some(ref gate) = env.lifecycle_gate {
        let _ = writeln!(out, "lifecycle_gate: {gate}");
    }
    if let Some(ref gate) = env.pipeline_gate {
        let _ = writeln!(out, "pipeline_gate: {gate}");
    }
    if let Some(ref gate) = env.diversity_gate {
        let _ = writeln!(out, "diversity_gate: {gate}");
    }
    if let Some(ref fs) = env.final_state {
        let _ = writeln!(out, "final_state: {fs}");
    }
    if let Some(ref reason) = env.reason {
        let _ = writeln!(out, "reason: {reason}");
    }
    if let Some(ref gap) = env.gap {
        let _ = writeln!(out, "gap: {gap}");
    }
    if !env.blocking_decisions.is_empty() {
        let _ = writeln!(
            out,
            "blocking_decisions: {}",
            env.blocking_decisions.join(", ")
        );
    }
    if !env.gate_pending.is_empty() {
        let _ = writeln!(out, "gate_pending: {}", env.gate_pending.join(", "));
    }
    if !env.checks_passed.is_empty() {
        let _ = writeln!(out, "checks_passed: {}", env.checks_passed.join(", "));
    }
    if let Some(ref notice) = env.provisional_notice {
        let _ = writeln!(out, "provisional_notice: {notice}");
    }

    if env.operation == "onboarding" {
        let _ = writeln!(out);
        for step in ONBOARDING_STEPS {
            let _ = writeln!(out, "Step {}: {}", step.step_number, step.title);
            let _ = writeln!(out, "  {}", step.summary);
            for bullet in step.bullets {
                let _ = writeln!(out, "  - {bullet}");
            }
            let _ = writeln!(out, "  Boundary: {}", step.boundary_note);
            let _ = writeln!(out);
        }
    } else if !env.summary.is_empty() {
        let _ = writeln!(out, "summary:");
        for (key, val) in &env.summary {
            match val {
                serde_json::Value::String(s) => {
                    let _ = writeln!(out, "  {key}: {s}");
                }
                serde_json::Value::Array(items) => {
                    let _ = writeln!(out, "  {key}:");
                    for item in items {
                        let _ = writeln!(out, "    - {item}");
                    }
                }
                serde_json::Value::Object(map) => {
                    let _ = writeln!(out, "  {key}:");
                    for (sub_k, sub_v) in map {
                        let _ = writeln!(out, "    {sub_k}: {sub_v}");
                    }
                }
                other => {
                    let _ = writeln!(out, "  {key}: {other}");
                }
            }
        }
    }

    if !env.disclosures.is_empty() {
        let _ = writeln!(out, "disclosures:");
        for d in &env.disclosures {
            let _ = writeln!(out, "  - {d}");
        }
    }

    out
}

fn format_human_batch(batch: &MockBatchEnvelope) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{MOCK_BANNER}");
    let _ = writeln!(out, "operation: {} (--all)", batch.operation);
    let _ = writeln!(
        out,
        "scenarios: {} total (fixture_backed: {}, gap: {})",
        batch.scenario_count, batch.fixture_backed_count, batch.gap_count
    );
    let _ = writeln!(out);

    for item in &batch.scenarios {
        let sid = item.scenario_id.as_deref().unwrap_or("UNKNOWN");
        let title = item
            .summary
            .get("scenario_title")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let outcome = if let Some(ref gate) = item.arithmetic_gate {
            format!("arithmetic_gate={gate}")
        } else if let Some(ref gate) = item.lifecycle_gate {
            match (&item.final_state, &item.reason) {
                (Some(fs), _) => format!("lifecycle_gate={gate} final_state={fs}"),
                (_, Some(r)) => format!("lifecycle_gate={gate} reason={r}"),
                _ => format!("lifecycle_gate={gate}"),
            }
        } else if let Some(ref gate) = item.pipeline_gate {
            format!("pipeline_gate={gate}")
        } else if let Some(ref gate) = item.diversity_gate {
            format!("diversity_gate={gate}")
        } else if let Some(st) = item.status {
            match &item.reason {
                Some(r) => format!("outcome={}/{}", st.as_str(), r),
                None => format!("outcome={}", st.as_str()),
            }
        } else if let Some(ref gap) = item.gap {
            format!("gap={gap} blocking=[{}]", item.blocking_decisions.join(","))
        } else {
            "none".to_owned()
        };

        let source = item.fixture_id.as_deref().unwrap_or("no-fixture (GAP)");
        let _ = writeln!(out, "- {sid}: {title} | {outcome} | source={source}");
        if let Some(ref gap) = item.gap
            && item.fixture_id.is_some()
        {
            let _ = writeln!(out, "    verifier_mapping_gap: {gap}");
        }
        if !item.gate_pending.is_empty() {
            let _ = writeln!(out, "    gate_pending: {}", item.gate_pending.join(", "));
        }
        if let Some(ref notice) = item.provisional_notice {
            let _ = writeln!(out, "    provisional_notice: {notice}");
        }
    }

    out
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;
    use crate::envelope::{MOCK_CRYPTO, MOCK_MODE, MOCK_SCHEMA, MockVerifierStatus};

    #[test]
    fn human_render_always_starts_with_banner_and_omits_null_status() {
        let mut env = MockEnvelope::new("check");
        env.arithmetic_gate = Some("PASS".to_owned());
        let text = render_envelope(&env, false).unwrap();
        assert_eq!(text.lines().next(), Some(MOCK_BANNER));
        assert!(text.contains("arithmetic_gate: PASS"));
        assert!(!text.lines().any(|l| l.trim_start().starts_with("status:")));
    }

    #[test]
    fn human_render_shows_non_passing_status_and_reason() {
        let mut env = MockEnvelope::new("run-fixture");
        env.fixture_id = Some("fresh-snapshot-too-old".to_owned());
        env.status = Some(MockVerifierStatus::Stale);
        env.reason = Some("STALE_SNAPSHOT".to_owned());
        let text = render_envelope(&env, false).unwrap();
        assert_eq!(text.lines().next(), Some(MOCK_BANNER));
        assert!(text.contains("status: STALE"));
        assert!(text.contains("reason: STALE_SNAPSHOT"));
    }

    #[test]
    fn batch_json_render_includes_mandatory_header_and_items() {
        let mut a = MockEnvelope::new("run-scenario");
        a.scenario_id = Some("DS-001".to_owned());
        a.arithmetic_gate = Some("PASS".to_owned());
        let mut b = MockEnvelope::new("run-scenario");
        b.scenario_id = Some("DS-021".to_owned());
        b.gap = Some("GAP-D".to_owned());
        let batch = MockBatchEnvelope::from_scenarios(vec![a, b]);
        let rendered = render_batch(&batch, true).unwrap();
        let val: serde_json::Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(val["schema"], MOCK_SCHEMA);
        assert_eq!(val["mode"], MOCK_MODE);
        assert_eq!(val["crypto"], MOCK_CRYPTO);
        assert!(val["suite_id"].is_null());
        assert_eq!(val["banner"], MOCK_BANNER);
        assert_eq!(val["scenario_count"], 2);
    }

    #[test]
    fn batch_human_render_displays_pipeline_and_diversity_gates() {
        let mut pipe = MockEnvelope::new("pipeline");
        pipe.scenario_id = Some("PIPE-1".to_owned());
        pipe.fixture_id = Some("pipe-all-gates-pass-continue".to_owned());
        pipe.pipeline_gate = Some("CONTINUE".to_owned());
        pipe.summary.insert(
            "scenario_title".to_owned(),
            serde_json::json!("Pipeline continue"),
        );

        let mut div = MockEnvelope::new("diversity");
        div.scenario_id = Some("DIV-1".to_owned());
        div.fixture_id = Some("div-exact-boundaries-continue".to_owned());
        div.diversity_gate = Some("CONTINUE".to_owned());
        div.summary.insert(
            "scenario_title".to_owned(),
            serde_json::json!("Diversity continue"),
        );

        let batch = MockBatchEnvelope::from_scenarios(vec![pipe, div]);
        let human = render_batch(&batch, false).unwrap();
        assert_eq!(human.lines().next(), Some(MOCK_BANNER));
        assert!(
            human.contains("pipeline_gate=CONTINUE"),
            "missing pipeline_gate in human batch output:\n{human}"
        );
        assert!(
            human.contains("diversity_gate=CONTINUE"),
            "missing diversity_gate in human batch output:\n{human}"
        );
        assert!(
            !human.contains("| none |"),
            "batch human render must not drop pipeline_gate to none:\n{human}"
        );
    }
}
