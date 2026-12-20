//! Guided onboarding walkthrough covering CipherRep roles, selective-disclosure limits,
//! open owner decisions D1–D5, and explicit protocol non-goals.

use crate::envelope::MockEnvelope;

/// Single structured step in the Stage R-B onboarding walkthrough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnboardingStep {
    /// Stable step identifier.
    pub id: &'static str,
    /// 1-based display step number.
    pub step_number: u8,
    /// Accessible section heading.
    pub title: &'static str,
    /// Plain-language overview.
    pub summary: &'static str,
    /// Concrete bullet points.
    pub bullets: &'static [&'static str],
    /// Explicit transparency / boundary caveat.
    pub boundary_note: &'static str,
}

/// Complete ordered onboarding walkthrough steps.
pub const ONBOARDING_STEPS: &[OnboardingStep] = &[
    OnboardingStep {
        id: "roles",
        step_number: 1,
        title: "Protocol Roles & Separation of Duties",
        summary: "CipherRep separates rating authorization, rating submission, encrypted aggregation, presentation control, and verification.",
        bullets: &[
            "Holder: controls presentations and proves that an aggregate meets a verifier policy without disclosing individual ratings.",
            "Issuer (Eligibility Issuer & Rater): authorizes a one-use rating slot for a completed event and issues a signed rating credential in [0, 100].",
            "Aggregator: validates contributions and computes epoch snapshot summaries bound to a policy, domain, and epoch.",
            "Verifier: enforces version gate, policy binding, freshness/replay checks, and (once D3/D4 resolve) cryptographic verification.",
            "Optional Key Custodians / Registry: handle threshold custody or trust roots when deployed; combining roles changes trust assumptions and must be documented.",
        ],
        boundary_note: "In Stage R-B, all roles are simulated with noncryptographic MOCK inputs; no real keys, signatures, or proofs exist.",
    },
    OnboardingStep {
        id: "selective-disclosure-and-linkage",
        step_number: 2,
        title: "Selective Disclosure vs Linkage Boundaries",
        summary: "Intended v1 proves only threshold satisfaction (N >= M AND N > 0 AND S >= T * N) without revealing individual ratings, transaction history, or the exact sum.",
        bullets: &[
            "Intended v1 disclosure: verifier learns only whether the policy predicate holds against an authenticated snapshot and pinned policy.",
            "Intended v1 withheld data: individual ratings r_i, counterparties, and exact score sum S beyond the policy threshold tier.",
            "Linkage boundary: cross-verifier unlinkability is a draft SHOULD goal (spec/protocol.md section 9), NOT an achieved property while D5 is open.",
            "Reason-code boundary: codes like STALE_SNAPSHOT or REPLAYED_CHALLENGE disclose coarse input properties; public error detail policy remains open under D5.",
            "Stage R-B boundary: NO cryptographic hiding is performed here; inputs are synthetic JSON and outputs redact raw ratings and challenge values.",
        ],
        boundary_note: "Do not treat any Stage R-B output as evidence of privacy, anonymity, or cross-verifier unlinkability.",
    },
    OnboardingStep {
        id: "open-gates-d1-d5",
        step_number: 3,
        title: "Open Owner Decisions (D1–D5) Blocking Full Verification",
        summary: "Five owner decisions remain open before a real cryptographic VALID outcome is reachable.",
        bullets: &[
            "D1 (GAP-D): Canonical eligible-set completeness — who authenticates the full rating set and detects omitted ratings (DS-021, DS-024).",
            "D2 (GAP-T): Trust model and custodian deployment — trust roots, threshold custodians, and unavailable trust data handling (DS-025).",
            "D3 (GAP-C): Cryptographic suite — encryption, commitments, ZK proof system, and key lifecycle/zeroization (DS-023, DS-024).",
            "D4 (GAP-C): Canonical wire encoding, domain separation, transcript hashing, time units, and identifier byte lengths (DS-023).",
            "D5 (GAP-R): Leakage, freshness, and revocation policy and revocation trust source (DS-015, DS-018, DS-019, DS-022).",
        ],
        boundary_note: "Until D3 and D4 are decided, cipherrep-sdk::verify_presentation and validate_credential always fail closed with CAPABILITY_UNAVAILABLE.",
    },
    OnboardingStep {
        id: "non-goals",
        step_number: 4,
        title: "Explicit Non-Goals & Stage R-B Mock Rules",
        summary: "CipherRep and this Stage R-B reference app explicitly do NOT solve several out-of-scope threats.",
        bullets: &[
            "Non-goal — Sybil resistance: cryptographic proofs do not prevent fake accounts or wash trading; external issuer policy and economic defenses are required.",
            "Non-goal — Global traffic analysis: CipherRep does not provide network anonymity against timing or metadata correlation.",
            "Non-goal — Rating truthfulness: proofs cannot verify whether a rater was honest or whether a transaction was subjectively satisfactory.",
            "Non-goal — Real-world identity: CipherRep does not prove real-world identity and is not a production identity system.",
            "Stage R-B rules: zero network access, zero telemetry, zero default persistence (writes only to explicit --out), mandatory MOCK banner, and never emits status: VALID.",
        ],
        boundary_note: "Never enter real user ratings, personal identifiers, or key material into this noncryptographic demonstration tool.",
    },
];

/// Build the Stage R-B onboarding walkthrough wrapped in a `MockEnvelope`.
#[must_use]
pub fn run_onboarding() -> MockEnvelope {
    let mut env = MockEnvelope::new("onboarding");
    env.blocking_decisions = vec![
        "D1".to_owned(),
        "D2".to_owned(),
        "D3".to_owned(),
        "D4".to_owned(),
        "D5".to_owned(),
    ];
    env.gate_pending = vec![
        "D1-eligible-set-completeness".to_owned(),
        "D2-trust-model-and-custodians".to_owned(),
        "D3-cryptographic-verification".to_owned(),
        "D4-canonical-wire".to_owned(),
        "D5-revocation-and-freshness-policy".to_owned(),
    ];
    env.disclosures = vec![
        "Stage R-B is noncryptographic MOCK logic only; not production-ready and makes no anonymity, unlinkability, or security claim."
            .to_owned(),
        "No network access, no telemetry, and no default disk writes (files are written only when --out <FILE> is explicitly passed)."
            .to_owned(),
    ];

    let steps_json: Vec<serde_json::Value> = ONBOARDING_STEPS
        .iter()
        .map(|s| {
            serde_json::json!({
                "id": s.id,
                "step_number": s.step_number,
                "title": s.title,
                "summary": s.summary,
                "bullets": s.bullets,
                "boundary_note": s.boundary_note,
            })
        })
        .collect();
    env.summary
        .insert("step_count".to_owned(), serde_json::json!(steps_json.len()));
    env.summary
        .insert("steps".to_owned(), serde_json::Value::Array(steps_json));
    env
}
