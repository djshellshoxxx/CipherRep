//! Deterministic fuzz, stress, and property tests for strict JSON parsing,
//! P10-pipeline composition, and CR-COM-001 retention invariants.
//!
//! Uses a fixed-seed NONCRYPTOGRAPHIC SplitMix64 generator (zero external RNG/crypto
//! dependencies). Reproducible across runs and platforms.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::Path;

use cipherrep_conformance::json::{Json, MAX_SAFE_MAGNITUDE, parse_strict};
use cipherrep_conformance::profiles::{
    cr_com_retention, p02_freshness, p02_policy_binding, p05_lifecycle, p06_version_gate,
    p10_pipeline, p11_diversity_confidence, r0_arithmetic,
};
use cipherrep_lifecycle::{
    AuthEvent, Authorization, ContribEvent, Contribution, ExpiryPolicy, RecordClass,
    RetentionAction, RetentionState, evaluate_retention, replay,
};
use cipherrep_reputation::evaluate as evaluate_r0;
use cipherrep_types::{Outcome, Reason, Status};
use cipherrep_verifier::{
    ChallengeStore, Identifier, Instant, LocalVersion, MessageVersion, Presentation,
    PresentedBinding, VerifierGateInput, VerifierPolicy, check_noncrypto_pipeline,
};

/// NONCRYPTOGRAPHIC SplitMix64 test-input generator. Fixed seed, reproducible.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn usize_below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(bound).unwrap()).unwrap()
    }

    fn i64_range(&mut self, max_inclusive: i64) -> i64 {
        let span = u64::try_from(max_inclusive).unwrap().saturating_add(1);
        i64::try_from(self.next_u64() % span).unwrap()
    }

    fn bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

#[test]
fn parser_deep_nesting_never_overflows_stack() {
    for depth in [1_usize, 16, 64, 127, 128, 129, 256, 1024, 10_000] {
        // Nested arrays: [[[...0...]]]
        let mut arr = String::with_capacity(depth * 2 + 1);
        for _ in 0..depth {
            arr.push('[');
        }
        arr.push('0');
        for _ in 0..depth {
            arr.push(']');
        }
        let arr_res = parse_strict(&arr);
        if depth > 128 {
            assert!(
                arr_res.is_err(),
                "expected recursion limit rejection for array depth {depth}"
            );
        }

        // Nested objects: {"a":{"a":...0...}}
        let mut obj = String::with_capacity(depth * 6 + 1);
        for _ in 0..depth {
            obj.push_str(r#"{"a":"#);
        }
        obj.push('0');
        for _ in 0..depth {
            obj.push('}');
        }
        let obj_res = parse_strict(&obj);
        if depth > 128 {
            assert!(
                obj_res.is_err(),
                "expected recursion limit rejection for object depth {depth}"
            );
        }

        // Alternating array/object nesting
        let mut alt = String::with_capacity(depth * 7 + 1);
        for i in 0..depth {
            if i % 2 == 0 {
                alt.push('[');
            } else {
                alt.push_str(r#"{"k":"#);
            }
        }
        alt.push_str("null");
        for i in (0..depth).rev() {
            if i % 2 == 0 {
                alt.push(']');
            } else {
                alt.push('}');
            }
        }
        let alt_res = parse_strict(&alt);
        if depth > 128 {
            assert!(
                alt_res.is_err(),
                "expected recursion limit rejection for alternating depth {depth}"
            );
        }
    }
}

#[test]
fn parser_rejects_duplicate_keys_at_arbitrary_depths_and_escapes() {
    let mut rng = SplitMix64(0xD00D_0001);

    // Escaped-key equivalence and empty-string duplicate keys
    for doc in [
        r#"{"a":1,"\u0061":2}"#,
        r#"{"":1,"":2}"#,
        r#"{"k":{"x":1,"y":2,"x":3}}"#,
        r#"[{"a":1},{"b":2,"c":[{"d":1,"d":2}]}]"#,
        r#"{"caf\u00e9":1,"café":2}"#,
    ] {
        assert!(parse_strict(doc).is_err(), "accepted duplicate key: {doc}");
    }

    // 1000 randomized nested objects with a duplicate key injected at random depth
    let keys = ["alpha", "beta", "gamma", "delta", "eps", "zeta"];
    for _ in 0..1000 {
        let depth = rng.usize_below(40);
        let dup_key = keys[rng.usize_below(keys.len())];
        let mut s = String::new();
        for d in 0..depth {
            let k = keys[(d + rng.usize_below(keys.len())) % keys.len()];
            s.push_str(&format!(r#"{{"{k}":"#));
        }
        s.push_str(&format!(r#"{{"{dup_key}":1,"other":2,"{dup_key}":3}}"#));
        for _ in 0..depth {
            s.push('}');
        }
        assert!(
            parse_strict(&s).is_err(),
            "failed to reject duplicate key at depth {depth}"
        );
    }
}

#[test]
fn parser_rejects_lone_surrogates_bad_escapes_and_invalid_utf8() {
    let malformed_strings = [
        r#""\uD800""#,
        r#""\uDBFF""#,
        r#""\uDC00""#,
        r#""\uDFFF""#,
        r#""\uDC00\uD800""#,
        r#""\uD83D""#,
        r#""\uD83Dabc""#,
        r#""\u123""#,
        r#""\u123G""#,
        r#""\x41""#,
        r#""\a""#,
        "\"raw\x00nul\"",
        "\"raw\nnewline\"",
        "\"raw\ttab\"",
        "\"raw\x1fctrl\"",
        "\u{FEFF}{}",
    ];
    for case in malformed_strings {
        assert!(
            parse_strict(case).is_err(),
            "should reject malformed JSON string/BOM: {case:?}"
        );
    }

    // Invalid UTF-8 byte sequences fail closed at UTF-8 boundary before parse_strict
    let bad_utf8: &[&[u8]] = &[
        b"{\"a\":\"\xff\"}",
        b"{\"a\":\"\xfe\"}",
        b"\xc0\xaf",
        b"\xe0\x80\xaf",
        b"\xed\xa0\x80", // UTF-8 encoded lone high surrogate U+D800
        b"\xed\xbf\xbf", // UTF-8 encoded lone low surrogate U+DFFF
        b"\xf4\x90\x80\x80",
        b"\x80",
        b"\xc2",
        b"\xe2\x82",
    ];
    for bytes in bad_utf8 {
        assert!(
            std::str::from_utf8(bytes).is_err(),
            "expected invalid UTF-8 for {bytes:?}"
        );
    }
}

#[test]
fn parser_integer_and_float_boundaries() {
    let max_safe = i64::try_from(MAX_SAFE_MAGNITUDE).unwrap();
    assert_eq!(parse_strict("0").unwrap(), Json::Int(0));
    // serde_json visits JSON `-0` via visit_f64(-0.0), so strict decoding rejects `-0` as an integer.
    assert!(matches!(
        parse_strict("-0").unwrap(),
        Json::Float(x) if x == 0.0 && x.is_sign_negative()
    ));
    assert_eq!(
        parse_strict(&max_safe.to_string()).unwrap(),
        Json::Int(max_safe)
    );
    assert_eq!(
        parse_strict(&(-max_safe).to_string()).unwrap(),
        Json::Int(-max_safe)
    );

    // Integers beyond +-(2^53-1) must NEVER decode as Json::Int
    let unsafe_literals = [
        (max_safe + 1).to_string(),
        (-(max_safe + 1)).to_string(),
        i64::MAX.to_string(),
        i64::MIN.to_string(),
        u64::MAX.to_string(),
        "18446744073709551616".to_owned(), // u64::MAX + 1
        "-9223372036854775809".to_owned(), // i64::MIN - 1
        "99999999999999999999999999999999999999".to_owned(),
        "-99999999999999999999999999999999999999".to_owned(),
        format!("1{}", "0".repeat(400)),
    ];
    for lit in &unsafe_literals {
        let parsed = parse_strict(lit);
        assert!(
            matches!(parsed, Ok(Json::UnsafeInt | Json::Float(_)) | Err(_)),
            "unsafe literal {lit} produced unexpected result: {parsed:?}"
        );
    }

    // Float and exponent notation must NEVER decode as Json::Int
    for lit in [
        "0.0", "-0.0", "1.0", "90.0", "1e0", "1e2", "1E+2", "1e-0", "1.5", "-1e-5", "1e309",
    ] {
        let parsed = parse_strict(lit);
        assert!(
            matches!(parsed, Ok(Json::Float(_)) | Err(_)),
            "float/exp literal {lit} produced unexpected result: {parsed:?}"
        );
    }

    // Randomized integers across full i64 and u64 range
    let mut rng = SplitMix64(0xB00B_0002);
    for _ in 0..2000 {
        let raw = rng.next_u64();
        let as_signed = raw as i64;
        let s_signed = as_signed.to_string();
        let parsed = parse_strict(&s_signed).unwrap();
        if as_signed.unsigned_abs() <= MAX_SAFE_MAGNITUDE {
            assert_eq!(parsed, Json::Int(as_signed));
        } else {
            assert_eq!(parsed, Json::UnsafeInt);
        }
        let s_unsigned = raw.to_string();
        let parsed_u = parse_strict(&s_unsigned).unwrap();
        if raw <= MAX_SAFE_MAGNITUDE {
            assert_eq!(parsed_u, Json::Int(i64::try_from(raw).unwrap()));
        } else {
            assert_eq!(parsed_u, Json::UnsafeInt);
        }
    }
}

#[test]
fn parser_rejects_every_strict_prefix_of_checked_in_fixtures() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures");
    let sample_paths = [
        dir.join("pipeline/pipe-all-gates-pass-continue.json"),
        dir.join("retention/ret-conv-after-send-at-boundary-eligible.json"),
        dir.join("diversity/div-exact-boundaries-continue.json"),
        dir.join("arithmetic/arithmetic-spec-pass-1800-of-20.json"),
        dir.join("freshness/fresh-within-bounds.json"),
        dir.join("policy/policy-exact-match.json"),
    ];
    for p in sample_paths {
        let text = std::fs::read_to_string(&p).unwrap();
        let trimmed = text.trim_end();
        assert!(parse_strict(trimmed).is_ok(), "control parse failed: {p:?}");
        for (idx, _) in trimmed.char_indices() {
            if idx == 0 {
                assert!(parse_strict("").is_err());
                continue;
            }
            let prefix = &trimmed[..idx];
            assert!(
                parse_strict(prefix).is_err(),
                "strict prefix len {idx} of {p:?} unexpectedly parsed"
            );
        }
    }
}

fn gen_random_json_string(rng: &mut SplitMix64, depth: usize) -> String {
    if depth >= 5 {
        return match rng.usize_below(6) {
            0 => "null".to_owned(),
            1 => "true".to_owned(),
            2 => "false".to_owned(),
            3 => (rng.i64_range(200) - 50).to_string(),
            4 => "1.5".to_owned(),
            _ => r#""tok""#.to_owned(),
        };
    }
    match rng.usize_below(8) {
        0 => "null".to_owned(),
        1 => "true".to_owned(),
        2 => (rng.next_u64() as i64).to_string(),
        3 => {
            let pool = [
                "authorization",
                "contribution",
                "conversational_message",
                "reputation_evidence",
                "no_expiry",
                "after_send",
                "after_read",
                "evaluate",
                "purge",
                "",
                "suite-a",
                "issued",
                "consumed",
            ];
            format!(r#""{}""#, pool[rng.usize_below(pool.len())])
        }
        4 | 5 => {
            let len = rng.usize_below(5);
            let mut out = String::from("[");
            for i in 0..len {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&gen_random_json_string(rng, depth + 1));
            }
            out.push(']');
            out
        }
        _ => {
            let keys = [
                "version",
                "policy",
                "freshness",
                "lifecycle",
                "arithmetic",
                "local",
                "message",
                "verifier",
                "presentation",
                "record_class",
                "mode",
                "ttl",
                "sent_at",
                "read_at",
                "now",
                "requested_action",
                "ratings",
                "threshold",
                "minimum_count",
                "machine",
                "events",
                "major",
                "minor",
                "critical",
            ];
            let len = rng.usize_below(6);
            let mut used = Vec::new();
            let mut out = String::from("{");
            for _ in 0..len {
                let k = keys[rng.usize_below(keys.len())];
                if used.contains(&k) {
                    continue;
                }
                if !used.is_empty() {
                    out.push(',');
                }
                used.push(k);
                out.push_str(&format!(
                    r#""{k}":{}"#,
                    gen_random_json_string(rng, depth + 1)
                ));
            }
            out.push('}');
            out
        }
    }
}

#[test]
fn fuzz_random_mutations_and_adapter_totality() {
    let mut rng = SplitMix64(0xF022_0003);
    let alphabet = b"{}[],:\"0123456789-+.eEtfnula\\uD800 \t\n\r!@#";

    // 2500 mutated random byte strings -> parse_strict never panics
    for _ in 0..2500 {
        let len = rng.usize_below(120);
        let mut buf = Vec::with_capacity(len);
        for _ in 0..len {
            buf.push(alphabet[rng.usize_below(alphabet.len())]);
        }
        if let Ok(s) = std::str::from_utf8(&buf) {
            let _ = parse_strict(s);
        }
    }

    // 2500 random valid JSON values fed into ALL 7 profile adapters -> never panics,
    // all outcomes have well-formed (status, reason) coupling, and non-arithmetic
    // profiles NEVER emit Status::Valid.
    fn assert_non_valid_gate(name: &str, o: Outcome, input: &str) {
        assert_ne!(o.status, Status::Valid, "{name} emitted VALID on {input}");
        assert_eq!(
            o.status == Status::Continue,
            o.reason.is_none(),
            "{name} malformed (status, reason) = {o:?} on {input}"
        );
    }

    for _ in 0..2500 {
        let s = gen_random_json_string(&mut rng, 0);
        if let Ok(doc) = parse_strict(&s) {
            if let Some(o) = r0_arithmetic(Some(&doc)) {
                assert_eq!(
                    o.status == Status::Valid,
                    o.reason.is_none(),
                    "r0_arithmetic malformed (status, reason) = {o:?} on {s}"
                );
            }
            if let Some(o) = p06_version_gate(Some(&doc)) {
                assert_non_valid_gate("p06_version_gate", o, &s);
            }
            if let Some(o) = p02_policy_binding(Some(&doc)) {
                assert_non_valid_gate("p02_policy_binding", o, &s);
            }
            if let Some(o) = p02_freshness(Some(&doc)) {
                assert_non_valid_gate("p02_freshness", o, &s);
            }
            if let Some((o, final_state)) = p05_lifecycle(Some(&doc)) {
                assert_non_valid_gate("p05_lifecycle", o, &s);
                assert_eq!(
                    o.status == Status::Continue,
                    final_state.is_some(),
                    "p05_lifecycle state/status mismatch on {s}"
                );
            }
            if let Some(o) = p10_pipeline(Some(&doc)) {
                assert_non_valid_gate("p10_pipeline", o, &s);
            }
            if let Some((o, state)) = cr_com_retention(Some(&doc)) {
                assert_non_valid_gate("cr_com_retention", o, &s);
                assert_eq!(
                    o.status == Status::Continue,
                    state.is_some(),
                    "cr_com_retention state/status mismatch on {s}"
                );
            }
            if let Some(o) = p11_diversity_confidence(Some(&doc)) {
                assert_non_valid_gate("p11_diversity_confidence", o, &s);
            }
        }
    }
}

#[test]
fn stress_retention_invariants_across_4000_cases() {
    let mut rng = SplitMix64(0xC0DE_0004);
    let edge_ticks = [
        i64::MIN,
        -100,
        -1,
        0,
        1,
        1000,
        i64::try_from(MAX_SAFE_MAGNITUDE).unwrap(),
        i64::MAX - 10,
        i64::MAX - 1,
        i64::MAX,
    ];

    // Exhaustive edge-tick grid across all combinations
    for &rc in &[
        RecordClass::ConversationalMessage,
        RecordClass::ReputationEvidence,
    ] {
        for &action in &[RetentionAction::Evaluate, RetentionAction::Purge] {
            for &sent in &edge_ticks {
                for &now in &edge_ticks {
                    for &ttl in &[-1_i64, 0, 1, 10, i64::MAX] {
                        for policy in [
                            ExpiryPolicy::NoExpiry,
                            ExpiryPolicy::AfterSend { ttl },
                            ExpiryPolicy::AfterRead { ttl },
                        ] {
                            let res = evaluate_retention(rc, policy, sent, None, now, action);
                            assert_ne!(res.outcome.status, Status::Valid);
                            if rc == RecordClass::ReputationEvidence {
                                assert_ne!(res.state, Some(RetentionState::ExpiredPurgeEligible));
                                assert_ne!(res.state, Some(RetentionState::Purged));
                            }
                        }
                    }
                }
            }
        }
    }

    // 4000 randomized stress cases verifying exact mathematical specification
    for _ in 0..4000 {
        let rc = if rng.bool() {
            RecordClass::ConversationalMessage
        } else {
            RecordClass::ReputationEvidence
        };
        let action = if rng.bool() {
            RetentionAction::Evaluate
        } else {
            RetentionAction::Purge
        };
        let sent_at = rng.i64_range(10_000_000);
        let now = sent_at + rng.i64_range(10_000_000);
        let read_at = if rng.bool() {
            Some(sent_at + rng.i64_range(now - sent_at))
        } else {
            None
        };
        let ttl = rng.i64_range(10_000_000);
        let policy = match rng.usize_below(3) {
            0 => ExpiryPolicy::NoExpiry,
            1 => ExpiryPolicy::AfterSend { ttl },
            _ => ExpiryPolicy::AfterRead { ttl },
        };

        let res = evaluate_retention(rc, policy, sent_at, read_at, now, action);
        assert_ne!(res.outcome.status, Status::Valid);

        if rc == RecordClass::ReputationEvidence {
            if matches!(policy, ExpiryPolicy::NoExpiry) && action == RetentionAction::Evaluate {
                assert_eq!(res.outcome, Outcome::new(Status::Continue, None));
                assert_eq!(res.state, Some(RetentionState::Retained));
            } else {
                assert_eq!(res.outcome, Outcome::invalid(Reason::PolicyMismatch));
                assert_eq!(res.state, None);
            }
            continue;
        }

        let expected_expired = match policy {
            ExpiryPolicy::NoExpiry => false,
            ExpiryPolicy::AfterSend { ttl } => now >= sent_at + ttl,
            ExpiryPolicy::AfterRead { ttl } => read_at.is_some_and(|r| now >= r + ttl),
        };
        match (expected_expired, action) {
            (false, RetentionAction::Evaluate) => {
                assert_eq!(res.outcome, Outcome::new(Status::Continue, None));
                assert_eq!(res.state, Some(RetentionState::Retained));
            }
            (true, RetentionAction::Evaluate) => {
                assert_eq!(res.outcome, Outcome::new(Status::Continue, None));
                assert_eq!(res.state, Some(RetentionState::ExpiredPurgeEligible));
            }
            (true, RetentionAction::Purge) => {
                assert_eq!(res.outcome, Outcome::new(Status::Continue, None));
                assert_eq!(res.state, Some(RetentionState::Purged));
            }
            (false, RetentionAction::Purge) => {
                assert_eq!(res.outcome, Outcome::invalid(Reason::InvalidTransition));
                assert_eq!(res.state, None);
            }
        }
    }
}

struct SeenSet<'a>(&'a [&'a str]);

impl ChallengeStore for SeenSet<'_> {
    fn has_seen(&self, challenge: Identifier<'_>) -> bool {
        self.0.iter().any(|s| *s == challenge.as_str())
    }
}

#[test]
fn stress_p10_pipeline_precedence_and_non_overclaim_across_4000_cases() {
    let mut rng = SplitMix64(0x9100_0005);
    let known = [Identifier::new("policy-id").unwrap()];
    let suites = [Identifier::new("suite-a").unwrap()];

    for _ in 0..4000 {
        let ver_bad_major = rng.bool();
        let ver_bad_crit = rng.bool();
        let pol_bad_suite = rng.bool();
        let pol_bad_domain = rng.bool();
        let pol_bad_aud = rng.bool();
        let fresh_future = rng.bool();
        let fresh_expired = rng.bool();
        let fresh_stale = rng.bool();
        let fresh_replay = rng.bool();
        let lc_bad_auth = rng.bool();
        let lc_bad_contrib = rng.bool();
        let arith_bad = rng.bool();

        let crit = if ver_bad_crit {
            vec![Identifier::new("unknown-ext").unwrap()]
        } else {
            vec![Identifier::new("policy-id").unwrap()]
        };
        let msg_major = if ver_bad_major { 2 } else { 1 };
        let suite = if pol_bad_suite { "suite-x" } else { "suite-a" };
        let domain = if pol_bad_domain {
            "lending.loan"
        } else {
            "marketplace.trade"
        };
        let aud = if pol_bad_aud {
            "verifier-2"
        } else {
            "verifier-1"
        };

        // Construct simultaneous freshness violations independently:
        // issued_at = 1000, expires_at = 2000, max_snapshot_age = 100.
        let (now, snap) = match (fresh_future, fresh_expired, fresh_stale) {
            (true, true, _) => (2000_i64, 2050_i64), // snap > now AND now >= expires
            (true, false, true) => (900_i64, 700_i64), // now < issued AND now - snap > 100
            (true, false, false) => (900_i64, 850_i64), // now < issued only
            (false, true, true) => (2000_i64, 1800_i64), // now >= expires AND now - snap > 100
            (false, true, false) => (2000_i64, 1950_i64), // now >= expires only
            (false, false, true) => (1500_i64, 1300_i64), // now - snap > 100 only
            (false, false, false) => (1500_i64, 1450_i64), // fresh
        };
        let cid = if fresh_replay { "c-old" } else { "c-new" };

        let verifier_input = VerifierGateInput {
            local_version: LocalVersion::new(1, &known),
            message_version: MessageVersion::new(msg_major, rng.next_u64() % 10, &crit),
            verifier_policy: VerifierPolicy::new(
                Identifier::new("market-trade-v1").unwrap(),
                Identifier::new("marketplace.trade").unwrap(),
                Identifier::new("verifier-1").unwrap(),
                &suites,
            ),
            presented_binding: PresentedBinding::new(
                Identifier::new("market-trade-v1").unwrap(),
                Identifier::new(domain).unwrap(),
                Identifier::new(suite).unwrap(),
                Identifier::new(aud).unwrap(),
            ),
            now: Instant::new(now).unwrap(),
            presentation: Presentation::new(
                Instant::new(1000).unwrap(),
                Instant::new(2000).unwrap(),
                Instant::new(snap).unwrap(),
                Identifier::new(cid).unwrap(),
            )
            .unwrap(),
            max_snapshot_age: 100,
        };

        let auth_events = if lc_bad_auth {
            vec![AuthEvent::Issued, AuthEvent::Consumed, AuthEvent::Consumed]
        } else {
            vec![AuthEvent::Issued, AuthEvent::Consumed]
        };
        let contrib_events = if lc_bad_contrib {
            vec![ContribEvent::Included]
        } else {
            vec![ContribEvent::Validated, ContribEvent::Included]
        };
        let lc_outcomes = [
            match replay::<Authorization>(&auth_events) {
                Ok(_) => Outcome::new(Status::Continue, None),
                Err(e) => Outcome::invalid(e.reason()),
            },
            match replay::<Contribution>(&contrib_events) {
                Ok(_) => Outcome::new(Status::Continue, None),
                Err(e) => Outcome::invalid(e.reason()),
            },
        ];

        let ratings: &[i64] = if arith_bad { &[80, 80] } else { &[95, 90] };

        let got =
            check_noncrypto_pipeline(&verifier_input, &SeenSet(&["c-old"]), lc_outcomes, || {
                evaluate_r0(ratings, 90, 2)
            });

        // Non-overclaim invariant: P10 pipeline must NEVER emit Status::Valid
        assert_ne!(got.status, Status::Valid);

        // Exact precedence oracle
        let want = if ver_bad_major {
            Outcome::new(Status::Unsupported, Some(Reason::UnsupportedVersion))
        } else if ver_bad_crit {
            Outcome::new(Status::Unsupported, Some(Reason::UnsupportedCriticalField))
        } else if pol_bad_suite {
            Outcome::new(Status::Unsupported, Some(Reason::UnsupportedSuite))
        } else if pol_bad_domain {
            Outcome::invalid(Reason::PolicyMismatch)
        } else if pol_bad_aud {
            Outcome::invalid(Reason::AudienceMismatch)
        } else if fresh_future {
            Outcome::invalid(Reason::NotYetValid)
        } else if fresh_expired {
            Outcome::new(Status::Stale, Some(Reason::ExpiredPresentation))
        } else if fresh_stale {
            Outcome::new(Status::Stale, Some(Reason::StaleSnapshot))
        } else if fresh_replay {
            Outcome::invalid(Reason::ReplayedChallenge)
        } else if lc_bad_auth {
            Outcome::invalid(Reason::DuplicateAuthorization)
        } else if lc_bad_contrib {
            Outcome::invalid(Reason::InvalidTransition)
        } else if arith_bad {
            Outcome::invalid(Reason::PolicyMismatch)
        } else {
            Outcome::new(Status::Continue, None)
        };

        assert_eq!(got, want);
    }
}

#[test]
fn fuzz_p11_diversity_adapter_totality_and_non_overclaim() {
    let mut rng = SplitMix64(0xD17E_0006);
    let provenances = [
        "native", "imported", "legacy", "external", "wrapped", "unknown", "Native", "",
    ];
    let cps = [
        "cp-1",
        "cp-2",
        "Alice",
        "alice",
        "__proto__",
        "constructor",
        "",
    ];

    for _ in 0..2000 {
        let u_min = rng.i64_range(6) - 1;
        let repeat_k = rng.i64_range(5);
        let r_min = rng.i64_range(5) - 1;
        let cap = rng.i64_range(5) - 1;
        let d_min = rng.i64_range(10) - 1;
        let t_min = rng.i64_range(10) - 1;
        let count = rng.usize_below(12);
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            let cp = cps[rng.usize_below(cps.len())];
            let rating = rng.i64_range(110) - 5;
            let prov = provenances[rng.usize_below(provenances.len())];
            items.push(format!(
                r#"{{"counterparty_id":"{cp}","rating":{rating},"provenance":"{prov}"}}"#
            ));
        }
        let extra = if rng.usize_below(10) == 0 {
            r#","extra":1"#
        } else {
            ""
        };
        let doc_str = format!(
            r#"{{"policy":{{"min_unique_counterparties":{u_min},"repeat_k":{repeat_k},"min_repeat_counterparties":{r_min},"per_counterparty_cap":{cap},"min_saturated_depth":{d_min},"min_total_ratings":{t_min}}},"contributions":[{}]{extra}}}"#,
            items.join(",")
        );
        let parsed = parse_strict(&doc_str).unwrap();
        let outcome = p11_diversity_confidence(Some(&parsed))
            .unwrap_or_else(|| Outcome::invalid(Reason::InvalidEncoding));
        assert_ne!(outcome.status, Status::Valid);
        assert_eq!(
            outcome.status == Status::Continue,
            outcome.reason.is_none(),
            "malformed outcome {outcome:?} on {doc_str}"
        );
    }
}
