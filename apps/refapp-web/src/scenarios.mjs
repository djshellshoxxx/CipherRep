/**
 * Curated Demo Scenarios DS-001..DS-025 from docs/reference-app/demo-scenarios.md.
 * All inputs are synthetic MOCK data matching tests/fixtures/.
 * Evaluation delegates strictly to src/sdk-bridge.mjs.
 */

import {
  init,
  load_policy,
  mockPolicyDocument,
  evaluate_policy,
  negotiate_version,
  check_policy_binding,
  check_freshness,
  lifecycle_apply_event,
  verify_presentation,
  validate_credential,
  handle_release,
  buildMockEnvelope,
  pendingGates,
  MOCK_BANNER,
  MOCK_SCHEMA,
} from "./sdk-bridge.mjs";

export const DEMO_SCENARIOS = Object.freeze([
  {
    id: "DS-001",
    title: "Threshold met (boundary)",
    category: "R0-arithmetic",
    fixture_id: "arithmetic-spec-pass-1800-of-20",
    gap: null,
    blockedBy: [],
    expectedSummary: "arithmetic_gate: PASS (no verifier status)",
    input: {
      ratings: Array(20).fill(90),
      threshold: 90,
      minimum_count: 20,
    },
    notes:
      "Boundary pass: sum=1800, N=20, T=90, M=20. Emits arithmetic_gate: PASS, never status: VALID.",
  },
  {
    id: "DS-002",
    title: "Threshold not met (one point short)",
    category: "R0-arithmetic",
    fixture_id: "arithmetic-spec-fail-1799-of-20",
    gap: null,
    blockedBy: [],
    expectedSummary: "INVALID / POLICY_MISMATCH",
    input: {
      ratings: [...Array(19).fill(90), 89],
      threshold: 90,
      minimum_count: 20,
    },
    notes: "S=1799 < 90 * 20 = 1800; reason POLICY_MISMATCH is PROVISIONAL.",
  },
  {
    id: "DS-003",
    title: "Minimum count not met",
    category: "R0-arithmetic",
    fixture_id: "arithmetic-min-count-not-met",
    gap: null,
    blockedBy: [],
    expectedSummary: "INVALID / POLICY_MISMATCH",
    input: {
      ratings: [100],
      threshold: 90,
      minimum_count: 20,
    },
    notes: "N=1 < M=20 fails even when r=100.",
  },
  {
    id: "DS-004",
    title: "Empty set",
    category: "R0-arithmetic",
    fixture_id: "arithmetic-empty-set-fails",
    gap: null,
    blockedBy: [],
    expectedSummary: "INVALID / POLICY_MISMATCH",
    input: {
      ratings: [],
      threshold: 0,
      minimum_count: 1,
    },
    notes: "N=0 always fails (N >= M with M >= 1).",
  },
  {
    id: "DS-005",
    title: "Stale snapshot",
    category: "P02-freshness",
    fixture_id: "fresh-snapshot-too-old",
    gap: null,
    blockedBy: [],
    expectedSummary: "STALE / STALE_SNAPSHOT",
    input: {
      now: 1500,
      verifier: { max_snapshot_age: 100, seen_challenges: ["c-old"] },
      presentation: {
        issued_at: 1000,
        expires_at: 2000,
        snapshot_time: 1399,
        challenge_id: "c-new",
      },
    },
    notes: "Snapshot age 101 > max_snapshot_age 100.",
  },
  {
    id: "DS-006",
    title: "Expired presentation",
    category: "P02-freshness",
    fixture_id: "fresh-expiry-boundary-expired",
    gap: null,
    blockedBy: [],
    expectedSummary: "STALE / EXPIRED_PRESENTATION",
    input: {
      now: 2000,
      verifier: { max_snapshot_age: 100, seen_challenges: ["c-old"] },
      presentation: {
        issued_at: 1000,
        expires_at: 2000,
        snapshot_time: 1950,
        challenge_id: "c-new",
      },
    },
    notes: "Half-open validity window [issued_at, expires_at): now == expires_at is expired.",
  },
  {
    id: "DS-007",
    title: "Replayed challenge",
    category: "P02-freshness",
    fixture_id: "fresh-replayed-challenge",
    gap: null,
    blockedBy: [],
    expectedSummary: "INVALID / REPLAYED_CHALLENGE",
    input: {
      now: 1500,
      verifier: { max_snapshot_age: 100, seen_challenges: ["c-old"] },
      presentation: {
        issued_at: 1000,
        expires_at: 2000,
        snapshot_time: 1450,
        challenge_id: "c-old",
      },
    },
    notes: "Challenge id 'c-old' is already in the verifier ChallengeStore.",
  },
  {
    id: "DS-008",
    title: "Presentation dated in the future",
    category: "P02-freshness",
    fixture_id: "fresh-not-yet-valid",
    gap: null,
    blockedBy: [],
    expectedSummary: "INVALID / NOT_YET_VALID",
    input: {
      now: 999,
      verifier: { max_snapshot_age: 100, seen_challenges: ["c-old"] },
      presentation: {
        issued_at: 1000,
        expires_at: 2000,
        snapshot_time: 900,
        challenge_id: "c-new",
      },
    },
    notes: "issued_at > now (clock-skew tolerance is undecided).",
  },
  {
    id: "DS-009",
    title: "Unsupported version, higher major",
    category: "P06-version-gate",
    fixture_id: "gate-unknown-major-higher",
    gap: null,
    blockedBy: [],
    expectedSummary: "UNSUPPORTED / UNSUPPORTED_VERSION",
    input: {
      local: { major: 1, known_critical: ["policy-id", "audience"] },
      message: { major: 2, minor: 0, critical: [] },
    },
    notes: "Exact major match required; major 2 rejected.",
  },
  {
    id: "DS-010",
    title: "Unsupported version, lower major (no downgrade)",
    category: "P06-version-gate",
    fixture_id: "gate-unknown-major-lower-no-downgrade",
    gap: null,
    blockedBy: [],
    expectedSummary: "UNSUPPORTED / UNSUPPORTED_VERSION",
    input: {
      local: { major: 1, known_critical: ["policy-id", "audience"] },
      message: { major: 0, minor: 9, critical: [] },
    },
    notes: "Lower major is rejected; no downgrade.",
  },
  {
    id: "DS-011",
    title: "Unknown critical field",
    category: "P06-version-gate",
    fixture_id: "gate-unknown-critical-field",
    gap: null,
    blockedBy: [],
    expectedSummary: "UNSUPPORTED / UNSUPPORTED_CRITICAL_FIELD",
    input: {
      local: { major: 1, known_critical: ["policy-id", "audience"] },
      message: { major: 1, minor: 0, critical: ["policy-id", "future-ext"] },
    },
    notes: "Unknown critical field 'future-ext' fails closed.",
  },
  {
    id: "DS-012",
    title: "Unsupported suite",
    category: "P02-policy-binding",
    fixture_id: "policy-suite-not-allowed",
    gap: null,
    blockedBy: [],
    expectedSummary: "UNSUPPORTED / UNSUPPORTED_SUITE",
    input: {
      verifier: {
        policy_id: "market-trade-v1",
        domain_id: "marketplace.trade",
        allowed_suites: ["suite-a"],
        audience_id: "verifier-1",
      },
      presentation: {
        policy_id: "market-trade-v1",
        domain_id: "marketplace.trade",
        suite_id: "suite-b",
        audience_id: "verifier-1",
      },
    },
    notes: "Suite 'suite-b' is not in verifier allow-list.",
  },
  {
    id: "DS-013",
    title: "Policy mismatch (policy id)",
    category: "P02-policy-binding",
    fixture_id: "policy-id-mismatch",
    gap: null,
    blockedBy: [],
    expectedSummary: "INVALID / POLICY_MISMATCH",
    input: {
      verifier: {
        policy_id: "market-trade-v1",
        domain_id: "marketplace.trade",
        allowed_suites: ["suite-a"],
        audience_id: "verifier-1",
      },
      presentation: {
        policy_id: "market-trade-v2",
        domain_id: "marketplace.trade",
        suite_id: "suite-a",
        audience_id: "verifier-1",
      },
    },
    notes: "Presentation policy_id differs from verifier-selected policy_id.",
  },
  {
    id: "DS-014",
    title: "Audience mismatch",
    category: "P02-policy-binding",
    fixture_id: "policy-audience-mismatch",
    gap: null,
    blockedBy: [],
    expectedSummary: "INVALID / AUDIENCE_MISMATCH",
    input: {
      verifier: {
        policy_id: "market-trade-v1",
        domain_id: "marketplace.trade",
        allowed_suites: ["suite-a"],
        audience_id: "verifier-1",
      },
      presentation: {
        policy_id: "market-trade-v1",
        domain_id: "marketplace.trade",
        suite_id: "suite-a",
        audience_id: "verifier-2",
      },
    },
    notes: "Audience-bound presentation must not carry over to verifier-1.",
  },
  {
    id: "DS-015",
    title: "Authorization issued then revoked",
    category: "P05-lifecycle",
    fixture_id: "life-auth-issue-revoke",
    gap: "GAP-R",
    blockedBy: ["D5"],
    expectedSummary: "lifecycle_gate: CONTINUE (final_state: revoked) · GAP-R",
    input: { machine: "authorization", events: ["issued", "revoked"] },
    notes: "Lifecycle gate continues to revoked; verifier-level revocation status is GAP-R (D5).",
  },
  {
    id: "DS-016",
    title: "Revoke after expiry is refused",
    category: "P05-lifecycle",
    fixture_id: "life-auth-expire-then-revoke",
    gap: null,
    blockedBy: [],
    expectedSummary: "lifecycle_gate: INVALID / INVALID_TRANSITION",
    input: { machine: "authorization", events: ["issued", "expired", "revoked"] },
    notes: "Terminal state 'expired' absorbs subsequent events.",
  },
  {
    id: "DS-017",
    title: "Authorization consumed twice",
    category: "P05-lifecycle",
    fixture_id: "life-auth-double-consume",
    gap: null,
    blockedBy: [],
    expectedSummary: "lifecycle_gate: INVALID / DUPLICATE_AUTHORIZATION",
    input: { machine: "authorization", events: ["issued", "consumed", "consumed"] },
    notes: "Second consume on authorization is rejected with DUPLICATE_AUTHORIZATION.",
  },
  {
    id: "DS-018",
    title: "Authorization expires unused",
    category: "P05-lifecycle",
    fixture_id: "life-auth-issue-expire",
    gap: "GAP-R",
    blockedBy: ["D5"],
    expectedSummary: "lifecycle_gate: CONTINUE (final_state: expired) · GAP-R",
    input: { machine: "authorization", events: ["issued", "expired"] },
    notes: "Expired authorization is distinct from expired presentation; verifier mapping is GAP-R.",
  },
  {
    id: "DS-019",
    title: "Included contribution later revoked",
    category: "P05-lifecycle",
    fixture_id: "life-contrib-included-revoked",
    gap: "GAP-R",
    blockedBy: ["D5"],
    expectedSummary: "lifecycle_gate: CONTINUE (final_state: revoked) · GAP-R",
    input: { machine: "contribution", events: ["validated", "included", "revoked"] },
    notes: "Contribution revocation accepted at lifecycle gate; snapshot governance is D5 (GAP-R).",
  },
  {
    id: "DS-020",
    title: "Rating out of range",
    category: "R0-arithmetic",
    fixture_id: "arithmetic-rating-out-of-range-high",
    gap: null,
    blockedBy: [],
    expectedSummary: "INVALID / INVALID_ENCODING",
    input: {
      ratings: [101, 90],
      threshold: 50,
      minimum_count: 1,
    },
    notes: "Ratings must be integers in [0, 100].",
  },
  {
    id: "DS-021",
    title: "Omitted rating (incomplete snapshot)",
    category: "GAP",
    fixture_id: null,
    gap: "GAP-D",
    blockedBy: ["D1"],
    expectedSummary: "GAP-D · gate_pending (INCOMPLETE_SNAPSHOT)",
    input: {
      gapCode: "GAP-D",
      suggestedReason: "INCOMPLETE_SNAPSHOT",
      suggestedStatus: null,
    },
    notes: "Blocked by D1 (canonical eligible-set completeness).",
  },
  {
    id: "DS-022",
    title: "Credential revoked",
    category: "GAP",
    fixture_id: null,
    gap: "GAP-R",
    blockedBy: ["D5"],
    expectedSummary: "GAP-R · gate_pending (REVOKED_CREDENTIAL)",
    input: {
      gapCode: "GAP-R",
      suggestedReason: "REVOKED_CREDENTIAL",
      suggestedStatus: null,
    },
    notes: "Blocked by D5 (revocation policy & trust source); validate_credential blocked D3/D4.",
  },
  {
    id: "DS-023",
    title: "Invalid signature or proof",
    category: "GAP",
    fixture_id: null,
    gap: "GAP-C",
    blockedBy: ["D3", "D4"],
    expectedSummary: "GAP-C · gate_pending (INVALID_SIGNATURE / INVALID_PROOF)",
    input: {
      gapCode: "GAP-C",
      suggestedReason: "INVALID_SIGNATURE / INVALID_PROOF",
      suggestedStatus: null,
    },
    notes: "Blocked by D3 (crypto suite) and D4 (canonical wire encoding).",
  },
  {
    id: "DS-024",
    title: "Aggregate does not match committed set",
    category: "GAP",
    fixture_id: null,
    gap: "GAP-C",
    blockedBy: ["D1", "D3"],
    expectedSummary: "GAP-C · gate_pending (AGGREGATE_MISMATCH)",
    input: {
      gapCode: "GAP-C",
      suggestedReason: "AGGREGATE_MISMATCH",
      suggestedStatus: null,
    },
    notes: "Blocked by D1 and D3; homomorphic aggregate consistency proof not yet selected.",
  },
  {
    id: "DS-025",
    title: "Trust data unavailable",
    category: "GAP",
    fixture_id: null,
    gap: "GAP-T",
    blockedBy: ["D2"],
    expectedSummary: "GAP-T · gate_pending (INDETERMINATE / TRUST_DATA_UNAVAILABLE)",
    input: {
      gapCode: "GAP-T",
      suggestedReason: "TRUST_DATA_UNAVAILABLE",
      suggestedStatus: "INDETERMINATE",
    },
    notes: "Blocked by D2 (trust & custodian deployment); must not be coerced to VALID or INVALID.",
  },
]);

export function evaluateScenario(scenario) {
  const handle = init({
    supportedMajor: scenario.category === "P06-version-gate" ? scenario.input.local.major : 1,
    capabilities: ["mock-eval"],
    limits: { maxInputBytes: 65536, maxListLength: 1024 },
    knownCritical:
      scenario.category === "P06-version-gate" && Array.isArray(scenario.input.local.known_critical)
        ? scenario.input.local.known_critical
        : ["policy-id", "audience"],
  });

  try {
    if (scenario.category === "R0-arithmetic") {
      const { policyHandle } = load_policy(handle, {
        encoding: "json-utf8",
        document: mockPolicyDocument({
          policy_id: "r0-demo",
          threshold: scenario.input.threshold,
          minimum_count: scenario.input.minimum_count,
        }),
      });
      try {
        const res = evaluate_policy(policyHandle, scenario.input, {
          fixture_id: scenario.fixture_id,
        });
        return { scenario_id: scenario.id, ...res };
      } finally {
        handle_release(policyHandle);
      }
    }

    if (scenario.category === "P02-freshness") {
      const res = check_freshness(handle, {
        ...scenario.input,
        fixture_id: scenario.fixture_id,
      });
      return { scenario_id: scenario.id, ...res };
    }

    if (scenario.category === "P06-version-gate") {
      const res = negotiate_version(
        handle,
        {
          major: scenario.input.message.major,
          minor: scenario.input.message.minor,
          criticalFields: scenario.input.message.critical,
          knownCritical: scenario.input.local.known_critical,
        },
        { fixture_id: scenario.fixture_id }
      );
      return { scenario_id: scenario.id, ...res };
    }

    if (scenario.category === "P02-policy-binding") {
      const { policyHandle } = load_policy(handle, {
        encoding: "json-utf8",
        document: mockPolicyDocument(scenario.input.verifier),
      });
      try {
        const res = check_policy_binding(policyHandle, scenario.input.presentation, {
          fixture_id: scenario.fixture_id,
        });
        return { scenario_id: scenario.id, ...res };
      } finally {
        handle_release(policyHandle);
      }
    }

    if (scenario.category === "P05-lifecycle") {
      const res = lifecycle_apply_event(handle, scenario.input, {
        fixture_id: scenario.fixture_id,
      });
      return {
        scenario_id: scenario.id,
        ...res,
        ...(scenario.gap
          ? {
              gap: scenario.gap,
              ...pendingGates(scenario.blockedBy),
            }
          : {}),
      };
    }

    if (scenario.category === "GAP") {
      const { policyHandle } = load_policy(handle, {
        encoding: "json-utf8",
        document: mockPolicyDocument({ policy_id: "gap-probe" }),
      });
      try {
        const gateCheck =
          scenario.id === "DS-022"
            ? validate_credential(
                handle,
                { credentialBytes: new Uint8Array([0]) },
                { fixture_id: null }
              )
            : verify_presentation(
                handle,
                policyHandle,
                { presentation: new Uint8Array([0]) },
                { fixture_id: null }
              );
        return buildMockEnvelope({
          fixture_id: null,
          scenario_id: scenario.id,
          gap: scenario.gap,
          // `blockedBy` in the table is the primary blocker; verification itself also waits on D3 and D4.
          ...pendingGates([...new Set([...scenario.blockedBy, "D3", "D4"])]),
          suggested_status: scenario.input.suggestedStatus,
          suggested_reason: scenario.input.suggestedReason,
          sdk_gate_result: {
            blocked: gateCheck.blocked,
            status: gateCheck.status,
            reason: gateCheck.reason,
            gate_pending: gateCheck.gate_pending,
          },
        });
      } finally {
        handle_release(policyHandle);
      }
    }

    return buildMockEnvelope({
      fixture_id: scenario.fixture_id,
      scenario_id: scenario.id,
      status: "INVALID",
      reason: "INVALID_INPUT",
    });
  } finally {
    handle_release(handle);
  }
}

export function evaluateAllScenarios() {
  return DEMO_SCENARIOS.map((sc) => ({
    scenario: sc,
    envelope: evaluateScenario(sc),
  }));
}

// The closed envelope shape `cipherrep-refapp verify-bundle` accepts. Studio-only detail goes
// into the open `summary` object, so nothing in the on-screen envelope is dropped.
function toBundleEnvelope(scenario, envelope) {
  const {
    banner, mode, crypto, suite_id, schema,
    scenario_id, fixture_id, status, reason, arithmetic_gate, lifecycle_gate, pipeline_gate,
    diversity_gate, final_state, gap, blockedBy, gate_pending, checksPassed,
    ...detail
  } = envelope;
  const optional = Object.entries({
    fixture_id,
    profile: scenario.category === "GAP" ? null : scenario.category,
    reason, arithmetic_gate, lifecycle_gate, pipeline_gate, diversity_gate, final_state, gap,
    blocking_decisions: blockedBy?.length ? [...blockedBy] : null,
    gate_pending: gate_pending ? [gate_pending].flat() : null,
    checks_passed: checksPassed?.length ? [...checksPassed] : null,
  }).filter(([, value]) => value !== null && value !== undefined);
  return {
    schema, mode, crypto, suite_id, banner,
    operation: "run-scenario",
    scenario_id,
    status: status ?? null,
    ...Object.fromEntries(optional),
    summary: { scenario_title: scenario.title, category: scenario.category, ...detail },
  };
}

/** The exported report: the same batch shape as `run-scenario --all --json`. */
export function buildScenarioReport(results) {
  const scenarios = results.map(({ scenario, envelope }) => toBundleEnvelope(scenario, envelope));
  return {
    schema: MOCK_SCHEMA,
    mode: "MOCK",
    crypto: "none",
    suite_id: null,
    banner: MOCK_BANNER,
    operation: "run-scenario",
    scenario_count: scenarios.length,
    fixture_backed_count: scenarios.filter((s) => s.fixture_id).length,
    gap_count: scenarios.filter((s) => !s.fixture_id && s.gap).length,
    scenarios,
  };
}
