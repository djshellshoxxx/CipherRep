/**
 * CipherRep SDK Bridge (MOCK / NONCRYPTOGRAPHIC)
 *
 * Thin adapter isolating all protocol gate logic behind the `sdk/contracts/contract.v0.json`
 * boundary so UI modules never embed protocol rules and Wave 2 can swap in `sdk/wasm-ts`.
 *
 * MATURITY: MOCK / NONCRYPTOGRAPHIC.
 * - No cryptography, signatures, commitments, or proofs are implemented.
 * - `verify_presentation` and `validate_credential` fail closed pending D3 and D4.
 */

export const MOCK_BANNER =
  "MOCK OUTPUT: NOT A CIPHERREP PROOF. NO CRYPTOGRAPHY. SYNTHETIC DATA.";

export const MOCK_SCHEMA = "refapp-mock-v0";

const SAFE_MAX = 2 ** 53 - 1;
const MAX_U32 = 2 ** 32 - 1;

const LIFECYCLE_MACHINES = Object.freeze({
  authorization: {
    start: "created",
    edges: Object.freeze({
      created: ["issued"],
      issued: ["consumed", "expired", "revoked"],
      consumed: [],
      expired: [],
      revoked: [],
    }),
  },
  contribution: {
    start: "submitted",
    edges: Object.freeze({
      submitted: ["validated"],
      validated: ["included", "rejected"],
      included: ["superseded", "revoked"],
      rejected: [],
      superseded: [],
      revoked: [],
    }),
  },
  snapshot: {
    start: "collecting",
    edges: Object.freeze({
      collecting: ["committed"],
      committed: ["active"],
      active: ["superseded", "expired"],
      superseded: [],
      expired: [],
    }),
  },
  presentation: {
    start: "requested",
    edges: Object.freeze({
      requested: ["generated"],
      generated: ["verified", "rejected", "expired"],
      verified: [],
      rejected: [],
      expired: [],
    }),
  },
});

const ERROR_CATEGORIES = Object.freeze({
  INVALID_INPUT: "INVALID_INPUT",
  CAPABILITY_UNAVAILABLE: "CAPABILITY_UNAVAILABLE",
  UNSUPPORTED_VERSION: "UNSUPPORTED",
  UNSUPPORTED_CRITICAL_FIELD: "UNSUPPORTED",
  UNSUPPORTED_SUITE: "UNSUPPORTED",
  INVALID_ENCODING: "INVALID_INPUT",
  POLICY_MISMATCH: "INVALID_INPUT",
  AUDIENCE_MISMATCH: "INVALID_INPUT",
  NOT_YET_VALID: "INVALID_INPUT",
  EXPIRED_PRESENTATION: "STALE",
  STALE_SNAPSHOT: "STALE",
  REPLAYED_CHALLENGE: "CONFLICT",
  INVALID_TRANSITION: "INVALID_INPUT",
  DUPLICATE_AUTHORIZATION: "CONFLICT",
  AUTHORIZATION_ALREADY_CONSUMED: "CONFLICT",
});

export class SdkError extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = "SdkError";
    this.code = code;
    this.category = ERROR_CATEGORIES[code] || "INVALID_INPUT";
  }
}

const isSafeNonNegInt = (v) =>
  typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= SAFE_MAX;

const isSafeInt = (v) =>
  typeof v === "number" && Number.isInteger(v) && Math.abs(v) <= SAFE_MAX;

const isPlainObject = (v) =>
  v !== null && typeof v === "object" && !Array.isArray(v);

const isNonEmptyString = (v) => typeof v === "string" && v.length > 0;

// Per-handle state stored in WeakMaps so handles remain opaque and free of global registries.
const verifierHandles = new WeakMap();
const policyHandles = new WeakMap();

function requireVerifierState(handle) {
  const state = verifierHandles.get(handle);
  if (!state || state.released) {
    throw new SdkError("INVALID_INPUT", "Verifier handle is invalid or already released.");
  }
  return state;
}

function requirePolicyState(policyHandle) {
  const state = policyHandles.get(policyHandle);
  if (!state || state.released) {
    throw new SdkError("INVALID_INPUT", "Policy handle is invalid or already released.");
  }
  return state;
}

export function buildMockEnvelope({ fixture_id = null, ...rest } = {}) {
  return {
    banner: MOCK_BANNER,
    mode: "MOCK",
    crypto: "none",
    suite_id: null,
    schema: MOCK_SCHEMA,
    fixture_id,
    ...rest,
  };
}

/**
 * Caller-supplied in-memory ChallengeStore test double (no persistence).
 */
export function createChallengeStore(initialIds = []) {
  const seen = new Set(Array.isArray(initialIds) ? initialIds.filter(isNonEmptyString) : []);
  return {
    has(id) {
      return seen.has(id);
    },
    record(id) {
      if (isNonEmptyString(id)) {
        seen.add(id);
      }
    },
    list() {
      return Array.from(seen);
    },
    clear() {
      seen.clear();
    },
  };
}

/**
 * Contract op: `init`
 * Create a verifier instance from explicit configuration. No global state.
 */
export function init(config) {
  if (!isPlainObject(config)) {
    throw new SdkError("INVALID_INPUT", "InitConfig must be an object.");
  }
  const { supportedMajor, capabilities, limits, knownCritical } = config;
  if (!isSafeNonNegInt(supportedMajor)) {
    throw new SdkError("INVALID_INPUT", "supportedMajor must be a non-negative integer.");
  }
  if (!Array.isArray(capabilities) || !capabilities.every((c) => typeof c === "string")) {
    throw new SdkError("INVALID_INPUT", "capabilities must be a string list.");
  }
  if (
    !isPlainObject(limits) ||
    !isSafeNonNegInt(limits.maxInputBytes) ||
    limits.maxInputBytes < 1 ||
    !isSafeNonNegInt(limits.maxListLength) ||
    limits.maxListLength < 1
  ) {
    throw new SdkError("INVALID_INPUT", "ResourceLimits must define positive maxInputBytes and maxListLength.");
  }
  const known =
    knownCritical === undefined
      ? ["policy-id", "audience"]
      : Array.isArray(knownCritical) && knownCritical.every((k) => typeof k === "string")
        ? [...knownCritical]
        : null;
  if (known === null) {
    throw new SdkError("INVALID_INPUT", "knownCritical must be a string list.");
  }

  const handle = Object.freeze({
    kind: "verifier-handle",
    free() {
      handle_release(handle);
    },
  });

  verifierHandles.set(handle, {
    released: false,
    supportedMajor,
    capabilities: [...capabilities],
    limits: {
      maxInputBytes: limits.maxInputBytes,
      maxListLength: limits.maxListLength,
    },
    knownCritical: known,
  });

  return handle;
}

/**
 * Contract op: `handle_release`
 */
export function handle_release(handle) {
  const vState = verifierHandles.get(handle);
  if (vState) {
    if (vState.released) {
      throw new SdkError("INVALID_INPUT", "Verifier handle already released.");
    }
    vState.released = true;
    return {};
  }
  const pState = policyHandles.get(handle);
  if (pState) {
    if (pState.released) {
      throw new SdkError("INVALID_INPUT", "Policy handle already released.");
    }
    pState.released = true;
    return {};
  }
  throw new SdkError("INVALID_INPUT", "Unknown handle.");
}

/**
 * Contract op: `negotiate_version`
 * Exact major match first; critical fields checked after version (P06-version-gate).
 */
export function negotiate_version(handle, claim, { fixture_id = null } = {}) {
  const state = requireVerifierState(handle);
  if (!isPlainObject(claim)) {
    return buildMockEnvelope({
      fixture_id,
      accepted: false,
      status: "INVALID",
      reason: "INVALID_ENCODING",
      reasonCode: "INVALID_ENCODING",
    });
  }
  const major = claim.major;
  const minor = claim.minor;
  const critical = claim.criticalFields ?? claim.critical;
  if (!isSafeNonNegInt(major) || !isSafeNonNegInt(minor)) {
    return buildMockEnvelope({
      fixture_id,
      accepted: false,
      status: "INVALID",
      reason: "INVALID_ENCODING",
      reasonCode: "INVALID_ENCODING",
    });
  }
  if (
    !Array.isArray(critical) ||
    critical.length > state.limits.maxListLength ||
    !critical.every((c) => typeof c === "string")
  ) {
    return buildMockEnvelope({
      fixture_id,
      accepted: false,
      status: "INVALID",
      reason: "INVALID_ENCODING",
      reasonCode: "INVALID_ENCODING",
    });
  }
  if (major !== state.supportedMajor) {
    return buildMockEnvelope({
      fixture_id,
      accepted: false,
      status: "UNSUPPORTED",
      reason: "UNSUPPORTED_VERSION",
      reasonCode: "UNSUPPORTED_VERSION",
    });
  }
  const known = Array.isArray(claim.knownCritical) ? claim.knownCritical : state.knownCritical;
  if (critical.some((field) => !known.includes(field))) {
    return buildMockEnvelope({
      fixture_id,
      accepted: false,
      status: "UNSUPPORTED",
      reason: "UNSUPPORTED_CRITICAL_FIELD",
      reasonCode: "UNSUPPORTED_CRITICAL_FIELD",
    });
  }
  return buildMockEnvelope({
    fixture_id,
    accepted: true,
    gate: "CONTINUE",
    status: null,
    reason: null,
    reasonCode: null,
  });
}

/**
 * Contract op: `load_policy`
 * Parse and bind a local policy document (json-utf8 bytes, string, or pre-validated object).
 */
export function load_policy(handle, document) {
  const state = requireVerifierState(handle);
  if (!isPlainObject(document) || document.encoding !== "json-utf8") {
    throw new SdkError("INVALID_ENCODING", "PolicyDocument must use encoding 'json-utf8'.");
  }

  let rawText;
  if (document.document instanceof Uint8Array) {
    if (document.document.byteLength > state.limits.maxInputBytes) {
      throw new SdkError("INVALID_INPUT", "PolicyDocument exceeds maxInputBytes.");
    }
    try {
      rawText = new TextDecoder("utf-8", { fatal: true }).decode(document.document);
    } catch {
      throw new SdkError("INVALID_ENCODING", "PolicyDocument is not valid UTF-8.");
    }
  } else if (typeof document.document === "string") {
    if (new TextEncoder().encode(document.document).byteLength > state.limits.maxInputBytes) {
      throw new SdkError("INVALID_INPUT", "PolicyDocument exceeds maxInputBytes.");
    }
    rawText = document.document;
  } else {
    throw new SdkError("INVALID_INPUT", "PolicyDocument.document must be Uint8Array or UTF-8 string.");
  }

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new SdkError("INVALID_ENCODING", "PolicyDocument contains invalid JSON.");
  }
  if (!isPlainObject(parsed)) {
    throw new SdkError("INVALID_INPUT", "Parsed policy must be an object.");
  }

  const policyId = isNonEmptyString(parsed.policy_id)
    ? parsed.policy_id
    : isNonEmptyString(parsed.policyId)
      ? parsed.policyId
      : "policy-unspecified";

  const policyHandle = Object.freeze({
    kind: "policy-handle",
    free() {
      handle_release(policyHandle);
    },
  });

  policyHandles.set(policyHandle, {
    released: false,
    verifierHandle: handle,
    policyId,
    policy: {
      policy_id: policyId,
      domain_id: isNonEmptyString(parsed.domain_id) ? parsed.domain_id : "marketplace.trade",
      audience_id: isNonEmptyString(parsed.audience_id) ? parsed.audience_id : "verifier-1",
      allowed_suites: Array.isArray(parsed.allowed_suites) ? [...parsed.allowed_suites] : ["suite-a"],
      threshold: isSafeInt(parsed.threshold) ? parsed.threshold : 90,
      minimum_count: isSafeInt(parsed.minimum_count) ? parsed.minimum_count : 20,
      max_snapshot_age: isSafeNonNegInt(parsed.max_snapshot_age) ? parsed.max_snapshot_age : 100,
    },
  });

  return { policyHandle, policyId };
}

/**
 * Contract op: `evaluate_policy`
 * Evaluates R0 threshold arithmetic over a synthetic ratings summary (NONCRYPTOGRAPHIC).
 * Rule 6 (architecture.md §5.1): passing arithmetic prints `arithmetic_gate: "PASS"`, NEVER `status: "VALID"`.
 */
export function evaluate_policy(policyHandle, input, { fixture_id = null } = {}) {
  const pState = requirePolicyState(policyHandle);
  if (!isPlainObject(input)) {
    return buildMockEnvelope({
      fixture_id,
      arithmetic_gate: "FAIL",
      status: "INVALID",
      reason: "INVALID_ENCODING",
    });
  }

  const ratings = input.ratings;
  const threshold = input.threshold !== undefined ? input.threshold : pState.policy.threshold;
  const minimum_count =
    input.minimum_count !== undefined ? input.minimum_count : pState.policy.minimum_count;

  if (!Array.isArray(ratings) || !isSafeInt(threshold) || !isSafeInt(minimum_count)) {
    return buildMockEnvelope({
      fixture_id,
      arithmetic_gate: "FAIL",
      status: "INVALID",
      reason: "INVALID_ENCODING",
    });
  }
  if (
    !ratings.every((r) => isSafeInt(r) && r >= 0 && r <= 100) ||
    threshold < 0 ||
    threshold > 100 ||
    minimum_count < 1 ||
    ratings.length > MAX_U32
  ) {
    return buildMockEnvelope({
      fixture_id,
      arithmetic_gate: "FAIL",
      status: "INVALID",
      reason: "INVALID_ENCODING",
    });
  }

  const count = ratings.length;
  const sum = ratings.reduce((acc, r) => acc + r, 0);
  const required_sum = threshold * count;
  const passes = count >= minimum_count && count > 0 && sum >= required_sum && sum <= 100 * count;

  if (passes) {
    return buildMockEnvelope({
      fixture_id,
      policyId: pState.policyId,
      arithmetic_gate: "PASS",
      status: null,
      reason: null,
      metrics: {
        sum,
        count,
        threshold,
        minimum_count,
        required_sum,
      },
    });
  }

  return buildMockEnvelope({
    fixture_id,
    policyId: pState.policyId,
    arithmetic_gate: "FAIL",
    status: "INVALID",
    reason: "POLICY_MISMATCH",
    metrics: {
      sum,
      count,
      threshold,
      minimum_count,
      required_sum,
    },
  });
}

/**
 * Policy binding pre-gate (`P02-policy-binding`).
 * Precedence: encoding -> allowed_suites -> domain/policy -> audience.
 */
export function check_policy_binding(policyHandle, presentation, { fixture_id = null } = {}) {
  const pState = requirePolicyState(policyHandle);
  const ver = pState.policy;
  if (!isPlainObject(presentation)) {
    return buildMockEnvelope({
      fixture_id,
      status: "INVALID",
      reason: "INVALID_ENCODING",
    });
  }
  const reqKeys = ["policy_id", "domain_id", "audience_id", "suite_id"];
  const verIds = [ver.policy_id, ver.domain_id, ver.audience_id];
  const presIds = reqKeys.map((k) => presentation[k]);
  if (
    !verIds.every(isNonEmptyString) ||
    !presIds.every(isNonEmptyString) ||
    !Array.isArray(ver.allowed_suites) ||
    !ver.allowed_suites.every(isNonEmptyString)
  ) {
    return buildMockEnvelope({
      fixture_id,
      status: "INVALID",
      reason: "INVALID_ENCODING",
    });
  }
  if (!ver.allowed_suites.includes(presentation.suite_id)) {
    return buildMockEnvelope({
      fixture_id,
      status: "UNSUPPORTED",
      reason: "UNSUPPORTED_SUITE",
    });
  }
  if (presentation.domain_id !== ver.domain_id || presentation.policy_id !== ver.policy_id) {
    return buildMockEnvelope({
      fixture_id,
      status: "INVALID",
      reason: "POLICY_MISMATCH",
    });
  }
  if (presentation.audience_id !== ver.audience_id) {
    return buildMockEnvelope({
      fixture_id,
      status: "INVALID",
      reason: "AUDIENCE_MISMATCH",
    });
  }
  return buildMockEnvelope({
    fixture_id,
    policy_gate: "CONTINUE",
    status: null,
    reason: null,
  });
}

/**
 * Freshness & replay pre-gate (`P02-freshness`).
 * Precedence: encoding -> NOT_YET_VALID -> EXPIRED_PRESENTATION -> STALE_SNAPSHOT -> REPLAYED_CHALLENGE.
 */
export function check_freshness(
  handle,
  { now, verifier, presentation, challengeStore = null, recordOnContinue = false, fixture_id = null }
) {
  requireVerifierState(handle);
  if (!isPlainObject(verifier) || !isPlainObject(presentation)) {
    return buildMockEnvelope({
      fixture_id,
      status: "INVALID",
      reason: "INVALID_ENCODING",
    });
  }
  const { issued_at: iat, expires_at: exp, snapshot_time: snap, challenge_id: cid } = presentation;
  const { max_snapshot_age: maxage, seen_challenges: seen = [] } = verifier;
  if (
    ![now, iat, exp, snap, maxage].every(isSafeNonNegInt) ||
    exp < iat ||
    !isNonEmptyString(cid) ||
    !Array.isArray(seen) ||
    !seen.every((c) => typeof c === "string")
  ) {
    return buildMockEnvelope({
      fixture_id,
      status: "INVALID",
      reason: "INVALID_ENCODING",
    });
  }
  if (now < iat || snap > now) {
    return buildMockEnvelope({
      fixture_id,
      status: "INVALID",
      reason: "NOT_YET_VALID",
    });
  }
  if (now >= exp) {
    return buildMockEnvelope({
      fixture_id,
      status: "STALE",
      reason: "EXPIRED_PRESENTATION",
    });
  }
  if (now - snap > maxage) {
    return buildMockEnvelope({
      fixture_id,
      status: "STALE",
      reason: "STALE_SNAPSHOT",
    });
  }
  const alreadySeen =
    seen.includes(cid) || (challengeStore !== null && typeof challengeStore.has === "function" && challengeStore.has(cid));
  if (alreadySeen) {
    return buildMockEnvelope({
      fixture_id,
      status: "INVALID",
      reason: "REPLAYED_CHALLENGE",
    });
  }
  if (recordOnContinue && challengeStore && typeof challengeStore.record === "function") {
    challengeStore.record(cid);
  }
  return buildMockEnvelope({
    fixture_id,
    freshness_gate: "CONTINUE",
    status: null,
    reason: null,
  });
}

/**
 * Contract op: `lifecycle_apply_event`
 * Supports either single transition `{ machine, currentState, event }`
 * or sequence replay `{ machine, events }`.
 * Rule 7 (architecture.md §5.1): lifecycle results print under `lifecycle_gate`, NEVER `status`.
 */
export function lifecycle_apply_event(handle, input, { fixture_id = null } = {}) {
  requireVerifierState(handle);
  if (!isPlainObject(input) || typeof input.machine !== "string" || !Object.hasOwn(LIFECYCLE_MACHINES, input.machine)) {
    return buildMockEnvelope({
      fixture_id,
      lifecycle_gate: "INVALID",
      final_state: null,
      reason: "INVALID_ENCODING",
    });
  }

  const spec = LIFECYCLE_MACHINES[input.machine];
  const validStates = new Set([spec.start, ...Object.keys(spec.edges), ...Object.values(spec.edges).flat()]);

  const applyOne = (state, ev) => {
    if (typeof ev !== "string" || !validStates.has(ev) || !validStates.has(state)) {
      return { ok: false, reason: "INVALID_ENCODING" };
    }
    const allowed = spec.edges[state] ?? [];
    if (!allowed.includes(ev)) {
      if (input.machine === "authorization" && state === "consumed" && ev === "consumed") {
        return { ok: false, reason: "DUPLICATE_AUTHORIZATION" };
      }
      return { ok: false, reason: "INVALID_TRANSITION" };
    }
    return { ok: true, nextState: ev };
  };

  if (Array.isArray(input.events)) {
    let state = typeof input.currentState === "string" ? input.currentState : spec.start;
    if (!validStates.has(state)) {
      return buildMockEnvelope({
        fixture_id,
        lifecycle_gate: "INVALID",
        final_state: null,
        reason: "INVALID_ENCODING",
      });
    }
    for (const ev of input.events) {
      const step = applyOne(state, ev);
      if (!step.ok) {
        return buildMockEnvelope({
          fixture_id,
          lifecycle_gate: "INVALID",
          final_state: null,
          rejected_at_state: state,
          rejected_event: ev,
          reason: step.reason,
          sdk_error_alias:
            step.reason === "DUPLICATE_AUTHORIZATION" ? "AUTHORIZATION_ALREADY_CONSUMED" : null,
        });
      }
      state = step.nextState;
    }
    return buildMockEnvelope({
      fixture_id,
      lifecycle_gate: "CONTINUE",
      final_state: state,
      nextState: state,
      idempotentReplay: false,
      reason: null,
    });
  }

  if (typeof input.currentState !== "string" || typeof input.event !== "string") {
    return buildMockEnvelope({
      fixture_id,
      lifecycle_gate: "INVALID",
      final_state: null,
      reason: "INVALID_ENCODING",
    });
  }

  const step = applyOne(input.currentState, input.event);
  if (!step.ok) {
    return buildMockEnvelope({
      fixture_id,
      lifecycle_gate: "INVALID",
      final_state: null,
      rejected_at_state: input.currentState,
      rejected_event: input.event,
      reason: step.reason,
      sdk_error_alias:
        step.reason === "DUPLICATE_AUTHORIZATION" ? "AUTHORIZATION_ALREADY_CONSUMED" : null,
    });
  }
  return buildMockEnvelope({
    fixture_id,
    lifecycle_gate: "CONTINUE",
    final_state: step.nextState,
    nextState: step.nextState,
    idempotentReplay: false,
    reason: null,
  });
}

/**
 * Contract op: `verify_presentation` — BLOCKED by D3 and D4.
 * Runs available noncryptographic pre-gates if supplied, then fails closed with `gate_pending`.
 * NEVER returns `VALID`.
 */
export function verify_presentation(handle, policyHandle, input, { fixture_id = null } = {}) {
  requireVerifierState(handle);
  requirePolicyState(policyHandle);

  if (!isPlainObject(input)) {
    return buildMockEnvelope({
      fixture_id,
      blocked: true,
      blockedBy: ["D3", "D4"],
      status: "INVALID",
      reason: "INVALID_INPUT",
      checksPassed: [],
    });
  }

  const checksPassed = [];

  if (input.versionClaim) {
    const vRes = negotiate_version(handle, input.versionClaim, { fixture_id });
    if (!vRes.accepted) {
      return { ...vRes, blocked: true, blockedBy: ["D3", "D4"], checksPassed };
    }
    checksPassed.push("version-gate");
  }

  if (input.policyPresentation) {
    const pRes = check_policy_binding(policyHandle, input.policyPresentation, { fixture_id });
    if (pRes.status !== null) {
      return { ...pRes, blocked: true, blockedBy: ["D3", "D4"], checksPassed };
    }
    checksPassed.push("policy-binding");
  }

  if (input.freshness) {
    const fRes = check_freshness(handle, { ...input.freshness, fixture_id });
    if (fRes.status !== null) {
      return { ...fRes, blocked: true, blockedBy: ["D3", "D4"], checksPassed };
    }
    checksPassed.push("freshness-replay");
  }

  return buildMockEnvelope({
    fixture_id,
    blocked: true,
    blockedBy: ["D3", "D4"],
    gate_pending: "D3_D4_CRYPTOGRAPHIC_VERIFICATION",
    status: "INDETERMINATE",
    reason: "CAPABILITY_UNAVAILABLE",
    checksPassed,
    note: "Noncryptographic pre-gates passed; full VALID is unreachable until D3 (suite) and D4 (canonical encoding) are resolved.",
  });
}

/**
 * Contract op: `validate_credential` — BLOCKED by D3 and D4.
 * Fails closed; NEVER returns `VALID`.
 */
export function validate_credential(handle, input, { fixture_id = null } = {}) {
  requireVerifierState(handle);
  const hasBytes = isPlainObject(input) && input.credentialBytes instanceof Uint8Array;
  return buildMockEnvelope({
    fixture_id,
    blocked: true,
    blockedBy: ["D3", "D4"],
    gate_pending: "D3_D4_CREDENTIAL_VALIDATION",
    status: "INDETERMINATE",
    reason: hasBytes ? "CAPABILITY_UNAVAILABLE" : "INVALID_INPUT",
    checksPassed: [],
    note: "Credential signature, encoding, and revocation checks are blocked by D3, D4, and D5.",
  });
}

/**
 * Contract op: `conformance_run`
 * Executes a list of scenario definitions through this bridge.
 */
export function conformance_run(handle, request, scenarioEvaluator) {
  const state = requireVerifierState(handle);
  if (!isPlainObject(request) || !isNonEmptyString(request.fixtureSet) || typeof scenarioEvaluator !== "function") {
    throw new SdkError("INVALID_INPUT", "Invalid ConformanceRequest.");
  }
  const results = scenarioEvaluator(state);
  return buildMockEnvelope({
    fixture_id: null,
    fixtureSet: request.fixtureSet,
    target: request.target || "wasm-typescript",
    results,
  });
}

/**
 * CR-COM-001 Retention & Evidence Preservation Sandbox Evaluator (MOCK / NONCRYPTOGRAPHIC).
 * Demonstrates strict separation between expiring conversational messages
 * (`AfterSend`, `AfterRead`, `NoExpiry`) and durable `ReputationEvidence` records.
 */
export function evaluate_retention({ now, messages = [], evidenceRecords = [] }) {
  if (!isSafeNonNegInt(now) || !Array.isArray(messages) || !Array.isArray(evidenceRecords)) {
    throw new SdkError("INVALID_INPUT", "evaluate_retention requires non-negative integer now, messages[], evidenceRecords[].");
  }

  let purgedMessageCount = 0;
  const evaluatedMessages = messages.map((msg) => {
    const schedule = msg.schedule;
    const sentAt = isSafeNonNegInt(msg.sentAt) ? msg.sentAt : 0;
    const ttl = isSafeNonNegInt(msg.ttlSeconds) ? msg.ttlSeconds : 0;
    const readAt = msg.readAt === null || msg.readAt === undefined ? null : msg.readAt;

    let status = "ACTIVE";
    let expiresAt = null;
    let remainingSeconds = null;

    if (schedule === "NoExpiry") {
      status = "ACTIVE_NO_EXPIRY";
    } else if (schedule === "AfterSend") {
      expiresAt = sentAt + ttl;
      if (now >= expiresAt) {
        status = "EXPIRED_PURGED";
        purgedMessageCount++;
        remainingSeconds = 0;
      } else {
        remainingSeconds = expiresAt - now;
      }
    } else if (schedule === "AfterRead") {
      if (readAt === null) {
        status = "AWAITING_READ";
      } else if (isSafeNonNegInt(readAt)) {
        expiresAt = readAt + ttl;
        if (now >= expiresAt) {
          status = "EXPIRED_PURGED";
          purgedMessageCount++;
          remainingSeconds = 0;
        } else {
          remainingSeconds = expiresAt - now;
        }
      } else {
        status = "INVALID_ENCODING";
      }
    } else {
      status = "UNSUPPORTED_SCHEDULE";
    }

    return {
      id: msg.id,
      sender: msg.sender,
      schedule,
      sentAt,
      readAt,
      ttlSeconds: ttl,
      expiresAt,
      remainingSeconds,
      status,
      // Purged conversational messages redact bodyPreview in local view
      bodyPreview: status === "EXPIRED_PURGED" ? "[LOCAL PAYLOAD PURGED AT EXPIRY]" : msg.bodyPreview,
    };
  });

  // ReputationEvidence records live in an isolated domain-separated ledger:
  // expiring or purging conversational messages NEVER deletes or invalidates evidence records.
  const evaluatedEvidence = evidenceRecords.map((rec) => ({
    evidenceId: rec.evidenceId,
    linkedMessageId: rec.linkedMessageId,
    domainId: rec.domainId,
    epoch: rec.epoch,
    snapshotId: rec.snapshotId,
    authorizationNullifier: rec.authorizationNullifier,
    ratingCommitment: rec.ratingCommitment,
    evidenceStatus: "RETAINED_INTACT",
    affectedByMessageExpiry: false,
  }));

  return buildMockEnvelope({
    fixture_id: null,
    contract: "CR-COM-001-SANDBOX",
    now,
    messages: evaluatedMessages,
    evidenceRecords: evaluatedEvidence,
    invariant: {
      evidencePreserved: true,
      purgedMessageCount,
      activeMessageCount: evaluatedMessages.length - purgedMessageCount,
      retainedEvidenceCount: evaluatedEvidence.length,
    },
    caveats: {
      forwardSecrecyNotice:
        "Policy transparency: local non-FS vs forward-secret transport guarantees depend on future D3 suite selection. This sandbox performs zero cryptography.",
      localErasureCaveat:
        "Local-only erasure caveat: expiring a message removes it only from this local sender/recipient simulation; an adversarial peer or network observer could have copied it prior to expiry.",
    },
  });
}

export function getLifecycleSpec() {
  return LIFECYCLE_MACHINES;
}
