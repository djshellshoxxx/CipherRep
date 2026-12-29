/**
 * CipherRep SDK Bridge (MOCK / NONCRYPTOGRAPHIC)
 * Thin presentation/envelope adapter delegating 100% of protocol logic
 * to the public Rust/WASM SDK (zero duplicated math or state tables).
 */
import * as sdk from "../../../sdk/wasm-ts/src/index.mjs";

export const MOCK_BANNER = "MOCK OUTPUT: NOT A CIPHERREP PROOF. NO CRYPTOGRAPHY. SYNTHETIC DATA.";
export const MOCK_SCHEMA = "refapp-mock-v0";
export const SdkError = sdk.CipherRepError;
export const loadWasm = sdk.loadWasm;
export const parseStrictIJson = sdk.parseStrictIJson;

const policyClientMap = new WeakMap();
const releasedHandles = new WeakSet();
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isLiveSdkErr = (e) => e instanceof SdkError && !e.message.includes("already freed");
const isBlockedSdkErr = (e) => e instanceof SdkError && e.code === "CAPABILITY_UNAVAILABLE" && e.blockedBy.length > 0;
const blockedLifecycleEnvelope = (err, fixture_id) => buildMockEnvelope({ fixture_id, lifecycle_gate: "INVALID", status: "INDETERMINATE", reason: err.code, blocked: true, blockedBy: [...err.blockedBy], final_state: null, note: err.message });

export const buildMockEnvelope = ({ fixture_id = null, ...rest } = {}) => ({
  banner: MOCK_BANNER, mode: "MOCK", crypto: "none", suite_id: null, schema: MOCK_SCHEMA, fixture_id, ...rest,
});

// The labels `cipherrep-refapp run-scenario` prints (crates/cipherrep-refapp/src/scenarios.rs).
const PENDING_GATE_LABELS = Object.freeze({
  D1: "D1-eligible-set-completeness",
  D2: "D2-trust-model-and-custodians",
  D3: "D3-cryptographic-verification",
  D4: "D4-canonical-wire",
  D5: "D5-revocation-and-freshness-policy",
});
export const pendingGates = (blockers) => ({ blockedBy: [...blockers], gate_pending: blockers.map((id) => PENDING_GATE_LABELS[id]) });

export function createChallengeStore(initialIds = []) {
  const seen = new Set(Array.isArray(initialIds) ? initialIds.filter((s) => typeof s === "string" && s.length > 0) : []);
  return { has: (id) => seen.has(id), record: (id) => { if (typeof id === "string" && id.length > 0) seen.add(id); }, list: () => Array.from(seen), clear: () => seen.clear() };
}

export function init(config) {
  if (!isObj(config)) throw new SdkError("INVALID_INPUT", "INVALID_INPUT", "config must be an object");
  // The v0 SDK allows extra metadata. Studio accepts only its own options, so a
  // typo cannot silently select the default critical fields. Rust checks values.
  const { knownCriticalFields, knownCritical, ...options } = config;
  if (Object.keys(options).some((key) => !["supportedMajor", "capabilities", "limits"].includes(key)) ||
      !isObj(options.limits) ||
      Object.keys(options.limits).some((key) => !["maxInputBytes", "maxListLength"].includes(key))) {
    throw new SdkError("INVALID_INPUT", "INVALID_INPUT", "invalid Studio configuration or limits");
  }
  return sdk.init({ ...options, knownCriticalFields: knownCriticalFields ?? knownCritical ?? ["policy-id", "audience"] });
}

export function handle_release(handle) {
  if (releasedHandles.has(handle)) throw new SdkError("INVALID_INPUT", "INVALID_INPUT", "Handle already released");
  sdk.handleRelease(handle);
  releasedHandles.add(handle);
  return {};
}
export const handleRelease = handle_release;

export function negotiate_version(handle, claim, { fixture_id = null } = {}) {
  if (!isObj(claim)) {
    sdk.negotiateVersion(handle, 0, 0, []);
    return buildMockEnvelope({ fixture_id, accepted: false, status: "INVALID", reason: "INVALID_ENCODING", reasonCode: "INVALID_ENCODING" });
  }
  try {
    const res = sdk.negotiateVersion(handle, claim.major, claim.minor, claim.criticalFields ?? claim.critical ?? []);
    return res.status === "CONTINUE"
      ? buildMockEnvelope({ fixture_id, accepted: true, gate: "CONTINUE", status: null, reason: null, reasonCode: null, checksPassed: res.checksPassed })
      : buildMockEnvelope({ fixture_id, accepted: false, status: res.status, reason: res.reason, reasonCode: res.reason, checksPassed: res.checksPassed });
  } catch (err) {
    if (err instanceof SdkError && err.code === "INVALID_ENCODING") {
      return buildMockEnvelope({ fixture_id, accepted: false, status: "INVALID", reason: "INVALID_ENCODING", reasonCode: "INVALID_ENCODING" });
    }
    throw err;
  }
}
export const negotiateVersion = negotiate_version;

/** A complete synthetic policy document for demos, built before any SDK call. */
export const mockPolicyDocument = (overrides = {}) => JSON.stringify({ policy_id: "policy-unspecified", domain_id: "marketplace.trade", audience_id: "verifier-1", allowed_suites: ["suite-a"], threshold: 90, minimum_count: 1, max_snapshot_age: 100, ...overrides });

// The document reaches the Rust strict parser as given (ADR-0011): no parsing or defaults here.
export function load_policy(handle, document) {
  const rawInput = isObj(document) && document.encoding === "json-utf8" ? document.document : (typeof document === "string" || document instanceof Uint8Array ? document : null);
  if (rawInput === null) throw new SdkError("INVALID_ENCODING", "INVALID_ENCODING", "PolicyDocument must use encoding 'json-utf8'");
  const policyHandle = sdk.loadPolicy(handle, rawInput);
  policyClientMap.set(policyHandle, handle);
  return { policyHandle, policyId: policyHandle.policyId };
}
export const loadPolicy = load_policy;

export function evaluate_policy(policyHandle, input, { fixture_id = null } = {}) {
  const client = policyClientMap.get(policyHandle);
  if (!isObj(input)) {
    sdk.evaluatePolicy(client, policyHandle, []);
    return buildMockEnvelope({ fixture_id, status: "INVALID", reason: "INVALID_ENCODING" });
  }
  let evalPol = policyHandle, tempPol = null;
  try {
    if (input.threshold !== undefined || input.minimum_count !== undefined) {
      tempPol = sdk.loadPolicy(client, JSON.stringify({
        policy_id: policyHandle.policyId, domain_id: policyHandle.domainId, audience_id: policyHandle.audienceId,
        allowed_suites: policyHandle.allowedSuites, threshold: input.threshold ?? policyHandle.threshold,
        minimum_count: input.minimum_count ?? policyHandle.minimumCount, max_snapshot_age: policyHandle.maxSnapshotAge,
      }));
      evalPol = tempPol;
    }
    const res = sdk.evaluatePolicy(client, evalPol, input.ratings);
    const passed = res.status === "VALID";
    // As in the CLI, a failed check has no arithmetic_gate and a pass names what is still pending.
    return buildMockEnvelope({ fixture_id, policyId: res.policyId, ...(passed ? { arithmetic_gate: "PASS", ...pendingGates(["D1", "D3", "D4"]) } : {}), status: passed ? null : res.status, reason: res.reason, checksPassed: res.checksPassed, authorizesClaim: false });
  } catch (err) {
    if (isLiveSdkErr(err)) return buildMockEnvelope({ fixture_id, policyId: policyHandle?.policyId ?? null, status: "INVALID", reason: "INVALID_ENCODING" });
    throw err;
  } finally {
    if (tempPol) sdk.handleRelease(tempPol);
  }
}
export const evaluatePolicy = evaluate_policy;

export function check_policy_binding(policyHandle, presentation, { fixture_id = null } = {}) {
  const client = policyClientMap.get(policyHandle);
  const presented = isObj(presentation) ? { policyId: presentation.policyId ?? presentation.policy_id, domainId: presentation.domainId ?? presentation.domain_id, suiteId: presentation.suiteId ?? presentation.suite_id, audienceId: presentation.audienceId ?? presentation.audience_id } : null;
  const res = sdk.checkPolicyBinding(client, policyHandle, presented);
  return res.status === "CONTINUE"
    ? buildMockEnvelope({ fixture_id, policyId: res.policyId, policy_gate: "CONTINUE", status: null, reason: null, checksPassed: res.checksPassed })
    : buildMockEnvelope({ fixture_id, policyId: res.policyId, status: res.status, reason: res.reason, checksPassed: res.checksPassed });
}
export const checkPolicyBinding = check_policy_binding;

export function check_freshness(handle, { now, verifier, presentation, challengeStore = null, recordOnContinue = false, fixture_id = null }) {
  if (!isObj(verifier) || !isObj(presentation)) return buildMockEnvelope({ fixture_id, status: "INVALID", reason: "INVALID_ENCODING" });
  const seen = [...(Array.isArray(verifier.seen_challenges) ? verifier.seen_challenges : []), ...(challengeStore?.list?.() ?? [])];
  let tempPol;
  try {
    tempPol = sdk.loadPolicy(handle, JSON.stringify({ policy_id: "freshness-ctx", domain_id: "d", audience_id: "a", allowed_suites: ["suite-a"], threshold: 0, minimum_count: 1, max_snapshot_age: verifier.max_snapshot_age }));
  } catch (err) {
    if (isLiveSdkErr(err)) return buildMockEnvelope({ fixture_id, status: "INVALID", reason: "INVALID_ENCODING" });
    throw err;
  }
  try {
    const cid = presentation.challengeId ?? presentation.challenge_id;
    const res = sdk.checkFreshness(handle, tempPol, { issuedAt: presentation.issuedAt ?? presentation.issued_at, expiresAt: presentation.expiresAt ?? presentation.expires_at, snapshotTime: presentation.snapshotTime ?? presentation.snapshot_time, challengeId: cid }, now, seen);
    if (res.status === "CONTINUE") {
      if (recordOnContinue && challengeStore?.record) challengeStore.record(cid);
      return buildMockEnvelope({ fixture_id, freshness_gate: "CONTINUE", status: null, reason: null, checksPassed: res.checksPassed });
    }
    return buildMockEnvelope({ fixture_id, status: res.status, reason: res.reason, checksPassed: res.checksPassed });
  } finally {
    sdk.handleRelease(tempPol);
  }
}
export const checkFreshness = check_freshness;

// A trace always starts at the machine's initial state, which only Rust knows.
function replayLifecycle(handle, { machine, events, currentState }, fixture_id) {
  const invalid = (reason) => buildMockEnvelope({ fixture_id, lifecycle_gate: "INVALID", final_state: null, reason, sdk_error_alias: reason === "DUPLICATE_AUTHORIZATION" ? "AUTHORIZATION_ALREADY_CONSUMED" : null });
  if (currentState !== undefined && currentState !== null) return invalid("INVALID_INPUT");
  try {
    const res = sdk.lifecycleReplay(handle, machine, events);
    return res.status === "CONTINUE"
      ? buildMockEnvelope({ fixture_id, lifecycle_gate: "CONTINUE", final_state: res.finalState, nextState: res.finalState, idempotentReplay: false, reason: null })
      : invalid(res.reason);
  } catch (err) {
    if (isBlockedSdkErr(err)) return blockedLifecycleEnvelope(err, fixture_id);
    if (isLiveSdkErr(err)) return invalid(err.code);
    throw err;
  }
}

export function lifecycle_replay(handle, machineOrInput, eventsOrOpts, opts = {}) {
  let machine;
  let events;
  let currentState;
  let fixture_id = null;
  if (typeof machineOrInput === "string") {
    machine = machineOrInput;
    events = eventsOrOpts;
    fixture_id = opts?.fixture_id ?? null;
  } else if (isObj(machineOrInput) && typeof machineOrInput.machine === "string") {
    machine = machineOrInput.machine;
    events = machineOrInput.events;
    currentState = machineOrInput.currentState;
    fixture_id = eventsOrOpts?.fixture_id ?? null;
  } else {
    return buildMockEnvelope({ fixture_id, lifecycle_gate: "INVALID", final_state: null, reason: "INVALID_ENCODING" });
  }
  return replayLifecycle(handle, { machine, events, currentState }, fixture_id);
}
export const lifecycleReplay = lifecycle_replay;

export function lifecycle_apply_event(handle, input, { fixture_id = null } = {}) {
  if (!isObj(input) || typeof input.machine !== "string") return buildMockEnvelope({ fixture_id, lifecycle_gate: "INVALID", final_state: null, reason: "INVALID_ENCODING" });
  if (Array.isArray(input.events)) return replayLifecycle(handle, input, fixture_id);
  try {
    const res = sdk.lifecycleApplyEvent(handle, { machine: input.machine, currentState: input.currentState, event: input.event });
    return buildMockEnvelope({ fixture_id, lifecycle_gate: "CONTINUE", final_state: res.nextState, nextState: res.nextState, idempotentReplay: res.idempotentReplay, reason: null });
  } catch (err) {
    if (isBlockedSdkErr(err)) return blockedLifecycleEnvelope(err, fixture_id);
    if (isLiveSdkErr(err)) {
      const reason = err.code === "AUTHORIZATION_ALREADY_CONSUMED" ? "DUPLICATE_AUTHORIZATION" : err.code === "INVALID_TRANSITION" ? "INVALID_TRANSITION" : "INVALID_ENCODING";
      return buildMockEnvelope({ fixture_id, lifecycle_gate: "INVALID", final_state: null, rejected_at_state: input.currentState, rejected_event: input.event, reason, sdk_error_alias: err.code === "AUTHORIZATION_ALREADY_CONSUMED" ? err.code : null });
    }
    throw err;
  }
}
export const lifecycleApplyEvent = lifecycle_apply_event;

export function getAllowedLifecycleEvents(handle, machine, currentState, candidateEvents) {
  const allowed = [];
  for (const event of candidateEvents) {
    try {
      sdk.lifecycleApplyEvent(handle, { machine, currentState, event });
      allowed.push(event);
    } catch (err) {
      if (isBlockedSdkErr(err)) return { allowed: [], blockedBy: [...err.blockedBy] };
      if (!isLiveSdkErr(err) || (err.code !== "INVALID_TRANSITION" && err.code !== "AUTHORIZATION_ALREADY_CONSUMED")) throw err;
    }
  }
  return { allowed, blockedBy: [] };
}

export function verify_presentation(handle, policyHandle, input, { fixture_id = null } = {}) {
  const checksPassed = [];
  if (isObj(input)) {
    if (input.versionClaim) { const v = negotiate_version(handle, input.versionClaim, { fixture_id }); if (!v.accepted) return { ...v, blocked: true, blockedBy: ["D3", "D4"], checksPassed }; checksPassed.push("version-gate"); }
    if (input.policyPresentation) { const p = check_policy_binding(policyHandle, input.policyPresentation, { fixture_id }); if (p.status !== null) return { ...p, blocked: true, blockedBy: ["D3", "D4"], checksPassed }; checksPassed.push("policy-binding"); }
    if (input.freshness) { const f = check_freshness(handle, { ...input.freshness, fixture_id }); if (f.status !== null) return { ...f, blocked: true, blockedBy: ["D3", "D4"], checksPassed }; checksPassed.push("freshness-replay"); }
  }
  try { sdk.verifyPresentation(handle, policyHandle, input); } catch (err) {
    if (err instanceof SdkError && err.code === "CAPABILITY_UNAVAILABLE") {
      return buildMockEnvelope({ fixture_id, blocked: true, blockedBy: [...err.blockedBy], gate_pending: "D3_D4_CRYPTOGRAPHIC_VERIFICATION", status: isObj(input) ? "INDETERMINATE" : "INVALID", reason: isObj(input) ? err.code : "INVALID_INPUT", checksPassed, note: err.message });
    }
    throw err;
  }
}
export const verifyPresentation = verify_presentation;

export function validate_credential(handle, input, { fixture_id = null } = {}) {
  const hasBytes = isObj(input) && input.credentialBytes instanceof Uint8Array;
  try { sdk.validateCredential(handle, input); } catch (err) {
    if (err instanceof SdkError && err.code === "CAPABILITY_UNAVAILABLE") {
      return buildMockEnvelope({ fixture_id, blocked: true, blockedBy: [...err.blockedBy], gate_pending: "D3_D4_CREDENTIAL_VALIDATION", status: "INDETERMINATE", reason: hasBytes ? err.code : "INVALID_INPUT", checksPassed: [], note: err.message });
    }
    throw err;
  }
}
export const validateCredential = validate_credential;

export function evaluatePipeline(handle, policyHandle, input, seenChallenges = [], { fixture_id = null } = {}) {
  const res = sdk.evaluatePipeline(handle, policyHandle, input, seenChallenges);
  const cont = res.status === "CONTINUE";
  return buildMockEnvelope({
    fixture_id,
    policyId: res.policyId,
    ...(cont ? { pipeline_gate: "CONTINUE" } : {}),
    status: cont ? null : res.status,
    reason: res.reason,
    checksPassed: res.checksPassed,
    authorizesClaim: res.authorizesClaim,
    blocked: cont,
    blockedBy: cont ? ["D3", "D4"] : [],
    gate_pending: cont ? ["D3", "D4"] : null,
  });
}

// P11 candidate metrics. A pass is CONTINUE with owner gates open, never a score.
export function evaluateDiversity(handle, input, { fixture_id = null } = {}) {
  const res = sdk.evaluateDiversity(handle, input);
  const cont = res.status === "CONTINUE";
  return buildMockEnvelope({
    fixture_id,
    contract: "P11-diversity-confidence",
    ...(cont ? { diversity_gate: "CONTINUE" } : {}),
    status: cont ? null : res.status,
    reason: res.reason,
    uniqueCounterparties: res.uniqueCounterparties,
    repeatCounterparties: res.repeatCounterparties,
    saturatedDepth: res.saturatedDepth,
    totalRatings: res.totalRatings,
    authorizesClaim: false,
    ...(cont ? { blocked: true, blockedBy: ["D1", "D3", "D4"], gate_pending: ["D1", "D3", "D4"] } : {}),
  });
}

export function evaluateRetention(handle, input, { fixture_id = null } = {}) {
  const res = sdk.evaluateRetention(handle, input);
  const cont = res.status === "CONTINUE";
  return buildMockEnvelope({
    fixture_id,
    contract: "CR-COM-001",
    recordClass: input?.recordClass ?? null,
    requestedAction: input?.requestedAction ?? null,
    lifecycle_gate: cont ? "CONTINUE" : "INVALID",
    status: null,
    reason: res.reason,
    state: res.state,
  });
}

export function summarizeRetainedEvidence(evaluatedEvidence) {
  const retainedEvidenceCount = evaluatedEvidence.filter((e) => e.evidenceStatus === "RETAINED_INTACT").length;
  return { evidencePreserved: retainedEvidenceCount === evaluatedEvidence.length, retainedEvidenceCount };
}

export function evaluate_retention({ now, messages = [], evidenceRecords = [] }) {
  const handle = init({ supportedMajor: 1, capabilities: ["mock"], limits: { maxInputBytes: 65536, maxListLength: 256 } });
  const modeMap = { AfterSend: "after_send", AfterRead: "after_read", NoExpiry: "no_expiry" };
  try {
    let purgedMessageCount = 0;
    const evaluatedMessages = messages.map((msg) => {
      const mode = modeMap[msg.schedule];
      const policy = !mode ? { mode: msg.schedule } : mode === "no_expiry" ? { mode } : { mode, ttl: msg.ttlSeconds };
      const r = sdk.evaluateRetention(handle, { recordClass: "conversational_message", policy, sentAt: msg.sentAt, readAt: msg.readAt ?? null, now, requestedAction: "evaluate" });
      let status = "ACTIVE";
      if (r.status === "INVALID") status = mode ? "INVALID_ENCODING" : "UNSUPPORTED_SCHEDULE";
      else if (r.state === "expired_purge_eligible") { sdk.evaluateRetention(handle, { recordClass: "conversational_message", policy, sentAt: msg.sentAt, readAt: msg.readAt ?? null, now, requestedAction: "purge" }); status = "EXPIRED_PURGED"; purgedMessageCount++; }
      else if (msg.schedule === "NoExpiry") status = "ACTIVE_NO_EXPIRY";
      else if (msg.schedule === "AfterRead" && (msg.readAt === null || msg.readAt === undefined)) status = "AWAITING_READ";
      return { ...msg, status, bodyPreview: status === "EXPIRED_PURGED" ? "[LOCAL PAYLOAD PURGED AT EXPIRY]" : msg.bodyPreview };
    });
    const evaluatedEvidence = evidenceRecords.map((rec) => {
      const r = sdk.evaluateRetention(handle, { recordClass: "reputation_evidence", policy: { mode: "no_expiry" }, sentAt: rec.sentAt ?? 0, readAt: null, now, requestedAction: "evaluate" });
      return { ...rec, evidenceStatus: r.status === "CONTINUE" && r.state === "retained" ? "RETAINED_INTACT" : r.reason, affectedByMessageExpiry: false };
    });
    return buildMockEnvelope({ contract: "CR-COM-001-SANDBOX", now, messages: evaluatedMessages, evidenceRecords: evaluatedEvidence, invariant: { ...summarizeRetainedEvidence(evaluatedEvidence), purgedMessageCount, activeMessageCount: evaluatedMessages.length - purgedMessageCount } });
  } finally { handle_release(handle); }
}

function mapConformanceEnvelope(profile, raw) {
  const fixtureId = raw.fixtureId ?? null;
  const reason = raw.reason ?? null;
  const finalState = raw.finalState ?? null;

  if (profile === "R0-arithmetic") {
    if (raw.status === "VALID") {
      return buildMockEnvelope({
        fixture_id: fixtureId,
        profile,
        arithmetic_gate: "PASS",
        status: null,
        reason: null,
        checksPassed: ["mock_r0_arithmetic"],
        authorizesClaim: false,
      });
    }
    return buildMockEnvelope({
      fixture_id: fixtureId,
      profile,
      status: raw.status,
      reason,
      authorizesClaim: false,
    });
  }

  if (profile === "P05-lifecycle" || profile === "CR-COM-retention") {
    if (raw.status === "CONTINUE") {
      return buildMockEnvelope({
        fixture_id: fixtureId,
        profile,
        lifecycle_gate: "CONTINUE",
        status: null,
        reason: null,
        final_state: finalState,
      });
    }
    return buildMockEnvelope({
      fixture_id: fixtureId,
      profile,
      lifecycle_gate: "INVALID",
      status: null,
      reason,
      final_state: null,
    });
  }

  if (profile === "P10-pipeline") {
    if (raw.status === "CONTINUE") {
      return buildMockEnvelope({
        fixture_id: fixtureId,
        profile,
        pipeline_gate: "CONTINUE",
        status: null,
        reason: null,
        gate_pending: ["D3", "D4"],
        blocked: true,
        blockedBy: ["D3", "D4"],
        authorizesClaim: false,
      });
    }
    return buildMockEnvelope({
      fixture_id: fixtureId,
      profile,
      status: raw.status,
      reason,
      authorizesClaim: false,
    });
  }

  if (profile === "P11-diversity-confidence") {
    if (raw.status === "CONTINUE") {
      return buildMockEnvelope({
        fixture_id: fixtureId,
        profile,
        diversity_gate: "CONTINUE",
        status: null,
        reason: null,
        gate_pending: ["D1", "D3", "D4"],
        blocked: true,
        blockedBy: ["D1", "D3", "D4"],
        authorizesClaim: false,
      });
    }
    return buildMockEnvelope({
      fixture_id: fixtureId,
      profile,
      status: raw.status,
      reason,
      authorizesClaim: false,
    });
  }

  if (
    profile === "P06-version-gate" ||
    profile === "P02-policy-binding" ||
    profile === "P02-freshness" ||
    profile === "P13-claim-scope"
  ) {
    if (raw.status === "CONTINUE") {
      return buildMockEnvelope({
        fixture_id: fixtureId,
        profile,
        gate: "CONTINUE",
        status: null,
        reason: null,
        ...(profile === "P13-claim-scope"
          ? { gate_pending: ["D1", "D3", "D4"], blocked: true, blockedBy: ["D1", "D3", "D4"], authorizesClaim: false }
          : {}),
      });
    }
    return buildMockEnvelope({
      fixture_id: fixtureId,
      profile,
      gate: "INVALID",
      status: raw.status,
      reason,
    });
  }

  throw new SdkError("INVALID_INPUT", "INVALID_INPUT", `Unsupported profile: ${profile}`);
}

export const conformanceRun = (handle, profile, fixtureJson) => {
  const raw = sdk.conformanceRun(handle, profile, fixtureJson);
  const env = mapConformanceEnvelope(profile, raw);
  Object.defineProperties(env, {
    rawStatus: { value: raw.status ?? null, enumerable: false },
    rawReason: { value: raw.reason ?? null, enumerable: false },
    rawFinalState: { value: raw.finalState ?? null, enumerable: false },
  });
  return env;
};
export const conformance_run = (handle, request, scenarioEvaluator) => buildMockEnvelope({ fixtureSet: request.fixtureSet, target: request.target || "wasm-typescript", results: scenarioEvaluator(handle) });
