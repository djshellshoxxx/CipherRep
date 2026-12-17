/**
 * Portable zero-dependency ES module implementing the unblocked noncryptographic
 * operations of CipherRep sdk/contracts/contract.v0.json.
 *
 * Status: PROVISIONAL / NONCRYPTOGRAPHIC.
 * No reads from globalThis, process.env, clock, or filesystem.
 * verifyPresentation and validateCredential always fail closed with
 * CAPABILITY_UNAVAILABLE citing open owner decisions D3 and D4.
 */

export const MAX_SAFE_INT = 9007199254740991; // 2^53 - 1
export const MIN_SAFE_INT = -MAX_SAFE_INT;
const MOCK_MAX_N = 2 ** 32 - 1;

export const ERROR_MODEL = Object.freeze([
  Object.freeze({ code: "INVALID_ENCODING", category: "INVALID_INPUT", verifierStatus: "INVALID", proposed: false }),
  Object.freeze({ code: "INVALID_SIGNATURE", category: "INVALID_INPUT", verifierStatus: "INVALID", proposed: false }),
  Object.freeze({ code: "INVALID_PROOF", category: "INVALID_INPUT", verifierStatus: "INVALID", proposed: false }),
  Object.freeze({ code: "INVALID_ELIGIBILITY", category: "INVALID_INPUT", verifierStatus: "INVALID", proposed: false }),
  Object.freeze({ code: "DUPLICATE_AUTHORIZATION", category: "CONFLICT", verifierStatus: "INVALID", proposed: false }),
  Object.freeze({ code: "AGGREGATE_MISMATCH", category: "INVALID_INPUT", verifierStatus: "INVALID", proposed: false }),
  Object.freeze({ code: "INCOMPLETE_SNAPSHOT", category: "INDETERMINATE", verifierStatus: null, proposed: false }),
  Object.freeze({ code: "POLICY_MISMATCH", category: "INVALID_INPUT", verifierStatus: "INVALID", proposed: false }),
  Object.freeze({ code: "AUDIENCE_MISMATCH", category: "INVALID_INPUT", verifierStatus: "INVALID", proposed: false }),
  Object.freeze({ code: "EXPIRED_PRESENTATION", category: "STALE", verifierStatus: "STALE", proposed: false }),
  Object.freeze({ code: "REVOKED_CREDENTIAL", category: "INVALID_INPUT", verifierStatus: null, proposed: false }),
  Object.freeze({ code: "UNSUPPORTED_VERSION", category: "UNSUPPORTED", verifierStatus: "UNSUPPORTED", proposed: false }),
  Object.freeze({ code: "UNSUPPORTED_SUITE", category: "UNSUPPORTED", verifierStatus: "UNSUPPORTED", proposed: false }),
  Object.freeze({ code: "UNSUPPORTED_CRITICAL_FIELD", category: "UNSUPPORTED", verifierStatus: "UNSUPPORTED", proposed: false }),
  Object.freeze({ code: "STALE_SNAPSHOT", category: "STALE", verifierStatus: "STALE", proposed: false }),
  Object.freeze({ code: "TRUST_DATA_UNAVAILABLE", category: "INDETERMINATE", verifierStatus: "INDETERMINATE", proposed: false }),
  Object.freeze({ code: "INVALID_TRANSITION", category: "INVALID_INPUT", verifierStatus: "INVALID", proposed: false }),
  Object.freeze({ code: "NOT_YET_VALID", category: "INVALID_INPUT", verifierStatus: "INVALID", proposed: false }),
  Object.freeze({ code: "REPLAYED_CHALLENGE", category: "CONFLICT", verifierStatus: "INVALID", proposed: false }),
  Object.freeze({ code: "INVALID_INPUT", category: "INVALID_INPUT", verifierStatus: null, proposed: true }),
  Object.freeze({ code: "CAPABILITY_UNAVAILABLE", category: "CAPABILITY_UNAVAILABLE", verifierStatus: null, proposed: true }),
  Object.freeze({ code: "AUTHORIZATION_ALREADY_CONSUMED", category: "CONFLICT", verifierStatus: null, proposed: true }),
]);

const CATEGORY_BY_CODE = new Map(ERROR_MODEL.map((e) => [e.code, e.category]));

const BLOCKED_CAPABILITIES = new Set([
  "crypto-suite",
  "verify-presentation",
  "validate-credential",
  "zeroization",
  "zk-proof",
  "signature",
]);

const CRYPTO_BLOCKERS = Object.freeze(["D3", "D4"]);
const B15_BLOCKERS = Object.freeze(["B15"]);
const MAX_JSON_DEPTH = 128;
const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export class CipherRepError extends Error {
  constructor(code, category, message, blockedBy = []) {
    const resolvedCategory = category ?? CATEGORY_BY_CODE.get(code) ?? "INVALID_INPUT";
    const suffix = blockedBy.length > 0 ? ` (blocked by ${blockedBy.join(", ")})` : "";
    super(`${code} [${resolvedCategory}]${suffix}: ${message}`);
    this.name = "CipherRepError";
    this.code = code;
    this.category = resolvedCategory;
    this.blockedBy = Object.freeze([...blockedBy]);
  }
}

function sdkError(code, message, blockedBy = []) {
  return new CipherRepError(code, CATEGORY_BY_CODE.get(code) ?? "INVALID_INPUT", message, blockedBy);
}

function isSafeInt(x) {
  return typeof x === "number" && Number.isInteger(x) && x >= MIN_SAFE_INT && x <= MAX_SAFE_INT;
}

function utf8ByteLengthStrict(str) {
  let bytes = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code <= 0x7f) {
      bytes += 1;
    } else if (code <= 0x7ff) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= str.length) return -1;
      const next = str.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return -1;
      bytes += 4;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return -1;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

function hasLoneSurrogate(str) {
  return utf8ByteLengthStrict(str) < 0;
}

function decodeUtf8Strict(input, maxBytes = null) {
  if (typeof input === "string") {
    if (input.startsWith("\uFEFF")) {
      throw sdkError("INVALID_ENCODING", "UTF-8 BOM is not permitted in strict I-JSON");
    }
    const byteLength = utf8ByteLengthStrict(input);
    if (byteLength < 0) {
      throw sdkError("INVALID_ENCODING", "lone UTF-16 surrogate is not permitted in I-JSON");
    }
    if (maxBytes !== null && byteLength > maxBytes) {
      throw sdkError("INVALID_INPUT", "input exceeds configured maxInputBytes");
    }
    return { text: input, byteLength };
  }
  if (input instanceof Uint8Array) {
    if (maxBytes !== null && input.byteLength > maxBytes) {
      throw sdkError("INVALID_INPUT", "input exceeds configured maxInputBytes");
    }
    let text;
    try {
      text = UTF8_DECODER.decode(input);
    } catch {
      throw sdkError("INVALID_ENCODING", "input is not valid UTF-8");
    }
    if (text.startsWith("\uFEFF")) {
      throw sdkError("INVALID_ENCODING", "UTF-8 BOM is not permitted in strict I-JSON");
    }
    return { text, byteLength: input.byteLength };
  }
  throw sdkError("INVALID_INPUT", "input must be a string or Uint8Array");
}

const FLOAT_TAG = Symbol("JsonFloat");
const UNSAFE_INT_TAG = Symbol("JsonUnsafeInt");
const WS = /[ \t\n\r]*/y;
const STR = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
const NUM = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/y;

function parseStrictInternal(input, maxBytes = null) {
  const { text } = decodeUtf8Strict(input, maxBytes);
  let i = 0;
  let depth = 0;
  const fail = (msg) => {
    throw sdkError("INVALID_ENCODING", msg);
  };
  const skip = () => {
    WS.lastIndex = i;
    WS.exec(text);
    i = WS.lastIndex;
  };
  const take = (re) => {
    re.lastIndex = i;
    const m = re.exec(text);
    if (m) i = re.lastIndex;
    return m;
  };
  function parseString() {
    const m = take(STR);
    if (!m) fail("invalid JSON string");
    const parsed = JSON.parse(m[0]);
    if (hasLoneSurrogate(parsed)) fail("lone UTF-16 surrogate in JSON string");
    return parsed;
  }
  function value() {
    skip();
    const c = text[i];
    if (c === "{") return object();
    if (c === "[") return array();
    if (c === '"') return parseString();
    if (text.startsWith("true", i)) {
      i += 4;
      return true;
    }
    if (text.startsWith("false", i)) {
      i += 5;
      return false;
    }
    if (text.startsWith("null", i)) {
      i += 4;
      return null;
    }
    const m = take(NUM);
    if (!m) fail("unexpected JSON token");
    const raw = m[0];
    const x = Number(raw);
    if (!Number.isFinite(x)) fail("non-finite JSON number");
    if (m[1] === undefined && m[2] === undefined) {
      if (raw === "-0") {
        return { [FLOAT_TAG]: true, value: -0 };
      }
      if (!isSafeInt(x)) {
        return { [UNSAFE_INT_TAG]: true };
      }
      return x;
    }
    return { [FLOAT_TAG]: true, value: x };
  }
  function object() {
    depth++;
    if (depth > MAX_JSON_DEPTH) fail("JSON nesting depth exceeds maximum limit");
    try {
      i++;
      const out = Object.create(null);
      skip();
      if (text[i] === "}") {
        i++;
        return out;
      }
      for (;;) {
        skip();
        const k = parseString();
        if (Object.hasOwn(out, k)) fail("duplicate JSON object key");
        skip();
        if (text[i] !== ":") fail("expected ':' in JSON object");
        i++;
        out[k] = value();
        skip();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "}") {
          i++;
          return out;
        }
        fail("expected ',' or '}' in JSON object");
      }
    } finally {
      depth--;
    }
  }
  function array() {
    depth++;
    if (depth > MAX_JSON_DEPTH) fail("JSON nesting depth exceeds maximum limit");
    try {
      i++;
      const out = [];
      skip();
      if (text[i] === "]") {
        i++;
        return out;
      }
      for (;;) {
        out.push(value());
        skip();
        if (text[i] === ",") {
          i++;
          continue;
        }
        if (text[i] === "]") {
          i++;
          return out;
        }
        fail("expected ',' or ']' in JSON array");
      }
    } finally {
      depth--;
    }
  }
  const v = value();
  skip();
  if (i !== text.length) fail("trailing JSON data");
  return v;
}

function unwrapStrictPublic(node) {
  if (node !== null && typeof node === "object") {
    if (node[UNSAFE_INT_TAG]) {
      throw sdkError("INVALID_ENCODING", "integer outside I-JSON safe range");
    }
    if (node[FLOAT_TAG]) {
      if (Object.is(node.value, -0)) {
        throw sdkError("INVALID_ENCODING", "negative zero (-0) is not permitted in strict I-JSON");
      }
      if (Number.isInteger(node.value)) {
        throw sdkError("INVALID_ENCODING", "integer literal must not use fraction or exponent notation");
      }
      return node.value;
    }
    if (Array.isArray(node)) {
      return node.map(unwrapStrictPublic);
    }
    const plain = {};
    for (const [k, v] of Object.entries(node)) {
      Object.defineProperty(plain, k, {
        value: unwrapStrictPublic(v),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return plain;
  }
  return node;
}

export function parseStrictIJson(input) {
  return unwrapStrictPublic(parseStrictInternal(input));
}

function isPlainObj(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v) && !v[FLOAT_TAG] && !v[UNSAFE_INT_TAG];
}

function isExactSafeInt(v) {
  return typeof v === "number" && Number.isInteger(v) && isSafeInt(v);
}

const CLIENT_INTERNALS = new WeakMap();
const POLICY_INTERNALS = new WeakMap();

export class ClientHandle {
  constructor(state) {
    CLIENT_INTERNALS.set(this, state);
    Object.defineProperties(this, {
      supportedMajor: { value: state.supportedMajor, enumerable: true },
      limits: { value: Object.freeze({ ...state.limits }), enumerable: true },
      capabilities: { value: Object.freeze([...state.capabilities]), enumerable: true },
    });
  }

  free() {
    const state = CLIENT_INTERNALS.get(this);
    if (state) state.freed = true;
  }
}

export class PolicyHandle {
  constructor(state) {
    POLICY_INTERNALS.set(this, state);
    Object.defineProperties(this, {
      policyId: { value: state.policyId, enumerable: true },
      domainId: { value: state.domainId, enumerable: true },
      audienceId: { value: state.audienceId, enumerable: true },
      allowedSuites: { value: Object.freeze([...state.allowedSuites]), enumerable: true },
      threshold: { value: state.threshold, enumerable: true },
      minimumCount: { value: state.minimumCount, enumerable: true },
      maxSnapshotAge: { value: state.maxSnapshotAge, enumerable: true },
    });
  }

  free() {
    const state = POLICY_INTERNALS.get(this);
    if (state) state.freed = true;
  }
}

function requireClient(handle) {
  const state = CLIENT_INTERNALS.get(handle);
  if (!state || state.freed) {
    throw sdkError("INVALID_INPUT", "ClientHandle is invalid or already freed");
  }
  return state;
}

function requirePolicy(policy) {
  const state = POLICY_INTERNALS.get(policy);
  if (!state || state.freed) {
    throw sdkError("INVALID_INPUT", "PolicyHandle is invalid or already freed");
  }
  return state;
}

function makeVerificationResult(status, reason, policyId, checksPassed, mock = true) {
  return Object.freeze({
    status,
    reason,
    policyId,
    checksPassed: Object.freeze([...checksPassed]),
    mock,
    authorizesClaim: status === "VALID" && !mock,
  });
}

export function init(config) {
  if (!config || typeof config !== "object") {
    throw sdkError("INVALID_INPUT", "config must be an object");
  }
  const { supportedMajor, capabilities, limits, knownCriticalFields = [] } = config;
  if (!isSafeInt(supportedMajor) || supportedMajor < 0) {
    throw sdkError("INVALID_INPUT", "supportedMajor must be a non-negative safe integer");
  }
  if (!limits || typeof limits !== "object") {
    throw sdkError("INVALID_INPUT", "limits must be an object");
  }
  if (!isSafeInt(limits.maxInputBytes) || limits.maxInputBytes < 1) {
    throw sdkError("INVALID_INPUT", "limits.maxInputBytes must be a positive safe integer");
  }
  if (!isSafeInt(limits.maxListLength) || limits.maxListLength < 0) {
    throw sdkError("INVALID_INPUT", "limits.maxListLength must be a non-negative safe integer");
  }
  if (!Array.isArray(knownCriticalFields) || knownCriticalFields.length > limits.maxListLength) {
    throw sdkError("INVALID_INPUT", "knownCriticalFields must be an array within maxListLength");
  }
  for (const field of knownCriticalFields) {
    if (typeof field !== "string" || field.length === 0) {
      throw sdkError("INVALID_INPUT", "knownCriticalFields entries must be non-empty strings");
    }
    if (hasLoneSurrogate(field)) {
      throw sdkError("INVALID_ENCODING", "knownCriticalFields entries must not contain lone UTF-16 surrogates");
    }
  }
  if (!Array.isArray(capabilities) || capabilities.length > limits.maxListLength) {
    throw sdkError("INVALID_INPUT", "capabilities must be an array within maxListLength");
  }
  for (const cap of capabilities) {
    if (typeof cap !== "string" || cap.length === 0) {
      throw sdkError("INVALID_INPUT", "capability labels must be non-empty strings");
    }
    if (hasLoneSurrogate(cap)) {
      throw sdkError("INVALID_ENCODING", "capability labels must not contain lone UTF-16 surrogates");
    }
    if (BLOCKED_CAPABILITIES.has(cap)) {
      throw sdkError("CAPABILITY_UNAVAILABLE", "requested capability is blocked pending D3 and D4", CRYPTO_BLOCKERS);
    }
  }
  return new ClientHandle({
    freed: false,
    supportedMajor,
    knownCriticalFields: [...knownCriticalFields],
    capabilities: [...capabilities],
    limits: { maxInputBytes: limits.maxInputBytes, maxListLength: limits.maxListLength },
  });
}

export function handleRelease(handle) {
  if (handle instanceof ClientHandle || handle instanceof PolicyHandle) {
    handle.free();
    return;
  }
  throw sdkError("INVALID_INPUT", "handle must be a ClientHandle or PolicyHandle");
}

export function negotiateVersion(handle, major, minor, criticalFields = []) {
  const client = requireClient(handle);
  if (!Array.isArray(criticalFields)) {
    throw sdkError("INVALID_ENCODING", "criticalFields must be an array");
  }
  if (criticalFields.length > client.limits.maxListLength) {
    throw sdkError("INVALID_INPUT", "criticalFields exceeds configured maxListLength");
  }
  if (!isSafeInt(major) || major < 0 || !isSafeInt(minor) || minor < 0) {
    throw sdkError("INVALID_ENCODING", "major and minor must be non-negative safe integers");
  }
  for (const f of criticalFields) {
    if (typeof f !== "string" || f.length === 0 || hasLoneSurrogate(f)) {
      throw sdkError("INVALID_ENCODING", "criticalFields entries must be valid non-empty UTF-8 strings");
    }
  }
  if (major !== client.supportedMajor) {
    return makeVerificationResult("UNSUPPORTED", "UNSUPPORTED_VERSION", null, [], true);
  }
  if (criticalFields.some((c) => !client.knownCriticalFields.includes(c))) {
    return makeVerificationResult("UNSUPPORTED", "UNSUPPORTED_CRITICAL_FIELD", null, [], true);
  }
  return makeVerificationResult("CONTINUE", null, null, ["version_gate"], true);
}

export function negotiateVersionClaim(handle, claim) {
  if (!claim || typeof claim !== "object") {
    throw sdkError("INVALID_INPUT", "claim must be an object");
  }
  const res = negotiateVersion(handle, claim.major, claim.minor, claim.criticalFields);
  return Object.freeze({
    accepted: res.status === "CONTINUE",
    reasonCode: res.reason,
  });
}

export function loadPolicy(handle, policyJson) {
  const client = requireClient(handle);
  const doc = parseStrictInternal(policyJson, client.limits.maxInputBytes);
  if (!isPlainObj(doc)) {
    throw sdkError("INVALID_ENCODING", "policy document top-level value must be a JSON object");
  }
  if (Object.hasOwn(doc, "protocol_major")) {
    const pm = doc.protocol_major;
    if (!isExactSafeInt(pm)) {
      throw sdkError("INVALID_ENCODING", "protocol_major must be an exact safe integer");
    }
    if (pm < 0) {
      throw sdkError("INVALID_INPUT", "protocol_major must be non-negative");
    }
    if (pm !== client.supportedMajor) {
      throw sdkError("UNSUPPORTED_VERSION", "policy protocol_major does not match client supportedMajor");
    }
  }
  const reqStr = (key) => {
    if (!Object.hasOwn(doc, key)) throw sdkError("INVALID_INPUT", `missing required field ${key}`);
    const v = doc[key];
    if (typeof v !== "string") throw sdkError("INVALID_ENCODING", `${key} must be a string`);
    if (v.length === 0) throw sdkError("INVALID_INPUT", `${key} must be non-empty`);
    return v;
  };
  const reqInt = (key) => {
    if (!Object.hasOwn(doc, key)) throw sdkError("INVALID_INPUT", `missing required field ${key}`);
    const v = doc[key];
    if (!isExactSafeInt(v)) throw sdkError("INVALID_ENCODING", `${key} must be an exact safe integer`);
    return v;
  };

  const policyId = reqStr("policy_id");
  const domainId = reqStr("domain_id");
  const audienceId = reqStr("audience_id");

  if (!Object.hasOwn(doc, "allowed_suites")) {
    throw sdkError("INVALID_INPUT", "missing required field allowed_suites");
  }
  if (!Array.isArray(doc.allowed_suites)) {
    throw sdkError("INVALID_ENCODING", "allowed_suites must be an array");
  }
  if (doc.allowed_suites.length > client.limits.maxListLength) {
    throw sdkError("INVALID_INPUT", "allowed_suites exceeds configured maxListLength");
  }
  for (const s of doc.allowed_suites) {
    if (typeof s !== "string") throw sdkError("INVALID_ENCODING", "allowed_suites entries must be strings");
    if (s.length === 0) throw sdkError("INVALID_INPUT", "allowed_suites entries must be non-empty");
  }

  const threshold = reqInt("threshold");
  if (threshold < 0 || threshold > 100) {
    throw sdkError("INVALID_INPUT", "threshold must be in 0..=100");
  }
  const minimumCount = reqInt("minimum_count");
  if (minimumCount < 1) {
    throw sdkError("INVALID_INPUT", "minimum_count must be at least 1");
  }
  const maxSnapshotAge = reqInt("max_snapshot_age");
  if (maxSnapshotAge < 0) {
    throw sdkError("INVALID_INPUT", "max_snapshot_age must be non-negative");
  }

  return new PolicyHandle({
    freed: false,
    policyId,
    domainId,
    audienceId,
    allowedSuites: [...doc.allowed_suites],
    threshold,
    minimumCount,
    maxSnapshotAge,
  });
}

function evalR0Core(ratings, threshold, minimumCount) {
  if (!Array.isArray(ratings) || !isExactSafeInt(threshold) || !isExactSafeInt(minimumCount)) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  if (threshold < 0 || threshold > 100 || minimumCount < 1 || ratings.length > MOCK_MAX_N) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  let sum = 0n;
  for (const r of ratings) {
    if (!isExactSafeInt(r) || r < 0 || r > 100) {
      return ["INVALID", "INVALID_ENCODING"];
    }
    sum += BigInt(r);
  }
  const n = BigInt(ratings.length);
  if (n < BigInt(minimumCount) || n === 0n) {
    return ["INVALID", "POLICY_MISMATCH"];
  }
  if (sum > 100n * n) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  if (sum < BigInt(threshold) * n) {
    return ["INVALID", "POLICY_MISMATCH"];
  }
  return ["VALID", null];
}

export function evaluatePolicy(handle, policy, ratings) {
  const client = requireClient(handle);
  const pol = requirePolicy(policy);
  if (!Array.isArray(ratings)) {
    throw sdkError("INVALID_INPUT", "ratings must be an array");
  }
  if (ratings.length > client.limits.maxListLength) {
    throw sdkError("INVALID_INPUT", "ratings length exceeds configured maxListLength");
  }
  const [status, reason] = evalR0Core(ratings, pol.threshold, pol.minimumCount);
  return makeVerificationResult(
    status,
    reason,
    pol.policyId,
    status === "VALID" ? ["mock_r0_arithmetic"] : [],
    true
  );
}

export function checkPolicyBinding(handle, policy, presented) {
  requireClient(handle);
  const pol = requirePolicy(policy);
  if (!presented || typeof presented !== "object") {
    return makeVerificationResult("INVALID", "INVALID_ENCODING", pol.policyId, [], true);
  }
  const { policyId, domainId, suiteId, audienceId } = presented;
  if (![policyId, domainId, suiteId, audienceId].every(nonEmptyStr)) {
    return makeVerificationResult("INVALID", "INVALID_ENCODING", pol.policyId, [], true);
  }
  if (!pol.allowedSuites.includes(suiteId)) {
    return makeVerificationResult("UNSUPPORTED", "UNSUPPORTED_SUITE", pol.policyId, [], true);
  }
  if (domainId !== pol.domainId || policyId !== pol.policyId) {
    return makeVerificationResult("INVALID", "POLICY_MISMATCH", pol.policyId, [], true);
  }
  if (audienceId !== pol.audienceId) {
    return makeVerificationResult("INVALID", "AUDIENCE_MISMATCH", pol.policyId, [], true);
  }
  return makeVerificationResult("CONTINUE", null, pol.policyId, ["policy_binding"], true);
}

export function checkFreshness(handle, policy, presentation, now, seenChallenges = []) {
  const client = requireClient(handle);
  const pol = requirePolicy(policy);
  if (!presentation || typeof presentation !== "object" || !Array.isArray(seenChallenges)) {
    return makeVerificationResult("INVALID", "INVALID_ENCODING", pol.policyId, [], true);
  }
  if (seenChallenges.length > client.limits.maxListLength) {
    throw sdkError("INVALID_INPUT", "seenChallenges exceeds configured maxListLength");
  }
  const { issuedAt, expiresAt, snapshotTime, challengeId } = presentation;
  if (
    ![now, issuedAt, expiresAt, snapshotTime].every((x) => isExactSafeInt(x) && x >= 0) ||
    expiresAt <= issuedAt ||
    !nonEmptyStr(challengeId) ||
    !seenChallenges.every(nonEmptyStr)
  ) {
    return makeVerificationResult("INVALID", "INVALID_ENCODING", pol.policyId, [], true);
  }
  if (now < issuedAt || snapshotTime > now) {
    return makeVerificationResult("INVALID", "NOT_YET_VALID", pol.policyId, [], true);
  }
  if (now >= expiresAt) {
    return makeVerificationResult("STALE", "EXPIRED_PRESENTATION", pol.policyId, [], true);
  }
  if (now - snapshotTime > pol.maxSnapshotAge) {
    return makeVerificationResult("STALE", "STALE_SNAPSHOT", pol.policyId, [], true);
  }
  if (seenChallenges.includes(challengeId)) {
    return makeVerificationResult("INVALID", "REPLAYED_CHALLENGE", pol.policyId, [], true);
  }
  return makeVerificationResult("CONTINUE", null, pol.policyId, ["freshness"], true);
}

const UNDECIDED_MACHINES = new Set(["snapshot", "presentation"]);

const MACHINES = {
  authorization: {
    initial: "created",
    states: new Set(["created", "issued", "consumed", "expired", "revoked"]),
    events: new Set(["issued", "consumed", "expired", "revoked"]),
    edges: { created: ["issued"], issued: ["consumed", "expired", "revoked"] },
  },
  contribution: {
    initial: "submitted",
    states: new Set(["submitted", "validated", "included", "rejected", "superseded", "revoked"]),
    events: new Set(["validated", "included", "rejected", "superseded", "revoked"]),
    edges: { submitted: ["validated"], validated: ["included", "rejected"], included: ["superseded", "revoked"] },
  },
};

export function lifecycleApplyEvent(handle, event) {
  const client = requireClient(handle);
  if (!event || typeof event !== "object") {
    throw sdkError("INVALID_INPUT", "event must be an object");
  }
  const { machine, currentState, event: ev } = event;
  if (typeof machine !== "string" || typeof currentState !== "string" || typeof ev !== "string") {
    throw sdkError("INVALID_INPUT", "machine, currentState, and event must be strings");
  }
  const machineBytes = utf8ByteLengthStrict(machine);
  const stateBytes = utf8ByteLengthStrict(currentState);
  const evBytes = utf8ByteLengthStrict(ev);
  if (machineBytes < 0 || stateBytes < 0 || evBytes < 0) {
    throw sdkError("INVALID_ENCODING", "lifecycle fields must not contain lone UTF-16 surrogates");
  }
  if (
    machineBytes > client.limits.maxInputBytes ||
    stateBytes > client.limits.maxInputBytes ||
    evBytes > client.limits.maxInputBytes
  ) {
    throw sdkError("INVALID_INPUT", "lifecycle field exceeds configured maxInputBytes");
  }
  if (UNDECIDED_MACHINES.has(machine)) {
    throw sdkError(
      "CAPABILITY_UNAVAILABLE",
      `lifecycle machine '${machine}' is undecided pending owner decision B15`,
      B15_BLOCKERS
    );
  }
  if (!Object.hasOwn(MACHINES, machine)) {
    throw sdkError("INVALID_INPUT", "unknown lifecycle machine");
  }
  const def = MACHINES[machine];
  if (!def.states.has(currentState)) {
    throw sdkError("INVALID_INPUT", "unknown currentState for lifecycle machine");
  }
  if (!def.events.has(ev)) {
    throw sdkError("INVALID_INPUT", "unknown event for lifecycle machine");
  }
  const allowed = def.edges[currentState] ?? [];
  if (allowed.includes(ev)) {
    return Object.freeze({ nextState: ev, idempotentReplay: false });
  }
  if (machine === "authorization" && currentState === "consumed" && ev === "consumed") {
    throw sdkError("AUTHORIZATION_ALREADY_CONSUMED", "authorization has already been consumed");
  }
  throw sdkError("INVALID_TRANSITION", "lifecycle event is not a valid transition from currentState");
}

export function verifyPresentation(handle, policy, _input) {
  requireClient(handle);
  requirePolicy(policy);
  throw sdkError(
    "CAPABILITY_UNAVAILABLE",
    "verifyPresentation is blocked pending owner decisions D3 (cryptographic suite) and D4 (canonical wire encoding)",
    CRYPTO_BLOCKERS
  );
}

export function validateCredential(handle, _input) {
  requireClient(handle);
  throw sdkError(
    "CAPABILITY_UNAVAILABLE",
    "validateCredential is blocked pending owner decisions D3 (cryptographic suite) and D4 (canonical wire encoding)",
    CRYPTO_BLOCKERS
  );
}

export const KNOWN_PROFILES = Object.freeze([
  "R0-arithmetic",
  "P06-version-gate",
  "P02-policy-binding",
  "P02-freshness",
  "P05-lifecycle",
  "P10-pipeline",
  "CR-COM-retention",
]);

const KNOWN_PROFILE_SET = new Set(KNOWN_PROFILES);
const EXPECTED_KIND_BY_PROFILE = Object.freeze({
  "R0-arithmetic": "arithmetic-mock",
  "P06-version-gate": "version-gate-mock",
  "P02-policy-binding": "policy-binding-mock",
  "P02-freshness": "freshness-mock",
  "P05-lifecycle": "lifecycle-mock",
  "P10-pipeline": "pipeline-mock",
  "CR-COM-retention": "retention-mock",
});
const P05_MACHINES = new Set(["authorization", "contribution"]);

function onlyKeys(obj, allowed) {
  return isPlainObj(obj) && Object.keys(obj).every((k) => allowed.includes(k));
}

function nonEmptyStr(v) {
  return typeof v === "string" && v.length > 0 && !hasLoneSurrogate(v);
}

function identList(v, absentIsEmpty) {
  if (v === undefined) return absentIsEmpty ? [] : null;
  if (!Array.isArray(v) || !v.every(nonEmptyStr)) return null;
  return v;
}

function replayLifecycleCore(machine, events, allowedMachines) {
  if (typeof machine !== "string" || !allowedMachines.has(machine) || !Array.isArray(events)) {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  const def = MACHINES[machine];
  if (!events.every((e) => typeof e === "string" && def.events.has(e))) {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  let state = def.initial;
  for (const ev of events) {
    const allowed = def.edges[state] ?? [];
    if (!allowed.includes(ev)) {
      if (machine === "authorization" && state === "consumed" && ev === "consumed") {
        return ["INVALID", "DUPLICATE_AUTHORIZATION", null];
      }
      return ["INVALID", "INVALID_TRANSITION", null];
    }
    state = ev;
  }
  return ["CONTINUE", null, state];
}

function evalPipelineGates({
  localMajor,
  knownCritical,
  msgMajor,
  msgMinor,
  criticalFields,
  verifierPolicy,
  presentedBinding,
  now,
  maxSnapshotAge,
  seenChallenges,
  presentation,
  lifecycleTraces,
  allowedLifecycleMachines,
  ratings,
  threshold,
  minimumCount,
}) {
  // 1. Validate version encoding (P06)
  if (
    !isExactSafeInt(localMajor) ||
    localMajor < 0 ||
    !isExactSafeInt(msgMajor) ||
    msgMajor < 0 ||
    !isExactSafeInt(msgMinor) ||
    msgMinor < 0
  ) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  const known = identList(knownCritical, true);
  const crit = identList(criticalFields, false);
  if (known === null || crit === null) {
    return ["INVALID", "INVALID_ENCODING"];
  }

  // 2. Validate policy binding encoding (P02)
  const suites = identList(verifierPolicy.allowedSuites, false);
  if (
    suites === null ||
    ![
      verifierPolicy.policyId,
      verifierPolicy.domainId,
      verifierPolicy.audienceId,
      presentedBinding.policyId,
      presentedBinding.domainId,
      presentedBinding.suiteId,
      presentedBinding.audienceId,
    ].every(nonEmptyStr)
  ) {
    return ["INVALID", "INVALID_ENCODING"];
  }

  // 3. Validate freshness encoding (P02)
  const seen = identList(seenChallenges, false);
  const { issuedAt, expiresAt, snapshotTime, challengeId } = presentation;
  if (
    seen === null ||
    ![now, issuedAt, expiresAt, snapshotTime, maxSnapshotAge].every((x) => isExactSafeInt(x) && x >= 0) ||
    expiresAt <= issuedAt ||
    !nonEmptyStr(challengeId)
  ) {
    return ["INVALID", "INVALID_ENCODING"];
  }

  // 4. Validate optional lifecycle preconditions (P05) before executing any gate
  const lcResults = [];
  for (const trace of lifecycleTraces) {
    const [st, rs] = replayLifecycleCore(trace.machine, trace.events, allowedLifecycleMachines);
    if (st === "INVALID" && rs === "INVALID_ENCODING") {
      return ["INVALID", "INVALID_ENCODING"];
    }
    lcResults.push([st, rs]);
  }

  // 5. Validate arithmetic encoding bounds (R0) before executing any gate
  if (!Array.isArray(ratings) || !isExactSafeInt(threshold) || !isExactSafeInt(minimumCount)) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  if (threshold < 0 || threshold > 100 || minimumCount < 1 || ratings.length > MOCK_MAX_N) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  if (!ratings.every((r) => isExactSafeInt(r) && r >= 0 && r <= 100)) {
    return ["INVALID", "INVALID_ENCODING"];
  }

  // Gate 1: version (P06)
  if (msgMajor !== localMajor) return ["UNSUPPORTED", "UNSUPPORTED_VERSION"];
  if (crit.some((c) => !known.includes(c))) return ["UNSUPPORTED", "UNSUPPORTED_CRITICAL_FIELD"];

  // Gate 2: policy binding (P02)
  if (!suites.includes(presentedBinding.suiteId)) return ["UNSUPPORTED", "UNSUPPORTED_SUITE"];
  if (
    presentedBinding.domainId !== verifierPolicy.domainId ||
    presentedBinding.policyId !== verifierPolicy.policyId
  ) {
    return ["INVALID", "POLICY_MISMATCH"];
  }
  if (presentedBinding.audienceId !== verifierPolicy.audienceId) {
    return ["INVALID", "AUDIENCE_MISMATCH"];
  }

  // Gate 3: freshness & replay (P02)
  if (now < issuedAt || snapshotTime > now) return ["INVALID", "NOT_YET_VALID"];
  if (now >= expiresAt) return ["STALE", "EXPIRED_PRESENTATION"];
  if (now - snapshotTime > maxSnapshotAge) return ["STALE", "STALE_SNAPSHOT"];
  if (seen.includes(challengeId)) return ["INVALID", "REPLAYED_CHALLENGE"];

  // Gate 4: lifecycle preconditions (P05)
  for (const [st, rs] of lcResults) {
    if (st !== "CONTINUE") return [st, rs];
  }

  // Gate 5: R0 arithmetic (normalized to CONTINUE, NEVER VALID)
  const [st, rs] = evalR0Core(ratings, threshold, minimumCount);
  if (st !== "VALID") return [st, rs];
  return ["CONTINUE", null];
}

function evalRetentionCore(recordClass, policy, sentAt, readAt, now, requestedAction) {
  if (recordClass !== "conversational_message" && recordClass !== "reputation_evidence") {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  if (requestedAction !== "evaluate" && requestedAction !== "purge") {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  if (!(isExactSafeInt(sentAt) && sentAt >= 0 && isExactSafeInt(now) && now >= sentAt)) {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  if (readAt !== null && !(isExactSafeInt(readAt) && readAt >= sentAt && readAt <= now)) {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  if (!isPlainObj(policy)) {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  const mode = policy.mode;
  let ttl = null;
  if (mode === "no_expiry") {
    if (!onlyKeys(policy, ["mode"])) {
      return ["INVALID", "INVALID_ENCODING", null];
    }
  } else if (mode === "after_send" || mode === "after_read") {
    if (!onlyKeys(policy, ["mode", "ttl"]) || !Object.hasOwn(policy, "ttl")) {
      return ["INVALID", "INVALID_ENCODING", null];
    }
    ttl = policy.ttl;
    if (!(isExactSafeInt(ttl) && ttl >= 0)) {
      return ["INVALID", "INVALID_ENCODING", null];
    }
  } else {
    return ["INVALID", "INVALID_ENCODING", null];
  }

  // CR-COM-001 evidence separation
  if (recordClass === "reputation_evidence") {
    if (mode !== "no_expiry" || requestedAction === "purge") {
      return ["INVALID", "POLICY_MISMATCH", null];
    }
    return ["CONTINUE", null, "retained"];
  }

  let expired = false;
  if (mode === "after_send") {
    expired = BigInt(now) >= BigInt(sentAt) + BigInt(ttl);
  } else if (mode === "after_read") {
    expired = readAt !== null && BigInt(now) >= BigInt(readAt) + BigInt(ttl);
  }
  const state = expired ? "expired_purge_eligible" : "retained";
  if (requestedAction === "evaluate") {
    return ["CONTINUE", null, state];
  }
  if (state === "expired_purge_eligible") {
    return ["CONTINUE", null, "purged"];
  }
  return ["INVALID", "INVALID_TRANSITION", null];
}

export function evaluatePipeline(handle, policy, input, seenChallenges = []) {
  const client = requireClient(handle);
  const pol = requirePolicy(policy);
  if (!isPlainObj(input) || !Array.isArray(seenChallenges)) {
    return makeVerificationResult("INVALID", "INVALID_ENCODING", pol.policyId, [], true);
  }
  if (seenChallenges.length > client.limits.maxListLength) {
    throw sdkError("INVALID_INPUT", "seenChallenges exceeds configured maxListLength");
  }
  const { version, presentedBinding, presentation, now, lifecycleTraces, ratings } = input;
  if (!isPlainObj(version) || !isPlainObj(presentedBinding) || !isPlainObj(presentation)) {
    return makeVerificationResult("INVALID", "INVALID_ENCODING", pol.policyId, [], true);
  }
  if (Array.isArray(version.criticalFields) && version.criticalFields.length > client.limits.maxListLength) {
    throw sdkError("INVALID_INPUT", "version.criticalFields exceeds configured maxListLength");
  }
  let traces = [];
  if (lifecycleTraces !== undefined) {
    if (!Array.isArray(lifecycleTraces)) {
      return makeVerificationResult("INVALID", "INVALID_ENCODING", pol.policyId, [], true);
    }
    if (lifecycleTraces.length > client.limits.maxListLength) {
      throw sdkError("INVALID_INPUT", "lifecycleTraces exceeds configured maxListLength");
    }
    for (const trace of lifecycleTraces) {
      if (!isPlainObj(trace)) {
        return makeVerificationResult("INVALID", "INVALID_ENCODING", pol.policyId, [], true);
      }
      if (Array.isArray(trace.events) && trace.events.length > client.limits.maxListLength) {
        throw sdkError("INVALID_INPUT", "lifecycle trace events exceed configured maxListLength");
      }
      if (typeof trace.machine === "string" && UNDECIDED_MACHINES.has(trace.machine)) {
        throw sdkError(
          "CAPABILITY_UNAVAILABLE",
          `lifecycle machine '${trace.machine}' is undecided pending owner decision B15`,
          B15_BLOCKERS
        );
      }
    }
    traces = lifecycleTraces;
  }
  if (Array.isArray(ratings) && ratings.length > client.limits.maxListLength) {
    throw sdkError("INVALID_INPUT", "ratings exceeds configured maxListLength");
  }

  const [status, reason] = evalPipelineGates({
    localMajor: client.supportedMajor,
    knownCritical: client.knownCriticalFields,
    msgMajor: version.major,
    msgMinor: version.minor,
    criticalFields: version.criticalFields,
    verifierPolicy: {
      policyId: pol.policyId,
      domainId: pol.domainId,
      audienceId: pol.audienceId,
      allowedSuites: pol.allowedSuites,
    },
    presentedBinding,
    now,
    maxSnapshotAge: pol.maxSnapshotAge,
    seenChallenges,
    presentation,
    lifecycleTraces: traces,
    allowedLifecycleMachines: P05_MACHINES,
    ratings,
    threshold: pol.threshold,
    minimumCount: pol.minimumCount,
  });

  const checksPassed =
    status === "CONTINUE"
      ? [
          "version_gate",
          "policy_binding",
          "freshness",
          ...(traces.length > 0 ? ["lifecycle"] : []),
          "mock_r0_arithmetic",
        ]
      : [];
  return makeVerificationResult(status, reason, pol.policyId, checksPassed, true);
}

export function evaluateRetention(handle, input) {
  requireClient(handle);
  if (!isPlainObj(input) || Object.keys(input).some(hasLoneSurrogate)) {
    return Object.freeze({
      status: "INVALID",
      reason: "INVALID_ENCODING",
      state: null,
      mock: true,
    });
  }
  const readAt = input.readAt === undefined ? null : input.readAt;
  const [status, reason, state] = evalRetentionCore(
    input.recordClass,
    input.policy,
    input.sentAt,
    readAt,
    input.now,
    input.requestedAction
  );
  return Object.freeze({ status, reason, state, mock: true });
}

function checkListLimit(val, maxList) {
  if (Array.isArray(val) && val.length > maxList) {
    throw sdkError("INVALID_INPUT", "fixture list length exceeds configured maxListLength");
  }
}

function evalP10Fixture(input, maxList) {
  if (!onlyKeys(input, ["version", "policy", "freshness", "lifecycle", "arithmetic"])) {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  const { version, policy, freshness, arithmetic } = input;
  if (
    !onlyKeys(version, ["local", "message"]) ||
    !onlyKeys(policy, ["verifier", "presentation"]) ||
    !onlyKeys(freshness, ["now", "verifier", "presentation"]) ||
    !onlyKeys(arithmetic, ["ratings", "threshold", "minimum_count"])
  ) {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  const { local, message } = version;
  if (!onlyKeys(local, ["major", "known_critical"]) || !onlyKeys(message, ["major", "minor", "critical"])) {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  checkListLimit(local.known_critical, maxList);
  checkListLimit(message.critical, maxList);
  const { verifier: pv, presentation: pp } = policy;
  if (
    !onlyKeys(pv, ["policy_id", "domain_id", "allowed_suites", "audience_id"]) ||
    !onlyKeys(pp, ["policy_id", "domain_id", "suite_id", "audience_id"])
  ) {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  checkListLimit(pv.allowed_suites, maxList);
  const { now, verifier: fv, presentation: fp } = freshness;
  if (
    !onlyKeys(fv, ["max_snapshot_age", "seen_challenges"]) ||
    !onlyKeys(fp, ["issued_at", "expires_at", "snapshot_time", "challenge_id"])
  ) {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  checkListLimit(fv.seen_challenges, maxList);
  const lifecycleTraces = [];
  if (Object.hasOwn(input, "lifecycle")) {
    if (!Array.isArray(input.lifecycle)) {
      return ["INVALID", "INVALID_ENCODING", null];
    }
    checkListLimit(input.lifecycle, maxList);
    for (const entry of input.lifecycle) {
      if (!onlyKeys(entry, ["machine", "events"])) {
        return ["INVALID", "INVALID_ENCODING", null];
      }
      checkListLimit(entry.events, maxList);
      lifecycleTraces.push({ machine: entry.machine, events: entry.events });
    }
  }
  checkListLimit(arithmetic.ratings, maxList);
  const [status, reason] = evalPipelineGates({
    localMajor: local.major,
    knownCritical: local.known_critical,
    msgMajor: message.major,
    msgMinor: message.minor,
    criticalFields: message.critical,
    verifierPolicy: {
      policyId: pv.policy_id,
      domainId: pv.domain_id,
      audienceId: pv.audience_id,
      allowedSuites: pv.allowed_suites,
    },
    presentedBinding: {
      policyId: pp.policy_id,
      domainId: pp.domain_id,
      suiteId: pp.suite_id,
      audienceId: pp.audience_id,
    },
    now,
    maxSnapshotAge: fv.max_snapshot_age,
    seenChallenges: fv.seen_challenges,
    presentation: {
      issuedAt: fp.issued_at,
      expiresAt: fp.expires_at,
      snapshotTime: fp.snapshot_time,
      challengeId: fp.challenge_id,
    },
    lifecycleTraces,
    allowedLifecycleMachines: P05_MACHINES,
    ratings: arithmetic.ratings,
    threshold: arithmetic.threshold,
    minimumCount: arithmetic.minimum_count,
  });
  return [status, reason, null];
}

function evalRetentionFixture(input) {
  if (!onlyKeys(input, ["record_class", "policy", "sent_at", "read_at", "now", "requested_action"])) {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  const readAt = Object.hasOwn(input, "read_at") ? input.read_at : null;
  return evalRetentionCore(
    input.record_class,
    input.policy,
    input.sent_at,
    readAt,
    input.now,
    input.requested_action
  );
}

function evalFixtureInput(profile, input, maxList) {
  if (!isPlainObj(input)) return ["INVALID", "INVALID_ENCODING", null];
  if (profile === "R0-arithmetic") {
    checkListLimit(input.ratings, maxList);
    const [s, r] = evalR0Core(input.ratings, input.threshold, input.minimum_count);
    return [s, r, null];
  }
  if (profile === "P06-version-gate") {
    const { local, message } = input;
    if (!isPlainObj(local) || !isPlainObj(message)) return ["INVALID", "INVALID_ENCODING", null];
    checkListLimit(local.known_critical, maxList);
    checkListLimit(message.critical, maxList);
    if (!isExactSafeInt(local.major) || local.major < 0) return ["INVALID", "INVALID_ENCODING", null];
    if (!isExactSafeInt(message.major) || message.major < 0 || !isExactSafeInt(message.minor) || message.minor < 0) {
      return ["INVALID", "INVALID_ENCODING", null];
    }
    const known = identList(local.known_critical, true);
    const crit = identList(message.critical, false);
    if (known === null || crit === null) return ["INVALID", "INVALID_ENCODING", null];
    if (message.major !== local.major) return ["UNSUPPORTED", "UNSUPPORTED_VERSION", null];
    if (crit.some((c) => !known.includes(c))) return ["UNSUPPORTED", "UNSUPPORTED_CRITICAL_FIELD", null];
    return ["CONTINUE", null, null];
  }
  if (profile === "P02-policy-binding") {
    const { verifier: v, presentation: p } = input;
    if (!isPlainObj(v) || !isPlainObj(p)) return ["INVALID", "INVALID_ENCODING", null];
    checkListLimit(v.allowed_suites, maxList);
    const suites = identList(v.allowed_suites, false);
    if (suites === null) return ["INVALID", "INVALID_ENCODING", null];
    if (![v.policy_id, v.domain_id, v.audience_id, p.policy_id, p.domain_id, p.suite_id, p.audience_id].every(nonEmptyStr)) {
      return ["INVALID", "INVALID_ENCODING", null];
    }
    if (!suites.includes(p.suite_id)) return ["UNSUPPORTED", "UNSUPPORTED_SUITE", null];
    if (p.domain_id !== v.domain_id || p.policy_id !== v.policy_id) return ["INVALID", "POLICY_MISMATCH", null];
    if (p.audience_id !== v.audience_id) return ["INVALID", "AUDIENCE_MISMATCH", null];
    return ["CONTINUE", null, null];
  }
  if (profile === "P02-freshness") {
    const { now, verifier: v, presentation: p } = input;
    if (!isPlainObj(v) || !isPlainObj(p)) return ["INVALID", "INVALID_ENCODING", null];
    checkListLimit(v.seen_challenges, maxList);
    const seen = identList(v.seen_challenges, false);
    if (seen === null) return ["INVALID", "INVALID_ENCODING", null];
    const { issued_at: iat, expires_at: exp, snapshot_time: snap, challenge_id: cid } = p;
    const maxAge = v.max_snapshot_age;
    if (![now, iat, exp, snap, maxAge].every((x) => isExactSafeInt(x) && x >= 0) || exp <= iat || !nonEmptyStr(cid)) {
      return ["INVALID", "INVALID_ENCODING", null];
    }
    if (now < iat || snap > now) return ["INVALID", "NOT_YET_VALID", null];
    if (now >= exp) return ["STALE", "EXPIRED_PRESENTATION", null];
    if (now - snap > maxAge) return ["STALE", "STALE_SNAPSHOT", null];
    if (seen.includes(cid)) return ["INVALID", "REPLAYED_CHALLENGE", null];
    return ["CONTINUE", null, null];
  }
  if (profile === "P05-lifecycle") {
    checkListLimit(input.events, maxList);
    return replayLifecycleCore(input.machine, input.events, P05_MACHINES);
  }
  if (profile === "P10-pipeline") {
    return evalP10Fixture(input, maxList);
  }
  if (profile === "CR-COM-retention") {
    return evalRetentionFixture(input);
  }
  return ["INVALID", "INVALID_ENCODING", null];
}

export function conformanceRun(handle, profile, fixtureJson) {
  const client = requireClient(handle);
  if (profile !== undefined && profile !== null && profile !== "") {
    if (typeof profile !== "string") {
      throw sdkError("INVALID_INPUT", "profile must be a string");
    }
    if (hasLoneSurrogate(profile)) {
      throw sdkError("INVALID_ENCODING", "profile must not contain lone UTF-16 surrogates");
    }
  }
  const doc = parseStrictInternal(fixtureJson, client.limits.maxInputBytes);
  if (!isPlainObj(doc)) {
    throw sdkError("INVALID_ENCODING", "fixture top-level value must be a JSON object");
  }
  const docProfile = typeof doc.profile === "string" ? doc.profile : null;
  let effectiveProfile;
  if (!profile) {
    if (!docProfile) throw sdkError("INVALID_INPUT", "missing profile");
    effectiveProfile = docProfile;
  } else {
    if (docProfile !== null && docProfile !== profile) {
      throw sdkError("INVALID_INPUT", "fixture profile does not match requested profile");
    }
    effectiveProfile = profile;
  }
  if (!KNOWN_PROFILE_SET.has(effectiveProfile)) {
    throw sdkError("CAPABILITY_UNAVAILABLE", "requested conformance profile is not supported");
  }
  if (Object.hasOwn(doc, "kind")) {
    const wantKind = EXPECTED_KIND_BY_PROFILE[effectiveProfile];
    if (typeof doc.kind !== "string" || doc.kind !== wantKind) {
      throw sdkError("INVALID_INPUT", "fixture document kind does not match profile");
    }
  }
  if (typeof doc.fixture_id !== "string" || doc.fixture_id.length === 0) {
    throw sdkError("INVALID_INPUT", "fixture document must carry a non-empty string fixture_id");
  }
  const fixtureId = doc.fixture_id;
  const [status, reason, finalState] = evalFixtureInput(effectiveProfile, doc.input, client.limits.maxListLength);
  return Object.freeze({ fixtureId, status, reason, finalState });
}
