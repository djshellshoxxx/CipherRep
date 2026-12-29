/**
 * Explicitly loaded Rust/WASM binding over cipherrep-sdk (PROVISIONAL / MOCK).
 * JavaScript owns transport and handle lifetime checks; Rust owns all decisions.
 * D3/D4 proof operations remain unavailable. There is no JavaScript fallback.
 */
import { CipherRepError, sdkError, decodeUtf8Strict } from './transport.mjs';
export { CipherRepError, ERROR_MODEL, MAX_SAFE_INT, MIN_SAFE_INT, parseStrictIJson } from './transport.mjs';

export const KNOWN_PROFILES = Object.freeze([
  'R0-arithmetic', 'P06-version-gate', 'P02-policy-binding', 'P02-freshness',
  'P05-lifecycle', 'P10-pipeline', 'CR-COM-retention', 'P11-diversity-confidence',
  'P13-claim-scope',
]);

let runtime;
let loading;

/** Load the locally built module explicitly; no client is implicitly created. */
export async function loadWasm({ moduleOrPath } = {}) {
  if (runtime) return;
  if (loading) return loading;
  loading = (async () => {
    try {
      const binding = await import('../pkg/cipherrep_wasm.js');
      await binding.default(moduleOrPath === undefined ? undefined : { module_or_path: moduleOrPath });
      runtime = binding;
    } catch (cause) {
      const error = sdkError('CAPABILITY_UNAVAILABLE', 'Rust/WASM artifact is unavailable or could not be initialized');
      Object.defineProperty(error, 'cause', { value: cause, writable: true, configurable: true });
      throw error;
    }
  })();
  try { await loading; } finally { loading = undefined; }
}

/** Runtime evidence label; it changes only after successful instantiation. */
export function wasmBackend() { return runtime ? 'rust-wasm' : 'unavailable'; }

function requireRuntime() {
  if (!runtime) throw sdkError('CAPABILITY_UNAVAILABLE', 'Call and await loadWasm before initializing a client');
  return runtime;
}

function translate(action) {
  try { return action(); } catch (error) {
    if (error instanceof CipherRepError) throw error;
    if (typeof error === 'string') {
      try {
        const info = JSON.parse(error);
        if (typeof info.code === 'string' && typeof info.category === 'string') {
          throw new CipherRepError(info.code, info.category, info.message, info.blockedBy);
        }
      } catch (decoded) {
        if (decoded instanceof CipherRepError) throw decoded;
      }
    }
    throw sdkError('INVALID_INPUT', 'Rust/WASM binding rejected the request');
  }
}

// The members Rust may find missing, by operation and by the member that holds them ('' is the
// request itself).
const OPTIONAL = {
  init: new Map([['', 'knownCriticalFields']]),
  evaluatePipeline: new Map([['input', 'lifecycleTraces']]),
  evaluateRetention: new Map([['', 'readAt'], ['policy', 'ttl']]),
};

// Rust reads a missing or null optional member as "not given" and skips its check. JSON drops a
// function and a member that is not own, and writes NaN and an invalid date as null. So these
// members are copied in, and a value that JSON would lose is sent as false, which Rust refuses.
function withOptional(object, name) {
  if (object === null || typeof object !== 'object' || Array.isArray(object)) return object;
  const value = object[name];
  if (value === undefined) return object;
  const sent = JSON.stringify({ [name]: value });
  const lost = value !== null && (sent === '{}' || sent === `{"${name}":null}`);
  return { ...object, [name]: lost ? false : value };
}

function encode(request, operation) {
  const places = OPTIONAL[operation];
  let top;
  // JSON.stringify calls this with the request first, and after any toJSON method.
  function carry(key, value) {
    const first = top === undefined;
    const name = first || this === top ? places.get(key) : undefined;
    const sent = name === undefined ? value : withOptional(value, name);
    if (first) top = sent;
    return sent;
  }
  try { return JSON.stringify(request, places && carry) ?? 'null'; }
  catch { throw sdkError('INVALID_INPUT', 'request cannot be represented by the binding transport'); }
}

function result(action) {
  const value = JSON.parse(translate(action));
  if (Array.isArray(value.checksPassed)) Object.freeze(value.checksPassed);
  return Object.freeze(value);
}

const TOKEN = Symbol('Rust-owned handle');
const CLIENTS = new WeakMap();
const POLICIES = new WeakMap();

function handleState(map, value) {
  const state = map.get(value);
  if (!state) throw sdkError('INVALID_INPUT', 'handle is invalid, foreign, or already freed');
  return state;
}

function release(map, value) {
  const state = map.get(value);
  if (state) {
    map.delete(value);
    translate(() => state.free());
  }
}

function metadata(target, details) {
  for (const [key, value] of Object.entries(details)) {
    if (value !== null && typeof value === 'object') Object.freeze(value);
    Object.defineProperty(target, key, { value, enumerable: true });
  }
}

export class ClientHandle {
  constructor(token, native) {
    if (token !== TOKEN) throw sdkError('INVALID_INPUT', 'client handles are created by init');
    CLIENTS.set(this, native);
    metadata(this, JSON.parse(native.details()));
  }
  free() { release(CLIENTS, this); }
}

export class PolicyHandle {
  constructor(token, native) {
    if (token !== TOKEN) throw sdkError('INVALID_INPUT', 'policy handles are created by loadPolicy');
    POLICIES.set(this, native);
    metadata(this, JSON.parse(native.details()));
  }
  free() { release(POLICIES, this); }
}

export function init(config) {
  const binding = requireRuntime();
  return new ClientHandle(TOKEN, translate(() => new binding.WasmClient(encode(config, 'init'))));
}

export function handleRelease(handle) {
  if (CLIENTS.has(handle)) { release(CLIENTS, handle); return; }
  if (POLICIES.has(handle)) { release(POLICIES, handle); return; }
  if (handle instanceof ClientHandle || handle instanceof PolicyHandle) return;
  throw sdkError('INVALID_INPUT', 'handle must be a ClientHandle or PolicyHandle');
}

function call(handle, operation, input) {
  const client = handleState(CLIENTS, handle);
  return result(() => client.call(operation, encode(input, operation)));
}

function policyCall(handle, policy, operation, input) {
  const client = handleState(CLIENTS, handle);
  const loadedPolicy = handleState(POLICIES, policy);
  return result(() => client.policy_call(loadedPolicy, operation, encode(input, operation)));
}

function bytes(input, maxBytes) {
  // Raw JSON is never parsed or normalized here: preserve duplicate keys, -0,
  // float tokens, unsafe integers, and invalid UTF-8 for the Rust strict parser.
  if (typeof input === 'string') {
    const { text } = decodeUtf8Strict(input, maxBytes);
    return new TextEncoder().encode(text);
  }
  if (input instanceof Uint8Array) return input;
  throw sdkError('INVALID_INPUT', 'JSON input must be a string or Uint8Array');
}

export function negotiateVersion(handle, major, minor, criticalFields = []) {
  return call(handle, 'negotiateVersion', { major, minor, criticalFields });
}

const CLAIM_MEMBERS = Object.freeze(['major', 'minor', 'criticalFields']);

export function negotiateVersionClaim(handle, claim) {
  if (!claim || typeof claim !== 'object' || Array.isArray(claim)) {
    throw sdkError('INVALID_INPUT', 'claim must be an object');
  }
  // Rust never sees the claim object, so a misspelled member is rejected here.
  // A member set to undefined is absent, as in the JSON transport of other inputs.
  if (Object.keys(claim).some((key) => !CLAIM_MEMBERS.includes(key) && claim[key] !== undefined)) {
    throw sdkError('INVALID_ENCODING', 'version claim has an unknown member');
  }
  const decision = negotiateVersion(handle, claim.major, claim.minor, claim.criticalFields);
  return Object.freeze({ accepted: decision.status === 'CONTINUE', reasonCode: decision.reason });
}

export function loadPolicy(handle, policyJson) {
  const client = handleState(CLIENTS, handle);
  const policy = translate(() => client.load_policy(bytes(policyJson, handle.limits.maxInputBytes)));
  return new PolicyHandle(TOKEN, policy);
}

export function evaluatePolicy(handle, policy, ratings) {
  return policyCall(handle, policy, 'evaluatePolicy', ratings);
}

export function checkPolicyBinding(handle, policy, presented) {
  return policyCall(handle, policy, 'checkPolicyBinding', presented);
}

export function checkFreshness(handle, policy, presentation, now, seenChallenges = []) {
  return policyCall(handle, policy, 'checkFreshness', { presentation, now, seenChallenges });
}

export function lifecycleApplyEvent(handle, event) {
  return call(handle, 'lifecycleApplyEvent', event);
}

/** Replay events from the machine's initial state; Rust owns states and verdicts. */
export function lifecycleReplay(handle, machine, events) {
  return call(handle, 'lifecycleReplay', { machine, events });
}

export function evaluatePipeline(handle, policy, input, seenChallenges = []) {
  return policyCall(handle, policy, 'evaluatePipeline', { input, seenChallenges });
}

export function evaluateRetention(handle, input) {
  return call(handle, 'evaluateRetention', input);
}

export function evaluateDiversity(handle, input) {
  return call(handle, 'evaluateDiversity', input);
}

export function verifyPresentation(handle, policy, _input) {
  return policyCall(handle, policy, 'verifyPresentation', null);
}

export function validateCredential(handle, _input) {
  return call(handle, 'validateCredential', null);
}

export function conformanceRun(handle, profile, fixtureJson) {
  const client = handleState(CLIENTS, handle);
  if (typeof profile !== 'string') throw sdkError('INVALID_INPUT', 'profile must be a string');
  decodeUtf8Strict(profile, handle.limits.maxInputBytes, { allowBom: true });
  return result(() => client.conformance_run(profile, bytes(fixtureJson, handle.limits.maxInputBytes)));
}
