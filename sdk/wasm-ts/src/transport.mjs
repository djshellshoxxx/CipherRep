/** Strict UTF-8/I-JSON transport utilities retained from the original JS target.
 * These helpers do not implement reputation, verifier, or lifecycle semantics.
 */
export const MAX_SAFE_INT = 9007199254740991; // 2^53 - 1
export const MIN_SAFE_INT = -MAX_SAFE_INT;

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

const MAX_JSON_DEPTH = 127; // Match the Rust strict parser (count containers).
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

export function sdkError(code, message, blockedBy = []) {
  return new CipherRepError(code, CATEGORY_BY_CODE.get(code) ?? "INVALID_INPUT", message, blockedBy);
}

function isSafeInt(x) {
  return typeof x === "number" && Number.isInteger(x) && x >= MIN_SAFE_INT && x <= MAX_SAFE_INT;
}

function inspectUtf8String(str, maxBytes = null) {
  // Every UTF-16 code unit encodes to at least one UTF-8 byte (surrogate pairs: 2 units -> 4 bytes).
  if (maxBytes !== null && str.length > maxBytes) {
    return { overLimit: true, loneSurrogate: false, byteLength: str.length };
  }
  let bytes = 0;
  let loneSurrogate = false;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code <= 0x7f) {
      bytes += 1;
    } else if (code <= 0x7ff) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < str.length) {
        const next = str.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          bytes += 4;
          i++;
        } else {
          loneSurrogate = true;
          bytes += 3;
        }
      } else {
        loneSurrogate = true;
        bytes += 3;
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      loneSurrogate = true;
      bytes += 3;
    } else {
      bytes += 3;
    }
    if (maxBytes !== null && bytes > maxBytes) {
      return { overLimit: true, loneSurrogate, byteLength: bytes };
    }
  }
  return { overLimit: false, loneSurrogate, byteLength: bytes };
}

function hasLoneSurrogate(str) {
  return inspectUtf8String(str).loneSurrogate;
}

export function decodeUtf8Strict(input, maxBytes = null, { allowBom = false } = {}) {
  if (typeof input === "string") {
    const { overLimit, loneSurrogate, byteLength } = inspectUtf8String(input, maxBytes);
    if (overLimit) {
      throw sdkError("INVALID_INPUT", "input exceeds configured maxInputBytes");
    }
    if (loneSurrogate) {
      throw sdkError("INVALID_ENCODING", "lone UTF-16 surrogate is not permitted in I-JSON");
    }
    if (!allowBom && input.startsWith("\uFEFF")) {
      throw sdkError("INVALID_ENCODING", "UTF-8 BOM is not permitted in strict I-JSON");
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
    if (!allowBom && text.startsWith("\uFEFF")) {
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

