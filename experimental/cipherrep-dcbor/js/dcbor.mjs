// Experimental, unqualified codec for the profile in ../PROFILE.md. Not a wire format (gate D4 is open).
// Uses only language and web-standard globals, so it has no imports.

// Integers are BigInt only; a Number is UNSUPPORTED_TYPE, so nothing above 2^53 can be rounded.
const UINT_END = 1n << 64n;
const NINT_MIN = -UINT_END;
// Smallest argument allowed for AI 24, 25, 26 and 27.
const SHORTEST = [24n, 1n << 8n, 1n << 16n, 1n << 32n];
const LIMIT_CEILINGS = {
  maxInputLen: 2147483647,
  maxDepth: 128,
  maxItems: 2147483647,
  maxStringLen: 2147483647,
};

const knownLimits = new WeakSet();
// ignoreBOM keeps a leading U+FEFF in the result; the default would drop it.
const utf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const utf8Encoder = new TextEncoder();

export class DcborError extends Error {
  constructor(code, offset = null) {
    super(offset === null ? code : `${code} at ${offset}`);
    this.name = 'DcborError';
    this.code = code;
    this.offset = offset;
  }
}

// A map is an ordered array of [key, value] pairs, so keys such as "__proto__" are ordinary data.
export class DMap {
  constructor(entries) {
    this.entries = entries;
  }
}

export function makeLimits(limits) {
  const checked = {};
  for (const [name, ceiling] of Object.entries(LIMIT_CEILINGS)) {
    const value = limits[name];
    if (!Number.isSafeInteger(value) || value < 0 || value > ceiling) {
      throw new RangeError(`${name} must be an integer from 0 to ${ceiling}`);
    }
    checked[name] = value;
  }
  knownLimits.add(checked);
  return Object.freeze(checked);
}

function requireLimits(limits) {
  if (!knownLimits.has(limits)) throw new TypeError('limits must come from makeLimits');
}

function compareBytes(a, b) {
  const shared = Math.min(a.length, b.length);
  for (let i = 0; i < shared; i += 1) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

// Returns the value and, for a top-level map, the offset of each of its keys.
function decodeWithKeyOffsets(input, limits) {
  requireLimits(limits);
  if (!(input instanceof Uint8Array)) throw new TypeError('input must be a Uint8Array');
  if (input.length > limits.maxInputLen) throw new DcborError('INPUT_TOO_LONG', 0);
  const keyOffsets = [];
  let pos = 0;

  // depth is the number of containers around the item.
  function item(depth, isKey) {
    const at = pos;
    if (at >= input.length) throw new DcborError('TRUNCATED', at);
    const mt = input[at] >> 5;
    const ai = input[at] & 31;
    const fail = (code) => {
      throw new DcborError(code, at);
    };
    if ((ai >= 28 && ai <= 30) || (ai === 31 && (mt === 0 || mt === 1 || mt === 6))) fail('RESERVED_INFO');
    if (ai === 31) fail(mt === 7 ? 'UNEXPECTED_BREAK' : 'INDEFINITE_LENGTH');
    if (mt === 6) fail('TAG_FORBIDDEN');
    if (mt === 7) {
      if (ai >= 25) fail('FLOAT_FORBIDDEN');
      if (ai < 20 || ai > 22) fail('SIMPLE_FORBIDDEN');
    }
    if (isKey && mt !== 0 && mt !== 1 && mt !== 3) fail('KEY_TYPE_FORBIDDEN');
    pos += 1;
    if (mt === 7) return ai === 22 ? null : ai === 21;

    let n = BigInt(ai);
    if (ai >= 24) {
      const width = 1 << (ai - 24);
      if (input.length - pos < width) fail('TRUNCATED');
      n = 0n;
      for (let i = 0; i < width; i += 1) n = (n << 8n) | BigInt(input[pos + i]);
      pos += width;
      if (n < SHORTEST[ai - 24]) fail('NON_SHORTEST');
    }
    if (mt === 0) return n;
    if (mt === 1) return -1n - n;

    // n is compared as a BigInt first; once within a limit it is exact as a Number.
    if (mt === 2 || mt === 3) {
      if (n > BigInt(limits.maxStringLen)) fail('STRING_TOO_LONG');
      const length = Number(n);
      if (length > input.length - pos) fail('TRUNCATED');
      const content = input.subarray(pos, pos + length);
      pos += length;
      // Copy: the caller may reuse or change the input buffer.
      if (mt === 2) return new Uint8Array(content);
      try {
        return utf8Decoder.decode(content);
      } catch {
        return fail('INVALID_UTF8');
      }
    }

    if (depth + 1 > limits.maxDepth) fail('DEPTH_EXCEEDED');
    if (n > BigInt(limits.maxItems)) fail('CONTAINER_TOO_LONG');
    const count = Number(n);
    if ((mt === 4 ? count : 2 * count) > input.length - pos) fail('TRUNCATED');
    if (mt === 4) {
      const array = [];
      for (let i = 0; i < count; i += 1) array.push(item(depth + 1, false));
      return array;
    }
    const entries = [];
    let previous = null;
    for (let i = 0; i < count; i += 1) {
      const start = pos;
      const key = item(depth + 1, true);
      const encoded = input.subarray(start, pos);
      if (previous !== null) {
        const order = compareBytes(encoded, previous);
        if (order === 0) throw new DcborError('DUPLICATE_KEY', start);
        if (order < 0) throw new DcborError('UNSORTED_KEYS', start);
      }
      previous = encoded;
      if (depth === 0) keyOffsets.push(start);
      entries.push([key, item(depth + 1, false)]);
    }
    return new DMap(entries);
  }

  const value = item(0, false);
  if (pos < input.length) throw new DcborError('TRAILING_BYTES', pos);
  return { value, keyOffsets };
}

export function decode(bytes, limits) {
  return decodeWithKeyOffsets(bytes, limits).value;
}

export function decodeClosedMap(bytes, limits, allowedKeys) {
  const allowed = new Set(allowedKeys);
  for (const key of allowed) {
    if (typeof key === 'bigint') {
      if (key < NINT_MIN || key >= UINT_END) {
        throw new RangeError('allowed integer key out of range');
      }
    } else if (typeof key === 'string') {
      if (!key.isWellFormed()) {
        throw new RangeError('allowed text key must be well-formed UTF-16');
      }
    } else {
      throw new TypeError('allowed keys must be BigInt or string');
    }
  }
  const { value, keyOffsets } = decodeWithKeyOffsets(bytes, limits);
  if (!(value instanceof DMap)) throw new DcborError('NOT_A_MAP', 0);
  value.entries.forEach(([key], i) => {
    if (!allowed.has(key)) throw new DcborError('UNKNOWN_KEY', keyOffsets[i]);
  });
  return value;
}

function head(mt, n) {
  if (n < 24n) return Uint8Array.of((mt << 5) | Number(n));
  let ai = 24;
  while (ai < 27 && n >= SHORTEST[ai - 23]) ai += 1;
  const width = 1 << (ai - 24);
  const bytes = new Uint8Array(1 + width);
  bytes[0] = (mt << 5) | ai;
  for (let i = width, rest = n; i > 0; i -= 1, rest >>= 8n) bytes[i] = Number(rest & 0xffn);
  return bytes;
}

function join(chunks, length) {
  const bytes = new Uint8Array(length);
  let at = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, at);
    at += chunk.length;
  }
  return bytes;
}

const totalLength = (chunks) => chunks.reduce((sum, chunk) => sum + chunk.length, 0);

export function encode(value, limits) {
  requireLimits(limits);

  function string(mt, content, out) {
    if (content.length > limits.maxStringLen) throw new DcborError('STRING_TOO_LONG');
    out.push(head(mt, BigInt(content.length)), content);
  }

  function enter(depth, count) {
    if (depth + 1 > limits.maxDepth) throw new DcborError('DEPTH_EXCEEDED');
    if (count > limits.maxItems) throw new DcborError('CONTAINER_TOO_LONG');
  }

  function item(v, depth, isKey, out) {
    if (isKey && (typeof v === 'boolean' || v === null || v instanceof Uint8Array
        || Array.isArray(v) || (v instanceof DMap && Array.isArray(v.entries)))) {
      throw new DcborError('KEY_TYPE_FORBIDDEN');
    }
    if (typeof v === 'bigint') {
      if (v < NINT_MIN || v >= UINT_END) throw new DcborError('INT_OUT_OF_RANGE');
      out.push(v < 0n ? head(1, -1n - v) : head(0, v));
    } else if (typeof v === 'string') {
      // TextEncoder would silently replace a lone surrogate with U+FFFD.
      if (!v.isWellFormed()) throw new DcborError('INVALID_UTF8');
      string(3, utf8Encoder.encode(v), out);
    } else if (typeof v === 'boolean' || v === null) {
      out.push(Uint8Array.of(v === null ? 0xf6 : v ? 0xf5 : 0xf4));
    } else if (v instanceof Uint8Array) {
      string(2, v, out);
    } else if (Array.isArray(v)) {
      enter(depth, v.length);
      out.push(head(4, BigInt(v.length)));
      for (let i = 0; i < v.length; i += 1) item(v[i], depth + 1, false, out);
    } else if (v instanceof DMap && Array.isArray(v.entries)) {
      map(v.entries, depth, out);
    } else {
      throw new DcborError('UNSUPPORTED_TYPE');
    }
  }

  function map(entries, depth, out) {
    enter(depth, entries.length);
    const encoded = [];
    for (let i = 0; i < entries.length; i += 1) {
      const pair = entries[i];
      if (!Array.isArray(pair) || pair.length !== 2) throw new DcborError('UNSUPPORTED_TYPE');
      const keyChunks = [];
      item(pair[0], depth + 1, true, keyChunks);
      const chunks = [];
      item(pair[1], depth + 1, false, chunks);
      encoded.push({ key: join(keyChunks, totalLength(keyChunks)), chunks });
    }
    encoded.sort((a, b) => compareBytes(a.key, b.key));
    if (encoded.some((entry, i) => i > 0 && compareBytes(entry.key, encoded[i - 1].key) === 0)) {
      throw new DcborError('DUPLICATE_KEY');
    }
    out.push(head(5, BigInt(entries.length)));
    for (const { key, chunks } of encoded) {
      out.push(key);
      for (const chunk of chunks) out.push(chunk);
    }
  }

  const out = [];
  item(value, 0, false, out);
  const length = totalLength(out);
  if (length > limits.maxInputLen) throw new DcborError('OUTPUT_TOO_LONG');
  return join(out, length);
}
