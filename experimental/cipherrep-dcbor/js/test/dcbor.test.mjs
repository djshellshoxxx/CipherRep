import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { DMap, DcborError, decode, decodeClosedMap, encode, makeLimits } from '../dcbor.mjs';
import { NotationError, formatValue, parseHex, parseKeys, parseValue, toHex } from '../notation.mjs';

const vectorDir = new URL('../../vectors/', import.meta.url);
const tool = fileURLToPath(new URL('../dcbor-tool.mjs', import.meta.url));
const files = readdirSync(vectorDir)
  .filter((name) => name.endsWith('.json'))
  .map((name) => [name, JSON.parse(readFileSync(new URL(name, vectorDir), 'utf8'))]);

const limitsFrom = (l) => makeLimits({
  maxInputLen: l.max_input_len,
  maxDepth: l.max_depth,
  maxItems: l.max_items,
  maxStringLen: l.max_string_len,
});
const limits = makeLimits({ maxInputLen: 65536, maxDepth: 32, maxItems: 1024, maxStringLen: 65536 });
const roomy = makeLimits({ maxInputLen: 1000, maxDepth: 128, maxItems: 100, maxStringLen: 100 });

const MEMBERS = {
  roundtrip: ['value', 'hex', 'sha256'],
  encode: ['value', 'hex'],
  'decode-error': ['hex', 'error', 'offset', 'rfc_class'],
  'encode-error': ['value', 'error'],
  'closed-map': ['allowed', 'hex'],
};

const codecError = (code, offset = null) => (e) => e instanceof DcborError && e.code === code && e.offset === offset;

function checkMembers(c) {
  assert.ok(Object.hasOwn(MEMBERS, c.op), `${c.id}: unknown op ${c.op}`);
  const required = ['id', 'source', 'op', ...MEMBERS[c.op]];
  if (c.op === 'closed-map' && ('error' in c || 'offset' in c)) required.push('error', 'offset');
  assert.deepEqual(Object.keys(c).filter((k) => k !== 'diag').sort(), required.sort(), c.id);
}

function checkCase(c, l) {
  if (c.op === 'roundtrip') {
    const bytes = encode(parseValue(c.value), l);
    assert.equal(toHex(bytes), c.hex, c.id);
    assert.equal(formatValue(decode(parseHex(c.hex), l)), c.value, c.id);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), c.sha256, c.id);
    for (let n = 0; n < bytes.length; n += 1) {
      assert.throws(() => decode(bytes.subarray(0, n), l), (e) => e.code === 'TRUNCATED', `${c.id} prefix ${n}`);
    }
  } else if (c.op === 'encode') {
    assert.equal(toHex(encode(parseValue(c.value), l)), c.hex, c.id);
  } else if (c.op === 'decode-error') {
    assert.throws(() => decode(parseHex(c.hex), l), codecError(c.error, c.offset), c.id);
  } else if (c.op === 'encode-error') {
    assert.throws(() => encode(parseValue(c.value), l), codecError(c.error), c.id);
  } else {
    const run = () => decodeClosedMap(parseHex(c.hex), l, parseKeys(c.allowed));
    if (c.error === undefined) run();
    else assert.throws(run, codecError(c.error, c.offset), c.id);
  }
}

// The request line for a case and the reply the line tool must give.
function exchange(c) {
  const failure = () => `ERR\t${c.error}\t${c.offset ?? '-'}`;
  switch (c.op) {
    case 'roundtrip': return [`D\t${c.hex}`, `OK\t${c.value}\t${c.hex}`];
    case 'encode': return [`E\t${c.value}`, `OK\t${c.hex}`];
    case 'decode-error': return [`D\t${c.hex}`, failure()];
    case 'encode-error': return [`E\t${c.value}`, failure()];
    default: return [`K\t${c.allowed}\t${c.hex}`, c.error === undefined ? 'OK' : failure()];
  }
}

const flags = (l) => ['--max-input-len', `${l.max_input_len}`, '--max-depth', `${l.max_depth}`,
  '--max-items', `${l.max_items}`, '--max-string-len', `${l.max_string_len}`];
const runTool = (input, args = flags({ max_input_len: 64, max_depth: 4, max_items: 8, max_string_len: 16 })) =>
  spawnSync(process.execPath, [tool, ...args], { input, encoding: 'utf8', maxBuffer: 1 << 26 });

for (const [name, file] of files) {
  test(`vectors ${name}`, () => {
    assert.equal(file.format, 'cipherrep.exp.dcbor.vectors.v0');
    assert.deepEqual(Object.keys(file).sort(), ['cases', 'format', 'limits', 'status']);
    assert.ok(file.cases.length > 0);
    const l = limitsFrom(file.limits);
    for (const c of file.cases) {
      checkMembers(c);
      checkCase(c, l);
    }
    const lines = file.cases.map(exchange);
    const run = runTool(lines.map(([request]) => `${request}\n`).join(''), flags(file.limits));
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(run.stdout.split('\n'), [...lines.map(([, reply]) => reply), '']);
  });
}

test('integers around 2^53 and 2^64 stay exact', () => {
  for (const n of [(1n << 53n) - 1n, 1n << 53n, (1n << 53n) + 1n, 1n << 63n, (1n << 64n) - 1n]) {
    for (const v of [n, -n - 1n]) assert.equal(decode(encode(v, limits), limits), v);
  }
  for (const v of [1n << 64n, -(1n << 64n) - 1n]) {
    assert.throws(() => encode(v, limits), codecError('INT_OUT_OF_RANGE'));
  }
});

test('values outside the data model are UNSUPPORTED_TYPE', () => {
  const outside = [1, 1.5, undefined, {}, new Map(), Symbol('s'), () => 0, new Int8Array(1)];
  for (const v of [
    ...outside,
    [1],
    new Array(1),
    new DMap([[1, null]]),
    new DMap([[1n]]),
    new DMap(null),
    new DMap('not-an-array'),
    new DMap([[new DMap('not-an-array'), null]]),
    new DMap([[new DMap(null), null]]),
  ]) {
    assert.throws(() => encode(v, limits), codecError('UNSUPPORTED_TYPE'));
  }
});

test('map keys: forbidden types, __proto__ and byte order', () => {
  for (const key of [true, null, new Uint8Array(0), [], new DMap([]), new DMap([[1n]])]) {
    assert.throws(() => encode(new DMap([[key, null]]), limits), codecError('KEY_TYPE_FORBIDDEN'));
  }
  const proto = decode(encode(new DMap([['__proto__', 1n]]), limits), limits);
  assert.deepEqual(proto.entries, [['__proto__', 1n]]);
  // UTF-16 code unit order would put U+1F600 before U+FF61; byte order does not.
  const sorted = decode(encode(new DMap([['\u{1F600}', 1n], ['\uFF61', 2n]]), limits), limits);
  assert.deepEqual(sorted.entries.map(([k]) => k), ['\uFF61', '\u{1F600}']);
});

test('decodeClosedMap validates allowedKeys types, integer range, and UTF-16 well-formedness', () => {
  const ok = decodeClosedMap(parseHex('a10102'), limits, [1n, (1n << 64n) - 1n, -(1n << 64n), 'a']);
  assert.deepEqual(ok.entries, [[1n, 2n]]);
  for (const badType of [1, true, null, new Uint8Array(0), [], new DMap([])]) {
    assert.throws(() => decodeClosedMap(parseHex('a10102'), limits, [badType]), TypeError);
  }
  for (const badValue of [1n << 64n, -(1n << 64n) - 1n, '\uD800', 'a\uDFFF']) {
    assert.throws(() => decodeClosedMap(parseHex('a10102'), limits, [badValue]), RangeError);
  }
});

test('text keeps a byte order mark and rejects lone surrogates', () => {
  const bytes = parseHex('64efbbbf61');
  assert.equal(decode(bytes, limits), '\uFEFFa');
  assert.deepEqual(encode('\uFEFFa', limits), bytes);
  for (const text of ['\uD800', 'a\uDFFF']) {
    assert.throws(() => encode(text, limits), codecError('INVALID_UTF8'));
  }
});

test('decoded byte strings do not alias the input', () => {
  const input = Buffer.from('420102', 'hex');
  const value = decode(input, limits);
  input.fill(0);
  assert.deepEqual(value, Uint8Array.of(1, 2));
});

test('limits are required, ranged and may be zero', () => {
  const all = { maxInputLen: 0, maxDepth: 0, maxItems: 0, maxStringLen: 0 };
  assert.ok(Object.isFrozen(makeLimits(all)));
  for (const [name, bad] of [['maxDepth', 129], ['maxItems', -1], ['maxInputLen', 2147483648],
    ['maxStringLen', 1.5], ['maxDepth', undefined], ['maxItems', '1']]) {
    assert.throws(() => makeLimits({ ...all, [name]: bad }), RangeError);
  }
  assert.throws(() => decode(Uint8Array.of(0), { ...all }), TypeError);
  assert.throws(() => encode(0n, undefined), TypeError);
});

test('depth 128 decodes and encodes', () => {
  const hex = `${'81'.repeat(128)}00`;
  assert.equal(toHex(encode(decode(parseHex(hex), roomy), roomy)), hex);
});

test('notation syntax is checked before conversion', () => {
  const malformed = ['', ' i0', 'i0 ', 'i-0', 'i01', 'i+1', 'bAA', 'b0', '[', '[ ] ]', '{ i0 }', 'i0 i0',
    '[ i18446744073709551616 x ]', `${'[ '.repeat(257)}${'] '.repeat(257).trim()}`];
  for (const text of malformed) assert.throws(() => parseValue(text), NotationError, text);
  parseValue(`${'[ '.repeat(256)}${'] '.repeat(256).trim()}`);
  assert.throws(() => parseValue(`i${'9'.repeat(5000)}`), codecError('INT_OUT_OF_RANGE'));
  assert.throws(() => parseValue('{ [ i18446744073709551616 ] N }'), codecError('KEY_TYPE_FORBIDDEN'));
  for (const keys of ['i1', '[ T ]', '[ i18446744073709551616 ]', '[ tff ]']) {
    assert.throws(() => parseKeys(keys), NotationError, keys);
  }
});

test('line tool: V, S, final line without LF, empty input', () => {
  const ok = runTool('V\nS\t\nD\t00');
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ok.stdout, `OK\tnode\t${process.versions.node}\n`
    + `OK\t${createHash('sha256').digest('hex')}\nOK\ti0\t00\n`);
  const empty = runTool('');
  assert.deepEqual([empty.status, empty.stdout], [0, '']);
});

test('line tool: malformed requests and flags exit 2', () => {
  for (const request of ['\n', 'V\r\n', 'X\t00\n', 'D\n', 'D\t0\n', 'D\tAA\n', 'D\t00\t00\n', 'E\tx\n',
    'K\t[ N ]\ta0\n', 'D\t\u00e9\n']) {
    const run = runTool(request);
    assert.equal(run.status, 2, JSON.stringify(request));
    assert.notEqual(run.stderr, '');
  }
  const good = flags({ max_input_len: 1, max_depth: 1, max_items: 1, max_string_len: 1 });
  for (const args of [[], good.slice(2), [...good, ...good.slice(0, 2)], ['--max-depth=1', ...good.slice(2)],
    good.with(3, '129'), good.with(1, '01')]) {
    assert.equal(runTool('', args).status, 2, args.join(' '));
  }
});

test('dcbor.mjs has no import statement', () => {
  const source = readFileSync(new URL('../dcbor.mjs', import.meta.url), 'utf8');
  assert.doesNotMatch(source, /^\s*(import|export .* from)\b|\bimport\s*\(/m);
});
