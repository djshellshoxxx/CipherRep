// Line tool from ../PROFILE.md: one request per stdin line, one reply per request.
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { DcborError, decode, decodeClosedMap, encode, makeLimits } from './dcbor.mjs';
import { NotationError, formatValue, parseHex, parseKeys, parseValue, toHex } from './notation.mjs';

const FLAGS = new Map([
  ['--max-input-len', 'maxInputLen'],
  ['--max-depth', 'maxDepth'],
  ['--max-items', 'maxItems'],
  ['--max-string-len', 'maxStringLen'],
]);

function parseFlags(args) {
  const limits = {};
  for (let i = 0; i < args.length; i += 2) {
    const name = FLAGS.get(args[i]);
    if (name === undefined || Object.hasOwn(limits, name) || !/^(0|[1-9][0-9]*)$/.test(args[i + 1] ?? '')) {
      throw new NotationError(`bad flag: ${args[i]}`);
    }
    limits[name] = Number(args[i + 1]);
  }
  return makeLimits(limits);
}

function answer(line, limits) {
  // latin1 maps each byte to one character, so non-ASCII bytes are caught here.
  if (/[^\x00-\x7f]|\r/.test(line)) throw new NotationError('CR or non-ASCII byte');
  const [op, ...fields] = line.split('\t');
  const arity = { D: 1, E: 1, K: 2, S: 1, V: 0 };
  if (!Object.hasOwn(arity, op) || fields.length !== arity[op]) throw new NotationError('bad request');
  try {
    if (op === 'D') {
      const value = decode(parseHex(fields[0]), limits);
      return `OK\t${formatValue(value)}\t${toHex(encode(value, limits))}`;
    }
    if (op === 'E') return `OK\t${toHex(encode(parseValue(fields[0]), limits))}`;
    if (op === 'K') {
      const keys = parseKeys(fields[0]);
      decodeClosedMap(parseHex(fields[1]), limits, keys);
      return 'OK';
    }
    if (op === 'S') return `OK\t${createHash('sha256').update(parseHex(fields[0])).digest('hex')}`;
    return `OK\tnode\t${process.versions.node}`;
  } catch (error) {
    if (error instanceof DcborError) return `ERR\t${error.code}\t${error.offset ?? '-'}`;
    throw error;
  }
}

async function main() {
  const limits = parseFlags(process.argv.slice(2));
  const reply = async (line) => {
    if (!process.stdout.write(`${answer(line, limits)}\n`)) await once(process.stdout, 'drain');
  };
  let pending = [];
  for await (const chunk of process.stdin) {
    let start = 0;
    for (let end = chunk.indexOf(10); end !== -1; end = chunk.indexOf(10, start)) {
      pending.push(chunk.subarray(start, end));
      await reply(Buffer.concat(pending).toString('latin1'));
      pending = [];
      start = end + 1;
    }
    if (start < chunk.length) pending.push(chunk.subarray(start));
  }
  if (pending.length > 0) await reply(Buffer.concat(pending).toString('latin1'));
}

// Set exitCode instead of exiting, so that replies already queued are flushed.
main().catch((error) => {
  if (!(error instanceof NotationError || error instanceof RangeError)) throw error;
  process.stderr.write(`dcbor-tool: ${error.message}\n`);
  process.exitCode = 2;
});
