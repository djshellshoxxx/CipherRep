#!/usr/bin/env node
// P08/P06 second, independent evaluator (Node, no dependencies). NONCRYPTOGRAPHIC.
// Re-implements the R0 arithmetic and P06 version-gate mocks from the specs and compares
// to each fixture's expected result, to show cross-language agreement. Schema validation is
// done by tools/check_fixtures.py. Fails closed.
// Strict parsing (PROVISIONAL, see tests/README.md) is a hand-written parser, not JSON.parse, so
// duplicate keys and integers beyond 2^53-1 are rejected before any precision is lost.
// Run with --parse-only FILE... to apply only the parse gate (used by tools/selftest_evaluators.py).
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, dirname, resolve, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const fixtures = join(root, "tests", "fixtures");
const isInt = (x) => typeof x === "number" && Number.isInteger(x);
const SAFE_MAX = 2 ** 53 - 1;
// Invalid UTF-8 is INVALID JSON (PROVISIONAL). fatal decoding; BOM kept as a character so it is rejected by the parser.
function readUtf8(path) {
  const bytes = readFileSync(path);
  try { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); }
  catch { throw new SyntaxError("invalid UTF-8"); }
}
const WS = /[ \t\n\r]*/y;
const STR = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
const NUM = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/y;

function parseStrict(text) {
  let i = 0;
  const fail = (msg) => { throw new SyntaxError(`${msg} at offset ${i}`); };
  const skip = () => { WS.lastIndex = i; WS.exec(text); i = WS.lastIndex; };
  const take = (re) => { re.lastIndex = i; const m = re.exec(text); if (m) i = re.lastIndex; return m; };
  function value() {
    skip();
    const c = text[i];
    if (c === "{") return object();
    if (c === "[") return array();
    if (c === '"') { const m = take(STR); if (!m) fail("invalid string"); return JSON.parse(m[0]); }
    if (text.startsWith("true", i)) { i += 4; return true; }
    if (text.startsWith("false", i)) { i += 5; return false; }
    if (text.startsWith("null", i)) { i += 4; return null; }
    const m = take(NUM);
    if (!m) fail("unexpected token");
    const raw = m[0], x = Number(raw);
    if (!Number.isFinite(x)) fail(`non-finite number: ${raw}`);
    if (m[1] === undefined && m[2] === undefined) {
      if (!(x >= -SAFE_MAX && x <= SAFE_MAX)) fail(`integer outside safe integer range [-(2^53-1), 2^53-1]: ${raw}`);
    } else if (Number.isInteger(x)) {
      fail(`integers must not use fraction/exponent notation (cross-language hazard): ${raw}`);
    }
    return x;
  }
  function object() {
    i++;
    const out = {};
    skip();
    if (text[i] === "}") { i++; return out; }
    for (;;) {
      skip();
      const m = take(STR);
      if (!m) fail("expected object key");
      const k = JSON.parse(m[0]);
      if (Object.hasOwn(out, k)) fail(`duplicate key ${JSON.stringify(k)}`);
      skip();
      if (text[i] !== ":") fail("expected ':'");
      i++;
      Object.defineProperty(out, k, { value: value(), enumerable: true, writable: true, configurable: true });
      skip();
      if (text[i] === ",") { i++; continue; }
      if (text[i] === "}") { i++; return out; }
      fail("expected ',' or '}'");
    }
  }
  function array() {
    i++;
    const out = [];
    skip();
    if (text[i] === "]") { i++; return out; }
    for (;;) {
      out.push(value());
      skip();
      if (text[i] === ",") { i++; continue; }
      if (text[i] === "]") { i++; return out; }
      fail("expected ',' or ']'");
    }
  }
  const v = value();
  skip();
  if (i !== text.length) fail("trailing data");
  return v;
}

function r0({ ratings, threshold: t, minimum_count: m }) {
  if (!Array.isArray(ratings) || !isInt(t) || !isInt(m)) return ["INVALID", "INVALID_ENCODING"];
  if (!ratings.every((r) => isInt(r) && r >= 0 && r <= 100)) return ["INVALID", "INVALID_ENCODING"];
  if (t < 0 || t > 100 || m < 1 || ratings.length > 2 ** 32 - 1) return ["INVALID", "INVALID_ENCODING"];
  const n = ratings.length, s = ratings.reduce((a, b) => a + b, 0);
  return n >= m && n > 0 && s >= t * n && s <= 100 * n ? ["VALID", null] : ["INVALID", "POLICY_MISMATCH"];
}

function gate({ local, message }) {
  const obj = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
  if (!obj(local) || !obj(message)) return ["INVALID", "INVALID_ENCODING"];
  const { major, minor, critical } = message;
  if (!(isInt(major) && major >= 0 && isInt(minor) && minor >= 0)) return ["INVALID", "INVALID_ENCODING"];
  if (!Array.isArray(critical) || !critical.every((c) => typeof c === "string")) return ["INVALID", "INVALID_ENCODING"];
  if (major !== local.major) return ["UNSUPPORTED", "UNSUPPORTED_VERSION"];
  const known = Object.hasOwn(local, "known_critical") ? local.known_critical : [];
  if (!Array.isArray(known) || !known.every((k) => typeof k === "string")) return ["INVALID", "INVALID_ENCODING"];
  if (critical.some((c) => !known.includes(c))) return ["UNSUPPORTED", "UNSUPPORTED_CRITICAL_FIELD"];
  return ["CONTINUE", null];
}

const LIFECYCLE = {
  authorization: ["created", { created: ["issued"], issued: ["consumed", "expired", "revoked"] }],
  contribution: ["submitted", { submitted: ["validated"], validated: ["included", "rejected"], included: ["superseded", "revoked"] }],
};

function lifecycle({ machine, events }) {
  if (typeof machine !== "string" || !Object.hasOwn(LIFECYCLE, machine) || !Array.isArray(events) || !events.every((e) => typeof e === "string"))
    return ["INVALID", "INVALID_ENCODING", null];
  const [start, edges] = LIFECYCLE[machine];
  const states = new Set([...Object.keys(edges), ...Object.values(edges).flat()]);
  let state = start;
  for (const e of events) {
    if (!states.has(e)) return ["INVALID", "INVALID_ENCODING", null];
    if (!(edges[state] ?? []).includes(e)) {
      if (machine === "authorization" && state === "consumed" && e === "consumed") return ["INVALID", "DUPLICATE_AUTHORIZATION", null];
      return ["INVALID", "INVALID_TRANSITION", null];
    }
    state = e;
  }
  return ["CONTINUE", null, state];
}

function policy({ verifier: ver, presentation: pres }) {
  const obj = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
  if (!obj(ver) || !obj(pres)) return ["INVALID", "INVALID_ENCODING"];
  const keys = ["policy_id", "domain_id", "audience_id"];
  const ids = [...keys.map((k) => ver[k]), ...[...keys, "suite_id"].map((k) => pres[k])];
  const str = (x) => typeof x === "string" && x !== "";
  if (!ids.every(str)) return ["INVALID", "INVALID_ENCODING"];
  if (!Array.isArray(ver.allowed_suites) || !ver.allowed_suites.every(str)) return ["INVALID", "INVALID_ENCODING"];
  if (!ver.allowed_suites.includes(pres.suite_id)) return ["UNSUPPORTED", "UNSUPPORTED_SUITE"];
  if (pres.domain_id !== ver.domain_id || pres.policy_id !== ver.policy_id) return ["INVALID", "POLICY_MISMATCH"];
  if (pres.audience_id !== ver.audience_id) return ["INVALID", "AUDIENCE_MISMATCH"];
  return ["CONTINUE", null];
}

function freshness({ now, verifier: ver, presentation: pres }) {
  const obj = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
  if (!obj(ver) || !obj(pres)) return ["INVALID", "INVALID_ENCODING"];
  const { issued_at: iat, expires_at: exp, snapshot_time: snap, challenge_id: cid } = pres;
  const { max_snapshot_age: maxage, seen_challenges: seen } = ver;
  if (![now, iat, exp, snap, maxage].every((x) => isInt(x) && x >= 0) || exp < iat) return ["INVALID", "INVALID_ENCODING"];
  if (typeof cid !== "string" || cid === "" || !Array.isArray(seen) || !seen.every((c) => typeof c === "string")) return ["INVALID", "INVALID_ENCODING"];
  if (now < iat || snap > now) return ["INVALID", "NOT_YET_VALID"];
  if (now >= exp) return ["STALE", "EXPIRED_PRESENTATION"];
  if (now - snap > maxage) return ["STALE", "STALE_SNAPSHOT"];
  if (seen.includes(cid)) return ["INVALID", "REPLAYED_CHALLENGE"];
  return ["CONTINUE", null];
}

const evaluators = { "R0-arithmetic": r0, "P06-version-gate": gate, "P05-lifecycle": lifecycle, "P02-policy-binding": policy, "P02-freshness": freshness };

function* walk(dir) {
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* walk(p);
    else if (name.endsWith(".json") && !p.includes(`${join("fixtures", "schema")}`)) yield p;
  }
}

const args = process.argv.slice(2);
if (args.includes("--parse-only")) {
  const files = args.filter((a) => a !== "--parse-only");
  if (!files.length) { console.log("usage: check_fixtures.mjs --parse-only FILE..."); process.exit(2); }
  let bad = 0;
  for (const f of files) {
    try { parseStrict(readUtf8(f)); } catch (e) { console.log(`${f}: invalid JSON: ${e.message}`); bad++; }
  }
  process.exit(bad ? 1 : 0);
}

// --list [--fixtures DIR]: one TSV line per fixture on stdout:
//   <fixture_id>\t<status>\t<reason or ->\t<final_state or ->
// sorted by code-point order of the path relative to DIR (default tests/fixtures).
// Failures (parse error, unknown profile, evaluator error, computed outcome not equal to expected)
// print <id>\tERROR\t<message>\t- and make the exit code 1. id is fixture_id, or the relative path if
// the fixture has no usable fixture_id. Summary goes to stderr only.
function cmpCodePoint(a, b) {
  const x = Array.from(a), y = Array.from(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const d = x[i].codePointAt(0) - y[i].codePointAt(0);
    if (d !== 0) return d;
  }
  return x.length - y.length;
}
function listMode(argv) {
  const fx = argv.indexOf("--fixtures");
  if (fx !== -1 && (argv[fx + 1] === undefined || argv[fx + 1].startsWith("--"))) {
    process.stderr.write("usage: check_fixtures.mjs --list [--fixtures DIR]\n");
    return 2;
  }
  const dir = fx !== -1 ? resolve(argv[fx + 1]) : fixtures;
  let entries;
  try {
    entries = [...walk(dir)].map((p) => ({ p, rel: relative(dir, p).split(sep).join("/") }));
  } catch (e) {
    process.stderr.write(`cannot read fixtures dir: ${String(e.message).replace(/[\t\r\n]+/g, " ")}\n`);
    return 1;
  }
  entries.sort((a, b) => cmpCodePoint(a.rel, b.rel));
  const clean = (s) => String(s).replace(/[\t\r\n]+/g, " ");
  const fmt = ([s, r, f]) => [s, r ?? "-", f ?? "-"].join("/");
  const out = [];
  let bad = 0;
  const error = (id, msg) => { out.push(`${clean(id)}\tERROR\t${clean(msg)}\t-`); bad++; };
  for (const { p, rel } of entries) {
    let doc;
    try { doc = parseStrict(readUtf8(p)); }
    catch (e) { error(rel, `invalid JSON: ${e.message}`); continue; }
    const id = typeof doc?.fixture_id === "string" && doc.fixture_id !== "" ? doc.fixture_id : rel;
    try {
      const ev = evaluators[doc.profile];
      if (!ev) { error(id, `no evaluator for profile ${doc.profile}`); continue; }
      const [status, reason = null, final = null] = ev(doc.input);
      const got = [status, reason, final];
      const exp = [doc.expected.status, doc.expected.reason ?? null, doc.expected.final_state ?? null];
      if (got.some((v, i) => v !== exp[i])) { error(id, `computed ${fmt(got)} not expected ${fmt(exp)}`); continue; }
      out.push(`${clean(id)}\t${status}\t${clean(reason ?? "-")}\t${clean(final ?? "-")}`);
    } catch (e) {
      error(id, `evaluation failed: ${e.message}`);
    }
  }
  if (out.length) process.stdout.write(out.join("\n") + "\n");
  process.stderr.write(`node --list: ${entries.length} fixture(s); ${bad} finding(s)\n`);
  return bad ? 1 : 0;
}
if (args.includes("--list")) process.exit(listMode(args));

let findings = 0, count = 0;
for (const p of walk(fixtures)) {
  count++;
  const rel = p.slice(root.length + 1);
  let doc;
  try { doc = parseStrict(readUtf8(p)); } catch (e) { console.log(`${rel}: invalid JSON: ${e.message}`); findings++; continue; }
  const ev = evaluators[doc.profile];
  if (!ev) { console.log(`${rel}: no evaluator for profile ${doc.profile}`); findings++; continue; }
  const [status, reason, final = null] = ev(doc.input);
  const got = [status, reason, final];
  const exp = [doc.expected.status, doc.expected.reason ?? null, doc.expected.final_state ?? null];
  if (got.some((v, i) => v !== exp[i])) {
    console.log(`${rel}: node evaluator gave ${got}, fixture expects ${exp}`);
    findings++;
  }
}
console.log(`node: checked ${count} fixture(s); ${findings} finding(s)`);
process.exit(findings ? 1 : 0);
