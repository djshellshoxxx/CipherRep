#!/usr/bin/env node
// Independent Node conformance evaluator (no external dependencies). NONCRYPTOGRAPHIC.
// Re-implements all 8 mock profiles (R0-arithmetic, P06-version-gate, P05-lifecycle,
// P02-policy-binding, P02-freshness, P10-pipeline, CR-COM-retention, P11-diversity-confidence)
// from the specs and validates fixture schema (including Draft 2020-12 if/then for 0.2 spec_ref),
// spec_ref file/line bounds, REASON_STATUS coupling, fixture_id/filename uniqueness, non-R0 VALID
// prohibition, and duplicate-fixture detection. Fails closed.
// Strict parsing (PROVISIONAL, see tests/README.md) is a hand-written parser, not JSON.parse, so
// duplicate keys and integers beyond 2^53-1 are rejected before any precision is lost.
// Run with --parse-only FILE... to apply only the parse gate (used by tools/selftest_evaluators.py).
import { readdirSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const fixtures = join(root, "tests", "fixtures");
const schemaPath = join(fixtures, "schema", "fixture-v0.1.schema.json");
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

const MAX_JSON_DEPTH = 127; // Match the Rust strict parser (count containers).

function hasLoneSurrogate(str) {
  for (let idx = 0; idx < str.length; idx++) {
    const code = str.charCodeAt(idx);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (idx + 1 >= str.length) return true;
      const next = str.charCodeAt(idx + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      idx++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function parseStrict(text) {
  let i = 0;
  let depth = 0;
  const fail = (msg) => { throw new SyntaxError(`${msg} at offset ${i}`); };
  const skip = () => { WS.lastIndex = i; WS.exec(text); i = WS.lastIndex; };
  const take = (re) => { re.lastIndex = i; const m = re.exec(text); if (m) i = re.lastIndex; return m; };
  function parseString(errMsg) {
    const m = take(STR);
    if (!m) fail(errMsg);
    const s = JSON.parse(m[0]);
    if (hasLoneSurrogate(s)) fail("lone UTF-16 surrogate is not permitted in strict I-JSON");
    return s;
  }
  function value() {
    skip();
    const c = text[i];
    if (c === "{") return object();
    if (c === "[") return array();
    if (c === '"') return parseString("invalid string");
    if (text.startsWith("true", i)) { i += 4; return true; }
    if (text.startsWith("false", i)) { i += 5; return false; }
    if (text.startsWith("null", i)) { i += 4; return null; }
    const m = take(NUM);
    if (!m) fail("unexpected token");
    const raw = m[0], x = Number(raw);
    if (!Number.isFinite(x)) fail(`non-finite number: ${raw}`);
    if (m[1] === undefined && m[2] === undefined) {
      if (raw === "-0") fail("negative zero (-0) is not permitted in strict I-JSON");
      if (!(x >= -SAFE_MAX && x <= SAFE_MAX)) fail(`integer outside safe integer range [-(2^53-1), 2^53-1]: ${raw}`);
    } else if (Number.isInteger(x)) {
      fail(`integers must not use fraction/exponent notation (cross-language hazard): ${raw}`);
    }
    return x;
  }
  function object() {
    depth++;
    if (depth > MAX_JSON_DEPTH) fail("JSON nesting depth exceeds maximum limit");
    try {
      i++;
      const out = {};
      skip();
      if (text[i] === "}") { i++; return out; }
      for (;;) {
        skip();
        const k = parseString("expected object key");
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
      if (text[i] === "]") { i++; return out; }
      for (;;) {
        out.push(value());
        skip();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "]") { i++; return out; }
        fail("expected ',' or ']'");
      }
    } finally {
      depth--;
    }
  }
  const v = value();
  skip();
  if (i !== text.length) fail("trailing data");
  return v;
}

const isObj = (o) => o !== null && typeof o === "object" && !Array.isArray(o);
const onlyKeys = (o, allowed) => isObj(o) && Object.keys(o).every((k) => allowed.includes(k));

function r0(inp) {
  if (!onlyKeys(inp, ["ratings", "threshold", "minimum_count"])) return ["INVALID", "INVALID_ENCODING"];
  const { ratings, threshold: t, minimum_count: m } = inp;
  if (!Array.isArray(ratings) || !isInt(t) || !isInt(m)) return ["INVALID", "INVALID_ENCODING"];
  if (!ratings.every((r) => isInt(r) && r >= 0 && r <= 100)) return ["INVALID", "INVALID_ENCODING"];
  if (t < 0 || t > 100 || m < 1 || ratings.length > 2 ** 32 - 1) return ["INVALID", "INVALID_ENCODING"];
  const n = ratings.length, s = ratings.reduce((a, b) => a + b, 0);
  return n >= m && n > 0 && s >= t * n && s <= 100 * n ? ["VALID", null] : ["INVALID", "POLICY_MISMATCH"];
}

function gate(inp) {
  if (!onlyKeys(inp, ["local", "message"])) return ["INVALID", "INVALID_ENCODING"];
  const { local, message } = inp;
  if (!onlyKeys(local, ["major", "known_critical"]) || !onlyKeys(message, ["major", "minor", "critical"])) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  const localMajor = local.major;
  const known = Object.hasOwn(local, "known_critical") ? local.known_critical : [];
  const { major, minor, critical } = message;
  if (!(isInt(localMajor) && localMajor >= 0 && isInt(major) && major >= 0 && isInt(minor) && minor >= 0)) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  if (!Array.isArray(critical) || !critical.every((c) => typeof c === "string" && c !== "")) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  if (!Array.isArray(known) || !known.every((k) => typeof k === "string" && k !== "")) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  if (major !== localMajor) return ["UNSUPPORTED", "UNSUPPORTED_VERSION"];
  if (critical.some((c) => !known.includes(c))) return ["UNSUPPORTED", "UNSUPPORTED_CRITICAL_FIELD"];
  return ["CONTINUE", null];
}

const LIFECYCLE = {
  authorization: [
    "created",
    new Set(["issued", "consumed", "expired", "revoked"]),
    { created: ["issued"], issued: ["consumed", "expired", "revoked"] },
  ],
  contribution: [
    "submitted",
    new Set(["validated", "included", "rejected", "superseded", "revoked"]),
    { submitted: ["validated"], validated: ["included", "rejected"], included: ["superseded", "revoked"] },
  ],
};

function lifecycle(inp) {
  if (!onlyKeys(inp, ["machine", "events"])) return ["INVALID", "INVALID_ENCODING", null];
  const { machine, events } = inp;
  if (typeof machine !== "string" || !Object.hasOwn(LIFECYCLE, machine) || !Array.isArray(events) || !events.every((e) => typeof e === "string"))
    return ["INVALID", "INVALID_ENCODING", null];
  const [start, validEvents, edges] = LIFECYCLE[machine];
  if (!events.every((e) => validEvents.has(e))) return ["INVALID", "INVALID_ENCODING", null];
  let state = start;
  for (const e of events) {
    if (!(edges[state] ?? []).includes(e)) {
      if (machine === "authorization" && state === "consumed" && e === "consumed") return ["INVALID", "DUPLICATE_AUTHORIZATION", null];
      return ["INVALID", "INVALID_TRANSITION", null];
    }
    state = e;
  }
  return ["CONTINUE", null, state];
}

function policy(inp) {
  if (!onlyKeys(inp, ["verifier", "presentation"])) return ["INVALID", "INVALID_ENCODING"];
  const { verifier: ver, presentation: pres } = inp;
  if (!onlyKeys(ver, ["policy_id", "domain_id", "allowed_suites", "audience_id"])
      || !onlyKeys(pres, ["policy_id", "domain_id", "suite_id", "audience_id"])) {
    return ["INVALID", "INVALID_ENCODING"];
  }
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

function freshness(inp) {
  if (!onlyKeys(inp, ["now", "verifier", "presentation"])) return ["INVALID", "INVALID_ENCODING"];
  const { now, verifier: ver, presentation: pres } = inp;
  if (!onlyKeys(ver, ["max_snapshot_age", "seen_challenges"])
      || !onlyKeys(pres, ["issued_at", "expires_at", "snapshot_time", "challenge_id"])) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  const { issued_at: iat, expires_at: exp, snapshot_time: snap, challenge_id: cid } = pres;
  const { max_snapshot_age: maxage, seen_challenges: seen } = ver;
  if (![now, iat, exp, snap, maxage].every((x) => isInt(x) && x >= 0) || exp <= iat) return ["INVALID", "INVALID_ENCODING"];
  if (typeof cid !== "string" || cid === "" || !Array.isArray(seen) || !seen.every((c) => typeof c === "string" && c !== "")) return ["INVALID", "INVALID_ENCODING"];
  if (now < iat || snap > now) return ["INVALID", "NOT_YET_VALID"];
  if (now >= exp) return ["STALE", "EXPIRED_PRESENTATION"];
  if (now - snap > maxage) return ["STALE", "STALE_SNAPSHOT"];
  if (seen.includes(cid)) return ["INVALID", "REPLAYED_CHALLENGE"];
  return ["CONTINUE", null];
}

const nonEmptyStr = (x) => typeof x === "string" && x !== "";
const identList = (x) => Array.isArray(x) && x.every(nonEmptyStr);

function pipeline(inp) {
  if (!onlyKeys(inp, ["version", "policy", "freshness", "lifecycle", "arithmetic"])) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  const { version: verBlk, policy: polBlk, freshness: frBlk, arithmetic: arithBlk } = inp;
  if (!onlyKeys(verBlk, ["local", "message"])
      || !onlyKeys(polBlk, ["verifier", "presentation"])
      || !onlyKeys(frBlk, ["now", "verifier", "presentation"])
      || !onlyKeys(arithBlk, ["ratings", "threshold", "minimum_count"])) {
    return ["INVALID", "INVALID_ENCODING"];
  }

  // 1. Decode version (P06)
  const { local: loc, message: msg } = verBlk;
  if (!onlyKeys(loc, ["major", "known_critical"]) || !onlyKeys(msg, ["major", "minor", "critical"])) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  const locMajor = loc.major;
  const known = Object.hasOwn(loc, "known_critical") ? loc.known_critical : [];
  const { major: msgMajor, minor: msgMinor, critical: crit } = msg;
  if (!(isInt(locMajor) && locMajor >= 0 && identList(known)
        && isInt(msgMajor) && msgMajor >= 0
        && isInt(msgMinor) && msgMinor >= 0 && identList(crit))) {
    return ["INVALID", "INVALID_ENCODING"];
  }

  // 2. Decode policy binding (P02)
  const { verifier: pv, presentation: pp } = polBlk;
  if (!onlyKeys(pv, ["policy_id", "domain_id", "allowed_suites", "audience_id"])
      || !onlyKeys(pp, ["policy_id", "domain_id", "suite_id", "audience_id"])) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  const pKeys = ["policy_id", "domain_id", "audience_id"];
  const pIds = [...pKeys.map((k) => pv[k]), ...[...pKeys, "suite_id"].map((k) => pp[k])];
  if (!pIds.every(nonEmptyStr) || !identList(pv.allowed_suites)) {
    return ["INVALID", "INVALID_ENCODING"];
  }

  // 3. Decode freshness (P02)
  const { now, verifier: fv, presentation: fp } = frBlk;
  if (!onlyKeys(fv, ["max_snapshot_age", "seen_challenges"])
      || !onlyKeys(fp, ["issued_at", "expires_at", "snapshot_time", "challenge_id"])) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  const { issued_at: iat, expires_at: exp, snapshot_time: snap, challenge_id: cid } = fp;
  const { max_snapshot_age: maxage, seen_challenges: seen } = fv;
  if (![now, iat, exp, snap, maxage].every((x) => isInt(x) && x >= 0) || exp <= iat) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  if (!nonEmptyStr(cid) || !identList(seen)) {
    return ["INVALID", "INVALID_ENCODING"];
  }

  // 4. Decode optional lifecycle preconditions (P05)
  const lcResults = [];
  if (Object.hasOwn(inp, "lifecycle")) {
    const entries = inp.lifecycle;
    if (!Array.isArray(entries)) return ["INVALID", "INVALID_ENCODING"];
    for (const entry of entries) {
      if (!onlyKeys(entry, ["machine", "events"])) return ["INVALID", "INVALID_ENCODING"];
      const [st, rs] = lifecycle(entry);
      if (st === "INVALID" && rs === "INVALID_ENCODING") return ["INVALID", "INVALID_ENCODING"];
      lcResults.push([st, rs]);
    }
  }

  // 5. Decode arithmetic (R0) encoding bounds before executing gates
  const { ratings, threshold: t, minimum_count: m } = arithBlk;
  if (!Array.isArray(ratings) || !isInt(t) || !isInt(m)) return ["INVALID", "INVALID_ENCODING"];
  if (!ratings.every((r) => isInt(r) && r >= 0 && r <= 100)) return ["INVALID", "INVALID_ENCODING"];
  if (t < 0 || t > 100 || m < 1 || ratings.length > 2 ** 32 - 1) return ["INVALID", "INVALID_ENCODING"];

  // Gate 1: version
  if (msgMajor !== locMajor) return ["UNSUPPORTED", "UNSUPPORTED_VERSION"];
  if (crit.some((c) => !known.includes(c))) return ["UNSUPPORTED", "UNSUPPORTED_CRITICAL_FIELD"];

  // Gate 2: policy binding
  if (!pv.allowed_suites.includes(pp.suite_id)) return ["UNSUPPORTED", "UNSUPPORTED_SUITE"];
  if (pp.domain_id !== pv.domain_id || pp.policy_id !== pv.policy_id) return ["INVALID", "POLICY_MISMATCH"];
  if (pp.audience_id !== pv.audience_id) return ["INVALID", "AUDIENCE_MISMATCH"];

  // Gate 3: freshness & replay
  if (now < iat || snap > now) return ["INVALID", "NOT_YET_VALID"];
  if (now >= exp) return ["STALE", "EXPIRED_PRESENTATION"];
  if (now - snap > maxage) return ["STALE", "STALE_SNAPSHOT"];
  if (seen.includes(cid)) return ["INVALID", "REPLAYED_CHALLENGE"];

  // Gate 4: lifecycle preconditions
  for (const [st, rs] of lcResults) {
    if (st !== "CONTINUE") return [st, rs];
  }

  // Gate 5: R0 arithmetic (all-pass returns CONTINUE, never VALID)
  const [st, rs] = r0(arithBlk);
  if (st !== "VALID") return [st, rs];
  return ["CONTINUE", null];
}

function retention(inp) {
  if (!onlyKeys(inp, ["record_class", "policy", "sent_at", "read_at", "now", "requested_action"])) {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  const { record_class: rc, policy: pol, sent_at: sentAt, now, requested_action: act } = inp;
  const readAt = Object.hasOwn(inp, "read_at") ? inp.read_at : null;
  if (rc !== "conversational_message" && rc !== "reputation_evidence") {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  if (act !== "evaluate" && act !== "purge") {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  if (!(isInt(sentAt) && sentAt >= 0 && isInt(now) && now >= sentAt)) {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  if (readAt !== null && !(isInt(readAt) && readAt >= sentAt && readAt <= now)) {
    return ["INVALID", "INVALID_ENCODING", null];
  }
  if (!isObj(pol)) return ["INVALID", "INVALID_ENCODING", null];
  const mode = pol.mode;
  let ttl = null;
  if (mode === "no_expiry") {
    if (Object.keys(pol).length !== 1) return ["INVALID", "INVALID_ENCODING", null];
  } else if (mode === "after_send" || mode === "after_read") {
    if (!onlyKeys(pol, ["mode", "ttl"]) || !Object.hasOwn(pol, "ttl")) {
      return ["INVALID", "INVALID_ENCODING", null];
    }
    ttl = pol.ttl;
    if (!(isInt(ttl) && ttl >= 0)) return ["INVALID", "INVALID_ENCODING", null];
  } else {
    return ["INVALID", "INVALID_ENCODING", null];
  }

  // CR-COM-001 evidence separation
  if (rc === "reputation_evidence") {
    if (mode !== "no_expiry" || act === "purge") return ["INVALID", "POLICY_MISMATCH", null];
    return ["CONTINUE", null, "retained"];
  }

  let expired = false;
  if (mode === "after_send") {
    expired = BigInt(now) >= BigInt(sentAt) + BigInt(ttl);
  } else if (mode === "after_read") {
    expired = readAt !== null && BigInt(now) >= BigInt(readAt) + BigInt(ttl);
  }

  const state = expired ? "expired_purge_eligible" : "retained";
  if (act === "evaluate") return ["CONTINUE", null, state];
  if (state === "expired_purge_eligible") return ["CONTINUE", null, "purged"];
  return ["INVALID", "INVALID_TRANSITION", null];
}

const DIVERSITY_PROVENANCES = new Set(["native", "imported", "legacy", "external", "wrapped"]);
const DIVERSITY_POLICY_KEYS = [
  "min_unique_counterparties",
  "repeat_k",
  "min_repeat_counterparties",
  "per_counterparty_cap",
  "min_saturated_depth",
  "min_total_ratings",
];

function diversity(inp) {
  if (!onlyKeys(inp, ["policy", "contributions"])) return ["INVALID", "INVALID_ENCODING"];
  const { policy: pol, contributions: contribs } = inp;
  if (!onlyKeys(pol, DIVERSITY_POLICY_KEYS) || Object.keys(pol).length !== DIVERSITY_POLICY_KEYS.length) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  const {
    min_unique_counterparties: uMin,
    repeat_k: repeatK,
    min_repeat_counterparties: rMin,
    per_counterparty_cap: cap,
    min_saturated_depth: dMin,
    min_total_ratings: tMin,
  } = pol;
  if (!(isInt(uMin) && uMin >= 1
        && isInt(repeatK) && repeatK >= 2
        && isInt(rMin) && rMin >= 0
        && isInt(cap) && cap >= 1
        && isInt(dMin) && dMin >= 1
        && isInt(tMin) && tMin >= 1)) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  if (!Array.isArray(contribs) || contribs.length > 2 ** 32 - 1) {
    return ["INVALID", "INVALID_ENCODING"];
  }

  // Pass 1: validate ALL contribution encodings BEFORE native-provenance eligibility checks.
  for (const item of contribs) {
    if (!onlyKeys(item, ["counterparty_id", "rating", "provenance"]) || Object.keys(item).length !== 3) {
      return ["INVALID", "INVALID_ENCODING"];
    }
    const { counterparty_id: cp, rating, provenance } = item;
    if (!nonEmptyStr(cp) || !isInt(rating) || rating < 0 || rating > 100) {
      return ["INVALID", "INVALID_ENCODING"];
    }
    if (typeof provenance !== "string" || !DIVERSITY_PROVENANCES.has(provenance)) {
      return ["INVALID", "INVALID_ENCODING"];
    }
  }

  // Pass 2: native-issuance eligibility check (spec/native-issuance-policy.md).
  for (const item of contribs) {
    if (item.provenance !== "native") return ["INVALID", "INVALID_ELIGIBILITY"];
  }

  // Pass 3: exact opaque counterparty aggregation using Map (safe for arbitrary string keys).
  const counts = new Map();
  for (const item of contribs) {
    counts.set(item.counterparty_id, (counts.get(item.counterparty_id) ?? 0) + 1);
  }
  const u = counts.size;
  const t = contribs.length;
  let rk = 0;
  let d = 0;
  for (const cnt of counts.values()) {
    if (cnt >= repeatK) rk++;
    d += cnt < cap ? cnt : cap;
  }

  // Pass 4: threshold evaluation (all-pass returns CONTINUE, never VALID).
  if (u >= uMin && rk >= rMin && d >= dMin && t >= tMin) return ["CONTINUE", null];
  return ["INVALID", "POLICY_MISMATCH"];
}

const LOWER_HEX_RE = /^[0-9a-f]+$/;
const FNV1A64_OFFSET = 0xcbf29ce484222325n;
const FNV1A64_PRIME = 0x100000001b3n;
const FNV1A64_MASK = 0xffffffffffffffffn;
const MOCK_SCOPE_PREFIX = Buffer.from("cipherrep.mock.p13.v0\x00", "ascii");

function fnv1a64Update(h, buf) {
  let acc = h;
  for (let i = 0; i < buf.length; i++) {
    acc = ((acc ^ BigInt(buf[i])) * FNV1A64_PRIME) & FNV1A64_MASK;
  }
  return acc;
}

function mockClaimScopeDigest(contribs) {
  let h = fnv1a64Update(FNV1A64_OFFSET, MOCK_SCOPE_PREFIX);
  const countBuf = Buffer.allocUnsafe(8);
  countBuf.writeBigUInt64BE(BigInt(contribs.length), 0);
  h = fnv1a64Update(h, countBuf);
  const lenBuf = Buffer.allocUnsafe(4);
  for (const item of contribs) {
    for (const field of [
      "domain_id",
      "policy_id",
      "epoch_id",
      "issuer_id",
      "auth_ref",
      "contribution_digest",
    ]) {
      const raw = Buffer.from(item[field], "utf8");
      if (raw.length > 0xffffffff) return null;
      lenBuf.writeUInt32BE(raw.length, 0);
      h = fnv1a64Update(h, lenBuf);
      h = fnv1a64Update(h, raw);
    }
  }
  return h.toString(16).padStart(16, "0");
}

function isLowerHexBounded(s, lo, hi) {
  return typeof s === "string" && s.length >= lo && s.length <= hi && LOWER_HEX_RE.test(s);
}

function claimScope(inp) {
  if (!onlyKeys(inp, ["declared", "contributions"]) || Object.keys(inp).length !== 2) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  const { declared: decl, contributions: contribs } = inp;
  const declKeys = [
    "domain_id",
    "policy_id",
    "epoch_id",
    "accepted_issuers",
    "expected_count",
    "expected_digest",
  ];
  if (!onlyKeys(decl, declKeys) || Object.keys(decl).length !== declKeys.length) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  const {
    domain_id: dDom,
    policy_id: dPol,
    epoch_id: dEp,
    accepted_issuers: issuers,
    expected_count: expCnt,
    expected_digest: expDig,
  } = decl;
  if (!nonEmptyStr(dDom) || !nonEmptyStr(dPol) || !nonEmptyStr(dEp)) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  if (!Array.isArray(issuers) || !issuers.every((x) => nonEmptyStr(x))) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  if (!isInt(expCnt) || expCnt < 0 || expCnt > 2 ** 32 - 1) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  if (!isLowerHexBounded(expDig, 16, 16)) {
    return ["INVALID", "INVALID_ENCODING"];
  }
  if (!Array.isArray(contribs) || contribs.length > 2 ** 32 - 1) {
    return ["INVALID", "INVALID_ENCODING"];
  }

  const itemKeys = [
    "domain_id",
    "policy_id",
    "epoch_id",
    "issuer_id",
    "auth_ref",
    "provenance",
    "contribution_digest",
  ];
  for (const item of contribs) {
    if (!onlyKeys(item, itemKeys) || Object.keys(item).length !== itemKeys.length) {
      return ["INVALID", "INVALID_ENCODING"];
    }
    if (
      !nonEmptyStr(item.domain_id)
      || !nonEmptyStr(item.policy_id)
      || !nonEmptyStr(item.epoch_id)
      || !nonEmptyStr(item.issuer_id)
      || !nonEmptyStr(item.auth_ref)
    ) {
      return ["INVALID", "INVALID_ENCODING"];
    }
    if (typeof item.provenance !== "string" || !DIVERSITY_PROVENANCES.has(item.provenance)) {
      return ["INVALID", "INVALID_ENCODING"];
    }
    if (!isLowerHexBounded(item.contribution_digest, 16, 64)) {
      return ["INVALID", "INVALID_ENCODING"];
    }
  }

  const computedDigest = mockClaimScopeDigest(contribs);
  if (computedDigest === null) return ["INVALID", "INVALID_ENCODING"];

  // Pass 2: native provenance.
  for (const item of contribs) {
    if (item.provenance !== "native") return ["INVALID", "INVALID_ELIGIBILITY"];
  }

  // Pass 3: non-empty trusted issuer allow-list and verbatim scope match.
  if (issuers.length === 0) return ["INVALID", "POLICY_MISMATCH"];
  const accepted = new Set(issuers);
  for (const item of contribs) {
    if (
      item.domain_id !== dDom
      || item.policy_id !== dPol
      || item.epoch_id !== dEp
      || !accepted.has(item.issuer_id)
    ) {
      return ["INVALID", "POLICY_MISMATCH"];
    }
  }

  // Pass 4: one-use authorization reference uniqueness.
  const seenAuth = new Set();
  for (const item of contribs) {
    if (seenAuth.has(item.auth_ref)) return ["INVALID", "DUPLICATE_AUTHORIZATION"];
    seenAuth.add(item.auth_ref);
  }

  // Pass 5: declared count and noncryptographic metadata checksum match.
  if (contribs.length !== expCnt || computedDigest !== expDig) {
    return ["INVALID", "AGGREGATE_MISMATCH"];
  }

  // Pass 6: all noncryptographic scope checks passed -> CONTINUE (never VALID).
  return ["CONTINUE", null];
}

const evaluators = {
  "R0-arithmetic": r0,
  "P06-version-gate": gate,
  "P05-lifecycle": lifecycle,
  "P02-policy-binding": policy,
  "P02-freshness": freshness,
  "P10-pipeline": pipeline,
  "CR-COM-retention": retention,
  "P11-diversity-confidence": diversity,
  "P13-claim-scope": claimScope,
};

const KIND_FOR_PROFILE = {
  "R0-arithmetic": "arithmetic-mock",
  "P06-version-gate": "version-gate-mock",
  "P05-lifecycle": "lifecycle-mock",
  "P02-policy-binding": "policy-binding-mock",
  "P02-freshness": "freshness-mock",
  "P10-pipeline": "pipeline-mock",
  "CR-COM-retention": "retention-mock",
  "P11-diversity-confidence": "diversity-mock",
  "P13-claim-scope": "claim-scope-mock",
};

// Reason -> outcome mapping stated by spec/verifier-outcomes.md and tests/README.md.
const REASON_STATUS = {
  UNSUPPORTED_VERSION: "UNSUPPORTED",
  UNSUPPORTED_CRITICAL_FIELD: "UNSUPPORTED",
  UNSUPPORTED_SUITE: "UNSUPPORTED",
  EXPIRED_PRESENTATION: "STALE",
  STALE_SNAPSHOT: "STALE",
  AUDIENCE_MISMATCH: "INVALID",
  POLICY_MISMATCH: "INVALID",
  INVALID_ENCODING: "INVALID",
  INVALID_ELIGIBILITY: "INVALID",
  INVALID_TRANSITION: "INVALID",
  NOT_YET_VALID: "INVALID",
  REPLAYED_CHALLENGE: "INVALID",
};

const SPEC_REF_RE = /^spec\/([a-z0-9-]+\.md):([0-9]+)(?:-([0-9]+))?$/;
const specLineCache = new Map();

function countLines(text) {
  if (text.length === 0) return 0;
  return text.replace(/\r\n|\r|\n$/, "").split(/\r\n|\r|\n/).length;
}

function specLineCount(fileName) {
  if (specLineCache.has(fileName)) return specLineCache.get(fileName);
  const full = join(root, "spec", fileName);
  let count = null;
  try {
    if (statSync(full).isFile()) count = countLines(readUtf8(full));
  } catch {
    count = null;
  }
  specLineCache.set(fileName, count);
  return count;
}

function checkSchema(doc, schema, where, errors) {
  const t = schema.type;
  if (t === "object" && !isObj(doc)) {
    errors.push(`${where}: expected object`);
    return;
  }
  if (t === "string" && typeof doc !== "string") {
    errors.push(`${where}: expected string`);
    return;
  }
  if (Object.hasOwn(schema, "const") && doc !== schema.const) {
    errors.push(`${where}: expected ${JSON.stringify(schema.const)}`);
  }
  if (Object.hasOwn(schema, "enum") && !schema.enum.includes(doc)) {
    errors.push(`${where}: ${JSON.stringify(doc)} not in ${JSON.stringify(schema.enum)}`);
  }
  if (isObj(doc)) {
    const props = Object.hasOwn(schema, "properties") ? schema.properties : {};
    for (const k of schema.required ?? []) {
      if (!Object.hasOwn(doc, k)) errors.push(`${where}: missing required ${k}`);
    }
    if (schema.additionalProperties === false) {
      for (const k of Object.keys(doc)) {
        if (!Object.hasOwn(props, k)) errors.push(`${where}: unknown member ${k}`);
      }
    }
    for (const [k, sub] of Object.entries(props)) {
      if (Object.hasOwn(doc, k)) checkSchema(doc[k], sub, `${where}.${k}`, errors);
    }
  } else if (typeof doc === "string") {
    if (Object.hasOwn(schema, "pattern") && !new RegExp(schema.pattern).test(doc)) {
      errors.push(`${where}: does not match ${schema.pattern}`);
    }
  }
  if (Object.hasOwn(schema, "if")) {
    const branchErrors = [];
    checkSchema(doc, schema.if, where, branchErrors);
    if (branchErrors.length === 0) {
      if (Object.hasOwn(schema, "then")) checkSchema(doc, schema.then, where, errors);
    } else if (Object.hasOwn(schema, "else")) {
      checkSchema(doc, schema.else, where, errors);
    }
  }
}

function checkProvenance(doc, rel, errors) {
  const hasRef = Object.hasOwn(doc, "spec_ref");
  const ref = hasRef ? doc.spec_ref : null;
  if (doc.fixture_version === "0.2" && !hasRef) {
    errors.push(`${rel}: fixture_version 0.2 requires spec_ref`);
  }
  if (hasRef) {
    const m = typeof ref === "string" ? SPEC_REF_RE.exec(ref) : null;
    if (!m) {
      errors.push(`${rel}: malformed spec_ref ${JSON.stringify(ref)}`);
    } else {
      const lines = specLineCount(m[1]);
      const start = Number(m[2]);
      const end = m[3] !== undefined ? Number(m[3]) : start;
      if (lines === null || !Number.isSafeInteger(start) || !Number.isSafeInteger(end)
          || start < 1 || start > end || end > lines) {
        errors.push(`${rel}: spec_ref ${JSON.stringify(ref)} does not name an existing line range`);
      }
    }
  }
  const status = doc.expected.status;
  const reason = Object.hasOwn(doc.expected, "reason") ? doc.expected.reason : null;
  if ((status === "VALID" || status === "CONTINUE") && reason !== null) {
    errors.push(`${rel}: ${status} must not carry a reason (${reason})`);
  }
  if (reason !== null && Object.hasOwn(REASON_STATUS, reason) && REASON_STATUS[reason] !== status) {
    errors.push(`${rel}: reason ${reason} requires status ${REASON_STATUS[reason]}, not ${status}`);
  }
}

function* walk(dir, schema = join(dir, "schema", "fixture-v0.1.schema.json")) {
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* walk(p, schema);
    else if (name.endsWith(".json") && p !== schema) yield p;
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

function canonicalJson(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  const keys = Object.keys(v).sort(cmpCodePoint);
  return "{" + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(",") + "}";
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
    if (!isObj(doc)) { error(rel, "top-level value is not an object"); continue; }
    const id = typeof doc.fixture_id === "string" && doc.fixture_id !== "" ? doc.fixture_id : rel;
    try {
      const ev = typeof doc.profile === "string" && Object.hasOwn(evaluators, doc.profile)
        ? evaluators[doc.profile]
        : null;
      if (!ev) { error(id, `no evaluator for profile ${doc.profile}`); continue; }
      if (!isObj(doc.expected) || typeof doc.expected.status !== "string") {
        error(id, "missing or invalid expected block");
        continue;
      }
      const [status, reason = null, final = null] = ev(doc.input);
      const got = [status, reason, final];
      const exp = [
        doc.expected.status,
        Object.hasOwn(doc.expected, "reason") ? doc.expected.reason : null,
        Object.hasOwn(doc.expected, "final_state") ? doc.expected.final_state : null,
      ];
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

function normalMode(argv) {
  let targetDir = fixtures;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--fixtures") {
      if (argv[i + 1] === undefined || argv[i + 1].startsWith("--")) {
        process.stderr.write("usage: check_fixtures.mjs [--fixtures DIR]\n");
        return 2;
      }
      targetDir = resolve(argv[++i]);
    } else {
      process.stderr.write(`usage: check_fixtures.mjs [--fixtures DIR]\n`);
      return 2;
    }
  }
  let dirStat;
  try { dirStat = statSync(targetDir); } catch { dirStat = null; }
  if (!dirStat || !dirStat.isDirectory()) {
    process.stderr.write(`check_fixtures.mjs: --fixtures is not a directory: ${targetDir}\n`);
    return 2;
  }
  let schema;
  try {
    schema = parseStrict(readUtf8(schemaPath));
  } catch (e) {
    process.stderr.write(`check_fixtures.mjs: cannot load schema ${schemaPath}: ${e.message}\n`);
    return 2;
  }
  const entries = [...walk(targetDir)].map((p) => {
    const relToRoot = relative(root, p);
    const inRoot = relToRoot !== "" && !relToRoot.startsWith("..") && !isAbsolute(relToRoot);
    return {
      p,
      sortKey: relative(targetDir, p).split(sep).join("/"),
      rel: (inRoot ? relToRoot : relative(targetDir, p)).split(sep).join("/"),
    };
  });
  entries.sort((a, b) => cmpCodePoint(a.sortKey, b.sortKey));

  const errors = [];
  const seenIds = new Map();
  const dedupe = new Map();
  for (const { p, rel } of entries) {
    let doc;
    try { doc = parseStrict(readUtf8(p)); }
    catch (e) { errors.push(`${rel}: invalid JSON: ${e.message}`); continue; }
    const before = errors.length;
    checkSchema(doc, schema, rel, errors);
    if (errors.length !== before) continue;
    checkProvenance(doc, rel, errors);
    const stem = basename(p, ".json");
    if (doc.fixture_id !== stem) {
      errors.push(`${rel}: fixture_id does not match file name`);
    }
    if (seenIds.has(doc.fixture_id)) {
      errors.push(`${rel}: duplicate fixture_id (also ${seenIds.get(doc.fixture_id)})`);
    }
    seenIds.set(doc.fixture_id, rel);
    if (!Object.hasOwn(KIND_FOR_PROFILE, doc.profile) || KIND_FOR_PROFILE[doc.profile] !== doc.kind) {
      errors.push(`${rel}: kind does not match profile`);
      continue;
    }
    if (doc.expected.status === "CONTINUE" && doc.profile === "R0-arithmetic") {
      errors.push(`${rel}: CONTINUE only allowed for gate-style mock fixtures`);
    }
    if (doc.expected.status === "VALID" && doc.profile !== "R0-arithmetic") {
      errors.push(`${rel}: ${doc.kind} must never expect VALID (noncryptographic gate profiles use CONTINUE)`);
    }
    if (!Object.hasOwn(evaluators, doc.profile)) {
      errors.push(`${rel}: no evaluator for profile ${doc.profile}`);
      continue;
    }
    const [status, reason = null, final = null] = evaluators[doc.profile](doc.input);
    const got = [status, reason, final];
    const exp = [
      doc.expected.status,
      Object.hasOwn(doc.expected, "reason") ? doc.expected.reason : null,
      Object.hasOwn(doc.expected, "final_state") ? doc.expected.final_state : null,
    ];
    if (got.some((v, i) => v !== exp[i])) {
      errors.push(`${rel}: node evaluator gave ${got}, fixture expects ${exp}`);
    }
    const dupKey = `${doc.profile}\0${canonicalJson(doc.input)}\0${canonicalJson(doc.expected)}`;
    if (dedupe.has(dupKey)) {
      errors.push(`${rel}: duplicates ${dedupe.get(dupKey)} (same profile, input and expected)`);
    } else {
      dedupe.set(dupKey, rel);
    }
  }
  for (const e of errors) console.log(e);
  console.log(`node: checked ${entries.length} fixture(s); ${errors.length} finding(s)`);
  return errors.length ? 1 : 0;
}

process.exit(normalMode(args));
