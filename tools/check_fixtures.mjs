#!/usr/bin/env node
// P08/P06 second, independent evaluator (Node, no dependencies). NONCRYPTOGRAPHIC.
// Re-implements the R0 arithmetic and P06 version-gate mocks from the specs and compares
// to each fixture's expected result, to show cross-language agreement. Schema validation is
// done by tools/check_fixtures.py. Fails closed.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const fixtures = join(root, "tests", "fixtures");
const isInt = (x) => typeof x === "number" && Number.isInteger(x);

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
  const known = local.known_critical ?? [];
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

let findings = 0, count = 0;
for (const p of walk(fixtures)) {
  count++;
  const rel = p.slice(root.length + 1);
  const doc = JSON.parse(readFileSync(p, "utf8"));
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
