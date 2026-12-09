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

const evaluators = { "R0-arithmetic": r0, "P06-version-gate": gate };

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
  const [status, reason] = ev(doc.input);
  const exp = [doc.expected.status, doc.expected.reason ?? null];
  if (status !== exp[0] || reason !== exp[1]) {
    console.log(`${rel}: node evaluator gave ${[status, reason]}, fixture expects ${exp}`);
    findings++;
  }
}
console.log(`node: checked ${count} fixture(s); ${findings} finding(s)`);
process.exit(findings ? 1 : 0);
