#!/usr/bin/env node
// Tests for `check_fixtures.mjs --list` (TSV contract). Node built-ins only, no dependencies.
// NONCRYPTOGRAPHIC mock test; no cryptographic claims.
// Golden lines below are derived BY HAND from each fixture's input plus spec/reputation-arithmetic-v0.md
// (S >= T*N, N >= M, 0 <= S <= 100*N), not copied from any other implementation's output.
//   arithmetic-spec-fail-1799-of-20: N=20 M=20 S=1799 T=90; S < T*N=1800 -> INVALID POLICY_MISMATCH
//   arithmetic-spec-pass-1800-of-20: N=20 M=20 S=1800 T=90; S >= 1800 and S <= 2000 -> VALID
//   arithmetic-threshold-equality:   N=2  M=2  S=180  T=90; S >= 180 and S <= 200 -> VALID
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readdirSync, statSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const script = join(here, "check_fixtures.mjs");
const fixturesRoot = join(here, "..", "tests", "fixtures");
function countFixtures(dir) {
  let n = 0;
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (name !== "schema") n += countFixtures(p);
    } else if (name.endsWith(".json")) {
      n++;
    }
  }
  return n;
}
const EXPECTED_COUNT = countFixtures(fixturesRoot);
assert.ok(EXPECTED_COUNT >= 107, `expected at least 107 baseline fixtures, found ${EXPECTED_COUNT}`);

const run = (args) => spawnSync(process.execPath, [script, ...args], { encoding: "utf8" });
const lines = (out) => out.split("\n").filter((l) => l !== "");
const codePoints = (s) => Array.from(s).map((c) => c.codePointAt(0));
const cmpCodePoint = (a, b) => {
  const x = codePoints(a), y = codePoints(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
  return x.length - y.length;
};

const GOLDEN = [
  "arithmetic-spec-fail-1799-of-20\tINVALID\tPOLICY_MISMATCH\t-",
  "arithmetic-spec-pass-1800-of-20\tVALID\t-\t-",
  "arithmetic-threshold-equality\tVALID\t-\t-",
];

const arithBody = (ratings, threshold, minimum_count, expected) => JSON.stringify({
  fixture_version: "0.2",
  fixture_id: "placeholder",
  profile: "R0-arithmetic",
  kind: "arithmetic-mock",
  input: { ratings, threshold, minimum_count },
  expected,
  notes: "NONCRYPTOGRAPHIC test-only mock fixture",
});

test(`--list prints exactly ${EXPECTED_COUNT} TSV lines and exits 0`, () => {
  const r = run(["--list"]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(lines(r.stdout).length, EXPECTED_COUNT);
});

test("--list lines have exactly four tab-separated fields", () => {
  for (const l of lines(run(["--list"]).stdout)) {
    assert.equal(l.split("\t").length, 4, `bad line: ${JSON.stringify(l)}`);
  }
});

test("--list golden lines for three spec-defined arithmetic fixtures", () => {
  const out = lines(run(["--list"]).stdout);
  for (const g of GOLDEN) assert.ok(out.includes(g), `missing golden line: ${g}`);
});

test("--list output is in code-point order of relative path (fixture-dir fixture)", () => {
  // U+FF01 < U+1F600 by code point, but U+1F600 (surrogate D83D) < U+FF01 in UTF-16 order.
  const dir = mkdtempSync(join(tmpdir(), "lm-order-"));
  try {
    writeFileSync(join(dir, "\u{1F600}.json"), arithBody([90, 90], 90, 2, { status: "VALID" }).replace("placeholder", "emoji-id"));
    writeFileSync(join(dir, "！.json"), arithBody([90, 90], 90, 2, { status: "VALID" }).replace("placeholder", "fullwidth-id"));
    const r = run(["--list", "--fixtures", dir]);
    assert.equal(r.status, 0, r.stderr);
    const out = lines(r.stdout);
    assert.deepEqual(out.map((l) => l.split("\t")[0]), ["fullwidth-id", "emoji-id"]);
    const paths = [`${"！"}.json`, `${"\u{1F600}"}.json`];
    assert.ok(cmpCodePoint(paths[0], paths[1]) < 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("--list computed mismatch prints ERROR line on stdout and exits 1", () => {
  const dir = mkdtempSync(join(tmpdir(), "lm-mismatch-"));
  try {
    // S=180 N=2 T=90 computes VALID; fixture (wrongly) expects INVALID.
    writeFileSync(join(dir, "bad.json"), arithBody([90, 90], 90, 2, { status: "INVALID", reason: "POLICY_MISMATCH" }).replace("placeholder", "bad-id"));
    const r = run(["--list", "--fixtures", dir]);
    assert.equal(r.status, 1);
    const out = lines(r.stdout);
    assert.equal(out.length, 1);
    const f = out[0].split("\t");
    assert.equal(f.length, 4);
    assert.equal(f[0], "bad-id");
    assert.equal(f[1], "ERROR");
    assert.equal(f[3], "-");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("--list malformed JSON prints ERROR keyed by relative path and exits 1", () => {
  const dir = mkdtempSync(join(tmpdir(), "lm-bad-"));
  try {
    mkdirSync(join(dir, "sub"));
    writeFileSync(join(dir, "sub", "broken.json"), "{\"a\":1,\"a\":2}");
    const r = run(["--list", "--fixtures", dir]);
    assert.equal(r.status, 1);
    const f = lines(r.stdout)[0].split("\t");
    assert.equal(f[0], "sub/broken.json");
    assert.equal(f[1], "ERROR");
    assert.equal(f[3], "-");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("--list on fixture dir with no fixtures prints nothing and exits 0", () => {
  const dir = mkdtempSync(join(tmpdir(), "lm-empty-"));
  try {
    const r = run(["--list", "--fixtures", dir]);
    assert.equal(r.status, 0);
    assert.equal(r.stdout, "");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test(`normal mode unchanged: ${EXPECTED_COUNT} checked, 0 findings, exit 0`, () => {
  const r = run([]);
  assert.equal(r.status, 0, r.stdout);
  assert.equal(r.stdout.trim(), `node: checked ${EXPECTED_COUNT} fixture(s); 0 finding(s)`);
});

test("--list excludes only the root schema from a relocated fixture tree", () => {
  const dir = mkdtempSync(join(tmpdir(), "lm-relocated-"));
  try {
    mkdirSync(join(dir, "schema"));
    writeFileSync(join(dir, "schema", "fixture-v0.1.schema.json"), '{"type":"object"}');
    mkdirSync(join(dir, "other", "schema"), { recursive: true });
    writeFileSync(join(dir, "other", "schema", "fixture-v0.1.schema.json"),
      arithBody([90, 90], 90, 2, { status: "VALID" }).replace("placeholder", "nested-id"));
    writeFileSync(join(dir, "valid.json"),
      arithBody([90, 90], 90, 2, { status: "VALID" }).replace("placeholder", "valid-id"));
    const r = run(["--list", "--fixtures", dir]);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.deepEqual(lines(r.stdout), ["nested-id\tVALID\t-\t-", "valid-id\tVALID\t-\t-"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
