import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  CipherRepError,
  ERROR_MODEL,
  MAX_SAFE_INT,
  checkFreshness,
  checkPolicyBinding,
  conformanceRun,
  evaluatePolicy,
  handleRelease,
  init,
  lifecycleApplyEvent,
  loadPolicy,
  negotiateVersion,
  negotiateVersionClaim,
  parseStrictIJson,
  validateCredential,
  verifyPresentation,
} from "../src/index.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..", "..", "..");
const FIXTURES_DIR = join(REPO_ROOT, "tests", "fixtures");

const DEFAULT_CONFIG = {
  supportedMajor: 1,
  knownCriticalFields: ["policy-id", "audience"],
  capabilities: ["clock", "storage"],
  limits: { maxInputBytes: 1024 * 1024, maxListLength: 10_000 },
};

const SAMPLE_POLICY = JSON.stringify({
  policy_id: "market-trade-v1",
  domain_id: "marketplace.trade",
  audience_id: "verifier-1",
  allowed_suites: ["suite-a", "suite-b"],
  threshold: 90,
  minimum_count: 20,
  max_snapshot_age: 100,
  protocol_major: 1,
});

function* walkFixtures(dir) {
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (name === "schema") continue;
      yield* walkFixtures(p);
    } else if (name.endsWith(".json")) {
      yield p;
    }
  }
}

describe("CipherRep WASM/TS SDK v0", () => {
  it("matches all 22 error codes and categories from contract.v0.json", () => {
    const contract = JSON.parse(
      readFileSync(join(REPO_ROOT, "sdk", "contracts", "contract.v0.json"), "utf-8")
    );
    const expected = contract.errorModel.codes;
    assert.equal(ERROR_MODEL.length, 22);
    assert.equal(expected.length, 22);
    for (let i = 0; i < 22; i++) {
      assert.equal(ERROR_MODEL[i].code, expected[i].code);
      assert.equal(ERROR_MODEL[i].category, expected[i].category);
      assert.equal(ERROR_MODEL[i].verifierStatus, expected[i].verifierStatus);
      assert.equal(ERROR_MODEL[i].proposed, expected[i].proposed);
    }
  });

  it("enforces strict I-JSON parsing (duplicate keys, BOM, UTF-8, lone surrogates, safe ints)", () => {
    assert.throws(() => parseStrictIJson('{"a":1,"a":2}'), (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING");
    assert.throws(() => parseStrictIJson("\uFEFF{}"), (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING");
    assert.throws(() => parseStrictIJson(new Uint8Array([0xff, 0xfe])), (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING");
    assert.throws(() => parseStrictIJson('"\\uD800"'), (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING");
    assert.throws(() => parseStrictIJson("9007199254740992"), (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING");
    assert.throws(() => parseStrictIJson("1.0"), (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING");
    assert.deepEqual(parseStrictIJson('{"ok":9007199254740991}'), { ok: MAX_SAFE_INT });
  });

  it("enforces handle lifetime and rejects use after free", () => {
    const handle = init(DEFAULT_CONFIG);
    const res = negotiateVersion(handle, 1, 5, ["policy-id"]);
    assert.equal(res.status, "CONTINUE");
    assert.equal(res.reason, null);
    assert.equal(res.authorizesClaim, false);

    const claim = negotiateVersionClaim(handle, { major: 1, minor: 2, criticalFields: ["audience"] });
    assert.deepEqual(claim, { accepted: true, reasonCode: null });

    handleRelease(handle);
    assert.throws(() => negotiateVersion(handle, 1, 0, []), (e) => e instanceof CipherRepError && e.code === "INVALID_INPUT");
  });

  it("evaluates policy, binding, and freshness cleanly", () => {
    const handle = init(DEFAULT_CONFIG);
    const policy = loadPolicy(handle, SAMPLE_POLICY);
    assert.equal(policy.policyId, "market-trade-v1");

    const pass = evaluatePolicy(handle, policy, Array(20).fill(90));
    assert.equal(pass.status, "VALID");
    assert.equal(pass.mock, true);
    assert.equal(pass.authorizesClaim, false);

    const fail = evaluatePolicy(handle, policy, [...Array(19).fill(90), 89]);
    assert.equal(fail.status, "INVALID");
    assert.equal(fail.reason, "POLICY_MISMATCH");

    const bindOk = checkPolicyBinding(handle, policy, {
      policyId: "market-trade-v1",
      domainId: "marketplace.trade",
      suiteId: "suite-a",
      audienceId: "verifier-1",
    });
    assert.equal(bindOk.status, "CONTINUE");

    const bindSuite = checkPolicyBinding(handle, policy, {
      policyId: "market-trade-v1",
      domainId: "marketplace.trade",
      suiteId: "suite-z",
      audienceId: "verifier-1",
    });
    assert.equal(bindSuite.status, "UNSUPPORTED");
    assert.equal(bindSuite.reason, "UNSUPPORTED_SUITE");

    const freshOk = checkFreshness(
      handle,
      policy,
      { issuedAt: 1000, expiresAt: 2000, snapshotTime: 1450, challengeId: "c-new" },
      1500,
      ["c-old"]
    );
    assert.equal(freshOk.status, "CONTINUE");

    const expired = checkFreshness(
      handle,
      policy,
      { issuedAt: 1000, expiresAt: 2000, snapshotTime: 1450, challengeId: "c-new" },
      2000,
      ["c-old"]
    );
    assert.equal(expired.status, "STALE");
    assert.equal(expired.reason, "EXPIRED_PRESENTATION");

    policy.free();
    assert.throws(() => evaluatePolicy(handle, policy, [90]), (e) => e instanceof CipherRepError && e.code === "INVALID_INPUT");
    handle.free();
  });

  it("handles lifecycle transitions and double consume per contract v0", () => {
    const handle = init(DEFAULT_CONFIG);
    const s1 = lifecycleApplyEvent(handle, {
      machine: "authorization",
      currentState: "created",
      event: "issued",
    });
    assert.deepEqual(s1, { nextState: "issued", idempotentReplay: false });

    assert.throws(
      () =>
        lifecycleApplyEvent(handle, {
          machine: "authorization",
          currentState: "consumed",
          event: "consumed",
        }),
      (e) =>
        e instanceof CipherRepError &&
        e.code === "AUTHORIZATION_ALREADY_CONSUMED" &&
        e.category === "CONFLICT"
    );

    const snap = lifecycleApplyEvent(handle, {
      machine: "snapshot",
      currentState: "collecting",
      event: "committed",
    });
    assert.equal(snap.nextState, "committed");
    handle.free();
  });

  it("fails closed on blocked D3/D4 operations (verifyPresentation, validateCredential)", () => {
    const handle = init(DEFAULT_CONFIG);
    const policy = loadPolicy(handle, SAMPLE_POLICY);
    assert.throws(
      () =>
        verifyPresentation(handle, policy, {
          presentation: new Uint8Array([1, 2, 3]),
          challenge: new Uint8Array([4, 5]),
          audience: "verifier-1",
          snapshot: { snapshotId: "snap-1", epoch: 1, policyVersion: "v1" },
          nowUnixSeconds: 1700000000,
        }),
      (e) =>
        e instanceof CipherRepError &&
        e.code === "CAPABILITY_UNAVAILABLE" &&
        e.category === "CAPABILITY_UNAVAILABLE" &&
        e.blockedBy.includes("D3") &&
        e.blockedBy.includes("D4")
    );

    assert.throws(
      () => validateCredential(handle, { credentialBytes: new Uint8Array([9, 8, 7]) }),
      (e) =>
        e instanceof CipherRepError &&
        e.code === "CAPABILITY_UNAVAILABLE" &&
        e.blockedBy.includes("D3") &&
        e.blockedBy.includes("D4")
    );

    policy.free();
    handle.free();
  });

  it("matches all 107 checked-in conformance fixtures identically", () => {
    const files = [...walkFixtures(FIXTURES_DIR)];
    assert.equal(files.length, 107);
    const handle = init(DEFAULT_CONFIG);
    for (const file of files) {
      const bytes = readFileSync(file);
      const raw = JSON.parse(bytes.toString("utf-8"));
      const got = conformanceRun(handle, raw.profile, bytes);
      assert.equal(got.fixtureId, raw.fixture_id, file);
      assert.equal(got.status, raw.expected.status, file);
      assert.equal(got.reason, raw.expected.reason ?? null, file);
      assert.equal(got.finalState, raw.expected.final_state ?? null, file);
    }
    handle.free();
  });
});
