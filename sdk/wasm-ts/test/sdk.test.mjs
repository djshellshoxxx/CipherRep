import assert from "node:assert/strict";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  CipherRepError,
  loadWasm,
  wasmBackend,
  ClientHandle,
  PolicyHandle,
  ERROR_MODEL,
  KNOWN_PROFILES,
  MAX_SAFE_INT,
  checkFreshness,
  checkPolicyBinding,
  conformanceRun,
  evaluatePipeline,
  evaluatePolicy,
  evaluateDiversity,
  evaluateRetention,
  handleRelease,
  init,
  lifecycleApplyEvent,
  lifecycleReplay,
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

assert.equal(wasmBackend(), "unavailable");
assert.throws(() => init({}), (e) => e instanceof CipherRepError && e.code === "CAPABILITY_UNAVAILABLE");
await loadWasm({ moduleOrPath: readFileSync(new URL("../pkg/cipherrep_wasm_bg.wasm", import.meta.url)) });
assert.equal(wasmBackend(), "rust-wasm");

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
  it("fails closed on corrupt WASM in a fresh consumer process", () => {
    const moduleUrl = new URL("../src/index.mjs", import.meta.url).href;
    const script = `import { loadWasm, wasmBackend, init } from ${JSON.stringify(moduleUrl)};
      try { await loadWasm({ moduleOrPath: new Uint8Array([0, 1, 2]) }); process.exit(10); }
      catch (e) { if (e.code !== "CAPABILITY_UNAVAILABLE") process.exit(11); }
      if (wasmBackend() !== "unavailable") process.exit(12);
      try { init({}); process.exit(13); }
      catch (e) { if (e.code !== "CAPABILITY_UNAVAILABLE") process.exit(14); }`;
    const probe = spawnSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8" });
    assert.equal(probe.status, 0, probe.stderr);
  });

  it("keeps the loader error as a non-enumerable cause", () => {
    const moduleUrl = new URL("../src/index.mjs", import.meta.url).href;
    for (const moduleOrPath of ['"/nonexistent/cipherrep.wasm"', "new Uint8Array([0, 1, 2])"]) {
      const script = `import { loadWasm } from ${JSON.stringify(moduleUrl)};
        try { await loadWasm({ moduleOrPath: ${moduleOrPath} }); process.exit(10); }
        catch (e) {
          if (e.code !== "CAPABILITY_UNAVAILABLE" || e.category !== "CAPABILITY_UNAVAILABLE") process.exit(11);
          if (e.message !== "CAPABILITY_UNAVAILABLE [CAPABILITY_UNAVAILABLE]: Rust/WASM artifact is unavailable or could not be initialized") process.exit(12);
          if (!(e.cause instanceof Error)) process.exit(13);
          if (Object.keys(e).includes("cause")) process.exit(14);
        }`;
      const probe = spawnSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8" });
      assert.equal(probe.status, 0, `${moduleOrPath}: ${probe.stderr}`);
    }
  });

  it("rejects fabricated and foreign handles before entering WASM", async () => {
    assert.throws(() => new ClientHandle({}), (e) => e instanceof CipherRepError && e.code === "INVALID_INPUT");
    assert.throws(() => new PolicyHandle({}), (e) => e instanceof CipherRepError && e.code === "INVALID_INPUT");
    const forged = Object.create(ClientHandle.prototype);
    assert.throws(() => negotiateVersion(forged, 1, 0), (e) => e instanceof CipherRepError && e.code === "INVALID_INPUT");
    const h = init(DEFAULT_CONFIG);
    const p = Object.create(PolicyHandle.prototype);
    assert.throws(() => evaluatePolicy(h, p, [90]), (e) => e instanceof CipherRepError && e.code === "INVALID_INPUT");
    const foreignSdk = await import(new URL("../src/index.mjs?foreign", import.meta.url));
    await foreignSdk.loadWasm({ moduleOrPath: readFileSync(new URL("../pkg/cipherrep_wasm_bg.wasm", import.meta.url)) });
    const foreign = foreignSdk.init(DEFAULT_CONFIG);
    assert.throws(() => negotiateVersion(foreign, 1, 0), (e) => e instanceof CipherRepError && e.code === "INVALID_INPUT");
    foreign.free();
    h.free();
    h.free();
    assert.throws(() => loadPolicy(h, SAMPLE_POLICY), (e) => e instanceof CipherRepError && e.code === "INVALID_INPUT");
  });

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
    assert.deepEqual(negotiateVersionClaim(handle, { major: 1, minor: 0 }), { accepted: true, reasonCode: null });
    assert.throws(() => negotiateVersionClaim(handle, { major: 1, minor: 0, criticalFields: null }), (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING");
    // A misspelled or unknown member must not leave the critical-field gate unapplied.
    for (const extra of [{ criticalField: ["must-understand"] }, { criticalFields: [], extra: 1 }]) {
      assert.throws(() => negotiateVersionClaim(handle, { major: 1, minor: 0, ...extra }), (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING");
    }
    assert.deepEqual(negotiateVersionClaim(handle, { major: 1, minor: 0, extra: undefined }), { accepted: true, reasonCode: null });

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

    for (const undecided of [
      { machine: "snapshot", currentState: "collecting", event: "committed" },
      { machine: "presentation", currentState: "requested", event: "generated" },
    ]) {
      assert.throws(
        () => lifecycleApplyEvent(handle, undecided),
        (e) =>
          e instanceof CipherRepError &&
          e.code === "CAPABILITY_UNAVAILABLE" &&
          e.blockedBy.includes("B15")
      );
    }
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

  it("evaluates P10 pipeline with fail-closed precedence and never emits VALID", () => {
    assert.equal(KNOWN_PROFILES.length, 8);
    const handle = init(DEFAULT_CONFIG);
    const policy = loadPolicy(handle, SAMPLE_POLICY);

    const baseInput = {
      version: { major: 1, minor: 0, criticalFields: ["policy-id"] },
      presentedBinding: {
        policyId: "market-trade-v1",
        domainId: "marketplace.trade",
        suiteId: "suite-a",
        audienceId: "verifier-1",
      },
      presentation: {
        issuedAt: 1000,
        expiresAt: 2000,
        snapshotTime: 1450,
        challengeId: "c-new",
      },
      now: 1500,
      lifecycleTraces: [
        { machine: "authorization", events: ["issued", "consumed"] },
        { machine: "contribution", events: ["validated", "included"] },
      ],
      ratings: Array(20).fill(90),
    };

    const ok = evaluatePipeline(handle, policy, baseInput, ["c-old"]);
    assert.equal(ok.status, "CONTINUE");
    assert.equal(ok.reason, null);
    assert.equal(ok.mock, true);
    assert.equal(ok.authorizesClaim, false);
    assert.deepEqual(ok.checksPassed, [
      "version_gate",
      "policy_binding",
      "freshness",
      "lifecycle",
      "mock_r0_arithmetic",
    ]);

    // Encoding error in arithmetic precedes version mismatch
    const badEnc = evaluatePipeline(
      handle,
      policy,
      {
        ...baseInput,
        version: { major: 9, minor: 0, criticalFields: ["policy-id"] },
        ratings: [101, ...Array(19).fill(90)],
      },
      ["c-old"]
    );
    assert.equal(badEnc.status, "INVALID");
    assert.equal(badEnc.reason, "INVALID_ENCODING");

    // Version mismatch precedes policy, freshness, lifecycle, and arithmetic
    const badVer = evaluatePipeline(
      handle,
      policy,
      {
        ...baseInput,
        version: { major: 2, minor: 0, criticalFields: ["policy-id"] },
        now: 2500,
      },
      ["c-new"]
    );
    assert.equal(badVer.status, "UNSUPPORTED");
    assert.equal(badVer.reason, "UNSUPPORTED_VERSION");

    // Lifecycle duplicate authorization precedes arithmetic mismatch
    const badLc = evaluatePipeline(
      handle,
      policy,
      {
        ...baseInput,
        lifecycleTraces: [{ machine: "authorization", events: ["issued", "consumed", "consumed"] }],
        ratings: Array(20).fill(10),
      },
      ["c-old"]
    );
    assert.equal(badLc.status, "INVALID");
    assert.equal(badLc.reason, "DUPLICATE_AUTHORIZATION");

    // Arithmetic failure surfaces when all earlier gates pass
    const lowArith = evaluatePipeline(
      handle,
      policy,
      { ...baseInput, ratings: [...Array(19).fill(90), 89] },
      ["c-old"]
    );
    assert.equal(lowArith.status, "INVALID");
    assert.equal(lowArith.reason, "POLICY_MISMATCH");

    policy.free();
    handle.free();
  });

  it("evaluates CR-COM-001 retention and protects reputation_evidence", () => {
    const handle = init(DEFAULT_CONFIG);

    const before = evaluateRetention(handle, {
      recordClass: "conversational_message",
      policy: { mode: "after_send", ttl: 60 },
      sentAt: 1000,
      readAt: null,
      now: 1059,
      requestedAction: "evaluate",
    });
    assert.deepEqual(before, { status: "CONTINUE", reason: null, state: "retained", mock: true });

    const purgeEarly = evaluateRetention(handle, {
      recordClass: "conversational_message",
      policy: { mode: "after_send", ttl: 60 },
      sentAt: 1000,
      readAt: null,
      now: 1059,
      requestedAction: "purge",
    });
    assert.deepEqual(purgeEarly, { status: "INVALID", reason: "INVALID_TRANSITION", state: null, mock: true });

    const purgeAt = evaluateRetention(handle, {
      recordClass: "conversational_message",
      policy: { mode: "after_send", ttl: 60 },
      sentAt: 1000,
      readAt: null,
      now: 1060,
      requestedAction: "purge",
    });
    assert.deepEqual(purgeAt, { status: "CONTINUE", reason: null, state: "purged", mock: true });

    // Safe-integer boundary (2^53 - 1) + 100 must not lose precision
    const safeBoundary = evaluateRetention(handle, {
      recordClass: "conversational_message",
      policy: { mode: "after_send", ttl: 100 },
      sentAt: MAX_SAFE_INT,
      readAt: null,
      now: MAX_SAFE_INT,
      requestedAction: "evaluate",
    });
    assert.deepEqual(safeBoundary, { status: "CONTINUE", reason: null, state: "retained", mock: true });

    // Reputation evidence protection (CR-COM-001)
    const evKeep = evaluateRetention(handle, {
      recordClass: "reputation_evidence",
      policy: { mode: "no_expiry" },
      sentAt: 1000,
      now: 5000,
      requestedAction: "evaluate",
    });
    assert.deepEqual(evKeep, { status: "CONTINUE", reason: null, state: "retained", mock: true });

    const evExpiry = evaluateRetention(handle, {
      recordClass: "reputation_evidence",
      policy: { mode: "after_send", ttl: 60 },
      sentAt: 1000,
      readAt: null,
      now: 5000,
      requestedAction: "evaluate",
    });
    assert.deepEqual(evExpiry, { status: "INVALID", reason: "POLICY_MISMATCH", state: null, mock: true });

    const evPurge = evaluateRetention(handle, {
      recordClass: "reputation_evidence",
      policy: { mode: "no_expiry" },
      sentAt: 1000,
      readAt: null,
      now: 5000,
      requestedAction: "purge",
    });
    assert.deepEqual(evPurge, { status: "INVALID", reason: "POLICY_MISMATCH", state: null, mock: true });

    handle.free();
  });

  it("matches all 177 checked-in conformance fixtures identically", () => {
    const files = [...walkFixtures(FIXTURES_DIR)];
    assert.equal(files.length, 177);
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

  it("matches the Rust SDK's 127-container JSON nesting boundary", () => {
    const nested = (leaf) => '{"a":['.repeat(63) + leaf + ']}'.repeat(63);
    assert.doesNotThrow(() => parseStrictIJson(nested('["[{}]"]')));
    for (const leaf of ["[[]]", '{"b":{}}']) {
      assert.throws(
        () => parseStrictIJson(nested(leaf)),
        (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING"
      );
    }
  });

  it("rejects deeply nested JSON without RangeError and rejects -0 (AUD-009)", () => {
    const deepArrays = "[".repeat(20000) + "]".repeat(20000);
    assert.throws(
      () => parseStrictIJson(deepArrays),
      (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING"
    );
    const deepObjects = '{"a":'.repeat(500) + "1" + "}".repeat(500);
    assert.throws(
      () => parseStrictIJson(deepObjects),
      (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING"
    );

    assert.throws(
      () => parseStrictIJson('{"threshold":-0}'),
      (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING"
    );
    const handle = init(DEFAULT_CONFIG);
    assert.throws(
      () =>
        loadPolicy(
          handle,
          '{"policy_id":"p","domain_id":"d","audience_id":"a","allowed_suites":["s"],"threshold":-0,"minimum_count":1,"max_snapshot_age":10}'
        ),
      (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING"
    );
    const negZeroFixture =
      '{"fixture_id":"neg-zero","profile":"R0-arithmetic","input":{"ratings":[-0],"threshold":0,"minimum_count":1}}';
    const r = conformanceRun(handle, "R0-arithmetic", negZeroFixture);
    assert.equal(r.status, "INVALID");
    assert.equal(r.reason, "INVALID_ENCODING");
    handle.free();
  });

  it("enforces UTF-8 byte length limits and seenChallenges maxListLength (AUD-007, AUD-009)", () => {
    // 10 UTF-16 code units of U+20AC ('€') = 30 UTF-8 bytes
    const tiny = init({
      supportedMajor: 1,
      knownCriticalFields: [],
      capabilities: ["clock"],
      limits: { maxInputBytes: 20, maxListLength: 2 },
    });
    assert.throws(
      () =>
        lifecycleApplyEvent(tiny, {
          machine: "authorization",
          currentState: "€".repeat(10),
          event: "issued",
        }),
      (e) => e instanceof CipherRepError && e.code === "INVALID_INPUT"
    );
    assert.throws(
      () => loadPolicy(tiny, '{"a":"' + "€".repeat(10) + '"}'),
      (e) => e instanceof CipherRepError && e.code === "INVALID_INPUT"
    );
    tiny.free();

    const smallList = init({
      supportedMajor: 1,
      knownCriticalFields: ["policy-id"],
      capabilities: ["clock"],
      limits: { maxInputBytes: 4096, maxListLength: 2 },
    });
    const policy = loadPolicy(smallList, SAMPLE_POLICY);
    assert.throws(
      () =>
        checkFreshness(
          smallList,
          policy,
          { issuedAt: 100, expiresAt: 200, snapshotTime: 120, challengeId: "c-new" },
          150,
          ["c-1", "c-2", "c-3"]
        ),
      (e) => e instanceof CipherRepError && e.code === "INVALID_INPUT"
    );
    policy.free();
    smallList.free();
  });

  it("rejects lone UTF-16 surrogates across all string-accepting APIs (AUD-009)", () => {
    const lone = "bad\uD800str";
    assert.throws(
      () =>
        init({
          supportedMajor: 1,
          knownCriticalFields: [lone],
          capabilities: [],
          limits: { maxInputBytes: 4096, maxListLength: 10 },
        }),
      (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING"
    );
    const handle = init(DEFAULT_CONFIG);
    const policy = loadPolicy(handle, SAMPLE_POLICY);

    assert.throws(
      () => negotiateVersion(handle, 1, 0, [lone]),
      (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING"
    );

    const badBind = checkPolicyBinding(handle, policy, {
      policyId: lone,
      domainId: "marketplace.trade",
      suiteId: "suite-a",
      audienceId: "verifier-1",
    });
    assert.equal(badBind.status, "INVALID");
    assert.equal(badBind.reason, "INVALID_ENCODING");

    const badFresh = checkFreshness(
      handle,
      policy,
      { issuedAt: 1000, expiresAt: 2000, snapshotTime: 1450, challengeId: lone },
      1500,
      ["c-old"]
    );
    assert.equal(badFresh.status, "INVALID");
    assert.equal(badFresh.reason, "INVALID_ENCODING");

    const badSeen = checkFreshness(
      handle,
      policy,
      { issuedAt: 1000, expiresAt: 2000, snapshotTime: 1450, challengeId: "c-new" },
      1500,
      [lone]
    );
    assert.equal(badSeen.status, "INVALID");
    assert.equal(badSeen.reason, "INVALID_ENCODING");

    assert.throws(
      () =>
        lifecycleApplyEvent(handle, {
          machine: "authorization",
          currentState: lone,
          event: "issued",
        }),
      (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING"
    );

    const badPipe = evaluatePipeline(
      handle,
      policy,
      {
        version: { major: 1, minor: 0, criticalFields: [lone] },
        presentedBinding: {
          policyId: "market-trade-v1",
          domainId: "marketplace.trade",
          suiteId: "suite-a",
          audienceId: "verifier-1",
        },
        presentation: { issuedAt: 1000, expiresAt: 2000, snapshotTime: 1450, challengeId: "c-new" },
        now: 1500,
        ratings: Array(20).fill(90),
      },
      ["c-old"]
    );
    assert.equal(badPipe.status, "INVALID");
    assert.equal(badPipe.reason, "INVALID_ENCODING");

    const badRet = evaluateRetention(handle, {
      recordClass: lone,
      policy: { mode: "no_expiry" },
      sentAt: 1000,
      now: 1500,
      requestedAction: "evaluate",
    });
    assert.equal(badRet.status, "INVALID");
    assert.equal(badRet.reason, "INVALID_ENCODING");

    policy.free();
    handle.free();
  });

  it("enforces P06 required message.critical and conformance_run contract checks (AUD-010, AUD-015)", () => {
    const handle = init({
      supportedMajor: 1,
      knownCriticalFields: [],
      capabilities: [],
      limits: { maxInputBytes: 4096, maxListLength: 2 },
    });

    const missingCrit = JSON.stringify({
      fixture_id: "p06-missing-crit",
      profile: "P06-version-gate",
      kind: "version-gate-mock",
      input: { local: { major: 1, known_critical: [] }, message: { major: 1, minor: 0 } },
    });
    const res = conformanceRun(handle, "P06-version-gate", missingCrit);
    assert.equal(res.status, "INVALID");
    assert.equal(res.reason, "INVALID_ENCODING");

    // Missing fixture_id rejected
    assert.throws(
      () =>
        conformanceRun(
          handle,
          "R0-arithmetic",
          JSON.stringify({ profile: "R0-arithmetic", input: { ratings: [90], threshold: 80, minimum_count: 1 } })
        ),
      (e) => e instanceof CipherRepError && e.code === "INVALID_INPUT"
    );

    // Mismatched kind rejected
    assert.throws(
      () =>
        conformanceRun(
          handle,
          "R0-arithmetic",
          JSON.stringify({
            fixture_id: "bad-kind",
            profile: "R0-arithmetic",
            kind: "freshness-mock",
            input: { ratings: [90], threshold: 80, minimum_count: 1 },
          })
        ),
      (e) => e instanceof CipherRepError && e.code === "INVALID_INPUT"
    );

    // Exceeding maxListLength inside fixture rejected
    assert.throws(
      () =>
        conformanceRun(
          handle,
          "R0-arithmetic",
          JSON.stringify({
            fixture_id: "too-many-ratings",
            profile: "R0-arithmetic",
            kind: "arithmetic-mock",
            input: { ratings: [90, 90, 90], threshold: 80, minimum_count: 1 },
          })
        ),
      (e) => e instanceof CipherRepError && e.code === "INVALID_INPUT"
    );

    handle.free();
  });
});

describe("typed P11 diversity evaluation", () => {
  const camel = (s) => s.replace(/_([a-z])/g, (_, c) => c.toUpperCase());
  const keys = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [camel(k), v]));

  it("matches all 22 diversity fixtures and never authorizes a claim", () => {
    const dir = join(FIXTURES_DIR, "diversity");
    const handle = init(DEFAULT_CONFIG);
    let ran = 0;
    for (const name of readdirSync(dir)) {
      const { fixture_id: id, input, expected } = JSON.parse(readFileSync(join(dir, name), "utf8"));
      const res = evaluateDiversity(handle, {
        contributions: Array.isArray(input.contributions) ? input.contributions.map(keys) : input.contributions,
        policy: keys(input.policy),
      });
      assert.deepEqual([res.status, res.reason, res.mock], [expected.status, expected.reason ?? null, true], id);
      ran += 1;
    }
    assert.equal(ran, 22);
    handle.free();
  });

  it("reports integer metrics and enforces the list limit", () => {
    const row = (counterpartyId, rating) => ({ counterpartyId, rating, provenance: "native" });
    const input = {
      contributions: [row("cp-a", 90), row("cp-a", 90), row("cp-b", 0)],
      policy: {
        minUniqueCounterparties: 2, repeatK: 2, minRepeatCounterparties: 1,
        perCounterpartyCap: 1, minSaturatedDepth: 2, minTotalRatings: 3,
      },
    };
    const handle = init(DEFAULT_CONFIG);
    const res = evaluateDiversity(handle, input);
    assert.deepEqual(
      [res.uniqueCounterparties, res.repeatCounterparties, res.saturatedDepth, res.totalRatings],
      [2, 1, 2, 3],
    );
    handle.free();
    const tight = init({
      supportedMajor: 1, knownCriticalFields: [], capabilities: [],
      limits: { maxInputBytes: 64, maxListLength: 1 },
    });
    assert.throws(() => evaluateDiversity(tight, input), (e) => e.code === "INVALID_INPUT");
    tight.free();
  });
});

describe("lifecycle replay through the Rust facade", () => {
  it("matches the P05 authorization and contribution fixtures", () => {
    const dir = join(FIXTURES_DIR, "lifecycle");
    const handle = init(DEFAULT_CONFIG);
    let ran = 0;
    for (const name of readdirSync(dir)) {
      const { fixture_id: id, input, expected } = JSON.parse(readFileSync(join(dir, name), "utf8"));
      if (input.machine !== "authorization" && input.machine !== "contribution") continue;
      if (id === "life-unknown-member") continue; // a typed call has no place for an extra member
      if (!Array.isArray(input.events)) {
        // Not expressible as a typed call: rejected like any other bad field type.
        assert.throws(() => lifecycleReplay(handle, input.machine, input.events), (e) => e.code === expected.reason, id);
        ran += 1;
        continue;
      }
      assert.deepEqual(
        lifecycleReplay(handle, input.machine, input.events),
        { status: expected.status, reason: expected.reason ?? null, finalState: expected.final_state ?? null },
        id,
      );
      ran += 1;
    }
    assert.equal(ran, 20);
    assert.equal(lifecycleReplay(handle, "authorization", []).finalState, "created");
    assert.equal(
      lifecycleReplay(handle, "authorization", ["issued", "consumed", "consumed"]).reason,
      "DUPLICATE_AUTHORIZATION",
    );
    handle.free();
  });

  it("fails closed for blocked machines and over-limit or unknown input", () => {
    const handle = init(DEFAULT_CONFIG);
    for (const machine of ["snapshot", "presentation"]) {
      assert.throws(
        () => lifecycleReplay(handle, machine, []),
        (e) => e instanceof CipherRepError && e.code === "CAPABILITY_UNAVAILABLE" &&
          e.blockedBy.length === 1 && e.blockedBy[0] === "B15",
      );
    }
    assert.throws(() => lifecycleReplay(handle, "unknown", []), (e) => e.code === "INVALID_INPUT");
    assert.throws(() => lifecycleReplay(handle, "authorization"), (e) => e.code === "INVALID_ENCODING");
    handle.free();
    const tight = init({ ...DEFAULT_CONFIG, limits: { maxInputBytes: 4096, maxListLength: 2 } });
    for (const events of [["issued", "consumed", "consumed"], ["issued", 1, 2]]) {
      assert.throws(() => lifecycleReplay(tight, "authorization", events), (e) => e.code === "INVALID_INPUT");
    }
    tight.free();
  });
});

describe("binding decode limits", () => {
  const limited = (maxInputBytes, maxListLength) => init({
    supportedMajor: 1, knownCriticalFields: [], capabilities: [],
    limits: { maxInputBytes, maxListLength },
  });
  const invalidInput = (e) => e instanceof CipherRepError && e.code === "INVALID_INPUT";

  it("rejects ttl under no_expiry unless absent, null, or zero", () => {
    const handle = init(DEFAULT_CONFIG);
    const run = (ttl) => evaluateRetention(handle, {
      recordClass: "conversational_message", policy: { mode: "no_expiry", ttl },
      sentAt: 1, now: 2, requestedAction: "evaluate",
    });
    for (const ttl of [undefined, null, 0]) assert.equal(run(ttl).state, "retained", String(ttl));
    for (const ttl of [5, -1, "x", false, NaN, Infinity]) {
      assert.deepEqual(run(ttl), { status: "INVALID", reason: "INVALID_ENCODING", state: null, mock: true }, String(ttl));
    }
    handle.free();
  });

  it("does not read NaN or Infinity as an absent value", () => {
    const handle = init(DEFAULT_CONFIG);
    const run = (readAt) => evaluateRetention(handle, {
      recordClass: "conversational_message", policy: { mode: "after_read", ttl: 10 },
      sentAt: 100, readAt, now: 500, requestedAction: "evaluate",
    });
    assert.equal(run(null).state, "retained");
    assert.equal(run(200).state, "expired_purge_eligible");
    for (const readAt of [NaN, Infinity, -Infinity, "200"]) {
      assert.deepEqual(run(readAt), { status: "INVALID", reason: "INVALID_ENCODING", state: null, mock: true }, String(readAt));
    }
    handle.free();
  });

  it("refuses NaN and Infinity where text is expected", () => {
    const handle = init(DEFAULT_CONFIG);
    const policy = loadPolicy(handle, SAMPLE_POLICY);
    const refused = (call) => {
      let answer;
      try { answer = call(); } catch (error) { return error instanceof CipherRepError; }
      return answer.status === "INVALID" || answer.accepted === false;
    };
    const presentation = { issuedAt: 1000, expiresAt: 2000, snapshotTime: 1450, challengeId: "c-1" };
    const row = { counterpartyId: "cp-a", rating: 90, provenance: "native" };
    const limits = { minUniqueCounterparties: 1, repeatK: 2, minRepeatCounterparties: 0, perCounterpartyCap: 1, minSaturatedDepth: 1, minTotalRatings: 1 };
    assert.equal(refused(() => checkFreshness(handle, policy, presentation, 1500, [])), false);
    assert.equal(refused(() => evaluateDiversity(handle, { contributions: [row], policy: limits })), false);
    for (const bad of [NaN, Infinity]) {
      for (const [name, call] of Object.entries({
        challengeId: () => checkFreshness(handle, policy, { ...presentation, challengeId: bad }, 1500, []),
        seenChallenges: () => checkFreshness(handle, policy, presentation, 1500, [bad]),
        counterpartyId: () => evaluateDiversity(handle, { contributions: [{ ...row, counterpartyId: bad }], policy: limits }),
        capabilities: () => init({ ...DEFAULT_CONFIG, capabilities: [bad] }),
        knownCriticalFields: () => init({ ...DEFAULT_CONFIG, knownCriticalFields: [bad] }),
      })) assert.ok(refused(call), `${name}: ${bad}`);
    }
    policy.free();
    handle.free();
  });

  it("judges an optional member that JSON would leave out", () => {
    const handle = init(DEFAULT_CONFIG);
    const policy = loadPolicy(handle, SAMPLE_POLICY);
    const pipeline = (input) => evaluatePipeline(handle, policy, input).status;
    const retention = (input) => evaluateRetention(handle, input).state;
    const config = (input) => { init(input).free(); return "made"; };
    const request = {
      version: { major: 1, minor: 0, criticalFields: [] },
      presentedBinding: { policyId: "market-trade-v1", domainId: "marketplace.trade", suiteId: "suite-a", audienceId: "verifier-1" },
      presentation: { issuedAt: 1000, expiresAt: 2000, snapshotTime: 1450, challengeId: "c-1" },
      now: 1500,
      ratings: Array(20).fill(95),
    };
    const message = { recordClass: "conversational_message", sentAt: 0, now: 100, requestedAction: "evaluate" };
    const attempt = (call, input) => { try { return call(input); } catch (error) { return error.code; } };

    // name: [call, input without the member, path of its object, a value that must be judged]
    const optional = {
      knownCriticalFields: [config, { supportedMajor: 1, capabilities: [], limits: DEFAULT_CONFIG.limits }, [], [7]],
      lifecycleTraces: [pipeline, request, [], [{ machine: "authorization", events: ["issued", "consumed", "consumed"] }]],
      readAt: [retention, { ...message, policy: { mode: "after_read", ttl: 1 } }, [], 5],
      ttl: [retention, { ...message, policy: { mode: "no_expiry" } }, ["policy"], 5],
    };
    const place = (input, path, make) => (path.length ? { ...input, [path[0]]: make(input[path[0]]) } : make(input));
    for (const [name, [call, input, path, value]] of Object.entries(optional)) {
      const run = (make) => attempt(call, place(input, path, make));
      const judged = run((o) => ({ ...o, [name]: value }));
      assert.notEqual(judged, run((o) => o), name);
      class Getter { constructor(o) { Object.assign(this, o); } get [name]() { return value; } }
      assert.equal(run((o) => new Getter(o)), judged, `${name} from a getter`);
      assert.equal(run((o) => Object.assign(Object.create({ [name]: value }), o)), judged, `${name} inherited`);
      assert.equal(run((o) => Object.defineProperty({ ...o }, name, { value })), judged, `${name} not enumerable`);
      // A toJSON method decides what is sent, and it is asked once.
      const renamed = (o) => ({ ...o, other: value, toJSON() { const { other, ...rest } = this; return { ...rest, [name]: other }; } });
      assert.equal(run(renamed), judged, `${name} from toJSON`);
      class Hidden { #o; constructor(o) { this.#o = o; } toJSON() { return { ...this.#o, [name]: value }; } }
      assert.equal(run((o) => new Hidden(o)), judged, `${name} from a class with toJSON`);
      const refused = run((o) => ({ ...o, [name]: false }));
      for (const wrong of [() => value, Symbol(name), new Date("x"), new Number(NaN)]) {
        assert.equal(run((o) => ({ ...o, [name]: wrong })), refused, `${name}: ${String(wrong)}`);
      }
      // Members that are not data stay ignored, and an absent member stays absent.
      assert.equal(run((o) => ({ ...o, [name]: undefined, helper: () => value })), run((o) => o), name);
    }

    assert.equal(evaluateRetention(handle, Object.assign(() => 1, { ...message, readAt: 5, policy: { mode: "no_expiry" } })).status, "INVALID");
    // Both optional members of one request are read.
    class Ttl { mode = "no_expiry"; get ttl() { return 5; } }
    assert.equal(evaluateRetention(handle, { ...message, readAt: 5, policy: new Ttl() }).reason, "INVALID_ENCODING");
    // toJSON gets the member name, so a value that is lost only under that name is refused too.
    const twice = [{ machine: "authorization", events: ["issued", "consumed", "consumed"] }];
    const lifecycleTraces = { toJSON: (key) => (key === "" ? twice : undefined) };
    assert.equal(evaluatePipeline(handle, policy, { ...request, lifecycleTraces }).reason, "INVALID_ENCODING");

    // The names mean nothing in another place, so a method or getter there stays ignored.
    const elsewhere = { ...message, policy: { mode: "no_expiry" }, ttl: () => 1, lifecycleTraces: () => 1 };
    assert.equal(retention(elsewhere), "retained");
    class Policy { mode = "no_expiry"; readAt() { return 1; } get lifecycleTraces() { return 1; } }
    assert.equal(retention({ ...message, policy: new Policy() }), "retained");

    // Every other member is required: a request without it is malformed, whatever the verdict would
    // be. A new optional member in these requests fails here until index.mjs lists it.
    const reason = (call, input) => { try { return call(input).reason; } catch (error) { return error.code; } };
    const full = [
      [(input) => { init(input).free(); return { reason: null }; }, { ...DEFAULT_CONFIG, knownCriticalFields: [] }, "INVALID_INPUT"],
      [(input) => evaluatePipeline(handle, policy, input), { ...request, lifecycleTraces: [{ machine: "authorization", events: ["issued"] }] }],
      [(input) => evaluateRetention(handle, input), { ...message, readAt: 5, policy: { mode: "no_expiry", ttl: 0 } }],
      [(input) => checkPolicyBinding(handle, policy, input), request.presentedBinding],
      [(input) => checkFreshness(handle, policy, input, 1500, []), request.presentation],
      [(input) => { lifecycleApplyEvent(handle, input); return { reason: null }; }, { machine: "authorization", currentState: "issued", event: "consumed" }],
      [(input) => evaluateDiversity(handle, input), {
        contributions: [{ counterpartyId: "cp-a", rating: 90, provenance: "native" }],
        policy: { minUniqueCounterparties: 1, repeatK: 2, minRepeatCounterparties: 0, perCounterpartyCap: 1, minSaturatedDepth: 1, minTotalRatings: 1 },
      }],
    ];
    const free = new Set();
    for (const [call, input, malformed = "INVALID_ENCODING"] of full) {
      const copy = structuredClone(input);
      assert.equal(reason(call, copy), null, JSON.stringify(input));
      const visit = (node) => {
        for (const key of Object.keys(node)) {
          const value = node[key];
          if (!Array.isArray(node)) {
            delete node[key];
            if (reason(call, copy) !== malformed) free.add(key);
            node[key] = value;
          }
          if (value && typeof value === "object") visit(value);
        }
      };
      visit(copy);
    }
    assert.deepEqual([...free].sort(), Object.keys(optional));
    // The list arguments are required by Rust too, so a dropped one is refused.
    const list = () => [];
    assert.equal(checkFreshness(handle, policy, request.presentation, 1500, list).reason, "INVALID_ENCODING");
    assert.equal(evaluatePipeline(handle, policy, request, list).reason, "INVALID_ENCODING");
    assert.equal(reason(() => negotiateVersion(handle, 1, 0, list)), "INVALID_ENCODING");
    assert.equal(reason(() => lifecycleReplay(handle, "authorization", list)), "INVALID_ENCODING");
    policy.free();
    handle.free();
  });

  it("applies the list limit before decoding diversity rows", () => {
    const handle = limited(4096, 1);
    const good = { counterpartyId: "cp-a", rating: 90, provenance: "native" };
    for (const bad of [{ ...good, provenance: "bogus" }, { ...good, rating: 1.5 }, null]) {
      assert.throws(() => evaluateDiversity(handle, { contributions: [good, bad], policy: {} }), invalidInput);
    }
    handle.free();
  });

  it("refuses an oversized request before decoding, except on blocked operations", () => {
    const handle = limited(8, 1);
    const policyHost = init(DEFAULT_CONFIG);
    const policy = loadPolicy(policyHost, SAMPLE_POLICY);
    const huge = "x".repeat(8 * 9 + 128 + 4096);
    assert.throws(() => negotiateVersion(handle, 1, 0, [huge]), invalidInput);
    assert.throws(() => lifecycleReplay(handle, "authorization", [huge]), invalidInput);
    assert.throws(() => evaluateRetention(handle, { recordClass: huge }), invalidInput);
    assert.throws(() => evaluateDiversity(handle, { contributions: [], policy: huge }), invalidInput);
    assert.throws(() => checkPolicyBinding(handle, policy, { policyId: huge }), invalidInput);
    const unavailable = (e) => e.code === "CAPABILITY_UNAVAILABLE";
    assert.throws(() => validateCredential(handle, { credentialBytes: huge }), unavailable);
    assert.throws(() => verifyPresentation(handle, policy, huge), unavailable);
    policy.free();
    policyHost.free();
    handle.free();
  });

  it("does not let the transport bound refuse numeric lists within maxListLength", () => {
    const handle = limited(1, 10_000);
    const policyHost = init(DEFAULT_CONFIG);
    const policy = loadPolicy(policyHost, SAMPLE_POLICY);
    assert.equal(evaluatePolicy(handle, policy, Array(10_000).fill(100)).status, "VALID");
    policy.free();
    policyHost.free();
    handle.free();
  });

  it("enforces maxInputBytes before BOM and lone-surrogate checks on string payloads", () => {
    const tiny = limited(20, 4);
    const invalidEncoding = (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING";
    try {
      // Fast-path (UTF-16 length > maxInputBytes) and multibyte (UTF-16 length <= maxInputBytes, UTF-8 > maxInputBytes)
      for (const oversized of [
        "\uFEFF" + "a".repeat(25),
        "\uFEFF" + "€".repeat(7),
        "\uD800" + "a".repeat(25),
        "a".repeat(25) + "\uD800",
        "\uD800" + "€".repeat(7),
        "€".repeat(7) + "\uD800",
      ]) {
        assert.throws(() => loadPolicy(tiny, oversized), invalidInput);
        assert.throws(() => conformanceRun(tiny, "R0-arithmetic", oversized), invalidInput);
      }
      // Within maxInputBytes, BOM and lone surrogates still fail with INVALID_ENCODING.
      assert.throws(() => loadPolicy(tiny, "\uFEFF{}"), invalidEncoding);
      assert.throws(() => loadPolicy(tiny, '{"a":"\uD800"}'), invalidEncoding);
    } finally {
      tiny.free();
    }
  });

  it("matches Rust profile limit and BOM precedence in conformanceRun", () => {
    const handle = init(DEFAULT_CONFIG);
    const tiny = limited(16, 4);
    const invalidEncoding = (e) => e instanceof CipherRepError && e.code === "INVALID_ENCODING";
    const unavailable = (e) => e instanceof CipherRepError && e.code === "CAPABILITY_UNAVAILABLE";
    const withProfile = JSON.stringify({
      fixture_id: "bom-prof-mismatch",
      profile: "R0-arithmetic",
      input: { ratings: [90], threshold: 80, minimum_count: 1 },
    });
    const withoutProfile = JSON.stringify({
      fixture_id: "bom-prof-unknown",
      input: { ratings: [90], threshold: 80, minimum_count: 1 },
    });
    try {
      // Oversized profile (including BOM/surrogate/multibyte) fails with INVALID_INPUT.
      for (const bigProfile of [
        "x".repeat(17),
        "\uFEFF" + "x".repeat(14),
        "\uD800" + "x".repeat(14),
        "€".repeat(6),
      ]) {
        assert.throws(() => conformanceRun(tiny, bigProfile, "{}"), invalidInput);
      }
      // Valid UTF-8 profile starting with BOM reaches Rust profile matching/lookup.
      assert.throws(() => conformanceRun(handle, "\uFEFFR0-arithmetic", withProfile), invalidInput);
      assert.throws(() => conformanceRun(handle, "\uFEFFR0-arithmetic", withoutProfile), unavailable);
      // Lone surrogate within byte budget still fails closed with INVALID_ENCODING.
      assert.throws(() => conformanceRun(handle, "R0-\uD800", withProfile), invalidEncoding);
    } finally {
      tiny.free();
      handle.free();
    }
  });

  it("rejects array claims as INVALID_INPUT in negotiateVersionClaim", () => {
    const handle = init(DEFAULT_CONFIG);
    try {
      for (const bad of [[], [1, 0], null, undefined, "1.0", 42]) {
        assert.throws(() => negotiateVersionClaim(handle, bad), invalidInput);
      }
    } finally {
      handle.free();
    }
  });
});
