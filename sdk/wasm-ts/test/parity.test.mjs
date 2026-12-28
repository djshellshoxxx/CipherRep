/**
 * Runs tests/sdk-parity/vectors.json through the WASM/TypeScript binding. An unknown
 * op or member fails the run. The last block covers inputs that only untyped
 * JavaScript can send.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import {
  CipherRepError,
  checkFreshness,
  checkPolicyBinding,
  evaluateDiversity,
  evaluatePipeline,
  evaluatePolicy,
  evaluateRetention,
  init,
  lifecycleApplyEvent,
  lifecycleReplay,
  loadPolicy,
  loadWasm,
  negotiateVersion,
  validateCredential,
  verifyPresentation,
} from "../src/index.mjs";

await loadWasm({ moduleOrPath: readFileSync(new URL("../pkg/cipherrep_wasm_bg.wasm", import.meta.url)) });

const FILE = JSON.parse(readFileSync(new URL("../../../tests/sdk-parity/vectors.json", import.meta.url), "utf8"));

function members(value, allowed) {
  for (const key of Object.keys(value)) assert.ok(allowed.includes(key), `unknown member ${key}`);
  return value;
}

function client(config) {
  const { supportedMajor, knownCriticalFields, capabilities, maxInputBytes, maxListLength } = members(config, [
    "supportedMajor", "knownCriticalFields", "capabilities", "maxInputBytes", "maxListLength",
  ]);
  return init({ supportedMajor, knownCriticalFields, capabilities, limits: { maxInputBytes, maxListLength } });
}

// Loaded with a generous client, so that case limits apply only to the operation.
function policy(testCase) {
  const loader = init({ supportedMajor: 1, capabilities: [], limits: { maxInputBytes: 65536, maxListLength: 256 } });
  return loadPolicy(loader, JSON.stringify(testCase.policy));
}

function verdict(result) {
  assert.equal(result.mock, true);
  assert.equal(result.authorizesClaim, false);
  const { status, reason, checksPassed, policyId } = result;
  return { status, reason, checksPassed: [...checksPassed], policyId };
}

const OPS = {
  negotiate_version(handle, input) {
    const v = members(input, ["major", "minor", "criticalFields"]);
    return verdict(negotiateVersion(handle, v.major, v.minor, v.criticalFields));
  },
  load_policy(handle, input) {
    const loaded = loadPolicy(handle, members(input, ["document"]).document);
    const { policyId, domainId, audienceId, allowedSuites, threshold, minimumCount, maxSnapshotAge } = loaded;
    return { policyId, domainId, audienceId, allowedSuites: [...allowedSuites], threshold, minimumCount, maxSnapshotAge };
  },
  evaluate_policy(handle, input, testCase) {
    return verdict(evaluatePolicy(handle, policy(testCase), members(input, ["ratings"]).ratings));
  },
  check_policy_binding(handle, input, testCase) {
    return verdict(checkPolicyBinding(handle, policy(testCase), input));
  },
  check_freshness(handle, input, testCase) {
    const v = members(input, ["presentation", "now", "seenChallenges"]);
    return verdict(checkFreshness(handle, policy(testCase), v.presentation, v.now, v.seenChallenges));
  },
  lifecycle_apply_event(handle, input) {
    const { nextState, idempotentReplay } = lifecycleApplyEvent(handle, input);
    return { nextState, idempotentReplay };
  },
  lifecycle_replay(handle, input) {
    const v = members(input, ["machine", "events"]);
    const { status, reason, finalState } = lifecycleReplay(handle, v.machine, v.events);
    return { status, reason, finalState };
  },
  evaluate_pipeline(handle, input, testCase) {
    const v = members(input, ["input", "seenChallenges"]);
    return verdict(evaluatePipeline(handle, policy(testCase), v.input, v.seenChallenges));
  },
  evaluate_retention(handle, input) {
    const { status, reason, state, mock } = evaluateRetention(handle, input);
    assert.equal(mock, true);
    return { status, reason, state };
  },
  evaluate_diversity(handle, input) {
    const { mock, ...result } = evaluateDiversity(handle, input);
    assert.equal(mock, true);
    return result;
  },
  verify_presentation(handle, input, testCase) {
    members(input, []);
    return verdict(verifyPresentation(handle, policy(testCase), {
      presentation: new Uint8Array(1), challenge: new Uint8Array(1), audience: "a",
      snapshot: { snapshotId: "s", epoch: 0, policyVersion: "v" }, nowUnixSeconds: 0,
    }));
  },
  validate_credential(handle, input) {
    members(input, []);
    return verdict(validateCredential(handle, { credentialBytes: new Uint8Array(1) }));
  },
};

function outcome(action) {
  try {
    return action();
  } catch (error) {
    if (!(error instanceof CipherRepError)) throw error;
    return error.blockedBy.length > 0
      ? { error: error.code, blockedBy: [...error.blockedBy] }
      : { error: error.code };
  }
}

describe("shared parity vectors", () => {
  it("match the WASM binding", () => {
    members(FILE, ["format", "status", "caseCount", "cases"]);
    assert.equal(FILE.format, "cipherrep.sdk-parity.v0");
    let executed = 0;
    let skipped = 0;
    const failures = [];
    for (const testCase of FILE.cases) {
      members(testCase, ["id", "op", "client", "policy", "input", "expect", "notExpressible"]);
      if (testCase.notExpressible) {
        members(testCase.notExpressible, ["rust", "python", "go", "wasm"]);
        if ("wasm" in testCase.notExpressible) {
          skipped += 1;
          continue;
        }
      }
      assert.ok(Object.hasOwn(OPS, testCase.op), `unknown op ${testCase.op}`);
      const handle = client(testCase.client);
      const actual = outcome(() => OPS[testCase.op](handle, testCase.input, testCase));
      executed += 1;
      try {
        assert.deepEqual(actual, testCase.expect);
      } catch {
        failures.push(`${testCase.id}: got ${JSON.stringify(actual)}`);
      }
      handle.free();
    }
    assert.deepEqual(failures, []);
    assert.equal(executed + skipped, FILE.caseCount);
  });
});

const handle = init({ supportedMajor: 1, capabilities: [], limits: { maxInputBytes: 65536, maxListLength: 2 } });
const loaded = loadPolicy(handle, JSON.stringify({
  policy_id: "p", domain_id: "d", audience_id: "a", allowed_suites: ["s"],
  threshold: 50, minimum_count: 1, max_snapshot_age: 100,
}));
const binding = { policyId: "p", domainId: "d", suiteId: "s", audienceId: "a" };
const presentation = { issuedAt: 1000, expiresAt: 2000, snapshotTime: 1450, challengeId: "c" };
const pipeline = {
  version: { major: 1, minor: 0, criticalFields: [] },
  presentedBinding: binding, presentation, now: 1500, ratings: [50],
};
const retention = {
  recordClass: "conversational_message", policy: { mode: "no_expiry" },
  sentAt: 1, now: 2, requestedAction: "evaluate",
};
const diversity = {
  contributions: [{ counterpartyId: "a", rating: 1, provenance: "native" }],
  policy: {
    minUniqueCounterparties: 1, repeatK: 2, minRepeatCounterparties: 0,
    perCounterpartyCap: 1, minSaturatedDepth: 1, minTotalRatings: 1,
  },
};
const extra = (object) => ({ ...object, extra: 1 });

describe("untyped JavaScript inputs", () => {
  it("rejects unknown initialization fields without dropping valid configuration", () => {
    const config = { supportedMajor: 1, capabilities: [], limits: { maxInputBytes: 65536, maxListLength: 256 } };
    const valid = init(config);
    valid.free();
    const explicit = init({ ...config, knownCriticalFields: [] });
    explicit.free();
    const invalidInput = (e) => e.code === "INVALID_INPUT";
    assert.throws(() => init({ ...config, knownCriticalField: [] }), invalidInput);
    assert.throws(() => init({ ...config, limits: { ...config.limits, maxListLenght: 1 } }), invalidInput);
  });

  it("treats an unknown member as malformed wherever the operation takes an object", () => {
    const verdicts = {
      binding: () => checkPolicyBinding(handle, loaded, extra(binding)),
      presentation: () => checkFreshness(handle, loaded, extra(presentation), 1500),
      pipelineInput: () => evaluatePipeline(handle, loaded, extra(pipeline)),
      pipelineVersion: () => evaluatePipeline(handle, loaded, { ...pipeline, version: extra(pipeline.version) }),
      pipelineBinding: () => evaluatePipeline(handle, loaded, { ...pipeline, presentedBinding: extra(binding) }),
      pipelinePresentation: () => evaluatePipeline(handle, loaded, { ...pipeline, presentation: extra(presentation) }),
      // A misspelled lifecycleTraces must not drop the lifecycle gate.
      pipelineTracesName: () => evaluatePipeline(handle, loaded, { ...pipeline, lifecycleTrace: [] }),
      pipelineTrace: () => evaluatePipeline(handle, loaded, {
        ...pipeline, lifecycleTraces: [extra({ machine: "authorization", events: [] })],
      }),
      retention: () => evaluateRetention(handle, extra(retention)),
      retentionPolicy: () => evaluateRetention(handle, { ...retention, policy: extra(retention.policy) }),
      diversity: () => evaluateDiversity(handle, extra(diversity)),
      diversityRow: () => evaluateDiversity(handle, { ...diversity, contributions: [extra(diversity.contributions[0])] }),
      diversityPolicy: () => evaluateDiversity(handle, { ...diversity, policy: extra(diversity.policy) }),
    };
    for (const [name, action] of Object.entries(verdicts)) {
      const result = action();
      assert.deepEqual([result.status, result.reason], ["INVALID", "INVALID_ENCODING"], name);
    }
    const invalidEncoding = (e) => e.code === "INVALID_ENCODING";
    assert.throws(() => lifecycleApplyEvent(handle, extra({
      machine: "authorization", currentState: "created", event: "issued",
    })), invalidEncoding);
    const contract = JSON.parse(readFileSync(new URL("../../contracts/contract.v0.json", import.meta.url), "utf8"));
    const apply = contract.operations.find((op) => op.id === "lifecycle_apply_event");
    assert.ok(apply.errors.includes("INVALID_ENCODING"), "contract lists what the binding throws");
  });

  it("reports an over-limit list before looking at its items", () => {
    const bad = [7, 7, 7];
    const overLimit = {
      criticalFields: () => negotiateVersion(handle, 1, 0, bad),
      seenChallenges: () => checkFreshness(handle, loaded, presentation, 1500, bad),
      pipelineSeen: () => evaluatePipeline(handle, loaded, pipeline, bad),
      pipelineCritical: () => evaluatePipeline(handle, loaded, {
        ...pipeline, version: { ...pipeline.version, criticalFields: bad },
      }),
      pipelineRatings: () => evaluatePipeline(handle, loaded, { ...pipeline, ratings: ["x", "x", "x"] }),
      pipelineTraces: () => evaluatePipeline(handle, loaded, { ...pipeline, lifecycleTraces: bad }),
      pipelineEvents: () => evaluatePipeline(handle, loaded, {
        ...pipeline, lifecycleTraces: [{ machine: "authorization", events: bad }],
      }),
    };
    for (const [name, action] of Object.entries(overLimit)) {
      assert.throws(action, (e) => e.code === "INVALID_INPUT", name);
    }
  });
});
