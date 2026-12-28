/**
 * Standalone external ES module consumer for the CipherRep Rust/WASM SDK (NONCRYPTOGRAPHIC / MOCK).
 *
 * Uses the public SDK loader and a local WASM artifact, then prints a
 * machine-readable JSON summary with `"mode": "MOCK"`. Never authorizes
 * real claims; D3/D4 operations always fail closed with `CAPABILITY_UNAVAILABLE`.
 */

import { readFile } from "node:fs/promises";
import {
  CipherRepError,
  checkFreshness,
  checkPolicyBinding,
  evaluateDiversity,
  evaluatePipeline,
  evaluatePolicy,
  evaluateRetention,
  handleRelease,
  init,
  lifecycleApplyEvent,
  lifecycleReplay,
  loadPolicy,
  loadWasm,
  negotiateVersion,
  validateCredential,
  verifyPresentation,
  wasmBackend,
} from "../../sdk/wasm-ts/src/index.mjs";

function require(cond, msg) {
  if (!cond) {
    throw new Error(msg);
  }
}

function run() {
  const handle = init({
    supportedMajor: 1,
    knownCriticalFields: ["policy-id", "audience"],
    capabilities: ["clock", "storage"],
    limits: { maxInputBytes: 1024 * 1024, maxListLength: 10_000 },
  });

  let policy = null;
  try {
    const ver = negotiateVersion(handle, 1, 0, ["policy-id"]);
    require(ver.status === "CONTINUE" && ver.reason === null, "version gate failed");
    require(!ver.authorizesClaim, "version gate must never authorize a claim");

    const policyJson = JSON.stringify({
      policy_id: "market-trade-v1",
      domain_id: "marketplace.trade",
      audience_id: "verifier-1",
      allowed_suites: ["suite-a", "suite-b"],
      threshold: 90,
      minimum_count: 20,
      max_snapshot_age: 100,
      protocol_major: 1,
    });
    policy = loadPolicy(handle, policyJson);
    require(policy.policyId === "market-trade-v1", "unexpected policyId");

    // MOCK R0 pass & fail
    const ratingsPass = Array.from({ length: 20 }, () => 90);
    const r0Pass = evaluatePolicy(handle, policy, ratingsPass);
    require(
      r0Pass.status === "VALID" && r0Pass.mock === true && r0Pass.authorizesClaim === false,
      "expected MOCK R0 pass with mock=true and authorizesClaim=false"
    );

    const ratingsFail = [...ratingsPass.slice(0, 19), 89];
    const r0Fail = evaluatePolicy(handle, policy, ratingsFail);
    require(
      r0Fail.status === "INVALID" && r0Fail.reason === "POLICY_MISMATCH" && r0Fail.mock === true,
      "expected MOCK R0 fail with POLICY_MISMATCH"
    );

    // Policy binding
    const binding = {
      policyId: "market-trade-v1",
      domainId: "marketplace.trade",
      suiteId: "suite-a",
      audienceId: "verifier-1",
    };
    const bindRes = checkPolicyBinding(handle, policy, binding);
    require(bindRes.status === "CONTINUE" && !bindRes.authorizesClaim, "policy binding failed");

    // Freshness + replay detection
    const seenChallenges = ["c-old"];
    const presentation = {
      issuedAt: 1000,
      expiresAt: 2000,
      snapshotTime: 1450,
      challengeId: "c-new",
    };
    const freshRes = checkFreshness(handle, policy, presentation, 1500, seenChallenges);
    require(freshRes.status === "CONTINUE" && !freshRes.authorizesClaim, "freshness check failed");

    const replayRes = checkFreshness(
      handle,
      policy,
      { ...presentation, challengeId: "c-old" },
      1500,
      seenChallenges
    );
    const replayDetected =
      replayRes.status === "INVALID" && replayRes.reason === "REPLAYED_CHALLENGE";
    require(replayDetected, "replay detection failed");

    // Lifecycle apply event + double-consume rejection
    const step1 = lifecycleApplyEvent(handle, {
      machine: "authorization",
      currentState: "created",
      event: "issued",
    });
    require(step1.nextState === "issued", "expected state 'issued'");

    const step2 = lifecycleApplyEvent(handle, {
      machine: "authorization",
      currentState: "issued",
      event: "consumed",
    });
    require(step2.nextState === "consumed", "expected state 'consumed'");

    let doubleBlocked = false;
    try {
      lifecycleApplyEvent(handle, {
        machine: "authorization",
        currentState: "consumed",
        event: "consumed",
      });
    } catch (err) {
      doubleBlocked =
        err instanceof CipherRepError && err.code === "AUTHORIZATION_ALREADY_CONSUMED";
    }
    require(doubleBlocked, "expected AUTHORIZATION_ALREADY_CONSUMED");

    // Lifecycle replay (contribution valid path + authorization double-consume rejection)
    const replayOk = lifecycleReplay(handle, "contribution", ["validated", "included", "revoked"]);
    require(
      replayOk.status === "CONTINUE" &&
        replayOk.reason === null &&
        replayOk.finalState === "revoked",
      "lifecycleReplay contribution trace did not reach 'revoked'"
    );

    const replayDup = lifecycleReplay(handle, "authorization", ["issued", "consumed", "consumed"]);
    require(
      replayDup.status === "INVALID" &&
        replayDup.reason === "DUPLICATE_AUTHORIZATION" &&
        replayDup.finalState === null,
      "lifecycleReplay double-consume was not rejected with DUPLICATE_AUTHORIZATION"
    );

    // Noncryptographic P10 pipeline (CONTINUE, never VALID)
    const pipeRes = evaluatePipeline(
      handle,
      policy,
      {
        version: { major: 1, minor: 0, criticalFields: ["policy-id"] },
        presentedBinding: binding,
        presentation,
        now: 1500,
        lifecycleTraces: [{ machine: "authorization", events: ["issued", "consumed"] }],
        ratings: ratingsPass,
      },
      seenChallenges
    );
    require(
      pipeRes.status === "CONTINUE" && pipeRes.mock === true && pipeRes.authorizesClaim === false,
      "evaluatePipeline must emit CONTINUE with mock=true and authorizesClaim=false"
    );

    // P11 counterparty diversity & native-provenance eligibility (CONTINUE, never VALID)
    const divPolicy = {
      minUniqueCounterparties: 3,
      repeatK: 2,
      minRepeatCounterparties: 2,
      perCounterpartyCap: 2,
      minSaturatedDepth: 5,
      minTotalRatings: 6,
    };
    const divContributions = [
      { counterpartyId: "cp-a", rating: 90, provenance: "native" },
      { counterpartyId: "cp-a", rating: 85, provenance: "native" },
      { counterpartyId: "cp-a", rating: 80, provenance: "native" },
      { counterpartyId: "cp-b", rating: 75, provenance: "native" },
      { counterpartyId: "cp-b", rating: 70, provenance: "native" },
      { counterpartyId: "cp-c", rating: 65, provenance: "native" },
    ];
    const divPass = evaluateDiversity(handle, {
      contributions: divContributions,
      policy: divPolicy,
    });
    require(
      divPass.status === "CONTINUE" &&
        divPass.reason === null &&
        divPass.mock === true &&
        divPass.uniqueCounterparties === 3 &&
        divPass.repeatCounterparties === 2 &&
        divPass.saturatedDepth === 5 &&
        divPass.totalRatings === 6,
      "evaluateDiversity did not return expected CONTINUE metrics"
    );

    const divExt = evaluateDiversity(handle, {
      contributions: [
        ...divContributions,
        { counterpartyId: "cp-ext", rating: 100, provenance: "external" },
      ],
      policy: divPolicy,
    });
    require(
      divExt.status === "INVALID" &&
        divExt.reason === "INVALID_ELIGIBILITY" &&
        divExt.mock === true,
      "evaluateDiversity did not reject external provenance with INVALID_ELIGIBILITY"
    );

    // CR-COM-001 retention: conversational purge vs ReputationEvidence preservation
    const convPurge = evaluateRetention(handle, {
      recordClass: "conversational_message",
      policy: { mode: "after_send", ttl: 60 },
      sentAt: 1000,
      readAt: 1020,
      now: 1061,
      requestedAction: "purge",
    });
    const conversationalPurged =
      convPurge.status === "CONTINUE" && convPurge.state === "purged";
    require(conversationalPurged, "expected conversational message purge");

    const evEval = evaluateRetention(handle, {
      recordClass: "reputation_evidence",
      policy: { mode: "no_expiry" },
      sentAt: 1000,
      readAt: null,
      now: 5000,
      requestedAction: "evaluate",
    });
    const evPurge = evaluateRetention(handle, {
      recordClass: "reputation_evidence",
      policy: { mode: "no_expiry" },
      sentAt: 1000,
      readAt: null,
      now: 5000,
      requestedAction: "purge",
    });
    const evidencePreserved =
      evEval.status === "CONTINUE" &&
      evEval.state === "retained" &&
      evPurge.status === "INVALID" &&
      evPurge.reason === "POLICY_MISMATCH" &&
      evPurge.state === null;
    require(evidencePreserved, "ReputationEvidence was not preserved");

    // Blocked D3/D4 cryptographic operations must fail closed
    let vpCode = "";
    try {
      verifyPresentation(handle, policy, {
        presentation: new Uint8Array([1, 2, 3]),
        challenge: new Uint8Array([4, 5, 6]),
        audience: "verifier-1",
        snapshot: { snapshotId: "snap-1", epoch: 1, policyVersion: "v1" },
        nowUnixSeconds: 1_700_000_000,
      });
    } catch (err) {
      if (
        err instanceof CipherRepError &&
        err.code === "CAPABILITY_UNAVAILABLE" &&
        err.category === "CAPABILITY_UNAVAILABLE" &&
        err.blockedBy.join(",") === "D3,D4"
      ) {
        vpCode = err.code;
      }
    }
    require(vpCode === "CAPABILITY_UNAVAILABLE", "verifyPresentation did not fail closed");

    let vcCode = "";
    try {
      validateCredential(handle, { credentialBytes: new Uint8Array([7, 8, 9]) });
    } catch (err) {
      if (
        err instanceof CipherRepError &&
        err.code === "CAPABILITY_UNAVAILABLE" &&
        err.category === "CAPABILITY_UNAVAILABLE" &&
        err.blockedBy.join(",") === "D3,D4"
      ) {
        vcCode = err.code;
      }
    }
    require(vcCode === "CAPABILITY_UNAVAILABLE", "validateCredential did not fail closed");

    return {
      consumer: "js",
      backend: wasmBackend(),
      mode: "MOCK",
      authorizes_claim: false,
      version_gate: ver.status,
      policy_id: policy.policyId,
      r0_pass_status: r0Pass.status,
      r0_pass_mock: r0Pass.mock,
      r0_pass_authorizes_claim: r0Pass.authorizesClaim,
      r0_fail_reason: r0Fail.reason ?? "NONE",
      policy_binding: bindRes.status,
      freshness: freshRes.status,
      replay_detected: replayDetected,
      lifecycle_next_state: step2.nextState,
      lifecycle_double_consume_blocked: doubleBlocked,
      lifecycle_replay_final_state: replayOk.finalState,
      pipeline_status: pipeRes.status,
      diversity_gate: divPass.status,
      conversational_purged: conversationalPurged,
      evidence_preserved: evidencePreserved,
      d3_d4_blocked: true,
      verify_presentation_code: vpCode,
      validate_credential_code: vcCode,
    };
  } finally {
    if (policy !== null) {
      handleRelease(policy);
    }
    handleRelease(handle);
  }
}

try {
  const wasmUrl = new URL("../../sdk/wasm-ts/pkg/cipherrep_wasm_bg.wasm", import.meta.url);
  const bytes = await readFile(wasmUrl).catch((err) => {
    throw new Error("CAPABILITY_UNAVAILABLE: Rust/WASM SDK artifact could not be read", { cause: err });
  });
  await loadWasm({ moduleOrPath: bytes });
  const summary = run();
  console.log(JSON.stringify(summary));
} catch (err) {
  const code = err instanceof CipherRepError ? `${err.code}: ` : "";
  console.error(`js-consumer error: ${code}${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
}
