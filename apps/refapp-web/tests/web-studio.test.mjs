import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import http from "node:http";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import * as canonicalSdk from "../../../sdk/wasm-ts/src/index.mjs";
import {
  MOCK_BANNER,
  MOCK_SCHEMA,
  SdkError,
  init,
  handle_release,
  load_policy,
  check_freshness,
  createChallengeStore,
  verify_presentation,
  validate_credential,
  evaluatePipeline,
  evaluateRetention,
  evaluate_retention,
  getAllowedLifecycleEvents,
} from "../src/sdk-bridge.mjs";
import { DEMO_SCENARIOS, evaluateScenario } from "../src/scenarios.mjs";
import { createStudioServer, STRICT_CSP } from "../server.mjs";

const TESTS_DIR = dirname(fileURLToPath(import.meta.url));
const APP_DIR = resolve(TESTS_DIR, "..");
const REPO_ROOT = resolve(APP_DIR, "..", "..");

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function rawHttpGet(port, path) {
  return new Promise((resolvePromise, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        method: "GET",
        path,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          resolvePromise({
            statusCode: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      }
    );
    req.on("error", reject);
    req.end();
  });
}

test("CDL branding files are byte-identical to repository branding/", async () => {
  const rootMark = await readFile(join(REPO_ROOT, "branding", "cdl-mark.svg"));
  const appMark = await readFile(join(APP_DIR, "branding", "cdl-mark.svg"));
  assert.equal(sha256(appMark), sha256(rootMark), "cdl-mark.svg SHA-256 must match root branding/cdl-mark.svg");

  const rootTheme = await readFile(join(REPO_ROOT, "branding", "cdl-theme.css"));
  const appTheme = await readFile(join(APP_DIR, "branding", "cdl-theme.css"));
  assert.equal(sha256(appTheme), sha256(rootTheme), "cdl-theme.css SHA-256 must match root branding/cdl-theme.css");
});

test("sdk-bridge.mjs imports canonical sdk/wasm-ts and contains zero duplicated protocol logic", async () => {
  const bridgeSrc = await readFile(join(APP_DIR, "src", "sdk-bridge.mjs"), "utf8");
  assert.match(bridgeSrc, /import\s+\*\s+as\s+sdk\s+from\s+["']\.\.\/\.\.\/\.\.\/sdk\/wasm-ts\/src\/index\.mjs["'];/);
  assert.equal(SdkError, canonicalSdk.CipherRepError);

  // Regression guards: no state-machine edge tables or R0 arithmetic formulas in sdk-bridge.mjs or lifecycle.mjs
  assert.ok(!/LIFECYCLE_MACHINES\b/.test(bridgeSrc), "Must not duplicate LIFECYCLE_MACHINES in sdk-bridge.mjs");
  assert.ok(!/\bedges\s*:/.test(bridgeSrc), "Must not duplicate state-machine edges table in sdk-bridge.mjs");
  assert.ok(!/required_sum|threshold\s*\*\s*count|BigInt\s*\(\s*threshold\s*\)/.test(bridgeSrc), "Must not duplicate R0 arithmetic in sdk-bridge.mjs");

  const lifecycleSrc = await readFile(join(APP_DIR, "src", "panels", "lifecycle.mjs"), "utf8");
  assert.ok(!/\bedges\s*:/.test(lifecycleSrc), "Must not duplicate state-machine edges table in lifecycle.mjs");
});

test("index.html and styles.css comply with CDL-BRANDING.md, CSP, accessibility, and 3 themes", async () => {
  const html = await readFile(join(APP_DIR, "index.html"), "utf8");
  const css = await readFile(join(APP_DIR, "styles.css"), "utf8");
  const themeCss = await readFile(join(APP_DIR, "branding", "cdl-theme.css"), "utf8");

  // Strict CSP header
  assert.ok(html.includes('http-equiv="Content-Security-Policy"'), "CSP meta tag missing");
  assert.ok(html.includes(STRICT_CSP), "CSP policy does not match strict directive");

  // Official CDL links, dimensions, & exit boundary
  assert.ok(html.includes('href="https://djshellshoxxx.github.io/circuitdriftlabs/"'), "CDL homepage link missing");
  assert.ok(html.includes('href="https://djshellshoxxx.github.io/circuitdriftlabs/#projects"'), "CDL All projects link missing");
  assert.ok(html.includes('rel="noopener noreferrer"'), "External links must use rel=noopener noreferrer");
  assert.ok(html.includes('<footer class="cdl-brand"'), "Shared <footer class=\"cdl-brand\"> missing");
  assert.ok(html.includes('src="branding/cdl-mark.svg" width="36" height="36"'), "Header cdl-mark.svg must declare explicit width/height");
  assert.ok(html.includes('src="branding/cdl-mark.svg" width="32" height="32"'), "Footer cdl-mark.svg must declare explicit width/height");
  assert.ok(html.includes("Privacy / Exit Boundary:"), "Explicit Privacy / Exit Boundary notice missing");

  // Local CSS & module script only; zero external script/link/img sources
  assert.ok(html.includes('<link rel="stylesheet" href="branding/cdl-theme.css">'));
  assert.ok(html.includes('<link rel="stylesheet" href="styles.css">'));
  assert.ok(html.includes('<script type="module" src="src/app.mjs"></script>'));

  // Zero inline <script> bodies
  const scriptMatches = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
  assert.equal(scriptMatches.length, 1);
  assert.equal(scriptMatches[0][2].trim(), "", "Inline <script> code is forbidden under CSP");

  // Zero external <link>, <script>, or <img> URLs
  for (const m of html.matchAll(/<(?:script|link|img)\b[^>]*?\b(?:src|href)="([^"]+)"/gi)) {
    const ref = m[1];
    assert.ok(!/^(?:https?:)?\/\//i.test(ref), `External resource URL forbidden: ${ref}`);
  }

  // Zero inline style="" attributes in index.html and src/*.mjs
  assert.ok(!/\sstyle\s*=/i.test(html), "Inline style= attribute forbidden in index.html");

  const srcFiles = [
    join(APP_DIR, "src", "app.mjs"),
    join(APP_DIR, "src", "ui-components.mjs"),
    join(APP_DIR, "src", "sdk-bridge.mjs"),
    ...(await readdir(join(APP_DIR, "src", "panels"))).map((f) => join(APP_DIR, "src", "panels", f)),
  ];
  for (const file of srcFiles) {
    const content = await readFile(file, "utf8");
    assert.ok(!/setAttribute\(\s*["']style["']/i.test(content), `Inline style attribute forbidden in ${file}`);
  }

  // Accessibility, non-JS fallback, shortcuts, reduced-motion, 3 themes, and persistent MOCK banner
  assert.ok(html.includes('class="skip-link"'), "Skip-to-main link missing");
  assert.ok(html.includes("<noscript>"), "<noscript> fallback notice missing");
  assert.ok(html.includes('aria-live="polite"'), "aria-live polite status region missing");
  assert.ok(html.includes("<kbd>Alt</kbd>+<kbd>1</kbd>"), "Keyboard shortcut legend missing");
  assert.ok(html.includes("<kbd>Escape</kbd>"), "Escape disclosure shortcut legend missing");
  assert.ok(html.includes('data-theme-choice="dark"'));
  assert.ok(html.includes('data-theme-choice="light"'));
  assert.ok(html.includes('data-theme-choice="high-contrast"'));
  assert.ok(html.includes(MOCK_BANNER), "Persistent MOCK banner missing");

  // CSS tokens & reduced motion
  assert.ok(css.includes("@media (prefers-reduced-motion: reduce)"), "prefers-reduced-motion CSS rule missing");
  assert.ok(themeCss.includes("--cdl-bg: #0e1116"), "CDL dark background token missing");
  assert.ok(css.includes('[data-theme="light"]'), "Light theme CSS tokens missing");
  assert.ok(css.includes('[data-theme="high-contrast"]'), "High-contrast theme CSS tokens missing");
});

test("All 25 scenarios (DS-001..DS-025) evaluate accurately via sdk-bridge.mjs", async () => {
  assert.equal(DEMO_SCENARIOS.length, 25);

  const byId = new Map();
  for (const sc of DEMO_SCENARIOS) {
    const env = evaluateScenario(sc);
    byId.set(sc.id, env);

    assert.equal(env.banner, MOCK_BANNER);
    assert.equal(env.mode, "MOCK");
    assert.equal(env.crypto, "none");
    assert.equal(env.suite_id, null);
    assert.equal(env.schema, MOCK_SCHEMA);
    assert.notEqual(env.status, "VALID", `${sc.id} must NEVER emit bare status: VALID`);
  }

  // DS-001..DS-004, DS-020 arithmetic
  assert.equal(byId.get("DS-001").arithmetic_gate, "PASS");
  assert.equal(byId.get("DS-001").status, null);
  assert.equal(byId.get("DS-002").status, "INVALID");
  assert.equal(byId.get("DS-002").reason, "POLICY_MISMATCH");
  assert.equal(byId.get("DS-003").status, "INVALID");
  assert.equal(byId.get("DS-003").reason, "POLICY_MISMATCH");
  assert.equal(byId.get("DS-004").status, "INVALID");
  assert.equal(byId.get("DS-004").reason, "POLICY_MISMATCH");
  assert.equal(byId.get("DS-020").status, "INVALID");
  assert.equal(byId.get("DS-020").reason, "INVALID_ENCODING");

  // DS-005..DS-008 freshness
  assert.equal(byId.get("DS-005").status, "STALE");
  assert.equal(byId.get("DS-005").reason, "STALE_SNAPSHOT");
  assert.equal(byId.get("DS-006").status, "STALE");
  assert.equal(byId.get("DS-006").reason, "EXPIRED_PRESENTATION");
  assert.equal(byId.get("DS-007").status, "INVALID");
  assert.equal(byId.get("DS-007").reason, "REPLAYED_CHALLENGE");
  assert.equal(byId.get("DS-008").status, "INVALID");
  assert.equal(byId.get("DS-008").reason, "NOT_YET_VALID");

  // DS-009..DS-011 version gate
  assert.equal(byId.get("DS-009").status, "UNSUPPORTED");
  assert.equal(byId.get("DS-009").reason, "UNSUPPORTED_VERSION");
  assert.equal(byId.get("DS-010").status, "UNSUPPORTED");
  assert.equal(byId.get("DS-010").reason, "UNSUPPORTED_VERSION");
  assert.equal(byId.get("DS-011").status, "UNSUPPORTED");
  assert.equal(byId.get("DS-011").reason, "UNSUPPORTED_CRITICAL_FIELD");

  // DS-012..DS-014 policy binding
  assert.equal(byId.get("DS-012").status, "UNSUPPORTED");
  assert.equal(byId.get("DS-012").reason, "UNSUPPORTED_SUITE");
  assert.equal(byId.get("DS-013").status, "INVALID");
  assert.equal(byId.get("DS-013").reason, "POLICY_MISMATCH");
  assert.equal(byId.get("DS-014").status, "INVALID");
  assert.equal(byId.get("DS-014").reason, "AUDIENCE_MISMATCH");

  // DS-015..DS-019 lifecycle (never in status)
  for (const id of ["DS-015", "DS-016", "DS-017", "DS-018", "DS-019"]) {
    assert.equal(byId.get(id).status, undefined, `${id} must not use status`);
  }
  assert.equal(byId.get("DS-015").lifecycle_gate, "CONTINUE");
  assert.equal(byId.get("DS-015").final_state, "revoked");
  assert.equal(byId.get("DS-015").gap, "GAP-R");
  assert.equal(byId.get("DS-016").lifecycle_gate, "INVALID");
  assert.equal(byId.get("DS-016").reason, "INVALID_TRANSITION");
  assert.equal(byId.get("DS-017").lifecycle_gate, "INVALID");
  assert.equal(byId.get("DS-017").reason, "DUPLICATE_AUTHORIZATION");
  assert.equal(byId.get("DS-018").lifecycle_gate, "CONTINUE");
  assert.equal(byId.get("DS-018").final_state, "expired");
  assert.equal(byId.get("DS-018").gap, "GAP-R");
  assert.equal(byId.get("DS-019").lifecycle_gate, "CONTINUE");
  assert.equal(byId.get("DS-019").final_state, "revoked");
  assert.equal(byId.get("DS-019").gap, "GAP-R");

  // DS-021..DS-025 GAP scenarios
  assert.equal(byId.get("DS-021").gap, "GAP-D");
  assert.equal(byId.get("DS-022").gap, "GAP-R");
  assert.equal(byId.get("DS-023").gap, "GAP-C");
  assert.equal(byId.get("DS-024").gap, "GAP-C");
  assert.equal(byId.get("DS-025").gap, "GAP-T");
  assert.equal(byId.get("DS-025").suggested_status, "INDETERMINATE");
  for (const id of ["DS-021", "DS-022", "DS-023", "DS-024", "DS-025"]) {
    assert.ok(byId.get(id).gate_pending, `${id} must declare gate_pending`);
  }
});

test("P10 end-to-end pipeline returns CONTINUE with gate_pending [D3, D4] and never VALID", () => {
  const handle = init({
    supportedMajor: 1,
    capabilities: ["mock"],
    limits: { maxInputBytes: 8192, maxListLength: 128 },
    knownCriticalFields: ["policy-id", "audience"],
  });
  const { policyHandle } = load_policy(handle, {
    encoding: "json-utf8",
    document: JSON.stringify({
      policy_id: "p-10",
      domain_id: "marketplace.trade",
      audience_id: "verifier-1",
      allowed_suites: ["suite-a"],
      threshold: 90,
      minimum_count: 20,
      max_snapshot_age: 100,
    }),
  });

  try {
    const passRes = evaluatePipeline(
      handle,
      policyHandle,
      {
        version: { major: 1, minor: 0, criticalFields: ["policy-id"] },
        presentedBinding: {
          policyId: "p-10",
          domainId: "marketplace.trade",
          suiteId: "suite-a",
          audienceId: "verifier-1",
        },
        presentation: {
          issuedAt: 1000,
          expiresAt: 2000,
          snapshotTime: 1450,
          challengeId: "c-p10-1",
        },
        now: 1500,
        lifecycleTraces: [{ machine: "authorization", events: ["issued"] }],
        ratings: Array(20).fill(90),
      },
      ["c-old"]
    );

    assert.equal(passRes.banner, MOCK_BANNER);
    assert.equal(passRes.status, "CONTINUE");
    assert.notEqual(passRes.status, "VALID");
    assert.equal(passRes.authorizesClaim, false);
    assert.deepEqual(passRes.gate_pending, ["D3", "D4"]);
    assert.deepEqual(passRes.checksPassed, [
      "version_gate",
      "policy_binding",
      "freshness",
      "lifecycle",
      "mock_r0_arithmetic",
    ]);

    // Precedence failure: duplicate authorization in lifecycle stage
    const conflictRes = evaluatePipeline(
      handle,
      policyHandle,
      {
        version: { major: 1, minor: 0, criticalFields: [] },
        presentedBinding: {
          policyId: "p-10",
          domainId: "marketplace.trade",
          suiteId: "suite-a",
          audienceId: "verifier-1",
        },
        presentation: {
          issuedAt: 1000,
          expiresAt: 2000,
          snapshotTime: 1450,
          challengeId: "c-p10-2",
        },
        now: 1500,
        lifecycleTraces: [{ machine: "authorization", events: ["issued", "consumed", "consumed"] }],
        ratings: Array(20).fill(90),
      },
      []
    );
    assert.equal(conflictRes.status, "INVALID");
    assert.equal(conflictRes.reason, "DUPLICATE_AUTHORIZATION");
  } finally {
    handle_release(policyHandle);
    handle_release(handle);
  }
});

test("SDK handles, dynamic lifecycle transitions, ChallengeStore replay, and D3/D4 fail-closed gates", () => {
  const handle = init({
    supportedMajor: 1,
    capabilities: ["mock"],
    limits: { maxInputBytes: 4096, maxListLength: 64 },
  });
  const { policyHandle } = load_policy(handle, {
    encoding: "json-utf8",
    document: JSON.stringify({
      policy_id: "p-1",
      domain_id: "d-1",
      audience_id: "a-1",
      allowed_suites: ["suite-a"],
    }),
  });

  // Dynamic lifecycle transition query via SDK
  assert.deepEqual(
    getAllowedLifecycleEvents(handle, "authorization", "issued", ["issued", "consumed", "expired", "revoked"]),
    ["consumed", "expired", "revoked"]
  );

  // ChallengeStore replay detection
  const store = createChallengeStore(["c-0"]);
  const first = check_freshness(handle, {
    now: 1500,
    verifier: { max_snapshot_age: 100, seen_challenges: [] },
    presentation: { issued_at: 1000, expires_at: 2000, snapshot_time: 1450, challenge_id: "c-1" },
    challengeStore: store,
    recordOnContinue: true,
  });
  assert.equal(first.freshness_gate, "CONTINUE");

  const replay = check_freshness(handle, {
    now: 1501,
    verifier: { max_snapshot_age: 100, seen_challenges: [] },
    presentation: { issued_at: 1000, expires_at: 2000, snapshot_time: 1450, challenge_id: "c-1" },
    challengeStore: store,
  });
  assert.equal(replay.status, "INVALID");
  assert.equal(replay.reason, "REPLAYED_CHALLENGE");

  // verify_presentation & validate_credential fail closed
  const vp = verify_presentation(handle, policyHandle, {
    versionClaim: { major: 1, minor: 0, criticalFields: [] },
    policyPresentation: { policy_id: "p-1", domain_id: "d-1", audience_id: "a-1", suite_id: "suite-a" },
  });
  assert.equal(vp.blocked, true);
  assert.deepEqual(vp.blockedBy, ["D3", "D4"]);
  assert.equal(vp.status, "INDETERMINATE");

  const vc = validate_credential(handle, { credentialBytes: new Uint8Array([1]) });
  assert.equal(vc.blocked, true);
  assert.equal(vc.status, "INDETERMINATE");

  handle_release(policyHandle);
  handle_release(handle);
  assert.throws(() => handle_release(handle), SdkError);
});

test("CR-COM-001 retention rejects ReputationEvidence purge and preserves evidence across message expiry", () => {
  const handle = init({
    supportedMajor: 1,
    capabilities: ["mock"],
    limits: { maxInputBytes: 4096, maxListLength: 64 },
  });
  try {
    const purgeAttempt = evaluateRetention(handle, {
      recordClass: "reputation_evidence",
      policy: { mode: "no_expiry" },
      sentAt: 1000,
      readAt: null,
      now: 1500,
      requestedAction: "purge",
    });
    assert.equal(purgeAttempt.status, "INVALID");
    assert.equal(purgeAttempt.reason, "POLICY_MISMATCH");

    const retainedCheck = evaluateRetention(handle, {
      recordClass: "reputation_evidence",
      policy: { mode: "no_expiry" },
      sentAt: 1000,
      readAt: null,
      now: 1500,
      requestedAction: "evaluate",
    });
    assert.equal(retainedCheck.status, "CONTINUE");
    assert.equal(retainedCheck.state, "retained");
  } finally {
    handle_release(handle);
  }

  const messages = [
    { id: "m1", sender: "s1", schedule: "AfterSend", sentAt: 1000, readAt: null, ttlSeconds: 100, bodyPreview: "hi" },
    { id: "m2", sender: "s2", schedule: "AfterRead", sentAt: 1000, readAt: null, ttlSeconds: 50, bodyPreview: "unread" },
    { id: "m3", sender: "s3", schedule: "NoExpiry", sentAt: 1000, readAt: 1001, ttlSeconds: 0, bodyPreview: "keep" },
  ];
  const evidenceRecords = [
    { evidenceId: "e1", linkedMessageId: "m1", domainId: "d", epoch: 1, snapshotId: "s", authorizationNullifier: "n1", ratingCommitment: "c1" },
    { evidenceId: "e2", linkedMessageId: "m2", domainId: "d", epoch: 1, snapshotId: "s", authorizationNullifier: "n2", ratingCommitment: "c2" },
  ];

  const r1 = evaluate_retention({ now: 1150, messages, evidenceRecords });
  assert.equal(r1.messages[0].status, "EXPIRED_PURGED");
  assert.equal(r1.messages[1].status, "AWAITING_READ");
  assert.equal(r1.messages[2].status, "ACTIVE_NO_EXPIRY");
  assert.equal(r1.invariant.evidencePreserved, true);
  assert.equal(r1.invariant.retainedEvidenceCount, 2);
  assert.ok(r1.evidenceRecords.every((e) => e.evidenceStatus === "RETAINED_INTACT" && !e.affectedByMessageExpiry));

  messages[1].readAt = 1150;
  const r2 = evaluate_retention({ now: 1200, messages, evidenceRecords });
  assert.equal(r2.messages[0].status, "EXPIRED_PURGED");
  assert.equal(r2.messages[1].status, "EXPIRED_PURGED");
  assert.equal(r2.invariant.purgedMessageCount, 2);
  assert.equal(r2.invariant.evidencePreserved, true);
  assert.equal(r2.invariant.retainedEvidenceCount, 2);
});

test("Local HTTP server serves app & canonical SDK with strict CSP and rejects traversal", async () => {
  const server = createStudioServer();
  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const { port } = server.address();

  try {
    for (const path of [
      "/",
      "/styles.css",
      "/branding/cdl-mark.svg",
      "/branding/cdl-theme.css",
      "/src/app.mjs",
      "/src/sdk-bridge.mjs",
      "/sdk/wasm-ts/src/index.mjs",
    ]) {
      const res = await rawHttpGet(port, path);
      assert.equal(res.statusCode, 200, `Expected 200 OK for ${path}`);
      assert.equal(res.headers["content-security-policy"], STRICT_CSP);
      assert.equal(res.headers["x-content-type-options"], "nosniff");
      if (path === "/sdk/wasm-ts/src/index.mjs") {
        const diskSdk = await readFile(join(REPO_ROOT, "sdk", "wasm-ts", "src", "index.mjs"), "utf8");
        assert.equal(res.body, diskSdk, "Served SDK must match canonical sdk/wasm-ts/src/index.mjs");
      }
    }

    for (const badPath of [
      "/../README.md",
      "/%2e%2e/README.md",
      "/src/../../CDL-BRANDING.md",
      "/sdk/wasm-ts/src/../../../etc/passwd",
      "/sdk/wasm-ts/package.json",
    ]) {
      const res = await rawHttpGet(port, badPath);
      assert.equal(res.statusCode, 403, `Expected 403 Forbidden for traversal/disallowed path ${badPath}`);
    }
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
  }
});
