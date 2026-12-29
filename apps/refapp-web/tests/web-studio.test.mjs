import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, readdir, symlink, unlink, writeFile } from "node:fs/promises";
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
  mockPolicyDocument,
  check_freshness,
  createChallengeStore,
  verify_presentation,
  validate_credential,
  evaluatePipeline,
  evaluateRetention,
  evaluate_retention,
  summarizeRetainedEvidence,
  getAllowedLifecycleEvents,
  lifecycleApplyEvent,
  lifecycleReplay,
  evaluateDiversity,
  conformanceRun,
} from "../src/sdk-bridge.mjs";
import { DEMO_SCENARIOS, evaluateScenario, evaluateAllScenarios, buildScenarioReport } from "../src/scenarios.mjs";
import { runVerifierInspection, runP10Inspection } from "../src/panels/verifier.mjs";
import { canMarkMessageRead } from "../src/panels/messaging.mjs";
import { DIVERSITY_PRESETS, parseContributions } from "../src/panels/reputation.mjs";
import { validateMockBundle, evaluateFixtureWithWasm } from "../src/panels/conformance.mjs";
import { createStudioServer, STRICT_CSP, META_CSP } from "../server.mjs";

const TESTS_DIR = dirname(fileURLToPath(import.meta.url));
const APP_DIR = resolve(TESTS_DIR, "..");
const REPO_ROOT = resolve(APP_DIR, "..", "..");
const WASM_PATH = "sdk/wasm-ts/pkg/cipherrep_wasm_bg.wasm";

await canonicalSdk.loadWasm({ moduleOrPath: await readFile(join(REPO_ROOT, WASM_PATH)) });
assert.equal(canonicalSdk.wasmBackend(), "rust-wasm");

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

  const conformanceSrc = await readFile(join(APP_DIR, "src", "panels", "conformance.mjs"), "utf8");
  assert.ok(!/\bedges\s*:/.test(conformanceSrc), "Must not duplicate state-machine edges table in conformance.mjs");
  assert.ok(!/required_sum|threshold\s*\*\s*count|BigInt\s*\(\s*threshold\s*\)/.test(conformanceSrc), "Must not duplicate R0 arithmetic in conformance.mjs");
  assert.match(conformanceSrc, /\bconformanceRun\b/, "Panel 7 must delegate fixture execution to sdkBridge.conformanceRun");
});

test("Studio closes its init options while preserving the SDK and critical-field defaults", () => {
  const config = { supportedMajor: 1, capabilities: [], limits: { maxInputBytes: 4096, maxListLength: 4 } };
  // Standalone v0 clients still accept extra metadata, as declared in index.d.ts.
  canonicalSdk.init({ ...config, label: "demo", limits: { ...config.limits, label: "demo" } }).free();
  for (const invalid of [
    { ...config, knownCriticalField: ["a"] },
    { ...config, limits: { ...config.limits, maxBytes: 5 } },
    { ...config, limits: null },
    { ...config, limits: { maxInputBytes: 4096 } },
    { ...config, knownCritical: [1] },
  ]) {
    assert.throws(() => handle_release(init(invalid)), (e) => e instanceof SdkError && e.code === "INVALID_INPUT");
  }
  for (const [fields, expected] of [
    [{}, ["policy-id", "audience"]],
    [{ knownCritical: ["legacy"] }, ["legacy"]],
    [{ knownCriticalFields: null, knownCritical: ["legacy"] }, ["legacy"]],
    [{ knownCritical: ["legacy"], knownCriticalFields: ["current"] }, ["current"]],
  ]) {
    const handle = init({ ...config, ...fields });
    try {
      assert.equal(canonicalSdk.negotiateVersion(handle, 1, 0, expected).status, "CONTINUE");
      assert.equal(canonicalSdk.negotiateVersion(handle, 1, 0, ["other"]).reason, "UNSUPPORTED_CRITICAL_FIELD");
    } finally {
      handle_release(handle);
    }
  }
});

test("index.html and styles.css comply with CDL-BRANDING.md, CSP, accessibility, and 3 themes", async () => {
  const html = await readFile(join(APP_DIR, "index.html"), "utf8");
  const css = await readFile(join(APP_DIR, "styles.css"), "utf8");
  const themeCss = await readFile(join(APP_DIR, "branding", "cdl-theme.css"), "utf8");

  // Strict CSP header & meta tag
  assert.ok(html.includes('http-equiv="Content-Security-Policy"'), "CSP meta tag missing");
  assert.ok(html.includes(META_CSP), "CSP meta policy does not match strict directive");
  for (const policy of [META_CSP, STRICT_CSP]) {
    assert.match(policy, /script-src 'self' 'wasm-unsafe-eval';/);
    assert.doesNotMatch(policy, /'unsafe-eval'|'unsafe-inline'/);
  }
  assert.ok(META_CSP.includes("object-src 'none'"), "META_CSP must include object-src 'none'");
  assert.ok(STRICT_CSP.includes("frame-ancestors 'none'"), "STRICT_CSP must include frame-ancestors 'none'");
  assert.ok(STRICT_CSP.includes("object-src 'none'"), "STRICT_CSP must include object-src 'none'");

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
    join(APP_DIR, "src", "scenarios.mjs"),
    ...(await readdir(join(APP_DIR, "src", "panels"))).map((f) => join(APP_DIR, "src", "panels", f)),
  ];
  for (const file of srcFiles) {
    const content = await readFile(file, "utf8");
    assert.ok(!/setAttribute\(\s*["']style["']/i.test(content), `Inline style attribute forbidden in ${file}`);
    assert.ok(
      !/\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b|\beval\s*\(/.test(content),
      `Unsafe DOM/XSS sink forbidden in ${file}`
    );
  }

  // 7 workbench tabs & sections + Alt+7 shortcut
  const navTabMatches = [...html.matchAll(/data-panel-target="([^"]+)"/g)].map((m) => m[1]);
  assert.equal(navTabMatches.length, 7, "index.html must define 7 workbench nav tabs");
  assert.ok(navTabMatches.includes("panel-conformance"), "Panel 7 nav tab missing");
  const sectionMatches = [...html.matchAll(/<section id="(panel-[^"]+)" class="panel-section"/g)].map((m) => m[1]);
  assert.equal(sectionMatches.length, 7, "index.html must define 7 panel sections");
  assert.ok(sectionMatches.includes("panel-conformance"), "Panel 7 section missing");
  assert.ok(html.includes("<kbd>Alt</kbd>+<kbd>7</kbd>"), "Alt+7 shortcut legend missing");
  assert.ok(html.includes("P11 Diversity"), "Tab 2 label must mention P11 Diversity");
  assert.ok(html.includes("evaluateDiversity"), "Panel 2 fallback must mention evaluateDiversity");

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

test("R0 envelopes name the pending gates on a pass and carry no arithmetic_gate on a failure", () => {
  const byId = new Map(DEMO_SCENARIOS.map((sc) => [sc.id, evaluateScenario(sc)]));
  const pass = byId.get("DS-001");
  assert.deepEqual(pass.blockedBy, ["D1", "D3", "D4"]);
  assert.deepEqual(pass.gate_pending, ["D1-eligible-set-completeness", "D3-cryptographic-verification", "D4-canonical-wire"]);
  for (const id of ["DS-002", "DS-003", "DS-004", "DS-020"]) {
    assert.equal(byId.get(id).arithmetic_gate, undefined, id);
    assert.equal(byId.get(id).gate_pending, undefined, id);
  }
});

// The reference is `cipherrep-refapp run-fixture`: a failed R0 fixture has a status and no arithmetic_gate.
test("Panel 7 reports no arithmetic_gate for a failed R0 fixture, as the CLI does", async () => {
  const handle = init({ supportedMajor: 1, capabilities: ["mock"], limits: { maxInputBytes: 65536, maxListLength: 256 } });
  try {
    for (const [name, status, reason] of [
      ["arithmetic-spec-fail-1799-of-20", "INVALID", "POLICY_MISMATCH"],
      ["arithmetic-rating-null", "INVALID", "INVALID_ENCODING"],
    ]) {
      const rawJson = await readFile(new URL(`../../../tests/fixtures/arithmetic/${name}.json`, import.meta.url), "utf8");
      const { envelope, match } = evaluateFixtureWithWasm(handle, "R0-arithmetic", rawJson);
      assert.deepEqual([envelope.arithmetic_gate, envelope.status, envelope.reason, match], [undefined, status, reason, true], name);
    }
  } finally {
    handle_release(handle);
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
    assert.equal(passRes.pipeline_gate, "CONTINUE");
    assert.equal(passRes.status, null);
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
    assert.equal(conflictRes.pipeline_gate, undefined);
    assert.equal(conflictRes.status, "INVALID");
    assert.equal(conflictRes.reason, "DUPLICATE_AUTHORIZATION");
    assert.equal(validateMockBundle(JSON.stringify(conflictRes)).valid, true);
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
    document: mockPolicyDocument({
      policy_id: "p-1",
      domain_id: "d-1",
      audience_id: "a-1",
      allowed_suites: ["suite-a"],
    }),
  });

  // Dynamic lifecycle transition query via SDK
  assert.deepEqual(
    getAllowedLifecycleEvents(handle, "authorization", "issued", ["issued", "consumed", "expired", "revoked"]),
    { allowed: ["consumed", "expired", "revoked"], blockedBy: [] }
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
    assert.equal(purgeAttempt.lifecycle_gate, "INVALID");
    assert.equal(purgeAttempt.status, null);
    assert.equal(purgeAttempt.reason, "POLICY_MISMATCH");

    const retainedCheck = evaluateRetention(handle, {
      recordClass: "reputation_evidence",
      policy: { mode: "no_expiry" },
      sentAt: 1000,
      readAt: null,
      now: 1500,
      requestedAction: "evaluate",
    });
    assert.equal(retainedCheck.lifecycle_gate, "CONTINUE");
    assert.equal(retainedCheck.status, null);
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
      "/index.html",
      "/styles.css",
      "/branding/cdl-mark.svg",
      "/branding/cdl-theme.css",
      "/src/app.mjs",
      "/src/sdk-bridge.mjs",
      "/sdk/wasm-ts/src/index.mjs",
      "/sdk/wasm-ts/src/transport.mjs",
      "/sdk/wasm-ts/pkg/cipherrep_wasm.js",
    ]) {
      const res = await rawHttpGet(port, path);
      assert.equal(res.statusCode, 200, `Expected 200 OK for ${path}`);
      assert.equal(res.headers["content-security-policy"], STRICT_CSP);
      assert.match(res.headers["content-security-policy"], /\bframe-ancestors 'none'/);
      assert.match(res.headers["content-security-policy"], /\bobject-src 'none'/);
      assert.equal(res.headers["x-content-type-options"], "nosniff");
      if (path === "/sdk/wasm-ts/src/index.mjs") {
        const diskSdk = await readFile(join(REPO_ROOT, "sdk", "wasm-ts", "src", "index.mjs"), "utf8");
        assert.equal(res.body, diskSdk, "Served SDK must match canonical sdk/wasm-ts/src/index.mjs");
      }
    }

    const wasm = await fetch(`http://127.0.0.1:${port}/${WASM_PATH}`);
    assert.equal(wasm.status, 200);
    assert.equal(wasm.headers.get("content-type"), "application/wasm");
    const binary = Buffer.from(await wasm.arrayBuffer());
    assert.deepEqual(binary, await readFile(join(REPO_ROOT, WASM_PATH)));
    assert.ok(WebAssembly.validate(binary));

    for (const badPath of [
      "/../README.md",
      "/%2e%2e/README.md",
      "/src/../../CDL-BRANDING.md",
      "/sdk/wasm-ts/src/../../../etc/passwd",
      "/sdk/wasm-ts/package.json",
      "/sdk/wasm-ts/pkg/package.json",
      "/sdk/wasm-ts/pkg/unrelated.wasm",
    ]) {
      const res = await rawHttpGet(port, badPath);
      assert.equal(res.statusCode, 403, `Expected 403 Forbidden for traversal/disallowed path ${badPath}`);
    }
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
  }
});

test("AUD-016: HTTP server blocks internal files, tests, README, dotfiles, and non-asset files with 403/404 and enforces hardened CSP", async () => {
  const server = createStudioServer();
  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const { port } = server.address();

  try {
    for (const blockedPath of [
      "/server.mjs",
      "/tests/web-studio.test.mjs",
      "/README.md",
      "/.gitignore",
      "/.env",
      "/.git/HEAD",
      "/src/.hidden.mjs",
      "/branding/notes.txt",
      "/src/app.mjs/",
    ]) {
      const res = await rawHttpGet(port, blockedPath);
      assert.ok(
        res.statusCode === 403 || res.statusCode === 404,
        `Expected 403 or 404 (never 200) for ${blockedPath}, got ${res.statusCode}`
      );
      assert.notEqual(res.statusCode, 200, `${blockedPath} must never return 200 OK`);
      assert.equal(res.headers["content-security-policy"], STRICT_CSP);
      assert.match(res.headers["content-security-policy"], /\bframe-ancestors 'none'/);
      assert.match(res.headers["content-security-policy"], /\bobject-src 'none'/);
    }
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
  }
});

test("AUD-016: opaque identifiers are never trimmed and trailing whitespace fails with POLICY_MISMATCH", async () => {
  const store = createChallengeStore(["c-old"]);
  const baseParams = {
    localMajor: 1,
    msgMajor: 1,
    msgMinor: 0,
    criticalFields: ["policy-id", "audience"],
    verPolicyId: "market-trade-v1",
    verDomainId: "marketplace.trade",
    verAudienceId: "verifier-1",
    allowedSuitesText: "suite-a",
    presPolicyId: "market-trade-v1 ",
    presDomainId: "marketplace.trade",
    presAudienceId: "verifier-1",
    presSuiteId: "suite-a",
    now: 1500,
    issuedAt: 1000,
    expiresAt: 2000,
    snapshotTime: 1450,
    maxSnapshotAge: 100,
    challengeId: "c-fresh-ws",
    challengeStore: store,
    recordChallenge: false,
  };

  const inspectionRes = runVerifierInspection(baseParams);
  assert.equal(inspectionRes.status, "INVALID");
  assert.equal(inspectionRes.reason, "POLICY_MISMATCH");

  const p10Res = runP10Inspection({
    ...baseParams,
    machine: "authorization",
    events: ["issued"],
    ratings: Array(20).fill(90),
    threshold: 90,
    minimumCount: 20,
    seenChallenges: store.list(),
  });
  assert.equal(p10Res.envelope.status, "INVALID");
  assert.equal(p10Res.envelope.reason, "POLICY_MISMATCH");

  // Also verify domain_id, audience_id, and suite_id preserve trailing whitespace
  const domainMismatch = runVerifierInspection({
    ...baseParams,
    presPolicyId: "market-trade-v1",
    presDomainId: "marketplace.trade ",
  });
  assert.equal(domainMismatch.status, "INVALID");
  assert.equal(domainMismatch.reason, "POLICY_MISMATCH");

  const audienceMismatch = runVerifierInspection({
    ...baseParams,
    presPolicyId: "market-trade-v1",
    presAudienceId: "verifier-1 ",
  });
  assert.equal(audienceMismatch.status, "INVALID");
  assert.equal(audienceMismatch.reason, "AUDIENCE_MISMATCH");

  const suiteMismatch = runVerifierInspection({
    ...baseParams,
    presPolicyId: "market-trade-v1",
    allowedSuitesText: "suite-a ",
    presSuiteId: "suite-a",
  });
  assert.equal(suiteMismatch.status, "UNSUPPORTED");
  assert.equal(suiteMismatch.reason, "UNSUPPORTED_SUITE");

  // Ensure verifier.mjs and lifecycle.mjs do not call .trim() on opaque identifier inputs
  const verifierSrc = await readFile(join(APP_DIR, "src", "panels", "verifier.mjs"), "utf8");
  assert.ok(
    !/(?:verPolicyInp|verDomainInp|verAudienceInp|verSuitesInp|presPolicyInp|presDomainInp|presAudienceInp|presSuiteInp|cidInp)\.value\.trim\(/.test(
      verifierSrc
    ),
    "verifier.mjs must not call .trim() on opaque protocol identifier inputs"
  );
  const lifecycleSrc = await readFile(join(APP_DIR, "src", "panels", "lifecycle.mjs"), "utf8");
  assert.ok(
    !/(?:domainInput|audienceInput)\.value\.trim\(/.test(lifecycleSrc),
    "lifecycle.mjs must not call .trim() on opaque domain/audience inputs"
  );
});

test("AUD-016: first freshness evaluation with fresh challenge returns CONTINUE and second triggers REPLAYED_CHALLENGE", () => {
  const handle = init({
    supportedMajor: 1,
    capabilities: ["mock-verifier"],
    limits: { maxInputBytes: 65536, maxListLength: 256 },
    knownCriticalFields: ["policy-id", "audience"],
  });

  try {
    // 1. Direct check_freshness with ChallengeStore
    const directStore = createChallengeStore(["c-old"]);
    const firstFresh = check_freshness(handle, {
      now: 1500,
      verifier: { max_snapshot_age: 100, seen_challenges: [] },
      presentation: { issued_at: 1000, expires_at: 2000, snapshot_time: 1450, challenge_id: "c-fresh-1" },
      challengeStore: directStore,
      recordOnContinue: true,
    });
    assert.equal(firstFresh.freshness_gate, "CONTINUE");
    assert.equal(firstFresh.status, null);
    assert.equal(directStore.has("c-fresh-1"), true);

    const secondFresh = check_freshness(handle, {
      now: 1500,
      verifier: { max_snapshot_age: 100, seen_challenges: [] },
      presentation: { issued_at: 1000, expires_at: 2000, snapshot_time: 1450, challenge_id: "c-fresh-1" },
      challengeStore: directStore,
      recordOnContinue: true,
    });
    assert.equal(secondFresh.status, "INVALID");
    assert.equal(secondFresh.reason, "REPLAYED_CHALLENGE");

    // 2. Full Verifier panel inspection flow (must NOT self-replay on first presentation)
    const panelStore = createChallengeStore(["c-old"]);
    const params = {
      localMajor: 1,
      msgMajor: 1,
      msgMinor: 0,
      criticalFields: ["policy-id", "audience"],
      verPolicyId: "market-trade-v1",
      verDomainId: "marketplace.trade",
      verAudienceId: "verifier-1",
      allowedSuitesText: "suite-a",
      presPolicyId: "market-trade-v1",
      presDomainId: "marketplace.trade",
      presAudienceId: "verifier-1",
      presSuiteId: "suite-a",
      now: 1500,
      issuedAt: 1000,
      expiresAt: 2000,
      snapshotTime: 1450,
      maxSnapshotAge: 100,
      challengeId: "c-fresh-1",
      challengeStore: panelStore,
      recordChallenge: true,
    };

    const firstInspection = runVerifierInspection(params);
    assert.notEqual(
      firstInspection.reason,
      "REPLAYED_CHALLENGE",
      "First presentation with fresh challenge must NOT self-replay"
    );
    assert.deepEqual(firstInspection.checksPassed, ["version-gate", "policy-binding", "freshness-replay"]);
    assert.equal(firstInspection.status, "INDETERMINATE");
    assert.equal(firstInspection.reason, "CAPABILITY_UNAVAILABLE");
    assert.equal(panelStore.has("c-fresh-1"), true, "Challenge must be recorded after freshness check succeeds");

    const secondInspection = runVerifierInspection(params);
    assert.equal(secondInspection.status, "INVALID");
    assert.equal(secondInspection.reason, "REPLAYED_CHALLENGE");
  } finally {
    handle_release(handle);
  }
});

test("Panel 7: read-only confined /api/fixtures and /api/fixture endpoints enforce CSP, serve 204 fixtures, and block traversal/schema", async () => {
  const server = createStudioServer();
  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const { port } = server.address();

  try {
    const indexRes = await rawHttpGet(port, "/api/fixtures");
    assert.equal(indexRes.statusCode, 200);
    assert.equal(indexRes.headers["content-type"], "application/json; charset=utf-8");
    assert.equal(indexRes.headers["content-security-policy"], STRICT_CSP);
    assert.equal(indexRes.headers["x-content-type-options"], "nosniff");
    assert.equal(indexRes.headers["cache-control"], "no-store");

    const catalog = JSON.parse(indexRes.body);
    assert.equal(catalog.count, 204);
    assert.equal(catalog.fixtures.length, 204);
    assert.deepEqual(catalog.profiles, [
      "CR-COM-retention",
      "P02-freshness",
      "P02-policy-binding",
      "P05-lifecycle",
      "P06-version-gate",
      "P10-pipeline",
      "P11-diversity-confidence",
      "P13-claim-scope",
      "R0-arithmetic",
    ]);
    assert.ok(
      catalog.fixtures.every(
        (f) =>
          typeof f.id === "string" &&
          typeof f.profile === "string" &&
          typeof f.path === "string" &&
          !f.path.startsWith("schema/")
      )
    );

    const singleRes = await rawHttpGet(
      port,
      "/api/fixture/arithmetic/arithmetic-spec-pass-1800-of-20.json"
    );
    assert.equal(singleRes.statusCode, 200);
    assert.equal(singleRes.headers["content-type"], "application/json; charset=utf-8");
    assert.equal(singleRes.headers["content-security-policy"], STRICT_CSP);
    assert.equal(singleRes.headers["x-content-type-options"], "nosniff");
    const diskFixture = await readFile(
      join(REPO_ROOT, "tests", "fixtures", "arithmetic", "arithmetic-spec-pass-1800-of-20.json"),
      "utf8"
    );
    assert.equal(singleRes.body, diskFixture);

    // Evaluate served fixture raw JSON through Rust/WASM conformanceRun
    const handle = init({
      supportedMajor: 1,
      knownCriticalFields: ["policy-id", "audience"],
      capabilities: ["clock", "storage"],
      limits: { maxInputBytes: 1024 * 1024, maxListLength: 10_000 },
    });
    try {
      const outcome = evaluateFixtureWithWasm(handle, "R0-arithmetic", singleRes.body);
      assert.equal(outcome.match, true);
      assert.equal(outcome.expected.status, "VALID");
      assert.equal(outcome.actual.status, "VALID");
      assert.equal(outcome.envelope.mode, "MOCK");
      assert.equal(outcome.envelope.schema, MOCK_SCHEMA);
    } finally {
      handle_release(handle);
    }

    for (const forbidden of [
      "/api/fixture/schema/fixture-v0.1.schema.json",
      "/api/fixture/../README.md",
      "/api/fixture/arithmetic/../../package.json",
      "/api/fixture/arithmetic/.hidden.json",
      "/api/fixture/.git/config.json",
      "/api/fixture/arithmetic/sub/nested.json",
      "/api/fixture/arithmetic/not-a-json.txt",
      "/api/fixture",
      "/api/fixture/",
    ]) {
      const badRes = await rawHttpGet(port, forbidden);
      assert.equal(badRes.statusCode, 403, `Expected 403 Forbidden for ${forbidden}, got ${badRes.statusCode}`);
      assert.equal(badRes.headers["content-security-policy"], STRICT_CSP);
    }
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
  }
});

test("Panel 7: offline refapp-mock-v0 bundle validator accepts genuine exports and rejects forged claims fail-closed", () => {
  const evaluated = evaluateAllScenarios();
  const genuineWebReport = {
    banner: MOCK_BANNER,
    mode: "MOCK",
    crypto: "none",
    suite_id: null,
    schema: MOCK_SCHEMA,
    scenario_count: evaluated.length,
    scenarios: evaluated.map(({ scenario, envelope }) => ({
      id: scenario.id,
      title: scenario.title,
      category: scenario.category,
      fixture_id: scenario.fixture_id,
      gap: scenario.gap,
      blockedBy: scenario.blockedBy,
      envelope,
    })),
  };

  const validWebRes = validateMockBundle(JSON.stringify(genuineWebReport));
  assert.equal(validWebRes.valid, true, `Expected valid export, got: ${validWebRes.violations.join("; ")}`);
  assert.equal(validWebRes.envelopeCount, 26);
  assert.deepEqual(validWebRes.violations, []);

  const genuineSingleEnvelope = {
    schema: MOCK_SCHEMA,
    mode: "MOCK",
    crypto: "none",
    suite_id: null,
    banner: MOCK_BANNER,
    operation: "check",
    arithmetic_gate: "PASS",
    status: null,
  };
  assert.equal(validateMockBundle(genuineSingleEnvelope).valid, true);

  // Reject forged status: "VALID"
  const forgedValid = validateMockBundle({
    ...genuineSingleEnvelope,
    status: "VALID",
  });
  assert.equal(forgedValid.valid, false);
  assert.ok(forgedValid.violations.some((v) => v.includes('status must NEVER be "VALID"')));

  // Reject forged status: "CONTINUE"
  const forgedContinue = validateMockBundle({
    ...genuineSingleEnvelope,
    status: "CONTINUE",
  });
  assert.equal(forgedContinue.valid, false);
  assert.ok(forgedContinue.violations.some((v) => v.includes('status must NEVER be "CONTINUE"')));

  // Reject forged mode: "REAL"
  const forgedMode = validateMockBundle({
    ...genuineSingleEnvelope,
    mode: "REAL",
  });
  assert.equal(forgedMode.valid, false);
  assert.ok(forgedMode.violations.some((v) => v.includes('mode must equal "MOCK"')));

  // Reject non-null suite_id
  const forgedSuite = validateMockBundle({
    ...genuineSingleEnvelope,
    suite_id: "suite-a",
  });
  assert.equal(forgedSuite.valid, false);
  assert.ok(forgedSuite.violations.some((v) => v.includes("suite_id must be explicitly null")));

  // Reject missing banner
  const missingBanner = { ...genuineSingleEnvelope };
  delete missingBanner.banner;
  const missingBannerRes = validateMockBundle(missingBanner);
  assert.equal(missingBannerRes.valid, false);
  assert.ok(missingBannerRes.violations.some((v) => v.includes("banner must exactly match")));

  // Reject nested scenario overclaim
  const forgedNested = {
    ...genuineWebReport,
    scenarios: [
      ...genuineWebReport.scenarios.slice(0, 1),
      {
        id: "DS-FORGED",
        envelope: { ...genuineSingleEnvelope, status: "VALID" },
      },
    ],
  };
  const nestedRes = validateMockBundle(forgedNested);
  assert.equal(nestedRes.valid, false);
  assert.ok(nestedRes.violations.some((v) => v.includes("scenarios[1].envelope.status")));
});

// cipherrep-refapp's tests run verify-bundle on the same sample, so the two halves meet on it.
test("Panel 6 export is the checked-in sample that verify-bundle accepts", async () => {
  const sample = await readFile(join(REPO_ROOT, "crates/cipherrep-refapp/tests/studio-export.sample.json"), "utf8");
  const results = evaluateAllScenarios();
  const exported = buildScenarioReport(results);
  assert.equal(`${JSON.stringify(exported, null, 2)}\n`, sample);

  const report = validateMockBundle(sample);
  assert.deepEqual(report.violations, []);
  assert.deepEqual(report.notices, []);
  assert.equal(report.envelopeCount, 26);

  // Every field of the on-screen envelope is in the export, under its CLI name or in summary.
  const renamed = { blockedBy: "blocking_decisions", checksPassed: "checks_passed" };
  results.forEach(({ envelope }, index) => {
    const entry = exported.scenarios[index];
    for (const [key, value] of Object.entries(envelope)) {
      if (value === null || (Array.isArray(value) && value.length === 0)) continue;
      const got = entry[renamed[key] ?? key] ?? entry.summary[key];
      assert.deepEqual(got, key === "gate_pending" ? [value].flat() : value, `${entry.scenario_id}.${key}`);
    }
  });
  assert.doesNotMatch(sample, /"(ratings|challenge_id|seen_challenges)"/);

  const legacy = validateMockBundle({
    ...exported,
    scenarios: results.map(({ scenario, envelope }) => ({ id: scenario.id, envelope })),
  });
  assert.equal(legacy.valid, true, legacy.violations.join("; "));
  assert.match(legacy.notices.join(), /verify-bundle rejects this shape/);
});

test("Panel 7: batch counts and summary follow cipherrep-refapp verify-bundle", () => {
  const single = {
    schema: MOCK_SCHEMA,
    mode: "MOCK",
    crypto: "none",
    suite_id: null,
    banner: MOCK_BANNER,
    operation: "check",
    status: null,
    summary: { count: 20 },
  };
  const batch = {
    schema: MOCK_SCHEMA,
    mode: "MOCK",
    crypto: "none",
    suite_id: null,
    banner: MOCK_BANNER,
    operation: "run-scenario",
    scenario_count: 2,
    fixture_backed_count: 2,
    gap_count: 0,
    scenarios: [single, single],
  };
  for (const genuine of [single, batch]) {
    const report = validateMockBundle(JSON.stringify(genuine));
    assert.equal(report.valid, true, report.violations.join("; "));
    assert.deepEqual(report.notices, []);
  }
  const withoutCount = { ...batch };
  delete withoutCount.scenario_count;
  const forged = [
    withoutCount,
    ...[25, 1, "2", "all 25 VALID", null].map((scenario_count) => ({ ...batch, scenario_count })),
    ...["fixture_backed_count", "gap_count"].flatMap((key) =>
      [3, -1, 1.5, "0", null].map((value) => ({ ...batch, [key]: value }))
    ),
    ...["VALID: proof verified", null, 1, []].flatMap((summary) => [
      { ...single, summary },
      { ...batch, scenarios: [single, { ...single, summary }] },
    ]),
  ];
  for (const bundle of forged) {
    const text = JSON.stringify(bundle);
    assert.equal(validateMockBundle(text).valid, false, text);
  }
});

test("Panel 7 distinguishes Studio previews from verify-bundle singles and batch entries", () => {
  const header = { schema: MOCK_SCHEMA, mode: "MOCK", crypto: "none", suite_id: null, banner: MOCK_BANNER };
  const single = { ...header, operation: "check", status: null };
  const batch = { ...header, operation: "run-scenario", scenario_count: 1, scenarios: [single] };
  const preview = { ...header, fixture_id: "p10", status: "INVALID", reason: "POLICY_MISMATCH", authorizesClaim: false };
  const local = validateMockBundle(JSON.stringify(preview));
  assert.equal(local.valid, true);
  assert.match(local.notices.join(), /verify-bundle rejects this shape/);
  for (const value of [
    { ...header, status: null }, { ...header, operation: "check" },
    { ...single, operation: "" }, { ...single, operation: 1 }, { ...single, note: "Studio only" },
    { ...single, pipeline_gate: "INVALID" }, { ...single, diversity_gate: "INVALID" },
    { ...preview, pipeline_gate: "INVALID" }, { ...preview, diversity_gate: "INVALID" },
    { ...single, summary: { pipeline_gate: "INVALID" } },
    { ...single, summary: { messages: [{ status: "ACTIVE" }] } },
    { ...preview, operation: "check" },
  ]) {
    for (const doc of [value, { ...batch, scenarios: [value] }]) {
      const result = validateMockBundle(JSON.stringify(doc));
      assert.equal(result.valid, false, JSON.stringify(doc));
    }
  }
  assert.equal(validateMockBundle({ ...batch, scenarios: [preview] }).valid, false);
  assert.equal(validateMockBundle({ ...batch, operation: undefined }).valid, false);
  assert.equal(validateMockBundle({ ...batch, scenario_count: 2, scenarios: [single, { envelope: preview }] }).valid, false);
  for (const fields of [{ pipeline_gate: "CONTINUE" }, { diversity_gate: "CONTINUE" }, { lifecycle_gate: "INVALID" }]) {
    assert.equal(validateMockBundle({ ...single, ...fields }).valid, true);
  }
});

test("Panel 7 uses the CLI byte and nested depth limits on serialized bundles", () => {
  const single = { schema: MOCK_SCHEMA, mode: "MOCK", crypto: "none", suite_id: null, banner: MOCK_BANNER, operation: "check", status: null };
  const text = JSON.stringify({ ...single, summary: { detail: "é" } });
  const limit = text + " ".repeat(1024 * 1024 - Buffer.byteLength(text));
  assert.equal(validateMockBundle(limit).valid, true);
  assert.equal(validateMockBundle(limit + " ").valid, false);
  const nested = (levels) => Array.from({ length: levels }).reduce((value) => ({ inner: value }), 0);
  assert.equal(validateMockBundle(JSON.stringify({ ...single, summary: nested(32) })).valid, true);
  assert.equal(validateMockBundle(JSON.stringify({ ...single, summary: nested(33) })).valid, false);
});

test("P10 policy-load rejection reports the SDK error code", () => {
  const { envelope } = runP10Inspection({
    localMajor: 1,
    verPolicyId: "market-trade-v1",
    verDomainId: "marketplace.trade",
    verAudienceId: "verifier-1",
    allowedSuitesText: "suite-a",
    threshold: 90,
    minimumCount: 20,
    maxSnapshotAge: NaN,
    machine: "none",
  });
  assert.equal(envelope.status, "INVALID");
  assert.equal(envelope.reason, "INVALID_ENCODING");
});

test("W4-AUD-007: validateMockBundle rejects duplicate-key smuggling and all 5 nested bypass classes", () => {
  const baseValid = {
    schema: MOCK_SCHEMA,
    mode: "MOCK",
    crypto: "none",
    suite_id: null,
    banner: MOCK_BANNER,
    operation: "check",
    status: null,
  };

  // 1. Duplicate-key smuggling
  const dupKeyPayload =
    '{"schema":"refapp-mock-v0","mode":"REAL","mode":"MOCK","crypto":"real","crypto":"none",' +
    '"suite_id":"ed25519","suite_id":null,"banner":"REAL PROOF",' +
    `"banner":"${MOCK_BANNER}","status":"VALID","status":null}`;
  const dupRes = validateMockBundle(dupKeyPayload);
  assert.equal(dupRes.valid, false, "Duplicate-key smuggling must be rejected fail-closed");

  // 2. Nested scenarios beyond depth 1
  const deepScenarios = {
    ...baseValid,
    scenarios: [
      {
        ...baseValid,
        scenarios: [{ ...baseValid, mode: "REAL", status: "VALID" }],
      },
    ],
  };
  assert.equal(validateMockBundle(deepScenarios).valid, false, "Nested scenarios beyond depth 1 must be rejected");
  assert.equal(validateMockBundle(JSON.stringify(deepScenarios)).valid, false);

  // 3. Dual schema + envelope shadowing
  const dualShadow = {
    ...baseValid,
    scenarios: [
      {
        ...baseValid,
        envelope: { mode: "REAL", status: "VALID" },
      },
    ],
  };
  assert.equal(validateMockBundle(dualShadow).valid, false, "Dual schema + forged envelope must be rejected");

  // 4. Shallow results element with forged mode/suite_id/crypto/status/envelope
  const forgedResultsItem = {
    ...baseValid,
    results: [
      {
        mode: "REAL",
        suite_id: "groth16",
        crypto: "real",
        status: "PASS",
        envelope: { status: "VALID", mode: "REAL" },
      },
    ],
  };
  assert.equal(validateMockBundle(forgedResultsItem).valid, false, "Forged results item must be rejected");

  // 5. Non-array results / scenarios and empty arrays
  for (const badCollection of [
    { ...baseValid, results: { status: "VALID", mode: "REAL" } },
    { ...baseValid, results: [] },
    { ...baseValid, scenarios: { status: "VALID", mode: "REAL" } },
    { ...baseValid, scenarios: [] },
  ]) {
    assert.equal(
      validateMockBundle(badCollection).valid,
      false,
      `Non-array/empty collection must be rejected: ${JSON.stringify(badCollection)}`
    );
  }

  // 6. Forged summary, *_gate enums, and nested sdk_gate_result / custom keys
  for (const forgedNested of [
    { ...baseValid, summary: { status: "VALID", mode: "REAL" } },
    { ...baseValid, summary: { nested: { suite_id: "groth16" } } },
    { ...baseValid, custom: { inner: { status: "CONTINUE" } } },
    { ...baseValid, diversity_gate: "VALID" },
    { ...baseValid, arithmetic_gate: "VALID" },
    { ...baseValid, pipeline_gate: "VALID" },
    { ...baseValid, lifecycle_gate: "VALID" },
    { ...baseValid, sdk_gate_result: { status: "PASS", nested: { status: "VALID" } } },
  ]) {
    assert.equal(
      validateMockBundle(forgedNested).valid,
      false,
      `Forged nested/gate payload must be rejected: ${JSON.stringify(forgedNested)}`
    );
  }
});

test("W4-AUD-008: every refapp-mock-v0 envelope emitted by sdk-bridge.mjs passes validateMockBundle and never sets status=VALID/CONTINUE", async () => {
  const handle = init({
    supportedMajor: 1,
    knownCriticalFields: ["policy-id", "audience"],
    capabilities: ["clock", "storage"],
    limits: { maxInputBytes: 1024 * 1024, maxListLength: 10_000 },
  });

  const fixturesDir = join(REPO_ROOT, "tests", "fixtures");
  const allRelPaths = (await readdir(fixturesDir, { recursive: true }))
    .map((p) => p.replaceAll("\\", "/"))
    .filter((p) => p.endsWith(".json") && !p.startsWith("schema/"))
    .sort();
  assert.equal(allRelPaths.length, 204);

  const { policyHandle } = load_policy(handle, {
    encoding: "json-utf8",
    document: JSON.stringify({
      policy_id: "p-aud008",
      domain_id: "marketplace.trade",
      audience_id: "verifier-1",
      allowed_suites: ["suite-a"],
      threshold: 90,
      minimum_count: 20,
      max_snapshot_age: 100,
    }),
  });

  const seenProfiles = new Set();
  try {
    for (const relPath of allRelPaths) {
      const rawJson = await readFile(join(fixturesDir, relPath), "utf8");
      const parsed = JSON.parse(rawJson);
      const profile = parsed.profile;
      seenProfiles.add(profile);
      const expectedRawStatus = parsed.expected.status;

      const env = conformanceRun(handle, profile, rawJson);
      assert.notEqual(env.status, "VALID", `${relPath} envelope must never emit status=VALID`);
      assert.notEqual(env.status, "CONTINUE", `${relPath} envelope must never emit status=CONTINUE`);
      assert.equal(env.rawStatus, expectedRawStatus, `${relPath} rawStatus mismatch`);

      const checkObj = validateMockBundle(env);
      assert.equal(checkObj.valid, true, `${relPath} envelope failed validateMockBundle(obj): ${checkObj.violations.join("; ")}`);
      const checkStr = validateMockBundle(JSON.stringify(env));
      assert.equal(checkStr.valid, true, `${relPath} envelope failed validateMockBundle(json): ${checkStr.violations.join("; ")}`);
      assert.match(checkStr.notices.join(), /verify-bundle rejects this shape/, relPath);

      const outcome = evaluateFixtureWithWasm(handle, profile, rawJson);
      assert.equal(outcome.match, true, `${relPath} evaluateFixtureWithWasm must still match`);
      assert.equal(outcome.actual.status, expectedRawStatus);
    }
    assert.equal(seenProfiles.size, 9, "Expected all 9 conformance profiles");

    const pipePass = evaluatePipeline(
      handle,
      policyHandle,
      {
        version: { major: 1, minor: 0, criticalFields: ["policy-id"] },
        presentedBinding: {
          policyId: "p-aud008",
          domainId: "marketplace.trade",
          suiteId: "suite-a",
          audienceId: "verifier-1",
        },
        presentation: { issuedAt: 1000, expiresAt: 2000, snapshotTime: 1450, challengeId: "c-aud8" },
        now: 1500,
        lifecycleTraces: [{ machine: "authorization", events: ["issued"] }],
        ratings: Array(20).fill(90),
      },
      []
    );
    assert.equal(pipePass.status, null);
    assert.equal(pipePass.pipeline_gate, "CONTINUE");
    assert.equal(validateMockBundle(JSON.stringify(pipePass)).valid, true);

    const retPass = evaluateRetention(handle, {
      recordClass: "reputation_evidence",
      policy: { mode: "no_expiry" },
      sentAt: 1000,
      readAt: null,
      now: 1500,
      requestedAction: "evaluate",
    });
    assert.equal(retPass.status, null);
    assert.equal(retPass.lifecycle_gate, "CONTINUE");
    assert.equal(validateMockBundle(JSON.stringify(retPass)).valid, true);

    const retSandbox = evaluate_retention({
      now: 1150,
      messages: [
        { id: "m1", sender: "s1", schedule: "AfterSend", sentAt: 1000, readAt: null, ttlSeconds: 100, bodyPreview: "hi" },
      ],
      evidenceRecords: [
        { evidenceId: "e1", linkedMessageId: "m1", domainId: "d", epoch: 1, snapshotId: "s", authorizationNullifier: "n1", ratingCommitment: "c1" },
      ],
    });
    assert.equal(validateMockBundle(JSON.stringify(retSandbox)).valid, true);

    for (const { scenario, envelope } of evaluateAllScenarios()) {
      assert.notEqual(envelope.status, "VALID", `${scenario.id} emitted VALID`);
      assert.notEqual(envelope.status, "CONTINUE", `${scenario.id} emitted CONTINUE`);
      const res = validateMockBundle(JSON.stringify(envelope));
      assert.equal(res.valid, true, `${scenario.id} failed validateMockBundle: ${res.violations.join("; ")}`);
    }
  } finally {
    handle_release(policyHandle);
    handle_release(handle);
  }
});

test("W4-AUD-012: symlinked schema dir is rejected with 403 and malformed JSON does not 500 /api/fixtures", async () => {
  const fixturesDir = join(REPO_ROOT, "tests", "fixtures");
  const symlinkPath = join(fixturesDir, `schema-alias-${process.pid}`);
  const malformedPath = join(fixturesDir, "arithmetic", `.malformed-${process.pid}.json`);
  const malformedPublicPath = join(fixturesDir, "arithmetic", `malformed-tmp-${process.pid}.json`);

  await symlink(join(fixturesDir, "schema"), symlinkPath);
  await writeFile(malformedPublicPath, "{not valid json", "utf8");

  const server = createStudioServer();
  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const { port } = server.address();

  try {
    const aliasRes = await rawHttpGet(
      port,
      `/api/fixture/schema-alias-${process.pid}/fixture-v0.1.schema.json`
    );
    assert.equal(aliasRes.statusCode, 403, `Expected 403 for symlinked schema dir, got ${aliasRes.statusCode}`);

    const indexRes = await rawHttpGet(port, "/api/fixtures");
    assert.equal(indexRes.statusCode, 200, `Expected 200 even with malformed file, got ${indexRes.statusCode}`);
    const catalog = JSON.parse(indexRes.body);
    assert.equal(catalog.count, 204);
    assert.ok(
      catalog.fixtures.every((f) => !f.path.startsWith(`schema-alias-${process.pid}/`)),
      "Symlinked schema directory must not appear in /api/fixtures"
    );
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
    await unlink(symlinkPath).catch(() => {});
    await unlink(malformedPath).catch(() => {});
    await unlink(malformedPublicPath).catch(() => {});
  }
});



test("WS-01: snapshot and presentation lifecycle report the B15 block, never CONTINUE or a terminal state", () => {
  const handle = init({ supportedMajor: 1, capabilities: ["mock"], limits: { maxInputBytes: 4096, maxListLength: 64 } });
  try {
    for (const [machine, currentState, event] of [["snapshot", "collecting", "committed"], ["presentation", "requested", "generated"]]) {
      for (const input of [{ machine, events: [] }, { machine, events: [event] }, { machine, currentState, event }]) {
        const env = lifecycleApplyEvent(handle, input);
        assert.equal(env.lifecycle_gate, "INVALID", JSON.stringify(input));
        assert.equal(env.status, "INDETERMINATE");
        assert.equal(env.reason, "CAPABILITY_UNAVAILABLE");
        assert.equal(env.blocked, true);
        assert.deepEqual(env.blockedBy, ["B15"]);
        assert.equal(env.final_state, null);
        assert.equal(validateMockBundle(env).valid, true);
      }
      assert.deepEqual(getAllowedLifecycleEvents(handle, machine, currentState, [event]), { allowed: [], blockedBy: ["B15"] });
    }
    assert.throws(() => getAllowedLifecycleEvents(handle, "authorization", "nonsense", ["issued"]), SdkError);
  } finally {
    handle_release(handle);
  }
});

test("WS-05: lifecycle traces are replayed by the SDK from its own initial state", async () => {
  const handle = init({ supportedMajor: 1, capabilities: ["mock"], limits: { maxInputBytes: 4096, maxListLength: 4 } });
  const replay = (input) => lifecycleApplyEvent(handle, input);
  try {
    assert.equal(replay({ machine: "authorization", events: [] }).final_state, "created");
    assert.equal(replay({ machine: "contribution", events: [] }).final_state, "submitted");
    assert.equal(replay({ machine: "authorization", events: ["issued", "consumed"] }).final_state, "consumed");
    assert.equal(lifecycleReplay(handle, "contribution", ["validated", "included", "revoked"]).final_state, "revoked");
    const invalidTrans = lifecycleReplay(handle, "authorization", ["consumed"]);
    assert.equal(invalidTrans.lifecycle_gate, "INVALID");
    assert.equal(invalidTrans.reason, "INVALID_TRANSITION");
    assert.equal(invalidTrans.final_state, null);
    const dupViaExport = lifecycleReplay(handle, "authorization", ["issued", "consumed", "consumed"]);
    assert.equal(dupViaExport.lifecycle_gate, "INVALID");
    assert.equal(dupViaExport.reason, "DUPLICATE_AUTHORIZATION");
    assert.equal(dupViaExport.sdk_error_alias, "AUTHORIZATION_ALREADY_CONSUMED");
    const blockedViaExport = lifecycleReplay(handle, "snapshot", ["committed"]);
    assert.equal(blockedViaExport.status, "INDETERMINATE");
    assert.equal(blockedViaExport.reason, "CAPABILITY_UNAVAILABLE");
    assert.deepEqual(blockedViaExport.blockedBy, ["B15"]);

    const twice = replay({ machine: "authorization", events: ["issued", "consumed", "consumed"] });
    assert.equal(twice.reason, "DUPLICATE_AUTHORIZATION");
    assert.equal(twice.sdk_error_alias, "AUTHORIZATION_ALREADY_CONSUMED");
    for (const [input, reason] of [
      [{ machine: "authorization", events: ["nonsense"] }, "INVALID_ENCODING"],
      [{ machine: "authorization", events: [7] }, "INVALID_ENCODING"],
      [{ machine: "nonsense", events: [] }, "INVALID_INPUT"],
      [{ machine: "authorization", events: Array(5).fill("issued") }, "INVALID_INPUT"],
      [{ machine: "authorization", currentState: "issued", events: ["consumed"] }, "INVALID_INPUT"],
    ]) {
      const env = replay(input);
      assert.equal(env.lifecycle_gate, "INVALID", JSON.stringify(input));
      assert.equal(env.reason, reason, JSON.stringify(input));
      assert.equal(env.final_state, null);
    }
    const bridge = await readFile(join(APP_DIR, "src", "sdk-bridge.mjs"), "utf8");
    assert.ok(!bridge.includes("INITIAL_STATES") && !bridge.includes('"P05-lifecycle", JSON.stringify'));
  } finally {
    handle_release(handle);
  }
});

test("WS-03: load_policy gives the Rust parser the document as written, with no defaults", () => {
  const handle = init({ supportedMajor: 1, capabilities: ["mock"], limits: { maxInputBytes: 4096, maxListLength: 64 } });
  try {
    const complete = mockPolicyDocument();
    for (const document of [
      JSON.stringify({ policy_id: "p-partial", threshold: 1 }),
      complete.replace('{"policy_id"', '{"policy_id":"p-dup","policy_id"'),
      mockPolicyDocument({ threshold: undefined }),
    ]) {
      assert.throws(() => load_policy(handle, { encoding: "json-utf8", document }), SdkError, document);
      assert.throws(() => load_policy(handle, new TextEncoder().encode(document)), SdkError, document);
    }
    handle_release(load_policy(handle, complete).policyHandle);
  } finally {
    handle_release(handle);
  }
});

test("WS-06: P10 stage badges come only from the SDK checksPassed list", () => {
  const params = {
    localMajor: 1, msgMajor: 1, msgMinor: 0, criticalFields: ["policy-id"],
    verPolicyId: "p-1", verDomainId: "d-1", verAudienceId: "a-1", allowedSuitesText: "suite-a",
    presPolicyId: "p-1", presDomainId: "d-1", presAudienceId: "a-1", presSuiteId: "suite-a",
    now: 1500, issuedAt: 1000, expiresAt: 2000, snapshotTime: 1450, maxSnapshotAge: 100,
    challengeId: "c-1", machine: "authorization", events: ["issued"],
    ratings: Array(20).fill(90), threshold: 90, minimumCount: 20,
  };
  const pass = runP10Inspection(params);
  assert.deepEqual(pass.stages.map((s) => s.badgeText), ["CONTINUE", "CONTINUE", "CONTINUE", "CONTINUE", "PASS -> CONTINUE", "gate_pending: D3, D4"]);
  assert.equal(pass.haltSummary, null);
  assert.equal(runP10Inspection({ ...params, machine: "none" }).stages[3].badgeText, "SKIPPED");

  // A rating that fails encoding used to leave every earlier stage marked CONTINUE.
  for (const change of [{ ratings: [101] }, { presPolicyId: "other" }, { events: ["issued", "consumed", "consumed"] }]) {
    const halted = runP10Inspection({ ...params, ...change });
    assert.ok(halted.stages.every((s) => s.badgeText === "not reported"), JSON.stringify(change));
    assert.equal(halted.haltSummary, `SDK halted: ${halted.envelope.status} / ${halted.envelope.reason}`);
    assert.equal(halted.envelope.pipeline_gate, undefined);
  }
});

test("WS-07: diversity presets match their P11 fixtures and envelopes stay mock-only", async () => {
  const handle = init({ supportedMajor: 1, capabilities: ["mock"], limits: { maxInputBytes: 65536, maxListLength: 1024 } });
  try {
    assert.ok(
      DIVERSITY_PRESETS.some((p) => p.fixture_id === "div-provenance-external-rejected"),
      "DIVERSITY_PRESETS must include the non-native provenance rejection preset"
    );
    for (const preset of DIVERSITY_PRESETS) {
      const fixture = JSON.parse(await readFile(join(REPO_ROOT, "tests", "fixtures", "diversity", `${preset.fixture_id}.json`), "utf8"));
      const contributions = parseContributions(preset.rows);
      assert.deepEqual(contributions, fixture.input.contributions.map((c) => ({ counterpartyId: c.counterparty_id, rating: c.rating, provenance: c.provenance })));
      const env = evaluateDiversity(handle, { contributions, policy: preset.policy });
      assert.equal(env.diversity_gate, fixture.expected.status === "CONTINUE" ? "CONTINUE" : undefined);
      assert.equal(env.reason, fixture.expected.reason ?? null);
      assert.equal(env.status, fixture.expected.status === "CONTINUE" ? null : fixture.expected.status);
      assert.equal(env.authorizesClaim, false);
      assert.deepEqual(env.gate_pending, env.diversity_gate === "CONTINUE" ? ["D1", "D3", "D4"] : undefined);
      assert.equal(validateMockBundle(JSON.stringify(env)).valid, true);
    }
    // CRLF line endings strip \r cleanly, while provenance whitespace is NOT trimmed so Rust judges it.
    assert.deepEqual(parseContributions("cp-01,90,native\r\ncp-02,85,external\r\n"), [
      { counterpartyId: "cp-01", rating: 90, provenance: "native" },
      { counterpartyId: "cp-02", rating: 85, provenance: "external" },
    ]);
    assert.deepEqual(parseContributions("cp-01,90,native "), [
      { counterpartyId: "cp-01", rating: 90, provenance: "native " },
    ]);
    const [balanced] = DIVERSITY_PRESETS;
    const untrimmedProv = evaluateDiversity(handle, {
      contributions: parseContributions("cp-01,90,native "),
      policy: balanced.policy,
    });
    assert.equal(untrimmedProv.diversity_gate, undefined);
    assert.equal(untrimmedProv.status, "INVALID");
    assert.equal(untrimmedProv.reason, "INVALID_ENCODING");

    const env = evaluateDiversity(handle, { contributions: parseContributions("cp-01,,native"), policy: balanced.policy });
    assert.equal(env.diversity_gate, undefined);
    assert.equal(env.reason, "INVALID_ENCODING");
    assert.equal(validateMockBundle(env).valid, true);
  } finally {
    handle_release(handle);
  }
});

test("apps-1: the bundle validator rejects unknown keys and nested overclaims", () => {
  const header = { schema: MOCK_SCHEMA, mode: "MOCK", crypto: "none", suite_id: null, banner: MOCK_BANNER, operation: "check", status: null };
  const forged = [
    { ...header, verified: true, result: "VALID", signature: "ok" },
    { ...header, verifier_result: "VALID" },
    { ...header, authorizesClaim: true },
    { ...header, summary: { status: ["VALID"], mode: "PRODUCTION" } },
    { ...header, summary: { status: "ACCEPTED" } },
    { ...header, summary: { mode: "PRODUCTION" } },
    { ...header, summary: { authorizesClaim: true } },
    { ...header, summary: { status: "ACTIVE" } },
    { ...header, scenario_count: 1, scenarios: [{ id: "x", verified: true, envelope: { ...header } }] },
    { ...header, results: [{ verified: true }] },
  ];
  for (const bundle of forged) {
    assert.equal(validateMockBundle(JSON.stringify(bundle)).valid, false, JSON.stringify(bundle));
  }
});

function rawHostGet(port, path, headers, setHost = true) {
  return new Promise((resolvePromise, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path, headers, setHost }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolvePromise({ statusCode: res.statusCode, type: res.headers["content-type"], body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    req.end();
  });
}

async function withStudioServer(fn) {
  const server = createStudioServer();
  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  try {
    await fn(server.address().port);
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
  }
}

test("apps-5: only loopback Host names with the bound port are answered", async () => {
  await withStudioServer(async (port) => {
    for (const host of [`127.0.0.1:${port}`, `localhost:${port}`, `LocalHost:${port}`, `[::1]:${port}`]) {
      assert.equal((await rawHostGet(port, "/api/fixtures", { Host: host })).statusCode, 200, host);
    }
    for (const host of [`attacker.example:${port}`, "127.0.0.1", `127.0.0.1:${port + 1}`, `localhost.attacker.example:${port}`]) {
      for (const path of ["/", "/api/fixtures", "/api/fixture/arithmetic/arithmetic-spec-pass-1800-of-20.json", "/src/app.mjs", "/sdk/wasm-ts/src/index.mjs"]) {
        assert.equal((await rawHostGet(port, path, { Host: host })).statusCode, 403, `${host} ${path}`);
      }
    }
    assert.equal((await rawHostGet(port, "/", {}, false)).statusCode, 400, "HTTP/1.1 without Host");
  });
});

test("error pages carry the CDL identity for navigation and stay plain text for other callers", async () => {
  await withStudioServer(async (port) => {
    const host = `127.0.0.1:${port}`;
    const page = await rawHostGet(port, "/nope.html", { Host: host, Accept: "text/html,*/*" });
    assert.equal(page.statusCode, 403);
    assert.match(page.type, /^text\/html/);
    for (const part of ["<svg ", "https://djshellshoxxx.github.io/circuitdriftlabs/\"", "https://djshellshoxxx.github.io/circuitdriftlabs/#projects\"", "/branding/cdl-theme.css"]) {
      assert.ok(page.body.includes(part), part);
    }
    const api = await rawHostGet(port, "/api/fixture/arithmetic/missing.json", { Host: host, Accept: "*/*" });
    assert.equal(api.statusCode, 404);
    assert.match(api.type, /^text\/plain/);
    assert.equal(api.body, "Not Found");
  });
});

test("apps-6: the fixture catalog shows files added to and removed from a profile directory", async () => {
  const name = `zz-catalog-${process.pid}.json`;
  const file = join(REPO_ROOT, "tests", "fixtures", "arithmetic", name);
  await withStudioServer(async (port) => {
    const listed = async () => JSON.parse((await rawHttpGet(port, "/api/fixtures")).body).fixtures.some((f) => f.path === `arithmetic/${name}`);
    assert.equal(await listed(), false);
    try {
      await writeFile(file, "{}");
      assert.equal(await listed(), true);
    } finally {
      await unlink(file);
    }
    assert.equal(await listed(), false);
  });
});

// WCAG 2.x relative luminance and contrast ratio of two #rrggbb colours.
function contrast(a, b) {
  const luminance = (hex) => {
    const [r, g, bl] = [1, 3, 5].map((i) => {
      const c = parseInt(hex.slice(i, i + 2), 16) / 255;
      return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * bl;
  };
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

test("theme tokens keep 4.5:1 for text and 3:1 for control borders in all three themes", async () => {
  const brand = await readFile(join(APP_DIR, "branding", "cdl-theme.css"), "utf8");
  const studio = await readFile(join(APP_DIR, "styles.css"), "utf8");
  const tokens = (css, selector) => {
    const start = css.indexOf(`\n${selector} {`);
    assert.notEqual(start, -1, selector);
    const block = css.slice(start, css.indexOf("}", start));
    return Object.fromEntries([...block.matchAll(/(--[a-z-]+):\s*(#[0-9a-fA-F]{6})\s*;/g)].map((m) => [m[1], m[2]]));
  };
  const dark = { ...tokens(brand, ":root"), ...tokens(studio, ":root") };
  const themes = {
    dark,
    light: { ...dark, ...tokens(studio, '[data-theme="light"]') },
    "high-contrast": { ...dark, ...tokens(studio, '[data-theme="high-contrast"]') },
  };
  const textPairs = [
    ["--studio-on-primary", "--cdl-primary"],
    ...["--cdl-text", "--cdl-muted", "--cdl-secondary"].flatMap((fg) => [[fg, "--cdl-bg"], [fg, "--cdl-panel"]]),
    ["--cdl-text", "--studio-input-bg"],
    ["--studio-danger", "--studio-danger-bg"],
    ["--cdl-success", "--studio-success-bg"],
    ["--cdl-warning", "--studio-warning-bg"],
    ["--cdl-secondary", "--studio-info-bg"],
    ["--studio-gap", "--studio-gap-bg"],
  ];
  for (const [name, theme] of Object.entries(themes)) {
    for (const [fg, bg] of textPairs) {
      assert.ok(contrast(theme[fg], theme[bg]) >= 4.5, `${name}: ${fg} on ${bg}`);
    }
    for (const bg of ["--cdl-bg", "--cdl-panel", "--studio-input-bg"]) {
      assert.ok(contrast(theme["--studio-control-border"], theme[bg]) >= 3, `${name}: control border on ${bg}`);
    }
  }
  for (const selector of [".theme-switcher", ".nav-tab", ".btn", ".field-input,\n.field-range"]) {
    const start = studio.indexOf(`\n${selector} {`);
    assert.ok(studio.slice(start, studio.indexOf("}", start)).includes("var(--studio-control-border)"), selector);
  }
});

test("messaging presentation only counts confirmed evidence and refuses pre-send read", () => {
  assert.deepEqual(summarizeRetainedEvidence([
    { evidenceStatus: "RETAINED_INTACT" }, { evidenceStatus: "INVALID_ENCODING" },
  ]), { evidencePreserved: false, retainedEvidenceCount: 1 });
  assert.deepEqual(summarizeRetainedEvidence([{ evidenceStatus: "RETAINED_INTACT" }]),
    { evidencePreserved: true, retainedEvidenceCount: 1 });
  const message = { schedule: "AfterRead", sentAt: 1010, readAt: null };
  assert.equal(canMarkMessageRead(message, 1000), false);
  assert.equal(canMarkMessageRead(message, 1010), true);
  assert.equal(canMarkMessageRead(message, Number.MAX_SAFE_INTEGER + 1), false);
  assert.equal(canMarkMessageRead({ ...message, readAt: 1010 }, 1011), false);
});
