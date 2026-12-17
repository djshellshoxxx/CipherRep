import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import http from "node:http";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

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
  evaluate_retention,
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

test("index.html complies with CDL-BRANDING.md, strict CSP, and zero-external-asset rules", async () => {
  const html = await readFile(join(APP_DIR, "index.html"), "utf8");

  // Strict CSP header
  assert.ok(html.includes('http-equiv="Content-Security-Policy"'), "CSP meta tag missing");
  assert.ok(html.includes(STRICT_CSP), "CSP policy does not match strict directive");

  // Official CDL links & exit boundary
  assert.ok(html.includes('href="https://djshellshoxxx.github.io/circuitdriftlabs/"'), "CDL homepage link missing");
  assert.ok(html.includes('href="https://djshellshoxxx.github.io/circuitdriftlabs/#projects"'), "CDL All projects link missing");
  assert.ok(html.includes('rel="noopener noreferrer"'), "External links must use rel=noopener noreferrer");
  assert.ok(html.includes('<footer class="cdl-brand"'), "Shared <footer class=\"cdl-brand\"> missing");
  assert.ok(html.includes('src="branding/cdl-mark.svg"'), "Official cdl-mark.svg image missing");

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
    ...(await readdir(join(APP_DIR, "src", "panels"))).map((f) => join(APP_DIR, "src", "panels", f)),
  ];
  for (const file of srcFiles) {
    const content = await readFile(file, "utf8");
    assert.ok(!/setAttribute\(\s*["']style["']/i.test(content), `Inline style attribute forbidden in ${file}`);
  }

  // Accessibility, non-JS fallback, themes, and persistent MOCK banner
  assert.ok(html.includes('class="skip-link"'), "Skip-to-main link missing");
  assert.ok(html.includes("<noscript>"), "<noscript> fallback notice missing");
  assert.ok(html.includes('data-theme-choice="dark"'));
  assert.ok(html.includes('data-theme-choice="light"'));
  assert.ok(html.includes('data-theme-choice="high-contrast"'));
  assert.ok(html.includes(MOCK_BANNER), "Persistent MOCK banner missing");
});

test("All 25 scenarios (DS-001..DS-025) evaluate accurately via sdk-bridge.mjs", async () => {
  assert.equal(DEMO_SCENARIOS.length, 25);

  const byId = new Map();
  for (const sc of DEMO_SCENARIOS) {
    const env = evaluateScenario(sc);
    byId.set(sc.id, env);

    // Every envelope obeys architecture.md §5.1 rules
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

test("SDK handles, ChallengeStore replay, and D3/D4 fail-closed gates", () => {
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

test("CR-COM-001 expiring messaging never purges ReputationEvidence records", () => {
  const messages = [
    { id: "m1", sender: "s1", schedule: "AfterSend", sentAt: 1000, readAt: null, ttlSeconds: 100, bodyPreview: "hi" },
    { id: "m2", sender: "s2", schedule: "AfterRead", sentAt: 1000, readAt: null, ttlSeconds: 50, bodyPreview: "unread" },
    { id: "m3", sender: "s3", schedule: "NoExpiry", sentAt: 1000, readAt: 1001, ttlSeconds: 0, bodyPreview: "keep" },
  ];
  const evidenceRecords = [
    { evidenceId: "e1", linkedMessageId: "m1", domainId: "d", epoch: 1, snapshotId: "s", authorizationNullifier: "n1", ratingCommitment: "c1" },
    { evidenceId: "e2", linkedMessageId: "m2", domainId: "d", epoch: 1, snapshotId: "s", authorizationNullifier: "n2", ratingCommitment: "c2" },
  ];

  // At now=1150: m1 expired (AfterSend), m2 awaiting read, m3 active
  const r1 = evaluate_retention({ now: 1150, messages, evidenceRecords });
  assert.equal(r1.messages[0].status, "EXPIRED_PURGED");
  assert.equal(r1.messages[1].status, "AWAITING_READ");
  assert.equal(r1.messages[2].status, "ACTIVE_NO_EXPIRY");
  assert.equal(r1.invariant.evidencePreserved, true);
  assert.equal(r1.invariant.retainedEvidenceCount, 2);
  assert.ok(r1.evidenceRecords.every((e) => e.evidenceStatus === "RETAINED_INTACT" && !e.affectedByMessageExpiry));

  // Mark m2 read at 1150 and advance clock past TTL (now=1200) -> both m1 and m2 purged, evidence still intact!
  messages[1].readAt = 1150;
  const r2 = evaluate_retention({ now: 1200, messages, evidenceRecords });
  assert.equal(r2.messages[0].status, "EXPIRED_PURGED");
  assert.equal(r2.messages[1].status, "EXPIRED_PURGED");
  assert.equal(r2.invariant.purgedMessageCount, 2);
  assert.equal(r2.invariant.evidencePreserved, true);
  assert.equal(r2.invariant.retainedEvidenceCount, 2);
});

test("Local HTTP server serves assets with strict CSP and rejects path traversal", async () => {
  const server = createStudioServer();
  await new Promise((resolveListen) => server.listen(0, "127.0.0.1", resolveListen));
  const { port } = server.address();

  try {
    for (const path of ["/", "/styles.css", "/branding/cdl-mark.svg", "/branding/cdl-theme.css", "/src/app.mjs", "/src/sdk-bridge.mjs"]) {
      const res = await rawHttpGet(port, path);
      assert.equal(res.statusCode, 200, `Expected 200 OK for ${path}`);
      assert.equal(res.headers["content-security-policy"], STRICT_CSP);
      assert.equal(res.headers["x-content-type-options"], "nosniff");
    }

    for (const badPath of ["/../README.md", "/%2e%2e/README.md", "/src/../../CDL-BRANDING.md"]) {
      const res = await rawHttpGet(port, badPath);
      assert.equal(res.statusCode, 403, `Expected 403 Forbidden for traversal path ${badPath}`);
    }
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
  }
});
