/**
 * Panel 7 — Conformance Fixture Explorer (Rust/WASM) & Offline refapp-mock-v0 Bundle Validator
 * Zero protocol logic lives here: all conformance evaluations execute directly through
 * sdkBridge.conformanceRun (real Rust/WASM cipherrep-wasm).
 */

import {
  MOCK_BANNER,
  MOCK_SCHEMA,
  init,
  conformanceRun,
  handle_release,
  parseStrictIJson,
} from "../sdk-bridge.mjs";
import { evaluateAllScenarios, buildScenarioReport } from "../scenarios.mjs";
import { el, clearNode, preserveFocus, PHONE_QUERY, badge, renderEnvelopeResult, revealResult } from "../ui-components.mjs";

const PROFILE_FILTERS = Object.freeze([
  "ALL",
  "R0-arithmetic",
  "P06-version-gate",
  "P02-policy-binding",
  "P02-freshness",
  "P05-lifecycle",
  "P10-pipeline",
  "CR-COM-retention",
  "P11-diversity-confidence",
]);

const ALLOWED_NON_PASSING_STATUSES = new Set([
  "INVALID",
  "UNSUPPORTED",
  "STALE",
  "INDETERMINATE",
]);

// Closed key sets. The first group of each mirrors crates/cipherrep-refapp/src/envelope.rs;
// the rest are keys that only the studio emits.
const ENVELOPE_KEYS = new Set([
  "schema", "mode", "crypto", "suite_id", "banner", "operation", "scenario_id", "fixture_id", "profile",
  "status", "reason", "arithmetic_gate", "lifecycle_gate", "pipeline_gate", "diversity_gate", "final_state",
  "gap", "blocking_decisions", "gate_pending", "checks_passed", "provisional_notice", "disclosures", "summary",
  "gate", "policy_gate", "freshness_gate", "policyId", "checksPassed", "authorizesClaim", "accepted",
  "reasonCode", "nextState", "idempotentReplay", "sdk_error_alias", "rejected_at_state", "rejected_event",
  "blocked", "blockedBy", "note", "suggested_status", "suggested_reason", "sdk_gate_result", "contract",
  "recordClass", "requestedAction", "state", "now", "messages", "evidenceRecords", "invariant",
  "uniqueCounterparties", "repeatCounterparties", "saturatedDepth", "totalRatings", "fixtureSet", "target",
  "results",
]);
const BATCH_KEYS = new Set([
  "schema", "mode", "crypto", "suite_id", "banner", "operation", "scenario_count", "fixture_backed_count",
  "gap_count", "scenarios",
]);
const WRAPPER_KEYS = new Set(["id", "title", "category", "scenario", "fixture_id", "gap", "blockedBy", "envelope"]);
// Local message states of the CR-COM-001 sandbox, allowed only on its message rows.
const SANDBOX_MESSAGE_STATUSES = new Set([
  "ACTIVE", "ACTIVE_NO_EXPIRY", "AWAITING_READ", "EXPIRED_PURGED", "INVALID_ENCODING", "UNSUPPORTED_SCHEDULE",
]);

const GATE_ENUMS = Object.freeze({
  arithmetic_gate: new Set(["PASS", "FAIL"]),
  diversity_gate: new Set(["CONTINUE", "INVALID"]),
  pipeline_gate: new Set(["CONTINUE", "INVALID"]),
  lifecycle_gate: new Set(["CONTINUE", "INVALID"]),
  policy_gate: new Set(["CONTINUE", "INVALID"]),
  freshness_gate: new Set(["CONTINUE", "INVALID"]),
  gate: new Set(["CONTINUE", "INVALID"]),
});
const GENERIC_GATE_VALUES = new Set(["PASS", "FAIL", "CONTINUE", "INVALID"]);
const MAX_WALK_DEPTH = 64;

const LEGACY_REPORT_NOTICE =
  "Report from an earlier Studio build: cipherrep-refapp verify-bundle rejects this shape. Export it again from Panel 6.";

const isPlainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

function validateGateFields(obj, pathLabel, violations) {
  for (const [key, val] of Object.entries(obj)) {
    if (key === "gate" || key.endsWith("_gate")) {
      const allowed = Object.hasOwn(GATE_ENUMS, key) ? GATE_ENUMS[key] : GENERIC_GATE_VALUES;
      if (val === "VALID" || typeof val !== "string" || !allowed.has(val)) {
        violations.push(
          `${pathLabel}.${key} has illegal value ${JSON.stringify(val)} (expected ${Array.from(allowed).join("/")}).`
        );
      }
    }
  }
}

function validateKeys(obj, allowed, pathLabel, violations) {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) violations.push(`${pathLabel}.${key} is not a refapp-mock-v0 key.`);
  }
}

function validateEnvelopeObject(obj, pathLabel, violations, allowedKeys = ENVELOPE_KEYS) {
  if (!isPlainObject(obj)) {
    violations.push(`${pathLabel} must be a JSON object.`);
    return;
  }
  if (obj.schema !== MOCK_SCHEMA) {
    violations.push(
      `${pathLabel}.schema must equal "${MOCK_SCHEMA}" (got ${JSON.stringify(obj.schema ?? null)}).`
    );
  }
  if (obj.mode !== "MOCK") {
    violations.push(
      `${pathLabel}.mode must equal "MOCK" (got ${JSON.stringify(obj.mode ?? null)}).`
    );
  }
  if (obj.crypto !== "none") {
    violations.push(
      `${pathLabel}.crypto must equal "none" (got ${JSON.stringify(obj.crypto ?? null)}).`
    );
  }
  if (!Object.hasOwn(obj, "suite_id") || obj.suite_id !== null) {
    violations.push(
      `${pathLabel}.suite_id must be explicitly null in Stage R-B mock mode (got ${JSON.stringify(
        Object.hasOwn(obj, "suite_id") ? obj.suite_id : undefined
      )}).`
    );
  }
  if (obj.banner !== MOCK_BANNER) {
    violations.push(
      `${pathLabel}.banner must exactly match "${MOCK_BANNER}".`
    );
  }

  if (Object.hasOwn(obj, "status") && obj.status !== null && obj.status !== undefined) {
    if (obj.status === "VALID" || obj.status === "CONTINUE") {
      violations.push(
        `${pathLabel}.status must NEVER be "${obj.status}" in refapp-mock-v0 (illegal overclaim).`
      );
    } else if (typeof obj.status !== "string" || !ALLOWED_NON_PASSING_STATUSES.has(obj.status)) {
      violations.push(
        `${pathLabel}.status must be null or one of INVALID/UNSUPPORTED/STALE/INDETERMINATE (got ${JSON.stringify(obj.status)}).`
      );
    }
  }

  if (Object.hasOwn(obj, "authorizesClaim") && obj.authorizesClaim !== false) {
    violations.push(`${pathLabel}.authorizesClaim must be false in refapp-mock-v0.`);
  }

  if (Object.hasOwn(obj, "summary") && !isPlainObject(obj.summary)) {
    violations.push(`${pathLabel}.summary must be a JSON object.`);
  }

  validateKeys(obj, allowedKeys, pathLabel, violations);
  validateGateFields(obj, pathLabel, violations);
}

function scanNestedAntiOverclaim(node, pathLabel, violations, depth = 0) {
  if (depth > MAX_WALK_DEPTH) {
    violations.push(`${pathLabel} exceeds maximum nesting depth (${MAX_WALK_DEPTH}).`);
    return;
  }
  if (Array.isArray(node)) {
    for (let idx = 0; idx < node.length; idx++) {
      scanNestedAntiOverclaim(node[idx], `${pathLabel}[${idx}]`, violations, depth + 1);
    }
    return;
  }
  if (!isPlainObject(node)) {
    return;
  }

  if (Object.hasOwn(node, "scenarios")) {
    violations.push(`${pathLabel}.scenarios nested beyond depth 1 is forbidden in refapp-mock-v0.`);
  }

  if (Object.hasOwn(node, "status") && node.status !== null && node.status !== undefined) {
    if (node.status === "VALID" || node.status === "CONTINUE" || node.status === "PASS") {
      violations.push(
        `${pathLabel}.status must NEVER be "${node.status}" in refapp-mock-v0.`
      );
    } else if (
      !ALLOWED_NON_PASSING_STATUSES.has(node.status) &&
      !(/\.messages\[\d+\]$/.test(pathLabel) && SANDBOX_MESSAGE_STATUSES.has(node.status))
    ) {
      violations.push(
        `${pathLabel}.status must be null or one of INVALID/UNSUPPORTED/STALE/INDETERMINATE (got ${JSON.stringify(node.status)}).`
      );
    }
  }

  if (Object.hasOwn(node, "mode") && node.mode !== "MOCK") {
    violations.push(`${pathLabel}.mode must equal "MOCK" in refapp-mock-v0.`);
  }
  if (Object.hasOwn(node, "authorizesClaim") && node.authorizesClaim !== false) {
    violations.push(`${pathLabel}.authorizesClaim must be false in refapp-mock-v0.`);
  }
  if (Object.hasOwn(node, "crypto") && node.crypto !== "none") {
    violations.push(`${pathLabel}.crypto must equal "none" in refapp-mock-v0.`);
  }
  if (Object.hasOwn(node, "suite_id") && node.suite_id !== null) {
    violations.push(`${pathLabel}.suite_id must be null in Stage R-B mock mode.`);
  }

  validateGateFields(node, pathLabel, violations);

  for (const [key, val] of Object.entries(node)) {
    if (key === "envelope") {
      validateEnvelopeObject(val, `${pathLabel}.envelope`, violations);
      if (isPlainObject(val)) {
        for (const [ek, ev] of Object.entries(val)) {
          scanNestedAntiOverclaim(ev, `${pathLabel}.envelope.${ek}`, violations, depth + 2);
        }
      } else {
        scanNestedAntiOverclaim(val, `${pathLabel}.envelope`, violations, depth + 1);
      }
      continue;
    }
    scanNestedAntiOverclaim(val, `${pathLabel}.${key}`, violations, depth + 1);
  }
}

// Same rules as verify-bundle: scenario_count is required and equals the scenarios length,
// the other counts are optional integers within that length.
function validateBatchCounts(doc, violations) {
  const length = doc.scenarios.length;
  if (doc.scenario_count !== length) {
    violations.push(`root.scenario_count must equal the scenarios length (${length}).`);
  }
  for (const key of ["fixture_backed_count", "gap_count"]) {
    if (Object.hasOwn(doc, key) && !(Number.isSafeInteger(doc[key]) && doc[key] >= 0 && doc[key] <= length)) {
      violations.push(`root.${key} must be an integer from 0 to ${length}.`);
    }
  }
}

/**
 * Offline fail-closed validator for refapp-mock-v0 JSON bundles
 * (supports Web Studio exported reports, cipherrep-refapp --json --out batches, and single envelopes).
 * Reports from earlier Studio builds wrapped each envelope; they are still checked, and `notices`
 * says that verify-bundle rejects them.
 */
export function validateMockBundle(input) {
  let doc = input;
  if (typeof input === "string") {
    if (input.trim().length === 0) {
      return {
        valid: false,
        schema: null,
        mode: null,
        envelopeCount: 0,
        violations: ["Bundle input is empty; provide a JSON object."],
        notices: [],
      };
    }
    try {
      doc = parseStrictIJson(input);
    } catch (err) {
      return {
        valid: false,
        schema: null,
        mode: null,
        envelopeCount: 0,
        violations: [`Invalid strict I-JSON syntax: ${err.message}`],
        notices: [],
      };
    }
  }

  if (!isPlainObject(doc)) {
    return {
      valid: false,
      schema: null,
      mode: null,
      envelopeCount: 0,
      violations: ["Bundle JSON root must be an object."],
      notices: [],
    };
  }

  const violations = [];
  let envelopeCount = 1;
  validateEnvelopeObject(doc, "root", violations, Object.hasOwn(doc, "scenarios") ? BATCH_KEYS : ENVELOPE_KEYS);

  if (Object.hasOwn(doc, "scenarios") && doc.scenarios !== undefined) {
    if (!Array.isArray(doc.scenarios) || doc.scenarios.length === 0) {
      violations.push("root.scenarios must be a non-empty array when present.");
    } else {
      validateBatchCounts(doc, violations);
      doc.scenarios.forEach((item, index) => {
        envelopeCount++;
        const itemPath = `root.scenarios[${index}]`;
        if (!isPlainObject(item)) {
          violations.push(`${itemPath} must be a JSON object.`);
          return;
        }
        const hasEnvelope = Object.hasOwn(item, "envelope");
        const hasSchema = Object.hasOwn(item, "schema");
        if (hasEnvelope) {
          validateEnvelopeObject(item.envelope, `${itemPath}.envelope`, violations);
        }
        if (hasSchema || !hasEnvelope) {
          validateEnvelopeObject(item, itemPath, violations);
        } else {
          validateKeys(item, WRAPPER_KEYS, itemPath, violations);
        }
        if (Object.hasOwn(item, "mode") && item.mode !== "MOCK") {
          violations.push(`${itemPath}.mode must equal "MOCK" (got ${JSON.stringify(item.mode)}).`);
        }
        if (Object.hasOwn(item, "crypto") && item.crypto !== "none") {
          violations.push(`${itemPath}.crypto must equal "none" (got ${JSON.stringify(item.crypto)}).`);
        }
        if (Object.hasOwn(item, "suite_id") && item.suite_id !== null) {
          violations.push(`${itemPath}.suite_id must be null in Stage R-B mock mode.`);
        }
        if (Object.hasOwn(item, "status") && item.status !== null && item.status !== undefined) {
          if (item.status === "VALID" || item.status === "CONTINUE") {
            violations.push(
              `${itemPath}.status must NEVER be "${item.status}" in refapp-mock-v0.`
            );
          } else if (typeof item.status !== "string" || !ALLOWED_NON_PASSING_STATUSES.has(item.status)) {
            violations.push(
              `${itemPath}.status must be null or one of INVALID/UNSUPPORTED/STALE/INDETERMINATE.`
            );
          }
        }
        validateGateFields(item, itemPath, violations);
        for (const [k, v] of Object.entries(item)) {
          if (k === "envelope") {
            if (isPlainObject(v)) {
              for (const [ek, ev] of Object.entries(v)) {
                scanNestedAntiOverclaim(ev, `${itemPath}.envelope.${ek}`, violations, 2);
              }
            }
          } else {
            scanNestedAntiOverclaim(v, `${itemPath}.${k}`, violations, 1);
          }
        }
      });
    }
  }

  if (Object.hasOwn(doc, "results") && doc.results !== undefined) {
    if (!Array.isArray(doc.results) || doc.results.length === 0) {
      violations.push("root.results must be a non-empty array when present.");
    } else {
      doc.results.forEach((item, index) => {
        envelopeCount++;
        const itemPath = `root.results[${index}]`;
        if (!isPlainObject(item)) {
          violations.push(`${itemPath} must be a JSON object.`);
          return;
        }
        if (Object.hasOwn(item, "schema")) {
          validateEnvelopeObject(item, itemPath, violations);
        } else {
          validateKeys(item, new Set([...ENVELOPE_KEYS, ...WRAPPER_KEYS]), itemPath, violations);
        }
        if (Object.hasOwn(item, "mode") && item.mode !== "MOCK") {
          violations.push(`${itemPath}.mode must equal "MOCK" (got ${JSON.stringify(item.mode)}).`);
        }
        scanNestedAntiOverclaim(item, itemPath, violations, 1);
      });
    }
  }

  for (const [key, val] of Object.entries(doc)) {
    if (key === "scenarios" || key === "results") continue;
    scanNestedAntiOverclaim(val, `root.${key}`, violations, 1);
  }

  return {
    valid: violations.length === 0,
    schema: typeof doc.schema === "string" ? doc.schema : null,
    mode: typeof doc.mode === "string" ? doc.mode : null,
    envelopeCount,
    violations,
    notices: Array.isArray(doc.scenarios) && doc.scenarios.some((item) => isPlainObject(item) && Object.hasOwn(item, "envelope"))
      ? [LEGACY_REPORT_NOTICE]
      : [],
  };
}

function formatTuple(tuple) {
  if (!tuple) return "(not run)";
  return `${tuple.status ?? "null"} / ${tuple.reason ?? "null"} / ${tuple.final_state ?? "null"}`;
}

// The Actual column shows the mapped gate, so a raw VALID or CONTINUE is never printed as a
// status (docs/reference-app/architecture.md section 5.1). The match still compares raw values.
function formatActual({ envelope }) {
  const gate = ["arithmetic_gate", "lifecycle_gate", "pipeline_gate", "diversity_gate", "gate"].find((key) => envelope[key]);
  const status = envelope.status ? `, status: ${envelope.status}` : "";
  // A failed R0 check has no gate, as in `cipherrep-refapp run-fixture`; it has a status only.
  const outcome = gate ? `${gate}: ${envelope[gate]}${status}` : `status: ${envelope.status}`;
  return `${outcome} / ${envelope.reason ?? "null"} / ${envelope.final_state ?? "null"}`;
}

export function evaluateFixtureWithWasm(handle, profile, rawJson) {
  const parsed = JSON.parse(rawJson);
  const t0 = performance.now();
  const envelope = conformanceRun(handle, profile, rawJson);
  const latencyMs = performance.now() - t0;

  const expected = {
    fixture_id: parsed.fixture_id ?? null,
    status: parsed.expected?.status ?? null,
    reason: parsed.expected?.reason ?? null,
    final_state: parsed.expected?.final_state ?? null,
  };
  const actual = {
    fixture_id: envelope.fixture_id ?? envelope.fixtureId ?? null,
    status: envelope.rawStatus ?? envelope.status ?? null,
    reason: envelope.rawReason ?? envelope.reason ?? null,
    final_state: envelope.rawFinalState ?? envelope.final_state ?? envelope.finalState ?? null,
  };
  const match =
    actual.fixture_id === expected.fixture_id &&
    actual.status === expected.status &&
    actual.reason === expected.reason &&
    actual.final_state === expected.final_state;

  return { rawJson, parsed, envelope, expected, actual, match, latencyMs };
}

/** Section B. Pure JavaScript, so it is mounted even when the SDK cannot load. */
export function initBundleValidator(container, announce, { canLoadValidSample = true } = {}) {
  const bundleTextarea = el("textarea", {
    id: "conf-bundle-input",
    class: "field-input conf-textarea",
    rows: "8",
    placeholder: "Paste any exported refapp-mock-v0 JSON bundle (Web Studio export or cipherrep-refapp --json --out)...",
  });
  const bundleResultBox = el("div", { class: "result-panel" });

  function renderBundleValidation(rawText) {
    clearNode(bundleResultBox);
    const report = validateMockBundle(rawText);
    const legacy = report.valid && report.notices.length > 0;

    bundleResultBox.appendChild(
      el("div", { class: "result-header" }, [
        el("strong", { text: "Offline Anti-Overclaim Validation Report" }),
        el("div", { class: "badge-row" }, [
          badge(
            legacy
              ? "LEGACY STUDIO REPORT"
              : report.valid
                ? "VALID refapp-mock-v0 BUNDLE"
                : `REJECTED (${report.violations.length} violation${report.violations.length === 1 ? "" : "s"})`,
            legacy ? "warning" : report.valid ? "success" : "danger"
          ),
          badge(`Envelopes checked: ${report.envelopeCount}`, "info"),
        ]),
      ])
    );

    for (const notice of legacy ? report.notices : []) {
      bundleResultBox.appendChild(el("div", { class: "callout callout-warning", text: notice }));
    }

    if (report.valid) {
      bundleResultBox.appendChild(
        el("div", {
          class: "callout",
          text: `Passed all anti-overclaim invariants: schema="${MOCK_SCHEMA}", mode="MOCK", crypto="none", suite_id=null, exact MOCK_BANNER, and zero bare status="VALID" or status="CONTINUE" claims.`,
        })
      );
      announce(
        legacy
          ? `Anti-overclaim checks passed. ${LEGACY_REPORT_NOTICE}`
          : "Bundle validation passed all refapp-mock-v0 anti-overclaim invariants"
      );
    } else {
      bundleResultBox.appendChild(
        el("div", {
          class: "callout callout-warning",
          text: "Fail-closed rejection: one or more refapp-mock-v0 anti-overclaim invariants failed.",
        })
      );
      bundleResultBox.appendChild(
        el(
          "ul",
          { class: "detail-list" },
          report.violations.map((msg) => el("li", { class: "mono", text: msg }))
        )
      );
      announce(`Bundle validation failed with ${report.violations.length} violation(s)`);
    }
  }

  const validatorCard = el("div", { class: "card" }, [
    el("h3", { text: "Section B — Offline refapp-mock-v0 Bundle Validator" }),
    el("p", {
      class: "muted",
      text: "Paste any exported refapp-mock-v0 JSON bundle (from Panel 6 or `cipherrep-refapp --json --out`). Rejects forged mode/crypto/suite_id, missing MOCK banner, or illegal status=\"VALID\" / status=\"CONTINUE\" claims.",
    }),
    el("div", { class: "field-group" }, [
      el("label", { for: "conf-bundle-input", text: "refapp-mock-v0 JSON Bundle" }),
      bundleTextarea,
    ]),
    el("div", { class: "button-row" }, [
      el("button", {
        id: "conf-validate-bundle",
        type: "button",
        class: "btn btn-primary",
        text: "Validate Bundle Offline",
        onClick: () => renderBundleValidation(bundleTextarea.value),
      }),
      el("button", {
        id: "conf-load-valid-sample",
        type: "button",
        class: "btn btn-secondary",
        disabled: !canLoadValidSample,
        text: "Load Valid Sample Bundle",
        onClick: () => {
          const sample = buildScenarioReport(evaluateAllScenarios());
          bundleTextarea.value = JSON.stringify(sample, null, 2);
          renderBundleValidation(bundleTextarea.value);
        },
      }),
      el("button", {
        id: "conf-load-forged-sample",
        type: "button",
        class: "btn btn-secondary",
        text: "Load Forged Invalid Sample",
        onClick: () => {
          const forged = {
            schema: MOCK_SCHEMA,
            mode: "REAL",
            crypto: "none",
            suite_id: "suite-a",
            status: "VALID",
            note: "Tampered bundle missing banner and claiming status=VALID",
          };
          bundleTextarea.value = JSON.stringify(forged, null, 2);
          renderBundleValidation(bundleTextarea.value);
        },
      }),
      el("button", {
        id: "conf-clear-bundle",
        type: "button",
        class: "btn btn-secondary",
        text: "Clear",
        onClick: () => {
          bundleTextarea.value = "";
          clearNode(bundleResultBox);
          bundleResultBox.appendChild(
            el("p", { class: "muted", text: "Paste a bundle above and click Validate Bundle Offline." })
          );
        },
      }),
    ]),
    bundleResultBox,
  ]);

  bundleResultBox.appendChild(
    el("p", { class: "muted", text: "Paste a bundle above and click Validate Bundle Offline." })
  );
  container.appendChild(validatorCard);
}

export function initConformancePanel(container, announce) {
  let activeProfile = "ALL";
  let searchQuery = "";
  let catalog = [];
  let selectedPath = null;
  let serverAvailable = true;
  let serverStatusMessage = "Loading fixture index from local studio server…";
  let lastSuiteElapsedMs = null;
  let shownRows = "";
  const phone = window.matchMedia(PHONE_QUERY);

  const rawCache = new Map();
  const runResults = new Map();

  const summaryHeader = el("div", { class: "card-header" });
  const filterRow = el("div", {
    class: "button-row",
    role: "group",
    "aria-label": "Filter conformance fixtures by profile",
  });
  const searchInput = el("input", {
    id: "conf-search-input",
    type: "search",
    class: "field-input",
    placeholder: "Filter by fixture ID (e.g. arithmetic-spec-pass or fresh-)",
  });
  const serverNotice = el("div", { class: "callout", role: "status" });
  const tableWrap = el("div", { class: "table-wrap table-scroll", role: "region", tabindex: "0", "aria-label": "Conformance fixtures" });
  const rawFixtureBox = el("div", { class: "result-panel" });
  const wasmResultBox = el("div", { class: "result-panel" });

  function getFilteredFixtures() {
    const q = searchQuery.trim().toLowerCase();
    return catalog.filter((item) => {
      if (activeProfile !== "ALL" && item.profile !== activeProfile) return false;
      if (q && !item.id.toLowerCase().includes(q) && !item.path.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  }

  async function fetchRawFixture(item) {
    if (rawCache.has(item.path)) {
      return rawCache.get(item.path);
    }
    const res = await fetch(`/api/fixture/${item.path}`);
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} loading fixture ${item.path}`);
    }
    const raw = await res.text();
    rawCache.set(item.path, raw);
    return raw;
  }

  function createWasmHandle() {
    return init({
      supportedMajor: 1,
      knownCriticalFields: ["policy-id", "audience"],
      capabilities: ["clock", "storage"],
      limits: { maxInputBytes: 1024 * 1024, maxListLength: 10_000 },
    });
  }

  async function runSingleFixture(item) {
    if (!item) return;
    selectedPath = item.path;
    try {
      const rawJson = await fetchRawFixture(item);
      const handle = createWasmHandle();
      try {
        const outcome = evaluateFixtureWithWasm(handle, item.profile, rawJson);
        runResults.set(item.path, outcome);
        lastSuiteElapsedMs = outcome.latencyMs;
        serverStatusMessage = `Executed ${item.id} (${item.profile}) in ${outcome.latencyMs.toFixed(2)} ms — ${outcome.match ? "MATCH" : "MISMATCH"}.`;
        announce(serverStatusMessage);
      } finally {
        handle_release(handle);
      }
    } catch (err) {
      serverStatusMessage = `Failed to run ${item.id}: ${err.message}`;
      announce(serverStatusMessage);
      renderExplorer();
      return;
    }
    renderExplorer();
    revealResult(wasmResultBox);
  }

  async function runFilteredSuite() {
    const filtered = getFilteredFixtures();
    if (filtered.length === 0) {
      serverStatusMessage = "No fixtures match the active profile/search filter.";
      renderExplorer();
      return;
    }
    serverStatusMessage = `Loading and running ${filtered.length} filtered fixture(s) in Rust/WASM…`;
    renderExplorer();

    try {
      const rawEntries = await Promise.all(
        filtered.map(async (item) => ({ item, rawJson: await fetchRawFixture(item) }))
      );
      const handle = createWasmHandle();
      const suiteStart = performance.now();
      let matched = 0;
      let mismatched = 0;
      try {
        for (const { item, rawJson } of rawEntries) {
          const outcome = evaluateFixtureWithWasm(handle, item.profile, rawJson);
          runResults.set(item.path, outcome);
          if (outcome.match) matched++;
          else mismatched++;
        }
      } finally {
        handle_release(handle);
      }
      lastSuiteElapsedMs = performance.now() - suiteStart;
      if (!selectedPath || !filtered.some((f) => f.path === selectedPath)) {
        selectedPath = filtered[0].path;
      }
      serverStatusMessage = `Ran ${filtered.length} filtered fixtures in ${lastSuiteElapsedMs.toFixed(2)} ms: ${matched} MATCH, ${mismatched} MISMATCH.`;
      announce(serverStatusMessage);
    } catch (err) {
      serverStatusMessage = `Suite execution error: ${err.message}`;
      announce(serverStatusMessage);
    }
    renderExplorer();
  }

  function renderInspector() {
    clearNode(rawFixtureBox);
    clearNode(wasmResultBox);

    const selectedItem =
      catalog.find((f) => f.path === selectedPath) || getFilteredFixtures()[0] || null;
    const outcome = selectedItem ? runResults.get(selectedItem.path) : null;

    if (!selectedItem || !outcome) {
      rawFixtureBox.appendChild(el("h3", { text: "Raw Fixture JSON" }));
      rawFixtureBox.appendChild(
        el("p", {
          class: "muted",
          text: "Select and run a fixture above to inspect its raw JSON and live Rust/WASM output.",
        })
      );
      wasmResultBox.appendChild(el("h3", { text: "Rust/WASM Conformance Result" }));
      wasmResultBox.appendChild(
        el("p", {
          class: "muted",
          text: "Waiting for a fixture execution via sdkBridge.conformanceRun.",
        })
      );
      return;
    }

    rawFixtureBox.appendChild(
      el("div", { class: "result-header" }, [
        el("strong", { text: `Raw Fixture: ${selectedItem.path}` }),
        badge(selectedItem.profile, "info"),
      ])
    );
    rawFixtureBox.appendChild(
      el("pre", {
        class: "json-preview",
        tabindex: "0",
        "aria-label": `Raw JSON for ${selectedItem.id}`,
        text: outcome.rawJson,
      })
    );

    renderEnvelopeResult(wasmResultBox, outcome.envelope, {
      heading: `Rust/WASM Result: ${selectedItem.id}`,
    });
    wasmResultBox.insertBefore(
      el("dl", { class: "kv-grid" }, [
        el("dt", { text: "Comparison" }),
        el("dd", {}, [
          badge(outcome.match ? "MATCH" : "MISMATCH", outcome.match ? "success" : "danger"),
        ]),
        el("dt", { text: "WASM Latency" }),
        el("dd", { class: "mono", text: `${outcome.latencyMs.toFixed(2)} ms` }),
        el("dt", { text: "Expected (status / reason / final_state)" }),
        el("dd", { class: "mono", text: formatTuple(outcome.expected) }),
        el("dt", { text: "Actual (gate / reason / final_state)" }),
        el("dd", { class: "mono", text: formatActual(outcome) }),
      ]),
      wasmResultBox.querySelector("pre")
    );
  }

  function renderExplorer() {
    preserveFocus(container, renderCatalog);
  }

  function renderCatalog() {
    const { scrollTop, scrollLeft } = tableWrap;
    clearNode(summaryHeader);
    clearNode(filterRow);
    clearNode(serverNotice);
    clearNode(tableWrap);

    const filtered = getFilteredFixtures();
    const runEntries = filtered.map((f) => runResults.get(f.path)).filter(Boolean);
    const matchedCount = runEntries.filter((r) => r.match).length;
    const mismatchedCount = runEntries.filter((r) => !r.match).length;

    summaryHeader.appendChild(el("h3", { text: "Section A — Live Rust/WASM Fixture Runner" }));
    summaryHeader.appendChild(badge(`Catalog: ${catalog.length}`, "info"));
    summaryHeader.appendChild(badge(`Filtered: ${filtered.length}`, "neutral"));
    summaryHeader.appendChild(
      badge(
        `Matched: ${matchedCount}/${runEntries.length}`,
        runEntries.length === 0 ? "neutral" : mismatchedCount === 0 ? "success" : "danger"
      )
    );
    if (lastSuiteElapsedMs !== null) {
      summaryHeader.appendChild(badge(`Last Run: ${lastSuiteElapsedMs.toFixed(2)} ms`, "info"));
    }

    PROFILE_FILTERS.forEach((prof) => {
      const isSelected = activeProfile === prof;
      filterRow.appendChild(
        el("button", {
          type: "button",
          class: isSelected ? "btn btn-primary" : "btn btn-secondary",
          "aria-pressed": isSelected ? "true" : "false",
          "data-profile-filter": prof,
          "data-focus-key": `profile:${prof}`,
          text: prof === "ALL" ? "All Profiles" : prof,
          onClick: () => {
            activeProfile = prof;
            renderExplorer();
            announce(`Filtered conformance fixtures by ${prof}`);
          },
        })
      );
    });

    serverNotice.className = serverAvailable ? "callout" : "callout callout-warning";
    serverNotice.textContent = serverStatusMessage;

    if (!serverAvailable) {
      tableWrap.appendChild(
        el("p", {
          class: "muted",
          text: "Fixture table unavailable without the local studio server. Section B (Offline Bundle Validator) remains active below.",
        })
      );
      renderInspector();
      return;
    }

    const tbody = el("tbody");
    filtered.forEach((item) => {
      const res = runResults.get(item.path);
      const isSelected = item.path === selectedPath;
      const matchBadge = !res
        ? badge("Not run", "neutral")
        : res.match
          ? badge("MATCH", "success")
          : badge("MISMATCH", "danger");

      const runButton = el("button", {
        type: "button",
        class: "btn btn-secondary",
        "data-focus-key": `run:${item.path}`,
        text: "Run in Rust/WASM",
        "aria-label": `Run in Rust/WASM: ${item.id}`,
        onClick: () => {
          runSingleFixture(item);
        },
      });

      const row = el(
        "tr",
        {
          class: isSelected ? "row-selected" : "",
          "data-fixture-id": item.id,
          "data-fixture-profile": item.profile,
        },
        [
          el("td", { class: "mono" }, [el("span", { class: "row-id", text: item.id }), phone.matches && runButton]),
          el("td", {}, [badge(item.profile, "info")]),
          el("td", { class: "mono", text: res ? formatTuple(res.expected) : "(run to inspect)" }),
          el("td", { class: "mono", text: res ? formatActual(res) : "(not run)" }),
          el("td", {}, [matchBadge]),
          el("td", { class: "mono", text: res ? `${res.latencyMs.toFixed(2)} ms` : "—" }),
          !phone.matches && el("td", {}, [runButton]),
        ]
      );
      tbody.appendChild(row);
    });

    const table = el("table", { id: "conf-fixture-table", class: "data-table" }, [
      el("caption", {
        class: "sr-only",
        text: "Approved CipherRep conformance fixtures evaluated in Rust/WASM",
      }),
      el("thead", {}, [
        el("tr", {}, [
          el("th", { scope: "col", text: "Fixture ID" }),
          el("th", { scope: "col", text: "Profile" }),
          el("th", { scope: "col", text: "Expected (status / reason / final_state)" }),
          el("th", { scope: "col", text: "Actual (gate / reason / final_state)" }),
          el("th", { scope: "col", text: "Match" }),
          el("th", { scope: "col", text: "Latency" }),
          !phone.matches && el("th", { scope: "col", text: "Action" }),
        ]),
      ]),
      tbody,
    ]);
    tableWrap.appendChild(table);
    // The old position only means something over the same rows.
    const rowKey = filtered.map((f) => f.path).join("\n");
    tableWrap.scrollTo(scrollLeft, rowKey === shownRows ? scrollTop : 0);
    shownRows = rowKey;
    renderInspector();
  }

  async function loadFixtureIndex() {
    // A reload must not show fixture text or results read before it.
    rawCache.clear();
    runResults.clear();
    serverStatusMessage = "Loading fixture index from /api/fixtures…";
    try {
      const res = await fetch("/api/fixtures");
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const data = await res.json();
      if (!data || !Array.isArray(data.fixtures)) {
        throw new Error("Malformed /api/fixtures catalog payload");
      }
      catalog = data.fixtures;
      serverAvailable = true;
      if (!selectedPath && catalog.length > 0) {
        selectedPath = catalog[0].path;
      }
      serverStatusMessage = `Loaded ${catalog.length} approved conformance fixtures across ${data.profiles?.length ?? 0} profiles from local server.`;
      announce(serverStatusMessage);
    } catch {
      catalog = [];
      serverAvailable = false;
      serverStatusMessage =
        "Local studio fixture API (/api/fixtures) is unavailable. Start the studio via `node apps/refapp-web/server.mjs` to browse and run repository fixtures; Section B offline validation remains available.";
    }
    renderExplorer();
  }

  clearNode(container);
  container.appendChild(
    el("div", { class: "panel-intro" }, [
      el("h2", { text: "7. Conformance Fixture Explorer & Offline Bundle Validator" }),
      el("p", {
        text: "Run all repository conformance fixtures directly through the Rust/WASM SDK (`conformanceRun`) and validate exported refapp-mock-v0 JSON bundles offline against anti-overclaim invariants.",
      }),
    ])
  );

  const explorerCard = el("div", { class: "card" }, [
    summaryHeader,
    filterRow,
    el("div", { class: "form-grid" }, [
      el("div", { class: "field-group field-span" }, [
        el("label", { for: "conf-search-input", text: "Search Fixtures by ID" }),
        searchInput,
      ]),
    ]),
    el("div", { class: "button-row" }, [
      el("button", {
        id: "conf-run-selected",
        type: "button",
        class: "btn btn-primary",
        text: "Run Selected in Rust/WASM",
        onClick: () => {
          const item =
            catalog.find((f) => f.path === selectedPath) || getFilteredFixtures()[0] || null;
          runSingleFixture(item);
        },
      }),
      el("button", {
        id: "conf-run-filtered",
        type: "button",
        class: "btn btn-primary",
        text: "Run Filtered Suite in Rust/WASM",
        onClick: runFilteredSuite,
      }),
      el("button", {
        id: "conf-reload-index",
        type: "button",
        class: "btn btn-secondary",
        text: "Reload Fixture Index",
        onClick: loadFixtureIndex,
      }),
    ]),
    serverNotice,
    tableWrap,
  ]);

  searchInput.addEventListener("input", () => {
    searchQuery = searchInput.value;
    renderExplorer();
  });

  const inspectorGrid = el("div", { class: "two-col" }, [wasmResultBox, rawFixtureBox]);

  container.appendChild(explorerCard);
  container.appendChild(inspectorGrid);
  initBundleValidator(container, announce);

  phone.addEventListener("change", renderExplorer);
  renderExplorer();
  loadFixtureIndex();
}
