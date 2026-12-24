/**
 * Panel 2 — Reputation Threshold & Selective Disclosure Explorer
 */

import {
  init,
  load_policy,
  mockPolicyDocument,
  evaluate_policy,
  handle_release,
} from "../sdk-bridge.mjs";
import { DEMO_SCENARIOS } from "../scenarios.mjs";
import { el, clearNode, renderEnvelopeResult, badge } from "../ui-components.mjs";

const PRESETS = ["DS-001", "DS-002", "DS-003", "DS-004", "DS-020"];

export function initReputationPanel(container, announce) {
  const ratingsInput = el("input", {
    id: "rep-ratings-input",
    type: "text",
    class: "field-input",
    value: Array(20).fill(90).join(", "),
  });
  const thresholdInput = el("input", {
    id: "rep-threshold-input",
    type: "number",
    class: "field-input",
    min: "0",
    max: "100",
    value: "90",
  });
  const minCountInput = el("input", {
    id: "rep-mincount-input",
    type: "number",
    class: "field-input",
    min: "1",
    value: "20",
  });

  const mathSummary = el("div", { class: "card" });
  const disclosureCard = el("div", { class: "card" });
  const outputBox = el("div", { class: "result-panel" });

  let activeFixtureId = "arithmetic-spec-pass-1800-of-20";

  function parseRatings(text) {
    const trimmed = text.trim();
    if (!trimmed) return [];
    return trimmed.split(",").map((part) => {
      const s = part.trim();
      if (!/^-?\d+$/.test(s)) return Number.NaN;
      return Number(s);
    });
  }

  function evaluateCurrent() {
    const ratings = parseRatings(ratingsInput.value);
    const threshold = Number(thresholdInput.value);
    const minimum_count = Number(minCountInput.value);

    const handle = init({
      supportedMajor: 1,
      capabilities: ["mock-eval"],
      limits: { maxInputBytes: 65536, maxListLength: 1024 },
    });
    let envelope;
    try {
      const { policyHandle } = load_policy(handle, {
        encoding: "json-utf8",
        document: mockPolicyDocument({
          policy_id: "r0-studio-policy",
          threshold: Number.isInteger(threshold) ? threshold : 90,
          minimum_count: Number.isInteger(minimum_count) ? minimum_count : 1,
        }),
      });
      try {
        envelope = evaluate_policy(
          policyHandle,
          { ratings, threshold, minimum_count },
          { fixture_id: activeFixtureId }
        );
      } finally {
        handle_release(policyHandle);
      }
    } finally {
      handle_release(handle);
    }

    renderMathBreakdown(ratings, threshold, minimum_count, envelope);
    renderDisclosureSummary(envelope);
    renderEnvelopeResult(outputBox, envelope, {
      heading: "R0 Threshold Gate Output",
    });
    announce(
      envelope.arithmetic_gate === "PASS"
        ? "R0 check passed: arithmetic_gate PASS (noncryptographic mock)"
        : `R0 check failed: ${envelope.status} / ${envelope.reason}`
    );
  }

  function renderMathBreakdown(ratings, threshold, minimum_count, envelope) {
    clearNode(mathSummary);
    const n = ratings.length;
    const validIntegers = ratings.every((r) => Number.isInteger(r) && r >= 0 && r <= 100);
    const s = validIntegers ? ratings.reduce((a, b) => a + b, 0) : null;
    const required = Number.isInteger(threshold) ? threshold * n : null;

    mathSummary.appendChild(el("h3", { text: "Exact Integer Check (Profile R0)" }));
    mathSummary.appendChild(
      el("p", {
        class: "muted",
        text: "No division or floating-point rounding: verifies N >= M, N > 0, S >= T * N, and 0 <= S <= 100 * N.",
      })
    );

    const grid = el("dl", { class: "kv-grid" }, [
      el("dt", { text: "Count (N)" }),
      el("dd", { text: `${n} (requires N >= ${minimum_count} and N > 0)` }),
      el("dt", { text: "Sum (S)" }),
      el("dd", { text: s !== null ? `${s} (bounds: 0 <= S <= ${100 * n})` : "Invalid integer rating present" }),
      el("dt", { text: "Required Sum (T * N)" }),
      el("dd", { text: required !== null ? `${threshold} * ${n} = ${required}` : "Invalid threshold" }),
      el("dt", { text: "Gate Result" }),
      el("dd", {}, [
        badge(
          envelope.arithmetic_gate === "PASS"
            ? "arithmetic_gate: PASS (never status: VALID)"
            : `${envelope.status}: ${envelope.reason}`,
          envelope.arithmetic_gate === "PASS" ? "success" : "danger"
        ),
      ]),
    ]);
    mathSummary.appendChild(grid);
  }

  function renderDisclosureSummary(envelope) {
    clearNode(disclosureCard);
    disclosureCard.appendChild(el("h3", { text: "Selective-Disclosure Boundary" }));
    disclosureCard.appendChild(
      el("div", { class: "two-col" }, [
        el("div", { class: "sub-box" }, [
          el("h4", { text: "What a Verifier Sees (Target v1)" }),
          el("ul", { class: "detail-list" }, [
            el("li", { text: `Policy predicate: ${envelope.arithmetic_gate || "FAIL"} (T=${thresholdInput.value}, M=${minCountInput.value})` }),
            el("li", { text: "Policy ID, domain ID, audience ID, snapshot epoch" }),
            el("li", { text: "Coarse outcome vocabulary (never bare ratings)" }),
          ]),
        ]),
        el("div", { class: "sub-box" }, [
          el("h4", { text: "What Stays Hidden (Target v1 — Pending D3/D5)" }),
          el("ul", { class: "detail-list" }, [
            el("li", { text: "Individual ratings r_i and rater identities" }),
            el("li", { text: "Exact sum S beyond threshold tier (subject to D5 count policy)" }),
            el("li", { text: "R-B Caveat: this studio has NO cryptography; inputs above are plain local JSON." }),
          ]),
        ]),
      ])
    );
  }

  clearNode(container);
  container.appendChild(
    el("div", { class: "panel-intro" }, [
      el("h2", { text: "2. Reputation Threshold & Selective Disclosure Explorer" }),
      el("p", {
        text: "Test DS-001..DS-004 or DS-020, or enter custom synthetic ratings [0..100]. Passing R0 emits arithmetic_gate: PASS — never status: VALID.",
      }),
    ])
  );

  const presetRow = el(
    "div",
    { class: "button-row", role: "group", "aria-label": "Arithmetic demo presets" },
    PRESETS.map((id) => {
      const sc = DEMO_SCENARIOS.find((s) => s.id === id);
      return el("button", {
        type: "button",
        class: "btn btn-secondary",
        text: `${sc.id}: ${sc.title}`,
        onClick: () => {
          activeFixtureId = sc.fixture_id;
          ratingsInput.value = sc.input.ratings.join(", ");
          thresholdInput.value = String(sc.input.threshold);
          minCountInput.value = String(sc.input.minimum_count);
          evaluateCurrent();
        },
      });
    })
  );

  const formCard = el("div", { class: "card" }, [
    el("h3", { text: "Synthetic Inputs (MOCK)" }),
    presetRow,
    el("div", { class: "form-grid" }, [
      el("div", { class: "field-group field-span" }, [
        el("label", { for: "rep-ratings-input", text: "Synthetic Ratings (comma-separated integers in [0, 100])" }),
        ratingsInput,
      ]),
      el("div", { class: "field-group" }, [
        el("label", { for: "rep-threshold-input", text: "Threshold T [0..100]" }),
        thresholdInput,
      ]),
      el("div", { class: "field-group" }, [
        el("label", { for: "rep-mincount-input", text: "Minimum Count M (>= 1)" }),
        minCountInput,
      ]),
    ]),
    el("div", { class: "button-row" }, [
      el("button", {
        type: "button",
        class: "btn btn-primary",
        text: "Evaluate R0 Policy Gate",
        onClick: () => {
          activeFixtureId = null;
          evaluateCurrent();
        },
      }),
    ]),
  ]);

  container.appendChild(formCard);
  container.appendChild(mathSummary);
  container.appendChild(disclosureCard);
  container.appendChild(outputBox);

  evaluateCurrent();
}
