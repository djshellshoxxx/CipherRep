/**
 * Panel 2 — Reputation Threshold & Selective Disclosure Explorer
 */

import {
  init,
  load_policy,
  mockPolicyDocument,
  evaluate_policy,
  evaluateDiversity,
  handle_release,
} from "../sdk-bridge.mjs";
import { DEMO_SCENARIOS } from "../scenarios.mjs";
import { el, clearNode, renderEnvelopeResult, renderSdkError, markInvalidFields, intField, badge, firstBadRating, badRatingNote, fieldNote, inputHint } from "../ui-components.mjs";

const PRESETS = ["DS-001", "DS-002", "DS-003", "DS-004", "DS-020"];

const DIVERSITY_FIELDS = [
  ["minUniqueCounterparties", "Minimum unique counterparties"],
  ["repeatK", "Repeat threshold k"],
  ["minRepeatCounterparties", "Minimum repeat counterparties"],
  ["perCounterpartyCap", "Per-counterparty cap"],
  ["minSaturatedDepth", "Minimum saturated depth"],
  ["minTotalRatings", "Minimum total ratings"],
];

const nativeRows = (ids, ratings) => ids.flatMap((id) => ratings.map((r) => `${id},${r},native`)).join("\n");

/** Synthetic inputs copied from P11 fixtures. The policy values are test data, not advice. */
export const DIVERSITY_PRESETS = Object.freeze([
  {
    label: "20 counterparties x 5",
    fixture_id: "div-balanced-20x5-continue",
    rows: nativeRows(Array.from({ length: 20 }, (_, i) => `cp-${String(i + 1).padStart(2, "0")}`), [80, 85, 90, 95, 100]),
    policy: { minUniqueCounterparties: 20, repeatK: 2, minRepeatCounterparties: 20, perCounterpartyCap: 5, minSaturatedDepth: 100, minTotalRatings: 100 },
  },
  {
    label: "1 counterparty x 100",
    fixture_id: "div-concentrated-1x100-policy-mismatch",
    rows: nativeRows(["cp-only"], Array(100).fill(95)),
    policy: { minUniqueCounterparties: 5, repeatK: 2, minRepeatCounterparties: 1, perCounterpartyCap: 5, minSaturatedDepth: 20, minTotalRatings: 20 },
  },
  {
    label: "Non-native provenance (external)",
    fixture_id: "div-provenance-external-rejected",
    rows: [
      "cp-1,95,native",
      "cp-1,90,native",
      "cp-2,85,native",
      "cp-3,100,external",
    ].join("\n"),
    policy: { minUniqueCounterparties: 2, repeatK: 2, minRepeatCounterparties: 1, perCounterpartyCap: 5, minSaturatedDepth: 3, minTotalRatings: 3 },
  },
]);

/** One `counterpartyId,rating,provenance` row per line. Identifiers and provenance are not trimmed; Rust judges the values. */
export function parseContributions(text) {
  return text.split(/\r?\n/).filter((line) => line.trim() !== "").map((line) => {
    const [counterpartyId, rating = "", ...rest] = line.split(",");
    return {
      counterpartyId,
      rating: /^-?\d+$/.test(rating.trim()) ? Number(rating.trim()) : Number.NaN,
      provenance: rest.join(","),
    };
  });
}

function createDiversitySection(announce) {
  const rowsInput = el("textarea", { id: "rep-div-rows", class: "field-input conf-textarea", rows: "6" });
  const policyInputs = DIVERSITY_FIELDS.map(([key]) => el("input", { id: `rep-div-${key}`, type: "number", class: "field-input" }));
  const metrics = el("div");
  const resultBox = el("div", { class: "result-panel" });
  const rowsNote = fieldNote(rowsInput);
  const hint = inputHint();

  // Names the first bad rating by its line in the box, or says what to check when nothing is marked.
  function explain(reason) {
    const lines = rowsInput.value.split(/\r?\n/);
    const filled = lines.flatMap((line, i) => (line.trim() ? [{ number: i + 1, rating: line.split(",")[1] ?? "" }] : []));
    const bad = filled[firstBadRating(filled.map((row) => row.rating))];
    rowsNote.set(bad ? `Not a whole number from 0 to 100, line ${bad.number}: ${bad.rating.trim() || "(empty)"}` : "");
    const located = bad || policyInputs.some((input) => input.hasAttribute("aria-invalid"));
    hint.set(reason === "INVALID_ENCODING" && !located ? "Check each row (counterpartyId,rating,provenance) and the policy numbers." : "");
  }

  function run(fixtureId = null) {
    clearNode(metrics);
    const policy = Object.fromEntries(DIVERSITY_FIELDS.map(([key], i) => [key, intField(policyInputs[i])]));
    const handle = init({ supportedMajor: 1, capabilities: ["mock-eval"], limits: { maxInputBytes: 65536, maxListLength: 1024 } });
    let envelope;
    try {
      envelope = evaluateDiversity(handle, { contributions: parseContributions(rowsInput.value), policy }, { fixture_id: fixtureId });
    } catch (err) {
      renderSdkError(resultBox, err);
      markInvalidFields(policyInputs, true);
      explain(err.code);
      announce(`Input rejected: ${err.code}`);
      return;
    } finally {
      handle_release(handle);
    }

    // The SDK reports zero counts for input it could not decode, so none are shown then.
    const undecoded = envelope.reason === "INVALID_ENCODING";
    markInvalidFields(policyInputs, undecoded);
    explain(envelope.reason);
    if (!undecoded) {
      metrics.appendChild(
        el("dl", { class: "kv-grid" }, [
          ["Unique counterparties", envelope.uniqueCounterparties],
          ["Repeat counterparties", envelope.repeatCounterparties],
          ["Saturated depth", envelope.saturatedDepth],
          ["Total ratings", envelope.totalRatings],
        ].flatMap(([term, value]) => [el("dt", { text: term }), el("dd", { text: value })]))
      );
    }
    renderEnvelopeResult(resultBox, envelope, { heading: "P11 Diversity Gate Output" });
    announce(
      envelope.diversity_gate
        ? `diversity_gate ${envelope.diversity_gate}`
        : `P11 diversity rejected: ${envelope.status}${envelope.reason ? ` ${envelope.reason}` : ""}`
    );
  }

  return el("div", { class: "card", id: "rep-diversity-section" }, [
    el("h3", { text: "Counterparty Diversity Candidate Metrics (P11, evaluateDiversity)" }),
    el("p", {
      class: "muted",
      text: "Candidate integer counts over synthetic rows. Not a score, a fraud probability or evidence of independence. A pass is diversity_gate: CONTINUE with D1, D3 and D4 open. Enter your own policy values or load a synthetic preset; no policy is recommended.",
    }),
    el(
      "div",
      { class: "button-row", role: "group", "aria-label": "Synthetic diversity presets" },
      DIVERSITY_PRESETS.map((preset) =>
        el("button", {
          type: "button",
          class: "btn btn-secondary",
          text: `Synthetic preset: ${preset.label}`,
          onClick: () => {
            rowsInput.value = preset.rows;
            DIVERSITY_FIELDS.forEach(([key], i) => { policyInputs[i].value = String(preset.policy[key]); });
            run(preset.fixture_id);
          },
        })
      )
    ),
    el("div", { class: "form-grid" }, [
      el("div", { class: "field-group field-span" }, [
        el("label", { for: "rep-div-rows", text: "Contributions (one counterpartyId,rating,provenance per line)" }),
        rowsInput,
        rowsNote.node,
      ]),
      ...DIVERSITY_FIELDS.map(([key, label], i) =>
        el("div", { class: "field-group" }, [el("label", { for: `rep-div-${key}`, text: label }), policyInputs[i]])
      ),
    ]),
    el("div", { class: "button-row" }, [
      el("button", { type: "button", class: "btn btn-primary", text: "Evaluate P11 Diversity Gate", onClick: () => run() }),
    ]),
    hint.node,
    metrics,
    resultBox,
  ]);
}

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

  const ratingsNote = fieldNote(ratingsInput);
  const hint = inputHint();

  function explain(reason) {
    const note = badRatingNote(ratingsInput.value);
    ratingsNote.set(note);
    const located = note || [thresholdInput, minCountInput].some((input) => input.hasAttribute("aria-invalid"));
    hint.set(reason === "INVALID_ENCODING" && !located ? "Check the ratings, the threshold and the minimum count." : "");
  }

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
    const threshold = intField(thresholdInput);
    const minimum_count = intField(minCountInput);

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
          threshold,
          minimum_count,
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
    } catch (err) {
      renderSdkError(outputBox, err);
      clearNode(mathSummary);
      clearNode(disclosureCard);
      markInvalidFields([thresholdInput, minCountInput], true);
      explain(err.code);
      announce(`Input rejected: ${err.code}`);
      return;
    } finally {
      handle_release(handle);
    }

    markInvalidFields([thresholdInput, minCountInput], false);
    explain(envelope.reason);
    renderMathBreakdown(ratings, minimum_count, envelope);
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

  function renderMathBreakdown(ratings, minimum_count, envelope) {
    clearNode(mathSummary);
    const n = ratings.length;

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
      el("h2", { text: "2. Reputation Threshold, P11 Counterparty Diversity & Selective Disclosure Explorer" }),
      el("p", {
        text: "Test DS-001..DS-004 or DS-020, enter custom synthetic ratings [0..100], or evaluate P11 counterparty diversity and native-provenance eligibility below. Passing R0 emits arithmetic_gate: PASS — never status: VALID.",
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
        ratingsNote.node,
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
  container.appendChild(hint.node);
  container.appendChild(mathSummary);
  container.appendChild(disclosureCard);
  container.appendChild(outputBox);
  container.appendChild(createDiversitySection(announce));

  evaluateCurrent();
}
