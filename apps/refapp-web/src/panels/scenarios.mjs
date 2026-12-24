/**
 * Panel 6 — Demo Scenarios Runner (DS-001..DS-025) & JSON Export
 */

import { MOCK_BANNER, MOCK_SCHEMA } from "../sdk-bridge.mjs";
import { evaluateAllScenarios } from "../scenarios.mjs";
import {
  el,
  clearNode,
  preserveFocus,
  badge,
  renderEnvelopeResult,
  downloadJsonFile,
} from "../ui-components.mjs";

const FILTERS = [
  { id: "ALL", label: "All (25)" },
  { id: "ARITHMETIC_PASS", label: "arithmetic_gate: PASS" },
  { id: "INVALID", label: "INVALID" },
  { id: "STALE", label: "STALE" },
  { id: "UNSUPPORTED", label: "UNSUPPORTED" },
  { id: "LIFECYCLE", label: "Lifecycle" },
  { id: "GAP", label: "GAP-D / GAP-R / GAP-C / GAP-T" },
];

function classifyFilter(scenario, envelope) {
  const tags = [];
  if (envelope.arithmetic_gate === "PASS") tags.push("ARITHMETIC_PASS");
  if (envelope.status === "INVALID" || envelope.lifecycle_gate === "INVALID") tags.push("INVALID");
  if (envelope.status === "STALE") tags.push("STALE");
  if (envelope.status === "UNSUPPORTED") tags.push("UNSUPPORTED");
  if (envelope.lifecycle_gate) tags.push("LIFECYCLE");
  if (envelope.gap || scenario.gap) tags.push("GAP");
  return tags;
}

function outcomeBadgeFor(scenario, envelope) {
  if (envelope.arithmetic_gate === "PASS") {
    return badge("arithmetic_gate: PASS", "success");
  }
  if (envelope.lifecycle_gate === "CONTINUE") {
    return badge(`lifecycle_gate: CONTINUE (${envelope.final_state})`, "info");
  }
  if (envelope.lifecycle_gate === "INVALID") {
    return badge(`lifecycle_gate: INVALID (${envelope.reason})`, "danger");
  }
  if (envelope.gap) {
    return badge(`${envelope.gap} · gate_pending`, "gap");
  }
  const tone =
    envelope.status === "STALE" || envelope.status === "UNSUPPORTED" ? "warning" : "danger";
  return badge(`${envelope.status} / ${envelope.reason}`, tone);
}

export function initScenariosPanel(container, announce) {
  let activeFilter = "ALL";
  let lastRun = evaluateAllScenarios();
  let selectedId = "DS-001";

  const summaryBox = el("div", { class: "card" });
  const filterRow = el("div", { class: "button-row", role: "group", "aria-label": "Filter demo scenarios" });
  const tableWrap = el("div", { class: "table-wrap" });
  const detailBox = el("div", { class: "result-panel" });

  function render() {
    preserveFocus(container, renderResults);
  }

  function renderResults() {
    clearNode(summaryBox);
    clearNode(filterRow);
    clearNode(tableWrap);

    const gapCount = lastRun.filter((r) => Boolean(r.scenario.gap)).length;
    const bareValidCount = lastRun.filter((r) => r.envelope.status === "VALID").length;

    summaryBox.appendChild(
      el("div", { class: "card-header" }, [
        el("h3", { text: "Conformance & Scenario Run Summary" }),
        badge(`Evaluated: ${lastRun.length}/25`, "info"),
        badge(`GAP / Blocked: ${gapCount}`, "gap"),
        badge(`Bare status=VALID emitted: ${bareValidCount}`, bareValidCount === 0 ? "success" : "danger"),
      ])
    );

    FILTERS.forEach((f) => {
      filterRow.appendChild(
        el("button", {
          type: "button",
          "data-focus-key": `filter:${f.id}`,
          class: activeFilter === f.id ? "btn btn-primary" : "btn btn-secondary",
          "aria-pressed": activeFilter === f.id ? "true" : "false",
          text: f.label,
          onClick: () => {
            activeFilter = f.id;
            render();
            announce(`Filtered scenarios by ${f.label}`);
          },
        })
      );
    });

    const filtered = lastRun.filter(({ scenario, envelope }) => {
      if (activeFilter === "ALL") return true;
      return classifyFilter(scenario, envelope).includes(activeFilter);
    });

    const tbody = el("tbody");
    filtered.forEach(({ scenario, envelope }) => {
      const isSelected = scenario.id === selectedId;
      const row = el("tr", { class: isSelected ? "row-selected" : "" }, [
        el("td", { class: "mono", text: scenario.id }),
        el("td", { text: scenario.title }),
        el("td", { class: "mono", text: scenario.fixture_id || "(none — GAP)" }),
        el("td", {}, [outcomeBadgeFor(scenario, envelope)]),
        el("td", {}, [
          scenario.gap
            ? badge(`${scenario.gap} [${scenario.blockedBy.join(", ")}]`, "gap")
            : badge("Unblocked gate", "neutral"),
        ]),
        el("td", {}, [
          el("button", {
            type: "button",
            class: "btn btn-secondary",
            "data-focus-key": `inspect:${scenario.id}`,
            text: "Inspect",
            onClick: () => {
              selectedId = scenario.id;
              render();
              announce(`Inspecting ${scenario.id}`);
            },
          }),
        ]),
      ]);
      tbody.appendChild(row);
    });

    const table = el("table", { class: "data-table" }, [
      el("caption", { class: "sr-only", text: "Demo Scenarios DS-001 through DS-025 evaluation results" }),
      el("thead", {}, [
        el("tr", {}, [
          el("th", { scope: "col", text: "ID" }),
          el("th", { scope: "col", text: "Scenario" }),
          el("th", { scope: "col", text: "Fixture ID" }),
          el("th", { scope: "col", text: "Evaluated Outcome" }),
          el("th", { scope: "col", text: "GAP / Blocking" }),
          el("th", { scope: "col", text: "Inspect" }),
        ]),
      ]),
      tbody,
    ]);
    tableWrap.appendChild(table);

    const activeEntry =
      lastRun.find((r) => r.scenario.id === selectedId) || lastRun[0];
    if (activeEntry) {
      renderEnvelopeResult(detailBox, activeEntry.envelope, {
        heading: `${activeEntry.scenario.id}: ${activeEntry.scenario.title}`,
      });
    }
  }

  function exportJsonReport() {
    const report = {
      banner: MOCK_BANNER,
      mode: "MOCK",
      crypto: "none",
      suite_id: null,
      schema: MOCK_SCHEMA,
      scenario_count: lastRun.length,
      scenarios: lastRun.map(({ scenario, envelope }) => ({
        id: scenario.id,
        title: scenario.title,
        category: scenario.category,
        fixture_id: scenario.fixture_id,
        gap: scenario.gap,
        blockedBy: scenario.blockedBy,
        envelope,
      })),
    };
    downloadJsonFile("cipherrep-refapp-mock-v0-report.json", report);
    announce("Downloaded cipherrep-refapp-mock-v0-report.json locally");
  }

  clearNode(container);
  container.appendChild(
    el("div", { class: "panel-intro" }, [
      el("h2", { text: "6. Demo Scenarios Runner (DS-001..DS-025) & JSON Export" }),
      el("p", {
        text: "Execute all 25 curated reference-app scenarios through the SDK bridge, filter by gate or GAP classification, and export a client-side refapp-mock-v0 report (zero network calls).",
      }),
    ])
  );

  container.appendChild(
    el("div", { class: "button-row" }, [
      el("button", {
        type: "button",
        class: "btn btn-primary",
        text: "Run All 25 Scenarios",
        onClick: () => {
          lastRun = evaluateAllScenarios();
          render();
          announce("Executed all 25 demo scenarios");
        },
      }),
      el("button", {
        type: "button",
        class: "btn btn-secondary",
        text: "Export refapp-mock-v0 JSON Report",
        onClick: exportJsonReport,
      }),
    ])
  );

  container.appendChild(summaryBox);
  container.appendChild(filterRow);
  container.appendChild(tableWrap);
  container.appendChild(detailBox);

  render();
}
