/**
 * Panel 3 — Pseudonymous Identity & Lifecycle Workbench
 * Queries all transition rules dynamically from sdk/wasm-ts via sdk-bridge.mjs.
 */

import {
  init,
  lifecycle_apply_event,
  getAllowedLifecycleEvents,
  handle_release,
} from "../sdk-bridge.mjs";
import { DEMO_SCENARIOS } from "../scenarios.mjs";
import { el, clearNode, renderEnvelopeResult, badge } from "../ui-components.mjs";

const LC_PRESETS = ["DS-015", "DS-016", "DS-017", "DS-018", "DS-019"];

const LIFECYCLE_UI_CATALOG = Object.freeze({
  authorization: { start: "created", events: ["issued", "consumed", "expired", "revoked"] },
  contribution: { start: "submitted", events: ["validated", "included", "rejected", "superseded", "revoked"] },
  snapshot: { start: "collecting", events: ["committed", "active", "superseded", "expired"] },
  presentation: { start: "requested", events: ["generated", "verified", "rejected", "expired"] },
});

function deterministicMockLabel(seed) {
  // Non-cryptographic visual label (FNV-1a 32-bit hex) strictly for synthetic domain-separation preview.
  let h = 0x811c9dc5;
  for (let i = 0; i < seed.length; i++) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return `mock-id-${(h >>> 0).toString(16).padStart(8, "0")}`;
}

export function initLifecyclePanel(container, announce) {
  let selectedMachine = "authorization";
  let currentState = LIFECYCLE_UI_CATALOG[selectedMachine].start;
  let history = [currentState];
  let activeFixtureId = null;

  const machineSelect = el(
    "select",
    { id: "lc-machine-select", class: "field-input" },
    Object.keys(LIFECYCLE_UI_CATALOG).map((m) => el("option", { value: m, text: m }))
  );

  const stateDisplay = el("div", { class: "card" });
  const outputBox = el("div", { class: "result-panel" });

  // Pseudonym domain-separation preview inputs
  const holderSeedInput = el("input", {
    id: "lc-holder-seed",
    type: "text",
    class: "field-input",
    value: "synthetic-holder-01",
  });
  const domainInput = el("input", {
    id: "lc-domain-id",
    type: "text",
    class: "field-input",
    value: "marketplace.trade",
  });
  const audienceInput = el("input", {
    id: "lc-audience-id",
    type: "text",
    class: "field-input",
    value: "verifier-1",
  });
  const domainPreviewBox = el("div", { class: "card" });

  function withClient(fn) {
    const handle = init({
      supportedMajor: 1,
      capabilities: ["mock-lifecycle"],
      limits: { maxInputBytes: 65536, maxListLength: 256 },
    });
    try {
      return fn(handle);
    } finally {
      handle_release(handle);
    }
  }

  function runSdkLifecycle(inputPayload, fixtureId = null) {
    return withClient((handle) => lifecycle_apply_event(handle, inputPayload, { fixture_id: fixtureId }));
  }

  function applySingleEvent(ev) {
    activeFixtureId = null;
    const envelope = runSdkLifecycle(
      { machine: selectedMachine, currentState, event: ev },
      null
    );
    if (envelope.lifecycle_gate === "CONTINUE") {
      currentState = envelope.final_state;
      history.push(`-> ${ev} (${currentState})`);
      announce(`Lifecycle transitioned to ${currentState}`);
    } else {
      history.push(`x ${ev} (${envelope.reason})`);
      announce(`Lifecycle rejected ${ev}: ${envelope.reason}`);
    }
    renderStateControls();
    renderEnvelopeResult(outputBox, envelope, {
      heading: "Lifecycle Gate Output",
    });
  }

  function runPreset(sc) {
    selectedMachine = sc.input.machine;
    machineSelect.value = selectedMachine;
    activeFixtureId = sc.fixture_id;
    currentState = LIFECYCLE_UI_CATALOG[selectedMachine].start;
    history = [currentState];

    const envelope = runSdkLifecycle(sc.input, sc.fixture_id);
    if (envelope.lifecycle_gate === "CONTINUE") {
      currentState = envelope.final_state;
      history.push(...sc.input.events.map((e) => `-> ${e}`));
    } else {
      history.push(...sc.input.events.map((e) => `step ${e}`), `REJECTED: ${envelope.reason}`);
    }
    const annotated = sc.gap
      ? {
          ...envelope,
          gap: sc.gap,
          blockedBy: sc.blockedBy,
          gate_pending: `${sc.blockedBy.join("_")}_VERIFIER_MAPPING`,
        }
      : envelope;

    renderStateControls();
    renderEnvelopeResult(outputBox, annotated, {
      heading: `${sc.id} (${sc.title})`,
    });
    announce(`${sc.id}: lifecycle_gate ${annotated.lifecycle_gate}`);
  }

  function renderStateControls() {
    clearNode(stateDisplay);
    const machineMeta = LIFECYCLE_UI_CATALOG[selectedMachine];
    const { allowed: allowedFromHere, blockedBy } = withClient((handle) =>
      getAllowedLifecycleEvents(handle, selectedMachine, currentState, machineMeta.events)
    );
    const blocked = blockedBy.length > 0;
    const blockers = blockedBy.join(", ");

    stateDisplay.appendChild(
      el("div", { class: "card-header" }, [
        el("h3", { text: `State Machine: ${selectedMachine}` }),
        blocked
          ? badge(`blocked: ${blockers}`, "gap")
          : badge(`Current state: ${currentState}`, allowedFromHere.length === 0 ? "warning" : "info"),
      ])
    );
    stateDisplay.appendChild(
      el("p", {
        class: "muted",
        text: blocked
          ? `The ${selectedMachine} transition table is undecided (owner decision ${blockers}). No state or transition is reported.`
          : allowedFromHere.length === 0
            ? "Terminal state reached: any further event will be rejected (terminal-state absorption or duplicate-consume)."
            : `Valid next transitions from "${currentState}": ${allowedFromHere.join(", ")}. Trigger any event below to test acceptance or fail-closed rejection.`,
      })
    );

    const eventButtons = el(
      "div",
      { class: "button-row", role: "group", "aria-label": "Apply lifecycle event" },
      [
        ...machineMeta.events.map((ev) =>
          el("button", {
            type: "button",
            class: allowedFromHere.includes(ev) ? "btn btn-primary" : "btn btn-secondary",
            text: `Apply: ${ev}`,
            disabled: blocked,
            onClick: () => applySingleEvent(ev),
          })
        ),
        el("button", {
          type: "button",
          class: "btn btn-secondary",
          text: "Reset Machine",
          onClick: () => {
            currentState = LIFECYCLE_UI_CATALOG[selectedMachine].start;
            history = [currentState];
            activeFixtureId = null;
            renderStateControls();
            const env = runSdkLifecycle(
              { machine: selectedMachine, currentState, events: [] },
              null
            );
            renderEnvelopeResult(outputBox, env, { heading: "Lifecycle Initial State" });
            announce(
              env.blocked
                ? `${selectedMachine} machine blocked pending ${env.blockedBy.join(", ")}`
                : `Reset ${selectedMachine} machine to ${currentState}`
            );
          },
        }),
      ]
    );

    stateDisplay.appendChild(eventButtons);
    if (!blocked) {
      stateDisplay.appendChild(
        el("p", { class: "mono-trace", text: `Trace: ${history.join(" ")}` })
      );
    }
  }

  function renderDomainPreview() {
    clearNode(domainPreviewBox);
    const holder = holderSeedInput.value || "synthetic-holder-01";
    const domain = domainInput.value || "marketplace.trade";
    const audience = audienceInput.value || "verifier-1";

    const authNullifier = deterministicMockLabel(`auth|${domain}|${holder}`);
    const contextIdA = deterministicMockLabel(`ctx|${domain}|${audience}|${holder}`);
    const contextIdB = deterministicMockLabel(`ctx|${domain}|verifier-2|${holder}`);

    domainPreviewBox.appendChild(el("h3", { text: "Pseudonym & Domain-Separation Preview (MOCK)" }));
    domainPreviewBox.appendChild(
      el("dl", { class: "kv-grid" }, [
        el("dt", { text: "Domain-Scoped Nullifier Label" }),
        el("dd", { class: "mono", text: `${authNullifier} (domain=${domain})` }),
        el("dt", { text: `Context A (${audience})` }),
        el("dd", { class: "mono", text: contextIdA }),
        el("dt", { text: "Context B (verifier-2)" }),
        el("dd", { class: "mono", text: contextIdB }),
      ])
    );
    domainPreviewBox.appendChild(
      el("div", { class: "callout callout-warning", role: "note" }, [
        el("strong", { text: "No Unlinkability Claim: " }),
        el("span", {
          text: "Distinct mock labels do NOT achieve cryptographic unlinkability. Cross-verifier unlinkability is a draft goal (spec/protocol.md §9) blocked by D3, D4, and D5.",
        }),
      ])
    );
  }

  machineSelect.addEventListener("change", () => {
    selectedMachine = machineSelect.value;
    currentState = LIFECYCLE_UI_CATALOG[selectedMachine].start;
    history = [currentState];
    activeFixtureId = null;
    renderStateControls();
    const env = runSdkLifecycle({ machine: selectedMachine, currentState, events: [] }, null);
    renderEnvelopeResult(outputBox, env, { heading: "Lifecycle Initial State" });
  });

  [holderSeedInput, domainInput, audienceInput].forEach((inp) =>
    inp.addEventListener("input", renderDomainPreview)
  );

  clearNode(container);
  container.appendChild(
    el("div", { class: "panel-intro" }, [
      el("h2", { text: "3. Pseudonymous Identity & Lifecycle Workbench" }),
      el("p", {
        text: "Step through the authorization and contribution state machines. Snapshot and presentation are blocked pending owner decision B15. Lifecycle outcomes print under lifecycle_gate — never under verifier status.",
      }),
    ])
  );

  const presetBar = el(
    "div",
    { class: "button-row", role: "group", "aria-label": "Lifecycle demo presets" },
    LC_PRESETS.map((id) => {
      const sc = DEMO_SCENARIOS.find((s) => s.id === id);
      return el("button", {
        type: "button",
        class: "btn btn-secondary",
        text: `${sc.id}: ${sc.title}`,
        onClick: () => runPreset(sc),
      });
    })
  );

  container.appendChild(
    el("div", { class: "card" }, [
      el("h3", { text: "Select Machine or Demo Scenario (DS-015..DS-019)" }),
      presetBar,
      el("div", { class: "form-grid" }, [
        el("div", { class: "field-group" }, [
          el("label", { for: "lc-machine-select", text: "Lifecycle Machine" }),
          machineSelect,
        ]),
      ]),
    ])
  );
  container.appendChild(stateDisplay);
  container.appendChild(outputBox);

  container.appendChild(
    el("div", { class: "card" }, [
      el("h3", { text: "Domain-Scoped Synthetic Identifiers" }),
      el("div", { class: "form-grid" }, [
        el("div", { class: "field-group" }, [
          el("label", { for: "lc-holder-seed", text: "Synthetic Holder Label" }),
          holderSeedInput,
        ]),
        el("div", { class: "field-group" }, [
          el("label", { for: "lc-domain-id", text: "Rating Domain ID" }),
          domainInput,
        ]),
        el("div", { class: "field-group" }, [
          el("label", { for: "lc-audience-id", text: "Verifier Audience ID" }),
          audienceInput,
        ]),
      ]),
    ])
  );
  container.appendChild(domainPreviewBox);

  renderStateControls();
  renderDomainPreview();
  const initialEnv = runSdkLifecycle({ machine: selectedMachine, currentState, events: [] }, activeFixtureId);
  renderEnvelopeResult(outputBox, initialEnv, { heading: "Lifecycle Gate Output" });
}
