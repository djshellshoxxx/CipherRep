/**
 * Panel 4 — Verifier Policy, Freshness & Replay Inspector
 */

import {
  init,
  negotiate_version,
  load_policy,
  check_policy_binding,
  check_freshness,
  verify_presentation,
  validate_credential,
  createChallengeStore,
  handle_release,
} from "../sdk-bridge.mjs";
import { DEMO_SCENARIOS, evaluateScenario } from "../scenarios.mjs";
import { el, clearNode, renderEnvelopeResult, badge } from "../ui-components.mjs";

const GATE_PRESETS = [
  "DS-005",
  "DS-006",
  "DS-007",
  "DS-008",
  "DS-009",
  "DS-010",
  "DS-011",
  "DS-012",
  "DS-013",
  "DS-014",
];

const GAP_PRESETS = ["DS-021", "DS-022", "DS-023", "DS-024", "DS-025"];

export function initVerifierPanel(container, announce) {
  const challengeStore = createChallengeStore(["c-old"]);

  // Version gate fields
  const localMajorInp = el("input", { id: "vf-local-major", type: "number", class: "field-input", value: "1" });
  const msgMajorInp = el("input", { id: "vf-msg-major", type: "number", class: "field-input", value: "1" });
  const msgMinorInp = el("input", { id: "vf-msg-minor", type: "number", class: "field-input", value: "0" });
  const msgCriticalInp = el("input", { id: "vf-msg-critical", type: "text", class: "field-input", value: "policy-id, audience" });

  // Policy binding fields
  const verPolicyInp = el("input", { id: "vf-ver-policy", type: "text", class: "field-input", value: "market-trade-v1" });
  const verDomainInp = el("input", { id: "vf-ver-domain", type: "text", class: "field-input", value: "marketplace.trade" });
  const verAudienceInp = el("input", { id: "vf-ver-audience", type: "text", class: "field-input", value: "verifier-1" });
  const verSuitesInp = el("input", { id: "vf-ver-suites", type: "text", class: "field-input", value: "suite-a" });

  const presPolicyInp = el("input", { id: "vf-pres-policy", type: "text", class: "field-input", value: "market-trade-v1" });
  const presDomainInp = el("input", { id: "vf-pres-domain", type: "text", class: "field-input", value: "marketplace.trade" });
  const presAudienceInp = el("input", { id: "vf-pres-audience", type: "text", class: "field-input", value: "verifier-1" });
  const presSuiteInp = el("input", { id: "vf-pres-suite", type: "text", class: "field-input", value: "suite-a" });

  // Freshness fields
  const nowInp = el("input", { id: "vf-now", type: "number", class: "field-input", value: "1500" });
  const iatInp = el("input", { id: "vf-iat", type: "number", class: "field-input", value: "1000" });
  const expInp = el("input", { id: "vf-exp", type: "number", class: "field-input", value: "2000" });
  const snapInp = el("input", { id: "vf-snap", type: "number", class: "field-input", value: "1450" });
  const maxAgeInp = el("input", { id: "vf-maxage", type: "number", class: "field-input", value: "100" });
  const cidInp = el("input", { id: "vf-cid", type: "text", class: "field-input", value: "c-fresh-1" });

  const storeView = el("div", { class: "store-view" });
  const outputBox = el("div", { class: "result-panel" });

  function renderStoreView() {
    clearNode(storeView);
    const ids = challengeStore.list();
    storeView.appendChild(
      el("div", { class: "button-row" }, [
        el("span", { class: "mono", text: `In-memory ChallengeStore (${ids.length}): [${ids.join(", ")}]` }),
        el("button", {
          type: "button",
          class: "btn btn-secondary",
          text: "Reset ChallengeStore to [c-old]",
          onClick: () => {
            challengeStore.clear();
            challengeStore.record("c-old");
            renderStoreView();
            announce("Reset ChallengeStore to c-old");
          },
        }),
      ])
    );
  }

  function runFullInspection({ recordChallenge = false } = {}) {
    const localMajor = Number(localMajorInp.value);
    const msgMajor = Number(msgMajorInp.value);
    const msgMinor = Number(msgMinorInp.value);
    const critical = msgCriticalInp.value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const allowedSuites = verSuitesInp.value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const handle = init({
      supportedMajor: Number.isInteger(localMajor) && localMajor >= 0 ? localMajor : 1,
      capabilities: ["mock-verifier"],
      limits: { maxInputBytes: 65536, maxListLength: 256 },
      knownCritical: ["policy-id", "audience"],
    });

    let envelope;
    try {
      const { policyHandle } = load_policy(handle, {
        encoding: "json-utf8",
        document: JSON.stringify({
          policy_id: verPolicyInp.value.trim(),
          domain_id: verDomainInp.value.trim(),
          audience_id: verAudienceInp.value.trim(),
          allowed_suites: allowedSuites,
          max_snapshot_age: Number(maxAgeInp.value),
        }),
      });
      try {
        // Run noncryptographic gates explicitly in spec precedence order, then D3/D4 fail-closed gate.
        const versionEnv = negotiate_version(handle, {
          major: msgMajor,
          minor: msgMinor,
          criticalFields: critical,
        });
        if (!versionEnv.accepted) {
          envelope = versionEnv;
        } else {
          const policyEnv = check_policy_binding(policyHandle, {
            policy_id: presPolicyInp.value.trim(),
            domain_id: presDomainInp.value.trim(),
            audience_id: presAudienceInp.value.trim(),
            suite_id: presSuiteInp.value.trim(),
          });
          if (policyEnv.status !== null) {
            envelope = policyEnv;
          } else {
            const freshEnv = check_freshness(handle, {
              now: Number(nowInp.value),
              verifier: {
                max_snapshot_age: Number(maxAgeInp.value),
                seen_challenges: [],
              },
              presentation: {
                issued_at: Number(iatInp.value),
                expires_at: Number(expInp.value),
                snapshot_time: Number(snapInp.value),
                challenge_id: cidInp.value.trim(),
              },
              challengeStore,
              recordOnContinue: recordChallenge,
            });
            if (freshEnv.status !== null) {
              envelope = freshEnv;
            } else {
              envelope = verify_presentation(handle, policyHandle, {
                versionClaim: { major: msgMajor, minor: msgMinor, criticalFields: critical },
                policyPresentation: {
                  policy_id: presPolicyInp.value.trim(),
                  domain_id: presDomainInp.value.trim(),
                  audience_id: presAudienceInp.value.trim(),
                  suite_id: presSuiteInp.value.trim(),
                },
                freshness: {
                  now: Number(nowInp.value),
                  verifier: {
                    max_snapshot_age: Number(maxAgeInp.value),
                    seen_challenges: challengeStore.list(),
                  },
                  presentation: {
                    issued_at: Number(iatInp.value),
                    expires_at: Number(expInp.value),
                    snapshot_time: Number(snapInp.value),
                    challenge_id: cidInp.value.trim(),
                  },
                },
              });
            }
          }
        }
      } finally {
        handle_release(policyHandle);
      }
    } finally {
      handle_release(handle);
    }

    renderStoreView();
    renderEnvelopeResult(outputBox, envelope, {
      heading: "Verifier Gate Inspection Output",
    });
    announce(`Verifier result: ${envelope.status || "CONTINUE"} ${envelope.reason || ""}`);
  }

  function loadGatePreset(sc) {
    // Reset defaults first
    localMajorInp.value = "1";
    msgMajorInp.value = "1";
    msgMinorInp.value = "0";
    msgCriticalInp.value = "policy-id, audience";
    verPolicyInp.value = "market-trade-v1";
    verDomainInp.value = "marketplace.trade";
    verAudienceInp.value = "verifier-1";
    verSuitesInp.value = "suite-a";
    presPolicyInp.value = "market-trade-v1";
    presDomainInp.value = "marketplace.trade";
    presAudienceInp.value = "verifier-1";
    presSuiteInp.value = "suite-a";
    nowInp.value = "1500";
    iatInp.value = "1000";
    expInp.value = "2000";
    snapInp.value = "1450";
    maxAgeInp.value = "100";
    cidInp.value = "c-new";

    if (sc.category === "P06-version-gate") {
      localMajorInp.value = String(sc.input.local.major);
      msgMajorInp.value = String(sc.input.message.major);
      msgMinorInp.value = String(sc.input.message.minor);
      msgCriticalInp.value = sc.input.message.critical.join(", ");
    } else if (sc.category === "P02-policy-binding") {
      verPolicyInp.value = sc.input.verifier.policy_id;
      verDomainInp.value = sc.input.verifier.domain_id;
      verAudienceInp.value = sc.input.verifier.audience_id;
      verSuitesInp.value = sc.input.verifier.allowed_suites.join(", ");
      presPolicyInp.value = sc.input.presentation.policy_id;
      presDomainInp.value = sc.input.presentation.domain_id;
      presAudienceInp.value = sc.input.presentation.audience_id;
      presSuiteInp.value = sc.input.presentation.suite_id;
    } else if (sc.category === "P02-freshness") {
      nowInp.value = String(sc.input.now);
      maxAgeInp.value = String(sc.input.verifier.max_snapshot_age);
      iatInp.value = String(sc.input.presentation.issued_at);
      expInp.value = String(sc.input.presentation.expires_at);
      snapInp.value = String(sc.input.presentation.snapshot_time);
      cidInp.value = sc.input.presentation.challenge_id;
      challengeStore.clear();
      for (const c of sc.input.verifier.seen_challenges) challengeStore.record(c);
    }

    const env = evaluateScenario(sc);
    renderStoreView();
    renderEnvelopeResult(outputBox, env, { heading: `${sc.id}: ${sc.title}` });
    announce(`Loaded preset ${sc.id}: ${env.status} ${env.reason || ""}`);
  }

  function runValidateCredentialGate() {
    const handle = init({
      supportedMajor: 1,
      capabilities: ["mock-verifier"],
      limits: { maxInputBytes: 65536, maxListLength: 256 },
    });
    try {
      const env = validate_credential(handle, { credentialBytes: new Uint8Array([1, 2, 3]) });
      renderEnvelopeResult(outputBox, env, {
        heading: "validate_credential (Fail-Closed D3/D4 Gate)",
      });
      announce("validate_credential blocked pending D3 and D4");
    } finally {
      handle_release(handle);
    }
  }

  clearNode(container);
  container.appendChild(
    el("div", { class: "panel-intro" }, [
      el("h2", { text: "4. Verifier Policy, Freshness & Replay Inspector" }),
      el("p", {
        text: "Inspect version negotiation (P06), policy & audience binding (P02), freshness bounds [issued_at, expires_at), live ChallengeStore replay protection, and fail-closed D3/D4 cryptographic gates.",
      }),
    ])
  );

  container.appendChild(
    el("div", { class: "card" }, [
      el("h3", { text: "Gate Presets (DS-005..DS-014) & Blocked Crypto Gaps (DS-021..DS-025)" }),
      el(
        "div",
        { class: "button-row", role: "group", "aria-label": "Verifier gate presets" },
        GATE_PRESETS.map((id) => {
          const sc = DEMO_SCENARIOS.find((s) => s.id === id);
          return el("button", {
            type: "button",
            class: "btn btn-secondary",
            text: `${sc.id}: ${sc.title}`,
            onClick: () => loadGatePreset(sc),
          });
        })
      ),
      el(
        "div",
        { class: "button-row", role: "group", "aria-label": "Blocked crypto and trust gap scenarios" },
        [
          ...GAP_PRESETS.map((id) => {
            const sc = DEMO_SCENARIOS.find((s) => s.id === id);
            return el("button", {
              type: "button",
              class: "btn btn-gap",
              text: `${sc.id} (${sc.gap}): ${sc.title}`,
              onClick: () => {
                const env = evaluateScenario(sc);
                renderEnvelopeResult(outputBox, env, { heading: `${sc.id} — ${sc.gap}` });
                announce(`${sc.id} blocked by ${sc.blockedBy.join(", ")}`);
              },
            });
          }),
          el("button", {
            type: "button",
            class: "btn btn-gap",
            text: "Test validate_credential (D3/D4 Gate)",
            onClick: runValidateCredentialGate,
          }),
        ]
      ),
    ])
  );

  container.appendChild(
    el("div", { class: "card" }, [
      el("h3", { text: "Interactive Gate Configuration" }),
      el("div", { class: "form-grid" }, [
        el("div", { class: "field-group" }, [el("label", { for: "vf-local-major", text: "Local Major Version" }), localMajorInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-msg-major", text: "Message Major Version" }), msgMajorInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-msg-minor", text: "Message Minor Version" }), msgMinorInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-msg-critical", text: "Message Critical Fields" }), msgCriticalInp]),

        el("div", { class: "field-group" }, [el("label", { for: "vf-ver-policy", text: "Verifier Policy ID" }), verPolicyInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-pres-policy", text: "Presentation Policy ID" }), presPolicyInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-ver-domain", text: "Verifier Domain ID" }), verDomainInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-pres-domain", text: "Presentation Domain ID" }), presDomainInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-ver-audience", text: "Verifier Audience ID" }), verAudienceInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-pres-audience", text: "Presentation Audience ID" }), presAudienceInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-ver-suites", text: "Allowed Suites (CSV)" }), verSuitesInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-pres-suite", text: "Presentation Suite ID" }), presSuiteInp]),

        el("div", { class: "field-group" }, [el("label", { for: "vf-now", text: "Verifier Clock now (s)" }), nowInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-iat", text: "issued_at (s)" }), iatInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-exp", text: "expires_at (s)" }), expInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-snap", text: "snapshot_time (s)" }), snapInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-maxage", text: "max_snapshot_age (s)" }), maxAgeInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-cid", text: "challenge_id" }), cidInp]),
      ]),
      storeView,
      el("div", { class: "button-row" }, [
        el("button", {
          type: "button",
          class: "btn btn-primary",
          text: "Run Pre-Gates + verify_presentation (Dry Run)",
          onClick: () => runFullInspection({ recordChallenge: false }),
        }),
        el("button", {
          type: "button",
          class: "btn btn-secondary",
          text: "Run & Record Challenge in ChallengeStore (Test Replay)",
          onClick: () => runFullInspection({ recordChallenge: true }),
        }),
      ]),
      el("div", { class: "callout callout-info", role: "note" }, [
        badge("Fail-Closed", "warning"),
        el("span", {
          text: " Even when all noncryptographic pre-gates pass, verify_presentation stops at gate_pending (D3/D4) and never returns VALID.",
        }),
      ]),
    ])
  );

  container.appendChild(outputBox);
  renderStoreView();
  runFullInspection({ recordChallenge: false });
}
