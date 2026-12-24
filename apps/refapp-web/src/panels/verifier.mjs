/**
 * Panel 4 — Verifier Policy, Freshness, Replay & Full P10 Pipeline Inspector
 */

import {
  SdkError,
  buildMockEnvelope,
  init,
  negotiate_version,
  load_policy,
  mockPolicyDocument,
  check_policy_binding,
  check_freshness,
  lifecycle_apply_event,
  evaluate_policy,
  evaluatePipeline,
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

function parseCsvList(text) {
  return text.split(",").map((s) => s.trim()).filter(Boolean);
}

function parseAllowedSuites(text) {
  if (typeof text !== "string" || text.length === 0) return [];
  return text.split(",").filter((s) => s.length > 0);
}

function parseIntList(text) {
  const t = text.trim();
  if (!t) return [];
  return t.split(",").map((s) => (/^-?\d+$/.test(s.trim()) ? Number(s.trim()) : Number.NaN));
}

export function runP10Inspection({
  localMajor,
  msgMajor,
  msgMinor,
  criticalFields,
  verPolicyId,
  verDomainId,
  verAudienceId,
  allowedSuitesText,
  presPolicyId,
  presDomainId,
  presAudienceId,
  presSuiteId,
  now,
  issuedAt,
  expiresAt,
  snapshotTime,
  maxSnapshotAge,
  challengeId,
  machine,
  events,
  ratings,
  threshold,
  minimumCount,
  seenChallenges = [],
}) {
  const allowedSuites = parseAllowedSuites(allowedSuitesText);
  const lifecycleTraces = machine === "none" ? [] : [{ machine, events }];

  const handle = init({
    supportedMajor: Number.isInteger(localMajor) && localMajor >= 0 ? localMajor : 1,
    capabilities: ["mock-verifier"],
    limits: { maxInputBytes: 65536, maxListLength: 256 },
    knownCriticalFields: ["policy-id", "audience"],
  });

  let envelope;
  const stages = [
    { label: "1. Version Gate (P06)", badgeText: "PENDING", tone: "neutral" },
    { label: "2. Policy Binding (P02)", badgeText: "PENDING", tone: "neutral" },
    { label: "3. Freshness & Replay (P02)", badgeText: "PENDING", tone: "neutral" },
    { label: "4. Lifecycle Preconditions (P05)", badgeText: machine === "none" ? "SKIPPED" : "PENDING", tone: "neutral" },
    { label: "5. R0 Threshold Arithmetic", badgeText: "PENDING", tone: "neutral" },
    { label: "6. Crypto Proof & Encoding (D3/D4)", badgeText: "PENDING", tone: "neutral" },
  ];

  try {
    let policyHandle;
    try {
      ({ policyHandle } = load_policy(handle, {
        encoding: "json-utf8",
        document: JSON.stringify({
          policy_id: verPolicyId,
          domain_id: verDomainId,
          audience_id: verAudienceId,
          allowed_suites: allowedSuites,
          threshold: threshold ?? null,
          minimum_count: minimumCount ?? null,
          max_snapshot_age: maxSnapshotAge ?? null,
        }),
      }));
    } catch (err) {
      if (!(err instanceof SdkError) || !["INVALID_INPUT", "INVALID_ENCODING"].includes(err.code)) throw err;
      return {
        envelope: buildMockEnvelope({ status: "INVALID", reason: "INVALID_INPUT", authorizesClaim: false, note: err.message }),
        stages: stages.map((stage) => ({ ...stage, badgeText: "SKIPPED" })),
      };
    }
    try {
      envelope = evaluatePipeline(
        handle,
        policyHandle,
        {
          version: { major: msgMajor, minor: msgMinor, criticalFields },
          presentedBinding: {
            policyId: presPolicyId,
            domainId: presDomainId,
            suiteId: presSuiteId,
            audienceId: presAudienceId,
          },
          presentation: {
            issuedAt,
            expiresAt,
            snapshotTime,
            challengeId,
          },
          now,
          lifecycleTraces,
          ratings,
        },
        seenChallenges
      );

      // Reflect exact SDK precedence outcome across stages using SDK stage ops
      if (envelope.pipeline_gate === "CONTINUE") {
        stages[0] = { ...stages[0], badgeText: "CONTINUE", tone: "success" };
        stages[1] = { ...stages[1], badgeText: "CONTINUE", tone: "success" };
        stages[2] = { ...stages[2], badgeText: "CONTINUE", tone: "success" };
        stages[3] = { ...stages[3], badgeText: machine === "none" ? "SKIPPED" : "CONTINUE", tone: machine === "none" ? "neutral" : "success" };
        stages[4] = { ...stages[4], badgeText: "PASS -> CONTINUE", tone: "success" };
        stages[5] = { ...stages[5], badgeText: "gate_pending: D3, D4", tone: "gap" };
      } else {
        const vRes = negotiate_version(handle, { major: msgMajor, minor: msgMinor, criticalFields });
        const pRes = check_policy_binding(policyHandle, {
          policy_id: presPolicyId,
          domain_id: presDomainId,
          audience_id: presAudienceId,
          suite_id: presSuiteId,
        });
        const fRes = check_freshness(handle, {
          now,
          verifier: { max_snapshot_age: maxSnapshotAge, seen_challenges: seenChallenges },
          presentation: {
            issued_at: issuedAt,
            expires_at: expiresAt,
            snapshot_time: snapshotTime,
            challenge_id: challengeId,
          },
        });
        const lRes = machine === "none" ? { lifecycle_gate: "CONTINUE" } : lifecycle_apply_event(handle, { machine, events });
        const rRes = evaluate_policy(policyHandle, { ratings, threshold, minimum_count: minimumCount });
        const checks = [vRes.accepted, pRes.status === null, fRes.status === null, lRes.lifecycle_gate === "CONTINUE", rRes.arithmetic_gate === "PASS"];
        let failed = false;
        for (let idx = 0; idx < 5; idx++) {
          if (failed) {
            stages[idx] = { ...stages[idx], badgeText: "SKIPPED", tone: "neutral" };
          } else if (!checks[idx]) {
            stages[idx] = { ...stages[idx], badgeText: `${envelope.status}: ${envelope.reason}`, tone: "danger" };
            failed = true;
          } else {
            stages[idx] = { ...stages[idx], badgeText: idx === 4 ? "PASS" : "CONTINUE", tone: "success" };
          }
        }
        stages[5] = { ...stages[5], badgeText: "HALTED", tone: "neutral" };
      }
    } catch (err) {
      if (!(err instanceof SdkError) || err.code !== "CAPABILITY_UNAVAILABLE" || !err.blockedBy.includes("B15")) throw err;
      const blockedBy = [...err.blockedBy];
      envelope = buildMockEnvelope({
        status: "INDETERMINATE", reason: err.code, authorizesClaim: false,
        blocked: true, blockedBy, gate_pending: blockedBy, note: err.message,
      });
      stages.forEach((stage, idx) => {
        stages[idx] = { ...stage, badgeText: "SKIPPED", tone: "neutral" };
      });
      stages[3] = { ...stages[3], badgeText: `CAPABILITY_UNAVAILABLE (${blockedBy.join(", ")})`, tone: "gap" };
    } finally {
      handle_release(policyHandle);
    }
  } finally {
    handle_release(handle);
  }

  return { envelope, stages };
}

export function runVerifierInspection({
  localMajor,
  msgMajor,
  msgMinor,
  criticalFields,
  verPolicyId,
  verDomainId,
  verAudienceId,
  allowedSuitesText,
  presPolicyId,
  presDomainId,
  presAudienceId,
  presSuiteId,
  now,
  issuedAt,
  expiresAt,
  snapshotTime,
  maxSnapshotAge,
  challengeId,
  challengeStore,
  recordChallenge = false,
}) {
  const allowedSuites = parseAllowedSuites(allowedSuitesText);

  const handle = init({
    supportedMajor: Number.isInteger(localMajor) && localMajor >= 0 ? localMajor : 1,
    capabilities: ["mock-verifier"],
    limits: { maxInputBytes: 65536, maxListLength: 256 },
    knownCriticalFields: ["policy-id", "audience"],
  });

  let envelope;
  try {
    const { policyHandle } = load_policy(handle, {
      encoding: "json-utf8",
      document: mockPolicyDocument({
        policy_id: verPolicyId,
        domain_id: verDomainId,
        audience_id: verAudienceId,
        allowed_suites: allowedSuites,
        max_snapshot_age: maxSnapshotAge,
      }),
    });
    try {
      const versionEnv = negotiate_version(handle, {
        major: msgMajor,
        minor: msgMinor,
        criticalFields,
      });
      if (!versionEnv.accepted) {
        envelope = versionEnv;
      } else {
        const policyEnv = check_policy_binding(policyHandle, {
          policy_id: presPolicyId,
          domain_id: presDomainId,
          audience_id: presAudienceId,
          suite_id: presSuiteId,
        });
        if (policyEnv.status !== null) {
          envelope = policyEnv;
        } else {
          // Check freshness BEFORE recording so verify_presentation does not self-replay
          const freshEnv = check_freshness(handle, {
            now,
            verifier: { max_snapshot_age: maxSnapshotAge, seen_challenges: [] },
            presentation: {
              issued_at: issuedAt,
              expires_at: expiresAt,
              snapshot_time: snapshotTime,
              challenge_id: challengeId,
            },
            challengeStore,
            recordOnContinue: false,
          });
          if (freshEnv.status !== null) {
            envelope = freshEnv;
          } else {
            const preRecordSeen = challengeStore ? challengeStore.list() : [];
            envelope = verify_presentation(handle, policyHandle, {
              versionClaim: { major: msgMajor, minor: msgMinor, criticalFields },
              policyPresentation: {
                policy_id: presPolicyId,
                domain_id: presDomainId,
                audience_id: presAudienceId,
                suite_id: presSuiteId,
              },
              freshness: {
                now,
                verifier: { max_snapshot_age: maxSnapshotAge, seen_challenges: preRecordSeen },
                presentation: {
                  issued_at: issuedAt,
                  expires_at: expiresAt,
                  snapshot_time: snapshotTime,
                  challenge_id: challengeId,
                },
              },
            });
            if (
              recordChallenge &&
              challengeStore?.record &&
              envelope.checksPassed?.includes("freshness-replay")
            ) {
              challengeStore.record(challengeId);
            }
          }
        }
      }
    } finally {
      handle_release(policyHandle);
    }
  } finally {
    handle_release(handle);
  }

  return envelope;
}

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

  // P10 Pipeline fields (Lifecycle + R0 Arithmetic)
  const p10MachineSel = el(
    "select",
    { id: "vf-p10-machine", class: "field-input" },
    ["authorization", "contribution", "snapshot", "presentation", "none"].map((m) =>
      el("option", { value: m, text: m === "none" ? "none (skip optional lifecycle)" : m })
    )
  );
  const p10EventsInp = el("input", { id: "vf-p10-events", type: "text", class: "field-input", value: "issued" });
  const p10RatingsInp = el("input", {
    id: "vf-p10-ratings",
    type: "text",
    class: "field-input",
    value: Array(20).fill(90).join(", "),
  });
  const p10ThresholdInp = el("input", { id: "vf-p10-threshold", type: "number", class: "field-input", value: "90", min: "0", max: "100" });
  const p10MinCountInp = el("input", { id: "vf-p10-mincount", type: "number", class: "field-input", value: "20", min: "1" });

  const storeView = el("div", { class: "store-view" });
  const pipelineStageView = el("div", { class: "sub-box" });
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

  function renderPipelineStages(stages) {
    clearNode(pipelineStageView);
    pipelineStageView.appendChild(el("h4", { text: "P10 Stage-by-Stage Precedence" }));
    const list = el(
      "ol",
      { class: "pipeline-stages" },
      stages.map((st) =>
        el("li", { class: "pipeline-stage-item" }, [
          el("span", { text: st.label }),
          badge(st.badgeText, st.tone),
        ])
      )
    );
    pipelineStageView.appendChild(list);
  }

  function runP10Pipeline() {
    const { envelope, stages } = runP10Inspection({
      localMajor: Number(localMajorInp.value),
      msgMajor: Number(msgMajorInp.value),
      msgMinor: Number(msgMinorInp.value),
      criticalFields: parseCsvList(msgCriticalInp.value),
      verPolicyId: verPolicyInp.value,
      verDomainId: verDomainInp.value,
      verAudienceId: verAudienceInp.value,
      allowedSuitesText: verSuitesInp.value,
      presPolicyId: presPolicyInp.value,
      presDomainId: presDomainInp.value,
      presAudienceId: presAudienceInp.value,
      presSuiteId: presSuiteInp.value,
      now: Number(nowInp.value),
      issuedAt: Number(iatInp.value),
      expiresAt: Number(expInp.value),
      snapshotTime: Number(snapInp.value),
      maxSnapshotAge: Number(maxAgeInp.value),
      challengeId: cidInp.value,
      machine: p10MachineSel.value,
      events: parseCsvList(p10EventsInp.value),
      ratings: parseIntList(p10RatingsInp.value),
      threshold: p10ThresholdInp.valueAsNumber,
      minimumCount: p10MinCountInp.valueAsNumber,
      seenChallenges: challengeStore.list(),
    });

    renderPipelineStages(stages);
    renderEnvelopeResult(outputBox, envelope, {
      heading: "P10 End-to-End Noncryptographic Pipeline Output",
    });
    announce(
      envelope.pipeline_gate === "CONTINUE"
        ? "P10 pipeline returned pipeline_gate=CONTINUE; cryptographic verification pending D3 and D4"
        : `P10 pipeline halted: ${envelope.status} ${envelope.reason}`
    );
  }

  function runFullInspection({ recordChallenge = false } = {}) {
    const envelope = runVerifierInspection({
      localMajor: Number(localMajorInp.value),
      msgMajor: Number(msgMajorInp.value),
      msgMinor: Number(msgMinorInp.value),
      criticalFields: parseCsvList(msgCriticalInp.value),
      verPolicyId: verPolicyInp.value,
      verDomainId: verDomainInp.value,
      verAudienceId: verAudienceInp.value,
      allowedSuitesText: verSuitesInp.value,
      presPolicyId: presPolicyInp.value,
      presDomainId: presDomainInp.value,
      presAudienceId: presAudienceInp.value,
      presSuiteId: presSuiteInp.value,
      now: Number(nowInp.value),
      issuedAt: Number(iatInp.value),
      expiresAt: Number(expInp.value),
      snapshotTime: Number(snapInp.value),
      maxSnapshotAge: Number(maxAgeInp.value),
      challengeId: cidInp.value,
      challengeStore,
      recordChallenge,
    });

    renderStoreView();
    renderEnvelopeResult(outputBox, envelope, {
      heading: "Verifier Gate Inspection Output",
    });
    announce(`Verifier result: ${envelope.status || "CONTINUE"} ${envelope.reason || ""}`);
  }

  function resetP10Defaults() {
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
    cidInp.value = "c-fresh-1";
    p10MachineSel.value = "authorization";
    p10EventsInp.value = "issued";
    p10RatingsInp.value = Array(20).fill(90).join(", ");
    p10ThresholdInp.value = "90";
    p10MinCountInp.value = "20";
  }

  function loadGatePreset(sc) {
    resetP10Defaults();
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
      verSuitesInp.value = sc.input.verifier.allowed_suites.join(",");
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
        text: "Inspect version negotiation (P06), policy & audience binding (P02), freshness bounds [issued_at, expires_at), ChallengeStore replay protection, full P10 pipeline precedence, and fail-closed D3/D4 gates.",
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
    ])
  );

  // Full P10 Noncryptographic Pipeline Section
  container.appendChild(
    el("div", { class: "card", id: "p10-pipeline-section" }, [
      el("div", { class: "card-header" }, [
        el("h3", { text: "Full P10 Noncryptographic Pipeline (evaluatePipeline)" }),
        badge("Precedence: Version -> Policy -> Freshness -> Lifecycle -> R0 -> D3/D4", "info"),
      ]),
      el("p", {
        class: "muted",
        text: "Runs sdk/wasm-ts evaluatePipeline() across all 5 noncryptographic stages using the configuration above plus lifecycle and R0 inputs below. Emits pipeline_gate: CONTINUE + gate_pending: [D3, D4], never status: VALID or status: CONTINUE.",
      }),
      el("div", { class: "form-grid" }, [
        el("div", { class: "field-group" }, [el("label", { for: "vf-p10-machine", text: "Lifecycle Trace Machine (P05)" }), p10MachineSel]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-p10-events", text: "Lifecycle Events (CSV)" }), p10EventsInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-p10-threshold", text: "R0 Threshold T [0..100]" }), p10ThresholdInp]),
        el("div", { class: "field-group" }, [el("label", { for: "vf-p10-mincount", text: "R0 Minimum Count M (>= 1)" }), p10MinCountInp]),
        el("div", { class: "field-group field-span" }, [el("label", { for: "vf-p10-ratings", text: "R0 Synthetic Ratings (CSV in [0, 100])" }), p10RatingsInp]),
      ]),
      el("div", { class: "button-row" }, [
        el("button", {
          id: "vf-p10-run-btn",
          type: "button",
          class: "btn btn-primary",
          text: "Run Full P10 Pipeline",
          onClick: runP10Pipeline,
        }),
        el("button", {
          type: "button",
          class: "btn btn-secondary",
          text: "Preset: P10 Full Pass -> CONTINUE",
          onClick: () => {
            resetP10Defaults();
            runP10Pipeline();
          },
        }),
        el("button", {
          type: "button",
          class: "btn btn-secondary",
          text: "Preset: P10 Lifecycle Conflict",
          onClick: () => {
            resetP10Defaults();
            p10MachineSel.value = "authorization";
            p10EventsInp.value = "issued, consumed, consumed";
            runP10Pipeline();
          },
        }),
        el("button", {
          type: "button",
          class: "btn btn-secondary",
          text: "Preset: P10 R0 Threshold Fail",
          onClick: () => {
            resetP10Defaults();
            p10RatingsInp.value = [...Array(19).fill(90), 89].join(", ");
            runP10Pipeline();
          },
        }),
      ]),
      pipelineStageView,
    ])
  );

  container.appendChild(outputBox);
  renderStoreView();
  runP10Pipeline();
}
