/**
 * Panel 1 — Guided Onboarding & Privacy/Threat Transparency
 */

import { el, clearNode, badge } from "../ui-components.mjs";

const STEPS = [
  {
    id: "roles",
    stepNumber: 1,
    title: "Protocol Roles & Separation of Duties",
    summary:
      "CipherRep separates who authorizes a rating, who issues it, who aggregates encrypted counts, and who verifies a presentation.",
    bullets: [
      "Eligibility Issuer: issues a one-use authorization slot for a completed event; does not choose the rating score.",
      "Rater: submits an integer rating in [0, 100] bound to a one-use authorization nullifier.",
      "Aggregator: collects validated contributions into a committed epoch snapshot without decrypting individual ratings.",
      "Holder: requests an audience-scoped, challenge-bound presentation proving a policy threshold is satisfied.",
      "Verifier: checks version, policy binding, freshness, replay, and (once D3/D4 resolve) cryptographic proofs.",
    ],
    caveat:
      "If one operator plays multiple roles in a deployment, trust assumptions change and must be documented explicitly.",
  },
  {
    id: "disclosure",
    stepNumber: 2,
    title: "Selective Disclosure vs Linkage Boundaries",
    summary:
      "The protocol goal is proving threshold compliance without revealing individual ratings, transaction history, or the exact aggregate.",
    bullets: [
      "Verifier learns (intended v1): whether N >= M and S >= T * N under an authenticated snapshot and pinned policy.",
      "Verifier does NOT learn (intended v1): individual ratings r_i, transaction counterparties, or exact sum S beyond tier threshold.",
      "Current R-B Studio boundary: NO cryptographic hiding exists here. All inputs are plain synthetic JSON labelled MOCK.",
      "Cross-verifier unlinkability is a draft SHOULD goal (spec/protocol.md §9), NOT an achieved property until D5 is resolved.",
    ],
    caveat:
      "Reason codes like STALE_SNAPSHOT or REPLAYED_CHALLENGE leak coarse state; public error detail policy remains open under D5.",
  },
  {
    id: "gates",
    stepNumber: 3,
    title: "Open Owner Decisions (D1–D5) Blocking Full Verification",
    summary:
      "This Reference Studio exercises noncryptographic gates only. Five owner decisions remain open before a real cryptographic VALID outcome is reachable.",
    bullets: [
      "D1 (GAP-D): Canonical eligible-set completeness — who authenticates the full rating set and prevents omission (DS-021, DS-024).",
      "D2 (GAP-T): Trust model & custodian deployment — threshold key custody and unavailable trust data handling (DS-025).",
      "D3 (GAP-C): Cryptographic suite — encryption, commitments, ZK proof system, and key lifecycle (DS-023, DS-024).",
      "D4 (GAP-C): Canonical wire encoding, domain separation, time encoding, and identifier byte lengths (DS-023).",
      "D5 (GAP-R): Leakage, freshness, and revocation policy & trust source (DS-015, DS-018, DS-019, DS-022).",
    ],
    caveat:
      "Until D3 and D4 are decided, `verify_presentation` and `validate_credential` fail closed and never emit VALID.",
  },
  {
    id: "nongoals",
    stepNumber: 4,
    title: "Explicit Non-Goals & Mock Output Rules",
    summary:
      "Reviewers must never mistake protocol-logic validation in this studio for cryptographic security or production readiness.",
    bullets: [
      "Not solved by CipherRep: Sybil resistance, wash-trading prevention, or proof that a transaction was subjectively satisfactory.",
      "Not solved by CipherRep: anonymity against global network traffic analysis or metadata timing correlation.",
      "Not solved by R-B Studio: any cryptographic proof, signature verification, or key zeroization.",
      "Every output carries mode=MOCK, crypto=none, suite_id=null, schema=refapp-mock-v0, and the persistent MOCK banner.",
    ],
    caveat:
      "Never input real user ratings, personal identifiers, or key material into this local demonstration workbench.",
  },
];

export function initOnboardingPanel(container, announce) {
  let activeIndex = 0;

  const stepNav = el("div", {
    class: "step-nav",
    role: "group",
    "aria-label": "Onboarding walkthrough steps",
  });
  const stage = el("div", { class: "onboarding-stage" });

  function render() {
    clearNode(stepNav);
    clearNode(stage);

    STEPS.forEach((step, idx) => {
      const btn = el("button", {
        type: "button",
        class: idx === activeIndex ? "btn btn-primary" : "btn btn-secondary",
        "aria-current": idx === activeIndex ? "step" : false,
        text: `Step ${step.stepNumber}: ${step.title}`,
        onClick: () => {
          activeIndex = idx;
          render();
          announce(`Onboarding step ${step.stepNumber}: ${step.title}`);
        },
      });
      stepNav.appendChild(btn);
    });

    const cur = STEPS[activeIndex];
    const controls = el("div", { class: "button-row" }, [
      el("button", {
        type: "button",
        class: "btn btn-secondary",
        disabled: activeIndex === 0,
        text: "Previous Step",
        onClick: () => {
          if (activeIndex > 0) {
            activeIndex--;
            render();
            announce(`Onboarding step ${STEPS[activeIndex].stepNumber}: ${STEPS[activeIndex].title}`);
          }
        },
      }),
      el("button", {
        type: "button",
        class: "btn btn-primary",
        disabled: activeIndex === STEPS.length - 1,
        text: "Next Step",
        onClick: () => {
          if (activeIndex < STEPS.length - 1) {
            activeIndex++;
            render();
            announce(`Onboarding step ${STEPS[activeIndex].stepNumber}: ${STEPS[activeIndex].title}`);
          }
        },
      }),
    ]);

    stage.appendChild(
      el("article", { class: "card" }, [
        el("div", { class: "card-header" }, [
          badge(`Step ${cur.stepNumber} of ${STEPS.length}`, "info"),
          el("h3", { text: cur.title }),
        ]),
        el("p", { text: cur.summary }),
        el(
          "ul",
          { class: "detail-list" },
          cur.bullets.map((b) => el("li", { text: b }))
        ),
        el("div", { class: "callout callout-warning", role: "note" }, [
          el("strong", { text: "Transparency boundary: " }),
          el("span", { text: cur.caveat }),
        ]),
        controls,
      ])
    );
  }

  clearNode(container);
  container.appendChild(
    el("div", { class: "panel-intro" }, [
      el("h2", { text: "1. Guided Onboarding & Privacy / Threat Transparency" }),
      el("p", {
        text: "Explore CipherRep's role separation, selective-disclosure limits, open owner decisions D1–D5, and explicit protocol non-goals before running synthetic gates.",
      }),
    ])
  );
  container.appendChild(stepNav);
  container.appendChild(stage);
  render();
}
