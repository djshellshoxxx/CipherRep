/**
 * Panel 5 — Expiring Messaging & Evidence Preservation (CR-COM-001 Sandbox)
 * Delegates every retention decision directly to sdk/wasm-ts via sdk-bridge.mjs.
 */

import { init, evaluateRetention, evaluate_retention, handle_release } from "../sdk-bridge.mjs";
import { el, clearNode, preserveFocus, renderEnvelopeResult, intField, badge } from "../ui-components.mjs";

export function canMarkMessageRead(message, now) {
  return message?.schedule === "AfterRead" && message.readAt === null &&
    Number.isSafeInteger(now) && now >= message.sentAt;
}

function createInitialMessages() {
  return [
    {
      id: "msg-001",
      sender: "synthetic-buyer-01",
      schedule: "AfterSend",
      sentAt: 1000,
      readAt: 1020,
      ttlSeconds: 300,
      bodyPreview: "Delivery confirmed for synthetic order #104 (expires 300s after send).",
    },
    {
      id: "msg-002",
      sender: "synthetic-seller-07",
      schedule: "AfterRead",
      sentAt: 1010,
      readAt: null,
      ttlSeconds: 180,
      bodyPreview: "Order handoff note (timer starts only after recipient marks read).",
    },
    {
      id: "msg-003",
      sender: "synthetic-buyer-01",
      schedule: "NoExpiry",
      sentAt: 1005,
      readAt: 1006,
      ttlSeconds: 0,
      bodyPreview: "Dispute audit memo retained without automatic conversational timer.",
    },
  ];
}

function createInitialEvidence() {
  return [
    {
      evidenceId: "ev-rep-001",
      linkedMessageId: "msg-001",
      domainId: "marketplace.trade",
      epoch: 42,
      snapshotId: "snap-epoch-42",
      authorizationNullifier: "mock-nullifier-88a1",
      ratingCommitment: "mock-commit-90-pts",
    },
    {
      evidenceId: "ev-rep-002",
      linkedMessageId: "msg-002",
      domainId: "marketplace.trade",
      epoch: 42,
      snapshotId: "snap-epoch-42",
      authorizationNullifier: "mock-nullifier-44b9",
      ratingCommitment: "mock-commit-95-pts",
    },
    {
      evidenceId: "ev-rep-003",
      linkedMessageId: "msg-003",
      domainId: "marketplace.trade",
      epoch: 42,
      snapshotId: "snap-epoch-42",
      authorizationNullifier: "mock-nullifier-19c3",
      ratingCommitment: "mock-commit-88-pts",
    },
  ];
}

export function initMessagingPanel(container, announce) {
  let now = 1100;
  let messages = createInitialMessages();
  const evidenceRecords = createInitialEvidence();
  let transportPolicy = "non-fs-baseline";

  const clockInput = el("input", {
    id: "crcom-clock-input",
    type: "number",
    class: "field-input",
    min: "1000",
    max: "2500",
    value: String(now),
  });
  const clockRange = el("input", {
    id: "crcom-clock-range",
    type: "range",
    class: "field-range",
    min: "1000",
    max: "2500",
    step: "10",
    value: String(now),
  });
  const policySelect = el(
    "select",
    { id: "crcom-fs-policy", class: "field-input" },
    [
      el("option", { value: "non-fs-baseline", text: "Non-FS Local Baseline (no forward secrecy; keys/payloads mock)" }),
      el("option", { value: "fs-target-d3", text: "Target FS Transport Policy (pending D3 suite selection)" }),
    ]
  );

  const policyDisclosureBox = el("div", { class: "callout callout-warning", role: "note" });
  const splitGrid = el("div", { class: "two-col" });
  const invariantBanner = el("div", { class: "card" });
  const outputBox = el("div", { class: "result-panel" });

  function testEvidencePurgeRejection() {
    const handle = init({
      supportedMajor: 1,
      capabilities: ["mock"],
      limits: { maxInputBytes: 65536, maxListLength: 256 },
    });
    try {
      const rejection = evaluateRetention(handle, {
        recordClass: "reputation_evidence",
        policy: { mode: "no_expiry" },
        sentAt: 1000,
        readAt: null,
        now,
        requestedAction: "purge",
      });
      renderEnvelopeResult(outputBox, rejection, {
        heading: "CR-COM-001 Fail-Closed Test: ReputationEvidence Purge Attempt",
      });
      announce(`ReputationEvidence purge rejected: ${rejection.lifecycle_gate ?? rejection.status} / ${rejection.reason}`);
    } finally {
      handle_release(handle);
    }
  }

  // Typing in or dragging the clock fires many input events; announce once they stop.
  let clockTimer = 0;
  function announceClock(envelope) {
    clearTimeout(clockTimer);
    clockTimer = setTimeout(
      () => announce(`Clock set to ${now}s; ${envelope.invariant.purgedMessageCount} message(s) purged`),
      400
    );
  }

  function render() {
    let envelope;
    preserveFocus(splitGrid, () => {
      envelope = renderSandbox();
    });
    return envelope;
  }

  function renderSandbox() {
    clockInput.value = String(now);
    clockRange.value = String(now);

    const envelope = evaluate_retention({ now, messages, evidenceRecords });

    clearNode(policyDisclosureBox);
    policyDisclosureBox.appendChild(
      el("div", {}, [
        el("strong", {
          text:
            transportPolicy === "non-fs-baseline"
              ? "Forward-Secrecy Policy Disclosure (Non-FS Baseline): "
              : "Forward-Secrecy Policy Disclosure (Target FS — Blocked by D3): ",
        }),
        el("span", {
          text:
            transportPolicy === "non-fs-baseline"
              ? "This configuration provides NO forward secrecy; past ciphertexts remain readable if long-term keys are compromised. Local-only erasure caveat: purging removes local payloads only and cannot revoke copies captured by an adversarial peer prior to expiry."
              : "Forward-secret ephemeral ratcheting is a future transport decision pending D3. Even with FS transport, local-only erasure cannot force a recipient who already decrypted a message to delete their copy.",
        }),
      ])
    );

    clearNode(invariantBanner);
    invariantBanner.appendChild(
      el("div", { class: "card-header" }, [
        el("h3", { text: "CR-COM-001 Separation Invariant" }),
        badge(
          `Evidence Preserved: ${envelope.invariant.retainedEvidenceCount}/${evidenceRecords.length}`,
          envelope.invariant.evidencePreserved ? "success" : "danger"
        ),
        badge(`Purged Messages: ${envelope.invariant.purgedMessageCount}`, "warning"),
      ])
    );
    invariantBanner.appendChild(
      el("p", {
        text: envelope.invariant.evidencePreserved
          ? "Conversational expiry affects only ephemeral chat payloads. All evaluated ReputationEvidence records are RETAINED_INTACT."
          : "Not every ReputationEvidence record was confirmed retained. Review the individual evidence statuses.",
      })
    );

    clearNode(splitGrid);

    const msgCard = el("div", { class: "card" }, [
      el("h3", { text: `Ephemeral Conversation Store (now = ${now}s)` }),
    ]);
    envelope.messages.forEach((m, idx) => {
      const statusTone =
        m.status === "EXPIRED_PURGED"
          ? "danger"
          : m.status === "AWAITING_READ"
            ? "warning"
            : "info";
      const item = el("div", { class: "sub-box" }, [
        el("div", { class: "card-header" }, [
          el("strong", { text: `${m.id} (${m.schedule})` }),
          badge(m.status, statusTone),
        ]),
        el("p", { class: "muted", text: `Sender: ${m.sender} · sentAt=${m.sentAt}s · readAt=${m.readAt === null ? "unread" : `${m.readAt}s`} · TTL=${m.ttlSeconds}s` }),
        el("p", { text: m.bodyPreview }),
        canMarkMessageRead(m, now)
          ? el("button", {
              type: "button",
              class: "btn btn-primary",
              "data-focus-key": `read:${m.id}`,
              text: `Mark ${m.id} Read at now=${now}s`,
              onClick: () => {
                if (!canMarkMessageRead(messages[idx], now)) return;
                messages[idx] = { ...messages[idx], readAt: now };
                render();
                announce(`Marked ${m.id} read at ${now} seconds; AfterRead countdown started`);
              },
            })
          : null,
      ]);
      msgCard.appendChild(item);
    });

    const evCard = el("div", { class: "card" }, [
      el("h3", { text: "Isolated ReputationEvidence Ledger (Durable)" }),
    ]);
    envelope.evidenceRecords.forEach((rec) => {
      evCard.appendChild(
        el("div", { class: "sub-box" }, [
          el("div", { class: "card-header" }, [
            el("strong", { text: rec.evidenceId }),
            badge(rec.evidenceStatus, rec.evidenceStatus === "RETAINED_INTACT" ? "success" : "danger"),
          ]),
          el("p", {
            class: "mono",
            text: `linkedMsg=${rec.linkedMessageId} · domain=${rec.domainId} · epoch=${rec.epoch}`,
          }),
          el("p", {
            class: "mono",
            text: `nullifier=${rec.authorizationNullifier} · commitment=${rec.ratingCommitment}`,
          }),
        ])
      );
    });

    splitGrid.appendChild(msgCard);
    splitGrid.appendChild(evCard);

    renderEnvelopeResult(outputBox, envelope, {
      heading: "CR-COM-001 Retention Sandbox Envelope",
    });
    return envelope;
  }

  clockInput.addEventListener("input", () => {
    const val = intField(clockInput);
    if (Number.isSafeInteger(val) && val >= 0) {
      now = val;
      announceClock(render());
    }
  });
  clockRange.addEventListener("input", () => {
    now = intField(clockRange);
    announceClock(render());
  });
  policySelect.addEventListener("change", () => {
    transportPolicy = policySelect.value;
    render();
    announce(`Switched transport policy disclosure to ${transportPolicy}`);
  });

  clearNode(container);
  container.appendChild(
    el("div", { class: "panel-intro" }, [
      el("h2", { text: "5. Expiring Messaging & Evidence Preservation (CR-COM-001 Sandbox)" }),
      el("p", {
        text: "Simulate AfterSend, AfterRead, and NoExpiry conversational schedules via sdk/wasm-ts evaluateRetention() alongside an isolated ReputationEvidence ledger.",
      }),
    ])
  );

  container.appendChild(
    el("div", { class: "card" }, [
      el("h3", { text: "Mock Clock & Transport Policy Controls" }),
      el("div", { class: "form-grid" }, [
        el("div", { class: "field-group" }, [
          el("label", { for: "crcom-clock-input", text: "Mock Clock now (integer seconds)" }),
          clockInput,
        ]),
        el("div", { class: "field-group" }, [
          el("label", { for: "crcom-clock-range", text: "Scrub Clock (1000s – 2500s)" }),
          clockRange,
        ]),
        el("div", { class: "field-group field-span" }, [
          el("label", { for: "crcom-fs-policy", text: "Transport Forward-Secrecy Policy Posture" }),
          policySelect,
        ]),
      ]),
      el("div", { class: "button-row" }, [
        el("button", {
          type: "button",
          class: "btn btn-secondary",
          text: "+60s",
          onClick: () => {
            now += 60;
            const { invariant } = render();
            announce(`Clock advanced to ${now}s; ${invariant.purgedMessageCount} message(s) purged`);
          },
        }),
        el("button", {
          type: "button",
          class: "btn btn-secondary",
          text: "+300s (Trigger AfterSend Expiry)",
          onClick: () => {
            now += 300;
            const { invariant } = render();
            announce(`Clock advanced to ${now}s; ${invariant.purgedMessageCount} message(s) purged`);
          },
        }),
        el("button", {
          type: "button",
          class: "btn btn-gap",
          text: "Attempt Purge on ReputationEvidence (Verify Rejection)",
          onClick: testEvidencePurgeRejection,
        }),
        el("button", {
          type: "button",
          class: "btn btn-secondary",
          text: "Reset Sandbox",
          onClick: () => {
            now = 1100;
            messages = createInitialMessages();
            render();
            announce("Reset CR-COM-001 messaging sandbox");
          },
        }),
      ]),
      policyDisclosureBox,
    ])
  );

  container.appendChild(invariantBanner);
  container.appendChild(splitGrid);
  container.appendChild(outputBox);

  render();
}
