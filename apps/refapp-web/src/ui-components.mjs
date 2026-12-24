/**
 * Pure, accessible DOM helpers for CipherRep Reference Studio.
 * Contains ZERO protocol logic and uses ZERO inline style attributes (CSP-strict).
 */

import { MOCK_BANNER, SdkError, buildMockEnvelope } from "./sdk-bridge.mjs";

export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") {
      node.className = v;
    } else if (k === "text") {
      node.textContent = String(v);
    } else if (k === "hidden") {
      node.hidden = true;
    } else if (k.startsWith("on") && typeof v === "function") {
      node.addEventListener(k.slice(2).toLowerCase(), v);
    } else if (v === true) {
      node.setAttribute(k, "");
    } else {
      node.setAttribute(k, String(v));
    }
  }
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined || child === false) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

export function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

/** At this width a row table pins only its first column, which then also holds the row button. */
export const PHONE_QUERY = "(max-width: 600px)";

/**
 * Re-render without losing keyboard focus. If `render` removed or disabled the focused control, focus
 * moves to the control with the same data-focus-key, or else to `container`.
 */
export function preserveFocus(container, render) {
  const active = document.activeElement;
  const key = active && container.contains(active) ? active.getAttribute("data-focus-key") : null;
  render();
  if (!key || (active.isConnected && !active.disabled)) return;
  const next = container.querySelector(`[data-focus-key="${CSS.escape(key)}"]`);
  if (next && !next.disabled) {
    next.focus();
  } else {
    container.setAttribute("tabindex", "-1");
    container.focus();
  }
}

export function bringIntoView(node) {
  const still = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  node.scrollIntoView({ block: "nearest", behavior: still ? "instant" : "smooth" });
}

// For a result below a table of rows: stay with the rows while the heading and verdict can be seen.
export function revealResult(node) {
  const verdict = node.querySelector(".result-header") ?? node;
  if (verdict.getBoundingClientRect().bottom > window.innerHeight) bringIntoView(node);
}

export function badge(label, tone = "neutral") {
  return el("span", { class: `badge badge-${tone}`, text: label });
}

export function renderEnvelopeResult(container, envelope, { heading = "Evaluation Output" } = {}) {
  clearNode(container);

  const badges = [];
  if (envelope.arithmetic_gate) {
    badges.push(
      badge(
        `arithmetic_gate: ${envelope.arithmetic_gate}`,
        envelope.arithmetic_gate === "PASS" ? "success" : "danger"
      )
    );
  }
  if (envelope.lifecycle_gate) {
    badges.push(
      badge(
        `lifecycle_gate: ${envelope.lifecycle_gate}`,
        envelope.lifecycle_gate === "CONTINUE" ? "info" : "danger"
      )
    );
  }
  if (envelope.final_state) {
    badges.push(badge(`final_state: ${envelope.final_state}`, "neutral"));
  }
  if (envelope.policy_gate) {
    badges.push(badge(`policy_gate: ${envelope.policy_gate}`, "info"));
  }
  if (envelope.freshness_gate) {
    badges.push(badge(`freshness_gate: ${envelope.freshness_gate}`, "info"));
  }
  if (envelope.pipeline_gate) {
    badges.push(
      badge(
        `pipeline_gate: ${envelope.pipeline_gate}`,
        envelope.pipeline_gate === "CONTINUE" ? "info" : "danger"
      )
    );
  }
  if (envelope.diversity_gate) {
    badges.push(
      badge(
        `diversity_gate: ${envelope.diversity_gate}`,
        envelope.diversity_gate === "CONTINUE" ? "info" : "danger"
      )
    );
  }
  if (envelope.gate) {
    badges.push(
      badge(
        `gate: ${envelope.gate}`,
        envelope.gate === "CONTINUE" ? "info" : "danger"
      )
    );
  }
  if (envelope.status) {
    const tone =
      envelope.status === "CONTINUE"
        ? "info"
        : envelope.status === "STALE" || envelope.status === "UNSUPPORTED" || envelope.status === "INDETERMINATE"
          ? "warning"
          : "danger";
    badges.push(badge(`status: ${envelope.status}`, tone));
  }
  if (envelope.reason) {
    badges.push(badge(`reason: ${envelope.reason}`, "neutral"));
  }
  if (envelope.gap) {
    badges.push(badge(`${envelope.gap}`, "gap"));
  }
  if (envelope.gate_pending) {
    const pendingLabel = Array.isArray(envelope.gate_pending)
      ? envelope.gate_pending.join(", ")
      : envelope.gate_pending;
    badges.push(badge(`gate_pending: ${pendingLabel}`, "gap"));
  }

  const headerRow = el("div", { class: "result-header" }, [
    el("strong", { text: heading }),
    el("div", { class: "badge-row" }, badges),
  ]);

  const mockNotice = el("div", {
    class: "mock-inline-banner",
    role: "note",
    text: envelope.banner || MOCK_BANNER,
  });

  const pre = el("pre", {
    class: "json-preview",
    tabindex: "0",
    "aria-label": `${heading} JSON envelope`,
    text: JSON.stringify(envelope, null, 2),
  });

  container.appendChild(mockNotice);
  container.appendChild(headerRow);
  container.appendChild(pre);
}

/** NaN for an empty or unparseable number field, so that Rust rejects it. */
export const intField = (input) => input.valueAsNumber;

/** Mark the fields the browser itself can tell are empty or out of range; `failed` false clears them. */
export function markInvalidFields(inputs, failed) {
  for (const input of inputs) {
    const bad = input.type === "number" ? Number.isNaN(input.valueAsNumber) || !input.validity.valid : input.value === "";
    if (failed && bad) input.setAttribute("aria-invalid", "true");
    else input.removeAttribute("aria-invalid");
  }
}

/** The page's own rating rule, a whole number from 0 to 100. `-1` when every entry passes it. */
export const firstBadRating = (entries) =>
  entries.findIndex((entry) => !/^-?\d+$/.test(entry.trim()) || Number(entry) < 0 || Number(entry) > 100);

/** A line under `input` that names its bad entry. Set "" to clear it. User text only ever goes in as text. */
export function fieldNote(input) {
  const node = el("p", { id: `${input.id}-note`, class: "field-note", hidden: true });
  return {
    node,
    set(message) {
      node.textContent = message;
      node.hidden = !message;
      if (message) {
        input.setAttribute("aria-invalid", "true");
        input.setAttribute("aria-describedby", node.id);
      } else {
        input.removeAttribute("aria-invalid");
        input.removeAttribute("aria-describedby");
      }
    },
  };
}

/** A neutral line for a rejection the page cannot trace to one input. */
export function inputHint() {
  const node = el("p", { class: "callout input-hint", hidden: true });
  return {
    node,
    set(message) {
      node.textContent = message;
      node.hidden = !message;
    },
  };
}

/** "entry 3: 9O" for the first bad entry of a comma-separated list, else "". Blank text is an empty list. */
export function badRatingNote(text) {
  const entries = text.trim() ? text.split(",") : [];
  const at = firstBadRating(entries);
  return at < 0 ? "" : `Not a whole number from 0 to 100, entry ${at + 1}: ${entries[at].trim() || "(empty)"}`;
}

/** Replace a result box with an SDK rejection; anything that is not an SDK error is rethrown. */
export function renderSdkError(container, err) {
  if (!(err instanceof SdkError)) throw err;
  renderEnvelopeResult(container, buildMockEnvelope({ status: "INVALID", reason: err.code, note: err.message, authorizesClaim: false }), { heading: "Input Rejected" });
}

export function downloadJsonFile(filename, dataObject) {
  const jsonText = JSON.stringify(dataObject, null, 2);
  const blob = new Blob([jsonText], { type: "application/json;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = el("a", {
    href: url,
    download: filename,
    class: "sr-only",
    text: "Download JSON",
  });
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
