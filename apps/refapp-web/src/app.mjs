/**
 * CipherRep Reference Studio — Main Application Shell
 * Pure UI orchestration: theme management, accessible ARIA tabs/navigation,
 * keyboard shortcuts (Alt+1..Alt+7, Escape), and panel mounting.
 * Zero protocol logic lives here.
 */

import { loadWasm } from "./sdk-bridge.mjs";
import { initOnboardingPanel } from "./panels/onboarding.mjs";
import { initReputationPanel } from "./panels/reputation.mjs";
import { initLifecyclePanel } from "./panels/lifecycle.mjs";
import { initVerifierPanel } from "./panels/verifier.mjs";
import { initMessagingPanel } from "./panels/messaging.mjs";
import { initScenariosPanel } from "./panels/scenarios.mjs";
import { initConformancePanel, initBundleValidator } from "./panels/conformance.mjs";

const THEME_STORAGE_KEY = "cdl-refapp-theme";
const VALID_THEMES = new Set(["dark", "light", "high-contrast"]);

const PANEL_IDS = [
  "panel-onboarding",
  "panel-reputation",
  "panel-lifecycle",
  "panel-verifier",
  "panel-messaging",
  "panel-scenarios",
  "panel-conformance",
];

let inMemoryTheme = "dark";

function readSessionTheme() {
  try {
    const stored = window.sessionStorage.getItem(THEME_STORAGE_KEY);
    if (stored && VALID_THEMES.has(stored)) return stored;
  } catch {
    // sessionStorage unavailable under strict sandbox; fall back to in-memory
  }
  return inMemoryTheme;
}

function writeSessionTheme(theme) {
  inMemoryTheme = theme;
  try {
    window.sessionStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // Ignore storage errors; zero network / zero tracking
  }
}

function applyTheme(theme, themeButtons, announce) {
  const chosen = VALID_THEMES.has(theme) ? theme : "dark";
  if (chosen === "dark") {
    document.documentElement.removeAttribute("data-theme");
  } else {
    document.documentElement.setAttribute("data-theme", chosen);
  }
  writeSessionTheme(chosen);

  for (const btn of themeButtons) {
    const isSelected = btn.getAttribute("data-theme-choice") === chosen;
    btn.setAttribute("aria-pressed", isSelected ? "true" : "false");
    btn.classList.toggle("is-active", isSelected);
  }

  if (announce) {
    const label =
      chosen === "dark"
        ? "CDL Dark"
        : chosen === "light"
          ? "Accessible Light"
          : "High Contrast";
    announce(`Theme switched to ${label}`);
  }
}

async function bootstrap() {
  document.documentElement.classList.add("js-enabled");

  const liveRegion = document.getElementById("studio-live-region");
  // A live region is often not re-read when its text does not change, so empty it first.
  let announceFrame = 0;
  const announce = (msg) => {
    if (!liveRegion) return;
    cancelAnimationFrame(announceFrame);
    liveRegion.textContent = "";
    announceFrame = requestAnimationFrame(() => {
      liveRegion.textContent = msg;
    });
  };

  // Theme switcher
  const themeButtons = Array.from(document.querySelectorAll("[data-theme-choice]"));
  applyTheme(readSessionTheme(), themeButtons, null);
  for (const btn of themeButtons) {
    btn.addEventListener("click", () => {
      applyTheme(btn.getAttribute("data-theme-choice"), themeButtons, announce);
    });
  }

  const sdkStatus = document.getElementById("studio-sdk-status");
  sdkStatus.textContent = "Loading the Rust/WASM SDK…";
  try {
    await loadWasm();
  } catch {
    sdkStatus.textContent =
      "Rust/WASM SDK unavailable (CAPABILITY_UNAVAILABLE). Interactive evaluations are disabled; the offline bundle validator in section 7 still works.";
    const retry = document.createElement("button");
    retry.type = "button";
    retry.id = "studio-sdk-retry";
    retry.className = "btn btn-secondary";
    retry.textContent = "Retry loading SDK";
    retry.addEventListener("click", () => window.location.reload());
    sdkStatus.after(retry);
    // Tabs and shortcuts are not wired on this path.
    document.querySelector(".shortcut-bar").hidden = true;
    initBundleValidator(document.getElementById("panel-conformance-body"), announce, { canLoadValidSample: false });
    return;
  }

  // Mount interactive panels
  const mount = (id, initFn) => {
    const el = document.getElementById(`${id}-body`);
    if (!el) return;
    const headingId = document.getElementById(id).getAttribute("aria-labelledby");
    const title = el.querySelector("h2").textContent;
    try {
      initFn(el, announce);
    } catch (err) {
      console.error(err);
      const heading = document.createElement("h2");
      heading.textContent = title;
      const notice = document.createElement("div");
      notice.className = "callout callout-warning";
      notice.setAttribute("role", "alert");
      notice.textContent = "This workbench failed to start. The other workbenches are not affected.";
      el.replaceChildren(heading, notice);
    }
    el.querySelector("h2").id = headingId;
  };

  mount("panel-onboarding", initOnboardingPanel);
  mount("panel-reputation", initReputationPanel);
  mount("panel-lifecycle", initLifecyclePanel);
  mount("panel-verifier", initVerifierPanel);
  mount("panel-messaging", initMessagingPanel);
  mount("panel-scenarios", initScenariosPanel);
  mount("panel-conformance", initConformancePanel);

  // Accessible tab + anchor hash navigation
  const navList = document.getElementById("studio-tablist");
  const tabs = Array.from(document.querySelectorAll("[data-panel-target]"));
  const panels = PANEL_IDS.map((id) => document.getElementById(id)).filter(Boolean);

  if (navList) {
    navList.setAttribute("role", "tablist");
  }

  // Set only once panels are wired, so the unenhanced markup stays a plain list of links.
  for (const tab of tabs) {
    const panelId = tab.getAttribute("data-panel-target");
    tab.closest("li").setAttribute("role", "presentation");
    tab.id = `tab-${panelId}`;
    tab.setAttribute("aria-controls", panelId);
  }

  function activatePanel(panelId, { focusTab = false, updateHash = false } = {}) {
    const targetId = PANEL_IDS.includes(panelId) ? panelId : PANEL_IDS[0];

    tabs.forEach((tab) => {
      const isMatch = tab.getAttribute("data-panel-target") === targetId;
      tab.setAttribute("role", "tab");
      tab.setAttribute("aria-selected", isMatch ? "true" : "false");
      tab.setAttribute("tabindex", isMatch ? "0" : "-1");
      tab.classList.toggle("is-active", isMatch);
      if (isMatch && focusTab) {
        tab.focus();
      }
    });

    panels.forEach((panel) => {
      const isMatch = panel.id === targetId;
      panel.setAttribute("role", "tabpanel");
      panel.hidden = !isMatch;
    });

    if (updateHash && window.location.hash !== `#${targetId}`) {
      history.replaceState(null, "", `#${targetId}`);
    }
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener("click", (ev) => {
      ev.preventDefault();
      const targetId = tab.getAttribute("data-panel-target");
      activatePanel(targetId, { updateHash: true });
      announce(`Opened ${tab.textContent.trim()}`);
    });

    tab.addEventListener("keydown", (ev) => {
      let nextIdx = null;
      if (ev.key === "ArrowRight") nextIdx = (index + 1) % tabs.length;
      else if (ev.key === "ArrowLeft") nextIdx = (index - 1 + tabs.length) % tabs.length;
      else if (ev.key === "Home") nextIdx = 0;
      else if (ev.key === "End") nextIdx = tabs.length - 1;

      if (nextIdx !== null) {
        ev.preventDefault();
        const targetId = tabs[nextIdx].getAttribute("data-panel-target");
        activatePanel(targetId, { focusTab: true, updateHash: true });
        announce(`Opened ${tabs[nextIdx].textContent.trim()}`);
      }
    });
  });

  // Global keyboard shortcuts: Alt+1..Alt+7 jump to panels; Escape closes open disclosures
  document.addEventListener("keydown", (ev) => {
    // ev.code, not ev.key: Option changes the typed character on macOS.
    const digit = /^(?:Digit|Numpad)([1-7])$/.exec(ev.code)?.[1];
    if (ev.altKey && !ev.ctrlKey && !ev.metaKey && digit) {
      const idx = Number(digit) - 1;
      const targetId = PANEL_IDS[idx];
      if (targetId && tabs[idx]) {
        ev.preventDefault();
        activatePanel(targetId, { focusTab: true, updateHash: true });
        announce(`Shortcut Alt+${digit}: Opened ${tabs[idx].textContent.trim()}`);
      }
      return;
    }

    if (ev.key === "Escape") {
      const openDetails = Array.from(document.querySelectorAll("details[open]"));
      if (openDetails.length > 0) {
        const last = openDetails[openDetails.length - 1];
        for (const d of openDetails) {
          d.open = false;
        }
        const summary = last.querySelector("summary");
        if (summary) summary.focus();
        announce("Closed open disclosure details");
      }
    }
  });

  window.addEventListener("hashchange", () => {
    const hashId = window.location.hash.replace(/^#/, "");
    if (PANEL_IDS.includes(hashId)) {
      activatePanel(hashId);
    }
  });

  const initialHash = window.location.hash.replace(/^#/, "");
  activatePanel(PANEL_IDS.includes(initialHash) ? initialHash : PANEL_IDS[0]);
  sdkStatus.textContent = "Rust/WASM SDK loaded · MOCK / NONCRYPTOGRAPHIC";
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", bootstrap);
} else {
  bootstrap();
}
