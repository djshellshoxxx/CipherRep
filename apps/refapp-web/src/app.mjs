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
import { initConformancePanel } from "./panels/conformance.mjs";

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
  const announce = (msg) => {
    if (liveRegion) {
      liveRegion.textContent = msg;
    }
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
    sdkStatus.textContent = "Rust/WASM SDK unavailable (CAPABILITY_UNAVAILABLE). Interactive evaluations are disabled.";
    return;
  }

  // Mount interactive panels
  const mount = (id, initFn) => {
    const el = document.getElementById(`${id}-body`);
    if (!el) return;
    const headingId = document.getElementById(id).getAttribute("aria-labelledby");
    initFn(el, announce);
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
    if (ev.altKey && !ev.ctrlKey && !ev.metaKey && /^[1-7]$/.test(ev.key)) {
      const idx = Number(ev.key) - 1;
      const targetId = PANEL_IDS[idx];
      if (targetId && tabs[idx]) {
        ev.preventDefault();
        activatePanel(targetId, { focusTab: true, updateHash: true });
        announce(`Shortcut Alt+${ev.key}: Opened ${tabs[idx].textContent.trim()}`);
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
