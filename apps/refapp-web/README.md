# CipherRep Reference Studio (`apps/refapp-web/`)

> **STATUS: MOCK / NONCRYPTOGRAPHIC.** This web studio demonstrates CipherRep's noncryptographic protocol gates, onboarding transparency, lifecycle state machines, and CR-COM-001 messaging-vs-evidence separation using **synthetic data only**. It performs **no** encryption, signing, commitment verification, or zero-knowledge proofs.

## Running Locally

Requires Node.js 22+ (no npm install or external dependencies):

```bash
node apps/refapp-web/server.mjs
```

The server binds strictly to `127.0.0.1` (default port `4173`, override with `PORT=<port>`) and serves all assets with strict Content-Security-Policy headers (`default-src 'self'`).

Run the automated test suite:

```bash
node --test apps/refapp-web/tests/web-studio.test.mjs
```

## Architecture & SDK Decoupling

- [`src/sdk-bridge.mjs`](src/sdk-bridge.mjs) isolates all protocol gate calls behind the operations defined in [`sdk/contracts/contract.v0.json`](../../sdk/contracts/contract.v0.json) (`init`, `negotiate_version`, `load_policy`, `evaluate_policy`, `check_policy_binding`, `check_freshness`, `lifecycle_apply_event`, `verify_presentation`, `validate_credential`, `handle_release`, `conformance_run`, plus `evaluate_retention` for the CR-COM-001 sandbox).
- `verify_presentation` and `validate_credential` fail closed (`blockedBy: ["D3", "D4"]`) and never return `VALID`.
- Every evaluation envelope carries `"mode": "MOCK"`, `"crypto": "none"`, `"suite_id": null`, `"schema": "refapp-mock-v0"`, and the persistent MOCK banner (`MOCK OUTPUT: NOT A CIPHERREP PROOF. NO CRYPTOGRAPHY. SYNTHETIC DATA.`).
- Passing R0 arithmetic reports `arithmetic_gate: "PASS"` (never `status: "VALID"`). Lifecycle outcomes report under `lifecycle_gate` (never `status`).

## Workbenches

1. **Guided Onboarding & Privacy / Threat Transparency** — Role separation, selective-disclosure limits, open owner decisions D1–D5, and explicit non-goals.
2. **Reputation Threshold & Selective Disclosure Explorer** — Integer R0 arithmetic (`N >= M`, `S >= T * N`, `0 <= S <= 100 * N`) across `DS-001`..`DS-004`, `DS-020`, and custom synthetic inputs.
3. **Pseudonymous Identity & Lifecycle Workbench** — Interactive authorization, contribution, snapshot, and presentation state machines (`DS-015`..`DS-019`), duplicate-consume rejection, and domain-scoped label preview (with explicit non-unlinkability notice).
4. **Verifier Policy, Freshness & Replay Inspector** — Version gate (`P06`), policy & audience binding (`P02`), `[issued_at, expires_at)` freshness, in-memory `ChallengeStore` replay detection (`DS-005`..`DS-014`), and D3/D4 fail-closed GAP checks (`DS-021`..`DS-025`).
5. **Expiring Messaging & Evidence Preservation (CR-COM-001 Sandbox)** — `AfterSend`, `AfterRead`, and `NoExpiry` message expiry schedules proving that conversational purge never deletes or invalidates `ReputationEvidence` records, paired with forward-secrecy and local-only erasure disclosures.
6. **Demo Scenarios Runner (`DS-001`..`DS-025`) & JSON Export** — Executes all 25 scenarios from [`docs/reference-app/demo-scenarios.md`](../../docs/reference-app/demo-scenarios.md) with filtering and client-side `Blob` JSON export.

## Accessibility & Theme Modes

- **Themes**: **CDL Dark** (default), **Accessible Light**, and **High Contrast** (`data-theme` attribute, persisted in `sessionStorage` only when available, zero tracking).
- **Keyboard & Screen Readers**: Skip-to-main link, visible `:focus-visible` outlines, ARIA `tablist`/`tab`/`tabpanel` with Left/Right/Home/End key navigation, `44px` minimum interactive target height, and an `aria-live="polite"` status announcer.
- **Non-JS Fallback**: Semantic `<nav>`, `<a href="#panel-...">` links, and a `<noscript>` banner preserve access to all six sections and documentation summaries when JavaScript is disabled.

## Circuit Drift Labs Branding & Privacy / Exit Boundary

- Bundles exact copies of [`branding/cdl-mark.svg`](branding/cdl-mark.svg) and [`branding/cdl-theme.css`](branding/cdl-theme.css) in compliance with [`CDL-BRANDING.md`](../../CDL-BRANDING.md).
- External links to the **Circuit Drift Labs** homepage and **All projects** index use `rel="noopener noreferrer"` and display an explicit **Privacy / Exit Boundary** notice indicating that navigating to those links opens an external web page while local studio inputs remain strictly offline.
- See [`docs/reference-app/privacy-and-data-handling.md`](../../docs/reference-app/privacy-and-data-handling.md) for data-handling rules.
