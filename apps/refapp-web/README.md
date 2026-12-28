# CipherRep Reference Studio (`apps/refapp-web/`)

> **STATUS: MOCK / NONCRYPTOGRAPHIC.** This web studio demonstrates CipherRep's noncryptographic protocol gates, onboarding transparency, lifecycle state machines, and CR-COM-001 messaging-vs-evidence separation using **synthetic data only**. It performs **no** encryption, signing, commitment verification, or zero-knowledge proofs.

## Running Locally

Build the [Rust/WASM SDK](../../sdk/wasm-ts/README.md), then start the studio with Node.js 22 or later.

```bash
python3 tools/build_wasm.py
node apps/refapp-web/server.mjs
```

The server binds to `127.0.0.1` on port `4173` by default. Set `PORT=<port>` to override it. It answers only requests whose `Host` is `127.0.0.1`, `localhost` or `[::1]` with that port. The server allowlists the public SDK wrapper, its transport module, and the generated JavaScript and WebAssembly files. The Content Security Policy allows same-origin assets and WebAssembly compilation while blocking JavaScript string evaluation.

Run the Node suite and the live Chromium suite. Set `CHROME_BIN` to the Chrome or Chromium executable if it differs from `google-chrome`.

```bash
node --test apps/refapp-web/tests/web-studio.test.mjs
CHROME_BIN=google-chrome node --test apps/refapp-web/tests/browser-wasm.test.mjs
```

## Architecture & Canonical SDK Integration

- [`src/sdk-bridge.mjs`](src/sdk-bridge.mjs) adapts the public [Rust/WASM SDK](../../sdk/wasm-ts/src/index.mjs) for display. The app mounts interactive workbenches after the module loads. If it cannot load, the app displays `CAPABILITY_UNAVAILABLE` with a retry button, keeps the static workbench descriptions accessible and still mounts the offline bundle validator, which needs no WebAssembly.
- All operations delegate to the canonical SDK (`init`, `negotiateVersion`, `loadPolicy`, `evaluatePolicy`, `checkPolicyBinding`, `checkFreshness`, `lifecycleApplyEvent`, `lifecycleReplay`, `verifyPresentation`, `validateCredential`, `evaluatePipeline`, `evaluateRetention`, `evaluateDiversity`, `conformanceRun`, `handleRelease`).
- `verify_presentation` and `validate_credential` fail closed (`blockedBy: ["D3", "D4"]`) and never return `VALID`.
- Every evaluation envelope carries `"mode": "MOCK"`, `"crypto": "none"`, `"suite_id": null`, `"schema": "refapp-mock-v0"`, and the persistent MOCK banner (`MOCK OUTPUT: NOT A CIPHERREP PROOF. NO CRYPTOGRAPHY. SYNTHETIC DATA.`).
- Passing R0 arithmetic reports `arithmetic_gate: "PASS"` (never `status: "VALID"`). Lifecycle outcomes report under `lifecycle_gate` (never `status`). Full P10 pipeline passes emit `pipeline_gate: "CONTINUE"` with `status: null` and `gate_pending: ["D3", "D4"]`, and P11 diversity passes emit `diversity_gate: "CONTINUE"` with `status: null` and `gate_pending: ["D1", "D3", "D4"]`. Demo scenarios carry the same `blocking_decisions` (`blockedBy` on screen) and `gate_pending` as `cipherrep-refapp run-scenario`. Failed R0, P10, and P11 checks omit their gate field and report `status` and `reason`.

## Workbenches

1. **Guided Onboarding & Privacy / Threat Transparency** — Includes a **Guided First Run** 3-step live SDK tour (`DS-001`, `DS-007`, `DS-023`), role separation, selective-disclosure limits, open owner decisions D1–D5, and explicit non-goals.
2. **Reputation Threshold, P11 Counterparty Diversity & Selective Disclosure Explorer** — Integer R0 arithmetic (`N >= M`, `S >= T * N`, `0 <= S <= 100 * N`) across `DS-001`..`DS-004`, `DS-020`, and custom synthetic inputs, plus P11 counterparty diversity candidate metrics (`evaluateDiversity`), including balanced, concentrated, and non-native provenance (`INVALID_ELIGIBILITY`) presets, where a pass is `diversity_gate: CONTINUE` with `gate_pending: D1, D3, D4`.
3. **Pseudonymous Identity & Lifecycle Workbench** — Interactive authorization and contribution state machines (`DS-015`..`DS-019`) querying transitions dynamically from `sdk/wasm-ts`, interactive custom event-trace replay via `lifecycleReplay`, snapshot and presentation shown as blocked pending `B15`, duplicate-consume rejection, and domain-scoped label preview (with explicit non-unlinkability notice).
4. **Verifier Policy, Freshness, Replay & P10 Pipeline Inspector** — Version gate (`P06`), policy & audience binding (`P02`), `[issued_at, expires_at)` freshness, in-memory `ChallengeStore` replay detection (`DS-005`..`DS-014`), D3/D4 fail-closed GAP checks (`DS-021`..`DS-025`), and **Full P10 Noncryptographic Pipeline** (`evaluatePipeline`) stage-by-stage precedence.
5. **Expiring Messaging & Evidence Preservation (CR-COM-001 Sandbox)** — Delegates retention decisions to `sdk/wasm-ts` `evaluateRetention()` across `AfterSend`, `AfterRead`, and `NoExpiry` schedules, including an interactive `ReputationEvidence` purge-rejection check (`INVALID / POLICY_MISMATCH`), paired with forward-secrecy and local-only erasure disclosures.
6. **Demo Scenarios Runner (`DS-001`..`DS-025`) & JSON Export** — Executes all 25 scenarios from [`docs/reference-app/demo-scenarios.md`](../../docs/reference-app/demo-scenarios.md) with filtering and client-side `Blob` JSON export. The export is the batch shape of `cipherrep-refapp run-scenario --all --json`, so `verify-bundle` accepts it; Studio-only detail sits in each entry's `summary`. Reports exported by earlier builds wrapped each envelope: `verify-bundle` rejects them, Panel 7 still checks them and says so, and re-exporting replaces them. The on-screen JSON previews are not bundles.
7. **Conformance Fixture Explorer & Offline Bundle Validator** — Fetches the local studio server's read-only fixture catalog (`GET /api/fixtures` and `GET /api/fixture/<profile>/<filename>.json`), filters by profile or fixture ID, runs single fixtures or filtered suites live through `sdkBridge.conformanceRun` in Rust/WASM with exact Expected vs Actual `(status, reason, final_state)` verification (the Actual column prints the mapped gate) and execution latency, and provides an offline `refapp-mock-v0` JSON bundle validator that accepts only known envelope keys and enforces anti-overclaim invariants fail-closed.

Panel 7 checks serialized bundles up to 1 MiB. A bundle needs a nonempty
`operation`, an explicit `status` on each single envelope, and only the CLI's
allowed keys and gate values. A Studio preview or legacy report gets a warning
even when its mock claims pass the local checks. Export from Panel 6 to obtain
the format accepted by `cipherrep-refapp verify-bundle`. These checks establish
format and mock labeling only.

## Accessibility, Keyboard Shortcuts & Theme Modes

- **Themes**: **CDL Dark** (default), **Accessible Light**, and **High Contrast** (`data-theme` attribute, persisted in `sessionStorage` only when available, zero tracking).
- **Keyboard Shortcuts & Screen Readers**:
  - `Alt+1`..`Alt+7`: Jump directly to Workbench Panels 1–7.
  - `ArrowLeft` / `ArrowRight` / `Home` / `End` (on tablist): Move between tabs.
  - `Escape`: Close any open `<details>` disclosure (Exit Boundary details or Guided First Run JSON disclosures) and return focus cleanly.
  - Skip-to-main link, visible `:focus-visible` outlines, `@media (prefers-reduced-motion: reduce)` support, `44px` minimum interactive target height, an `aria-live="polite"` status announcer, keyboard focus kept on controls that re-render, and a visible selection border in forced-colors mode.
- **Non-JS Fallback**: Semantic `<nav>`, `<a href="#panel-...">` links, and a `<noscript>` banner preserve access to all seven sections and documentation summaries when JavaScript is disabled.

## Circuit Drift Labs Branding & Privacy / Exit Boundary

- Bundles exact copies of [`branding/cdl-mark.svg`](branding/cdl-mark.svg) and [`branding/cdl-theme.css`](branding/cdl-theme.css) in compliance with [`CDL-BRANDING.md`](../../CDL-BRANDING.md).
- External links to the **Circuit Drift Labs** homepage and **All projects** index use `rel="noopener noreferrer"` and display an explicit **Privacy / Exit Boundary** notice indicating that navigating to those links opens an external web page while local studio inputs remain strictly offline.
- See [`docs/reference-app/privacy-and-data-handling.md`](../../docs/reference-app/privacy-and-data-handling.md) for data-handling rules.
