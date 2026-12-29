# Privacy leakage matrix

> **Status:** Planning draft; not a finalized normative specification or implemented feature.

## Purpose

Track who learns exact score, count, issuer set, domain, epoch, metadata and correlation identifiers.

## Proposed design

For each role and operation mark public, hidden, conditional or unknown. Include network-level metadata and multi-query leakage.

## Matrix (draft)

This matrix collects what the current drafts say. It is AI-assisted drafting, not an external audit. It states no privacy guarantee. No cryptography is implemented, so no cell marked hidden is a property of the code.

### Marks

- **public**: under the cited draft, the role learns this.
- **hidden (draft goal)**: a draft says the role should not learn this. Nothing enforces it today.
- **conditional**: depends on the condition named in the cell.
- **unknown**: the drafts do not settle it. The cell names the open decision that would.

Open decisions: D1 to D5 are in the [decision register](../docs/decision-register.md). OD items are in the [owner decision register](../docs/owner-decisions.md).

Roles may be combined by one actor. A combined actor learns what each of its roles learns ([protocol section 2](../spec/protocol.md)). The network observer is a party outside the protocol that sees traffic ([threat model](../spec/threat-model.md), adversaries). No transport is specified, so most of its cells are unknown.

### Roles against operations

| Operation and information | Rater | Issuer | Aggregator | Holder | Verifier | Network observer | Key custodian |
|---|---|---|---|---|---|---|---|
| Authorize: event identifier and eligibility decision | public, own authorization [TC] | public [TC] | conditional: receives eligibility evidence, content undecided (D3) [TC] | unknown (D2, D5) | hidden (draft goal): transaction history [W7] | unknown (D5) | unknown (OD-C10, D2) |
| Submit and aggregate: individual rating values | conditional: own public; others hidden (draft goal) [TC] | unknown (D2) | conditional: hidden (draft goal) only if the encryption design holds (D3) [TC] | public: part of the holder witness [TC] | hidden (draft goal) [W7, P1] | unknown (D4, D5) | unknown (OD-C10, D2) |
| Aggregate: exact score or sum | unknown (D5) | unknown (D2, D5) | conditional: computed over ciphertexts (D3) [P7] | public: derivable from the witness [TC] | conditional: hidden (draft goal) unless policy reveals it (D5) [W7, P1] | unknown (D5) | unknown (OD-C10, D2) |
| Snapshot and present: exact rating count | conditional: a suite may expose it [A5] | conditional: sees its own issuance counts [TC]; total count per suite [A5] | conditional: snapshot holds an encrypted or public count [P5, A5] | public: part of the holder witness [TC] | conditional: hidden (draft goal) by default, a suite may expose it [A5] | unknown (D5) | unknown (OD-C10, D2) |
| Present: threshold met and minimum count met | unknown (D5) | unknown (D5) | unknown (D5) | public: builds the proof [W6] | public [W7] | unknown (D5) | unknown (OD-C10, D2) |
| Present: transaction history, counterparties, rating content | unknown (D5) | conditional: knows the events it authorized [TC]; other history unknown (D2) | unknown (D3) | unknown (D5) | hidden (draft goal) [W7] | unknown (D5) | unknown (OD-C10, D2) |
| Publish and present: domain and policy ID | unknown (D5) | conditional: its own issuance policy [NI]; verifier policy unknown (D5) | public: snapshot fields [P5] | public: chosen for the presentation [TC] | public [W7] | unknown (D4, D5) | unknown (OD-C10, D2) |
| Publish and present: snapshot epoch and suite | unknown (D5) | unknown (D5) | public: snapshot fields [P5] | public: snapshot inputs [W6] | public [W7] | unknown (D4, D5) | unknown (OD-C10, D2) |
| Present: issuer identity or issuer set | public: the issuer of its own authorization [W6] | public: own identity [P5] | unknown (D2) | public: field of its credentials [P5] | conditional: hidden (draft goal) by default, a trust policy may require it [A6] | unknown (D5) | unknown (OD-C10, D2) |
| Present: linking a holder across verifiers or to an event | unknown (D5) | unknown (D2, D5) | unknown (D5) | conditional: knows its own presentations [TC] | unknown (D5): unlinkability is a SHOULD goal only [P9, A7] | unknown (D5) | unknown (OD-C10, D2) |
| Revoke and check status: revocation state | unknown (D5, OD-M1) | public: publishes the status source [TC] | public: records revoked contributions [TC] | unknown (D5, OD-M1) | public: applies the status [TC] | unknown (D5, OD-M1) | unknown (OD-C10, D2) |
| Any operation: IP address, timing, message size | unknown (D5) | unknown (D5) | public: timing and network metadata [TC] | unknown (D5) | conditional: depends on deployment [W7] | public: a proof does not conceal it [W7] | unknown (OD-C10, D2) |
| Repeated threshold queries: what many answers reveal about the score | unknown (D5) | unknown (D5) | unknown (D5) | unknown (D5) | unknown (D5, OD-M3): probing is a named threat [TM] | unknown (D5) | unknown (OD-C10, D2) |

The completeness of the set behind any score or count is open (D1, OD-C9). Coarse tiers and audience binding are proposed against probing and are not settled ([threat model](../spec/threat-model.md), [ADR 0008](../docs/adr/0008-product-policy-defaults.md) item 8).

### Sources

| Tag | Source |
|---|---|
| TC | [Trust and compartmentalization](trust-compartmentalization.md), section 1, "Visible" and lifecycle columns (PROPOSED) |
| W6, W7 | [Workflows](../spec/workflows.md), sections 6 and 7 |
| P1, P5, P7, P9 | [Protocol draft](../spec/protocol.md), sections 1, 5, 7 and 9 |
| A5, A6, A7 | [ADR 0008](../docs/adr/0008-product-policy-defaults.md), items 5, 6 and 7 |
| NI | [Native issuance policy](../spec/native-issuance-policy.md) |
| TM | [Threat model](../spec/threat-model.md) |

See also the gaps listed in [reference app privacy and data handling](../docs/reference-app/privacy-and-data-handling.md), "Not protected yet".

### What today's code shows its caller

The code is noncryptographic. The caller supplies every input, so the tables below describe what each surface returns or exports, not what is hidden from another party. Checked against the Rust SDK ([lib.rs](../crates/cipherrep-sdk/src/lib.rs), [gates.rs](../crates/cipherrep-sdk/src/gates.rs)) and reference CLI ([runner.rs](../crates/cipherrep-refapp/src/runner.rs), [envelope.rs](../crates/cipherrep-refapp/src/envelope.rs)) on 2026-12-24, and verified across the C ABI ([cipherrep.h](../sdk/c/cipherrep.h), [cipherrep-ffi](../crates/cipherrep-ffi/src/lib.rs)), Python ([`__init__.py`](../sdk/python/cipherrep/__init__.py)), Go ([cipherrep.go](../sdk/go/cipherrep/cipherrep.go)), WASM/TypeScript ([index.mjs](../sdk/wasm-ts/src/index.mjs), [cipherrep-wasm](../crates/cipherrep-wasm/src/lib.rs)), and Reference Studio ([sdk-bridge.mjs](../apps/refapp-web/src/sdk-bridge.mjs), [app.mjs](../apps/refapp-web/src/app.mjs), [server.mjs](../apps/refapp-web/server.mjs)) on 2026-12-28.

| Call | Status and reason | Passed gates | Other returned values |
|---|---|---|---|
| SDK `negotiate_version`, `check_policy_binding`, `check_freshness`, `evaluate_pipeline` | CONTINUE, or a rejecting status with a reason code | names of the gates, only on CONTINUE | policy ID (none for the version gate), `mock: true` |
| SDK `evaluate_pipeline_with_provenance` (Rust only) | as `evaluate_pipeline`, and INVALID with `INVALID_ELIGIBILITY` for a non-native label | as `evaluate_pipeline`, plus `native_provenance` | as `evaluate_pipeline` |
| SDK `negotiate_version_claim` | accepted or not, with a reason code | none | none |
| SDK `evaluate_policy` | VALID with `mock: true`, or INVALID with a reason code (OD-S4) | `mock_r0_arithmetic`, only on VALID | policy ID |
| SDK `lifecycle_replay` | CONTINUE or INVALID with a reason code | none | final state, including `revoked` or `expired` on CONTINUE (OD-S1) |
| SDK `evaluate_retention` | CONTINUE or INVALID with a reason code | none | retention state on CONTINUE, `mock: true` |
| SDK `lifecycle_apply_event` | next state, or an error code | none | idempotent replay flag |
| SDK `conformance_run` | status and reason of the fixture | none | fixture ID, final state |
| SDK `evaluate_diversity` | CONTINUE or INVALID with a reason code | none | exact counts of counterparties, repeat counterparties, capped depth and total ratings; zero on encoding or eligibility rejection; `mock: true` |
| SDK `verify_presentation`, `validate_credential` | error `CAPABILITY_UNAVAILABLE`, blocked by D3 and D4 | none | none |
| CLI `check` and `pipeline`, to stdout or `--out` | `status` is null on a pass; `arithmetic_gate: PASS` or `pipeline_gate: CONTINUE`. On rejection, status and reason | `checks_passed` on a pass | policy, domain and audience IDs, exact rating count, threshold, minimum count; `check` also echoes the input label; `pipeline` also gives the lifecycle trace count and the fixture ID if present |
| CLI `run-fixture` | as above, with gate fields per profile | `checks_passed` for arithmetic and diversity passes | fixture ID, profile, final state, expectation match, counts and policy parameters |
| CLI `messaging-demo` | `lifecycle_gate` CONTINUE or INVALID with a reason | none | record class, policy, timestamps, requested action, SDK action, final state, whether evidence is preserved |

Other CLI commands are not listed. The CLI summaries leave out rating values, the sum, challenge IDs, the seen-challenge list and counterparty IDs. A reason code still tells the caller which check rejected the input, and the public error detail policy is open (D5).

#### Surface-by-surface caller output, error detail, and local boundaries (2026-12-28)

| Surface | Caller-visible outputs & metadata | Error detail exposed | Redaction, storage & egress boundaries |
|---|---|---|---|
| **C ABI** ([cipherrep.h](../sdk/c/cipherrep.h), [cipherrep-ffi](../crates/cipherrep-ffi/src/lib.rs)) | Numeric `CR_STATUS_*`, numeric `CR_ERR_*` (`0` if absent), `CR_CHECK_*` bitmask on `*_ex` calls, `mock` flag, UTF-8 `cr_buffer_t` state/fixture labels, exact `cr_diversity_result_t` counters (zeroed on encoding/eligibility rejection), and getters echoing loaded client/policy config | Numeric codes (`CR_OK`, `CR_ERR_*`, `CR_ERR_BUFFER_TOO_SMALL`, `CR_ERR_INTERNAL_PANIC`) and static labels (`cr_error_code_str`, `cr_error_category`, `cr_status_str`) only per [OD-S5](../docs/owner-decisions.md#od-s5-error-detail-through-the-c-abi); never exposes Rust error text, policy field names, or input values; `cr_verify_presentation`/`cr_validate_credential` return `CR_ERR_CAPABILITY_UNAVAILABLE` | In-memory only; no network, clock, or filesystem access; secret zeroization hooks remain blocked on D3 |
| **Python SDK** ([`__init__.py`](../sdk/python/cipherrep/__init__.py)) | Typed dataclasses mirroring C/Rust outputs (`VerificationResult`, `VersionDecision`, `LifecycleResult`, `LifecycleReplayResult`, `RetentionResult`, `DiversityResult` exact counters, `ConformanceResult`) plus handle properties caching loaded config/policy metadata | Native FFI failures raise typed `CipherRepError` subclasses with closed `ErrorCode`, `ErrorCategory`, and static `blocked_by` (`D3`/`D4` or `B15`) only ([OD-S5](../docs/owner-decisions.md#od-s5-error-detail-through-the-c-abi)); local pre-FFI checks name only static parameter names, never input values; `init()` catches internal `LibraryLoadError` (not in `__all__`) and re-raises `CapabilityUnavailableError(CAPABILITY_UNAVAILABLE, CAPABILITY_UNAVAILABLE, str(exc))` surfacing the resolved library path alongside OS loader, missing symbol, or ABI mismatch text; unknown FFI codes raise `NativeLibraryError(rc)`; blocked ops skip copying opaque byte payloads | `DiversityContribution.counterparty_id` is omitted from `repr` (`field(repr=False)`); stdlib `ctypes` only; no network, filesystem persistence, or telemetry |
| **Go SDK** ([cipherrep.go](../sdk/go/cipherrep/cipherrep.go)) | Typed structs mirroring C/Rust outputs (`VerificationResult`, `VersionDecision`, `LifecycleResult`, `LifecycleReplayResult`, `RetentionResult`, `DiversityResult` exact counters, `ConformanceResult`) plus `Client`/`Policy` getters for loaded config/policy metadata | Native FFI failures return `*SDKError` with `Code`, `Category`, and static `BlockedBy` (`D3`/`D4` or `B15`) and empty `Message` ([OD-S5](../docs/owner-decisions.md#od-s5-error-detail-through-the-c-abi)); local pre-FFI checks include only static parameter names, never input values; unknown FFI values return `*NativeError{RC}`; on valid handles/inputs, blocked ops skip copying opaque byte payloads and fail closed with `CodeCapabilityUnavailable` (`D3`/`D4`); invalid handles or malformed string/length arguments fail pre-FFI with `CodeInvalidInput`/`CodeInvalidEncoding` | `DiversityContribution.String()` and `GoString()` redact `CounterpartyID` to `[REDACTED; <len> bytes]`; no network, clock, or filesystem persistence; no zeroization guarantee (D3) |
| **WASM/TS SDK** ([index.mjs](../sdk/wasm-ts/src/index.mjs), [transport.mjs](../sdk/wasm-ts/src/transport.mjs), [cipherrep-wasm](../crates/cipherrep-wasm/src/lib.rs)) | Frozen JS objects mirroring Rust facade (`status`, `reason`, `policyId`, `checksPassed`, `mock`, `authorizesClaim`, lifecycle/retention states, `fixtureId`, exact `DiversityResult` counters) plus copied handle metadata via `details()` (no linear-memory pointers escape) | Throws `CipherRepError(code, category, message, blockedBy)`; unlike C/Python/Go, Rust `SdkError::message()` crosses WASM so `init` and `loadPolicy` surface static compile-time field-name/range messages (never interpolated from input values); `parseStrictIJson`/`decodeUtf8Strict` emit static syntax/encoding messages; `verifyPresentation`/`validateCredential` send `null` (opaque bytes unserialized) and throw `CAPABILITY_UNAVAILABLE` | In-process Node.js or browser WebAssembly; during initialization, `loadWasm({ moduleOrPath })` delegates to wasm-bindgen, which fetches `cipherrep_wasm_bg.wasm` relative to the module URL when `moduleOrPath` is omitted in a browser (or loads/fetches a caller-supplied `moduleOrPath`, and the standalone SDK does not enforce Reference Studio's same-origin CSP); once instantiated, all SDK evaluation calls execute strictly in-memory with no network calls, storage, or telemetry |
| **Reference Studio** ([sdk-bridge.mjs](../apps/refapp-web/src/sdk-bridge.mjs), [app.mjs](../apps/refapp-web/src/app.mjs), [scenarios.mjs](../apps/refapp-web/src/scenarios.mjs), [reputation.mjs](../apps/refapp-web/src/panels/reputation.mjs), [conformance.mjs](../apps/refapp-web/src/panels/conformance.mjs), [server.mjs](../apps/refapp-web/server.mjs), [ui-components.mjs](../apps/refapp-web/src/ui-components.mjs)) | Displays `refapp-mock-v0` envelopes (`banner`, `mode: "MOCK"`, `crypto: "none"`, `suite_id: null`), gate results, reason codes, pending D1–D5/B15 blockers, exact diversity counters, and local DOM validation notes (`badRatingNote`, Panel 2 diversity validator in [reputation.mjs](../apps/refapp-web/src/panels/reputation.mjs), and Panel 7 offline bundle validator in [conformance.mjs](../apps/refapp-web/src/panels/conformance.mjs) echo malformed rating tokens or offending keys/values from user-pasted JSON locally via `textContent`); Panel 6 exports `cipherrep-refapp-mock-v0-report.json` client-side via `Blob` in CLI batch shape; Panel 7 validates bundles up to 1 MiB offline in memory | Surfaces SDK `code` and static `message` inside `refapp-mock-v0` rejection boxes; `verify_presentation` runs optional non-crypto pre-checks (`versionClaim`, `policyPresentation`, `freshness`) first and returns their rejection envelope if one fails (or `INVALID`/`INVALID_INPUT` for non-object input), and `validate_credential` returns `INDETERMINATE`/`INVALID_INPUT` when `credentialBytes` is not a `Uint8Array`; well-formed inputs after passing pre-checks fail closed with `INDETERMINATE`/`CAPABILITY_UNAVAILABLE` (`D3`/`D4`); server errors return fixed strings only (plain text or fixed HTML error page with CDL footer, never request data) | Stores only UI theme (`cdl-refapp-theme`) in `window.sessionStorage` (in-memory fallback; no `localStorage`, cookies, or telemetry); server binds `127.0.0.1` with loopback `Host` check, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and strict CSP (`connect-src 'self'`); fetches only same-origin allowlisted assets and `/api/fixture*`; zero external network egress except user-activated CDL homepage/project links (`target="_blank" rel="noopener noreferrer"`) |

All open privacy and error-disclosure policies — including public error detail, exact count/diversity disclosure, revocation and freshness leakage, challenge-store retention, and presentation unlinkability — remain **unknown / blocked** pending owner decisions `D5` and `OD-*` (`OD-C4`, `OD-C10`, `OD-M1`, `OD-M3`, `OD-S1`, `OD-S4`, `OD-S5`).

## Conceptual diagram

```mermaid
flowchart LR
  R[Rater] -->|Encrypted rating| A[Aggregator]
  A -->|Authenticated snapshot| H[Holder]
  H -->|ZK proof| V[Verifier]
  I[Issuer registry] -->|Trust policy| V
```

## Decisions required

- Define the exact trust assumptions and verifier-visible inputs.
- Select canonical serialization, algorithms and parameters where applicable.
- Define failure cases, privacy leakage, and independent test vectors.
- Record the accepted design in an ADR before treating this as normative.

## Acceptance criteria

- Reviewable specification with explicit MUST/SHOULD requirements once finalized.
- Positive and negative cross-language conformance fixtures.
- Documented threat-model implications and versioning.

See [protocol draft](../spec/protocol.md) and [threat model](../spec/threat-model.md) where applicable.
