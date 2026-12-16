# SDK language-neutral contracts

> **Maturity:** CONTRACT-ONLY (documents and machine-readable contract only). **No binding code exists.** Nothing here claims that any SDK is implemented, tested, packaged or secure. Items marked PROVISIONAL are drafts that need review.

This directory defines the contract every SDK target must satisfy: operations, types, errors, versioning, ownership, serialization and conformance. It is derived from [sdk/API_SPEC.md](../API_SPEC.md) and the draft specs in [spec/verifier-outcomes.md](../../spec/verifier-outcomes.md), [spec/versioning-and-compatibility.md](../../spec/versioning-and-compatibility.md) and [spec/lifecycle-contracts.md](../../spec/lifecycle-contracts.md).

Files:

- `contract.v0.json`: machine-readable contract (operations, types, error model, versioning, ownership, serialization, blocked items).
- `contract.v0.schema.json`: meta-schema for the contract.
- `targets/*.md`: one document per target (`rust`, `wasm-typescript`, `python`, `go`, `c-abi`, `evm`).
- `targets/*.md` tables: one row per operation; the row status and blockers must match the contract (after `targetOverrides`).
- `tests/test_validate_sdk_contracts.py`: regression tests for the validator (mutation tests on a copy). Run with `python3 -I sdk/contracts/tests/test_validate_sdk_contracts.py`.
- `../../tools/validate_sdk_contracts.py`: checks the contract, error references, blocked items and target coverage.

## Architecture

Principle: the Rust core is the single reference implementation. Every other target is a thin binding over the qualified core. Binding code must not reimplement protocol semantics or cryptography. Avoid six independent cryptographic implementations; a second evaluator in another language is a conformance tool, not a product SDK.

- The **C ABI** is the portable base. Python and Go bind to it. Python uses a C-ABI-backed extension; Go uses cgo over the C ABI.
- **WASM/TypeScript** binds to the Rust core compiled to WebAssembly, using wasm-bindgen for the JavaScript surface.
- **Rust** is the reference crate that exposes the core API directly.
- **EVM verifier** is an optional interface stub only. It is blocked until D3 selects a suite that is verifiable on-chain.
- The **conformance runner** executes the shared fixtures through every target and must report the same status and reason as the Rust runner.

Packaging and crate layout are not fixed here. The module map in the engineering records proposes up to eight crates, but none exist on `main`.

## Dependency diagram

```mermaid
flowchart TD
  CORE[Rust core: reference crate]
  CABI[C ABI: portable base]
  WASM[WASM + TypeScript via wasm-bindgen]
  PY[Python binding over C ABI]
  GO[Go binding over C ABI via cgo]
  EVM[EVM verifier: BLOCKED on D3]
  CONF[Conformance runner]
  CORE --> CABI
  CORE --> WASM
  CABI --> PY
  CABI --> GO
  CORE -. optional, blocked .-> EVM
  CONF --> CORE
  CONF --> CABI
  CONF --> WASM
```

Edges are intended dependencies. No edge means a binding may not call another binding directly. Only the Rust core and the C ABI are on the path to every other target.

## Contract maturity labels

- **CONTRACT-ONLY:** the shape is written down; no implementation exists and none is claimed.
- **PROVISIONAL:** draft, derived from draft specs or fixtures that are not reviewed. It can change without a major version bump until it is reviewed, and it must not be treated as normative.

Blocked items name the decision that blocks them:

| Decision | Meaning (from PLAN.md / docs/decision-register.md) | Blocks |
|---|---|---|
| D3 | Crypto suite: encryption, commitments, proof system, setup, key lifecycle | verify_presentation, validate_credential, zeroization hooks, EVM verifier |
| D4 | Canonical wire encoding and transcript | verify_presentation, validate_credential, canonical bytes |
| D5 | Leakage, freshness and revocation policy | privacy, freshness and revocation claims |
| B1, B2 | Not defined anywhere in this repository (reserved placeholders) | nothing; the validator rejects them as blockers while their status is UNDEFINED |

## Operation interface fields (CR-ENG-002)

Every operation carries the eight `crEng002` fields that CR-ENG-002 requires for interface contracts: preconditions, cancellation, concurrency, resource limits, side effects, atomicity, retry semantics and unknown-outcome recovery. Values are PROVISIONAL SDK proposals where no spec fixes them. A value starting with `UNDECIDED` names an owner in brackets. A value starting with `BLOCKED` names the blocking decisions in brackets, and the operation must be blocked by them.

Error categories follow the CR-ENG-002 category names. The assignment of a category to each error code is an SDK proposal (`categoryStatus: PROVISIONAL`). CR-ENG-002 gives the category names only and no code-to-category table.

## Per-target overrides

`targetOverrides` lets one target block an operation that is unblocked in the reference contract. The EVM verifier uses it for every operation, because it is an interface stub blocked by D3. Overrides can only add blockers, never remove them. The target doc table must show the effective status.

## Stability policy

- **No unstable internal types as public API.** Types from the Rust core that are not listed in `contract.v0.json` are not exported to any binding. Bindings expose only contract types.
- **Semver rules.** Major: changes cryptographic meaning, removes an operation or error code, or changes a type shape. Minor: compatible additions only (new optional fields, new non-critical operations, new codes flagged `proposed`). Patch: documentation and non-behavioral fixes.
- **Critical fields.** An unknown critical field is rejected with `UNSUPPORTED_CRITICAL_FIELD`; it is never ignored. Version is checked before critical fields.
- **No global state.** Every operation depends only on its arguments and explicit handles.
- **Error codes are append-only** within a major version. A code marked `proposed` may change until it is reviewed.
- **Maturity labels decide what is promised.** A CONTRACT-ONLY or blocked item carries no compatibility promise.
- **Pinned conformance.** Test vectors are pinned to contract version and, once D3 and D4 are resolved, to suite and canonical encoding.

## Scope and limits

- Only VALID authorizes a positive claim. UNSUPPORTED, STALE and INDETERMINATE must never be coerced to true.
- `evaluate_policy` is a mock, non-cryptographic evaluation for fixtures.
- Clock-skew tolerance, snapshot governance, multi-major negotiation and revocation semantics are undecided and are not modelled.
- The CR-ENG-002 interface fields and error categories come from an external draft (PR #10), not from this repository's `main`. Its category-to-code assignments are an SDK proposal.
