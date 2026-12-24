# SDK language-neutral contracts

> **Contract maturity:** CONTRACT-ONLY. Documents and the machine-readable contract in this directory define the interface. The [SDK inventory](../README.md) records the separate implementation status of each target. Items marked PROVISIONAL are drafts that need review.

This directory defines the contract every SDK target must satisfy: operations, types, errors, versioning, ownership, serialization and conformance. It is derived from [sdk/API_SPEC.md](../API_SPEC.md) and the draft specs in [spec/verifier-outcomes.md](../../spec/verifier-outcomes.md), [spec/versioning-and-compatibility.md](../../spec/versioning-and-compatibility.md) and [spec/lifecycle-contracts.md](../../spec/lifecycle-contracts.md).

Files:

- `contract.v0.json`: machine-readable contract (operations, types, error model, versioning, ownership, serialization, blocked items).
- `contract.v0.schema.json`: meta-schema for the contract.
- `targets/*.md`: one document per target (`rust`, `wasm-typescript`, `python`, `go`, `c-abi`, `evm`).
- `targets/*.md` tables: one row per operation; the row status and blockers must match the contract (after `targetOverrides`).
- `tests/test_validate_sdk_contracts.py`: regression tests for the validator (mutation tests on a copy). Run with `python3 -I sdk/contracts/tests/test_validate_sdk_contracts.py`.
- `../../tools/validate_sdk_contracts.py`: checks the contract, error references, blocked items and target coverage.
- `../../tools/check_contract_parity.py`: compares `symbols` and `helperSymbols` with the public names in each binding's source, in both directions, and the refapp contract version label with `contractVersion`.

## Architecture

The [Rust facade](../../crates/cipherrep-sdk) is the public reference implementation for noncryptographic behavior. Bindings delegate to that facade directly or through the C ABI. Independent evaluators serve the conformance suite.

- The **C ABI** is the portable base. Python and Go bind to it. Python uses a C-ABI-backed extension; Go uses cgo over the C ABI.
- **WASM/TypeScript** uses a generated WebAssembly binding over the Rust facade under [ADR-0011](../../docs/adr/0011-rust-wasm-binding.md).
- **Rust** is the reference crate that exposes the core API directly.
- **EVM verifier** is an optional interface stub only. It is blocked until D3 selects a suite that is verifiable on-chain.
- The **conformance runner** executes the shared fixtures through every target and must report the same status and reason as the Rust runner.

The [Rust workspace inventory](../../crates/README.md) records the current modules and their provisional layer map. Target-specific packaging is recorded in `targets/`.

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

- **CONTRACT-ONLY:** the interface shape is documented. Runtime evidence is tracked per target.
- **PROVISIONAL:** draft, derived from draft specs or fixtures that are not reviewed. It can change without a major version bump until review and remains non-normative.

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

## Gate status

`CONTINUE` means that a gate did not reject and that later checks are pending. It is listed in `errorModel.gateStatuses`, separate from the five `verifierStatuses`, and never authorizes a claim. The result types of the gate operations use it in place of `VALID`.

## Known shape divergences

Contract 0.2.0 adds operations and optional fields only. Three original operations still describe a shape that no binding implements. Changing them is a type shape change (`versioning.major`) and is open for the sdk-maintainers.

| Operation | Contract | Implemented |
|---|---|---|
| `evaluate_policy` | `PolicyInput` in, `EvaluationResult` out | A client handle, a policy handle and integer ratings in. A `VerificationResult`-like value out, which can be `VALID` with `mock: true`. |
| `negotiate_version` | `VersionDecision` out | A `VerificationResult`-like value with status `CONTINUE` or `UNSUPPORTED`. Rust, Python, Go and TypeScript also offer a helper that returns a `VersionDecision`. |
| `conformance_run` | `ConformanceRequest` in, a list of results out | A profile label and one fixture document in, one `ConformanceResult` out. Its status can be `CONTINUE`. |

## Binding symbols

`symbols` maps each operation to the names that implement it per target. `helperSymbols` lists the other public names of a target, such as metadata getters and release functions. `lifecycle_replay` is implemented by the Rust, C, Python, Go and WASM/TypeScript targets. `evaluate_pipeline_with_provenance` is an additive Rust-only helper. The parity check compares names, not parameter or result shapes.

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
