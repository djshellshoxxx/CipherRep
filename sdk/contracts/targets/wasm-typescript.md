# Target: WASM and TypeScript

Status: CONTRACT-ONLY. No package exists. This target is a thin binding over the Rust core compiled to WebAssembly. It must not reimplement protocol semantics or cryptography in JavaScript.

Contract source: [contract.v0.json](../contract.v0.json). Reference mapping: [rust.md](rust.md).

## Operations

| Operation | Status | Blocked by |
|---|---|---|
| `init` | unblocked | none |
| `negotiate_version` | unblocked (PROVISIONAL) | none |
| `load_policy` | unblocked (PROVISIONAL) | none |
| `evaluate_policy` | unblocked, mock noncryptographic only | none |
| `verify_presentation` | blocked | D3, D4 |
| `validate_credential` | blocked | D3, D4 |
| `lifecycle_apply_event` | unblocked (PROVISIONAL) | none |
| `conformance_run` | unblocked | none |
| `handle_release` | unblocked (PROVISIONAL) | none |

## Packaging

- Proposed: wasm-bindgen generated module plus TypeScript declarations, published as one npm package. Package name is not decided.
- The build must not fetch code at runtime. The WASM artifact is built from the Rust reference crate and pinned to it.
- Test-only tooling stays out of the runtime package.

## Type mapping

| Contract type | TypeScript |
|---|---|
| `integer` | `number`, validated as a safe integer; no `bigint` in v0 |
| `string`, `string?` | `string`, `string \| null` |
| `boolean` | `boolean` |
| `bytes`, `opaque-bytes` | `Uint8Array` (opaque-bytes is unparsed until D3 and D4) |
| `opaque-handle` | class instance with `free()`; a handle is not reusable after `free()` |
| `enum:...` | string literal union |
| `list:T` | `T[]` |
| `ref:T` | exported interface with the contract field names |

## Error mapping

- Errors are thrown as an `Error` subclass that exposes `code` (contract error code) and `category` (CR-ENG-002 category).
- Verifier results (UNSUPPORTED, STALE, INDETERMINATE) are returned as `VerificationResult`, never coerced to `true`.

## Memory and ownership

- WASM linear memory is owned by the module. Buffers returned to JavaScript are copies; callers do not receive pointers into WASM memory.
- Handles must be freed with `free()`. A `FinalizationRegistry` may warn but is not relied upon for release.
- Zeroization of secret buffers cannot be guaranteed in a garbage-collected runtime. This is blocked (D3) and no zeroization promise is made.

## Init and lifetime

- `init` takes an explicit configuration object. No reads from `globalThis`, `process.env` or storage without a caller-supplied capability.
- Module instantiation is explicit; there is no implicit global instance.

## Async model

- Core operations are synchronous. A Promise-returning wrapper may be added later without changing the contract; it is not part of v0.
- Work is not offloaded to workers in v0.

## Supported platforms

- Declared target (not tested): browsers that support WebAssembly, and Node.js LTS. No runtime evidence yet.

## Blocked

- `verify_presentation`, `validate_credential`: blocked by D3 and D4.
- Secret zeroization: D3 and runtime limits.
- Privacy, freshness and revocation claims: D5.

## Conformance harness

- The harness runs the shared fixtures through the WASM build in Node.js and in a browser runner, and reports status and reason per fixture.
- Output must match the Rust runner exactly. Differences are conformance failures, not target-specific behavior.
