# Target: WASM and TypeScript

**Status: PROVISIONAL / NONCRYPTOGRAPHIC.** The [SDK](../../wasm-ts/README.md) exposes the `cipherrep-sdk` facade compiled to WebAssembly. JavaScript handles loading, transport and handle lifetime. Rust owns protocol decisions.

The document has CONTRACT-ONLY maturity. The implementation and its runtime evidence are tracked separately.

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
| `check_policy_binding` | unblocked (PROVISIONAL, gate only) | none |
| `check_freshness` | unblocked (PROVISIONAL, gate only) | none |
| `evaluate_pipeline` | unblocked (PROVISIONAL, gate only) | none |
| `evaluate_retention` | unblocked (PROVISIONAL, gate only) | none |
| `evaluate_diversity` | unblocked (PROVISIONAL, gate only) | none |
| `lifecycle_replay` | unblocked (PROVISIONAL, gate only) | none |

## Packaging

- The private `@cipherrep/sdk-v0` package includes a generated ES module, a `.wasm` sidecar and TypeScript declarations.
- The build compiles `cipherrep-wasm` for `wasm32-unknown-unknown` with the toolchain recorded in [ADR-0011](../../../docs/adr/0011-rust-wasm-binding.md). The application loads the generated asset from its local origin or accepts caller-supplied module bytes.
- `wasm-bindgen-cli` is a build tool. The package stays `UNLICENSED` and unpublished.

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
- Release handles explicitly with `free()` or `handleRelease()`. Operations reject released handles.
- Zeroization of secret buffers cannot be guaranteed in a garbage-collected runtime. This is blocked (D3) and no zeroization promise is made.

## Init and lifetime

- Await `loadWasm()` to initialize the binding, then call `init(config)` for a client handle. Missing or uninitialized WASM reports `CAPABILITY_UNAVAILABLE`.
- Clients use their explicit configuration. The [SDK guide](../../wasm-ts/README.md) shows how to supply the built artifact.

## Async model

- Module loading is asynchronous. Contract v0 operations execute synchronously on the calling thread after the module loads.

## Supported platforms

- The [CI workflow](../../../.github/workflows/rust-ci.yml) exercises Linux with Node.js 22 and headless Chrome. The [Reference Studio](../../../apps/refapp-web/README.md) serves the browser assets on loopback.

## Blocked

- `verify_presentation` and `validate_credential` report `CAPABILITY_UNAVAILABLE` with D3 and D4 blockers.
- Secret zeroization: D3 and runtime limits.
- Privacy, freshness and revocation claims: D5.

## Conformance harness

- CI compares native fixture outcomes across Rust, Python and Node, then exercises the shared fixture expectations through the WASM build in Node.js and in the browser. Status and reason differences fail conformance.
- The [MOD-05 harness](../../../tools/check_external_consumers.py) installs the built package in a fresh JavaScript consumer outside the repository.
