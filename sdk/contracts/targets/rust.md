# Target: Rust (reference)

Status: CONTRACT-ONLY. No crate exists on `main`. This document defines the reference mapping that every other target binds to.

Contract source: [contract.v0.json](../contract.v0.json). Architecture: [README](../README.md).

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

- Proposed: one reference crate that exposes the contract types and operations, plus the CR-ENG-002 module manifest (`cipherrep.module.json`). Crate names are not final; the module map proposes up to eight crates and conflicts with `crates/README.md` (not reconciled).
- Pure Rust, no network, no environment reads, no filesystem access in the public API. Capabilities (clock, entropy, storage) are passed in explicitly.
- Dependencies must be declared; test-only dependencies must not leak into the runtime closure.

## Type mapping

| Contract type | Rust |
|---|---|
| `integer` | `i64`, values restricted to the I-JSON safe range |
| `string`, `string?` | `String`, `Option<String>` |
| `boolean` | `bool` |
| `bytes` | `Vec<u8>` or `&[u8]` |
| `opaque-bytes` | private newtype; no parsing until D3 and D4 are resolved |
| `opaque-handle` | opaque struct with private fields; not `Clone` |
| `enum:...` | Rust `enum`, closed set |
| `list:T` | `Vec<T>` |
| `ref:T` | the named struct from the contract |

Contract types are the only public types. Internal core types are not re-exported.

## Error mapping

- Errors are a single enum keyed by the `errorModel.codes` entries. Each variant carries its CR-ENG-002 category and, where applicable, its verifier status.
- A verifier result is a value (`VerificationResult`), not an error. UNSUPPORTED, STALE and INDETERMINATE are results, never coerced to a boolean.
- Error messages must not contain secret material.

## Memory and ownership

- Ownership follows Rust rules. Opaque handles are dropped by `Drop`; no separate free function is needed in Rust.
- No global state. No `static mut`, no lazy global caches.
- Zeroization of key material is blocked (see below); no zeroize hooks are promised.

## Init and lifetime

- `init` returns a handle that owns its configuration. Handles do not outlive the process unless the caller keeps them.
- No implicit initialization on first use.

## Async model

- All operations are synchronous and deterministic in v0. No async runtime is required or assumed.

## Supported platforms

- Declared target (not tested): native Linux, Windows and macOS; `wasm32-unknown-unknown` for the browser binding source. No platform has evidence yet.

## Blocked

- `verify_presentation`, `validate_credential`: blocked by D3 (suite) and D4 (canonical bytes).
- Real proof, signature and commitment checks: D3.
- Zeroization hook semantics: D3.
- Public privacy, freshness and revocation claims: D5.

## Conformance harness

- The Rust runner executes every fixture under `tests/fixtures/` (arithmetic, freshness, lifecycle, policy, version-gate, schema) and produces the reference status and reason per fixture.
- Other targets must report the same status and reason for every fixture. The Rust output is the expected value.
