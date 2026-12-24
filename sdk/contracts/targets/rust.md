# Target: Rust (reference)

Status: PROVISIONAL / NONCRYPTOGRAPHIC implementation at [crates/cipherrep-sdk](../../../crates/cipherrep-sdk). Contract maturity: CONTRACT-ONLY.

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

- The crate is `cipherrep-sdk`, a member of the repository workspace, with a CR-ENG-002 module manifest ([cipherrep.module.json](../../../crates/cipherrep-sdk/cipherrep.module.json)). Publication is disabled and the code is `UNLICENSED`.
- [package_rust_sdk.py](../../../tools/package_rust_sdk.py) writes a source archive of the crate and its workspace dependencies for local consumers.
- No network, environment reads or filesystem access in the public API. Capabilities are passed in explicitly.
- Besides the contract operations, the crate has the helpers listed under `helperSymbols`. `evaluate_pipeline_with_provenance` is an additive Rust-only helper.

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

Public types are the contract types and the facade's helper types. Internal core types are not re-exported.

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

- The [CI workflow](../../../.github/workflows/rust-ci.yml) builds and tests the workspace on `ubuntu-latest` with the toolchain in `rust-toolchain.toml`, and builds the `wasm32-unknown-unknown` binding.
- No evidence for Windows, macOS or other platforms.

## Blocked

- `verify_presentation`, `validate_credential`: blocked by D3 (suite) and D4 (canonical bytes).
- Real proof, signature and commitment checks: D3.
- Zeroization hook semantics: D3.
- Public privacy, freshness and revocation claims: D5.

## Conformance harness

- The `cipherrep-conformance` runner executes the fixtures under `tests/fixtures/` and produces the reference status and reason per fixture.
- The facade tests [sdk_contract.rs](../../../crates/cipherrep-sdk/tests/sdk_contract.rs) and [typed_fixture_parity.rs](../../../crates/cipherrep-sdk/tests/typed_fixture_parity.rs) run the checked-in fixtures through `conformance_run` and the typed operations.
- Other targets must report the same status and reason for every fixture. The Rust output is the expected value.
