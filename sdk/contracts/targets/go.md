# Target: Go

Status: CONTRACT-ONLY. No module exists. This target is a thin binding over the C ABI (`c-abi.md`) through cgo. It does not reimplement the protocol or any cryptography in Go.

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

- Proposed: a Go module that links the C library via cgo. Module path is not decided.
- cgo is required; the module does not build with `CGO_ENABLED=0`. This is a declared limitation.
- The C library is built from the pinned Rust core and is not downloaded at build time.

## Type mapping

| Contract type | Go |
|---|---|
| `integer` | `int64`, checked against the I-JSON safe range |
| `string`, `string?` | `string`, `*string` |
| `boolean` | `bool` |
| `bytes`, `opaque-bytes` | `[]byte` (opaque-bytes unparsed until D3 and D4) |
| `opaque-handle` | struct wrapping the C handle with `Close() error` |
| `enum:...` | typed string constants |
| `list:T` | `[]T` |
| `ref:T` | struct with the contract field names |

## Error mapping

- Errors implement `error` and expose the contract `Code` and the CR-ENG-002 `Category`. Callers can use `errors.Is` against category sentinels.
- Verifier results are returned as `VerificationResult` values, not errors.

## Memory and ownership

- Buffers returned by C are copied into Go slices, then released with the matching C free function. Go code never retains a pointer into C memory after the call.
- Handles are released by `Close()`. A finalizer may warn but is not relied upon.
- No `unsafe` pointer escapes the package. Zeroization of secret slices is not guaranteed by the Go runtime; blocked (D3).

## Init and lifetime

- `init` takes explicit configuration. No package-level mutable state; no `init()` side effects.
- Using a handle after `Close()` returns an error, not undefined behavior.

## Async model

- Synchronous API only in v0. `context.Context` cancellation is not supported in v0 and is declared as a limitation.
- Concurrency: a handle is not safe for concurrent use unless the C ABI document says so for that handle.

## Supported platforms

- Declared target (not tested): Linux, macOS and Windows with a C toolchain, amd64 and arm64. No evidence yet.

## Blocked

- `verify_presentation`, `validate_credential`: blocked by D3 and D4.
- Secret zeroization: D3.
- Privacy, freshness and revocation claims: D5.

## Conformance harness

- A `go test` runner executes the shared fixtures through the cgo binding and reports status and reason per fixture.
- Output must match the Rust runner. The harness must run with the module built from a clean checkout.
