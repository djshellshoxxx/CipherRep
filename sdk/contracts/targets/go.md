# Target: Go

Status: PROVISIONAL / NONCRYPTOGRAPHIC implementation at [sdk/go/cipherrep](../../go/cipherrep/README.md). Contract maturity: CONTRACT-ONLY. This is a thin binding over the C ABI (`c-abi.md`). It does not reimplement protocol logic or cryptography.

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

- Module `github.com/djshellshoxxx/CipherRep/sdk/go/cipherrep`, `go 1.24`, linking the C ABI library through cgo. It carries a copy of the `sdk/c` header, so `go mod vendor` works. A Go test fails if the copy differs.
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

- A contract error is an `*SDKError` with `Code` and `Category`. `errors.Is` matches the category sentinels.
- A library fault, or a value the binding does not know, is a `*NativeError` that matches `ErrNativeLibrary`.
- Verifier results are returned as `VerificationResult` values, not errors.

## Memory and ownership

- Buffers returned by C are copied into Go slices, then released with the matching C free function. Go code never retains a pointer into C memory after the call.
- Handles are released by `Close()`. There is no finalizer.
- No `unsafe` pointer escapes the package. Zeroization of secret slices is not guaranteed by the Go runtime; blocked (D3).

## Init and lifetime

- `init` takes explicit configuration. No package-level mutable state; no `init()` side effects.
- Using a handle after `Close()` returns an error, not undefined behavior.

## Async model

- Synchronous API only in v0. `context.Context` cancellation is not supported in v0 and is declared as a limitation.
- `Client` and `Policy` may be used from several goroutines. `Close` waits for calls in progress; later calls return the closed-handle error.

## Supported platforms

- The [CI workflow](../../../.github/workflows/rust-ci.yml) runs `go vet` and the race-detector tests on `ubuntu-latest`.
- No evidence for Windows, macOS or arm64.

## Blocked

- `verify_presentation`, `validate_credential`: blocked by D3 and D4.
- Secret zeroization: D3.
- Privacy, freshness and revocation claims: D5.

## Conformance harness

- [cipherrep_test.go](../../go/cipherrep/cipherrep_test.go) runs the shared fixtures through `ConformanceRun`, and [parity_test.go](../../go/cipherrep/parity_test.go) compares typed operations with them. Both run from the source tree against a locally built library.
- The [MOD-05 harness](../../../tools/check_external_consumers.py) builds a consumer in a fresh directory outside the repository.
