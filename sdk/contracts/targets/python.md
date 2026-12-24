# Target: Python

Status: PROVISIONAL / NONCRYPTOGRAPHIC implementation at [sdk/python/cipherrep](../../python/cipherrep/README.md). Contract maturity: CONTRACT-ONLY. This is a thin binding over the C ABI (`c-abi.md`). It does not reimplement protocol logic or cryptography.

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

- A package directory with a `ctypes` loader ([_ffi.py](../../python/cipherrep/_ffi.py)) that loads the shared library of the C ABI target. [pyproject.toml](../../python/pyproject.toml) builds a local wheel that bundles the library, through an in-tree backend that uses only the standard library. The wheel is UNLICENSED and is not published.
- The library path comes from the `library_path` argument of `init`, else the `CIPHERREP_FFI_LIB` environment variable, else the library bundled in an installed wheel, else the `target/` output of a repository checkout, else the system loader.
- Standard library only. Nothing is downloaded at install or run time.

## Type mapping

| Contract type | Python |
|---|---|
| `integer` | `int`, checked against the I-JSON safe range |
| `string`, `string?` | `str`, `str \| None` |
| `boolean` | `bool` |
| `bytes`, `opaque-bytes` | `bytes` (opaque-bytes unparsed until D3 and D4) |
| `opaque-handle` | object with `close()` and context-manager support |
| `enum:...` | `enum.Enum` with the contract values |
| `list:T` | `Sequence[T]` for inputs, `tuple[T, ...]` for results |
| `ref:T` | frozen `dataclass` with the contract field names |

## Error mapping

- Exception hierarchy `CipherRepError` with one subclass per CR-ENG-002 category. Each exception exposes `code` (contract error code).
- Verifier results are returned as `VerificationResult` values, never raised.

## Memory and ownership

- The C ABI copies returned buffers into `bytes` and then releases the library-allocated buffer with the matching free function. No Python object holds a raw pointer after the call returns.
- Handles are released by `close()` or a `with` block. There is no `__del__` fallback.
- Zeroization of secret `bytes` cannot be guaranteed in CPython. Blocked (D3); no promise is made.

## Init and lifetime

- `init` takes explicit configuration. Protocol behavior reads no environment variables or module-level state; `CIPHERREP_FFI_LIB` only locates the library.
- `init` raises `CapabilityUnavailableError` when the library cannot be loaded, has a different ABI version or lacks a required symbol.
- Calls may run concurrently on one client or one policy. `close()` refuses new calls, waits for calls in progress, then frees the handle.

## Async model

- Synchronous API only in v0. No `asyncio` wrapper is promised.
- `ctypes` releases the GIL during a native call. The C ABI allows concurrent calls on one handle.

## Supported platforms

- The [CI workflow](../../../.github/workflows/rust-ci.yml) tests with CPython 3.12 on `ubuntu-latest`.
- No evidence for other Python versions, Windows, macOS or arm64.

## Blocked

- `verify_presentation`, `validate_credential`: blocked by D3 and D4.
- Secret zeroization: D3.
- Privacy, freshness and revocation claims: D5.

## Conformance harness

- [test_sdk.py](../../python/cipherrep/test_sdk.py) (`unittest`) runs the shared fixtures through `conformance_run` against a locally built library, from the source tree.
- The [MOD-05 harness](../../../tools/check_external_consumers.py) builds the wheel offline, installs it into a fresh virtual environment outside the repository and runs a consumer there.
