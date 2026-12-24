# Target: Python

Status: CONTRACT-ONLY. No package exists. This target is a thin binding over the C ABI (`c-abi.md`). It does not reimplement the protocol or any cryptography in Python.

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

- Proposed: a wheel with a native extension or a `ctypes`/`cffi` loader that calls the shared library from the C ABI target. Build backend and loader choice are not decided.
- One wheel per platform and architecture. A source distribution must build the C library from the pinned Rust core; it must not download binaries at install time.
- No runtime dependencies beyond the standard library are proposed for the loader.

## Type mapping

| Contract type | Python |
|---|---|
| `integer` | `int`, checked against the I-JSON safe range |
| `string`, `string?` | `str`, `str \| None` |
| `boolean` | `bool` |
| `bytes`, `opaque-bytes` | `bytes` (opaque-bytes unparsed until D3 and D4) |
| `opaque-handle` | object with `close()` and context-manager support |
| `enum:...` | `Literal[...]` or `enum.Enum` with the contract values |
| `list:T` | `list[T]` |
| `ref:T` | frozen `dataclass` with the contract field names |

## Error mapping

- Exception hierarchy `CipherRepError` with one subclass per CR-ENG-002 category. Each exception exposes `code` (contract error code).
- Verifier results are returned as `VerificationResult` values, never raised.

## Memory and ownership

- The C ABI copies returned buffers into `bytes` and then releases the library-allocated buffer with the matching free function. No Python object holds a raw pointer after the call returns.
- Handles are released by `close()`. `__del__` may warn but is not relied upon.
- Zeroization of secret `bytes` cannot be guaranteed in CPython. Blocked (D3); no promise is made.

## Init and lifetime

- `init` takes explicit configuration. No environment variables or module-level state are read.
- Handles are not shared across threads unless a future contract revision says so.

## Async model

- Synchronous API only in v0. No `asyncio` wrapper is promised.
- The loader must release the GIL around long calls only once the C ABI is documented as thread-safe per handle.

## Supported platforms

- Declared target (not tested): CPython 3.x on Linux, macOS and Windows, x86_64 and arm64. No evidence yet.

## Blocked

- `verify_presentation`, `validate_credential`: blocked by D3 and D4.
- Secret zeroization: D3.
- Privacy, freshness and revocation claims: D5.

## Conformance harness

- A pytest runner executes the shared fixtures through the installed wheel and reports status and reason per fixture.
- Output must match the Rust runner. The harness must run in a clean virtual environment with only the built wheel installed.
