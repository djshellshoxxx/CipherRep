# Target: C ABI

Status: CONTRACT-ONLY. No header or library exists. This is the portable base for the Python and Go bindings. It exposes the Rust core and does not reimplement protocol semantics.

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

- Proposed: a shared library, a static library and one public header (name not decided). The header is the ABI source of truth.
- An ABI version symbol is exported so bindings can refuse an incompatible library. Its format is not decided.
- Symbols are prefixed to avoid collisions. Only functions named in the header are exported.

## Type mapping

| Contract type | C |
|---|---|
| `integer` | `int64_t`, I-JSON safe range |
| `string` | `const char *` UTF-8, NUL-terminated, input only |
| `string?` | `const char *` that may be NULL |
| `boolean` | `bool` from `<stdbool.h>` |
| `bytes`, `opaque-bytes` | `const uint8_t *` plus `size_t` length (opaque-bytes unparsed until D3 and D4) |
| `opaque-handle` | pointer to an incomplete struct type; no layout exposed |
| `enum:...` | `int32_t` with named constants |
| `list:T` | pointer plus count |
| `ref:T` | caller-owned struct with a documented size field for versioning |

## Error mapping

- Every function returns `int32_t` status: 0 for success, otherwise a numeric code from a generated table that maps each contract error code.
- A category query function returns the CR-ENG-002 category for a code.
- Verifier results are returned through an out-parameter result struct. UNSUPPORTED, STALE and INDETERMINATE are results, not errors.
- Error text is optional, never contains secret material, and is copied into a caller buffer.

## Memory and ownership

- Caller-allocated out buffers: the caller passes capacity in and receives length out. If capacity is too small, the function returns a size-required status and writes nothing.
- Library-allocated buffers: the library allocates; the caller must release them with the matching `cr_free_buffer` function. Each function documents which of the two applies.
- Opaque handles: created by `init` or `load_policy`, released by a matching `*_free` function. Double free and use after free are caller errors; the library detects them only where it can.
- No global state. No function reads environment variables or global caches. Thread-local state is not used.
- Zeroization hooks for secret buffers are blocked (D3). No zeroization guarantee is stated.

## Init and lifetime

- `init` takes an explicit configuration struct with a size field. It returns a handle or an error status.
- The handle owns its configuration until it is freed. No process-wide initialization function is required.

## Async model

- All functions are synchronous and do not spawn threads.
- Thread safety: a handle must not be used concurrently unless a function's documentation says it is safe. Immutable policy handles may be read concurrently once loaded. No implicit locking is promised.

## Supported platforms

- Declared target (not tested): Linux, macOS and Windows; x86_64 and arm64. Calling convention is the platform C ABI. No evidence yet.

## Blocked

- `verify_presentation`, `validate_credential`: blocked by D3 and D4.
- Zeroization hook semantics: D3.
- Public privacy, freshness and revocation claims: D5.
- Any cryptographic function: no function is exported until D3 selects a suite.

## Conformance harness

- A C test program links the library and runs the shared fixtures, reporting status and reason per fixture.
- Output must match the Rust runner. Python and Go conformance results are measured against this target's output, which in turn must equal the Rust reference.
