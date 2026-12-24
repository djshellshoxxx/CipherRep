# Target: C ABI

Status: PROVISIONAL / NONCRYPTOGRAPHIC implementation at [sdk/c](../../c/README.md). Contract maturity: CONTRACT-ONLY. This is the portable base for the Python and Go bindings. It exposes the Rust core and does not reimplement protocol semantics.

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

- The header is [cipherrep.h](../../c/cipherrep.h). The `cipherrep-ffi` crate builds a shared library and a static library. The header is the ABI source of truth.
- `cr_abi_version()` returns `CR_ABI_VERSION` (`0x00000001`).
- Symbols are prefixed `cr_`. [check_ffi_header.py](../../../tools/check_ffi_header.py) compares the header with the Rust exports.
- [install_native.py](../../../tools/install_native.py) installs the header, libraries, pkg-config and CMake files into a local prefix (Linux). The output is `UNLICENSED` and not for redistribution.
- ABI compatibility (PROVISIONAL): the version changes only when an existing function signature, struct layout, constant value or ownership rule changes. Added functions, structs, constants and codes keep it, and existing structs never grow. A matching version does not show that a library has every function in the header.

## Type mapping

| Contract type | C |
|---|---|
| `integer` | `int64_t`, I-JSON safe range |
| `string` | UTF-8 input as NUL-terminated `const char *` or as `cr_str_t` (pointer and length) |
| `string?` | `const char *` that may be NULL |
| `boolean` | `bool` from `<stdbool.h>` |
| `bytes`, `opaque-bytes` | `const uint8_t *` plus `size_t` length (opaque-bytes unparsed until D3 and D4) |
| `opaque-handle` | pointer to an incomplete struct type; no layout exposed |
| `enum:...` | `int32_t` with named constants for statuses, codes and expiry mode; strings for other labels |
| `list:T` | pointer plus count |
| `ref:T` | caller-owned struct with a `struct_size` field |

## Error mapping

- Operations return `int32_t`: `CR_OK`, a `CR_ERR_*` contract code, `CR_ERR_BUFFER_TOO_SMALL` or `CR_ERR_INTERNAL_PANIC`.
- `cr_error_category` returns the CR-ENG-002 category for a code.
- Verifier results are returned through an out-parameter result struct. UNSUPPORTED, STALE and INDETERMINATE are results, not errors.
- Error text is limited to the static labels from `cr_error_code_str`. It contains no caller data.

## Memory and ownership

- Caller-allocated out buffers are used by the string getters (`cr_policy_id` and the like). If capacity is too small, the function writes nothing to the buffer, sets the required length and returns `CR_ERR_BUFFER_TOO_SMALL`.
- Library-allocated buffers: the library allocates; the caller must release them with the matching `cr_free_buffer` function. Each function documents which of the two applies.
- Opaque handles: created by `init` or `load_policy`, released by a matching `*_free` function. Double free and use after free are caller errors; the library detects them only where it can.
- No global state. No function reads environment variables or global caches. Thread-local state is not used.
- Zeroization hooks for secret buffers are blocked (D3). No zeroization guarantee is stated.

## Init and lifetime

- `init` takes an explicit configuration struct with a size field. It returns a handle or an error status.
- The handle owns its configuration until it is freed. No process-wide initialization function is required.

## Async model

- All functions are synchronous and do not spawn threads.
- Thread safety: operations only read handles, so calls may run concurrently on one client or one policy, each with its own out-parameters. `cr_handle_free` and `cr_policy_free` must not overlap a call that uses the same handle. The library does not check this.

## Supported platforms

- The [CI workflow](../../../.github/workflows/rust-ci.yml) runs the C harness on `ubuntu-latest`, plain and with AddressSanitizer and UndefinedBehaviorSanitizer.
- No evidence for Windows, macOS or arm64.

## Blocked

- `verify_presentation`, `validate_credential`: blocked by D3 and D4.
- Zeroization hook semantics: D3.
- Public privacy, freshness and revocation claims: D5.
- Any cryptographic function: no function is exported until D3 selects a suite.

## Conformance harness

- [test_c_abi.c](../../c/test_c_abi.c) links the library and checks the operations, including `cr_conformance_run` on selected fixture documents. It does not walk `tests/fixtures/`.
- The Python and Go tests run the shared fixtures through this ABI. Their output must equal the Rust reference.
