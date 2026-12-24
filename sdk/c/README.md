# CipherRep C11 ABI (PROVISIONAL / NONCRYPTOGRAPHIC)

Portable C11 header ([cipherrep.h](cipherrep.h)) and test harness ([test_c_abi.c](test_c_abi.c))
backed by `crates/cipherrep-ffi` (`libcipherrep_ffi.so` / `libcipherrep_ffi.a`).
Target mapping: [targets/c-abi.md](../contracts/targets/c-abi.md).

A sample policy document and the member table are in [First program](../README.md#first-program).

## Scope & Blockers

- Exports `cr_abi_version()` (`0x00000001`), handle/policy management, version negotiation,
  mock R0 policy evaluation, policy binding, freshness/replay, lifecycle events, conformance
  execution, error/status string queries, and `cr_free_buffer()`.
- `cr_evaluate_diversity` evaluates the provisional P11 candidate metrics. A pass is `CONTINUE`.
- `cr_verify_presentation` and `cr_validate_credential` always fail closed with
  `CR_ERR_CAPABILITY_UNAVAILABLE` pending open owner decisions `D3` and `D4`.
- Secret zeroization hooks are blocked by `D3`; no zeroization guarantee is stated.
- `cr_lifecycle_replay` replays the authorization and contribution machines. Snapshot and
  presentation return `CR_ERR_CAPABILITY_UNAVAILABLE` pending `B15`.
- The `*_ex` functions report passed checks as `CR_CHECK_*` bits. `cr_client_info`,
  `cr_client_capability`, `cr_policy_info` and the `cr_policy_*` string getters read handle
  configuration.

## ABI compatibility (PROVISIONAL)

- `cr_abi_version()` changes only when an existing function signature, struct layout,
  constant value or ownership rule changes.
- Added functions, structs, constants and codes keep it. Existing structs never grow; new
  fields come with a new struct and a new function.
- A matching version does not show that a library has every function in the header. An older
  library lacks later additions, so build and ship the header and library together, or
  resolve each symbol you need and fail if one is missing.
- `python3 -I tools/check_abi_symbols.py --lib PATH` compares a built Linux shared library's
  exported names with the header and with the names the Python and Go bindings reference.
  It does not compare signatures.

## Threads

Calls that take a handle may run concurrently on one client or policy. `cr_handle_free` and
`cr_policy_free` must not overlap any call using that handle; the caller enforces this.

## Build & Test

```bash
cargo build -p cipherrep-ffi --locked
gcc -std=c11 -Wall -Wextra -Werror -Isdk/c sdk/c/test_c_abi.c \
  -Ltarget/debug -lcipherrep_ffi -Wl,-rpath,"$(pwd)/target/debug" -o /tmp/test_c_abi
/tmp/test_c_abi
```

## Local Install (Linux)

Installs the header, shared and static libraries, pkg-config and CMake files into a prefix you choose. The output is UNLICENSED, not for redistribution, and PROVISIONAL / NONCRYPTOGRAPHIC.

```bash
# Once, with network access: fetch the locked crates. The build itself runs offline.
cargo fetch --locked
python3 -I tools/install_native.py --prefix "$HOME/.local/cipherrep"
export PKG_CONFIG_PATH="$HOME/.local/cipherrep/lib/pkgconfig"
libdir="$(pkg-config --variable=libdir cipherrep)"

# Shared library
cc -std=c11 sdk/c/test_c_abi.c $(pkg-config --cflags --libs cipherrep) \
  -Wl,-rpath,"$libdir" -o /tmp/test_c_abi_shared

# Static library
cc -std=c11 sdk/c/test_c_abi.c $(pkg-config --cflags cipherrep) "$libdir/libcipherrep_ffi.a" \
  $(pkg-config --static --libs-only-l cipherrep | sed 's/-lcipherrep_ffi//') -o /tmp/test_c_abi_static
```

With CMake, pass `-DCMAKE_PREFIX_PATH=$HOME/.local/cipherrep`, then use `find_package(CipherRep 0.1 CONFIG REQUIRED)` and link `CipherRep::cipherrep` or `CipherRep::cipherrep_static`. The shared library has no SONAME.
