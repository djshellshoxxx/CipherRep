# CipherRep C11 ABI (PROVISIONAL / NONCRYPTOGRAPHIC)

Portable C11 header ([cipherrep.h](cipherrep.h)) and test harness ([test_c_abi.c](test_c_abi.c))
backed by `crates/cipherrep-ffi` (`libcipherrep_ffi.so` / `libcipherrep_ffi.a`).
Target mapping: [targets/c-abi.md](../contracts/targets/c-abi.md).

## Scope & Blockers

- Exports `cr_abi_version()` (`0x00000001`), handle/policy management, version negotiation,
  mock R0 policy evaluation, policy binding, freshness/replay, lifecycle events, conformance
  execution, error/status string queries, and `cr_free_buffer()`.
- `cr_evaluate_diversity` evaluates the provisional P11 candidate metrics. A pass is `CONTINUE`.
- `cr_verify_presentation` and `cr_validate_credential` always fail closed with
  `CR_ERR_CAPABILITY_UNAVAILABLE` pending open owner decisions `D3` and `D4`.
- Secret zeroization hooks are blocked by `D3`; no zeroization guarantee is stated.

## Build & Test

```bash
cargo build -p cipherrep-ffi --locked
gcc -std=c11 -Wall -Wextra -Werror -Isdk/c sdk/c/test_c_abi.c \
  -Ltarget/debug -lcipherrep_ffi -Wl,-rpath,"$(pwd)/target/debug" -o /tmp/test_c_abi
/tmp/test_c_abi
```
