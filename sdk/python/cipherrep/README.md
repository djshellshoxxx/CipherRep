# CipherRep Python Binding (PROVISIONAL / NONCRYPTOGRAPHIC)

Stdlib-only `ctypes` binding over the portable C ABI (`libcipherrep_ffi`).
Implements the unblocked noncryptographic operations from
[contract.v0.json](../../contracts/contract.v0.json) per
[targets/python.md](../../contracts/targets/python.md).

## Scope & Blockers

- Zero external Python runtime dependencies (stdlib `ctypes` only).
- Does not reimplement protocol logic or cryptography in Python.
- `verify_presentation` and `validate_credential` always fail closed with
  `CapabilityUnavailableError` citing open owner decisions `D3` and `D4`.
- Undecided lifecycle machines (`snapshot`, `presentation`) fail closed with
  `CapabilityUnavailableError` citing open decision `B15`.
- Secret zeroization is blocked by `D3`; privacy/freshness/revocation claims are blocked by `D5`.

## Shared Library Locator (`CIPHERREP_FFI_LIB`)

Core protocol configuration (`ClientConfig` and `init()`) reads **zero** environment variables
or module-level global state. To locate the native `libcipherrep_ffi` shared library,
`init(config, library_path=...)` accepts an explicit `library_path` argument (recommended) and
otherwise loads the bundled/workspace build artifact. The `CIPHERREP_FFI_LIB` environment
variable is strictly an opt-in native shared-library locator override for tests and non-standard
installations (analogous to `LD_LIBRARY_PATH`), never protocol configuration.

## Running Tests

Build the C ABI shared library first, then run the unit and 166-fixture conformance suite:

```bash
cargo build -p cipherrep-ffi --locked
CIPHERREP_FFI_LIB=$(pwd)/target/debug/libcipherrep_ffi.so \
  python3 -m unittest discover -s sdk/python/cipherrep -v
```
