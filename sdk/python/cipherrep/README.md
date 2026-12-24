# CipherRep Python Binding (PROVISIONAL / NONCRYPTOGRAPHIC)

Stdlib-only `ctypes` binding over the portable C ABI (`libcipherrep_ffi`).
Implements the unblocked noncryptographic operations from
[contract.v0.json](../../contracts/contract.v0.json) per
[targets/python.md](../../contracts/targets/python.md).

A sample policy document and the member table are in [First program](../../README.md#first-program).

## Install

`pip` builds a wheel that carries the native library, from a repository checkout. Only fetching
the locked crates needs network access. The wheel is for the building platform only (no manylinux claim). It is
UNLICENSED, not for redistribution, and is not published to any index.

```bash
# Once, with network access: fetch the locked crates. The build itself runs offline.
cargo fetch --locked
python3 -m pip wheel --no-index --no-deps --wheel-dir dist ./sdk/python
python3 -m pip install --no-index dist/cipherrep-*.whl
```

The build runs `cargo build --release --locked --offline -p cipherrep-ffi`, or bundles the
library at `CIPHERREP_FFI_LIB` when that is set. There is no sdist and no editable install;
for in-tree work use `PYTHONPATH=sdk/python`.

## Scope & Blockers

- Zero external Python runtime dependencies (stdlib `ctypes` only).
- Does not reimplement protocol logic or cryptography in Python.
- `verify_presentation` and `validate_credential` always fail closed with
  `CapabilityUnavailableError` citing open owner decisions `D3` and `D4`.
- Undecided lifecycle machines (`snapshot`, `presentation`) fail closed with
  `CapabilityUnavailableError` citing open decision `B15`.
- Secret zeroization is blocked by `D3`; privacy/freshness/revocation claims are blocked by `D5`.

## Results and Metadata

- A result object is always true in an `if`, also when it is a refusal. Compare `status`
  (or `accepted` of a `VersionDecision`).
- `VerificationResult.checks_passed` lists the gates the call passed, in pipeline order
  (empty unless the call passed). `policy_id` is the bound policy's identifier, or `None`
  for `negotiate_version`.
- `lifecycle_replay(handle, machine, events)` returns `LifecycleReplayResult(status, reason,
  final_state)`. A refused sequence is `INVALID`; `snapshot` and `presentation` raise
  `CapabilityUnavailableError` citing `B15`.
- `ClientHandle` exposes `supported_major`, `limits` and `capabilities`. `PolicyHandle`
  exposes `policy_id`, `domain_id`, `audience_id`, `allowed_suites`, `threshold`,
  `minimum_count` and `max_snapshot_age`.
- `negotiate_version_claim(handle, VersionClaim)` returns `VersionDecision(accepted,
  reason_code)`. `KNOWN_PROFILES` lists the profiles `conformance_run` accepts.

## Errors

- Contract errors raise a `CipherRepError` subclass with `code` and `category`.
- `NativeLibraryError` (a `RuntimeError`, with `rc`) means the native library failed
  internally or returned a number this binding does not know. It is not a `CipherRepError`
  and does not indicate bad input.
- `init` raises `CapabilityUnavailableError` when the library cannot be loaded, has a
  different ABI version or lacks a required symbol. The message names the library path.
  A matching ABI version alone does not show that a library has every symbol.

## Threads

Calls may run concurrently on one client or one policy. `close()` refuses new calls, waits
for calls already in the native library to return, then frees the handle; later calls raise
`InvalidInputError`. Do not call `close()` from a signal handler or finalizer that can
interrupt a call on the same thread, because it would wait for that call forever.

## Shared Library Locator (`CIPHERREP_FFI_LIB`)

Core protocol configuration (`ClientConfig` and `init()`) reads **zero** environment variables
or module-level global state. To locate the native `libcipherrep_ffi` shared library,
`init(config, library_path=...)` accepts an explicit `library_path` argument (recommended) and
otherwise uses, in order, the library bundled in an installed wheel, the `target/` build of a
repository checkout, and the system loader's search path. The `CIPHERREP_FFI_LIB` environment
variable is strictly an opt-in native shared-library locator override for tests and non-standard
installations (analogous to `LD_LIBRARY_PATH`), never protocol configuration.

## Running Tests

Build the C ABI shared library first, then run the unit and 177-fixture conformance suite:

```bash
cargo build -p cipherrep-ffi --locked
CIPHERREP_FFI_LIB=$(pwd)/target/debug/libcipherrep_ffi.so \
  python3 -m unittest discover -s sdk/python/cipherrep -v
```
