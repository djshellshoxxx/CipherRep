# CipherRep External Consumers (NONCRYPTOGRAPHIC / MOCK / PROVISIONAL)

Standalone external consumer examples exercising only the public CipherRep SDK
interfaces across all four runnable v0 targets, plus the CR-ENG-002 MOD-05
clean-temp-directory verification harness.

## Scope & Caveats

- **Status:** `PROVISIONAL` / `NONCRYPTOGRAPHIC` / `MOCK` only.
- **License:** `UNLICENSED` (`publish = false`; owner has not selected a license).
- **No positive authorization:** All verifier gate checks emit `CONTINUE` (never
  `VALID`), and `evaluate_policy` runs noncryptographic MOCK R0 arithmetic
  with `mock: true` and `authorizes_claim: false`.
- **Fail-closed cryptographic boundary:** `verify_presentation` /
  `VerifyPresentation` / `verifyPresentation` and `validate_credential` /
  `ValidateCredential` / `validateCredential` always fail closed with
  `CAPABILITY_UNAVAILABLE` citing open owner decisions `D3` and `D4`.
- **Zero deep imports:** Consumers depend strictly on public SDK entrypoints
  (`cipherrep-sdk`, `cipherrep`, `github.com/djshellshoxxx/CipherRep/sdk/go/cipherrep`,
  and `@cipherrep/sdk-v0` ES module), never internal workspace crates or private
  FFI submodules.

## External Consumers

| Target | Entrypoint | Public SDK Consumed | Operations Exercised |
| :--- | :--- | :--- | :--- |
| Rust | [`rust-consumer/src/main.rs`](rust-consumer/src/main.rs) ([`Cargo.toml`](rust-consumer/Cargo.toml)) | `cipherrep-sdk` (`crates/cipherrep-sdk`) | `init`, `negotiate_version`, `load_policy`, `evaluate_policy`, `check_policy_binding`, `check_freshness` + replay, `lifecycle_apply_event`, `evaluate_pipeline`, `evaluate_retention`, D3/D4 fail-closed checks |
| Python | [`python-consumer/consumer.py`](python-consumer/consumer.py) | `cipherrep` (`sdk/python`) via `libcipherrep_ffi` | `init`, `negotiate_version`, `load_policy`, `evaluate_policy`, `check_policy_binding`, `check_freshness` + replay, `lifecycle_apply_event`, `conformance_run` (`P10-pipeline`, `CR-COM-retention`), D3/D4 fail-closed checks |
| Go | [`go-consumer/main.go`](go-consumer/main.go) ([`go.mod`](go-consumer/go.mod)) | `sdk/go/cipherrep` via `cgo` + `libcipherrep_ffi` | `Init`, `NegotiateVersion`, `LoadPolicy`, `EvaluatePolicy`, `CheckPolicyBinding`, `CheckFreshness` + replay, `LifecycleApplyEvent`, `ConformanceRun` (`P10-pipeline`, `CR-COM-retention`), D3/D4 fail-closed checks |
| JS / ESM | [`js-consumer/consumer.mjs`](js-consumer/consumer.mjs) | Rust/WASM via `sdk/wasm-ts/src/index.mjs` | `init`, `negotiateVersion`, `loadPolicy`, `evaluatePolicy`, `checkPolicyBinding`, `checkFreshness` + replay, `lifecycleApplyEvent`, `evaluatePipeline`, `evaluateRetention`, D3/D4 fail-closed checks |

## Running the MOD-05 Verification Harness

The primary verification command copies each consumer into a fresh temporary
directory outside the repository with only declared SDK dependencies/artifacts,
builds and runs it, and checks JSON output invariants (`mode == "MOCK"`,
`authorizes_claim == false`, `pipeline_status == "CONTINUE"`,
`d3_d4_blocked == true`, `evidence_preserved == true`):

The Rust consumer is built against the extracted SDK source bundle. The Python
consumer runs in a fresh venv against a wheel built and installed with `pip
--no-index`, so `pip` and `venv` are required. The Go consumer is built from a
vendored copy of the module, once with `CGO_LDFLAGS` and once with the
`cipherrep_pkgconfig` tag against a temporary install prefix, so on Linux with
`pkg-config`. The JS
consumers run against the packed `sdk/wasm-ts` tarball installed with
`npm install --offline`, so `npm` is required. `js-consumer/installed.mjs`
imports the installed package by name.

```bash
python3 tools/build_wasm.py
python3 -I tools/check_external_consumers.py
python3 -I tools/test_check_external_consumers.py
```

## Local SDK Artifacts

These write files for local use only. They are UNLICENSED, not for
redistribution, and PROVISIONAL / NONCRYPTOGRAPHIC. Nothing is published.

```bash
# Once, with network access: fetch the locked crates. The build itself runs offline.
cargo fetch --locked

# C ABI header, shared and static libraries, pkg-config and CMake files (Linux)
python3 -I tools/install_native.py --prefix /tmp/cipherrep-native

# Python wheel with the native library bundled (see sdk/python/cipherrep/README.md)
python3 -m pip wheel --no-index --no-deps --wheel-dir /tmp/cipherrep-dist ./sdk/python

# Rust SDK source archive for a path dependency outside this repository
python3 -I tools/package_rust_sdk.py --out /tmp/cipherrep-dist
```

## Running Individual Consumers In-Tree

Build the portable C ABI shared library first for Python and Go:

```bash
cargo build -p cipherrep-ffi --locked
```

Then run any individual consumer from the repository root:

```bash
# Rust (standalone [workspace] project)
cargo run --manifest-path examples/rust-consumer/Cargo.toml --offline

# Python (stdlib-only wrapper over libcipherrep_ffi)
PYTHONPATH=sdk/python CIPHERREP_FFI_LIB="$PWD/target/debug/libcipherrep_ffi.so" \
  python3 examples/python-consumer/consumer.py

# Go (cgo wrapper over libcipherrep_ffi)
(cd examples/go-consumer && \
  CGO_ENABLED=1 \
  CGO_LDFLAGS="-L../../target/debug -lcipherrep_ffi -Wl,-rpath,$PWD/../../target/debug" \
  go run .)

# JS (Rust/WASM via the public ESM loader)
python3 tools/build_wasm.py
node examples/js-consumer/consumer.mjs
```
