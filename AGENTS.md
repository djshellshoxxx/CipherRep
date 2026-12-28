# Repository instructions

## Circuit Drift Labs identity

Follow [CDL-BRANDING.md](CDL-BRANDING.md) for the official local logo, shared theme and navigation. Every new or changed user-facing page must retain a visible CDL identity and a working link to the CDL homepage and project index. Preserve existing privacy/exit boundaries and accessible theme choices; record any integration exception explicitly. Do not publish private repository details in the public catalog.

## Status and non-overclaim rules

- **Draft protocol, noncryptographic MOCK reference:** Runtime code uses synthetic inputs only (`mode: "MOCK"`, `crypto: "none"`, `suite_id: null`). Never claim production readiness, anonymity, unlinkability, completeness, or external audit clearance.
- **License and publication:** First-party code is `UNLICENSED` (`publish = false`); never publish crates, wheels, Go modules, or npm tarballs.
- **Fail-closed gate outcomes:** Passing non-R0 gates (`P06`, `P02`, `P05`, `P10`, `CR-COM-retention`, `P11`) emit `CONTINUE` and never authorize a claim. Passing R0 arithmetic in CLI/Studio emits `arithmetic_gate: PASS` (`status: null`); `evaluate_policy` returns `VALID` with `mock: true` (`authorizes_claim: false`, tracked in [OD-S4](docs/owner-decisions.md)).
- **Blocked operations:** `verify_presentation` and `validate_credential` always fail closed with `CAPABILITY_UNAVAILABLE` (`D3`/`D4`). `snapshot` and `presentation` lifecycle machines always return `CAPABILITY_UNAVAILABLE` (`B15`).

## Fast task routing

| Surface | Entry files | First verification command |
|---|---|---|
| Core Rust crates (`crates/cipherrep-{types,reputation,verifier,lifecycle,sdk}`) | [crates/README.md](crates/README.md), [crates/layers.json](crates/layers.json) | `cargo test --workspace --locked` |
| SDK targets & bindings (`sdk/*`, `crates/cipherrep-{ffi,wasm}`) | [sdk/README.md](sdk/README.md), [contract.v0.json](sdk/contracts/contract.v0.json), [sdk-verification-map.md](docs/engineering/sdk-verification-map.md) | `python3 -I tools/check_contract_parity.py` |
| Reference CLI & Web Studio (`crates/cipherrep-refapp`, `apps/refapp-web`) | [cipherrep-refapp/README.md](crates/cipherrep-refapp/README.md), [apps/refapp-web/README.md](apps/refapp-web/README.md) | `python3 -I tools/check_refapp_scenarios.py` |
| Conformance fixtures & schemas (`tests/fixtures/`, `tests/sdk-parity/`, `spec/schemas/`) | [tests/README.md](tests/README.md), [spec/schemas/README.md](spec/schemas/README.md) | `python3 -I tools/selftest_evaluators.py` |
| Protocol specifications (`spec/*.md`) | [docs/REPO_MAP.md](docs/REPO_MAP.md#authoritative-vs-planning-stub-specification-map), [docs/spec-status-matrix.md](docs/spec-status-matrix.md) | `python3 tools/validate_docs.py` |
| Experimental workspaces (`experimental/cipherrep-{comms,dcbor}`) | [comms SECURITY_STATUS.md](experimental/cipherrep-comms/SECURITY_STATUS.md), [dcbor PROFILE.md](experimental/cipherrep-dcbor/PROFILE.md) | `python3 -I tools/check_experimental.py` |
| CI & governance tools (`.github/workflows/`, `tools/`) | [docs-validation.yml](.github/workflows/docs-validation.yml), [rust-ci.yml](.github/workflows/rust-ci.yml), [experimental-ci.yml](.github/workflows/experimental-ci.yml) | `python3 -I tools/check_workflows.py` |
| Owner gates & security (`PLAN.md`, `docs/owner-decisions.md`, `security/`) | [docs/decision-register.md](docs/decision-register.md), [docs/owner-decisions.md](docs/owner-decisions.md), [privacy-leakage-matrix.md](security/privacy-leakage-matrix.md) | `python3 tools/validate_docs.py && python3 -I tools/check_mermaid.py` |

## Verification tiers

Run the lowest tier that covers the touched surface; combine tiers before merging cross-cutting changes.

1. **Tier 1 — Fast docs, contracts & manifests (no Rust build):**
   - Docs & diagrams: `python3 tools/validate_docs.py`, `python3 -I tools/check_mermaid.py`, `python3 -I tools/check_refapp_scenarios.py`
   - Contracts & manifests: `python3 -I tools/validate_manifests.py`, `python3 -I tools/validate_sdk_contracts.py`, `python3 -I tools/check_contract_parity.py`, `python3 -I tools/check_ffi_header.py`, `python3 -I tools/check_workflows.py`, `python3 -I sdk/evm/test_interface.py`
   - Fixtures & schemas: `python3 tools/check_fixtures.py`, `node tools/check_fixtures.mjs`, `python3 -I tools/selftest_evaluators.py` (plus `python3 -I tools/validate_schemas.py` with `jsonschema` installed)
2. **Tier 2 — Rust workspace, boundaries & 3-way evaluators** (pinned [rust-toolchain.toml](rust-toolchain.toml) `1.100.1`):
   - Workspace: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`
   - Governance: `python3 -I tools/check_module_boundaries.py`, `python3 -I tools/check_isolated_modules.py`, `python3 -I tools/check_licenses.py`, `python3 -I tools/check_experimental.py`
   - Evaluators: `cargo build --release --locked -p cipherrep-conformance`, `python3 -I tools/compare_evaluators.py --rust-bin target/release/cipherrep-conformance`, `python3 -I tools/fuzz_differential.py --cases 300 --rust-bin target/release/cipherrep-conformance`
3. **Tier 3 — Native FFI, WASM, browser & external consumers:**
   - Native FFI: `cargo build -p cipherrep-ffi --locked`, `python3 -I tools/check_abi_symbols.py --lib target/debug/libcipherrep_ffi.so`, C11 harness (with ASan/UBSan), Python `unittest` (`sdk/python/cipherrep`), Go `go vet` & `GOEXPERIMENT=cgocheck2 go test -race` (`sdk/go/cipherrep`)
   - WASM & browser (`wasm-bindgen-cli 0.2.130`): `python3 -I tools/build_wasm.py`, `node --test sdk/wasm-ts/test/sdk.test.mjs sdk/wasm-ts/test/parity.test.mjs`, `node --test apps/refapp-web/tests/web-studio.test.mjs apps/refapp-web/tests/browser-wasm.test.mjs`
   - External consumers (MOD-05): `python3 -I tools/check_external_consumers.py`
4. **Tier 4 — Experimental workspaces (isolated):**
   - Run [experimental-ci.yml](.github/workflows/experimental-ci.yml) commands inside `experimental/cipherrep-comms/` or `experimental/cipherrep-dcbor/` only when those directories or shared inputs change.

## Hard boundaries and owner gates

- **Owner-only gates (never decide, close, or weaken):** [D1–D5](PLAN.md#decision-gates), license choice (`UNLICENSED`), [ADR-0010](docs/adr/0010-rust-workspace-crate-layout.md) general crate/layer approval (only [ADR-0011](docs/adr/0011-rust-wasm-binding.md) WASM binding is accepted), `B15` (`snapshot`/`presentation` lifecycle machines), and all `OD-*` entries in [docs/owner-decisions.md](docs/owner-decisions.md).
- **MOD-02 layer direction ([crates/layers.json](crates/layers.json)):** Acyclic `composition -> adapter -> domain -> contract` (`tooling` may depend on all). Domain and contract crates forbid `unsafe_code`, I/O, clocks, randomness, and network (`tools/check_module_boundaries.py`).
- **Independent evaluators:** Keep `tools/check_fixtures.py`, `tools/check_fixtures.mjs`, and `crates/cipherrep-conformance` independent and agreeing on all 177 fixtures across 8 profiles.
- **Standalone `examples/*` (MOD-05):** External consumers must import only public SDK interfaces (zero deep/internal imports) and pass `tools/check_external_consumers.py`.
- **Isolated `experimental/*` (E1–E7):** Each module keeps its own `[workspace]` and `Cargo.lock`, `UNLICENSED`, `publish = false`, `experimental-unqualified` status, CDL links, and zero references from root crates, SDKs, or apps (`tools/check_experimental.py`).
- **Active and retained branch claims:** Check [docs/engineering/ownership-manifest.md](docs/engineering/ownership-manifest.md) before editing. Retained branch `agy/core-protocol-r1` (`ba0cd62b`) claims P13 claim-scope, traceability, `experimental/cipherrep-attest`, and `experimental/cipherrep-translog` — reconcile with `main` before touching those paths.

## Persistent maps and skip list

- **Read first:** [docs/REPO_MAP.md](docs/REPO_MAP.md), [docs/engineering/sdk-verification-map.md](docs/engineering/sdk-verification-map.md), [docs/engineering/repo-inventory.json](docs/engineering/repo-inventory.json), [docs/engineering/ownership-manifest.md](docs/engineering/ownership-manifest.md).
- **Skip unless task-relevant (archival / bulky historical records):** `docs/history/`, `docs/engineering/evidence/`, `security/audit-wave2-report.md`, `security/audit-wave4-report.md`, `docs/research/crypto/`.
