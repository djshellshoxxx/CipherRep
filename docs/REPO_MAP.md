# CipherRep repository map

Compact component index for targeted context retrieval. Complements the task-oriented [SDK verification map](engineering/sdk-verification-map.md) and the machine-readable [repository inventory](engineering/repo-inventory.json). All code is draft, noncryptographic (`MOCK`), `UNLICENSED`, and `publish = false`.

## Top-level directory layout

| Path | Class | Purpose |
|---|---|---|
| `crates/` | Active | 9-crate Rust workspace (`Cargo.toml`, edition 2024, pinned `rustc 1.100.1`) |
| `sdk/` | Active | Language-neutral v0 contract (`0.2.0`), target mappings, C/Python/Go/WASM-TS bindings, EVM stub |
| `apps/refapp-web/` | Active | Local-only loopback Reference Studio (7 panels over Rust/WASM, zero external assets) |
| `examples/` | Active | 4 standalone external consumers verified outside-tree (MOD-05) |
| `experimental/` | Active (isolated) | 2 `experimental-unqualified` workspaces (`cipherrep-comms`, `cipherrep-dcbor`); isolated via E1–E7 |
| `spec/` | Active + stubs | Protocol drafts, schemas (`spec/schemas/`), extensions (`spec/extensions/`) — see authoritative map below |
| `tests/` | Active | 177 conformance fixtures (8 profiles), 141 SDK parity vectors, boundary/manifest/parser negative tests |
| `tools/` | Active | Stdlib-only governance, schema, boundary, packaging, and differential evaluation scripts + tests |
| `docs/`, `security/` | Active + archival | ADRs, governance (`CR-*`), owner decisions, visual diagrams, security reviews |
| `branding/`, `.github/workflows/` | Active | CDL visual mark/theme (`CDL-BRANDING.md`); 3 GitHub Actions workflows |
| `docs/history/`, `docs/engineering/evidence/`, `docs/research/crypto/`, `security/audit-wave{2,4}-report.md` | Archival (skip) | Historical checkpoint logs, branch snapshots, crypto research drafts, and Wave 2/4 audit logs |
| `adapters/`, `circuits/` | Planned stubs | README-only placeholders for future adapters and ZK proof circuits (blocked on D3/D4) |

## Rust workspace crates (`crates/layers.json`, provisional ADR-0010)

| Crate | Layer | External deps (runtime / dev) | Role |
|---|---|---|---|
| [`cipherrep-types`](../crates/cipherrep-types/cipherrep.module.json) | `contract` | none / none | Canonical `Status`, `Reason`, `Outcome` vocabulary |
| [`cipherrep-reputation`](../crates/cipherrep-reputation/cipherrep.module.json) | `domain` | none / `num-bigint` | Exact `i128` R0 threshold arithmetic and P11 diversity metrics |
| [`cipherrep-verifier`](../crates/cipherrep-verifier/cipherrep.module.json) | `domain` | none / none | Pure P06 version gate, P02 policy/freshness/replay, P10 pipeline |
| [`cipherrep-lifecycle`](../crates/cipherrep-lifecycle/cipherrep.module.json) | `domain` | none / none | Authorization/contribution state tables + CR-COM-001 retention model |
| [`cipherrep-sdk`](../crates/cipherrep-sdk/cipherrep.module.json) | `adapter` | `serde`, `serde_json` / none | Public v0 Rust facade, strict I-JSON parser, resource limits |
| [`cipherrep-ffi`](../crates/cipherrep-ffi/cipherrep.module.json) | `composition` | none / none | C11 ABI (`cdylib`/`staticlib`) over `cipherrep-sdk` |
| [`cipherrep-refapp`](../crates/cipherrep-refapp/cipherrep.module.json) | `composition` | `serde`, `serde_json` / none | Stage R-B reference CLI (`verify-bundle`, `doctor`, atomic `--out`) |
| [`cipherrep-wasm`](../crates/cipherrep-wasm/cipherrep.module.json) | `composition` | `serde_json`, `wasm-bindgen` / none | Rust/WASM adapter accepted under [ADR-0011](adr/0011-rust-wasm-binding.md) |
| [`cipherrep-conformance`](../crates/cipherrep-conformance/cipherrep.module.json) | `tooling` | `serde`, `serde_json` / none | Independent Rust evaluator for `tests/fixtures/` |

## SDK targets (`sdk/contracts/contract.v0.json`, v0.2.0: 15 ops, 22 error codes)

| Target | Path | Backing & status |
|---|---|---|
| Rust | [`crates/cipherrep-sdk/`](../crates/cipherrep-sdk/README.md) | Native facade; 13 unblocked ops, 2 D3/D4-blocked (`verify_presentation`, `validate_credential`) |
| C ABI | [`sdk/c/`](../sdk/c/README.md) | `cipherrep.h` over `crates/cipherrep-ffi` (`libcipherrep_ffi`); codes/labels only ([OD-S5](owner-decisions.md)) |
| Python | [`sdk/python/`](../sdk/python/cipherrep/README.md) | Stdlib `ctypes` over C ABI; local wheel build via `sdk/python/build_backend/` |
| Go | [`sdk/go/cipherrep/`](../sdk/go/cipherrep/README.md) | `cgo` over C ABI with bundled header copy; supports `pkg-config` tag |
| TypeScript / WASM | [`sdk/wasm-ts/`](../sdk/wasm-ts/README.md) | ESM wrapper over `crates/cipherrep-wasm` ([ADR-0011](adr/0011-rust-wasm-binding.md)); Node.js & browser |
| EVM | [`sdk/evm/`](../sdk/evm/README.md) | `ICipherRepVerifier.sol` interface stub only (text-checked by `sdk/evm/test_interface.py`; blocked on D3) |

## Reference applications, external consumers & experimental workspaces

| Category | Module | Path | Notes |
|---|---|---|---|
| Reference app (CLI) | `cipherrep-refapp` | [`crates/cipherrep-refapp/`](../crates/cipherrep-refapp/README.md) | 9 commands (`onboarding`, `run-scenario`, `run-fixture`, `check`, `pipeline`, `messaging-demo`, `pseudonym-preview`, `verify-bundle`, `doctor`) |
| Reference app (Web) | Reference Studio | [`apps/refapp-web/`](../apps/refapp-web/README.md) | Loopback server (`127.0.0.1:4173`), strict CSP, 7 panels, local `Blob` export, Rust/WASM |
| External consumers (MOD-05) | Rust / Python / Go / JS | [`examples/`](../examples/README.md) | `rust-consumer`, `python-consumer`, `go-consumer`, `js-consumer` (`consumer.mjs` + `installed.mjs`); verified by `tools/check_external_consumers.py` |
| Experimental (isolated) | `cipherrep-comms` | [`experimental/cipherrep-comms/`](../experimental/cipherrep-comms/README.md) | `experimental-unqualified` (`adapter`): protocol v1 AEAD, X25519 ratchet, vault, offline queue, opt-in OTP |
| Experimental (isolated) | `cipherrep-dcbor` | [`experimental/cipherrep-dcbor/`](../experimental/cipherrep-dcbor/README.md) | `experimental-unqualified` (`tooling`): Rust/Python/JS/Go strict dCBOR comparison + `oracle-ciborium`; chooses no D4 wire format |

## Conformance profiles (177 fixtures) & 3 independent evaluators

| Profile | Fixture dir | Count | Notes |
|---|---|---:|---|
| `R0-arithmetic` | `tests/fixtures/arithmetic/` | 22 | Exact integer `S >= T * N`, `N >= M >= 1` |
| `P06-version-gate` | `tests/fixtures/version-gate/` | 24 | Exact major match before unknown critical fields (`CONTINUE` / `UNSUPPORTED`) |
| `P02-policy-binding` | `tests/fixtures/policy/` | 25 | Suite allow-list -> domain -> policy -> audience opaque exact match |
| `P02-freshness` | `tests/fixtures/freshness/` | 24 | `[issued_at, expires_at)`, `now - snapshot_time <= max_snapshot_age`, replay |
| `P05-lifecycle` | `tests/fixtures/lifecycle/` | 23 | `authorization` & `contribution` machines (`snapshot`/`presentation` blocked on `B15`) |
| `P10-pipeline` | `tests/fixtures/pipeline/` | 20 | Composed noncryptographic stage precedence (`CONTINUE`, never `VALID`) |
| `CR-COM-retention` | `tests/fixtures/retention/` | 17 | Conversational expiry vs durable `ReputationEvidence` preservation |
| `P11-diversity-confidence` | `tests/fixtures/diversity/` | 22 | Provisional exact-integer breadth/repeat/cap metrics + native provenance |

- **3 independent evaluators:** [`tools/check_fixtures.py`](../tools/check_fixtures.py) (Python), [`tools/check_fixtures.mjs`](../tools/check_fixtures.mjs) (Node.js), and [`crates/cipherrep-conformance`](../crates/cipherrep-conformance/src/runner.rs) (Rust), compared via `tools/compare_evaluators.py` and fuzzed across all 8 profiles via `tools/fuzz_differential.py`.
- **Shared SDK parity:** [`tests/sdk-parity/vectors.json`](../tests/sdk-parity/README.md) (141 typed-call cases across Rust, Python, Go, WASM-TS) plus `tests/negative-parser/` (6 strict I-JSON rejection cases).

## CI workflows & governance scripts

| Workflow | Trigger | Jobs |
|---|---|---|
| [`docs-validation.yml`](../.github/workflows/docs-validation.yml) | Always (all PRs, `main`, `dev/**`) | `validate` (docs, fixtures, contracts, manifests, Mermaid, scenarios, workflows), `schemas` (`validate_schemas.py` + `--selftest`) |
| [`rust-ci.yml`](../.github/workflows/rust-ci.yml) | Path-filtered (code/SDK/apps/tests/tools) | `rust` (fmt/clippy/test/doc/boundaries/isolation/licenses/experimental), `cross-eval`, `wasm-browser`, `native-sdks` |
| [`experimental-ci.yml`](../.github/workflows/experimental-ci.yml) | Path-filtered (`experimental/**`, shared inputs) | `experimental-comms` (fmt/clippy/tests), `experimental-dcbor` (Rust/Python/JS/Go codecs, fuzz, `oracle-ciborium`) |

| Script group (`tools/`) | Key scripts |
|---|---|
| Docs, schemas & scenarios | `validate_docs.py`, `validate_schemas.py`, `check_mermaid.py`, `check_refapp_scenarios.py`, `check_workflows.py` |
| Contracts, FFI & manifests | `validate_manifests.py`, `validate_sdk_contracts.py`, `check_contract_parity.py`, `check_ffi_header.py`, `check_abi_symbols.py` |
| Boundaries, isolation & licenses | `check_module_boundaries.py`, `check_isolated_modules.py`, `check_experimental.py`, `check_licenses.py` |
| Conformance & differential fuzzing | `check_fixtures.py`, `check_fixtures.mjs`, `selftest_evaluators.py`, `compare_evaluators.py`, `fuzz_differential.py` |
| Local build & MOD-05 packaging | `build_wasm.py`, `install_native.py`, `package_rust_sdk.py`, `check_external_consumers.py` |

## Authoritative vs planning-stub specification map

Open the **active draft** first; avoid treating early planning stubs as authoritative (full audit in [spec-status-matrix.md](spec-status-matrix.md)):

| Topic | Open this active draft / registry | Avoid / early stub or superseded doc |
|---|---|---|
| Reputation arithmetic (`R0`) | [`spec/reputation-arithmetic-v0.md`](../spec/reputation-arithmetic-v0.md) | `spec/reputation-mathematics.md` (duplicate planning stub) |
| Verifier statuses & reason codes | [`spec/verifier-outcomes.md`](../spec/verifier-outcomes.md), [`outcomes.v0.json`](../spec/schemas/registry/outcomes.v0.json) | `spec/error-codes.md` (defers to `verifier-outcomes.md`) |
| Lifecycle state transitions | [`spec/lifecycle-contracts.md`](../spec/lifecycle-contracts.md), [`state-machines.v0.json`](../spec/schemas/registry/state-machines.v0.json), [`spec/protocol-state-machines.md`](../spec/protocol-state-machines.md) | `docs/diagrams/credential-lifecycle.md` (legacy withdrawn edges) |
| Logical message records | [`spec/message-contracts.md`](../spec/message-contracts.md), [`spec/schemas/records/`](../spec/schemas/README.md) | `spec/protocol.md` §5 conflict tracked in `OD-C1` |
| Identifiers, policy & freshness | [`spec/identifiers-and-policy.md`](../spec/identifiers-and-policy.md), [`spec/versioning-and-compatibility.md`](../spec/versioning-and-compatibility.md) | `spec/wire-format.md` (deferred to D4) |
| Schemas, registries & fixtures | [`spec/schemas/README.md`](../spec/schemas/README.md), [`spec/conformance-fixtures.md`](../spec/conformance-fixtures.md) | `spec/conformance.md` (high-level plan) |
| Accepted product policies (crypto open) | [`spec/native-issuance-policy.md`](../spec/native-issuance-policy.md), [`spec/relationship-diversity-confidence.md`](../spec/relationship-diversity-confidence.md), [`spec/terminology.md`](../spec/terminology.md) | Deferred D1–D5 stubs: `aggregation-integrity.md`, `cryptographic-design.md`, `cryptographic-suites.md`, `identity-and-sybil-resistance.md`, `trust-model.md` |
