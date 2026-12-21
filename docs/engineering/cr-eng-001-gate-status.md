# CR-ENG-001 gate status

This record tracks evidence for [CR-ENG-001](CR-ENG-001-modular-portability.md) §7. Module qualification requires passing evidence for every applicable gate at the revision under review.

## Basis

The pre-WASM baseline at `02f2b33d1be875db90c980c937c2b5b5ed492c0e` contains the root Cargo workspace and lockfile, eight implemented crates with module manifests, the native SDK and its bindings, the Reference Studio, and the MOD-05 consumer harness. The [Rust-backed WASM binding](../adr/0011-rust-wasm-binding.md) adds a ninth workspace crate and CI coverage for the generated SDK and browser. The binding remains provisional pending module qualification.

## Gate evidence

**Partial** means the repository has some supporting artifacts or checks. **Unmet** means the evidence listed for the gate has yet to be supplied. These are repository-level statuses. Each module still needs its own scoped evidence.

| Gate | Status | Evidence and remaining work |
|---|---|---|
| MOD-01 Contract-first design | Partial | The [v0 API contract](../../sdk/contracts/contract.v0.json), target mappings and crate manifests have automated structural checks. Contract and module approvals remain open. |
| MOD-02 Dependency direction | Partial | The [boundary checker](../../tools/check_module_boundaries.py) checks the locked workspace graph for cycles, forbidden layer edges and unlisted dependencies. Import restrictions and manifest parity still need per-module evidence. |
| MOD-03 Independent build | Partial | The [external consumer harness](../../tools/check_external_consumers.py) builds or stages the SDKs outside the application. Independent source builds with only declared dependencies still need evidence for every applicable module. |
| MOD-04 Independent tests | Partial | Crate tests, contract tests and evaluator fixtures cover mock behavior. Per-module test runs outside the workspace remain to be recorded where required. |
| MOD-05 External consumption | Partial | Standalone Rust, Python, Go and JavaScript examples have an isolated [consumer harness](../../tools/check_external_consumers.py). It installs the built WASM SDK package in a fresh JavaScript consumer. Evidence for each released distribution remains outstanding. |
| MOD-06 Adapter substitution | Unmet | The Rust facade and bindings define a dependency seam. An independent adapter substitution test remains outstanding. |
| MOD-07 Runtime portability | Partial | [Rust CI](../../.github/workflows/rust-ci.yml) covers Linux native builds and generated `wasm32-unknown-unknown` execution in Node.js and headless Chrome. Broader OS and browser qualification requires a target matrix with evidence. |
| MOD-08 Privacy and security | Partial | Mock outputs, explicit verifier inputs and fail-closed blocked calls have focused tests. Privacy, custody and deployment claims remain gated by the [open decisions](../../PLAN.md#decision-gates). |
| MOD-09 Compatibility | Partial | The shared mock fixtures and [cross-evaluator comparison](../../tools/compare_evaluators.py) test status and reason agreement. Canonical-byte vectors wait for D4. API stability and migrations require qualification evidence. |
| MOD-10 Supply chain | Partial | The root [Cargo.lock](../../Cargo.lock), [third-party notices](../../THIRD-PARTY-NOTICES.md) and [license checker](../../tools/check_licenses.py) track the Rust dependency set. First-party code is `UNLICENSED`. Release SBOMs and the owner license decision remain outstanding. |
| MOD-11 Robustness | Partial | Mock fixtures, Rust negative tests and validator mutation tests exercise malformed inputs and fail-closed outcomes. Target-specific stress and resource-limit coverage remains to be recorded. |
| MOD-12 Integration | Partial | The Rust reference CLI and Reference Studio compose the SDK. The [scenario checker](../../tools/check_refapp_scenarios.py) checks the demo inputs. Optional-module removal still needs a qualified composition test. |
| MOD-13 State integrity | Partial | Lifecycle and replay tests cover in-memory transitions and rejection. Durability, rollback and recovery need a written scope and evidence when persistent state is introduced. |
| MOD-14 Release evidence | Unmet | Qualification of a release requires independent review of its exact revision, target limitations and a completed release evidence record. |

The owner retains the license and ADR-0010 decisions and any module-specific N/A decisions. The approval in [ADR-0011](../adr/0011-rust-wasm-binding.md) covers the binding only. A skipped or absent workflow result supplies no gate evidence.
