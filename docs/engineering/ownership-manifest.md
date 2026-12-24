# Engineering ownership manifest

Who is editing what right now, so parallel engineering sessions do not collide. This is a coordination record, not a protocol or architecture document, and it decides nothing about owner gates D1 to D5.

**Rules**

- Treat every surface listed as **claimed** as occupied. Take it over only after a written handoff in the pull request that holds the claim.
- Lane branches named `lane/*` are local to the claiming session. They reach GitHub only through the integration branch.
- Final merges are serialized. Each merge is revalidated against the then-current `main`.
- A row is removed or marked **released** when its pull request merges or closes.

## Engineering rounds 1 to 4 (pull request 29)

One session holds every row below until pull request 29 merges or closes. **Integrated** means the lane is merged into the integration branch. The merge releases every row, so a copy of this file on `main` lists no active claim.

- **Integration branch:** `nodata/inspiring-fermi-kt1x6t`
- **Base:** `main` at `b1cc63b8a0892f511010bd99cdc1186bd406a958`

### Round 1

| Lane | Scope | Exclusively owned files | Depends on | State |
|---|---|---|---|---|
| core | Facade limits, policy member check, replay store failure, shared gate decoding, native provenance on the rating path | `crates/cipherrep-types`, `-reputation`, `-verifier`; `crates/cipherrep-sdk` except `src/conformance.rs` | none | integrated |
| evals | Unknown input members in all evaluators, registry parity tests, fixtures | `crates/cipherrep-conformance`, `crates/cipherrep-lifecycle`, `crates/cipherrep-sdk/src/conformance.rs`, `tools/check_fixtures.*`, `tools/fuzz_differential.py`, `tests/fixtures`, `spec/schemas` | none | integrated |
| ffi | C ABI: argument errors, checks passed, lifecycle replay, metadata, compatibility rule | `crates/cipherrep-ffi`, `sdk/c` | none | integrated |
| python | Python SDK parity with the C ABI | `sdk/python` | ffi | integrated |
| go | Go SDK parity with the C ABI | `sdk/go` | ffi | integrated |
| wasm | WASM composition crate and TypeScript SDK parity | `crates/cipherrep-wasm`, `sdk/wasm-ts` except `package.json` | none | integrated |
| studio | Web Studio correctness, accessibility and privacy evidence | `apps/refapp-web`, `docs/reference-app` | wasm | integrated |
| comms | Review findings in the isolated comms experiment | `experimental/cipherrep-comms` | none | integrated |
| dcbor | Isolated deterministic CBOR experiment from DR-0006 section 8 | `experimental/cipherrep-dcbor` | none | integrated |
| tools | CI speed, CI invariants, boundary checker gaps, experimental isolation | `.github/workflows`, `tools/check_workflows.py`, `tools/check_module_boundaries.py`, `tools/check_isolated_modules.py`, `tools/check_licenses.py`, `tools/check_experimental.py`, `tools/check_ffi_header.py` | none | integrated |
| refapp | Reference CLI storage safety, EVM interface stub | `crates/cipherrep-refapp`, `sdk/evm` | none | integrated |
| packaging | Local native install layout, npm package contents, Rust source bundle | `tools/install_native.py`, `tools/package_rust_sdk.py`, `tools/check_external_consumers.py`, `sdk/c/packaging`, `sdk/wasm-ts/package.json`, `examples` | none | integrated |

### Round 2

| Lane | Scope | Exclusively owned files | Depends on | State |
|---|---|---|---|---|
| contract | Contract 0.2.0, target documents, contract and binding parity tool | `sdk/contracts`, `sdk/API_SPEC.md`, `sdk/README.md`, `tools/check_contract_parity.py`, `tools/validate_sdk_contracts.py` | round 1 SDK lanes | integrated |
| rustjson | One strict JSON parser for the SDK and the reference CLI | `crates/cipherrep-sdk/src/json.rs`, `crates/cipherrep-refapp` | core, refapp | integrated |
| parity | Shared typed-call vectors for Rust, Python, Go and TypeScript | `tests/sdk-parity`, the parity test in each SDK, `crates/cipherrep-wasm` | round 1 SDK lanes | integrated |
| pkg2 | Go and Python packaging, exported symbol check, SDK package manifests | `sdk/python`, `sdk/go`, `tools/check_external_consumers.py`, `tools/check_abi_symbols.py`, `tools/validate_manifests.py` | packaging | integrated |

### Round 3

Fixes for confirmed findings from the independent reviews of rounds 1 and 2.

| Lane | Scope | Exclusively owned files | Depends on | State |
|---|---|---|---|---|
| native | C ABI, Python and Go findings | `crates/cipherrep-ffi`, `crates/cipherrep-sdk/tests`, `sdk/c`, `sdk/python`, `sdk/go` | round 2 | integrated |
| web | Web Studio findings | `apps/refapp-web` | round 2 | integrated |
| tools | Tool, CI lint and CLI storage findings | `tools`, `crates/cipherrep-refapp/src/storage.rs`, `.github/workflows` | round 2 | integrated |
| comms | Offline queue and vault findings | `experimental/cipherrep-comms` | round 1 | integrated |

### Round 4

Fixes for confirmed findings from the review of round 2.

| Lane | Scope | Exclusively owned files | Depends on | State |
|---|---|---|---|---|
| sdk | TypeScript version claim check, distinct shared vectors, contract error list | `sdk/wasm-ts`, `sdk/contracts`, `tests/sdk-parity` | round 3 | integrated |
| tools | Wheel library selection, shared-only install, parity tool coverage | `tools`, `sdk/python/build_backend` | round 3 | integrated |
| studio | Studio report export in the CLI bundle shape | `apps/refapp-web`, `crates/cipherrep-refapp` | round 3 | integrated |

## Engineering round 5

Usability findings of an outside-user test of the SDKs, the CLI and the Studio. It lands with pull request 29, so the same release rule applies.

| Lane | Scope | Exclusively owned files | Depends on | State |
|---|---|---|---|---|
| sdk | First program guide, policy error text, TypeScript load errors and types | `sdk`, `crates/cipherrep-sdk`, `examples/README.md` | round 4 | integrated |
| cli | Checked output and arguments, example inputs, help text | `crates/cipherrep-refapp`, `crates/cipherrep-conformance` | round 4 | integrated |
| studio | Results in view, pending gates as in the CLI, named rating errors | `apps/refapp-web` | round 4 | integrated |
| security | Privacy leakage matrix, status of old findings | `security` | round 4 | integrated |

## Core protocol round 1 (stacked on pull request 29)

A second session works on the core protocol, stacked on the pull request 29 head so the two changes do not conflict. It edits no file that pull request 29 changed, except for the additive registration points listed below. The SDK bindings, WASM, the Web Studio and the reference apps are out of scope.

- **Integration branch:** `agy/core-protocol-r1`
- **Base:** `nodata/inspiring-fermi-kt1x6t` at `7910f36ac0b8fb5937dd25cea98694963cab0afc` (on top of `main` at `b1cc63b8a0892f511010bd99cdc1186bd406a958`)
- **Baseline at the base:** `cargo test --workspace --locked` 225 passed, 0 failed. The Python, Node and Rust evaluators each check 177 fixtures with 0 findings.
- **Merge order:** pull request 29 first. Then this branch, rebased onto `main` and revalidated.

| Lane | Scope | Exclusively owned files | Depends on | State |
|---|---|---|---|---|
| trace | Machine-readable requirements, trust assumptions and traceability registries, with a checker | `spec/schemas/registry/{requirements,trust-assumptions,traceability}.v0.json`, the matching `spec/schemas/meta/*.schema.json`, `tools/check_traceability.py`, `tools/test_check_traceability.py`, `docs/engineering/traceability.md` | none | claimed |
| scope | PROVISIONAL claim-scope integrity profile (ADR-0008 item 3) | `crates/cipherrep-reputation/src/scope.rs`, `spec/claim-scope-integrity.md`, `spec/schemas/profiles/P13-claim-scope.input.schema.json`, `tests/fixtures/claim-scope`. Additive profile registration in `crates/cipherrep-conformance`, `tools/check_fixtures.*`, `tools/compare_evaluators.py`, `tools/fuzz_differential.py`, `tools/selftest_evaluators.py`, `spec/schemas/registry/outcomes.v0.json` | none | claimed |
| attest | Isolated experiment: signed attestations, identity binding, replay and substitution, rotation, revocation lists, selective disclosure | `experimental/cipherrep-attest` | none | claimed |
| translog | Isolated DR-0002 experiment: append-only Merkle log, signed tree heads, omission detection | `experimental/cipherrep-translog` | none | claimed |
| integrator | CI wiring, notices, plan and decision records | `.github/workflows`, `THIRD-PARTY-NOTICES.md`, `PLAN.md`, `crates/README.md`, `docs/owner-decisions.md`, this file | all lanes | claimed |
