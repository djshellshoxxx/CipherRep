# Engineering ownership manifest

Who is editing what right now, so parallel engineering sessions do not collide. This is a coordination record, not a protocol or architecture document, and it decides nothing about owner gates D1 to D5.

**Rules**

- Treat every surface listed as **claimed** as occupied. Take it over only after a written handoff in the pull request that holds the claim.
- Lane branches named `lane/*` are local to the claiming session. They reach GitHub only through the integration branch.
- Final merges are serialized. Each merge is revalidated against the then-current `main`.
- A row is removed or marked **released** when its pull request merges or closes.

## Active claim: engineering round 1

- **Integration branch:** `nodata/inspiring-fermi-kt1x6t`
- **Base:** `main` at `b1cc63b8a0892f511010bd99cdc1186bd406a958`

| Lane | Scope | Exclusively owned files | Depends on | State |
|---|---|---|---|---|
| core | Facade limits, policy member check, replay store failure, shared gate decoding, native provenance on the rating path | `crates/cipherrep-types`, `-reputation`, `-verifier`; `crates/cipherrep-sdk` except `src/conformance.rs` | none | claimed |
| evals | Unknown input members in all evaluators, registry parity tests, fixtures | `crates/cipherrep-conformance`, `crates/cipherrep-lifecycle`, `crates/cipherrep-sdk/src/conformance.rs`, `tools/check_fixtures.*`, `tools/fuzz_differential.py`, `tests/fixtures`, `spec/schemas` | none | claimed |
| ffi | C ABI: argument errors, checks passed, lifecycle replay, metadata, compatibility rule | `crates/cipherrep-ffi`, `sdk/c` | none | claimed |
| python | Python SDK parity with the C ABI | `sdk/python` | ffi | claimed |
| go | Go SDK parity with the C ABI | `sdk/go` | ffi | claimed |
| wasm | WASM composition crate and TypeScript SDK parity | `crates/cipherrep-wasm`, `sdk/wasm-ts` except `package.json` | none | claimed |
| studio | Web Studio correctness, accessibility and privacy evidence | `apps/refapp-web`, `docs/reference-app` | wasm | claimed |
| comms | Review findings in the isolated comms experiment | `experimental/cipherrep-comms` | none | claimed |
| dcbor | Isolated deterministic CBOR experiment from DR-0006 section 8 | `experimental/cipherrep-dcbor` | none | claimed |
| tools | CI speed, CI invariants, boundary checker gaps, experimental isolation | `.github/workflows`, `tools/check_workflows.py`, `tools/check_module_boundaries.py`, `tools/check_isolated_modules.py`, `tools/check_licenses.py`, `tools/check_experimental.py`, `tools/check_ffi_header.py` | none | claimed |
| refapp | Reference CLI storage safety, EVM interface stub | `crates/cipherrep-refapp`, `sdk/evm` | none | claimed |
| packaging | Local native install layout, npm package contents, Rust source bundle | `tools/install_native.py`, `tools/package_rust_sdk.py`, `tools/check_external_consumers.py`, `sdk/c/packaging`, `sdk/wasm-ts/package.json`, `examples` | none | claimed |

Planned for round 2, claimed by the same session: `sdk/contracts`, `sdk/API_SPEC.md`, `sdk/README.md`, Go and Python packaging, module manifests for the distributable packages.
