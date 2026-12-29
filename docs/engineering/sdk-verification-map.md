# Working on the v0 SDK

Start with the [operation contract](../../sdk/contracts/contract.v0.json), the [target table](../../sdk/README.md) and the one row below that covers the change. For whole-repository navigation and the persistent component inventory, see [docs/REPO_MAP.md](../REPO_MAP.md) and [repo-inventory.json](repo-inventory.json). Use the [crate map](../../crates/README.md) for dependency direction. [ADR-0011](../adr/0011-rust-wasm-binding.md) accepts the thin Rust/WASM binding and local browser consumer. The wider [crate layout](../adr/0010-rust-workspace-crate-layout.md) remains provisional.

## Where a change belongs

| Work | Implementation and evidence | First check from the repository root |
|---|---|---|
| Version, critical fields, policy, expiry or replay | [Verifier](../../crates/cipherrep-verifier/src/lib.rs) and [SDK error mapping](../../crates/cipherrep-sdk/src/lib.rs) | `cargo test --locked -p cipherrep-verifier -p cipherrep-sdk` |
| Thresholds, native provenance or diversity | [Reputation](../../crates/cipherrep-reputation/src/lib.rs) | `cargo test --locked -p cipherrep-reputation` |
| Lifecycle or retention | [Lifecycle](../../crates/cipherrep-lifecycle/src/lib.rs) and [state registry](../../spec/schemas/registry/state-machines.v0.json) | `cargo test --locked -p cipherrep-lifecycle` |
| Typed call parity | [Shared vectors](../../tests/sdk-parity/README.md) and the [target mappings](../../sdk/contracts/README.md) | `python3 -I tools/check_contract_parity.py`, then run the binding tests for each affected target |
| Rust facade, C, Python or Go | [Rust](../../crates/cipherrep-sdk/README.md), [C ABI](../../sdk/c/README.md), [ctypes](../../sdk/python/cipherrep/README.md), [cgo](../../sdk/go/cipherrep/README.md) | `cargo build --locked -p cipherrep-ffi`, then follow the native jobs in [rust-ci](../../.github/workflows/rust-ci.yml) |
| JS/TS, WASM or Studio | [Build](../../sdk/wasm-ts/README.md), [Studio](../../apps/refapp-web/README.md), [CLI envelope rules](../../crates/cipherrep-refapp/src/envelope.rs) | `python3 -I tools/build_wasm.py`, then run the Node and Chromium jobs below |
| EVM | [Interface stub](../../sdk/evm/README.md), blocked on D3 | `python3 -I sdk/evm/test_interface.py` checks text only |
| Synthetic fixtures | [Evaluator rules](../../tests/README.md) and [Rust runner](../../crates/cipherrep-conformance/src/runner.rs) | `python3 -I tools/selftest_evaluators.py`, then compare all three implementations |
| Experimental CBOR and communications | [Codec profile](../../experimental/cipherrep-dcbor/PROFILE.md) and [communications limits](../../experimental/cipherrep-comms/SECURITY_STATUS.md) | Use [experimental-ci](../../.github/workflows/experimental-ci.yml) within each isolated workspace. Keep both outside applications and SDKs. |

## Verify a combined candidate

Use the [pinned toolchain](../../rust-toolchain.toml) and matching `wasm-bindgen-cli 0.2.130`. Run the [local consumer examples](../../examples/README.md) against built artifacts. Set `CHROME_BIN` to an installed Chrome or Chromium executable if `google-chrome` is unavailable.

```sh
cargo build --release --locked -p cipherrep-conformance
python3 -I tools/compare_evaluators.py --rust-bin target/release/cipherrep-conformance
python3 -I tools/build_wasm.py
node --test sdk/wasm-ts/test/sdk.test.mjs sdk/wasm-ts/test/parity.test.mjs
node --test apps/refapp-web/tests/web-studio.test.mjs apps/refapp-web/tests/browser-wasm.test.mjs
python3 -I tools/check_external_consumers.py
```

Keep reviewer evidence tied to the exact candidate tree. The [December engineering inventory](evidence/2026-12-27-inventory.json) is a historical starting point. To refresh, fetch once and share the following output with the workers. Check GitHub separately for open PRs including forks, reviews, check conclusions and unresolved issues.

```sh
git fetch origin
git rev-parse origin/main HEAD 'HEAD^{tree}'
git for-each-ref --no-merged origin/main --format='%(objectname) %(refname:short)' refs/remotes/origin
git diff --stat origin/main...HEAD
```

Before editing, check the [ownership manifest](ownership-manifest.md) and any unique branch changes. A branch with a claim can still be active even if it has no PR. Reuse results only for unchanged inputs. After every merge, compare the next candidate with current main. A missing or skipped applicable check leaves that candidate unverified.

## What the results establish

- A passing version, freshness or lifecycle gate yields `CONTINUE`. A valid transition sequence can end in revocation. The caller must not infer current eligibility or authorization. A replay lookup is read-only. Challenge lifetime and recovery remain open under [OD-C4](../owner-decisions.md#od-c4-challenge-store-lifetime-and-fail-closed-rule).
- The [owner decisions](../../PLAN.md#decision-gates) still govern completeness (D1), trust and custody (D2), cryptographic suite (D3), canonical bytes and preimages (D4), and privacy, freshness and revocation (D5). Credential validation and proof verification remain unavailable. Mock fields can disclose identifiers, time, counts and failure reasons. See the [leakage matrix](../../security/privacy-leakage-matrix.md).
- Shared vectors demonstrate consistency for tested inputs. The native bindings and WASM share Rust code. Independent verification, external review, license selection, deployment and publication require separate evidence or approval.
