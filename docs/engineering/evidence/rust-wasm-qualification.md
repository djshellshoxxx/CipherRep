# Rust/WASM target: focused implementation evidence

Scope: provisional, noncryptographic contract v0 SDK and local Reference Studio.
This is functional target evidence, not a production privacy or release approval.
The owner approved the new composition binding and exact dependency/build-tool
choice in [ADR-0011](../../adr/0011-rust-wasm-binding.md).

## Source and architecture

The initial shared baseline is main
`02f2b33d1be875db90c980c937c2b5b5ed492c0e`. The
[pinned inventory](rust-wasm-inventory.json) records all initial branch/PR heads,
checks and review threads. All existing donor branch tips were already ancestors
of main; no unmerged donor code or foreign module was imported.

Web Studio calls its existing bridge, which calls `sdk/wasm-ts/src/index.mjs`.
That file explicitly loads locally generated WASM and delegates contract calls
to Rust-owned `WasmClient`/`WasmPolicy`, then `cipherrep-sdk`. Domain code in the
facade and its dependencies is unchanged. JavaScript contains transport,
immutable metadata and lifetime checks, plus the existing public strict JSON
utility. It has no reputation/lifecycle/verifier implementation fallback.
Raw policy and fixture JSON reaches the facade's strict parser unchanged.

The separately built experimental communications workspace is absent from this
dependency closure. CR-COM retention remains the existing noncryptographic
evidence-preservation model. All first-party code remains UNLICENSED/private.

## Focused local proof

The integrated source passed these checks with Rust 1.100.1,
wasm-bindgen-cli 0.2.130, Node.js 24.24.0 and Google Chrome for Testing
151.0.7922.34 on Linux. The local `CHROME_BIN` was
`/tmp/daw19-browser/chrome-headless-shell-linux64/chrome-headless-shell`;
the installed `/usr/bin/chromium` launcher did not supply a usable binary.
The CI workflow separately selects Node.js 22 and its runner's `google-chrome`;
its target evidence must come from the exact-head CI results, not this local run.
Explicit local toolchain selection used the installed
`stable` alias after verifying it resolves to that exact Rust version.

| Proof | Command / result |
|---|---|
| Native format, lint and tests | `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets --locked --jobs 2 -- -D warnings`; `cargo test --workspace --locked --jobs 2`: passed |
| WASM target | `cargo clippy -p cipherrep-wasm --target wasm32-unknown-unknown --locked --jobs 2 -- -D warnings`; `python3 tools/build_wasm.py`: passed |
| Native independent evaluator | `tools/compare_evaluators.py --rust-bin <built release runner>`: all 144 fixtures agree across Rust, Python, Node and expected blocks |
| Rust/WASM in Node | `node --test sdk/wasm-ts/test/sdk.test.mjs`: 15 tests, all 144 fixtures, strict JSON, limits, handle ownership/release and proof failure checks passed |
| Reference Studio | `node --test apps/refapp-web/tests/web-studio.test.mjs`: 11 tests, all 25 scenarios passed |
| Real browser | `CHROME_BIN=<local Chrome> node --test apps/refapp-web/tests/browser-wasm.test.mjs`: 3 tests passed, including actual WebAssembly instantiation and all 144 fixtures |
| Browser failure paths | Missing and corrupt WASM leave backend unavailable and `init` throws `CAPABILITY_UNAVAILABLE`; panels do not expose a working fallback |
| MOD-05 | `tools/check_external_consumers.py`: four fresh consumers passed (Rust, Python, Go, Node/WASM); 13 harness mutation tests passed |
| Independent source build | Copied only six declared Rust crates, the root build conventions, contracts and fixtures into a fresh directory outside the application. Offline WASM build and native SDK contract tests passed with a fresh target directory; all external versions/checksums are a subset of the reviewed lock |
| Dependency/security gates | Module-boundary and license checks passed; 26 boundary and 21 license checker tests passed. All 22 external locked packages have allowed declared licenses; all nine first-party crates retain UNLICENSED owner-decision labels |
| Contracts and CI controls | Manifest/contract/schema validation and mutation tests, workflow lint and 32 tests, scenario checks, docs and Mermaid checks passed |

The independent source build omitted apps, FFI, reference CLI, conformance crate
and experimental communications. This gives bounded extraction/build evidence
for the binding and facade without an application root. The clean JavaScript
consumer stages only the public wrapper/transport and generated ESM/WASM files.

Browser regressions also cover invalid P10 threshold/minimum-count inputs,
replacing an earlier successful result with the B15 blocked state, and retaining
accessible names for all six tabpanels. The SDK preserves omitted
`criticalFields` defaults while rejecting explicit null.

## Artifact and supply chain

Generated artifacts are untracked and rebuilt from locked source. Local SHA-256:

- `cipherrep_wasm_bg.wasm`: `545550e45dc29edcdfa734dced734670b860a45499bd205f4293870605c80d0d`
- `cipherrep_wasm.js`: `273cbb0ca80e8f02771f3fcd85ab24e09abadc452e998aca3ad1091f7cd79962`

The [build SBOM](wasm-build-sbom.json) records the WASM binding's normal/build
closure, licenses, features, sources and locked checksums. The
[notices](../../../THIRD-PARTY-NOTICES.md) separately record the CLI provenance
and its upstream build-lock warnings. This is not an advisory-free certification.

## CI and review boundary

The Rust workflow now covers SDK, app, example and toolchain changes on push and
PR events. Its `wasm-browser` job builds real WASM, runs Node SDK/Studio checks,
the clean-consumer harness and headless Chrome. `rust`, `cross-eval`, `validate`
and `schemas` retain their applicable gates. A missing, cancelled or skipped job
does not supply successful evidence. The final exact-head CI/review record is
in [PR #26](https://github.com/djshellshoxxx/CipherRep/pull/26); this local record
does not claim a future CI outcome. Branch-protection inspection returned 403
for the connected integration, so its settings were not inferred or changed.

Independent source review covered adapter ownership/errors, raw parsing,
capability labels, server/CSP boundaries, browser consumer and CI. A compatibility
finding about omitted `criticalFields` was fixed with a focused regression.
Final integration-head review and merge checks are recorded in the PR.

## Remaining gates

D1-D5 remain open. Real presentation verification and credential validation still
fail with `CAPABILITY_UNAVAILABLE` and D3/D4 blockers. MOCK/GAP labels remain;
mock success and CONTINUE never authorize a real claim. Secret zeroization,
production privacy/freshness/revocation guarantees, normative wire vectors,
broader OS/browser qualification, external cryptographic audit, license selection,
publication and deployment are not qualified by this target evidence. The global
architecture proposal remains PROPOSED except for ADR-0011's narrow approval.
