# ADR-0011: Rust-backed noncryptographic WASM/browser binding

Status: ACCEPTED for the narrow binding/consumer scope below.

## Decision requested

Approve the following narrow implementation of the already specified
[WASM target](../../sdk/contracts/targets/wasm-typescript.md):

- Add `cipherrep-wasm` as a composition crate depending on the public
  `cipherrep-sdk` facade. It owns binding handles and transport conversion only;
  reputation, lifecycle, strict policy/fixture parsing and conformance semantics
  remain in their current Rust owners.
- Add exactly pinned `wasm-bindgen = "=0.2.130"` and the matching build-only
  `wasm-bindgen-cli 0.2.130`. The crate and CLI declare `MIT OR Apache-2.0`.
  Resolve and commit the dependency graph in `Cargo.lock`, inventory all new
  runtime/build dependencies in `THIRD-PARTY-NOTICES.md`, and require existing
  license and boundary checks. No `js-sys` or `web-sys` direct dependency is needed.
- Build with Rust 1.100.1 for `wasm32-unknown-unknown`; generate ESM and a local
  `.wasm` sidecar. Generated artifacts are built in CI and remain unpublished.
- Keep current synchronous SDK operations after explicit asynchronous WASM
  loading. Missing, corrupt or uninitialized WASM fails closed. There is no
  JavaScript domain implementation fallback. Policy and fixture JSON text reaches
  the Rust strict parser without parse/stringify normalization.
- Have Web Studio load this artifact through its existing SDK bridge. The static
  server serves only the required local binding files and permits WebAssembly
  compilation with the narrow `wasm-unsafe-eval` CSP token. No network backend,
  remote runtime code, storage capability or implicit clock is added.
- Require real Node and browser consumer evidence, approved fixture output parity,
  MOD-05 and applicable CI for changes under `sdk/`, `apps/` and `examples/`.

This is a specific exception to the crate-creation/binding-layer approval gates in
[ADR-0010](0010-rust-workspace-crate-layout.md). It does not accept that ADR's other
open architecture choices or change the current domain modules.
Approval closes only the new binding and browser-consumer scope of gates A
(layer placement) and W (dependency policy) in the reference-app roadmap; the
global architecture proposal and protocol decisions remain PROPOSED/open.

## Scope and approval boundary

The owner approved the exact decision requested here before binding integration.
Implementation and noncryptographic consumer activation may proceed; merge still
requires the evidence below and substantive review remediation. Deployment,
publication and production activation retain their separate gates.

Approval does not select a cryptographic construction, wire format, project
license, production privacy policy or communications protocol. D1-D5 remain open.
`verifyPresentation` and `validateCredential` must still return
`CAPABILITY_UNAVAILABLE` with D3/D4 blockers. All MOCK/GAP labels and the
experimental communications boundary remain. First-party code and package
metadata remain UNLICENSED/private with publication disabled. Production release
and deployment retain their own gates.

## Alternatives and tradeoffs

Keeping the existing pure JavaScript implementation does not satisfy the Rust
binding target. A custom raw memory ABI would add manual ownership and unsafe
pointer handling, so the proposal uses established generated bindings instead.
The cost is an explicit new dependency graph and build tool; the benefit is a
small safe adapter over the existing facade with no copied domain logic.

## Evidence required before integration

1. Exact base/head and dependency graph, manifests, provenance and licenses.
2. Focused handle, strict-input and fail-closed regression checks.
3. Matching approved noncryptographic fixture outputs through native Rust, WASM
   in Node, and the real browser consumer.
4. A clean external consumer and the Web Studio exercising built WASM.
5. Format, lint, unit, conformance, boundary, license and workflow gates, plus
   independent review of the exact candidate. A path-filtered or skipped check
   is not a pass.

## Approval record

Owner approval in the implementation task, 2026-12-19 (America/Los_Angeles):
"Approve this narrow binding and consumer design" in response to the ADR-0011
approval request naming the new composition crate, pinned wasm-bindgen crate/CLI
0.2.130 and Web Studio consumer. The approved request explicitly retained D1-D5,
unavailable real proof operations, UNLICENSED and deployment/publication gates.
