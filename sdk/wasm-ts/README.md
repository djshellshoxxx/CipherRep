# CipherRep TypeScript / ES Module Binding (PROVISIONAL / NONCRYPTOGRAPHIC)

Zero-dependency portable ES module (`src/index.mjs`) and TypeScript declarations
(`src/index.d.ts`) implementing the unblocked noncryptographic operations of
[contract.v0.json](../contracts/contract.v0.json) per
[targets/wasm-typescript.md](../contracts/targets/wasm-typescript.md).

## WASM Target Build Note

Per [targets/wasm-typescript.md](../contracts/targets/wasm-typescript.md), the long-term
browser/Node package is intended to compile `crates/cipherrep-sdk` to
`wasm32-unknown-unknown` (for example via `wasm-bindgen`) once workspace packaging and
external dependency approval cover `wasm-bindgen` and `js-sys`. Because this workspace
currently adds zero new external Cargo crates (`Cargo.lock` unchanged), this package
provides a pure zero-dependency ES module implementing the exact unblocked v0 contract
surface and strict I-JSON (RFC 7493) parser, verified for 100% parity against all 107
conformance fixtures in `tests/fixtures/`.

## Scope & Blockers

- Zero runtime dependencies; no reads from `globalThis`, `process.env`, system clock, or filesystem.
- `verifyPresentation` and `validateCredential` always fail closed with
  `CipherRepError("CAPABILITY_UNAVAILABLE")` citing open owner decisions `D3` and `D4`.
- Secret zeroization is blocked by `D3`; privacy, freshness, and revocation claims are blocked by `D5`.

## Running Tests

```bash
node --test sdk/wasm-ts/test/sdk.test.mjs
```
