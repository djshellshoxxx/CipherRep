# CipherRep TypeScript / ES Module Binding (PROVISIONAL / NONCRYPTOGRAPHIC)

Zero-dependency portable ES module (`src/index.mjs`) and TypeScript declarations
(`src/index.d.ts`) implementing the unblocked noncryptographic operations of
[contract.v0.json](../contracts/contract.v0.json) per
[targets/wasm-typescript.md](../contracts/targets/wasm-typescript.md).

## WASM Target Build Note

This package is currently a **pure noncryptographic JavaScript / TypeScript contract
implementation** (`src/index.mjs` + `src/index.d.ts`), **not** a compiled `wasm32`
module. Per [targets/wasm-typescript.md](../contracts/targets/wasm-typescript.md), a
native `wasm32` build over `crates/cipherrep-sdk` (for example via `wasm-bindgen`)
remains planned once the `wasm32-unknown-unknown` toolchain is added to CI and external
dependency approval covers `wasm-bindgen` and `js-sys`. Because this workspace adds zero
new external Cargo crates (`Cargo.lock` unchanged), this package implements the exact
unblocked v0 contract surface and strict I-JSON (RFC 7493) parser (bounded to recursion
depth 128, rejecting `-0`, lone surrogates, BOM, and UTF-8 byte limits), verified for
100% parity against all 144 conformance fixtures in `tests/fixtures/`.

## Scope & Blockers

- Zero runtime dependencies; no reads from `globalThis`, `process.env`, system clock, or filesystem.
- `verifyPresentation` and `validateCredential` always fail closed with
  `CipherRepError("CAPABILITY_UNAVAILABLE")` citing open owner decisions `D3` and `D4`.
- Undecided lifecycle machines (`snapshot`, `presentation`) fail closed with
  `CipherRepError("CAPABILITY_UNAVAILABLE")` citing open owner decision `B15`.
- Secret zeroization is blocked by `D3`; privacy, freshness, and revocation claims are blocked by `D5`.

## Running Tests

```bash
node --test sdk/wasm-ts/test/sdk.test.mjs
```
