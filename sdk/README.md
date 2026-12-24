# CipherRep SDKs

The [v0 contract](contracts/contract.v0.json) defines the language-neutral API. The implementations below are provisional and exercise noncryptographic behavior on synthetic data. SDK use is optional.

| Target | Implementation status |
|---|---|
| [Rust](../crates/cipherrep-sdk) | Public reference facade over the Rust domain crates |
| [TypeScript and JavaScript](wasm-ts/README.md) | Rust-backed WebAssembly binding for Node.js and the Reference Studio under [ADR-0011](../docs/adr/0011-rust-wasm-binding.md) |
| [C ABI](c/README.md) | Native binding over the Rust facade |
| [Python](python/cipherrep/README.md) | `ctypes` adapter over the C ABI |
| [Go](go/cipherrep/README.md) | cgo adapter over the C ABI |
| [EVM](evm/README.md) | Interface stub blocked by D3 |

Typed pipeline, retention, P11 diversity evaluation and lifecycle replay (all provisional) are available on the Rust, TypeScript, C, Python and Go targets. A passing gate reports `CONTINUE`, which never authorizes a claim. The [operations table](API_SPEC.md) lists the contract operations.

`verify_presentation` and `validate_credential` report `CAPABILITY_UNAVAILABLE` while D3 and D4 are open. D5 governs privacy, freshness and revocation claims. Packages are private or have publication disabled, and first-party code is `UNLICENSED`.
