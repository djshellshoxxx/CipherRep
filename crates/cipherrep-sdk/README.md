# cipherrep-sdk (PROVISIONAL / NONCRYPTOGRAPHIC)

The Rust facade over the noncryptographic CipherRep domain crates. The other SDKs bind to it. It is `UNLICENSED` and `publish = false`, and verification of presentations and credentials is unavailable.

- A sample policy document, the member table and the lifecycle states are in [First program](../../sdk/README.md#first-program).
- A program that uses the crate is in [examples/rust-consumer](../../examples/rust-consumer/src/main.rs).
- The contract is [contract.v0.json](../../sdk/contracts/contract.v0.json), mapped to Rust in [targets/rust.md](../../sdk/contracts/targets/rust.md).

```bash
cargo test -p cipherrep-sdk --locked
```
