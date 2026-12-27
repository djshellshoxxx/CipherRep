# cipherrep-sdk (PROVISIONAL / NONCRYPTOGRAPHIC)

The Rust facade over the noncryptographic CipherRep domain crates. The other SDKs bind to it. It is `UNLICENSED` and `publish = false`, and verification of presentations and credentials is unavailable.

- A sample policy document, the member table and the lifecycle states are in [First program](../../sdk/README.md#first-program).
- A program that uses the crate is in [examples/rust-consumer](../../examples/rust-consumer/src/main.rs).
- The contract is [contract.v0.json](../../sdk/contracts/contract.v0.json), mapped to Rust in [targets/rust.md](../../sdk/contracts/targets/rust.md).

```bash
cargo test -p cipherrep-sdk --locked
```

## Handling a replay store outage

For synthetic checks, pass `SliceReplayStore` over the challenge IDs already seen in the verifier's own scope. A store that can fail must override [`ReplayStore::lookup`](src/types.rs). Return `ReplayLookup::Unavailable` when the store cannot answer. Substituting an empty list would treat an outage as a fresh challenge.

| Lookup after the earlier gates pass | SDK result at the replay check |
|---|---|
| `Seen` | `INVALID` with `REPLAYED_CHALLENGE` |
| `Unseen` | Freshness may continue. Later pipeline gates still apply. |
| `Unavailable` | `CAPABILITY_UNAVAILABLE` with no verdict |

The standalone freshness check and pipeline are read-only. Neither reserves or consumes a challenge. Do not record a mock `CONTINUE` as acceptance. Store lifetime, recovery and eviction behavior remain open under [OD-C4](../../docs/owner-decisions.md#od-c4-challenge-store-lifetime-and-fail-closed-rule).
