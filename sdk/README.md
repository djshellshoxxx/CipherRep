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

## First program

A program creates a client with `init`, loads a policy document with `load_policy`, then calls an evaluate or check operation with that policy. The [external consumers](../examples/README.md) do this in Rust, Python, Go and JavaScript, and [Local SDK Artifacts](../examples/README.md#local-sdk-artifacts) shows how to build a package to use outside this repository.

This document loads on a client whose supported major version is 1:

```json
{
  "policy_id": "market-trade-v1",
  "domain_id": "marketplace.trade",
  "audience_id": "verifier-1",
  "allowed_suites": ["suite-a", "suite-b"],
  "threshold": 90,
  "minimum_count": 20,
  "max_snapshot_age": 100,
  "protocol_major": 1
}
```

### Policy document

The member names are local to the SDK and are not wire names. The types and ranges are what the code accepts now. They are PROVISIONAL.

| Member | Type | Required | Accepted |
|---|---|---|---|
| `policy_id` | string | yes | not empty |
| `domain_id` | string | yes | not empty |
| `audience_id` | string | yes | not empty |
| `allowed_suites` | array of strings | yes | entries not empty, at most `max_list_length` entries. An empty list loads, and every suite is then `UNSUPPORTED_SUITE` |
| `threshold` | integer | yes | 0 to 100 |
| `minimum_count` | integer | yes | 1 to 9007199254740991 |
| `max_snapshot_age` | integer | yes | 0 to 9007199254740991. The unit is not decided ([OD-T1](../docs/owner-decisions.md#od-t1-time-encoding-and-clock-skew)) |
| `protocol_major` | integer | no | equal to the supported major version of the client that loads the policy. It is compared only then, so load the policy on each client that uses it |

The document is a JSON object in UTF-8, no longer than `max_input_bytes`. Parsing is strict I-JSON: a repeated member name is rejected, and an integer has no decimal point or exponent. A member that is not in the table is rejected.

### Lifecycle states and events

The states and events of the `authorization` and `contribution` machines are listed with the other [provisional decisions of the Rust workspace](../crates/README.md#provisional-decisions-not-normative-owner-approval-pending). The `snapshot` and `presentation` machines are undecided and report `CAPABILITY_UNAVAILABLE`.
