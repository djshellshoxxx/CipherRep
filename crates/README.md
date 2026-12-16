# Rust workspace: noncryptographic arithmetic and conformance reference

Status: PROVISIONAL. Mock and reference code only. No cryptography is implemented
or selected here, and nothing in this workspace is a private reputation system.

## Crates

| crate | layer (PROVISIONAL) | purpose | external deps |
|---|---|---|---|
| `cipherrep-types` | contract | Status and reason vocabulary, `Outcome` (spec/verifier-outcomes.md) | none |
| `cipherrep-reputation` | domain | Exact integer R0 threshold arithmetic (spec/reputation-arithmetic-v0.md) | none runtime; dev: proptest, num-bigint |
| `cipherrep-conformance` | tooling | Independent Rust evaluator for `tests/fixtures` (profile R0-arithmetic) | serde, serde_json |

Planned, not created: `cipherrep-verifier` and `cipherrep-lifecycle` (domain layer).

## Layer map (PROVISIONAL)

Layer names follow CR-ENG-002 (`/home/user/wt/pr10/docs/engineering/CR-ENG-002-module-contract.md`).
The owner has not approved this map or these crate names.

- contract: `cipherrep-types`
- domain: `cipherrep-reputation` (and planned verifier, lifecycle)
- tooling: `cipherrep-conformance`

Allowed edges: domain -> contract; tooling -> domain and contract; contract -> nothing.
Forbidden: domain -> tooling, contract -> domain, any cycle. Current edges (cargo metadata):
conformance -> reputation, conformance -> types, reputation -> types.

## Supersession of earlier names (PROVISIONAL)

The earlier proposed names `cipherrep-core`, `cipherrep-crypto`, `cipherrep-credentials`,
`cipherrep-prover` and `cipherrep-verifier` are superseded PROVISIONALLY pending owner
approval. See the R3 record (`/tmp/claude-0/s/531837180155/scratchpad/records/R3-LANE-FI.md`),
finding F5, which covers the crate-name list above.

## Rules

- `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]` in every crate.
- No `unwrap`, `expect`, `panic` or indexing in non-test code (clippy deny in workspace lints).
- Checked arithmetic; no wrapping. `[profile.release] overflow-checks = true`.
- Domain crates do no I/O, read no clock, and hold no global state.
- No cryptographic dependencies in runtime crates. See THIRD-PARTY-NOTICES.md for dev-only
  transitive crates pulled in by proptest.

## Commands

    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo run -q -p cipherrep-conformance -- --fixtures tests/fixtures --profiles R0-arithmetic
