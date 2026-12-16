# Rust workspace: noncryptographic arithmetic and conformance reference

Status: PROVISIONAL. Mock and reference code only. No cryptography is implemented
or selected here, and nothing in this workspace is a private reputation system.

## Crates

| crate | layer (PROVISIONAL) | purpose | external deps |
|---|---|---|---|
| `cipherrep-types` | contract | Status and reason vocabulary, `Outcome` (spec/verifier-outcomes.md) | none |
| `cipherrep-reputation` | domain | Exact integer R0 threshold arithmetic (spec/reputation-arithmetic-v0.md) | none runtime; dev: num-bigint |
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
- No cryptographic dependencies in any crate, runtime or dev. proptest was removed (review F1)
  because it pulled in chacha20, getrandom and rand. See THIRD-PARTY-NOTICES.md.
- Property tests use a fixed-seed NONCRYPTOGRAPHIC SplitMix64 input generator, not a crypto RNG.

## PROVISIONAL decisions (not normative, owner approval pending)

- `cipherrep-reputation::evaluate`: `minimum_count = 0` maps to `INVALID/INVALID_ENCODING`.
  The spec only states `M >= 1`. Decision recorded in R4-LANE-C.md.
- `cipherrep-conformance` strict JSON: parse failures (duplicate keys, invalid JSON) are
  FILE-LEVEL findings ("strict parse failed"). Integers within u64 but beyond +-(2^53-1) are
  per-fixture `INVALID_ENCODING`. The split is a DECISION from R4-LANE-C.md.
- Fail-closed profile rule: a fixture whose `profile` is neither `R0-arithmetic` nor a known
  other-suite profile (`P02-freshness`, `P02-policy-binding`, `P05-lifecycle`, `P06-version-gate`)
  is a finding even under `--profiles`. Known other-suite profiles are skipped under the filter
  and are a finding if selected (no evaluator here).

## Commands

    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo run -q -p cipherrep-conformance -- --fixtures tests/fixtures --profiles R0-arithmetic
