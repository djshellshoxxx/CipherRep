# Rust workspace: noncryptographic arithmetic and conformance reference

Status: PROVISIONAL. This workspace provides mock and noncryptographic reference code.
[ADR-0010](../docs/adr/0010-rust-workspace-crate-layout.md) records the proposed
crate layout and layer map. Each crate supplies a `cipherrep.module.json` manifest
under [CR-ENG-002](../docs/engineering/CR-ENG-002-module-contract.md).

## Crates

| crate | layer (PROVISIONAL) | purpose | external deps |
|---|---|---|---|
| `cipherrep-types` | contract | Status and reason vocabulary, `Outcome` (spec/verifier-outcomes.md) | none |
| `cipherrep-reputation` | domain | Exact integer R0 threshold arithmetic (spec/reputation-arithmetic-v0.md) and provisional P11 diversity-confidence metrics (spec/relationship-diversity-confidence.md, spec/native-issuance-policy.md) | none runtime; dev: num-bigint |
| `cipherrep-verifier` | domain | Pure version gate (P06), policy binding and freshness/replay checks (P02), and P10 noncryptographic pipeline; injected `ChallengeStore`, no clock | none (dep: cipherrep-types) |
| `cipherrep-lifecycle` | domain | Authorization and contribution state machines as data tables plus CR-COM-001 local retention model; total `transition`, `replay`, `parse_events`, `evaluate_retention` (spec/lifecycle-contracts.md, spec/protocol-state-machines.md) | none (dep: cipherrep-types) |
| `cipherrep-sdk` | adapter | Public contract v0 facade, strict parsing, and mock pipeline, diversity, retention, and fixture operations | serde, serde_json |
| `cipherrep-ffi` | composition | C ABI over `cipherrep-sdk` | none |
| `cipherrep-refapp` | composition | Mock reference CLI over `cipherrep-sdk` | serde, serde_json |
| `cipherrep-wasm` | composition | WebAssembly binding over `cipherrep-sdk` under [ADR-0011](../docs/adr/0011-rust-wasm-binding.md) | serde_json, wasm-bindgen |
| `cipherrep-conformance` | tooling | Independent Rust evaluator for `tests/fixtures` | serde, serde_json |


## Layer map (PROVISIONAL)

Layer names follow [CR-ENG-002](../docs/engineering/CR-ENG-002-module-contract.md)
and [ADR-0010](../docs/adr/0010-rust-workspace-crate-layout.md).
The implemented [layer map](layers.json) lists each crate. The
[boundary checker](../tools/check_module_boundaries.py) enforces acyclic dependencies
from composition to adapter and lower layers, from adapter to domain and contract,
and from domain to contract. Tooling may depend on any of these layers.

## Supersession of earlier names (PROVISIONAL)

The earlier proposed names `cipherrep-core`, `cipherrep-crypto`, `cipherrep-credentials`,
`cipherrep-prover` are superseded PROVISIONALLY pending owner approval of
[ADR-0010](../docs/adr/0010-rust-workspace-crate-layout.md). `cipherrep-verifier` is
now used PROVISIONALLY for the domain crate above. See the lane R3 audit notes (working notes, not committed to this repository),
finding F5, which covers the crate-name list above.

## Rules

- Workspace lints forbid unsafe code and deny missing docs. The native C ABI crate has explicit FFI lints for its pointer boundary.
- No `unwrap`, `expect`, `panic` or indexing in non-test code (clippy deny in workspace lints).
- Checked arithmetic; no wrapping. `[profile.release] overflow-checks = true`.
- Domain crates do no I/O, read no clock, and hold no global state.
- Third-party dependencies are recorded in [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md). The experimental communications code is a separate workspace. The dCBOR experiment under `experimental/cipherrep-dcbor` is also separate, and nothing may depend on it.
- Property tests use a fixed-seed NONCRYPTOGRAPHIC SplitMix64 input generator, not a crypto RNG.

## PROVISIONAL decisions (not normative, owner approval pending)

- `cipherrep-reputation::evaluate`: `minimum_count = 0` maps to `INVALID/INVALID_ENCODING`.
  The spec only states `M >= 1`. Decision recorded in R4-LANE-C.md.
- `cipherrep-conformance` strict JSON: parse failures (duplicate keys, invalid JSON) are
  FILE-LEVEL findings ("strict parse failed"). Integers within u64 but beyond +-(2^53-1) are
  per-fixture `INVALID_ENCODING`. The split is a DECISION from R4-LANE-C.md.
- Fail-closed profile rule: a fixture whose `profile` is not an evaluated profile
  (`R0-arithmetic`, `P06-version-gate`, `P02-policy-binding`, `P02-freshness`, `P05-lifecycle`,
  `P10-pipeline`, `CR-COM-retention`, `P11-diversity-confidence`)
  is a finding even under `--profiles`.
- Version gate (P06): major must match exactly (no downgrade, no upgrade); critical fields are
  checked at every minor; the check runs after the major check. No local minor exists in the
  fixtures, so the minor carries no gate of its own. Multi-major support is undecided.
- Policy binding (P02): check order suite allow-list, domain, policy, audience. Identifiers are
  exact opaque strings. Empty identifiers are `INVALID_ENCODING`. An empty verifier allow-list
  is `UNSUPPORTED_SUITE`. Absent verifier `allowed_suites` is an encoding error.
- Freshness (P02): presentation valid on `[issued_at, expires_at)`. Checks run not-yet-valid,
  presentation expiry, snapshot age (inclusive `<= max_snapshot_age`), replay. Times are
  non-negative `i64` ticks; the time unit is undecided (D4). `expires_at <= issued_at` and an
  empty challenge are `INVALID_ENCODING`. The domain does not record challenges.
- Message `critical` and verifier `known_critical` that are absent decode as `[]`; `null` or a
  non-list is `INVALID_ENCODING`.

- P05 lifecycle (PROVISIONAL, `cipherrep-lifecycle`): authorization edges are created -issued->
  issued, issued -consumed->, -expired->, -revoked->; contribution edges are submitted -validated->
  validated, validated -included->, -rejected->, included -superseded->, -revoked->. Terminal
  states have no outgoing edge and absorb every event. Repeated states are not edges.
- P05 DUPLICATE_AUTHORIZATION: only consumed + consumed on the authorization machine. Every other
  refused event is INVALID_TRANSITION (including a repeated `validated`).
- P05 decoding: machine label other than `authorization`/`contribution`, non-list `events`, a
  non-string item, or an event label the machine does not define is INVALID_ENCODING. Labels
  are decoded before any transition runs. The first refused event decides.
- P05 empty `events` is accepted: CONTINUE with final_state `created` (or `submitted`).
  CONTINUE is never an authorization.

## Commands

    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo run -q -p cipherrep-conformance -- --fixtures tests/fixtures --profiles R0-arithmetic
    cargo run -q -p cipherrep-conformance -- --fixtures tests/fixtures --profiles R0-arithmetic,P06-version-gate,P02-policy-binding,P02-freshness,P05-lifecycle
    cargo run -q -p cipherrep-conformance -- --fixtures tests/fixtures
