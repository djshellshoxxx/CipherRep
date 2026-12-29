# `cipherrep-attest` (Isolated Experimental Attestation, Key Rotation & Revocation Prototype)

> **Qualification Status:** `experimental-unqualified` (`DR-0001` & `DR-0003` §8 experiment for owner gates `D2` / `D3` / `D5`).
> **NOT FOR PRODUCTION USE.** Owner gates `D2`, `D3`, `D4`, and `D5` remain **OPEN**.
> Nothing in this directory selects a CipherRep v1 cryptographic suite, wire encoding, or privacy model.

Part of the [Circuit Drift Labs](https://djshellshoxxx.github.io/circuitdriftlabs/) CipherRep
portfolio ([All public projects](https://djshellshoxxx.github.io/circuitdriftlabs/#projects)).

## Purpose (`DR-0001` / `DR-0003` §8)

This isolated experimental workspace evaluates end-to-end signed eligibility authorizations, rating
attestations, holder/verifier context binding, replay & substitution rejection, issuer key rotation,
and compact bitstring status-list revocation (`draft-ietf-oauth-status-list` offline snapshot mechanics)
on synthetic inputs only:

- **Issuer Key Registry & Rotation (`src/keys.rs`):** Supports `Active`, `GraceVerifyOnly`, and
  immediate fail-closed `Revoked` key states with `ZeroizeOnDrop` key wrappers and redacted `Debug`.
- **Signed Authorizations, Rating Attestations & Context Binding (`src/attest.rs`):** Domain-separated
  strict Ed25519 signatures (`verify_strict`), bidirectional rating direction tags (`AtoB`/`BtoA`),
  holder possession proof, atomic transactional replay tracking, and HKDF-SHA256 per-verifier scoped
  pseudonym derivation alongside explicit `DR-0003` §8 linkability analysis.
- **Compact Bitstring Status Lists (`src/status_list.rs`):** Shift/mask 1-bit and 2-bit status lists
  (zero division/modulo instructions) signed as offline snapshots with freshness/staleness checks.

## Isolation (`E1`–`E7`)

- Declares its own standalone `[workspace]` and [`Cargo.lock`](Cargo.lock), `license = "UNLICENSED"`,
  and `publish = false`.
- Zero references or imports from root `crates/`, `sdk/`, `apps/`, or `examples/` (enforced by
  `python3 -I tools/check_experimental.py`).

## Synthetic Measurements (`bench_attest`, release build)

| Artifact / Operation | Encoded bytes | Latency |
|---|---:|---|
| `SignedAuthorization` (Ed25519) | 347 | — |
| `RatingAttestation` (Ed25519) | 297 | — |
| `ContextBoundPresentation` (Ed25519) | 258 | — |
| Full bundle verify (4× strict Ed25519 + offline status list) | — | ~218.5 µs/op |

| Status-list capacity | 1-bit snapshot (bytes) | 2-bit snapshot (bytes) | 1-bit lookup |
|---:|---:|---:|---:|
| 1,024 | 259 | 387 | ~1.2 ns |
| 16,384 | 2,179 | 4,227 | ~1.2 ns |
| 65,536 | 8,323 | 16,515 | ~1.2 ns |
| 262,144 | 32,899 | 65,667 | ~1.3 ns |

**`DR-0003` §8 linkability finding:** Per-verifier HKDF pseudonyms are distinct across `V1` and `V2`,
but raw Ed25519 `holder_key` and issuer signatures remain **directly linkable** across verifiers,
confirming empirically that unlinkable presentations require anonymous credentials (e.g., BBS+ or ZK
proofs) under gates `D3`/`D5`.

## Verification Commands

Run inside `experimental/cipherrep-attest/`:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo run --release --locked --bin bench_attest
```

## Governance & Documentation

- Security posture, constant-time/zeroize hygiene, and gate boundaries: [SECURITY_STATUS.md](SECURITY_STATUS.md)
- Complete resolved dependency and SPDX license inventory: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)
- Machine-readable module qualification metadata: [cipherrep.module.json](cipherrep.module.json)
- Decision register and planning baseline: [PLAN.md](../../PLAN.md)
