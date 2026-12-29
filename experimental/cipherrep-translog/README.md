# `cipherrep-translog` (Isolated Experimental Append-Only Transparency Log)

> **Qualification Status:** `experimental-unqualified` (`DR-0002` §8 experiment for owner gate `D1`).
> **NOT FOR PRODUCTION USE.** Owner gates `D1` (completeness) and `D3` (cryptographic suite) remain **OPEN**.
> Nothing in this directory decides `D1` or `D3` or promotes any construction to normative.

Part of the [Circuit Drift Labs](https://djshellshoxxx.github.io/circuitdriftlabs/) CipherRep
portfolio ([All public projects](https://djshellshoxxx.github.io/circuitdriftlabs/#projects)).

## Purpose (`DR-0002` §8)

[DR-0002](../../docs/research/crypto/DR-0002.md) section 8 defines an experiment for owner gate `D1`:
build a synthetic append-only log of $M$ events containing an omitted negative rating and measure proof
sizes, verification latency, and rejection behavior. This isolated workspace evaluates:

- **Domain-separated RFC 6962-style binary Merkle tree** (`src/merkle.rs`) using SHA-256 with distinct
  `empty`, `leaf` (`0x00`), and `node` (`0x01`) domain prefixes to prevent leaf/node second-preimage confusion.
- **Inclusion and consistency proofs** (`prove_inclusion` / `verify_inclusion`,
  `prove_consistency` / `verify_consistency`) over synthetic contribution commitments.
- **Ed25519 Signed Tree Heads (STH)** (`src/log.rs`) using `ed25519-dalek::VerifyingKey::verify_strict`,
  binding `(log_id, domain_id, policy_id, epoch_id, tree_size, timestamp, root_hash)` into a
  length-prefixed transcript.
- **Split-view equivocation, rollback, and selective-omission auditing** (`verify_append_only_transition`,
  `audit_two_views`, `verify_complete_snapshot`) plus deterministic fuzzing (`tests/translog_attacks.rs`)
  and measurements (`src/bin/bench_translog.rs`).

## Isolation (`E1`–`E7`)

- Declares its own standalone `[workspace]` and [`Cargo.lock`](Cargo.lock), `license = "UNLICENSED"`,
  and `publish = false`.
- Zero references or imports from root `crates/`, `sdk/`, `apps/`, or `examples/` (enforced by
  `python3 -I tools/check_experimental.py`).

## Synthetic Measurements (`bench_translog`, release build)

Measured on synthetic contributions with non-power-of-two consistency transition $M/3 \to M$ and an
omitted negative rating at index $\lfloor M/3 \rfloor$:

| $M$ | Inclusion proof (bytes) | Inclusion verify (µs) | Consistency proof (bytes) | Consistency verify (µs) | Full snapshot verify (µs) | Omitted negative rejected |
|---:|---:|---:|---:|---:|---:|---|
| 16 | 144 | ~47 | 176 | ~94 | ~54 | PASS (rejected) |
| 128 | 240 | ~47 | 240 | ~94 | ~107 | PASS (rejected) |
| 1024 | 336 | ~48 | 368 | ~97 | ~585 | PASS (rejected) |
| 4096 | 400 | ~47 | 432 | ~97 | ~2313 | PASS (rejected) |

## Verification Commands

Run inside `experimental/cipherrep-translog/`:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo run --release --locked --bin bench_translog
```

## Governance & Documentation

- Security posture, D1 boundary, and residual risks: [SECURITY_STATUS.md](SECURITY_STATUS.md)
- Complete resolved dependency and SPDX license inventory: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)
- Machine-readable module qualification metadata: [cipherrep.module.json](cipherrep.module.json)
- Decision register and planning baseline: [PLAN.md](../../PLAN.md)
