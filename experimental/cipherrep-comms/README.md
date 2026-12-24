# `cipherrep-comms` (Isolated Experimental Secure Communications & Expiring Messaging)

> **Qualification Status:** `experimental-unqualified` (`CR-COM-001`, owner gate `D3`).
> **NOT FOR PRODUCTION USE.** This crate has not undergone independent cryptographic review and
> must remain isolated from the root noncryptographic CipherRep workspace until gate `D3` is
> formally resolved via accepted ADRs.

Part of the [Circuit Drift Labs](https://djshellshoxxx.github.io/circuitdriftlabs/) CipherRep
portfolio ([All public projects](https://djshellshoxxx.github.io/circuitdriftlabs/#projects)).

## Why This Workspace Is Isolated

Per [PLAN.md](../../PLAN.md) (decision gate `D3`) and `CR-COM-001`:

- The root Rust workspace (`crates/`) MUST remain strictly zero-cryptography until `D3` is resolved.
- This crate declares its own standalone `[workspace]` in [`Cargo.toml`](Cargo.toml) and commits
  its own [`Cargo.lock`](Cargo.lock), ensuring `cargo metadata --locked` in the repository root
  and `tools/check_module_boundaries.py` never pull cryptographic crates into core workspace builds.
- Zero custom cryptographic primitives are implemented; all cryptographic operations delegate
  exclusively to established RustCrypto and dalek crates (`chacha20poly1305`, `aes-gcm`,
  `x25519-dalek`, `hkdf`, `sha2`, `hmac`, `zeroize`, `subtle`, `rand_core`).

## Modules

| Module | Purpose |
|---|---|
| `src/suite.rs` | Versioned `CommSuite` registry, domain-separated `cipherrep.exp.comms.v0.*` HKDF labels, and fail-closed `SuitePolicy::negotiate` (no plaintext fallback, explicit opt-in for non-FS, anti-downgrade from FS). |
| `src/aead.rs` | XChaCha20-Poly1305 (192-bit nonce) and AES-256-GCM (96-bit nonce) AEAD wrappers, canonical length-prefixed `AadContext` binding version/suite/context/retention/`sent_at`/padding, constant-time block padding (`pad_to_block` / `unpad_checked`), and `ZeroizeOnDrop` + redacted-`Debug` `SecretKey` (with `IntoBoxedSecretKey`) & `PlaintextBuf`. |
| `src/ratchet.rs` | Optional forward-secret symmetric + X25519 DH ratchet (`FsSession`) with immediate zeroization of consumed keys, deterministic HKDF nonce derivation, authenticated `sent_at` header timestamps, bounded skipped-key cache (`MAX_SKIPPED_KEYS = 64`), transactional no-mutate-on-error decryption, low-order X25519 rejection, and explicitly opt-in `StaticPskSession` with a random salt per session instance and a persistable receive state (`receive_state` / `resume`). |
| `src/retention.rs` | Authenticated `RetentionPolicy` (`NoExpiry`, `AfterSend`, `AfterRead`), encrypted-at-rest `VaultCompartment` with heap-pinned `Box<SecretKey>` master key and direct heap-sealed per-message keys derived with a random salt per vault instance, limits that keep the contents exportable (`CompartmentFull`), removal of single messages (`remove_message`), and type-/compartment-separated append-only `EvidenceLedger` for immutable `ReputationEvidenceRecord`s. |
| `src/snapshot.rs` | Domain-separated AEAD-authenticated (`XChaCha20-Poly1305` and `AES-256-GCM` with 192-bit nonce/salt extension; fails closed on `StaticPsk`) encrypted backup snapshots for `VaultCompartment` (`EncryptedVaultSnapshot`) and `EvidenceLedger` (`EncryptedEvidenceSnapshot`) with persisted monotonic `storage_counter`, message padding kept inside the payload, HKDF-SHA256 generation/domain key derivation, backup rollback protection (`SnapshotRollbackRejected`), pre-export (`export_now`) and pre-seal restore expiry skipping, and append-only evidence monotonicity checks. |
| `src/queue.rs` | Ciphertext-only transport-compartment `OfflineQueue` storing only encrypted `RatchetMessage` / `StaticPskMessage` envelopes with authenticated `sent_at` consistency enforcement, per-envelope size caps, bounded count and total byte limits (`QueueFull`), duplicate ID rejection (`DuplicateMessageId`), pre-transmission pruning of expired `AfterSend` envelopes, prevention and reporting of ratchet gaps the peer cannot skip (`RatchetAnchorRequired`, `session_reset_required`), a way to hand back envelopes that were not delivered (`requeue_front`), `ZeroizeOnDrop` ciphertext wiping, FIFO delivery, and redacted `Debug`. |
| `src/otp.rs` | **Strictly gated (`experimental-otp-research`, disabled by default):** unqualified research skeleton implementing monotonic zero-reuse pad consumption with independent Encrypt-then-MAC HMAC-SHA256 authentication and immediate consumed-slice zeroization. |

## Notes for Callers

- `StaticPskSession::new`, `VaultCompartment::new`, `VaultCompartment::new_with_evidence`, and
  `VaultCompartment::import_snapshot` take a random number generator. Key and nonce uniqueness across
  restarts depends on it, so never pass a seeded generator outside tests.
- Data of protocol version `0` (messages, queue envelopes, snapshots) is rejected. There is no
  migration.
- Every envelope popped from an `OfflineQueue` counts as delivered. Hand it back with `requeue_front`
  if the send fails.
- Before an explicit `ratchet_dh_step`, check `OfflineQueue::peer_reaches_current_epoch` with the
  session's `send_epoch`.
- `NoExpiry` and unread `AfterRead` messages never expire and can fill a `VaultCompartment`. Make room
  with `remove_message`.
- The limits on restarts, queued expiring messages, and snapshot size are described in
  [SECURITY_STATUS.md](SECURITY_STATUS.md), sections 3 to 5.

## Feature Flags

- `default = []`: Pure deterministic RNG injection (`rand_core::RngCore + CryptoRng`); no ambient OS RNG coupling and no OTP code compiled.
- `os-rng`: Enables `rand_core::OsRng` convenience constructors (`SecretKey::generate_os`, `RatchetKeyPair::generate_os`).
- `experimental-otp-research`: Compiles the unqualified research-only `otp` module (disabled by default).

## Verification Commands

Run inside `experimental/cipherrep-comms/`:

```bash
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked
cargo test --all-features --locked
```

## Governance & Documentation

- Security posture, threat boundaries, and erasure limitations: [SECURITY_STATUS.md](SECURITY_STATUS.md)
- Complete resolved dependency and SPDX license inventory: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)
- Machine-readable module qualification metadata: [cipherrep.module.json](cipherrep.module.json)
- Repository planning baseline and decision gates: [PLAN.md](../../PLAN.md)
