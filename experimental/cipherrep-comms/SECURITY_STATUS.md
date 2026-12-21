# Security Status — `cipherrep-comms` (`CR-COM-001`)

> **Qualification Status:** `experimental-unqualified`
> **Production Readiness:** **NOT READY FOR PRODUCTION.** Do not deploy to protect live users or
> sensitive assets prior to independent cryptographic assessment and resolution of owner gate `D3`.

## 1. Independent Audit Status

- **Code audit:** NONE (external independent audit pending; internal Wave 2 automated/compiler-backed
  audit findings `AUD-002`–`AUD-005`, `AUD-011`–`AUD-014`, and `AUD-020` were remediated and
  compiler-verified in Wave 3, and internal Wave 4 findings `W4-AUD-001`, `W4-AUD-002`,
  `W4-AUD-003`, `W4-AUD-010`, and `W4-AUD-011` were remediated and compiler-verified in Wave 4).
- **Protocol formal verification:** NONE.
- **Side-channel hardware testing:** Static release assembly inspection confirmed zero division
  instructions (`div`/`idiv`) in `cipherrep_comms::*` functions and preserved `zeroize` calls at
  `--release`, but hardware timing, cache, power, and microarchitectural side-channel testing have
  NOT been performed.

## 2. Cryptographic Construction Summary

No custom cryptographic primitives are implemented. All cryptographic operations use established
MIT/Apache-2.0/BSD-3-Clause Rust crates (exact versions and licenses pinned in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)):

- **AEAD:** `chacha20poly1305` (XChaCha20-Poly1305, 192-bit nonce) and `aes-gcm` (AES-256-GCM, 96-bit nonce).
  Direct Cargo feature unification explicitly enables `zeroize` on `aes`, `ghash`, `polyval`, and
  `poly1305` (alongside `aes-gcm/zeroize` and `chacha20/zeroize`) so expanded AES-256 round keys,
  GHASH/POLYVAL subkeys, and Poly1305 authenticator state wipe on drop (`AUD-004`).
- **Key Agreement:** `x25519-dalek` (X25519 with `zeroize` and `static_secrets`, rejecting all-zero
  public keys and non-contributory RFC 7748 low-order points fail-closed).
- **Key Derivation & MAC:** `hkdf` + `sha2` (HKDF-SHA256 with `cipherrep.exp.comms.v0.*` domain
  separation); `hmac` + `sha2` (independent Encrypt-then-MAC HMAC-SHA256 in the opt-in research OTP module).
- **Memory & Comparison Hygiene:** `zeroize` (`Zeroize`, `ZeroizeOnDrop`, `Zeroizing`), `subtle`
  (`ConstantTimeEq`, `ConstantTimeLess`, `Choice`), `#![forbid(unsafe_code)]`,
  `[profile.release] overflow-checks = true`, in-place `SecretKey::try_new_with`/`new_with` and
  out-parameter key derivation (`derive_snapshot_key_into`,
  `derive_storage_entry_key_and_nonce_into`) eliminating `Result<SecretKey, _>` stack-return copies
  (`W4-AUD-003`), heap-pinned `Box<SecretKey>` for `VaultCompartment` master storage keys
  (`IntoBoxedSecretKey`), direct heap-allocated `Box<StoredMessage>` sealing without staging secret
  key/nonce fields on the stack, fixed-size `Zeroizing` AEAD nonces, full-capacity `PlaintextBuf`
  zeroization, `ZeroizeOnDrop` / `Drop` ciphertext wiping on `QueuedEnvelope` and `QueuedPayload`
  (`W4-AUD-010`), heap-pinned `Box<SkippedKeyEntry>` entries in `BTreeMap`, and redacted `Debug` on
  all secret-bearing types.

**Residual upstream zeroization limitations (`AUD-004`, `W4-AUD-003`):**

- `hkdf 0.12.4`, `hmac 0.12.1`, and `sha2 0.10.9` (RustCrypto `0.12.x`) do **not** implement
  `Zeroize` or `Drop` on internal SHA-256 block/compression state, HKDF PRK state (`Hkdf<Sha256>`,
  80-byte stack frame visible in `--release` LLVM IR inside `derive_snapshot_key_into` and
  `seal_stored_message`), or HMAC inner/outer pad states (`Hmac<Sha256>`). Every caller in
  `cipherrep-comms` wraps IKM, salt, OKM, and derived keys/nonces in heap-pinned `Box<SecretKey>` /
  `SecretKey` / `Zeroizing` / `PlaintextBuf`, and full internal HKDF/HMAC state zeroization awaits
  upstream RustCrypto `0.13+` or alternative zeroizing KDF/HMAC crates prior to any production
  promotion.
- Upstream `polyval 0.6.2` leaves `zeroize` commented out on its `aarch64` `pmull` backend;
  x86_64 and software backends wipe on drop.

## 3. Forward Secrecy vs. Post-Compromise Security

Per `CR-COM-001`, callers MUST distinguish between these two properties:

| Property | Provided By | Guarantee | Limitation |
|---|---|---|---|
| **Forward Secrecy (FS)** | Symmetric chain ratcheting (`KDF_CK`) + immediate key zeroization | Compromise of live state at message `N` does not yield keys for already-consumed messages `0..N-1`. | Does not protect messages whose keys remain buffered in `skipped_keys` (bounded to `MAX_SKIPPED_KEYS = 64`) or copies persisted outside the session. |
| **Post-Compromise Security (PCS)** | Fresh X25519 DH ratchet exchange (`FsSession::ratchet_dh_step` or bidirectional reply) | After a passive state compromise, completing an unintercepted fresh X25519 DH exchange heals subsequent epochs against the old compromised state. | Does NOT heal against an active persistent MITM or ongoing endpoint compromise; unilateral symmetric ratcheting alone does NOT provide PCS. |
| **Static PSK (`StaticPskSession`)** | Opt-in `StaticPskXChaCha20Poly1305V0Exp` | Authenticated encryption with monotonic counter replay rejection and self-reflection rejection (`sender_id == local_id`). | **NO forward secrecy and NO post-compromise security.** Requires `SuitePolicy::allow_non_forward_secret == true` and cannot be negotiated as a downgrade from any FS suite. |

## 4. Authenticated Retention & Local-Only Erasure Limits

`VaultCompartment` binds `RetentionPolicy` (`NoExpiry`, `AfterSend`, `AfterRead`) into AEAD
associated data (AAD) so tampering with TTL metadata fails authentication, and enforces strict
type-level and storage-compartment separation between expiring conversational messages and
immutable `ReputationEvidenceRecord`s in `EvidenceLedger`.

**Timestamp arithmetic & `ttl_secs == 0` alignment (`AUD-014`):**

- `RetentionPolicy::is_expired` evaluates deadlines in widened `u128` arithmetic
  (`u128::from(now) >= u128::from(base) + u128::from(ttl_secs)`) so `u64::MAX`-adjacent timestamps
  neither wrap around nor saturate into premature expiry.
- `VaultCompartment::mark_read` rejects non-monotonic timestamps (`now < sent_at`) fail-closed with
  `CommsError::InvalidRetentionPolicy`, matching `crates/cipherrep-lifecycle/src/retention.rs`.
- **Intentional experimental `ttl_secs == 0` restriction:** The normative noncryptographic
  `CR-COM-retention` evaluator in `crates/cipherrep-lifecycle/src/retention.rs` permits `ttl == 0`
  (immediate expiry), whereas `cipherrep-comms` intentionally requires `ttl_secs >= 1` (rejecting
  `0` with `InvalidRetentionPolicy`) so already-expired ciphertexts are never admitted into the
  encrypted vault. This boundary must be reconciled explicitly if promoted under gates `D3`/`D4`.

**Explicit local-only erasure limitations:**

- `VaultCompartment::purge_expired(now)` zeroizes and removes **only** the per-message key, nonce,
  and ciphertext held inside the current in-process `VaultCompartment` instance.
- `VaultCompartment::export_snapshot` / `import_snapshot` and `EvidenceLedger::export_snapshot` /
  `import_snapshot` encrypt each compartment under separate HKDF-SHA256 keys derived from
  `(backup_key, generation, suite, domain_label)` with distinct domain labels
  (`cipherrep.exp.comms.v0.vault-snapshot` vs. `cipherrep.exp.comms.v0.evidence-snapshot`),
  dispatching `XChaCha20-Poly1305` directly with the 192-bit random nonce or `AES-256-GCM` with
  per-export 192-bit nonce/salt extension (deriving both the 256-bit AES key and 96-bit GCM nonce
  from all 24 random nonce bytes to eliminate 96-bit random-nonce birthday bounds across stateless
  exports) and failing closed (`UnsupportedSuite`) on `StaticPsk` or unsupported suites
  (`W4-AUD-011`). Vault snapshots persist the monotonic `storage_counter` inside the authenticated
  payload and restore it monotonically (`max(current_counter, snapshot_counter)`) so storing
  messages after restart never reuses `(per_message_key, nonce)` pairs (`W4-AUD-001`), skip
  already-expired conversational records before decryption during export (`export_now`) and before
  key derivation / AEAD sealing during restore (`W4-AUD-011`), enforce rollback detection
  (`generation < min_accepted_generation` -> `SnapshotRollbackRejected`), verify append-only
  evidence monotonicity, and serialize into exact-sized zero-reallocation `PlaintextBuf` buffers.
- `OfflineQueue` operates strictly inside the transport compartment (holding only encrypted
  `RatchetMessage` / `StaticPskMessage` wire envelopes, never plaintext or decryption keys),
  enforces authenticated `sent_at` consistency between `QueuedEnvelope` and its AEAD-bound wire
  header (`W4-AUD-002`), per-envelope ciphertext caps (`PlaintextTooLarge`), bounded count and
  total byte capacity (`QueueFull`, default 64 MiB), deduplication (`DuplicateMessageId`),
  `ZeroizeOnDrop` / `Drop` ciphertext wiping on dropped, rejected, or popped envelopes
  (`W4-AUD-010`), and pre-transmission pruning of expired `AfterSend` ciphertexts while preserving
  unread `AfterRead` and `NoExpiry` envelopes.
- Local purging, restart purge-on-restore, and pre-send queue pruning **cannot** guarantee:
  - deletion on remote peer devices or intermediaries;
  - removal from OS swap/pagefiles, hibernation images, or kernel crash/core dumps;
  - physical erasure from SSD wear-leveling blocks, copy-on-write filesystems, or filesystem journals;
  - removal from third-party device backups, cloud sync snapshots, screenshots, or manual transcription;
  - enforcement of monotonic `min_accepted_generation` without caller-persisted monotonic state
    (e.g., trusted hardware counter or durable state store outside the restored backup blob).
- Callers must never present expiring messaging as guaranteed remote deletion or forensic-grade physical destruction.

## 5. Metadata Leakage & Padding Limits

Optional block padding (`pad_to_block` / `unpad_checked`, power-of-two block sizes from 16 to
65,536 bytes) reduces exact plaintext-length leakage to block-size granularity and validates
padding in constant time after AEAD authentication.

**Post-AEAD `unpad_checked` local allocator trade-off (`AUD-020`):**

- Inside `open_padded`, `unpad_checked` executes strictly **after** AEAD authentication
  (`aead_decrypt`) has succeeded; it is **not** exposed as a remote network padding oracle, and its
  embedded-length and trailing-zero validation loop runs branchlessly via `subtle`.
- Once validation succeeds, constructing the returned `PlaintextBuf` allocates and copies exact
  `plaintext_len` bytes on the local heap. Consequently, a co-located microarchitectural or
  heap-allocator observer can still infer exact unpadded `plaintext_len` within the padding bucket.
  Callers requiring local (same-host) length hiding must retain fixed-bucket storage alongside a
  separate length field.

Padding does **not** conceal:
- message timing, cadence, or burst volume;
- sender/recipient network metadata or conversation participation;
- coarse message size classes across block boundaries;
- unencrypted wire header fields (`protocol_version`, `suite`, `sender_id`, `dh_public`, `epoch`, `prev_chain_len`, `counter`, `retention`, `sent_at`, `padding_block_size`) and snapshot envelope metadata (`domain`, `protocol_version`, `suite`, `generation`, `record_count`, `nonce`), which are authenticated in AAD rather than hidden.

## 6. Research-Only OTP Disclaimer (`experimental-otp-research`)

The `otp` module is compiled **only** when `--features experimental-otp-research` is explicitly
enabled (disabled by default). It is an **UNQUALIFIED research skeleton** demonstrating monotonic
zero-reuse pad offsets, fail-closed `KeyExhausted` handling, immediate consumed-slice zeroization,
full-capacity `PlaintextBuf` pad zeroization on all constructor error paths (`AUD-005`), and
independent Encrypt-then-MAC HMAC-SHA256 authentication. It is NOT suitable for operational
deployment due to the extreme key-distribution and zero-reuse failure modes inherent to one-time pads.

## 7. Known Gaps & Promotion Criteria

An in-tree deterministic SplitMix64 fuzz/stress qualification suite (`tests/fuzz_comms.rs`,
22,000+ iterations across snapshot wire parsing/mutations, padding validation, and interleaved
`FsSession` / `OfflineQueue` / `VaultCompartment` / restart / `EvidenceLedger` invariants across
both `XChaCha20-Poly1305` and `AES-256-GCM`) and targeted qualification tests
(`tests/snapshot_queue_tests.rs`) exercise expiry across restart, backup rollback detection,
offline queues, and clock uncertainty. The crate remains strictly `experimental-unqualified`.

Before any portion of this experimental crate could be considered for promotion out of
`experimental/`:

1. Formal resolution of owner gate `D3` (and related `D4`/`D5` wire/privacy decisions) via accepted ADRs.
2. Independent external cryptographic design and implementation audit.
3. Cross-language normative wire encoding and interoperability test vectors (`M3`).
4. Continuous coverage-guided fuzzing (e.g., `cargo-fuzz` / libFuzzer) over wire parsing, padding,
   snapshot decoding, and ratchet state transitions.
5. Runtime statistical timing evaluation (e.g., `dudect`) on target deployment architectures.
