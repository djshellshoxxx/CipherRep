# Security Status — `cipherrep-comms` (`CR-COM-001`)

> **Qualification Status:** `experimental-unqualified`
> **Production Readiness:** **NOT READY FOR PRODUCTION.** Do not deploy to protect live users or
> sensitive assets prior to independent cryptographic assessment and resolution of owner gate `D3`.

## 1. Independent Audit Status

- **Code audit:** NONE (external independent audit pending; internal Wave 2 automated/compiler-backed
  audit findings `AUD-002`–`AUD-005`, `AUD-011`–`AUD-014`, and `AUD-020` were remediated and
  compiler-verified in Wave 3, and internal Wave 4 findings `W4-AUD-001`, `W4-AUD-002`,
  `W4-AUD-003`, `W4-AUD-010`, and `W4-AUD-011` were remediated and compiler-verified in Wave 4).
  The Wave 4 change for `W4-AUD-001` did not cover messages stored after a backup or a newly
  created vault. A later internal review found this together with seven other defects in this crate,
  and they were fixed with regression tests. None of this is an external assessment.
- **Protocol formal verification:** NONE.
- **Side-channel hardware testing:** Static release assembly (`objdump -dr -C target/release/libcipherrep_comms.rlib`,
  `rustc 1.100.1`, `x86_64`, `--release --all-features`, plus `-C opt-level=s` / `opt-level=3`) and
  LLVM IR inspection confirmed zero division/square-root instructions
  (`div`/`idiv`/`divss`/`divsd`/`sqrtss`/`sqrtsd`) across all 413 `cipherrep_comms::*` functions
  (the 10 `div` instructions among 591 total rlib functions are restricted to generic
  `core::slice::iter` and `cipher::stream::SeekNum` public length-to-block helpers), zero
  `memcmp`/`bcmp` calls on secret-key, MAC-tag, or padding verification paths (which use
  `subtle::ConstantTimeEq` / `ConstantTimeLess`; all 25 `memcmp`/`bcmp` relocations in `objdump -dr`
  are restricted to public suite/domain labels, wire header metadata, public
  `ReputationEvidenceRecord` comparisons, and `BTreeMap`/`BTreeSet` lookups on public DH keys and
  `session_salt`), and preserved volatile zeroization (`3,315` `store volatile` instructions across
  69 IR functions covering all `Zeroize`/`Drop` guards) at `--release`. Hardware timing, cache,
  power, and microarchitectural side-channel testing have NOT been performed.

**Data format:** the current protocol version is `1`. Messages, queue envelopes, and snapshots
(vault and evidence) of version `0` are rejected with `UnsupportedProtocolVersion`. There is no
migration.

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
  separation; conversation IDs enter the HKDF salt as a SHA-256 hash of their length-prefixed
  encoding, so IDs that differ only in trailing zero bytes give different keys); `hmac` + `sha2` (independent Encrypt-then-MAC HMAC-SHA256 in the opt-in research OTP module).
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
| **Static PSK (`StaticPskSession`)** | Opt-in `StaticPskXChaCha20Poly1305V0Exp` | Authenticated encryption with self-reflection rejection (`sender_id == local_id`), and replay rejection by a monotonic counter per peer session for as long as the receive state is kept. | **NO forward secrecy and NO post-compromise security.** Requires `SuitePolicy::allow_non_forward_secret == true` and cannot be negotiated as a downgrade from any FS suite. |

**Recreating a `StaticPskSession`, for example after a restart:**

- **Sending:** each instance draws a random 256-bit salt, sends it with every message, binds it in
  AAD, and uses it as HKDF input. Two instances with the same PSK, conversation ID, and local ID
  therefore use different keys and nonces. This depends on the caller's random number generator: if
  it repeats its output, the `(key, nonce)` pairs repeat too.
- **Receiving:** a session created with `StaticPskSession::new` has an empty receive state and
  accepts old messages again. Persist `StaticPskSession::receive_state` (peer salts and next
  counters, not secret) after each received message and recreate the session with
  `StaticPskSession::resume`. An older copy of that state re-admits the messages received since.
- A receiver keeps the state of at most `MAX_STATIC_PSK_PEER_SESSIONS = 1024` peer sessions and then
  refuses new ones with `PeerSessionLimitReached`. Continue with a new PSK.

**Lost messages in an `FsSession`:** a receiver can skip at most `MAX_SKIPPED_KEYS = 64` messages
and has to receive at least one message of every DH epoch. Otherwise it cannot decrypt anything the
peer sends later, and a new session has to be established. This also happens if a session makes a DH
step without having sent anything since the previous one, or if an initiator steps before its first
message. `OfflineQueue::peer_reaches_current_epoch` returns `false` in these cases; the ratchet itself
does not refuse the step. The ratchet has no message that repairs a session. Section 4 describes how
`OfflineQueue` avoids and reports the case where expired messages cause it. Messages lost on the
network after they left the queue are not detected unless the caller hands them back with
`OfflineQueue::requeue_front`.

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

- `VaultCompartment::purge_expired(now)` and `VaultCompartment::remove_message(id)` zeroize and remove
  **only** the per-message key, nonce, and ciphertext held inside the current in-process
  `VaultCompartment` instance. Neither erases the message from snapshots exported earlier or from
  copies elsewhere. Importing such a snapshot brings a removed message back, and so does restoring it
  into the same vault, except while it remembers a read `AfterRead` message as removed.
- `VaultCompartment::export_snapshot` / `import_snapshot` and `EvidenceLedger::export_snapshot` /
  `import_snapshot` encrypt each compartment under separate HKDF-SHA256 keys derived from
  `(backup_key, generation, suite, domain_label)` with distinct domain labels
  (`cipherrep.exp.comms.v0.vault-snapshot` vs. `cipherrep.exp.comms.v0.evidence-snapshot`),
  dispatching `XChaCha20-Poly1305` directly with the 192-bit random nonce or `AES-256-GCM` with
  per-export 192-bit nonce/salt extension (deriving both the 256-bit AES key and 96-bit GCM nonce
  from all 24 random nonce bytes to eliminate 96-bit random-nonce birthday bounds across stateless
  exports) and failing closed (`UnsupportedSuite`) on `StaticPsk` or unsupported suites
  (`W4-AUD-011`). Every `VaultCompartment` instance, new or restored, draws a random 256-bit salt
  that enters the derivation of its per-message storage keys and nonces, so vaults that share a
  master key do not repeat `(per_message_key, nonce)` pairs even if messages were stored after the
  last backup (`W4-AUD-001`); this depends on the caller's random number generator. The persisted
  monotonic `storage_counter` remains as a second measure. Vault snapshots skip already-expired conversational records before decryption during export (`export_now`) and before
  key derivation / AEAD sealing during restore (`W4-AUD-011`), enforce rollback detection
  (`generation < min_accepted_generation` -> `SnapshotRollbackRejected`), and serialize into
  exact-sized zero-reallocation `PlaintextBuf` buffers.
- `VaultCompartment::import_snapshot` restores messages with an empty evidence ledger. Restore
  evidence separately with `restore_evidence_from_snapshot`. It authenticates the evidence snapshot,
  checks the generation and record-count floors, and requires every live record to be present
  unchanged before replacing the ledger. A failed evidence restore leaves both compartments as
  they were when that call began. Keep the floors independently of the backups. After a restart
  the floors alone cannot establish which records were present before the restart.
- One snapshot holds at most 65,536 records and 16 MiB of encoded records. `store_message`,
  `EvidenceLedger::append`, and `record_evidence` enforce this on entry: a record that fits in no
  snapshot is refused with `PlaintextTooLarge` (also an evidence `domain_id` over 64 KiB), and one
  that no longer fits next to the stored records with `CompartmentFull`. Expired messages count until
  they are purged. The evidence ledger is append-only, so a full ledger stays full.
- `NoExpiry` messages and `AfterRead` messages that were never marked as read do not expire, so they
  can fill the vault until the caller removes some with `remove_message`. Until then every further
  message is refused, from all conversations. One message of almost 16 MiB is enough, and
  `store_message` has no lower limit per message or per peer. Callers that store what peers send have
  to set such limits themselves.
- `restore_messages_from_snapshot` keeps the earliest first-read time of a message known to the vault
  or the snapshot, also for `AfterRead` messages that already expired and left the vault (the most
  recent 65,536 distinct IDs, ordered by last update). While its entry is retained, an `AfterRead`
  message removed after it was read is not restored, even before its deadline. The vault keeps
  the message ID, sending time, and first-read time in memory after the key and content are gone.
  This history is absent from snapshots. After a restart, `import_snapshot` restores the read
  state stored in the snapshot, so a message read after the backup is unread again, and only
  `min_accepted_generation` can keep that snapshot out.
- `OfflineQueue` operates strictly inside the transport compartment (holding only encrypted
  `RatchetMessage` / `StaticPskMessage` wire envelopes, never plaintext or decryption keys),
  enforces authenticated `sent_at` consistency between `QueuedEnvelope` and its AEAD-bound wire
  header (`W4-AUD-002`), per-envelope ciphertext and sender ID caps (`PlaintextTooLarge`), bounded
  count and total byte capacity over ciphertexts and sender IDs (`QueueFull`, default 64 MiB),
  deduplication (`DuplicateMessageId`),
  `ZeroizeOnDrop` / `Drop` ciphertext wiping on dropped, rejected, or popped envelopes
  (`W4-AUD-010`), and pre-transmission pruning of expired `AfterSend` ciphertexts while preserving
  unread `AfterRead` and `NoExpiry` envelopes.
- Pruned ratchet messages leave gaps that the peer has to skip (section 3). `OfflineQueue` refuses
  further `AfterSend` ratchet messages with `RatchetAnchorRequired` once 32 positions depend on
  expiring envelopes, so that a message that does not expire while queued can follow. If the peer can
  no longer follow, `session_reset_required` returns `true` and ratchet messages are refused with
  `SessionResetRequired` until `discard_ratchet_session` is called for a new session. This assumes one
  queue per session and direction, that popped envelopes arrive or are handed back, and that messages
  sent around the queue arrive as well.
- A popped envelope that did not arrive goes back with `requeue_front`, under the same count, byte,
  and duplicate ID limits. The queue then corrects its record of what the peer received. If this
  happens before anything else is popped or queued, the queue is in the same state as before the pop.
  If the caller drops a failed envelope instead, the peer may be unable to follow without a signal.
  The queue remembers as many popped ratchet envelopes as it can hold (at least 1,024 and at most
  65,536); an older one that comes back can cause a reset that was avoidable.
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

Vault snapshots keep each message padded to its block size, so the snapshot length does not show the
exact length of a padded message or whether it was read. It does show the sum of all padded sizes.
Messages stored without padding contribute their exact length, and the retention type and the presence
of padding change the size of a record by a few bytes. A snapshot with one record, or two snapshots
that differ by one message, therefore reveal the size class of that message.

Padding does **not** conceal:
- message timing, cadence, or burst volume;
- sender/recipient network metadata or conversation participation;
- coarse message size classes across block boundaries;
- unencrypted wire header fields (`protocol_version`, `suite`, `sender_id`, `dh_public`, `epoch`, `prev_chain_len`, `counter`, `session_salt` (which links the messages of one static PSK session instance), `retention`, `sent_at`, `padding_block_size`) and snapshot envelope metadata (`domain`, `protocol_version`, `suite`, `generation`, `record_count`, `nonce`), which are authenticated in AAD rather than hidden.

## 6. Research-Only OTP Disclaimer (`experimental-otp-research`)

The `otp` module is compiled **only** when `--features experimental-otp-research` is explicitly
enabled (disabled by default). It is an **UNQUALIFIED research skeleton** demonstrating monotonic
zero-reuse pad offsets, fail-closed `KeyExhausted` handling, immediate consumed-slice zeroization,
full-capacity `PlaintextBuf` pad zeroization on all constructor error paths (`AUD-005`), and
independent Encrypt-then-MAC HMAC-SHA256 authentication. It is NOT suitable for operational
deployment due to the extreme key-distribution and zero-reuse failure modes inherent to one-time pads.

## 7. Known Gaps & Promotion Criteria

An in-tree deterministic SplitMix64 fuzz/stress qualification suite (`tests/fuzz_comms.rs`,
26,000+ iterations across snapshot wire parsing/mutations, padding validation, adversarial
`VaultCompartment::restore_evidence_from_snapshot` checks, interleaved `ReadLatches`
purge/remove/restore invariants, and interleaved `FsSession` / `OfflineQueue` / `VaultCompartment` /
restart / `EvidenceLedger` invariants across both `XChaCha20-Poly1305` and `AES-256-GCM`) and
targeted qualification tests (`tests/snapshot_queue_tests.rs`, plus `ReadLatches` compaction and
capacity-eviction property tests in `src/retention.rs`) exercise expiry across restart, backup
rollback detection, offline queues, and clock uncertainty. The crate remains strictly
`experimental-unqualified`.

Before any portion of this experimental crate could be considered for promotion out of
`experimental/`:

1. Formal resolution of owner gate `D3` (and related `D4`/`D5` wire/privacy decisions) via accepted ADRs.
2. Independent external cryptographic design and implementation audit.
3. Cross-language normative wire encoding and interoperability test vectors (`M3`).
4. Continuous coverage-guided fuzzing (e.g., `cargo-fuzz` / libFuzzer) over wire parsing, padding,
   snapshot decoding, and ratchet state transitions.
5. Runtime statistical timing evaluation (e.g., `dudect`) on target deployment architectures.
