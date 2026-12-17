# Security Status — `cipherrep-comms` (`CR-COM-001`)

> **Qualification Status:** `experimental-unqualified`
> **Production Readiness:** **NOT READY FOR PRODUCTION.** Do not deploy to protect live users or
> sensitive assets prior to independent cryptographic assessment and resolution of owner gate `D3`.

## 1. Independent Audit Status

- **Code audit:** NONE (internal engineering verification and automated tests only).
- **Protocol formal verification:** NONE.
- **Side-channel hardware testing:** Static release assembly inspection confirmed zero division
  instructions (`div`/`idiv`) in padding/MAC helpers and preserved `zeroize` calls at `--release`,
  but hardware timing, cache, power, and microarchitectural side-channel testing have NOT been
  performed.

## 2. Cryptographic Construction Summary

No custom cryptographic primitives are implemented. All cryptographic operations use established
MIT/Apache-2.0/BSD-3-Clause Rust crates (exact versions and licenses pinned in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)):

- **AEAD:** `chacha20poly1305` (XChaCha20-Poly1305, 192-bit nonce) and `aes-gcm` (AES-256-GCM, 96-bit nonce).
- **Key Agreement:** `x25519-dalek` (X25519 with `zeroize` and `static_secrets`, rejecting all-zero
  public keys and non-contributory RFC 7748 low-order points fail-closed).
- **Key Derivation & MAC:** `hkdf` + `sha2` (HKDF-SHA256 with `cipherrep.exp.comms.v0.*` domain
  separation); `hmac` + `sha2` (independent Encrypt-then-MAC HMAC-SHA256 in the opt-in research OTP module).
- **Memory & Comparison Hygiene:** `zeroize` (`Zeroize`, `ZeroizeOnDrop`, `Zeroizing`), `subtle`
  (`ConstantTimeEq`, `ConstantTimeLess`, `Choice`), `#![forbid(unsafe_code)]`,
  `[profile.release] overflow-checks = true`, and redacted `Debug` on all secret-bearing types.

## 3. Forward Secrecy vs. Post-Compromise Security

Per `CR-COM-001`, callers MUST distinguish between these two properties:

| Property | Provided By | Guarantee | Limitation |
|---|---|---|---|
| **Forward Secrecy (FS)** | Symmetric chain ratcheting (`KDF_CK`) + immediate key zeroization | Compromise of live state at message `N` does not yield keys for already-consumed messages `0..N-1`. | Does not protect messages whose keys remain buffered in `skipped_keys` (bounded to `MAX_SKIPPED_KEYS = 64`) or copies persisted outside the session. |
| **Post-Compromise Security (PCS)** | Fresh X25519 DH ratchet exchange (`FsSession::ratchet_dh_step` or bidirectional reply) | After a passive state compromise, completing an unintercepted fresh X25519 DH exchange heals subsequent epochs against the old compromised state. | Does NOT heal against an active persistent MITM or ongoing endpoint compromise; unilateral symmetric ratcheting alone does NOT provide PCS. |
| **Static PSK (`StaticPskSession`)** | Opt-in `StaticPskXChaCha20Poly1305V0Exp` | Authenticated encryption with monotonic counter replay rejection. | **NO forward secrecy and NO post-compromise security.** Requires `SuitePolicy::allow_non_forward_secret == true` and cannot be negotiated as a downgrade from any FS suite. |

## 4. Authenticated Retention & Local-Only Erasure Limits

`VaultCompartment` binds `RetentionPolicy` (`NoExpiry`, `AfterSend`, `AfterRead`) into AEAD
associated data (AAD) so tampering with TTL metadata fails authentication, and enforces strict
type-level and storage-compartment separation between expiring conversational messages and
immutable `ReputationEvidenceRecord`s in `EvidenceLedger`.

**Explicit local-only erasure limitations:**

- `VaultCompartment::purge_expired(now)` zeroizes and removes **only** the per-message key, nonce,
  and ciphertext held inside the current in-process `VaultCompartment` instance.
- Local purging **cannot** guarantee:
  - deletion on remote peer devices or intermediaries;
  - removal from OS swap/pagefiles, hibernation images, or kernel crash/core dumps;
  - physical erasure from SSD wear-leveling blocks, copy-on-write filesystems, or filesystem journals;
  - removal from third-party device backups, cloud sync snapshots, screenshots, or manual transcription.
- Callers must never present expiring messaging as guaranteed remote deletion or forensic-grade physical destruction.

## 5. Metadata Leakage & Padding Limits

Optional block padding (`pad_to_block` / `unpad_checked`, power-of-two block sizes from 16 to
65,536 bytes) reduces exact plaintext-length leakage to block-size granularity and validates
padding in constant time after AEAD authentication.

Padding does **not** conceal:
- message timing, cadence, or burst volume;
- sender/recipient network metadata or conversation participation;
- coarse message size classes across block boundaries;
- unencrypted wire header fields (`protocol_version`, `suite`, `sender_id`, `dh_public`, `epoch`, `counter`, `retention`, `padding_block_size`), which are authenticated in AAD rather than hidden.

## 6. Research-Only OTP Disclaimer (`experimental-otp-research`)

The `otp` module is compiled **only** when `--features experimental-otp-research` is explicitly
enabled (disabled by default). It is an **UNQUALIFIED research skeleton** demonstrating monotonic
zero-reuse pad offsets, fail-closed `KeyExhausted` handling, immediate consumed-slice zeroization,
and independent Encrypt-then-MAC HMAC-SHA256 authentication. It is NOT suitable for operational
deployment due to the extreme key-distribution and zero-reuse failure modes inherent to one-time pads.

## 7. Known Gaps & Promotion Criteria

Before any portion of this experimental crate could be considered for promotion out of
`experimental/`:

1. Formal resolution of owner gate `D3` (and related `D4`/`D5` wire/privacy decisions) via accepted ADRs.
2. Independent external cryptographic design and implementation audit.
3. Cross-language normative wire encoding and interoperability test vectors (`M3`).
4. Fuzzing (e.g., `cargo-fuzz` / libFuzzer) over header parsing, padding, and ratchet state transitions.
5. Runtime statistical timing evaluation (e.g., `dudect`) on target deployment architectures.
