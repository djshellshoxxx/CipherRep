//! Authenticated encrypted compartment snapshots, expiry across restart, and backup rollback protection (`CR-COM-001`).
//!
//! ## Strict Compartment & Domain Separation
//!
//! Conversational vault snapshots ([`EncryptedVaultSnapshot`]) and immutable reputation evidence
//! ledger snapshots ([`EncryptedEvidenceSnapshot`]) are separated at three independent layers:
//!
//! 1. **Type level:** Two distinct envelope structs and report structs so callers cannot accidentally
//!    interchange vault backups and evidence backups.
//! 2. **Wire framing:** Canonical byte serialization prefixes each envelope with its explicit
//!    compartment domain string ([`VAULT_SNAPSHOT_DOMAIN`] vs. [`EVIDENCE_SNAPSHOT_DOMAIN`]);
//!    cross-compartment deserialization fails closed with [`CommsError::SnapshotDomainMismatch`].
//! 3. **Cryptographic separation:** Purpose-specific 256-bit backup keys are derived via HKDF-SHA256
//!    binding `(backup_key, generation, suite, domain_label)` and encrypted with XChaCha20-Poly1305
//!    (192-bit random nonce, avoiding 96-bit random-nonce collision bounds across stateless exports)
//!    with `(domain_label, protocol_version, suite, generation, record_count)` authenticated in AAD.
//!
//! ## Expiry Across Restart & Rollback Protection
//!
//! - [`VaultCompartment::import_snapshot`] enforces `snapshot.generation >= min_accepted_generation`
//!   ([`CommsError::SnapshotRollbackRejected`]), re-seals messages into heap-pinned
//!   `Box<StoredMessage>` entries (`AUD-003`), and **immediately runs `purge_expired(restore_now)`**
//!   before returning to callers so messages that expired while offline or restarting are zeroized
//!   and purged immediately.
//! - [`EvidenceLedger::import_snapshot`] enforces both generation rollback rejection and
//!   append-only record-count monotonicity (`record_count >= min_record_count`) with NO expiry
//!   clock, proving that restoring an older or purged vault snapshot can never expire, truncate,
//!   or modify immutable reputation evidence records.
//!
//! ## Size limits and visible metadata
//!
//! One snapshot holds at most [`MAX_SNAPSHOT_RECORDS`] records and [`MAX_SNAPSHOT_PAYLOAD_LEN`]
//! encoded bytes. Both compartments enforce these limits when a record is added.
//!
//! Messages stored with a padding block size stay padded inside the payload. The holder of a
//! snapshot still sees the suite, the generation, the record count and the total length, which is
//! the sum of the padded message sizes, the exact sizes of messages stored without padding, and
//! the size of each record's retention and padding fields.

use core::fmt;
use std::collections::BTreeSet;

use hkdf::Hkdf;
use rand_core::CryptoRngCore;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::aead::{
    AES_GCM_NONCE_LEN, IntoBoxedSecretKey, MAX_PLAINTEXT_LEN, PlaintextBuf, SecretKey, TAG_LEN,
    XCHACHA_NONCE_LEN, aead_decrypt, aead_encrypt, unpad_checked, validate_block_size,
};
use crate::error::CommsError;
use crate::retention::{
    EvidenceId, EvidenceLedger, MessageId, ReputationEvidenceRecord, RestoredMessageInput,
    RetentionPolicy, VaultCompartment,
};
use crate::suite::{CommSuite, PROTOCOL_VERSION, hkdf_labels};

/// Canonical domain label for encrypted conversational vault snapshots.
pub const VAULT_SNAPSHOT_DOMAIN: &str = "cipherrep.exp.comms.v0.vault-snapshot";
/// Canonical domain label for encrypted immutable evidence ledger snapshots.
pub const EVIDENCE_SNAPSHOT_DOMAIN: &str = "cipherrep.exp.comms.v0.evidence-snapshot";
/// Maximum number of records accepted in a single snapshot (DoS bound).
///
/// [`VaultCompartment`] and [`EvidenceLedger`] enforce this limit when a record is added, so
/// neither can grow into a state that [`VaultCompartment::export_snapshot`] or
/// [`EvidenceLedger::export_snapshot`] refuses.
pub const MAX_SNAPSHOT_RECORDS: usize = 65_536;
/// Maximum encoded size in bytes of all records in a single snapshot (16 MiB), enforced when a
/// record is added like [`MAX_SNAPSHOT_RECORDS`].
pub const MAX_SNAPSHOT_PAYLOAD_LEN: usize = MAX_PLAINTEXT_LEN;
/// Maximum encrypted snapshot ciphertext length in bytes (16 MiB payload + 16-byte Poly1305 tag).
const MAX_SNAPSHOT_CIPHERTEXT_LEN: usize = MAX_SNAPSHOT_PAYLOAD_LEN + TAG_LEN;
/// Maximum length of an evidence record's `domain_id` string in bytes (64 KiB).
const MAX_EVIDENCE_DOMAIN_LEN: usize = 65_536;
/// Vault payload header: `storage_counter` (8) + `record_count` (8).
pub(crate) const VAULT_PAYLOAD_HEADER_LEN: usize = 16;
/// Evidence payload header: `record_count` (8).
pub(crate) const EVIDENCE_PAYLOAD_HEADER_LEN: usize = 8;

/// Encoded size of one vault record whose stored body (padded plaintext) is `body_len` bytes.
///
/// Independent of the read state, so marking a message as read never changes the snapshot size.
pub(crate) fn vault_record_len(
    retention: RetentionPolicy,
    padding_block_size: Option<usize>,
    body_len: usize,
) -> usize {
    let retention_len = retention.to_canonical_bytes().len();
    let pad_len: usize = if padding_block_size.is_some() { 5 } else { 1 };
    // id, sent_at, read flag and read_at, retention length, body length.
    (16usize + 8 + 9 + 1 + 4)
        .saturating_add(retention_len)
        .saturating_add(pad_len)
        .saturating_add(body_len)
}

/// Encoded size of one evidence record, rejecting an oversized `domain_id`.
pub(crate) fn evidence_record_len(record: &ReputationEvidenceRecord) -> Result<usize, CommsError> {
    if record.domain_id.len() > MAX_EVIDENCE_DOMAIN_LEN {
        return Err(CommsError::PlaintextTooLarge);
    }
    // evidence_id, recorded_at, domain_id length, payload_digest, opaque_payload length.
    Ok((16usize + 8 + 4 + 32 + 4)
        .saturating_add(record.domain_id.len())
        .saturating_add(record.opaque_payload.len()))
}

/// Checks that a compartment holding `stored_records` records of `stored_len` encoded bytes stays
/// exportable after adding one of `record_len` bytes, and returns the new encoded total.
///
/// A record too large for any snapshot is [`CommsError::PlaintextTooLarge`]; one that only fails
/// because of what is already stored is [`CommsError::CompartmentFull`].
pub(crate) fn admit_record(
    header_len: usize,
    stored_records: usize,
    stored_len: usize,
    record_len: usize,
) -> Result<usize, CommsError> {
    let capacity = MAX_SNAPSHOT_PAYLOAD_LEN - header_len;
    if record_len > capacity {
        return Err(CommsError::PlaintextTooLarge);
    }
    let total = stored_len.saturating_add(record_len);
    if stored_records >= MAX_SNAPSHOT_RECORDS || total > capacity {
        return Err(CommsError::CompartmentFull);
    }
    Ok(total)
}

/// Summary returned by [`VaultCompartment::import_snapshot`] and
/// [`VaultCompartment::restore_messages_from_snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultRestoreReport {
    /// Authenticated generation counter of the restored vault snapshot.
    pub generation: u64,
    /// Number of non-expired conversational messages remaining in the restored vault.
    pub restored_count: usize,
    /// Number of conversational messages purged during restore, because they expired or because
    /// [`VaultCompartment::remove_message`] removed them after they were read.
    pub purged_on_restore: usize,
}

/// Summary returned by [`EvidenceLedger::import_snapshot`],
/// [`EvidenceLedger::restore_monotonic_from_snapshot`] and
/// [`VaultCompartment::restore_evidence_from_snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceRestoreReport {
    /// Authenticated generation counter of the restored evidence snapshot.
    pub generation: u64,
    /// Number of immutable reputation evidence records restored.
    pub restored_count: usize,
}

/// Authenticated, domain-separated encrypted backup snapshot for [`VaultCompartment`].
///
/// Encrypted with XChaCha20-Poly1305 (192-bit random nonce) under a purpose-specific HKDF-SHA256
/// key derived from `(backup_key, generation, suite, VAULT_SNAPSHOT_DOMAIN)`.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedVaultSnapshot {
    /// Snapshot compartment domain label (must equal [`VAULT_SNAPSHOT_DOMAIN`]).
    pub domain: String,
    /// Experimental protocol version (must equal [`PROTOCOL_VERSION`]).
    pub protocol_version: u16,
    /// Authenticated suite metadata bound into HKDF derivation and AEAD AAD.
    pub suite: CommSuite,
    /// Monotonic backup generation counter for rollback detection.
    pub generation: u64,
    /// Authenticated number of conversational message records in this snapshot.
    pub record_count: u64,
    /// 192-bit random XChaCha20-Poly1305 nonce.
    pub nonce: [u8; XCHACHA_NONCE_LEN],
    /// XChaCha20-Poly1305 ciphertext including 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
}

impl EncryptedVaultSnapshot {
    /// Serializes this encrypted vault snapshot into canonical length-prefixed wire bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CommsError> {
        serialize_snapshot_wire(
            &self.domain,
            VAULT_SNAPSHOT_DOMAIN,
            self.protocol_version,
            self.suite,
            self.generation,
            self.record_count,
            &self.nonce,
            &self.ciphertext,
        )
    }

    /// Parses canonical wire bytes into an [`EncryptedVaultSnapshot`] fail-closed.
    ///
    /// Rejects evidence snapshots or any foreign domain with [`CommsError::SnapshotDomainMismatch`],
    /// unknown versions with [`CommsError::UnsupportedProtocolVersion`], plaintext suite IDs with
    /// [`CommsError::PlaintextFallbackForbidden`], and truncated/trailing frames with
    /// [`CommsError::InvalidSnapshot`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CommsError> {
        let parsed = parse_snapshot_wire(bytes, VAULT_SNAPSHOT_DOMAIN)?;
        Ok(Self {
            domain: parsed.domain,
            protocol_version: parsed.protocol_version,
            suite: parsed.suite,
            generation: parsed.generation,
            record_count: parsed.record_count,
            nonce: parsed.nonce,
            ciphertext: parsed.ciphertext,
        })
    }
}

impl fmt::Debug for EncryptedVaultSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedVaultSnapshot")
            .field("domain", &self.domain)
            .field("protocol_version", &self.protocol_version)
            .field("suite", &self.suite)
            .field("generation", &self.generation)
            .field("record_count", &self.record_count)
            .field("ciphertext_len", &self.ciphertext.len())
            .field("ciphertext", &"[REDACTED]")
            .finish()
    }
}

/// Authenticated, domain-separated encrypted backup snapshot for [`EvidenceLedger`].
///
/// Strictly separated at the type, wire-domain, HKDF-key, and AEAD-AAD levels from
/// [`EncryptedVaultSnapshot`].
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedEvidenceSnapshot {
    /// Snapshot compartment domain label (must equal [`EVIDENCE_SNAPSHOT_DOMAIN`]).
    pub domain: String,
    /// Experimental protocol version (must equal [`PROTOCOL_VERSION`]).
    pub protocol_version: u16,
    /// Authenticated suite metadata bound into HKDF derivation and AEAD AAD.
    pub suite: CommSuite,
    /// Monotonic backup generation counter for rollback detection.
    pub generation: u64,
    /// Authenticated number of immutable reputation evidence records in this snapshot.
    pub record_count: u64,
    /// 192-bit random XChaCha20-Poly1305 nonce.
    pub nonce: [u8; XCHACHA_NONCE_LEN],
    /// XChaCha20-Poly1305 ciphertext including 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
}

impl EncryptedEvidenceSnapshot {
    /// Serializes this encrypted evidence snapshot into canonical length-prefixed wire bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CommsError> {
        serialize_snapshot_wire(
            &self.domain,
            EVIDENCE_SNAPSHOT_DOMAIN,
            self.protocol_version,
            self.suite,
            self.generation,
            self.record_count,
            &self.nonce,
            &self.ciphertext,
        )
    }

    /// Parses canonical wire bytes into an [`EncryptedEvidenceSnapshot`] fail-closed.
    ///
    /// Rejects vault snapshots or any foreign domain with [`CommsError::SnapshotDomainMismatch`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CommsError> {
        let parsed = parse_snapshot_wire(bytes, EVIDENCE_SNAPSHOT_DOMAIN)?;
        Ok(Self {
            domain: parsed.domain,
            protocol_version: parsed.protocol_version,
            suite: parsed.suite,
            generation: parsed.generation,
            record_count: parsed.record_count,
            nonce: parsed.nonce,
            ciphertext: parsed.ciphertext,
        })
    }
}

impl fmt::Debug for EncryptedEvidenceSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedEvidenceSnapshot")
            .field("domain", &self.domain)
            .field("protocol_version", &self.protocol_version)
            .field("suite", &self.suite)
            .field("generation", &self.generation)
            .field("record_count", &self.record_count)
            .field("ciphertext_len", &self.ciphertext.len())
            .field("ciphertext", &"[REDACTED]")
            .finish()
    }
}

struct ParsedWireSnapshot {
    domain: String,
    protocol_version: u16,
    suite: CommSuite,
    generation: u64,
    record_count: u64,
    nonce: [u8; XCHACHA_NONCE_LEN],
    ciphertext: Vec<u8>,
}

/// Bounds-checked cursor over an immutable byte slice (zero panics, zero indexing).
struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], CommsError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(CommsError::InvalidSnapshot)?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or(CommsError::InvalidSnapshot)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, CommsError> {
        let bytes = self.read_bytes(1)?;
        bytes.first().copied().ok_or(CommsError::InvalidSnapshot)
    }

    fn read_u16_be(&mut self) -> Result<u16, CommsError> {
        let arr: [u8; 2] = self
            .read_bytes(2)?
            .try_into()
            .map_err(|_| CommsError::InvalidSnapshot)?;
        Ok(u16::from_be_bytes(arr))
    }

    fn read_u32_be(&mut self) -> Result<u32, CommsError> {
        let arr: [u8; 4] = self
            .read_bytes(4)?
            .try_into()
            .map_err(|_| CommsError::InvalidSnapshot)?;
        Ok(u32::from_be_bytes(arr))
    }

    fn read_u64_be(&mut self) -> Result<u64, CommsError> {
        let arr: [u8; 8] = self
            .read_bytes(8)?
            .try_into()
            .map_err(|_| CommsError::InvalidSnapshot)?;
        Ok(u64::from_be_bytes(arr))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], CommsError> {
        self.read_bytes(N)?
            .try_into()
            .map_err(|_| CommsError::InvalidSnapshot)
    }

    fn finish_exact(&self) -> Result<(), CommsError> {
        if self.pos != self.data.len() {
            return Err(CommsError::InvalidSnapshot);
        }
        Ok(())
    }
}

/// Bounds-checked fixed-capacity cursor writing into a preallocated [`PlaintextBuf`] slice
/// so plaintext serialization performs zero heap reallocations.
struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn write_bytes(&mut self, src: &[u8]) -> Result<(), CommsError> {
        let end = self
            .pos
            .checked_add(src.len())
            .ok_or(CommsError::PlaintextTooLarge)?;
        let dst = self
            .buf
            .get_mut(self.pos..end)
            .ok_or(CommsError::InvalidSnapshot)?;
        dst.copy_from_slice(src);
        self.pos = end;
        Ok(())
    }

    fn write_u8(&mut self, v: u8) -> Result<(), CommsError> {
        self.write_bytes(&[v])
    }

    fn write_u32_be(&mut self, v: u32) -> Result<(), CommsError> {
        self.write_bytes(&v.to_be_bytes())
    }

    fn write_u64_be(&mut self, v: u64) -> Result<(), CommsError> {
        self.write_bytes(&v.to_be_bytes())
    }

    fn finish_exact(&self) -> Result<(), CommsError> {
        if self.pos != self.buf.len() {
            return Err(CommsError::InvalidSnapshot);
        }
        Ok(())
    }
}

/// Ensures `suite` is supported by authenticated backup snapshot AEAD (`W4-AUD-011`).
///
/// Only forward-secret AEAD suites (`XChaCha20-Poly1305` and `AES-256-GCM`) are permitted;
/// non-forward-secret `StaticPsk` fails closed with [`CommsError::UnsupportedSuite`].
fn validate_snapshot_suite(suite: CommSuite) -> Result<(), CommsError> {
    match suite {
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp
        | CommSuite::Aes256GcmX25519HkdfSha256V0Exp => Ok(()),
        CommSuite::StaticPskXChaCha20Poly1305V0Exp => Err(CommsError::UnsupportedSuite),
    }
}

/// Derives a purpose-specific 256-bit backup encryption key (and, for `AES-256-GCM`, a
/// per-export 96-bit nonce bound to the 192-bit random snapshot nonce salt) via HKDF-SHA256
/// directly into caller-provided out-parameters (avoiding `sret` key stack copies, `W4-AUD-003`).
fn derive_snapshot_key_into(
    backup_key: &SecretKey,
    domain_label: &'static [u8],
    generation: u64,
    suite: CommSuite,
    nonce_salt: Option<&[u8; XCHACHA_NONCE_LEN]>,
    out_key: &mut SecretKey,
    mut out_aes_nonce: Option<&mut Zeroizing<[u8; AES_GCM_NONCE_LEN]>>,
) -> Result<(), CommsError> {
    out_key.zeroize();
    if let Some(ref mut aes_nonce) = out_aes_nonce {
        aes_nonce.zeroize();
    }
    if backup_key.is_all_zero() {
        return Err(CommsError::WeakOrLowOrderKey);
    }
    validate_snapshot_suite(suite)?;

    let hk = match nonce_salt {
        Some(nonce_bytes) => {
            let mut salt = Zeroizing::new([0u8; 10 + XCHACHA_NONCE_LEN]);
            let gen_slot = salt.get_mut(0..8).ok_or(CommsError::KeyDerivationFailed)?;
            gen_slot.copy_from_slice(&generation.to_be_bytes());
            let suite_slot = salt.get_mut(8..10).ok_or(CommsError::KeyDerivationFailed)?;
            suite_slot.copy_from_slice(&suite.wire_id().to_be_bytes());
            let nonce_slot = salt
                .get_mut(10..10 + XCHACHA_NONCE_LEN)
                .ok_or(CommsError::KeyDerivationFailed)?;
            nonce_slot.copy_from_slice(nonce_bytes);
            Hkdf::<Sha256>::new(Some(salt.as_slice()), backup_key.as_bytes())
        }
        None => {
            let mut salt = Zeroizing::new([0u8; 10]);
            let gen_slot = salt.get_mut(0..8).ok_or(CommsError::KeyDerivationFailed)?;
            gen_slot.copy_from_slice(&generation.to_be_bytes());
            let suite_slot = salt.get_mut(8..10).ok_or(CommsError::KeyDerivationFailed)?;
            suite_slot.copy_from_slice(&suite.wire_id().to_be_bytes());
            Hkdf::<Sha256>::new(Some(salt.as_slice()), backup_key.as_bytes())
        }
    };

    if let Err(err) = out_key.try_write_in_place(|dst| {
        hk.expand(domain_label, dst)
            .map_err(|_| CommsError::KeyDerivationFailed)
    }) {
        if let Some(aes_nonce) = out_aes_nonce {
            aes_nonce.zeroize();
        }
        return Err(err);
    }
    if let Some(aes_nonce) = out_aes_nonce.as_deref_mut()
        && hk
            .expand_multi_info(&[domain_label, b".aes256gcm-nonce"], aes_nonce.as_mut())
            .is_err()
    {
        out_key.zeroize();
        aes_nonce.zeroize();
        return Err(CommsError::KeyDerivationFailed);
    }
    if out_key.is_all_zero() {
        out_key.zeroize();
        if let Some(aes_nonce) = out_aes_nonce {
            aes_nonce.zeroize();
        }
        return Err(CommsError::KeyDerivationFailed);
    }
    Ok(())
}

/// Seals a snapshot payload using the exact AEAD primitive selected by `suite` (`W4-AUD-011`)
/// with heap-pinned derived key storage (`W4-AUD-003`).
///
/// - `XChaCha20Poly1305X25519HkdfSha256V0Exp`: encrypts directly with XChaCha20-Poly1305 and the
///   192-bit random `nonce`.
/// - `Aes256GcmX25519HkdfSha256V0Exp`: binds the 192-bit random `nonce` into HKDF salt to derive
///   a fresh per-export 256-bit AES-GCM key and 96-bit nonce, avoiding 96-bit random-nonce
///   birthday collisions across stateless exports while authenticating all 24 nonce bytes.
fn seal_snapshot_payload(
    backup_key: &SecretKey,
    domain_label: &'static [u8],
    generation: u64,
    suite: CommSuite,
    nonce: &[u8; XCHACHA_NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CommsError> {
    validate_snapshot_suite(suite)?;
    let mut snapshot_key = SecretKey::new_boxed_zeroed();
    match suite {
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp => {
            derive_snapshot_key_into(
                backup_key,
                domain_label,
                generation,
                suite,
                None,
                &mut snapshot_key,
                None,
            )?;
            aead_encrypt(suite, &snapshot_key, nonce, plaintext, aad)
        }
        CommSuite::Aes256GcmX25519HkdfSha256V0Exp => {
            let mut gcm_nonce = Zeroizing::new([0u8; AES_GCM_NONCE_LEN]);
            derive_snapshot_key_into(
                backup_key,
                domain_label,
                generation,
                suite,
                Some(nonce),
                &mut snapshot_key,
                Some(&mut gcm_nonce),
            )?;
            aead_encrypt(suite, &snapshot_key, gcm_nonce.as_slice(), plaintext, aad)
        }
        CommSuite::StaticPskXChaCha20Poly1305V0Exp => Err(CommsError::UnsupportedSuite),
    }
}

/// Authenticates and opens a snapshot payload using the exact AEAD primitive selected by `suite`
/// (`W4-AUD-011`) with heap-pinned derived key storage (`W4-AUD-003`).
fn open_snapshot_payload(
    backup_key: &SecretKey,
    domain_label: &'static [u8],
    generation: u64,
    suite: CommSuite,
    nonce: &[u8; XCHACHA_NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<PlaintextBuf, CommsError> {
    validate_snapshot_suite(suite)?;
    let mut snapshot_key = SecretKey::new_boxed_zeroed();
    match suite {
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp => {
            derive_snapshot_key_into(
                backup_key,
                domain_label,
                generation,
                suite,
                None,
                &mut snapshot_key,
                None,
            )?;
            aead_decrypt(suite, &snapshot_key, nonce, ciphertext, aad)
        }
        CommSuite::Aes256GcmX25519HkdfSha256V0Exp => {
            let mut gcm_nonce = Zeroizing::new([0u8; AES_GCM_NONCE_LEN]);
            derive_snapshot_key_into(
                backup_key,
                domain_label,
                generation,
                suite,
                Some(nonce),
                &mut snapshot_key,
                Some(&mut gcm_nonce),
            )?;
            aead_decrypt(suite, &snapshot_key, gcm_nonce.as_slice(), ciphertext, aad)
        }
        CommSuite::StaticPskXChaCha20Poly1305V0Exp => Err(CommsError::UnsupportedSuite),
    }
}

/// Constructs canonical AEAD associated data authenticating domain label, protocol version,
/// suite identifier, generation counter, and record count.
fn build_snapshot_aad(
    domain_label: &'static [u8],
    protocol_version: u16,
    suite: CommSuite,
    generation: u64,
    record_count: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(domain_label.len() + 1 + 2 + 2 + 8 + 8);
    aad.extend_from_slice(domain_label);
    aad.push(0u8);
    aad.extend_from_slice(&protocol_version.to_be_bytes());
    aad.extend_from_slice(&suite.wire_id().to_be_bytes());
    aad.extend_from_slice(&generation.to_be_bytes());
    aad.extend_from_slice(&record_count.to_be_bytes());
    aad
}

#[allow(clippy::too_many_arguments)]
fn serialize_snapshot_wire(
    domain: &str,
    expected_domain: &'static str,
    protocol_version: u16,
    suite: CommSuite,
    generation: u64,
    record_count: u64,
    nonce: &[u8; XCHACHA_NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CommsError> {
    if domain != expected_domain {
        return Err(CommsError::SnapshotDomainMismatch);
    }
    if protocol_version != PROTOCOL_VERSION {
        return Err(CommsError::UnsupportedProtocolVersion);
    }
    validate_snapshot_suite(suite)?;
    if record_count > MAX_SNAPSHOT_RECORDS as u64 {
        return Err(CommsError::InvalidSnapshot);
    }
    if ciphertext.len() < TAG_LEN || ciphertext.len() > MAX_SNAPSHOT_CIPHERTEXT_LEN {
        return Err(CommsError::InvalidSnapshot);
    }

    let domain_bytes = domain.as_bytes();
    let domain_len = u16::try_from(domain_bytes.len()).map_err(|_| CommsError::InvalidSnapshot)?;
    let ct_len = u32::try_from(ciphertext.len()).map_err(|_| CommsError::InvalidSnapshot)?;

    let total_len = 2usize
        .checked_add(domain_bytes.len())
        .and_then(|n| n.checked_add(2 + 2 + 8 + 8 + XCHACHA_NONCE_LEN + 4))
        .and_then(|n| n.checked_add(ciphertext.len()))
        .ok_or(CommsError::PlaintextTooLarge)?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&domain_len.to_be_bytes());
    out.extend_from_slice(domain_bytes);
    out.extend_from_slice(&protocol_version.to_be_bytes());
    out.extend_from_slice(&suite.wire_id().to_be_bytes());
    out.extend_from_slice(&generation.to_be_bytes());
    out.extend_from_slice(&record_count.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct_len.to_be_bytes());
    out.extend_from_slice(ciphertext);
    Ok(out)
}

fn parse_snapshot_wire(
    bytes: &[u8],
    expected_domain: &'static str,
) -> Result<ParsedWireSnapshot, CommsError> {
    let mut reader = SliceReader::new(bytes);
    let domain_len = usize::from(reader.read_u16_be()?);
    let domain_bytes = reader.read_bytes(domain_len)?;
    let domain_str = core::str::from_utf8(domain_bytes).map_err(|_| CommsError::InvalidSnapshot)?;
    if domain_str != expected_domain {
        return Err(CommsError::SnapshotDomainMismatch);
    }

    let protocol_version = reader.read_u16_be()?;
    if protocol_version != PROTOCOL_VERSION {
        return Err(CommsError::UnsupportedProtocolVersion);
    }

    let suite_wire_id = reader.read_u16_be()?;
    let suite = CommSuite::from_wire_id(suite_wire_id)?;
    validate_snapshot_suite(suite)?;
    let generation = reader.read_u64_be()?;
    let record_count = reader.read_u64_be()?;
    if record_count > MAX_SNAPSHOT_RECORDS as u64 {
        return Err(CommsError::InvalidSnapshot);
    }

    let nonce = reader.read_array::<XCHACHA_NONCE_LEN>()?;
    let ct_len_u32 = reader.read_u32_be()?;
    let ct_len = usize::try_from(ct_len_u32).map_err(|_| CommsError::InvalidSnapshot)?;
    if !(TAG_LEN..=MAX_SNAPSHOT_CIPHERTEXT_LEN).contains(&ct_len) {
        return Err(CommsError::InvalidSnapshot);
    }
    let ciphertext = reader.read_bytes(ct_len)?.to_vec();
    reader.finish_exact()?;

    Ok(ParsedWireSnapshot {
        domain: domain_str.to_string(),
        protocol_version,
        suite,
        generation,
        record_count,
        nonce,
        ciphertext,
    })
}

/// Decoded authenticated vault snapshot payload carrying the persisted monotonic storage counter
/// alongside borrowed record slices.
struct DecodedVaultPayload<'a> {
    storage_counter: u64,
    records: Vec<RestoredMessageInput<'a>>,
}

/// Parses authenticated vault snapshot plaintext directly as borrowed slices from `plaintext`
/// without copying sensitive payload bytes into unzeroized heap vectors.
fn decode_vault_records<'a>(
    plaintext: &'a PlaintextBuf,
    expected_record_count: u64,
) -> Result<DecodedVaultPayload<'a>, CommsError> {
    let mut reader = SliceReader::new(plaintext.as_slice());
    let storage_counter = reader.read_u64_be()?;
    let inner_count = reader.read_u64_be()?;
    if inner_count != expected_record_count
        || inner_count > MAX_SNAPSHOT_RECORDS as u64
        || storage_counter < inner_count
    {
        return Err(CommsError::InvalidSnapshot);
    }

    let count_usize = usize::try_from(inner_count).map_err(|_| CommsError::InvalidSnapshot)?;
    let mut decoded = Vec::with_capacity(count_usize);
    let mut seen_ids = BTreeSet::new();

    for _ in 0..count_usize {
        let id = MessageId(reader.read_array::<16>()?);
        if !seen_ids.insert(id) {
            return Err(CommsError::InvalidSnapshot);
        }
        let sent_at = reader.read_u64_be()?;
        let read_at = match (reader.read_u8()?, reader.read_u64_be()?) {
            (0, 0) => None,
            (1, ts) if ts >= sent_at => Some(ts),
            _ => return Err(CommsError::InvalidSnapshot),
        };

        let retention_len = usize::from(reader.read_u8()?);
        let retention_bytes = reader.read_bytes(retention_len)?;
        let retention = RetentionPolicy::from_canonical_bytes(retention_bytes)?;

        let has_padding = reader.read_u8()?;
        let padding_block_size = match has_padding {
            0 => None,
            1 => {
                let bs_u32 = reader.read_u32_be()?;
                let bs = usize::try_from(bs_u32).map_err(|_| CommsError::InvalidBlockSize)?;
                validate_block_size(bs)?;
                Some(bs)
            }
            _ => return Err(CommsError::InvalidSnapshot),
        };

        let body_len =
            usize::try_from(reader.read_u32_be()?).map_err(|_| CommsError::InvalidSnapshot)?;
        let body = reader.read_bytes(body_len)?;
        if let Some(bs) = padding_block_size {
            // The body is re-sealed as is, so reject padding that could not be removed later.
            let _ = unpad_checked(body, bs).map_err(|_| CommsError::InvalidSnapshot)?;
        }

        decoded.push(RestoredMessageInput {
            id,
            retention,
            sent_at,
            read_at,
            padding_block_size,
            body,
        });
    }

    reader.finish_exact()?;
    Ok(DecodedVaultPayload {
        storage_counter,
        records: decoded,
    })
}

/// Validates envelope invariants and decrypts an [`EncryptedVaultSnapshot`] into a
/// full-capacity-zeroizing [`PlaintextBuf`].
fn decrypt_vault_snapshot_payload(
    snapshot: &EncryptedVaultSnapshot,
    backup_key: &SecretKey,
    min_accepted_generation: u64,
) -> Result<PlaintextBuf, CommsError> {
    if backup_key.is_all_zero() {
        return Err(CommsError::WeakOrLowOrderKey);
    }
    if snapshot.domain != VAULT_SNAPSHOT_DOMAIN {
        return Err(CommsError::SnapshotDomainMismatch);
    }
    if snapshot.protocol_version != PROTOCOL_VERSION {
        return Err(CommsError::UnsupportedProtocolVersion);
    }
    validate_snapshot_suite(snapshot.suite)?;
    if snapshot.generation < min_accepted_generation {
        return Err(CommsError::SnapshotRollbackRejected);
    }
    if snapshot.record_count > MAX_SNAPSHOT_RECORDS as u64 {
        return Err(CommsError::InvalidSnapshot);
    }

    let aad = build_snapshot_aad(
        hkdf_labels::VAULT_SNAPSHOT,
        snapshot.protocol_version,
        snapshot.suite,
        snapshot.generation,
        snapshot.record_count,
    );
    open_snapshot_payload(
        backup_key,
        hkdf_labels::VAULT_SNAPSHOT,
        snapshot.generation,
        snapshot.suite,
        &snapshot.nonce,
        &snapshot.ciphertext,
        &aad,
    )
}

impl VaultCompartment {
    /// Exports all conversational messages that are **not expired at `export_now`** into an
    /// AEAD-authenticated, domain-separated [`EncryptedVaultSnapshot`].
    ///
    /// - Skips any record already expired at `export_now` **before** decrypting or serializing
    ///   it (`W4-AUD-011`).
    /// - Persists the monotonic `storage_counter` inside the authenticated payload (`W4-AUD-001`).
    ///   Restored vaults continue from it, but it cannot account for messages stored after the
    ///   export; uniqueness across vaults comes from the random salt each vault instance draws.
    /// - Dispatches the exact AEAD primitive selected by `suite` (`XChaCha20-Poly1305` or
    ///   `AES-256-GCM`) and fails closed with [`CommsError::UnsupportedSuite`] for non-forward-secret
    ///   suites (`W4-AUD-011`).
    /// - Keeps each message padded to its `padding_block_size`, so the snapshot length does not
    ///   reveal the exact plaintext length of padded messages.
    /// - Exports **only** conversational messages; [`EvidenceLedger`] records are never bundled
    ///   inside a vault snapshot (`CR-COM-001` compartment separation).
    /// - Serializes into a single exact-sized [`PlaintextBuf`] with zero heap reallocations so
    ///   intermediate plaintext is wiped across full capacity on drop.
    pub fn export_snapshot(
        &self,
        backup_key: &SecretKey,
        generation: u64,
        suite: CommSuite,
        export_now: u64,
        rng: &mut impl CryptoRngCore,
    ) -> Result<EncryptedVaultSnapshot, CommsError> {
        if backup_key.is_all_zero() {
            return Err(CommsError::WeakOrLowOrderKey);
        }
        validate_snapshot_suite(suite)?;
        let records = self.export_decrypted_records(export_now)?;
        if records.len() > MAX_SNAPSHOT_RECORDS {
            return Err(CommsError::PlaintextTooLarge);
        }
        let record_count = u64::try_from(records.len()).map_err(|_| CommsError::InvalidSnapshot)?;

        // Precompute exact payload length so PlaintextBuf never reallocates sensitive heap bytes.
        let mut total_len = VAULT_PAYLOAD_HEADER_LEN;
        for rec in &records {
            total_len = total_len.saturating_add(vault_record_len(
                rec.retention,
                rec.padding_block_size,
                rec.body.len(),
            ));
        }
        if total_len > MAX_SNAPSHOT_PAYLOAD_LEN {
            return Err(CommsError::PlaintextTooLarge);
        }

        let mut payload = PlaintextBuf::from_vec(vec![0u8; total_len]);
        {
            let mut writer = SliceWriter::new(payload.as_mut_slice());
            writer.write_u64_be(self.storage_counter())?;
            writer.write_u64_be(record_count)?;
            for rec in &records {
                writer.write_bytes(&rec.id.0)?;
                writer.write_u64_be(rec.sent_at)?;
                writer.write_u8(u8::from(rec.read_at.is_some()))?;
                writer.write_u64_be(rec.read_at.unwrap_or(0))?;
                let retention_bytes = rec.retention.to_canonical_bytes();
                let retention_len_u8 =
                    u8::try_from(retention_bytes.len()).map_err(|_| CommsError::InvalidSnapshot)?;
                writer.write_u8(retention_len_u8)?;
                writer.write_bytes(&retention_bytes)?;
                match rec.padding_block_size {
                    Some(bs) => {
                        let bs_u32 = u32::try_from(bs).map_err(|_| CommsError::InvalidBlockSize)?;
                        writer.write_u8(1)?;
                        writer.write_u32_be(bs_u32)?;
                    }
                    None => writer.write_u8(0)?,
                }
                let body_len_u32 =
                    u32::try_from(rec.body.len()).map_err(|_| CommsError::PlaintextTooLarge)?;
                writer.write_u32_be(body_len_u32)?;
                writer.write_bytes(rec.body.as_slice())?;
            }
            writer.finish_exact()?;
        }

        let aad = build_snapshot_aad(
            hkdf_labels::VAULT_SNAPSHOT,
            PROTOCOL_VERSION,
            suite,
            generation,
            record_count,
        );
        let mut nonce_buf = Zeroizing::new([0u8; XCHACHA_NONCE_LEN]);
        rng.fill_bytes(nonce_buf.as_mut());

        let ciphertext = seal_snapshot_payload(
            backup_key,
            hkdf_labels::VAULT_SNAPSHOT,
            generation,
            suite,
            &nonce_buf,
            payload.as_slice(),
            &aad,
        )?;
        let nonce = *nonce_buf;

        Ok(EncryptedVaultSnapshot {
            domain: VAULT_SNAPSHOT_DOMAIN.to_string(),
            protocol_version: PROTOCOL_VERSION,
            suite,
            generation,
            record_count,
            nonce,
            ciphertext,
        })
    }

    /// Authenticates and imports an [`EncryptedVaultSnapshot`] into a fresh [`VaultCompartment`]
    /// sealed under `storage_key` (accepting either [`SecretKey`] or heap-pinned `Box<SecretKey>`),
    /// enforcing rollback rejection and filtering expired records BEFORE sealing.
    ///
    /// The new vault has an empty evidence ledger. Restore its independent evidence snapshot
    /// with [`Self::restore_evidence_from_snapshot`].
    ///
    /// Guarantees:
    /// - Rejects cross-compartment snapshots ([`CommsError::SnapshotDomainMismatch`]).
    /// - Rejects unsupported snapshot suites ([`CommsError::UnsupportedSuite`], `W4-AUD-011`).
    /// - Rejects backup rollback (`snapshot.generation < min_accepted_generation`) with
    ///   [`CommsError::SnapshotRollbackRejected`].
    /// - Draws a fresh random instance salt from `rng` before re-sealing, so per-message
    ///   `(key, nonce)` pairs do not repeat those of the exported vault or of another restore of
    ///   the same snapshot, even for messages stored after the export (`W4-AUD-001`).
    /// - Filters out messages expired at `restore_now` **before** deriving per-message storage
    ///   keys or AEAD-sealing them (`W4-AUD-011`), zeroizing the decoded snapshot buffer on exit.
    /// - Re-seals surviving messages directly into heap-pinned `Box<StoredMessage>` entries
    ///   without stack key staging (`AUD-003`, `W4-AUD-003`).
    pub fn import_snapshot(
        snapshot: &EncryptedVaultSnapshot,
        backup_key: &SecretKey,
        storage_key: impl IntoBoxedSecretKey,
        min_accepted_generation: u64,
        restore_now: u64,
        rng: &mut impl CryptoRngCore,
    ) -> Result<(Self, VaultRestoreReport), CommsError> {
        let mut instance_salt = [0u8; 32];
        rng.fill_bytes(&mut instance_salt);
        Self::import_snapshot_boxed(
            snapshot,
            backup_key,
            storage_key.into_boxed_secret_key(),
            instance_salt,
            min_accepted_generation,
            restore_now,
        )
    }

    fn import_snapshot_boxed(
        snapshot: &EncryptedVaultSnapshot,
        backup_key: &SecretKey,
        storage_key: Box<SecretKey>,
        instance_salt: [u8; 32],
        min_accepted_generation: u64,
        restore_now: u64,
    ) -> Result<(Self, VaultRestoreReport), CommsError> {
        if storage_key.is_all_zero() {
            return Err(CommsError::WeakOrLowOrderKey);
        }
        let payload =
            decrypt_vault_snapshot_payload(snapshot, backup_key, min_accepted_generation)?;
        let decoded = decode_vault_records(&payload, snapshot.record_count)?;

        let mut vault =
            Self::new_with_evidence_boxed(storage_key, instance_salt, EvidenceLedger::default())?;
        vault.set_storage_counter_monotonic(decoded.storage_counter);
        let mut purged_on_restore = 0usize;
        for input in &decoded.records {
            if input
                .retention
                .is_expired(input.sent_at, input.read_at, restore_now)
            {
                purged_on_restore += 1;
                continue;
            }
            vault.store_restored_message(input)?;
        }

        let restored_count = vault.message_count();
        Ok((
            vault,
            VaultRestoreReport {
                generation: snapshot.generation,
                restored_count,
                purged_on_restore,
            },
        ))
    }

    /// Transactionally restores conversational messages from `snapshot` into an existing
    /// [`VaultCompartment`], filtering out messages expired at `restore_now` before sealing,
    /// while **never** modifying, expiring, or deleting records in `self.evidence_ledger()`.
    ///
    /// A snapshot copy never makes a read message unread again: the earliest first-read time known
    /// to this vault or the snapshot applies, including for `AfterRead` messages this vault has
    /// already expired. One that was removed with [`VaultCompartment::remove_message`] after it was
    /// read is left out and counted in `purged_on_restore`, also before its deadline. That record is
    /// held in memory and covers the most recent
    /// [`MAX_SNAPSHOT_RECORDS`] such messages. It does not survive a restart, so
    /// [`VaultCompartment::import_snapshot`] restores the read state of the snapshot and only
    /// `min_accepted_generation` keeps an older one out.
    ///
    /// If authentication, rollback protection, or payload decoding fails, neither existing
    /// conversational messages nor immutable evidence records are modified.
    pub fn restore_messages_from_snapshot(
        &mut self,
        snapshot: &EncryptedVaultSnapshot,
        backup_key: &SecretKey,
        min_accepted_generation: u64,
        restore_now: u64,
    ) -> Result<VaultRestoreReport, CommsError> {
        let payload =
            decrypt_vault_snapshot_payload(snapshot, backup_key, min_accepted_generation)?;
        let decoded = decode_vault_records(&payload, snapshot.record_count)?;
        let purge = self.replace_messages_transactionally(
            &decoded.records,
            decoded.storage_counter,
            restore_now,
        )?;
        Ok(VaultRestoreReport {
            generation: snapshot.generation,
            restored_count: purge.remaining_messages,
            purged_on_restore: purge.purged_messages,
        })
    }
}

impl EvidenceLedger {
    /// Exports all immutable [`ReputationEvidenceRecord`]s into an AEAD-authenticated,
    /// domain-separated [`EncryptedEvidenceSnapshot`].
    ///
    /// Uses an independent HKDF domain label ([`EVIDENCE_SNAPSHOT_DOMAIN`]) and AAD binding
    /// strictly separated from [`EncryptedVaultSnapshot`], dispatching the exact AEAD primitive
    /// selected by `suite` (`XChaCha20-Poly1305` or `AES-256-GCM`) and rejecting non-forward-secret
    /// suites with [`CommsError::UnsupportedSuite`] (`W4-AUD-011`).
    pub fn export_snapshot(
        &self,
        backup_key: &SecretKey,
        generation: u64,
        suite: CommSuite,
        rng: &mut impl CryptoRngCore,
    ) -> Result<EncryptedEvidenceSnapshot, CommsError> {
        if backup_key.is_all_zero() {
            return Err(CommsError::WeakOrLowOrderKey);
        }
        validate_snapshot_suite(suite)?;
        if self.len() > MAX_SNAPSHOT_RECORDS {
            return Err(CommsError::PlaintextTooLarge);
        }
        let record_count = u64::try_from(self.len()).map_err(|_| CommsError::InvalidSnapshot)?;

        let mut total_len = EVIDENCE_PAYLOAD_HEADER_LEN;
        for rec in self.iter() {
            total_len = total_len.saturating_add(evidence_record_len(rec)?);
        }
        if total_len > MAX_SNAPSHOT_PAYLOAD_LEN {
            return Err(CommsError::PlaintextTooLarge);
        }

        let mut payload = PlaintextBuf::from_vec(vec![0u8; total_len]);
        {
            let mut writer = SliceWriter::new(payload.as_mut_slice());
            writer.write_u64_be(record_count)?;
            for rec in self.iter() {
                writer.write_bytes(&rec.evidence_id.0)?;
                writer.write_u64_be(rec.recorded_at)?;
                let domain_len = u32::try_from(rec.domain_id.len())
                    .map_err(|_| CommsError::PlaintextTooLarge)?;
                writer.write_u32_be(domain_len)?;
                writer.write_bytes(rec.domain_id.as_bytes())?;
                writer.write_bytes(&rec.payload_digest)?;
                let opaque_len = u32::try_from(rec.opaque_payload.len())
                    .map_err(|_| CommsError::PlaintextTooLarge)?;
                writer.write_u32_be(opaque_len)?;
                writer.write_bytes(&rec.opaque_payload)?;
            }
            writer.finish_exact()?;
        }

        let aad = build_snapshot_aad(
            hkdf_labels::EVIDENCE_SNAPSHOT,
            PROTOCOL_VERSION,
            suite,
            generation,
            record_count,
        );
        let mut nonce_buf = Zeroizing::new([0u8; XCHACHA_NONCE_LEN]);
        rng.fill_bytes(nonce_buf.as_mut());

        let ciphertext = seal_snapshot_payload(
            backup_key,
            hkdf_labels::EVIDENCE_SNAPSHOT,
            generation,
            suite,
            &nonce_buf,
            payload.as_slice(),
            &aad,
        )?;
        let nonce = *nonce_buf;

        Ok(EncryptedEvidenceSnapshot {
            domain: EVIDENCE_SNAPSHOT_DOMAIN.to_string(),
            protocol_version: PROTOCOL_VERSION,
            suite,
            generation,
            record_count,
            nonce,
            ciphertext,
        })
    }

    /// Authenticates and imports an [`EncryptedEvidenceSnapshot`], enforcing generation rollback
    /// protection (`snapshot.generation >= min_accepted_generation`) and append-only record-count
    /// monotonicity (`snapshot.record_count >= min_record_count`).
    ///
    /// Intentionally accepts NO expiry timestamp: immutable reputation evidence records can never
    /// be expired by wall-clock progression or conversational vault purging (`CR-COM-001`).
    pub fn import_snapshot(
        snapshot: &EncryptedEvidenceSnapshot,
        backup_key: &SecretKey,
        min_accepted_generation: u64,
        min_record_count: usize,
    ) -> Result<(Self, EvidenceRestoreReport), CommsError> {
        if backup_key.is_all_zero() {
            return Err(CommsError::WeakOrLowOrderKey);
        }
        if snapshot.domain != EVIDENCE_SNAPSHOT_DOMAIN {
            return Err(CommsError::SnapshotDomainMismatch);
        }
        if snapshot.protocol_version != PROTOCOL_VERSION {
            return Err(CommsError::UnsupportedProtocolVersion);
        }
        validate_snapshot_suite(snapshot.suite)?;
        if snapshot.generation < min_accepted_generation {
            return Err(CommsError::SnapshotRollbackRejected);
        }
        let min_records_u64 =
            u64::try_from(min_record_count).map_err(|_| CommsError::InvalidSnapshot)?;
        if snapshot.record_count < min_records_u64 {
            return Err(CommsError::EvidenceImmutabilityViolation);
        }
        if snapshot.record_count > MAX_SNAPSHOT_RECORDS as u64 {
            return Err(CommsError::InvalidSnapshot);
        }

        let aad = build_snapshot_aad(
            hkdf_labels::EVIDENCE_SNAPSHOT,
            snapshot.protocol_version,
            snapshot.suite,
            snapshot.generation,
            snapshot.record_count,
        );
        let payload = open_snapshot_payload(
            backup_key,
            hkdf_labels::EVIDENCE_SNAPSHOT,
            snapshot.generation,
            snapshot.suite,
            &snapshot.nonce,
            &snapshot.ciphertext,
            &aad,
        )?;

        let mut reader = SliceReader::new(payload.as_slice());
        let inner_count = reader.read_u64_be()?;
        if inner_count != snapshot.record_count || inner_count > MAX_SNAPSHOT_RECORDS as u64 {
            return Err(CommsError::InvalidSnapshot);
        }
        let count_usize = usize::try_from(inner_count).map_err(|_| CommsError::InvalidSnapshot)?;

        let mut ledger = Self::default();
        for _ in 0..count_usize {
            let evidence_id = EvidenceId(reader.read_array::<16>()?);
            let recorded_at = reader.read_u64_be()?;
            let domain_len =
                usize::try_from(reader.read_u32_be()?).map_err(|_| CommsError::InvalidSnapshot)?;
            if domain_len > MAX_EVIDENCE_DOMAIN_LEN {
                return Err(CommsError::InvalidSnapshot);
            }
            let domain_bytes = reader.read_bytes(domain_len)?;
            let domain_id = core::str::from_utf8(domain_bytes)
                .map_err(|_| CommsError::InvalidSnapshot)?
                .to_string();
            let payload_digest = reader.read_array::<32>()?;
            let opaque_len =
                usize::try_from(reader.read_u32_be()?).map_err(|_| CommsError::InvalidSnapshot)?;
            if opaque_len > MAX_PLAINTEXT_LEN {
                return Err(CommsError::PlaintextTooLarge);
            }
            let opaque_payload = reader.read_bytes(opaque_len)?.to_vec();

            ledger.append(ReputationEvidenceRecord {
                evidence_id,
                recorded_at,
                domain_id,
                payload_digest,
                opaque_payload,
            })?;
        }
        reader.finish_exact()?;

        Ok((
            ledger,
            EvidenceRestoreReport {
                generation: snapshot.generation,
                restored_count: count_usize,
            },
        ))
    }

    /// Transactionally restores an [`EncryptedEvidenceSnapshot`] into an existing ledger while
    /// proving strict append-only monotonicity: every record currently in `self` MUST appear
    /// unmodified in the restored snapshot, otherwise [`CommsError::EvidenceImmutabilityViolation`]
    /// is returned and `self` remains untouched.
    pub fn restore_monotonic_from_snapshot(
        &mut self,
        snapshot: &EncryptedEvidenceSnapshot,
        backup_key: &SecretKey,
        min_accepted_generation: u64,
    ) -> Result<EvidenceRestoreReport, CommsError> {
        self.restore_with_floor(snapshot, backup_key, min_accepted_generation, 0)
    }

    pub(crate) fn restore_with_floor(
        &mut self,
        snapshot: &EncryptedEvidenceSnapshot,
        backup_key: &SecretKey,
        min_accepted_generation: u64,
        min_record_count: usize,
    ) -> Result<EvidenceRestoreReport, CommsError> {
        let (imported, report) = Self::import_snapshot(
            snapshot,
            backup_key,
            min_accepted_generation,
            min_record_count.max(self.len()),
        )?;

        for existing in self.iter() {
            match imported.get(&existing.evidence_id) {
                Some(restored) if restored == existing => {}
                _ => return Err(CommsError::EvidenceImmutabilityViolation),
            }
        }

        *self = imported;
        Ok(report)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rand_core::{CryptoRng, RngCore};
    use sha2::Digest;

    pub(crate) struct SnapshotTestRng {
        seed: [u8; 32],
        counter: u64,
        buf: [u8; 32],
        pos: usize,
    }

    impl SnapshotTestRng {
        pub(crate) fn new(seed: u8) -> Self {
            Self {
                seed: [seed; 32],
                counter: 0,
                buf: [0u8; 32],
                pos: 32,
            }
        }

        fn refill(&mut self) {
            let mut h = Sha256::new();
            h.update(b"cipherrep.snapshot-unit-rng.v0");
            h.update(self.seed);
            h.update(self.counter.to_be_bytes());
            self.buf.copy_from_slice(h.finalize().as_slice());
            self.counter = self.counter.wrapping_add(1);
            self.pos = 0;
        }
    }

    impl RngCore for SnapshotTestRng {
        fn next_u32(&mut self) -> u32 {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            u32::from_le_bytes(b)
        }
        fn next_u64(&mut self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_le_bytes(b)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for slot in dest.iter_mut() {
                if self.pos >= self.buf.len() {
                    self.refill();
                }
                if let Some(&byte) = self.buf.get(self.pos) {
                    *slot = byte;
                }
                self.pos += 1;
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for SnapshotTestRng {}

    #[test]
    fn derived_backup_keys_are_domain_and_generation_separated() -> Result<(), CommsError> {
        let root = SecretKey::from_bytes([0x4Bu8; 32]);
        let suite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;
        let mut k_vault_g1 = SecretKey::zeroed();
        let mut k_evidence_g1 = SecretKey::zeroed();
        let mut k_vault_g2 = SecretKey::zeroed();
        let mut k_vault_aes_g1 = SecretKey::zeroed();
        let mut aes_nonce = Zeroizing::new([0u8; AES_GCM_NONCE_LEN]);
        let sample_salt = [0x99u8; XCHACHA_NONCE_LEN];

        derive_snapshot_key_into(
            &root,
            hkdf_labels::VAULT_SNAPSHOT,
            1,
            suite,
            None,
            &mut k_vault_g1,
            None,
        )?;
        derive_snapshot_key_into(
            &root,
            hkdf_labels::EVIDENCE_SNAPSHOT,
            1,
            suite,
            None,
            &mut k_evidence_g1,
            None,
        )?;
        derive_snapshot_key_into(
            &root,
            hkdf_labels::VAULT_SNAPSHOT,
            2,
            suite,
            None,
            &mut k_vault_g2,
            None,
        )?;
        derive_snapshot_key_into(
            &root,
            hkdf_labels::VAULT_SNAPSHOT,
            1,
            CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
            Some(&sample_salt),
            &mut k_vault_aes_g1,
            Some(&mut aes_nonce),
        )?;

        assert_ne!(k_vault_g1, k_evidence_g1);
        assert_ne!(k_vault_g1, k_vault_g2);
        assert_ne!(k_vault_g1, k_vault_aes_g1);
        assert_ne!(k_evidence_g1, k_vault_g2);
        assert!(aes_nonce.iter().any(|&b| b != 0));
        Ok(())
    }

    #[test]
    fn restored_vault_messages_preserve_boxed_heap_pinning_invariant() -> Result<(), CommsError> {
        let mut rng = SnapshotTestRng::new(0xA5);
        let backup_key = SecretKey::from_bytes([0x91u8; 32]);
        let mut vault = VaultCompartment::new(SecretKey::from_bytes([0x12u8; 32]), &mut rng)?;
        let target_id = MessageId([0x80u8; 16]);
        vault.store_message(
            target_id,
            b"pinned-after-snapshot-restore",
            RetentionPolicy::NoExpiry,
            1_000,
            Some(64),
        )?;

        let snap = vault.export_snapshot(
            &backup_key,
            1,
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
            1_000,
            &mut rng,
        )?;
        let (mut restored, report) = VaultCompartment::import_snapshot(
            &snap,
            &backup_key,
            SecretKey::from_bytes_boxed([0x34u8; 32]),
            1,
            1_050,
            &mut rng,
        )?;
        assert_eq!(report.restored_count, 1);
        assert_eq!(report.purged_on_restore, 0);

        let initial_ptr = restored
            .message_entry_ptr(&target_id)
            .ok_or(CommsError::MessageNotFound)?;

        // Insert surrounding messages to force BTreeMap splits and rebalancing.
        for i in 0u8..40 {
            let b = if i < 20 {
                i
            } else {
                0xA0u8.wrapping_add(i - 20)
            };
            restored.store_message(
                MessageId([b; 16]),
                b"neighbor",
                RetentionPolicy::AfterSend { ttl_secs: 10 },
                1_050,
                None,
            )?;
        }
        let _ = restored.purge_expired(1_060);
        let after_ptr = restored
            .message_entry_ptr(&target_id)
            .ok_or(CommsError::MessageNotFound)?;
        assert_eq!(after_ptr, initial_ptr);
        assert_eq!(
            restored.read_message(&target_id, 1_060)?.as_slice(),
            b"pinned-after-snapshot-restore"
        );
        Ok(())
    }

    #[test]
    fn import_snapshot_preserves_storage_counter_preventing_key_nonce_reuse_across_restarts()
    -> Result<(), CommsError> {
        let mut rng = SnapshotTestRng::new(0xB7);
        let backup_key = SecretKey::from_bytes([0x61u8; 32]);
        let storage_key_bytes = [0x42u8; 32];
        let suite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;

        let id_a = MessageId([0x11u8; 16]);
        let id_b = MessageId([0x22u8; 16]);

        let mut vault = VaultCompartment::new(SecretKey::from_bytes(storage_key_bytes), &mut rng)?;
        vault.store_message(
            id_a,
            b"first-incarnation-a",
            RetentionPolicy::AfterSend { ttl_secs: 10 },
            1_000,
            None,
        )?;
        vault.store_message(
            id_b,
            b"persistent-b",
            RetentionPolicy::NoExpiry,
            1_000,
            None,
        )?;

        let (key_a_before, nonce_a_before) = vault
            .message_key_and_nonce_for_test(&id_a)
            .ok_or(CommsError::MessageNotFound)?;
        let (key_b_before, nonce_b_before) = vault
            .message_key_and_nonce_for_test(&id_b)
            .ok_or(CommsError::MessageNotFound)?;
        assert_eq!(vault.storage_counter_for_test(), 2);

        let snap = vault.export_snapshot(&backup_key, 1, suite, 1_000, &mut rng)?;
        drop(vault);

        // Restart under the SAME persistent device storage_key at t = 1_010 (id_a expires).
        let (mut restored, report) = VaultCompartment::import_snapshot(
            &snap,
            &backup_key,
            SecretKey::from_bytes(storage_key_bytes),
            1,
            1_010,
            &mut rng,
        )?;
        assert_eq!(report.restored_count, 1);
        assert_eq!(report.purged_on_restore, 1);
        assert!(restored.storage_counter_for_test() >= 3);

        let (key_b_after, nonce_b_after) = restored
            .message_key_and_nonce_for_test(&id_b)
            .ok_or(CommsError::MessageNotFound)?;
        assert_ne!(key_b_after, key_b_before);
        assert_ne!(nonce_b_after, nonce_b_before);

        // Re-storing id_a with a new plaintext under the same storage_key MUST NOT reuse (key, nonce)!
        restored.store_message(
            id_a,
            b"second-incarnation-a",
            RetentionPolicy::NoExpiry,
            1_010,
            None,
        )?;
        let (key_a_after, nonce_a_after) = restored
            .message_key_and_nonce_for_test(&id_a)
            .ok_or(CommsError::MessageNotFound)?;
        assert_ne!(key_a_after, key_a_before);
        assert_ne!(nonce_a_after, nonce_a_before);

        // Also verify empty-after-purge snapshot preserves storage_counter across restart!
        let mut vault2 = VaultCompartment::new(SecretKey::from_bytes(storage_key_bytes), &mut rng)?;
        let id_c = MessageId([0x33u8; 16]);
        vault2.store_message(
            id_c,
            b"ephemeral-before-empty-snap",
            RetentionPolicy::AfterSend { ttl_secs: 5 },
            1_000,
            None,
        )?;
        let (key_c_before, nonce_c_before) = vault2
            .message_key_and_nonce_for_test(&id_c)
            .ok_or(CommsError::MessageNotFound)?;
        let _ = vault2.purge_expired(1_005);
        assert_eq!(vault2.message_count(), 0);
        let empty_snap = vault2.export_snapshot(&backup_key, 2, suite, 1_005, &mut rng)?;
        drop(vault2);

        let (mut restored2, rep2) = VaultCompartment::import_snapshot(
            &empty_snap,
            &backup_key,
            SecretKey::from_bytes(storage_key_bytes),
            2,
            1_005,
            &mut rng,
        )?;
        assert_eq!(rep2.restored_count, 0);
        assert!(restored2.storage_counter_for_test() >= 1);
        restored2.store_message(
            id_c,
            b"reused-id-after-empty-snap",
            RetentionPolicy::NoExpiry,
            1_005,
            None,
        )?;
        let (key_c_after, nonce_c_after) = restored2
            .message_key_and_nonce_for_test(&id_c)
            .ok_or(CommsError::MessageNotFound)?;
        assert_ne!(key_c_after, key_c_before);
        assert_ne!(nonce_c_after, nonce_c_before);
        Ok(())
    }

    #[test]
    fn vaults_sharing_a_storage_key_never_share_message_keys_or_nonces() -> Result<(), CommsError> {
        let mut rng = SnapshotTestRng::new(0xB9);
        let backup_key = SecretKey::from_bytes([0x63u8; 32]);
        let storage_key = || SecretKey::from_bytes([0x44u8; 32]);
        let suite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;
        let id = MessageId([0x55u8; 16]);
        let store = |vault: &mut VaultCompartment, body: &[u8]| {
            vault.store_message(id, body, RetentionPolicy::NoExpiry, 1_000, None)?;
            vault
                .message_key_and_nonce_for_test(&id)
                .ok_or(CommsError::MessageNotFound)
        };

        // The snapshot is taken first, so its counter knows nothing about the later store.
        let mut lost = VaultCompartment::new(storage_key(), &mut rng)?;
        let snap = lost.export_snapshot(&backup_key, 1, suite, 1_000, &mut rng)?;
        let mut seen = vec![store(&mut lost, b"stored after the export")?];
        drop(lost);

        // Two restarts from the same snapshot, then two restarts without one.
        for body in [b"restore one", b"restore two"] {
            let (mut restored, _) = VaultCompartment::import_snapshot(
                &snap,
                &backup_key,
                storage_key(),
                1,
                1_000,
                &mut rng,
            )?;
            assert_eq!(restored.storage_counter_for_test(), 0);
            seen.push(store(&mut restored, body)?);
        }
        for body in [b"new vault 1", b"new vault 2"] {
            let mut fresh = VaultCompartment::new(storage_key(), &mut rng)?;
            seen.push(store(&mut fresh, body)?);
        }

        let keys: BTreeSet<_> = seen.iter().map(|(key, _)| *key).collect();
        let nonces: BTreeSet<_> = seen.iter().map(|(_, nonce)| *nonce).collect();
        assert_eq!((keys.len(), nonces.len()), (seen.len(), seen.len()));
        Ok(())
    }

    #[test]
    fn transactional_restore_preserves_monotonic_max_storage_counter() -> Result<(), CommsError> {
        let mut rng = SnapshotTestRng::new(0xB8);
        let backup_key = SecretKey::from_bytes([0x62u8; 32]);
        let storage_key_bytes = [0x43u8; 32];
        let suite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;

        let mut high_vault =
            VaultCompartment::new(SecretKey::from_bytes(storage_key_bytes), &mut rng)?;
        for i in 0u8..5 {
            high_vault.store_message(
                MessageId([i; 16]),
                b"high-counter-msg",
                RetentionPolicy::NoExpiry,
                1_000,
                None,
            )?;
        }
        assert_eq!(high_vault.storage_counter_for_test(), 5);
        let high_snap = high_vault.export_snapshot(&backup_key, 2, suite, 1_000, &mut rng)?;

        let mut low_vault =
            VaultCompartment::new(SecretKey::from_bytes(storage_key_bytes), &mut rng)?;
        low_vault.store_message(
            MessageId([0xF0u8; 16]),
            b"low-counter-msg",
            RetentionPolicy::NoExpiry,
            1_000,
            None,
        )?;
        assert_eq!(low_vault.storage_counter_for_test(), 1);
        let low_snap = low_vault.export_snapshot(&backup_key, 1, suite, 1_000, &mut rng)?;

        // Restoring a higher-counter snapshot (5) into a lower-counter vault (1) MUST jump to >= 5!
        let rep = low_vault.restore_messages_from_snapshot(&high_snap, &backup_key, 1, 1_000)?;
        assert_eq!(rep.restored_count, 5);
        assert!(low_vault.storage_counter_for_test() >= 10);

        // Restoring an older lower-counter snapshot (1) into a high-counter vault (>= 10) MUST NOT decrease counter!
        let before_older_restore = low_vault.storage_counter_for_test();
        let rep_old = low_vault.restore_messages_from_snapshot(&low_snap, &backup_key, 1, 1_000)?;
        assert_eq!(rep_old.restored_count, 1);
        assert!(low_vault.storage_counter_for_test() > before_older_restore);
        Ok(())
    }

    #[test]
    fn export_snapshot_skips_expired_messages_before_decryption() -> Result<(), CommsError> {
        let mut rng = SnapshotTestRng::new(0xC1);
        let backup_key = SecretKey::from_bytes([0x71u8; 32]);
        let suite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;

        let mut vault = VaultCompartment::new(SecretKey::from_bytes([0x51u8; 32]), &mut rng)?;
        let id_exp_send = MessageId([0x01u8; 16]);
        let id_exp_read = MessageId([0x02u8; 16]);
        let id_live_send = MessageId([0x03u8; 16]);
        let id_no_exp = MessageId([0x04u8; 16]);

        vault.store_message(
            id_exp_send,
            b"already-expired-after-send",
            RetentionPolicy::AfterSend { ttl_secs: 60 },
            1_000,
            None,
        )?;
        vault.store_message(
            id_exp_read,
            b"already-expired-after-read",
            RetentionPolicy::AfterRead { ttl_secs: 20 },
            1_000,
            None,
        )?;
        vault.mark_read(&id_exp_read, 1_030)?; // expires at 1_050
        vault.store_message(
            id_live_send,
            b"still-live-after-send",
            RetentionPolicy::AfterSend { ttl_secs: 300 },
            1_000,
            None,
        )?;
        vault.store_message(
            id_no_exp,
            b"still-live-no-expiry",
            RetentionPolicy::NoExpiry,
            1_000,
            None,
        )?;

        // Corrupt expired entries' stored ciphertexts: if export_snapshot attempted to decrypt
        // already-expired entries before filtering, it would fail with AuthenticationFailed!
        vault.corrupt_ciphertext_for_test(&id_exp_send);
        vault.corrupt_ciphertext_for_test(&id_exp_read);

        // Export at export_now = 1_060 WITHOUT calling purge_expired first!
        let snap = vault.export_snapshot(&backup_key, 1, suite, 1_060, &mut rng)?;
        assert_eq!(snap.record_count, 2);

        let (mut restored, rep) = VaultCompartment::import_snapshot(
            &snap,
            &backup_key,
            SecretKey::from_bytes([0x52u8; 32]),
            1,
            1_060,
            &mut rng,
        )?;
        assert_eq!(rep.restored_count, 2);
        assert_eq!(rep.purged_on_restore, 0);
        assert!(!restored.contains_message(&id_exp_send));
        assert!(!restored.contains_message(&id_exp_read));
        assert_eq!(
            restored.read_message(&id_live_send, 1_060)?.as_slice(),
            b"still-live-after-send"
        );
        assert_eq!(
            restored.read_message(&id_no_exp, 1_060)?.as_slice(),
            b"still-live-no-expiry"
        );
        // Persisted storage_counter (4) + 2 live records re-sealed == 6!
        assert_eq!(restored.storage_counter_for_test(), 6);
        Ok(())
    }

    #[test]
    fn import_and_transactional_restore_skip_expired_records_before_sealing()
    -> Result<(), CommsError> {
        let mut rng = SnapshotTestRng::new(0xC2);
        let backup_key = SecretKey::from_bytes([0x72u8; 32]);
        let suite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;

        let mut vault = VaultCompartment::new(SecretKey::from_bytes([0x53u8; 32]), &mut rng)?;
        for i in 0u8..3 {
            vault.store_message(
                MessageId([i + 1; 16]),
                b"expires-offline",
                RetentionPolicy::AfterSend { ttl_secs: 50 },
                1_000,
                None,
            )?;
        }
        let id_live = MessageId([0x99u8; 16]);
        vault.store_message(
            id_live,
            b"survives-offline",
            RetentionPolicy::NoExpiry,
            1_000,
            None,
        )?;
        assert_eq!(vault.storage_counter_for_test(), 4);

        // Export at export_now = 1_000 (all 4 live at export time).
        let snap = vault.export_snapshot(&backup_key, 1, suite, 1_000, &mut rng)?;
        assert_eq!(snap.record_count, 4);

        // Import at restore_now = 1_100: 3 expired records MUST be filtered BEFORE sealing so
        // storage_counter advances by EXACTLY 1 (4 -> 5), not by 4 (4 -> 8)!
        let (mut restored, rep) = VaultCompartment::import_snapshot(
            &snap,
            &backup_key,
            SecretKey::from_bytes([0x54u8; 32]),
            1,
            1_100,
            &mut rng,
        )?;
        assert_eq!(
            rep,
            VaultRestoreReport {
                generation: 1,
                restored_count: 1,
                purged_on_restore: 3,
            }
        );
        assert_eq!(restored.storage_counter_for_test(), 5);
        assert_eq!(
            restored.read_message(&id_live, 1_100)?.as_slice(),
            b"survives-offline"
        );

        // Same invariant in transactional restore_messages_from_snapshot!
        let mut live_vault = VaultCompartment::new(SecretKey::from_bytes([0x55u8; 32]), &mut rng)?;
        for i in 0u8..10 {
            live_vault.store_message(
                MessageId([0xA0 + i; 16]),
                b"existing",
                RetentionPolicy::NoExpiry,
                1_000,
                None,
            )?;
        }
        assert_eq!(live_vault.storage_counter_for_test(), 10);
        let live_rep = live_vault.restore_messages_from_snapshot(&snap, &backup_key, 1, 1_100)?;
        assert_eq!(live_rep, rep);
        // Only 1 live record sealed -> counter advances from 10 to 11 (NOT 14)!
        assert_eq!(live_vault.storage_counter_for_test(), 11);
        Ok(())
    }

    #[test]
    fn snapshot_dispatches_xchacha20_and_aes256gcm_accurately_and_rejects_static_psk()
    -> Result<(), CommsError> {
        let mut rng = SnapshotTestRng::new(0xC3);
        let backup_key = SecretKey::from_bytes([0x73u8; 32]);

        let mut vault = VaultCompartment::new(SecretKey::from_bytes([0x56u8; 32]), &mut rng)?;
        let msg_id = MessageId([0x77u8; 16]);
        vault.store_message(
            msg_id,
            b"suite-dispatch-secret",
            RetentionPolicy::NoExpiry,
            1_000,
            None,
        )?;
        let mut ledger = EvidenceLedger::default();
        ledger.append(ReputationEvidenceRecord {
            evidence_id: EvidenceId([0x88u8; 16]),
            recorded_at: 1_000,
            domain_id: "suite.test.v0".to_string(),
            payload_digest: [0x22u8; 32],
            opaque_payload: b"evidence-suite-check".to_vec(),
        })?;

        // 1. StaticPsk MUST fail closed with UnsupportedSuite on both export and import!
        assert_eq!(
            vault.export_snapshot(
                &backup_key,
                1,
                CommSuite::StaticPskXChaCha20Poly1305V0Exp,
                1_000,
                &mut rng,
            ),
            Err(CommsError::UnsupportedSuite)
        );
        assert_eq!(
            ledger.export_snapshot(
                &backup_key,
                1,
                CommSuite::StaticPskXChaCha20Poly1305V0Exp,
                &mut rng,
            ),
            Err(CommsError::UnsupportedSuite)
        );

        let x_snap = vault.export_snapshot(
            &backup_key,
            1,
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
            1_000,
            &mut rng,
        )?;
        let mut forged_psk_v = x_snap.clone();
        forged_psk_v.suite = CommSuite::StaticPskXChaCha20Poly1305V0Exp;
        assert_eq!(forged_psk_v.to_bytes(), Err(CommsError::UnsupportedSuite));
        assert_eq!(
            VaultCompartment::import_snapshot(
                &forged_psk_v,
                &backup_key,
                SecretKey::from_bytes([0x57u8; 32]),
                1,
                1_000,
                &mut rng
            )
            .err(),
            Some(CommsError::UnsupportedSuite)
        );
        // Wire bytes patched with StaticPsk wire ID (0x0003) MUST fail closed with UnsupportedSuite!
        let mut wire_with_psk = x_snap.to_bytes()?;
        let suite_offset = 2 + VAULT_SNAPSHOT_DOMAIN.len() + 2;
        if let Some(slot) = wire_with_psk.get_mut(suite_offset..suite_offset + 2) {
            slot.copy_from_slice(
                &CommSuite::StaticPskXChaCha20Poly1305V0Exp
                    .wire_id()
                    .to_be_bytes(),
            );
        }
        assert_eq!(
            EncryptedVaultSnapshot::from_bytes(&wire_with_psk),
            Err(CommsError::UnsupportedSuite)
        );

        // 2. AES-256-GCM snapshot MUST genuinely encrypt using AES-256-GCM (not XChaCha20-Poly1305!)
        //    and authenticate ALL 24 bytes of snapshot.nonce!
        let aes_v = vault.export_snapshot(
            &backup_key,
            2,
            CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
            1_000,
            &mut rng,
        )?;
        let aes_e = ledger.export_snapshot(
            &backup_key,
            2,
            CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
            &mut rng,
        )?;

        // White-box check: XChaCha20-Poly1305 decryption with XChaCha20 snapshot key MUST fail!
        let mut wrong_x_key = SecretKey::zeroed();
        derive_snapshot_key_into(
            &backup_key,
            hkdf_labels::VAULT_SNAPSHOT,
            aes_v.generation,
            aes_v.suite,
            None,
            &mut wrong_x_key,
            None,
        )?;
        let aad = build_snapshot_aad(
            hkdf_labels::VAULT_SNAPSHOT,
            aes_v.protocol_version,
            aes_v.suite,
            aes_v.generation,
            aes_v.record_count,
        );
        assert_eq!(
            aead_decrypt(
                CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
                &wrong_x_key,
                &aes_v.nonce,
                &aes_v.ciphertext,
                &aad,
            ),
            Err(CommsError::AuthenticationFailed)
        );

        // Flipping byte 0 OR byte 23 of aes_v.nonce MUST fail AES-256-GCM authentication!
        for idx in [0usize, XCHACHA_NONCE_LEN - 1] {
            let mut bad_nonce = aes_v.clone();
            if let Some(b) = bad_nonce.nonce.get_mut(idx) {
                *b ^= 0x01;
            }
            assert_eq!(
                VaultCompartment::import_snapshot(
                    &bad_nonce,
                    &backup_key,
                    SecretKey::from_bytes([0x58u8; 32]),
                    2,
                    1_000,
                    &mut rng
                )
                .err(),
                Some(CommsError::AuthenticationFailed)
            );
        }

        // Authentic AES-256-GCM vault & evidence snapshots roundtrip cleanly!
        let (mut restored_v, rep_v) = VaultCompartment::import_snapshot(
            &EncryptedVaultSnapshot::from_bytes(&aes_v.to_bytes()?)?,
            &backup_key,
            SecretKey::from_bytes([0x59u8; 32]),
            2,
            1_000,
            &mut rng,
        )?;
        assert_eq!(rep_v.restored_count, 1);
        assert_eq!(
            restored_v.read_message(&msg_id, 1_000)?.as_slice(),
            b"suite-dispatch-secret"
        );
        let (restored_e, rep_e) = EvidenceLedger::import_snapshot(
            &EncryptedEvidenceSnapshot::from_bytes(&aes_e.to_bytes()?)?,
            &backup_key,
            2,
            1,
        )?;
        assert_eq!(rep_e.restored_count, 1);
        assert_eq!(restored_e.len(), 1);
        Ok(())
    }
}
