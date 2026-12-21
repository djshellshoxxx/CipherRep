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

use core::fmt;
use std::collections::BTreeSet;

use hkdf::Hkdf;
use rand_core::CryptoRngCore;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::aead::{
    MAX_PLAINTEXT_LEN, PlaintextBuf, SecretKey, TAG_LEN, XCHACHA_NONCE_LEN, aead_decrypt,
    aead_encrypt, validate_block_size,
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
pub const MAX_SNAPSHOT_RECORDS: usize = 65_536;
/// Maximum encrypted snapshot ciphertext length in bytes (16 MiB payload + 16-byte Poly1305 tag).
const MAX_SNAPSHOT_CIPHERTEXT_LEN: usize = MAX_PLAINTEXT_LEN + TAG_LEN;
/// Maximum length of an evidence record's `domain_id` string in bytes (64 KiB).
const MAX_EVIDENCE_DOMAIN_LEN: usize = 65_536;

/// Summary returned by [`VaultCompartment::import_snapshot`] and
/// [`VaultCompartment::restore_messages_from_snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultRestoreReport {
    /// Authenticated generation counter of the restored vault snapshot.
    pub generation: u64,
    /// Number of non-expired conversational messages remaining in the restored vault.
    pub restored_count: usize,
    /// Number of expired conversational messages immediately zeroized and purged during restore.
    pub purged_on_restore: usize,
}

/// Summary returned by [`EvidenceLedger::import_snapshot`] and
/// [`EvidenceLedger::restore_monotonic_from_snapshot`].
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

/// Derives a purpose-specific 256-bit backup encryption key via HKDF-SHA256 from
/// `(backup_key, generation, suite, domain_label)`.
fn derive_snapshot_key(
    backup_key: &SecretKey,
    domain_label: &'static [u8],
    generation: u64,
    suite: CommSuite,
) -> Result<SecretKey, CommsError> {
    if backup_key.is_all_zero() {
        return Err(CommsError::WeakOrLowOrderKey);
    }

    let mut salt = Zeroizing::new([0u8; 10]);
    let gen_slot = salt.get_mut(0..8).ok_or(CommsError::KeyDerivationFailed)?;
    gen_slot.copy_from_slice(&generation.to_be_bytes());
    let suite_slot = salt.get_mut(8..10).ok_or(CommsError::KeyDerivationFailed)?;
    suite_slot.copy_from_slice(&suite.wire_id().to_be_bytes());

    let hk = Hkdf::<Sha256>::new(Some(salt.as_slice()), backup_key.as_bytes());
    let derived = SecretKey::try_new_with(|dst| {
        hk.expand(domain_label, dst)
            .map_err(|_| CommsError::KeyDerivationFailed)
    })?;
    if derived.is_all_zero() {
        return Err(CommsError::KeyDerivationFailed);
    }
    Ok(derived)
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

/// Parses authenticated vault snapshot plaintext directly as borrowed slices from `plaintext`
/// without copying sensitive payload bytes into unzeroized heap vectors.
fn decode_vault_records<'a>(
    plaintext: &'a PlaintextBuf,
    expected_record_count: u64,
) -> Result<Vec<RestoredMessageInput<'a>>, CommsError> {
    let mut reader = SliceReader::new(plaintext.as_slice());
    let inner_count = reader.read_u64_be()?;
    if inner_count != expected_record_count || inner_count > MAX_SNAPSHOT_RECORDS as u64 {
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
        let has_read_at = reader.read_u8()?;
        let read_at = match has_read_at {
            0 => None,
            1 => {
                let ts = reader.read_u64_be()?;
                if ts < sent_at {
                    return Err(CommsError::InvalidSnapshot);
                }
                Some(ts)
            }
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

        let pt_len_u32 = reader.read_u32_be()?;
        let pt_len = usize::try_from(pt_len_u32).map_err(|_| CommsError::InvalidSnapshot)?;
        if pt_len > MAX_PLAINTEXT_LEN {
            return Err(CommsError::PlaintextTooLarge);
        }
        let pt_slice = reader.read_bytes(pt_len)?;

        decoded.push(RestoredMessageInput {
            id,
            retention,
            sent_at,
            read_at,
            padding_block_size,
            plaintext: pt_slice,
        });
    }

    reader.finish_exact()?;
    Ok(decoded)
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
    if snapshot.generation < min_accepted_generation {
        return Err(CommsError::SnapshotRollbackRejected);
    }
    if snapshot.record_count > MAX_SNAPSHOT_RECORDS as u64 {
        return Err(CommsError::InvalidSnapshot);
    }

    let snapshot_key = derive_snapshot_key(
        backup_key,
        hkdf_labels::VAULT_SNAPSHOT,
        snapshot.generation,
        snapshot.suite,
    )?;
    let aad = build_snapshot_aad(
        hkdf_labels::VAULT_SNAPSHOT,
        snapshot.protocol_version,
        snapshot.suite,
        snapshot.generation,
        snapshot.record_count,
    );
    let nonce_buf = Zeroizing::new(snapshot.nonce);
    aead_decrypt(
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        &snapshot_key,
        nonce_buf.as_slice(),
        &snapshot.ciphertext,
        &aad,
    )
}

impl VaultCompartment {
    /// Exports all currently stored conversational messages into an AEAD-authenticated,
    /// domain-separated [`EncryptedVaultSnapshot`].
    ///
    /// - Uses XChaCha20-Poly1305 (192-bit random nonce) with a purpose-specific HKDF-SHA256 key
    ///   derived from `(backup_key, generation, suite, VAULT_SNAPSHOT_DOMAIN)`.
    /// - Exports **only** conversational messages; [`EvidenceLedger`] records are never bundled
    ///   inside a vault snapshot (`CR-COM-001` compartment separation).
    /// - Serializes into a single exact-sized [`PlaintextBuf`] with zero heap reallocations so
    ///   intermediate plaintext is wiped across full capacity on drop.
    pub fn export_snapshot(
        &self,
        backup_key: &SecretKey,
        generation: u64,
        suite: CommSuite,
        rng: &mut impl CryptoRngCore,
    ) -> Result<EncryptedVaultSnapshot, CommsError> {
        if backup_key.is_all_zero() {
            return Err(CommsError::WeakOrLowOrderKey);
        }
        let records = self.export_decrypted_records()?;
        if records.len() > MAX_SNAPSHOT_RECORDS {
            return Err(CommsError::PlaintextTooLarge);
        }
        let record_count = u64::try_from(records.len()).map_err(|_| CommsError::InvalidSnapshot)?;

        // Precompute exact payload length so PlaintextBuf never reallocates sensitive heap bytes.
        let mut total_len: usize = 8; // record_count
        for rec in &records {
            let retention_len = rec.retention.to_canonical_bytes().len();
            let read_len: usize = if rec.read_at.is_some() { 9 } else { 1 };
            let pad_len: usize = if rec.padding_block_size.is_some() {
                5
            } else {
                1
            };
            total_len = total_len
                .checked_add(16) // id
                .and_then(|n| n.checked_add(8)) // sent_at
                .and_then(|n| n.checked_add(read_len))
                .and_then(|n| n.checked_add(1)) // retention_len
                .and_then(|n| n.checked_add(retention_len))
                .and_then(|n| n.checked_add(pad_len))
                .and_then(|n| n.checked_add(4)) // plaintext_len
                .and_then(|n| n.checked_add(rec.plaintext.len()))
                .ok_or(CommsError::PlaintextTooLarge)?;
        }
        if total_len > MAX_PLAINTEXT_LEN {
            return Err(CommsError::PlaintextTooLarge);
        }

        let mut payload = PlaintextBuf::from_vec(vec![0u8; total_len]);
        {
            let mut writer = SliceWriter::new(payload.as_mut_slice());
            writer.write_u64_be(record_count)?;
            for rec in &records {
                writer.write_bytes(&rec.id.0)?;
                writer.write_u64_be(rec.sent_at)?;
                match rec.read_at {
                    Some(ts) => {
                        writer.write_u8(1)?;
                        writer.write_u64_be(ts)?;
                    }
                    None => writer.write_u8(0)?,
                }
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
                let pt_len_u32 = u32::try_from(rec.plaintext.len())
                    .map_err(|_| CommsError::PlaintextTooLarge)?;
                writer.write_u32_be(pt_len_u32)?;
                writer.write_bytes(rec.plaintext.as_slice())?;
            }
            writer.finish_exact()?;
        }

        let snapshot_key =
            derive_snapshot_key(backup_key, hkdf_labels::VAULT_SNAPSHOT, generation, suite)?;
        let aad = build_snapshot_aad(
            hkdf_labels::VAULT_SNAPSHOT,
            PROTOCOL_VERSION,
            suite,
            generation,
            record_count,
        );
        let mut nonce_buf = Zeroizing::new([0u8; XCHACHA_NONCE_LEN]);
        rng.fill_bytes(nonce_buf.as_mut());

        let ciphertext = aead_encrypt(
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
            &snapshot_key,
            nonce_buf.as_slice(),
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
    /// sealed under `storage_key`, enforcing rollback rejection and immediately purging every
    /// message expired at `restore_now` before returning.
    ///
    /// Guarantees:
    /// - Rejects cross-compartment snapshots ([`CommsError::SnapshotDomainMismatch`]).
    /// - Rejects backup rollback (`snapshot.generation < min_accepted_generation`) with
    ///   [`CommsError::SnapshotRollbackRejected`].
    /// - Re-seals restored messages into heap-pinned `Box<StoredMessage>` entries (`AUD-003`).
    /// - Immediately runs `purge_expired(restore_now)` so messages expired while offline or
    ///   restarting (`AfterSend` or `AfterRead`) are zeroized and purged before callers observe
    ///   the returned vault.
    pub fn import_snapshot(
        snapshot: &EncryptedVaultSnapshot,
        backup_key: &SecretKey,
        storage_key: SecretKey,
        min_accepted_generation: u64,
        restore_now: u64,
    ) -> Result<(Self, VaultRestoreReport), CommsError> {
        if storage_key.is_all_zero() {
            return Err(CommsError::WeakOrLowOrderKey);
        }
        let payload =
            decrypt_vault_snapshot_payload(snapshot, backup_key, min_accepted_generation)?;
        let decoded = decode_vault_records(&payload, snapshot.record_count)?;

        let mut vault = Self::new(storage_key)?;
        for input in &decoded {
            vault.store_restored_message(input)?;
        }

        let purge = vault.purge_expired(restore_now);
        Ok((
            vault,
            VaultRestoreReport {
                generation: snapshot.generation,
                restored_count: purge.remaining_messages,
                purged_on_restore: purge.purged_messages,
            },
        ))
    }

    /// Transactionally restores conversational messages from `snapshot` into an existing
    /// [`VaultCompartment`], immediately purging messages expired at `restore_now`, while
    /// **never** modifying, expiring, or deleting records in `self.evidence_ledger()`.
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
        let purge = self.replace_messages_transactionally(&decoded, restore_now)?;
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
    /// strictly separated from [`EncryptedVaultSnapshot`].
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
        if self.len() > MAX_SNAPSHOT_RECORDS {
            return Err(CommsError::PlaintextTooLarge);
        }
        let record_count = u64::try_from(self.len()).map_err(|_| CommsError::InvalidSnapshot)?;

        let mut total_len: usize = 8; // record_count
        for rec in self.iter() {
            if rec.domain_id.len() > MAX_EVIDENCE_DOMAIN_LEN
                || rec.opaque_payload.len() > MAX_PLAINTEXT_LEN
            {
                return Err(CommsError::PlaintextTooLarge);
            }
            total_len = total_len
                .checked_add(16) // evidence_id
                .and_then(|n| n.checked_add(8)) // recorded_at
                .and_then(|n| n.checked_add(4)) // domain_id_len
                .and_then(|n| n.checked_add(rec.domain_id.len()))
                .and_then(|n| n.checked_add(32)) // payload_digest
                .and_then(|n| n.checked_add(4)) // opaque_payload_len
                .and_then(|n| n.checked_add(rec.opaque_payload.len()))
                .ok_or(CommsError::PlaintextTooLarge)?;
        }
        if total_len > MAX_PLAINTEXT_LEN {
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

        let snapshot_key = derive_snapshot_key(
            backup_key,
            hkdf_labels::EVIDENCE_SNAPSHOT,
            generation,
            suite,
        )?;
        let aad = build_snapshot_aad(
            hkdf_labels::EVIDENCE_SNAPSHOT,
            PROTOCOL_VERSION,
            suite,
            generation,
            record_count,
        );
        let mut nonce_buf = Zeroizing::new([0u8; XCHACHA_NONCE_LEN]);
        rng.fill_bytes(nonce_buf.as_mut());

        let ciphertext = aead_encrypt(
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
            &snapshot_key,
            nonce_buf.as_slice(),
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

        let snapshot_key = derive_snapshot_key(
            backup_key,
            hkdf_labels::EVIDENCE_SNAPSHOT,
            snapshot.generation,
            snapshot.suite,
        )?;
        let aad = build_snapshot_aad(
            hkdf_labels::EVIDENCE_SNAPSHOT,
            snapshot.protocol_version,
            snapshot.suite,
            snapshot.generation,
            snapshot.record_count,
        );
        let nonce_buf = Zeroizing::new(snapshot.nonce);
        let payload = aead_decrypt(
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
            &snapshot_key,
            nonce_buf.as_slice(),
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
        let (imported, report) =
            Self::import_snapshot(snapshot, backup_key, min_accepted_generation, self.len())?;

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
mod tests {
    use super::*;
    use rand_core::{CryptoRng, RngCore};
    use sha2::Digest;

    struct SnapshotTestRng {
        seed: [u8; 32],
        counter: u64,
        buf: [u8; 32],
        pos: usize,
    }

    impl SnapshotTestRng {
        fn new(seed: u8) -> Self {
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
        let k_vault_g1 = derive_snapshot_key(&root, hkdf_labels::VAULT_SNAPSHOT, 1, suite)?;
        let k_evidence_g1 = derive_snapshot_key(&root, hkdf_labels::EVIDENCE_SNAPSHOT, 1, suite)?;
        let k_vault_g2 = derive_snapshot_key(&root, hkdf_labels::VAULT_SNAPSHOT, 2, suite)?;
        let k_vault_aes_g1 = derive_snapshot_key(
            &root,
            hkdf_labels::VAULT_SNAPSHOT,
            1,
            CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
        )?;

        assert_ne!(k_vault_g1, k_evidence_g1);
        assert_ne!(k_vault_g1, k_vault_g2);
        assert_ne!(k_vault_g1, k_vault_aes_g1);
        assert_ne!(k_evidence_g1, k_vault_g2);
        Ok(())
    }

    #[test]
    fn restored_vault_messages_preserve_boxed_heap_pinning_invariant() -> Result<(), CommsError> {
        let mut rng = SnapshotTestRng::new(0xA5);
        let backup_key = SecretKey::from_bytes([0x91u8; 32]);
        let mut vault = VaultCompartment::new(SecretKey::from_bytes([0x12u8; 32]))?;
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
            &mut rng,
        )?;
        let (mut restored, report) = VaultCompartment::import_snapshot(
            &snap,
            &backup_key,
            SecretKey::from_bytes([0x34u8; 32]),
            1,
            1_050,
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
}
