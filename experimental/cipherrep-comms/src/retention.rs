//! Authenticated expiring messaging retention policies and evidence-separated storage compartment.
//!
//! ## Evidence Separation Invariant (`CR-COM-001`)
//!
//! Expiring conversational messages and immutable reputation evidence records are separated at
//! **both** the type level ([`MessageId`] / encrypted `StoredMessage` vs. [`EvidenceId`] /
//! [`ReputationEvidenceRecord`]) and the storage-compartment level (`messages` map vs.
//! append-only [`EvidenceLedger`]). [`VaultCompartment::purge_expired`] zeroizes and removes
//! **only** expired conversational messages and can never modify, expire, or delete any
//! [`ReputationEvidenceRecord`].
//!
//! ## Local-Only Erasure Limitations
//!
//! Purging an expired conversational message via [`VaultCompartment::purge_expired`] zeroizes
//! and removes only the in-process message key and ciphertext held by this local vault instance.
//! It **cannot** guarantee remote deletion on peer devices, erasure from OS swap/pagefiles,
//! crash dumps, filesystem journals, SSD wear-leveling blocks, external backups, or recipient
//! screenshots/copies.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use hkdf::Hkdf;
use rand_core::CryptoRngCore;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aead::{
    IntoBoxedSecretKey, PlaintextBuf, SecretKey, TAG_LEN, XCHACHA_NONCE_LEN, aead_decrypt,
    aead_encrypt, open_padded, pad_to_block, validate_block_size,
};
use crate::error::CommsError;
use crate::snapshot::{
    EVIDENCE_PAYLOAD_HEADER_LEN, EncryptedEvidenceSnapshot, EvidenceRestoreReport,
    MAX_SNAPSHOT_RECORDS, VAULT_PAYLOAD_HEADER_LEN, admit_record, evidence_record_len,
    vault_record_len,
};
use crate::suite::{CommSuite, PROTOCOL_VERSION, hkdf_labels};

/// Canonical AAD domain tag for encrypted-at-rest conversational vault entries.
const VAULT_MESSAGE_AAD_TAG: &[u8] = b"cipherrep.exp.comms.v0.vault.message\0";

/// Authenticated retention policy bound into AEAD associated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetentionPolicy {
    /// Conversational message does not automatically expire.
    NoExpiry,
    /// Conversational message expires `ttl_secs` seconds after `sent_at` (`ttl_secs >= 1`).
    AfterSend {
        /// Time-to-live in seconds after sending (must be non-zero).
        ttl_secs: u64,
    },
    /// Conversational message expires `ttl_secs` seconds after first read (`ttl_secs >= 1`).
    AfterRead {
        /// Time-to-live in seconds after first read (must be non-zero).
        ttl_secs: u64,
    },
}

impl RetentionPolicy {
    /// Validates policy parameters fail-closed (rejects zero TTL).
    ///
    /// # Alignment Note (`CR-COM-retention` / `AUD-014`)
    ///
    /// The noncryptographic lifecycle evaluator in `crates/cipherrep-lifecycle/src/retention.rs`
    /// permits `ttl == 0` (immediate expiry). This experimental encrypted vault intentionally
    /// requires `ttl_secs >= 1` so already-expired ciphertexts are never admitted into encrypted
    /// storage.
    pub fn validate(self) -> Result<(), CommsError> {
        match self {
            Self::NoExpiry => Ok(()),
            Self::AfterSend { ttl_secs } | Self::AfterRead { ttl_secs } => {
                if ttl_secs == 0 {
                    Err(CommsError::InvalidRetentionPolicy)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Serializes this retention policy into canonical bytes for AAD binding.
    #[must_use]
    pub fn to_canonical_bytes(self) -> Vec<u8> {
        match self {
            Self::NoExpiry => vec![0x00],
            Self::AfterSend { ttl_secs } => {
                let mut out = Vec::with_capacity(9);
                out.push(0x01);
                out.extend_from_slice(&ttl_secs.to_be_bytes());
                out
            }
            Self::AfterRead { ttl_secs } => {
                let mut out = Vec::with_capacity(9);
                out.push(0x02);
                out.extend_from_slice(&ttl_secs.to_be_bytes());
                out
            }
        }
    }

    /// Parses canonical retention policy bytes fail-closed.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CommsError> {
        let Some(&tag) = bytes.first() else {
            return Err(CommsError::InvalidRetentionPolicy);
        };
        let policy = match tag {
            0x00 => {
                if bytes.len() != 1 {
                    return Err(CommsError::InvalidRetentionPolicy);
                }
                Self::NoExpiry
            }
            0x01 => {
                let ttl_bytes = bytes.get(1..9).ok_or(CommsError::InvalidRetentionPolicy)?;
                if bytes.len() != 9 {
                    return Err(CommsError::InvalidRetentionPolicy);
                }
                let arr: [u8; 8] = ttl_bytes
                    .try_into()
                    .map_err(|_| CommsError::InvalidRetentionPolicy)?;
                Self::AfterSend {
                    ttl_secs: u64::from_be_bytes(arr),
                }
            }
            0x02 => {
                let ttl_bytes = bytes.get(1..9).ok_or(CommsError::InvalidRetentionPolicy)?;
                if bytes.len() != 9 {
                    return Err(CommsError::InvalidRetentionPolicy);
                }
                let arr: [u8; 8] = ttl_bytes
                    .try_into()
                    .map_err(|_| CommsError::InvalidRetentionPolicy)?;
                Self::AfterRead {
                    ttl_secs: u64::from_be_bytes(arr),
                }
            }
            _ => return Err(CommsError::InvalidRetentionPolicy),
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Returns `true` if a message with this policy has expired at timestamp `now`.
    ///
    /// Uses widened `u128` addition so `u64::MAX`-adjacent deadlines never wrap around or
    /// saturate into premature expiry.
    #[must_use]
    pub fn is_expired(self, sent_at: u64, read_at: Option<u64>, now: u64) -> bool {
        match self {
            Self::NoExpiry => false,
            Self::AfterSend { ttl_secs } => {
                u128::from(now) >= u128::from(sent_at) + u128::from(ttl_secs)
            }
            Self::AfterRead { ttl_secs } => read_at.is_some_and(|first_read| {
                u128::from(now) >= u128::from(first_read) + u128::from(ttl_secs)
            }),
        }
    }
}

/// Distinct identifier type for conversational messages (cannot be confused with [`EvidenceId`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId(pub [u8; 16]);

/// Distinct identifier type for immutable reputation evidence records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvidenceId(pub [u8; 16]);

/// Immutable reputation evidence record stored in [`EvidenceLedger`].
///
/// Separate at both the type level and storage-compartment level from expiring
/// conversational messages (`CR-COM-001`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReputationEvidenceRecord {
    /// Unique immutable evidence identifier.
    pub evidence_id: EvidenceId,
    /// Recording timestamp (Unix epoch seconds).
    pub recorded_at: u64,
    /// Protocol domain identifier.
    pub domain_id: String,
    /// Cryptographic digest of the underlying evidence artifact.
    pub payload_digest: [u8; 32],
    /// Opaque authenticated evidence payload bytes.
    pub opaque_payload: Vec<u8>,
}

/// Append-only evidence ledger compartment.
///
/// Intentionally exposes NO deletion or expiration APIs so conversational message
/// purges can never affect reputation evidence integrity.
#[derive(Debug, Default)]
pub struct EvidenceLedger {
    records: BTreeMap<EvidenceId, ReputationEvidenceRecord>,
    /// Encoded size of all records in a snapshot payload.
    encoded_len: usize,
}

impl EvidenceLedger {
    /// Appends a new immutable evidence record, rejecting duplicate IDs fail-closed.
    ///
    /// Because records cannot be removed, a record that would make the ledger impossible to export
    /// is refused: [`CommsError::PlaintextTooLarge`] if it does not fit in any snapshot (or its
    /// `domain_id` exceeds 64 KiB), [`CommsError::CompartmentFull`] once the ledger has reached
    /// [`MAX_SNAPSHOT_RECORDS`] or [`crate::MAX_SNAPSHOT_PAYLOAD_LEN`].
    pub fn append(&mut self, record: ReputationEvidenceRecord) -> Result<(), CommsError> {
        if self.records.contains_key(&record.evidence_id) {
            return Err(CommsError::EvidenceImmutabilityViolation);
        }
        self.encoded_len = admit_record(
            EVIDENCE_PAYLOAD_HEADER_LEN,
            self.records.len(),
            self.encoded_len,
            evidence_record_len(&record)?,
        )?;
        self.records.insert(record.evidence_id, record);
        Ok(())
    }

    /// Looks up an evidence record by identifier.
    #[must_use]
    pub fn get(&self, id: &EvidenceId) -> Option<&ReputationEvidenceRecord> {
        self.records.get(id)
    }

    /// Returns the number of evidence records stored.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` if the evidence ledger is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Iterates over all stored immutable evidence records in deterministic ID order.
    pub fn iter(&self) -> impl Iterator<Item = &ReputationEvidenceRecord> {
        self.records.values()
    }
}

/// Encrypted-at-rest conversational message entry inside [`VaultCompartment`].
struct StoredMessage {
    id: MessageId,
    retention: RetentionPolicy,
    sent_at: u64,
    read_at: Option<u64>,
    padding_block_size: Option<usize>,
    per_message_key: SecretKey,
    nonce: Zeroizing<[u8; XCHACHA_NONCE_LEN]>,
    ciphertext: Zeroizing<Vec<u8>>,
}

impl StoredMessage {
    fn is_expired(&self, now: u64) -> bool {
        self.retention.is_expired(self.sent_at, self.read_at, now)
    }

    /// Size of this message in a snapshot payload.
    fn encoded_len(&self) -> usize {
        let body_len = self.ciphertext.len().saturating_sub(TAG_LEN);
        vault_record_len(self.retention, self.padding_block_size, body_len)
    }
}

impl Zeroize for StoredMessage {
    fn zeroize(&mut self) {
        self.per_message_key.zeroize();
        self.nonce.zeroize();
        let cap = self.ciphertext.capacity();
        if cap > self.ciphertext.len() {
            self.ciphertext.resize(cap, 0u8);
        }
        self.ciphertext.zeroize();
    }
}

impl Drop for StoredMessage {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for StoredMessage {}

/// Builds canonical AAD binding the vault compartment tag, message ID, `sent_at`,
/// retention policy, and optional padding block size.
fn vault_message_aad(
    id: MessageId,
    sent_at: u64,
    retention: RetentionPolicy,
    padding_block_size: Option<usize>,
) -> Result<Vec<u8>, CommsError> {
    retention.validate()?;
    let retention_bytes = retention.to_canonical_bytes();
    let retention_len =
        u32::try_from(retention_bytes.len()).map_err(|_| CommsError::InvalidRetentionPolicy)?;
    let mut aad = Vec::with_capacity(VAULT_MESSAGE_AAD_TAG.len() + 2 + 16 + 8 + 4 + 9 + 5);
    aad.extend_from_slice(VAULT_MESSAGE_AAD_TAG);
    aad.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    aad.extend_from_slice(&id.0);
    aad.extend_from_slice(&sent_at.to_be_bytes());
    aad.extend_from_slice(&retention_len.to_be_bytes());
    aad.extend_from_slice(&retention_bytes);
    match padding_block_size {
        Some(bs) => {
            let bs_u32 = u32::try_from(bs).map_err(|_| CommsError::InvalidBlockSize)?;
            aad.push(1u8);
            aad.extend_from_slice(&bs_u32.to_be_bytes());
        }
        None => {
            aad.push(0u8);
        }
    }
    Ok(aad)
}

/// Derives a unique per-message storage encryption key and 192-bit nonce from the vault
/// master key, the random salt of this vault instance, and the monotonic counter directly into caller-provided out-parameters (avoiding `sret` key stack copies,
/// `W4-AUD-003`).
fn derive_storage_entry_key_and_nonce_into(
    master_key: &SecretKey,
    instance_salt: &[u8; 32],
    id: MessageId,
    storage_counter: u64,
    out_key: &mut SecretKey,
    out_nonce: &mut Zeroizing<[u8; XCHACHA_NONCE_LEN]>,
) -> Result<(), CommsError> {
    out_key.zeroize();
    out_nonce.zeroize();

    let mut salt = Zeroizing::new([0u8; 56]);
    let instance_slot = salt.get_mut(0..32).ok_or(CommsError::KeyDerivationFailed)?;
    instance_slot.copy_from_slice(instance_salt);
    let id_slot = salt
        .get_mut(32..48)
        .ok_or(CommsError::KeyDerivationFailed)?;
    id_slot.copy_from_slice(&id.0);
    let ctr_slot = salt
        .get_mut(48..56)
        .ok_or(CommsError::KeyDerivationFailed)?;
    ctr_slot.copy_from_slice(&storage_counter.to_be_bytes());

    let hk = Hkdf::<Sha256>::new(Some(salt.as_slice()), master_key.as_bytes());
    if let Err(err) = out_key.try_write_in_place(|dst| {
        hk.expand(hkdf_labels::STORAGE_WRAP, dst)
            .map_err(|_| CommsError::KeyDerivationFailed)
    }) {
        out_nonce.zeroize();
        return Err(err);
    }
    if hk
        .expand(hkdf_labels::STORAGE_NONCE, out_nonce.as_mut())
        .is_err()
    {
        out_key.zeroize();
        out_nonce.zeroize();
        return Err(CommsError::KeyDerivationFailed);
    }
    if out_key.is_all_zero() {
        out_key.zeroize();
        out_nonce.zeroize();
        return Err(CommsError::KeyDerivationFailed);
    }
    Ok(())
}

/// Allocates a heap-pinned `Box<StoredMessage>` with zeroed secret fields FIRST, then populates
/// `per_message_key` and `nonce` directly on the heap via out-parameters and AEAD-seals `body`
/// without staging any secret key or nonce bytes in a local stack temporary (`W4-AUD-003`).
///
/// `body` is the plaintext, already padded to `padding_block_size` if one is set.
#[allow(clippy::too_many_arguments)]
fn seal_stored_message(
    master_key: &SecretKey,
    instance_salt: &[u8; 32],
    storage_counter: u64,
    id: MessageId,
    body: &[u8],
    retention: RetentionPolicy,
    sent_at: u64,
    read_at: Option<u64>,
    padding_block_size: Option<usize>,
) -> Result<Box<StoredMessage>, CommsError> {
    let mut entry = Box::new(StoredMessage {
        id,
        retention,
        sent_at,
        read_at,
        padding_block_size,
        per_message_key: SecretKey::zeroed(),
        nonce: Zeroizing::new([0u8; XCHACHA_NONCE_LEN]),
        ciphertext: Zeroizing::new(Vec::new()),
    });

    derive_storage_entry_key_and_nonce_into(
        master_key,
        instance_salt,
        id,
        storage_counter,
        &mut entry.per_message_key,
        &mut entry.nonce,
    )?;

    let aad = vault_message_aad(id, sent_at, retention, padding_block_size)?;
    *entry.ciphertext = aead_encrypt(
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        &entry.per_message_key,
        entry.nonce.as_slice(),
        body,
        &aad,
    )?;
    Ok(entry)
}

/// Summary returned by [`VaultCompartment::purge_expired`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeReport {
    /// Number of expired conversational messages zeroized and removed.
    pub purged_messages: usize,
    /// Number of non-expired conversational messages still stored.
    pub remaining_messages: usize,
    /// Number of reputation evidence records left untouched in the evidence compartment.
    pub untouched_evidence_records: usize,
}

/// First-read times of `AfterRead` messages that have left the vault.
///
/// An older snapshot can still hold such a message as unread. Remembering when it was read lets a
/// restore into this vault apply the original deadline. Bounded to the most recent
/// [`MAX_SNAPSHOT_RECORDS`] messages.
#[derive(Default)]
struct ReadLatches {
    by_id: BTreeMap<MessageId, ReadLatch>,
    // One entry per ID. Refreshing many latches during restore must not scan a queue per ID.
    order: BTreeMap<usize, MessageId>,
    next_position: usize,
}

#[derive(Clone, Copy)]
struct ReadLatch {
    position: usize,
    /// Tells a reused ID from the same message.
    sent_at: u64,
    read_at: u64,
    /// The caller removed the message, so a restore must not bring it back before its deadline.
    removed: bool,
}

impl ReadLatches {
    fn remember(
        &mut self,
        id: MessageId,
        retention: RetentionPolicy,
        sent_at: u64,
        read_at: Option<u64>,
        removed: bool,
    ) {
        let (RetentionPolicy::AfterRead { .. }, Some(read_at)) = (retention, read_at) else {
            return;
        };
        // Positions only order this in-memory history. Compact before the counter wraps.
        if self.next_position == usize::MAX {
            for (position, key) in core::mem::take(&mut self.order).into_values().enumerate() {
                if let Some(known) = self.by_id.get_mut(&key) {
                    known.position = position;
                    self.order.insert(position, key);
                }
            }
            self.next_position = self.order.len();
        }
        let position = self.next_position;
        self.next_position += 1;
        let latch = ReadLatch {
            position,
            sent_at,
            read_at: self
                .get(id, sent_at)
                .map_or(read_at, |known| known.read_at.min(read_at)),
            removed,
        };
        if let Some(previous) = self.by_id.insert(id, latch) {
            self.order.remove(&previous.position);
        }
        self.order.insert(position, id);
        if self.order.len() > MAX_SNAPSHOT_RECORDS
            && let Some((_, oldest)) = self.order.pop_first()
        {
            self.by_id.remove(&oldest);
        }
    }

    fn get(&self, id: MessageId, sent_at: u64) -> Option<ReadLatch> {
        self.by_id
            .get(&id)
            .copied()
            .filter(|latch| latch.sent_at == sent_at)
    }
}

/// Encrypted-at-rest conversational vault paired with a strictly separated [`EvidenceLedger`].
///
/// Conversational messages are encrypted under unique per-message keys derived from a
/// heap-pinned, purpose-specific `storage_master_key: Box<SecretKey>` (`ZeroizeOnDrop`,
/// `W4-AUD-003`), with retention policies bound into AEAD AAD. Reputation evidence records
/// live in the separate append-only [`EvidenceLedger`] and are never affected by
/// [`VaultCompartment::purge_expired`].
pub struct VaultCompartment {
    storage_master_key: Box<SecretKey>,
    /// Random per instance, so vaults created or restored under the same master key never derive
    /// the same per-message key and nonce, whatever `storage_counter` they start from.
    instance_salt: [u8; 32],
    storage_counter: u64,
    /// Boxed entries pin secret keys/nonces at stable heap addresses so B-tree rebalancing,
    /// eviction, and removal move only 8-byte pointers while `Zeroize`/`Drop` wipes in place.
    messages: BTreeMap<MessageId, Box<StoredMessage>>,
    /// Encoded size of all stored messages in a snapshot payload.
    encoded_len: usize,
    read_latches: ReadLatches,
    evidence: EvidenceLedger,
}

/// Decrypted conversational vault record prepared exclusively for encrypted snapshot export.
///
/// Full-capacity zeroizes plaintext on drop via [`PlaintextBuf`].
pub(crate) struct DecryptedVaultRecord {
    pub(crate) id: MessageId,
    pub(crate) retention: RetentionPolicy,
    pub(crate) sent_at: u64,
    pub(crate) read_at: Option<u64>,
    pub(crate) padding_block_size: Option<usize>,
    /// Plaintext, still padded if `padding_block_size` is set.
    pub(crate) body: PlaintextBuf,
}

impl Zeroize for DecryptedVaultRecord {
    fn zeroize(&mut self) {
        self.body.zeroize();
    }
}

impl Drop for DecryptedVaultRecord {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DecryptedVaultRecord {}

/// Borrowed message record slice decoded directly from an authenticated snapshot [`PlaintextBuf`]
/// for re-sealing into [`VaultCompartment`] without intermediate unzeroized heap copies.
pub(crate) struct RestoredMessageInput<'a> {
    pub(crate) id: MessageId,
    pub(crate) retention: RetentionPolicy,
    pub(crate) sent_at: u64,
    pub(crate) read_at: Option<u64>,
    pub(crate) padding_block_size: Option<usize>,
    /// Plaintext, still padded if `padding_block_size` is set.
    pub(crate) body: &'a [u8],
}

impl VaultCompartment {
    /// Constructs a new vault compartment with a purpose-specific master storage key
    /// (accepts either [`SecretKey`] or heap-pinned `Box<SecretKey>` via [`IntoBoxedSecretKey`]).
    ///
    /// `rng` supplies the random instance salt that keeps per-message `(key, nonce)` pairs unique
    /// when several vaults use the same master key, for example across restarts.
    ///
    /// Rejects all-zero keys fail-closed.
    pub fn new(
        storage_master_key: impl IntoBoxedSecretKey,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Self, CommsError> {
        Self::new_with_evidence(storage_master_key, EvidenceLedger::default(), rng)
    }

    /// Constructs a vault compartment pairing a purpose-specific master storage key with an
    /// independently maintained or restored [`EvidenceLedger`] (accepts either [`SecretKey`] or
    /// heap-pinned `Box<SecretKey>`). `rng` supplies the instance salt, as in
    /// [`VaultCompartment::new`].
    ///
    /// Rejects all-zero storage keys fail-closed.
    pub fn new_with_evidence(
        storage_master_key: impl IntoBoxedSecretKey,
        evidence: EvidenceLedger,
        rng: &mut impl CryptoRngCore,
    ) -> Result<Self, CommsError> {
        let mut instance_salt = [0u8; 32];
        rng.fill_bytes(&mut instance_salt);
        Self::new_with_evidence_boxed(
            storage_master_key.into_boxed_secret_key(),
            instance_salt,
            evidence,
        )
    }

    /// Non-generic crate-internal constructor accepting a pre-boxed `Box<SecretKey>` so moves
    /// never place secret key bytes on stack frames (`W4-AUD-003`).
    pub(crate) fn new_with_evidence_boxed(
        storage_master_key: Box<SecretKey>,
        instance_salt: [u8; 32],
        evidence: EvidenceLedger,
    ) -> Result<Self, CommsError> {
        if storage_master_key.is_all_zero() {
            return Err(CommsError::WeakOrLowOrderKey);
        }
        Ok(Self {
            storage_master_key,
            instance_salt,
            storage_counter: 0,
            messages: BTreeMap::new(),
            encoded_len: 0,
            read_latches: ReadLatches::default(),
            evidence,
        })
    }

    /// Encrypts and stores a conversational message with an authenticated retention policy.
    ///
    /// Fails closed on invalid retention policy, invalid padding block size, or duplicate
    /// active `MessageId`.
    ///
    /// Everything stored must fit in one snapshot, so that no single message can block later
    /// exports. A message that fits in no snapshot is refused with
    /// [`CommsError::PlaintextTooLarge`], and one that exceeds [`MAX_SNAPSHOT_RECORDS`] or
    /// [`crate::MAX_SNAPSHOT_PAYLOAD_LEN`] together with the messages already stored with
    /// [`CommsError::CompartmentFull`]. Expired messages count until they are purged.
    ///
    /// [`RetentionPolicy::NoExpiry`] messages and [`RetentionPolicy::AfterRead`] messages that nobody
    /// marked as read never expire, so [`VaultCompartment::purge_expired`] does not free their space.
    /// They can fill the vault, and then every further message is refused, from any conversation. A
    /// single message of almost 16 MiB is enough. [`VaultCompartment::remove_message`] makes room
    /// again. If messages come from peers, limit their size and number before storing them.
    pub fn store_message(
        &mut self,
        id: MessageId,
        plaintext: &[u8],
        retention: RetentionPolicy,
        sent_at: u64,
        padding_block_size: Option<usize>,
    ) -> Result<(), CommsError> {
        retention.validate()?;
        if let Some(bs) = padding_block_size {
            validate_block_size(bs)?;
        }
        if self.messages.contains_key(&id) {
            return Err(CommsError::ReplayDetected);
        }
        let padded = match padding_block_size {
            Some(bs) => Some(pad_to_block(plaintext, bs)?),
            None => None,
        };
        self.seal_and_insert(&RestoredMessageInput {
            id,
            retention,
            sent_at,
            read_at: None,
            padding_block_size,
            body: padded.as_ref().map_or(plaintext, PlaintextBuf::as_slice),
        })
    }

    /// Seals a validated message whose ID is not in use and adds it to the vault.
    fn seal_and_insert(&mut self, input: &RestoredMessageInput<'_>) -> Result<(), CommsError> {
        let encoded_len = admit_record(
            VAULT_PAYLOAD_HEADER_LEN,
            self.messages.len(),
            self.encoded_len,
            vault_record_len(input.retention, input.padding_block_size, input.body.len()),
        )?;
        let next_counter = self
            .storage_counter
            .checked_add(1)
            .ok_or(CommsError::CounterOverflow)?;
        let entry = seal_stored_message(
            &self.storage_master_key,
            &self.instance_salt,
            self.storage_counter,
            input.id,
            input.body,
            input.retention,
            input.sent_at,
            input.read_at,
            input.padding_block_size,
        )?;
        self.storage_counter = next_counter;
        self.encoded_len = encoded_len;
        self.messages.insert(input.id, entry);
        Ok(())
    }

    /// Removes one message, whether it expired or not, and releases its space.
    ///
    /// Returns [`CommsError::MessageNotFound`] if no message with `id` is stored. NEVER touches
    /// records in the separated [`EvidenceLedger`].
    ///
    /// This zeroizes the key, nonce, and ciphertext held by this vault and nothing else. Snapshots
    /// exported earlier still contain the message, and so do copies outside this vault, for example
    /// at the peer. If an [`RetentionPolicy::AfterRead`] message was marked as read, its ID, sending
    /// time, and first-read time stay in memory as they do when it expires, and restoring an older
    /// snapshot into this vault does not bring it back. Any other message comes back with such a
    /// restore, and every message does with [`VaultCompartment::import_snapshot`]. Export a new
    /// snapshot and raise `min_accepted_generation` to keep older ones out.
    pub fn remove_message(&mut self, id: &MessageId) -> Result<(), CommsError> {
        if self.remove_entry(id, true) {
            Ok(())
        } else {
            Err(CommsError::MessageNotFound)
        }
    }

    /// Zeroizes and removes a message, remembering when it was first read. Returns `false` if there
    /// is none with this ID.
    fn remove_entry(&mut self, id: &MessageId, by_caller: bool) -> bool {
        let Some(mut entry) = self.messages.remove(id) else {
            return false;
        };
        self.encoded_len = self.encoded_len.saturating_sub(entry.encoded_len());
        self.read_latches.remember(
            entry.id,
            entry.retention,
            entry.sent_at,
            entry.read_at,
            by_caller,
        );
        entry.zeroize();
        true
    }

    /// Earliest first-read time known for a snapshot record, from the snapshot, the stored copy of
    /// the same message, or a copy that already left the vault.
    fn earliest_read_at(&self, input: &RestoredMessageInput<'_>) -> Option<u64> {
        let stored = self
            .messages
            .get(&input.id)
            .filter(|entry| entry.sent_at == input.sent_at)
            .and_then(|entry| entry.read_at);
        let removed = self
            .read_latches
            .get(input.id, input.sent_at)
            .map(|latch| latch.read_at);
        [input.read_at, stored, removed].into_iter().flatten().min()
    }

    /// Marks a conversational message as read at `now`.
    ///
    /// Rejects non-monotonic timestamps (`now < sent_at`) fail-closed with
    /// [`CommsError::InvalidRetentionPolicy`]. Latches only the *first* read timestamp so
    /// repeated reads cannot extend an [`RetentionPolicy::AfterRead`] TTL. If the message is
    /// already expired at `now`, it is immediately zeroized, removed, and
    /// [`CommsError::MessageExpired`] is returned.
    pub fn mark_read(&mut self, id: &MessageId, now: u64) -> Result<(), CommsError> {
        let expired = match self.messages.get(id) {
            Some(entry) => {
                if now < entry.sent_at {
                    return Err(CommsError::InvalidRetentionPolicy);
                }
                entry.is_expired(now)
            }
            None => return Err(CommsError::MessageNotFound),
        };
        if expired {
            self.remove_entry(id, false);
            return Err(CommsError::MessageExpired);
        }
        if let Some(entry) = self.messages.get_mut(id)
            && entry.read_at.is_none()
        {
            entry.read_at = Some(now);
        }
        Ok(())
    }

    /// Authenticates and decrypts a non-expired conversational message.
    ///
    /// Fails closed with [`CommsError::MessageExpired`] (and immediately zeroizes & removes
    /// the entry) if the message has expired at `now`.
    pub fn read_message(&mut self, id: &MessageId, now: u64) -> Result<PlaintextBuf, CommsError> {
        let expired = match self.messages.get(id) {
            Some(entry) => entry.is_expired(now),
            None => return Err(CommsError::MessageNotFound),
        };
        if expired {
            self.remove_entry(id, false);
            return Err(CommsError::MessageExpired);
        }

        let entry = self.messages.get(id).ok_or(CommsError::MessageNotFound)?;
        let aad = vault_message_aad(
            entry.id,
            entry.sent_at,
            entry.retention,
            entry.padding_block_size,
        )?;
        let suite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;
        match entry.padding_block_size {
            Some(bs) => open_padded(
                suite,
                &entry.per_message_key,
                entry.nonce.as_slice(),
                entry.ciphertext.as_slice(),
                &aad,
                bs,
            ),
            None => aead_decrypt(
                suite,
                &entry.per_message_key,
                entry.nonce.as_slice(),
                entry.ciphertext.as_slice(),
                &aad,
            ),
        }
    }

    /// Zeroizes and removes ONLY expired conversational messages at timestamp `now`.
    ///
    /// NEVER touches, expires, or deletes records in the separated [`EvidenceLedger`].
    ///
    /// The ID, sending time, and first-read time of an expired `AfterRead` message stay in memory, so
    /// that restoring an older snapshot into this vault does not make the message readable again.
    pub fn purge_expired(&mut self, now: u64) -> PurgeReport {
        let expired_ids: Vec<MessageId> = self
            .messages
            .iter()
            .filter_map(|(id, entry)| {
                if entry.is_expired(now) {
                    Some(*id)
                } else {
                    None
                }
            })
            .collect();

        for id in &expired_ids {
            self.remove_entry(id, false);
        }

        PurgeReport {
            purged_messages: expired_ids.len(),
            remaining_messages: self.messages.len(),
            untouched_evidence_records: self.evidence.len(),
        }
    }

    /// Returns the number of currently stored conversational messages.
    #[must_use]
    pub fn message_count(&self) -> usize {
        self.messages.len()
    }

    /// Returns `true` if a conversational message with `id` is currently stored.
    #[must_use]
    pub fn contains_message(&self, id: &MessageId) -> bool {
        self.messages.contains_key(id)
    }

    /// Appends an immutable reputation evidence record into the separated evidence ledger.
    pub fn record_evidence(&mut self, record: ReputationEvidenceRecord) -> Result<(), CommsError> {
        self.evidence.append(record)
    }

    /// Restores only the evidence ledger, leaving messages and first-read history untouched.
    ///
    /// Each existing record must be present unchanged. On any error the ledger stays intact.
    /// Keep the evidence generation and record-count floors outside the backup. After
    /// [message import](Self::import_snapshot) this ledger starts empty, so these floors are
    /// especially important. They cannot establish the contents of missing prior state.
    pub fn restore_evidence_from_snapshot(
        &mut self,
        snapshot: &EncryptedEvidenceSnapshot,
        backup_key: &SecretKey,
        min_accepted_generation: u64,
        min_record_count: usize,
    ) -> Result<EvidenceRestoreReport, CommsError> {
        self.evidence.restore_with_floor(
            snapshot,
            backup_key,
            min_accepted_generation,
            min_record_count,
        )
    }

    /// Borrows the read-only separated reputation evidence ledger.
    #[must_use]
    pub fn evidence_ledger(&self) -> &EvidenceLedger {
        &self.evidence
    }

    /// Decrypts only non-expired conversational messages at `export_now` into zeroizing
    /// [`DecryptedVaultRecord`]s exclusively for authenticated encrypted snapshot export
    /// (`W4-AUD-011`).
    pub(crate) fn export_decrypted_records(
        &self,
        export_now: u64,
    ) -> Result<Vec<DecryptedVaultRecord>, CommsError> {
        let suite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;
        let mut records = Vec::new();
        for entry in self.messages.values() {
            if entry.is_expired(export_now) {
                continue;
            }
            let aad = vault_message_aad(
                entry.id,
                entry.sent_at,
                entry.retention,
                entry.padding_block_size,
            )?;
            let body = aead_decrypt(
                suite,
                &entry.per_message_key,
                entry.nonce.as_slice(),
                entry.ciphertext.as_slice(),
                &aad,
            )?;
            records.push(DecryptedVaultRecord {
                id: entry.id,
                retention: entry.retention,
                sent_at: entry.sent_at,
                read_at: entry.read_at,
                padding_block_size: entry.padding_block_size,
                body,
            });
        }
        Ok(records)
    }

    /// Returns the monotonic internal per-message storage counter (strictly crate-internal
    /// for authenticated snapshot persistence, `W4-AUD-001`).
    pub(crate) fn storage_counter(&self) -> u64 {
        self.storage_counter
    }

    /// Raises `storage_counter` monotonically to at least `floor` (never decreases).
    pub(crate) fn set_storage_counter_monotonic(&mut self, floor: u64) {
        self.storage_counter = self.storage_counter.max(floor);
    }

    /// Seals a single non-expired restored message directly into a heap-pinned
    /// `Box<StoredMessage>` entry without stack key staging (`W4-AUD-003`).
    pub(crate) fn store_restored_message(
        &mut self,
        input: &RestoredMessageInput<'_>,
    ) -> Result<(), CommsError> {
        input.retention.validate()?;
        if let Some(bs) = input.padding_block_size {
            validate_block_size(bs)?;
        }
        if let Some(read_ts) = input.read_at
            && read_ts < input.sent_at
        {
            return Err(CommsError::InvalidSnapshot);
        }
        if self.messages.contains_key(&input.id) {
            return Err(CommsError::InvalidSnapshot);
        }
        self.seal_and_insert(input)
    }

    /// Transactionally replaces ONLY conversational messages from restored snapshot inputs,
    /// filtering expired records BEFORE deriving keys or sealing (`W4-AUD-011`), advancing
    /// `storage_counter` monotonically from `max(self.storage_counter, snapshot_storage_counter)`
    /// (`W4-AUD-001`), zeroizing superseded entries, and leaving `self.evidence` completely
    /// untouched. A message this vault knows was read keeps its earliest first-read time, and one
    /// that was removed after it was read is not restored.
    pub(crate) fn replace_messages_transactionally(
        &mut self,
        inputs: &[RestoredMessageInput<'_>],
        snapshot_storage_counter: u64,
        restore_now: u64,
    ) -> Result<PurgeReport, CommsError> {
        let mut trial_counter = self.storage_counter.max(snapshot_storage_counter);
        let mut seen_ids: BTreeSet<MessageId> = BTreeSet::new();
        let mut new_messages: BTreeMap<MessageId, Box<StoredMessage>> = BTreeMap::new();
        let mut encoded_len = 0usize;
        let mut purged = Vec::new();

        for input in inputs {
            input.retention.validate()?;
            if let Some(bs) = input.padding_block_size {
                validate_block_size(bs)?;
            }
            if let Some(read_ts) = input.read_at
                && read_ts < input.sent_at
            {
                return Err(CommsError::InvalidSnapshot);
            }
            if !seen_ids.insert(input.id) {
                return Err(CommsError::InvalidSnapshot);
            }
            let read_at = self.earliest_read_at(input);
            let still_stored = self
                .messages
                .get(&input.id)
                .is_some_and(|entry| entry.sent_at == input.sent_at);
            let removed = !still_stored
                && self
                    .read_latches
                    .get(input.id, input.sent_at)
                    .is_some_and(|latch| latch.removed);
            if removed
                || input
                    .retention
                    .is_expired(input.sent_at, read_at, restore_now)
            {
                purged.push((input.id, input.retention, input.sent_at, read_at, removed));
                continue;
            }
            let next_counter = trial_counter
                .checked_add(1)
                .ok_or(CommsError::CounterOverflow)?;
            let entry = seal_stored_message(
                &self.storage_master_key,
                &self.instance_salt,
                trial_counter,
                input.id,
                input.body,
                input.retention,
                input.sent_at,
                read_at,
                input.padding_block_size,
            )?;
            trial_counter = next_counter;
            encoded_len = encoded_len.saturating_add(entry.encoded_len());
            new_messages.insert(input.id, entry);
        }

        for mut entry in core::mem::replace(&mut self.messages, new_messages).into_values() {
            self.read_latches.remember(
                entry.id,
                entry.retention,
                entry.sent_at,
                entry.read_at,
                false,
            );
            entry.zeroize();
        }
        for &(id, retention, sent_at, read_at, removed) in &purged {
            self.read_latches
                .remember(id, retention, sent_at, read_at, removed);
        }
        self.encoded_len = encoded_len;
        self.storage_counter = trial_counter;
        Ok(PurgeReport {
            purged_messages: purged.len(),
            remaining_messages: self.messages.len(),
            untouched_evidence_records: self.evidence.len(),
        })
    }

    #[cfg(test)]
    pub(crate) fn message_entry_ptr(&self, id: &MessageId) -> Option<usize> {
        self.messages
            .get(id)
            .map(|boxed| core::ptr::from_ref(boxed.as_ref()) as usize)
    }

    #[cfg(test)]
    pub(crate) fn storage_counter_for_test(&self) -> u64 {
        self.storage_counter
    }

    #[cfg(test)]
    pub(crate) fn message_key_and_nonce_for_test(
        &self,
        id: &MessageId,
    ) -> Option<([u8; crate::aead::KEY_LEN], [u8; XCHACHA_NONCE_LEN])> {
        self.messages
            .get(id)
            .map(|boxed| (*boxed.per_message_key.as_bytes(), *boxed.nonce))
    }

    #[cfg(test)]
    pub(crate) fn corrupt_ciphertext_for_test(&mut self, id: &MessageId) {
        if let Some(entry) = self.messages.get_mut(id)
            && let Some(first) = entry.ciphertext.first_mut()
        {
            *first ^= 0xFF;
        }
    }
}

impl Zeroize for VaultCompartment {
    fn zeroize(&mut self) {
        self.storage_master_key.zeroize();
        for entry in self.messages.values_mut() {
            entry.zeroize();
        }
        self.messages.clear();
        self.encoded_len = 0;
        self.read_latches = ReadLatches::default();
    }
}

impl Drop for VaultCompartment {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VaultCompartment {}

impl fmt::Debug for VaultCompartment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultCompartment")
            .field("message_count", &self.messages.len())
            .field("evidence_count", &self.evidence.len())
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::tests::SnapshotTestRng;

    #[test]
    fn latch_position_compaction_preserves_order_and_refreshes_reused_ids() {
        let mut latches = ReadLatches::default();
        let policy = RetentionPolicy::AfterRead { ttl_secs: 100 };
        let [a, b, c] = [1, 2, 3].map(|n| MessageId([n; 16]));
        latches.remember(a, policy, 10, Some(11), false);
        latches.remember(b, policy, 10, Some(12), false);
        latches.remember(a, policy, 10, Some(13), true);
        latches.next_position = usize::MAX;
        latches.remember(c, policy, 10, Some(14), false);
        assert_eq!(
            latches.order.values().copied().collect::<Vec<_>>(),
            [b, a, c]
        );
        assert!(
            latches
                .get(a, 10)
                .is_some_and(|l| l.removed && l.read_at == 11)
        );
        latches.remember(a, policy, 30, Some(31), false);
        assert!(latches.get(a, 10).is_none());
        assert!(
            latches
                .get(a, 30)
                .is_some_and(|l| !l.removed && l.read_at == 31)
        );
        assert_eq!(
            latches.order.values().copied().collect::<Vec<_>>(),
            [b, c, a]
        );
    }

    #[test]
    fn read_latches_compaction_and_recency_eviction_property() {
        let mut state: u64 = 0x91E1_0DA5_C79E_7B1D;
        let mut next_u64 = || -> u64 {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        let id_of = |n: usize| MessageId((n as u128).to_be_bytes());
        let after_read = RetentionPolicy::AfterRead { ttl_secs: 60 };
        let mut latches = ReadLatches::default();
        // Reference LRU oracle: ordered oldest -> newest as (id, sent_at, read_at, removed).
        let mut oracle: Vec<(MessageId, u64, u64, bool)> = Vec::new();

        // Phase 1: 500 randomized updates across repeated usize::MAX compaction boundaries.
        for step in 0..500usize {
            if step % 17 == 0 {
                let headroom = (next_u64() as usize) % 4;
                latches.next_position = usize::MAX - headroom;
            }
            let id = id_of((next_u64() as usize) % 32);
            let policy = match next_u64() % 5 {
                0 => RetentionPolicy::NoExpiry,
                1 => RetentionPolicy::AfterSend { ttl_secs: 30 },
                _ => after_read,
            };
            let sent_at = 1_000 + (next_u64() % 3) * 100;
            let read_at = if next_u64() % 6 == 0 {
                None
            } else {
                Some(sent_at + (next_u64() % 50))
            };
            let removed = (next_u64() & 1) == 1;

            latches.remember(id, policy, sent_at, read_at, removed);

            if let (RetentionPolicy::AfterRead { .. }, Some(read_ts)) = (policy, read_at) {
                let mut merged_read = read_ts;
                if let Some(pos) = oracle.iter().position(|(oid, _, _, _)| *oid == id) {
                    let (_, prev_sent, prev_read, _) = oracle.remove(pos);
                    if prev_sent == sent_at {
                        merged_read = prev_read.min(read_ts);
                    }
                }
                oracle.push((id, sent_at, merged_read, removed));
            }

            // Structural and semantic invariants after every step.
            assert_eq!(latches.by_id.len(), oracle.len());
            assert_eq!(latches.order.len(), oracle.len());
            let got_order: Vec<MessageId> = latches.order.values().copied().collect();
            let want_order: Vec<MessageId> = oracle.iter().map(|(oid, _, _, _)| *oid).collect();
            assert_eq!(got_order, want_order);
            for (&pos, &oid) in &latches.order {
                assert!(
                    latches
                        .by_id
                        .get(&oid)
                        .is_some_and(|entry| entry.position == pos)
                );
            }
            for &(oid, osent, oread, orem) in &oracle {
                assert!(
                    latches
                        .get(oid, osent)
                        .is_some_and(|l| l.read_at == oread && l.removed == orem)
                );
                assert!(latches.get(oid, osent.wrapping_add(1)).is_none());
            }
        }

        // Phase 2: Capacity boundary eviction at MAX_SNAPSHOT_RECORDS with compaction at capacity.
        let mut cap_latches = ReadLatches::default();
        for n in 0..MAX_SNAPSHOT_RECORDS {
            cap_latches.remember(id_of(n), after_read, 500, Some(510 + (n as u64 % 5)), false);
        }
        assert_eq!(cap_latches.by_id.len(), MAX_SNAPSHOT_RECORDS);
        assert_eq!(cap_latches.order.len(), MAX_SNAPSHOT_RECORDS);

        // Refresh hot IDs (0..8) with earlier read_at and removed=true, then force compaction at capacity.
        for n in 0..8usize {
            cap_latches.remember(id_of(n), after_read, 500, Some(505), true);
        }
        cap_latches.next_position = usize::MAX - 2;

        // Insert 128 new distinct IDs beyond capacity; oldest unrefreshed IDs (8..136) must evict.
        for extra in 0..128usize {
            let new_id = id_of(MAX_SNAPSHOT_RECORDS + extra);
            cap_latches.remember(new_id, after_read, 600, Some(605), false);
        }
        assert_eq!(cap_latches.by_id.len(), MAX_SNAPSHOT_RECORDS);
        assert_eq!(cap_latches.order.len(), MAX_SNAPSHOT_RECORDS);
        assert!(cap_latches.next_position <= MAX_SNAPSHOT_RECORDS + 128);

        for evicted in 8..136usize {
            assert!(cap_latches.get(id_of(evicted), 500).is_none());
        }
        for hot in 0..8usize {
            assert!(
                cap_latches
                    .get(id_of(hot), 500)
                    .is_some_and(|l| l.removed && l.read_at == 505)
            );
        }
        for newest in 0..128usize {
            assert!(
                cap_latches
                    .get(id_of(MAX_SNAPSHOT_RECORDS + newest), 600)
                    .is_some_and(|l| !l.removed && l.read_at == 605)
            );
        }
    }

    #[test]
    fn recently_removed_read_message_survives_latch_eviction() -> Result<(), CommsError> {
        let mut rng = SnapshotTestRng::new(0x3D);
        let backup_key = SecretKey::from_bytes([0x2A; 32]);
        let mut vault = VaultCompartment::new(SecretKey::from_bytes([0x33; 32]), &mut rng)?;
        let policy = RetentionPolicy::AfterRead { ttl_secs: 100 };
        let id = MessageId([0; 16]);
        vault.store_message(id, b"read once", policy, 10, None)?;
        let snap = vault.export_snapshot(
            &backup_key,
            1,
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
            10,
            &mut rng,
        )?;
        vault.mark_read(&id, 11)?;
        vault.restore_messages_from_snapshot(&snap, &backup_key, 1, 12)?;

        // Fill the remaining history without sealing 65,535 unrelated messages.
        let other = |n: usize| MessageId((n as u128).to_be_bytes());
        for n in 1..MAX_SNAPSHOT_RECORDS {
            vault
                .read_latches
                .remember(other(n), policy, 10, Some(12), false);
        }
        vault.remove_message(&id)?;
        vault
            .read_latches
            .remember(other(MAX_SNAPSHOT_RECORDS), policy, 10, Some(13), false);
        assert_eq!(vault.read_latches.by_id.len(), MAX_SNAPSHOT_RECORDS);
        assert_eq!(vault.read_latches.order.len(), MAX_SNAPSHOT_RECORDS);
        let report = vault.restore_messages_from_snapshot(&snap, &backup_key, 1, 14)?;
        assert_eq!((report.restored_count, report.purged_on_restore), (0, 1));
        assert!(!vault.contains_message(&id));
        assert!(vault.read_latches.get(other(1), 10).is_none());
        assert!(
            vault
                .read_latches
                .get(id, 10)
                .is_some_and(|l| l.removed && l.read_at == 11)
        );
        Ok(())
    }

    #[test]
    fn tampering_stored_retention_ttl_fails_vault_aead_authentication() -> Result<(), CommsError> {
        let mut rng = SnapshotTestRng::new(0x3A);
        let mut vault = VaultCompartment::new(SecretKey::from_bytes([0x3Au8; 32]), &mut rng)?;
        let id = MessageId([0x42u8; 16]);
        vault.store_message(
            id,
            b"sensitive chat text",
            RetentionPolicy::AfterSend { ttl_secs: 60 },
            1_000,
            None,
        )?;

        // Simulate local metadata tampering trying to turn AfterSend(60) into NoExpiry!
        if let Some(entry) = vault.messages.get_mut(&id) {
            entry.retention = RetentionPolicy::NoExpiry;
        }
        assert_eq!(
            vault.read_message(&id, 1_010),
            Err(CommsError::AuthenticationFailed)
        );
        Ok(())
    }

    #[test]
    fn stored_message_zeroize_wipes_key_nonce_and_ciphertext_bytes() -> Result<(), CommsError> {
        let mut rng = SnapshotTestRng::new(0x7D);
        let mut vault = VaultCompartment::new(SecretKey::from_bytes([0x7Du8; 32]), &mut rng)?;
        let id = MessageId([0x11u8; 16]);
        vault.store_message(
            id,
            b"secret message to wipe",
            RetentionPolicy::AfterSend { ttl_secs: 10 },
            500,
            Some(64),
        )?;

        let mut entry = vault
            .messages
            .remove(&id)
            .ok_or(CommsError::MessageNotFound)?;
        assert!(!entry.per_message_key.is_all_zero());
        assert!(!entry.ciphertext.is_empty());

        entry.zeroize();
        assert!(entry.per_message_key.is_all_zero());
        assert!(entry.nonce.iter().all(|&b| b == 0));
        assert!(entry.ciphertext.is_empty());
        Ok(())
    }

    #[test]
    fn stored_message_heap_address_is_pinned_across_btree_rebalancing_and_removal()
    -> Result<(), CommsError> {
        let mut rng = SnapshotTestRng::new(0x6E);
        let mut vault = VaultCompartment::new(SecretKey::from_bytes([0x6Eu8; 32]), &mut rng)?;
        let target_id = MessageId([0x80u8; 16]);
        vault.store_message(
            target_id,
            b"pinned-secret-payload",
            RetentionPolicy::NoExpiry,
            1_000,
            None,
        )?;
        let initial_ref: &StoredMessage = vault
            .messages
            .get(&target_id)
            .ok_or(CommsError::MessageNotFound)?;
        let initial_addr = core::ptr::from_ref(initial_ref) as usize;

        // Insert 48 surrounding messages to force multiple BTreeMap node splits/rebalances.
        for i in 0u8..48 {
            let key_byte = if i < 24 {
                i
            } else {
                0x90u8.wrapping_add(i - 24)
            };
            vault.store_message(
                MessageId([key_byte; 16]),
                b"neighbor",
                RetentionPolicy::AfterSend { ttl_secs: 10 },
                1_000,
                None,
            )?;
        }
        // Purge all 48 neighbors to trigger BTreeMap merges/steals.
        let _ = vault.purge_expired(1_010);

        let after_rebalance_ref: &StoredMessage = vault
            .messages
            .get(&target_id)
            .ok_or(CommsError::MessageNotFound)?;
        let after_rebalance_addr = core::ptr::from_ref(after_rebalance_ref) as usize;
        assert_eq!(after_rebalance_addr, initial_addr);

        // Removing from BTreeMap must move only a pointer, keeping StoredMessage at the exact same address.
        let mut removed = vault
            .messages
            .remove(&target_id)
            .ok_or(CommsError::MessageNotFound)?;
        let after_remove_ref: &StoredMessage = &removed;
        let after_remove_addr = core::ptr::from_ref(after_remove_ref) as usize;
        assert_eq!(after_remove_addr, initial_addr);
        removed.zeroize();
        Ok(())
    }

    #[test]
    fn vault_storage_master_key_is_heap_pinned_across_moves_and_accepts_boxed_key()
    -> Result<(), CommsError> {
        let mut rng = SnapshotTestRng::new(0x5F);
        let boxed_key = SecretKey::from_bytes_boxed([0x5Fu8; 32]);
        let key_heap_addr = core::ptr::from_ref(boxed_key.as_ref()) as usize;

        let vault = VaultCompartment::new(boxed_key, &mut rng)?;
        assert_eq!(
            core::ptr::from_ref(vault.storage_master_key.as_ref()) as usize,
            key_heap_addr
        );

        // Moving VaultCompartment must copy only the 8-byte Box pointer; key stays at exact heap address!
        let moved_vault = vault;
        assert_eq!(
            core::ptr::from_ref(moved_vault.storage_master_key.as_ref()) as usize,
            key_heap_addr
        );

        // Passing a stack SecretKey by value also moves it into heap-pinned Box<SecretKey>.
        let value_vault = VaultCompartment::new(SecretKey::from_bytes([0x6Eu8; 32]), &mut rng)?;
        let val_addr = core::ptr::from_ref(value_vault.storage_master_key.as_ref()) as usize;
        let moved_value_vault = value_vault;
        assert_eq!(
            core::ptr::from_ref(moved_value_vault.storage_master_key.as_ref()) as usize,
            val_addr
        );
        Ok(())
    }
}
