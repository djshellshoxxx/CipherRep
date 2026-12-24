//! Optional forward-secret symmetric + X25519 DH ratchet session (`FsSession`) and
//! explicitly opt-in non-forward-secret static PSK session (`StaticPskSession`).
//!
//! ## Security Properties (Forward Secrecy vs. Post-Compromise Security)
//!
//! Per `CR-COM-001`, these two properties are explicitly distinguished:
//!
//! - **Forward Secrecy (FS):** Every message sent or received advances the symmetric chain key
//!   through one-way HKDF-SHA256 (`CHAIN_STEP`), derives a single-use message key and
//!   deterministic nonce (`MESSAGE_KEY` / `MESSAGE_NONCE`), and **immediately zeroizes** the
//!   consumed message key and previous chain key. Compromise of current session state after
//!   message `N` cannot decrypt past messages `0..N-1` (assuming prior state was wiped from
//!   memory and not backed up elsewhere).
//! - **Post-Compromise Security (PCS):** Advancing only the symmetric chain does *not* heal an
//!   already-compromised session. Healing requires a Diffie-Hellman ratchet step
//!   ([`FsSession::ratchet_dh_step`] or a bidirectional reply exchange) that mixes fresh X25519
//!   ephemeral entropy (`DH(new_local, remote)`) into the root key via `DH_RATCHET`. Once a fresh
//!   DH exchange completes without active MITM interception, an adversary holding the prior
//!   compromised state cannot derive future keys.
//!
//! ## Qualification Status
//!
//! `experimental-unqualified`. Built exclusively on established libraries (`x25519-dalek`,
//! `hkdf`, `sha2`, `chacha20poly1305`, `aes-gcm`, `zeroize`, `subtle`), pending independent
//! cryptographic review and resolution of owner gate D3.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use hkdf::Hkdf;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aead::{
    AES_GCM_NONCE_LEN, AadContext, KEY_LEN, PlaintextBuf, SecretKey, XCHACHA_NONCE_LEN,
    aead_decrypt, aead_encrypt, open_padded, seal_padded, validate_block_size,
};
use crate::error::CommsError;
use crate::retention::RetentionPolicy;
use crate::suite::{CommSuite, PROTOCOL_VERSION, SuitePolicy, hkdf_labels};

/// Maximum number of out-of-order skipped message keys retained per session (DoS bound).
pub const MAX_SKIPPED_KEYS: usize = 64;

/// Maximum number of peer sessions a [`StaticPskSession`] tracks for replay rejection.
///
/// Forgetting a peer session would make its messages replayable, so further peer sessions are
/// refused instead ([`CommsError::PeerSessionLimitReached`]) until the parties agree on a new PSK.
pub const MAX_STATIC_PSK_PEER_SESSIONS: usize = 1_024;

/// Maximum number of historical remote DH public keys tracked for replay detection.
const MAX_SEEN_REMOTE_DH_KEYS: usize = 256;

/// Constant-time check rejecting all-zero 32-byte public keys.
fn ensure_nonzero_public_key(pk: &[u8; 32]) -> Result<(), CommsError> {
    if bool::from(pk.ct_eq(&[0u8; 32])) {
        return Err(CommsError::WeakOrLowOrderKey);
    }
    Ok(())
}

/// X25519 ratchet keypair with automatic zeroization on drop and redacted `Debug`.
///
/// Intentionally does NOT implement `Copy`, `Clone`, or `Serialize`.
pub struct RatchetKeyPair {
    secret: StaticSecret,
    public: [u8; 32],
}

impl RatchetKeyPair {
    /// Generates a fresh X25519 keypair from an injected cryptographic RNG.
    #[must_use]
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let secret = StaticSecret::random_from_rng(rng);
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    /// Generates a fresh X25519 keypair using OS randomness (`rand_core::OsRng`).
    #[cfg(feature = "os-rng")]
    #[must_use]
    pub fn generate_os() -> Self {
        let mut rng = rand_core::OsRng;
        Self::generate(&mut rng)
    }

    /// Returns the 32-byte X25519 public key.
    #[must_use]
    pub fn public_bytes(&self) -> [u8; 32] {
        self.public
    }

    /// Performs X25519 Diffie-Hellman and rejects all-zero or low-order public keys fail-closed.
    pub fn diffie_hellman_checked(
        &self,
        remote_public: &[u8; 32],
    ) -> Result<SecretKey, CommsError> {
        ensure_nonzero_public_key(remote_public)?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(*remote_public));
        if !shared.was_contributory() {
            return Err(CommsError::WeakOrLowOrderKey);
        }
        let key = SecretKey::new_with(|dst| dst.copy_from_slice(shared.as_bytes()));
        if key.is_all_zero() {
            return Err(CommsError::WeakOrLowOrderKey);
        }
        Ok(key)
    }

    /// Overwrites the underlying secret with zeros (used when manually zeroizing a session).
    fn wipe_in_place(&mut self) {
        self.secret = StaticSecret::from([0u8; 32]);
        self.public.zeroize();
    }
}

impl fmt::Debug for RatchetKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RatchetKeyPair([REDACTED])")
    }
}

/// Authenticated wire header for a ratcheted message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetHeader {
    /// Experimental protocol version.
    pub protocol_version: u16,
    /// Forward-secret communication suite.
    pub suite: CommSuite,
    /// Opaque sender identifier.
    pub sender_id: Vec<u8>,
    /// Sender's current X25519 ratchet public key.
    pub dh_public: [u8; 32],
    /// Sender's monotonic DH epoch (starts at 1).
    pub epoch: u64,
    /// Number of messages sent in the sender's previous DH epoch.
    pub prev_chain_len: u64,
    /// Zero-based message counter within `epoch`.
    pub counter: u64,
    /// Retention policy authenticated in AEAD AAD.
    pub retention: RetentionPolicy,
    /// Caller-supplied sending timestamp (Unix epoch seconds) authenticated in AEAD AAD.
    pub sent_at: u64,
    /// Optional power-of-two padding block size used when sealing.
    pub padding_block_size: Option<u32>,
}

/// Authenticated encrypted message emitted by [`FsSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetMessage {
    /// Authenticated header fields.
    pub header: RatchetHeader,
    /// AEAD ciphertext including 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
}

/// Fixed-size zeroizing AEAD nonce buffer avoiding heap `Vec` spare-capacity partial wipes (AUD-012).
enum NonceBytes {
    /// 192-bit nonce for XChaCha20-Poly1305 suites.
    XChaCha(Zeroizing<[u8; XCHACHA_NONCE_LEN]>),
    /// 96-bit nonce for AES-256-GCM suites.
    AesGcm(Zeroizing<[u8; AES_GCM_NONCE_LEN]>),
}

impl NonceBytes {
    fn new_for_suite(suite: CommSuite) -> Self {
        match suite {
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp
            | CommSuite::StaticPskXChaCha20Poly1305V0Exp => {
                Self::XChaCha(Zeroizing::new([0u8; XCHACHA_NONCE_LEN]))
            }
            CommSuite::Aes256GcmX25519HkdfSha256V0Exp => {
                Self::AesGcm(Zeroizing::new([0u8; AES_GCM_NONCE_LEN]))
            }
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::XChaCha(buf) => buf.as_slice(),
            Self::AesGcm(buf) => buf.as_slice(),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::XChaCha(buf) => buf.as_mut_slice(),
            Self::AesGcm(buf) => buf.as_mut_slice(),
        }
    }
}

impl Zeroize for NonceBytes {
    fn zeroize(&mut self) {
        match self {
            Self::XChaCha(buf) => buf.zeroize(),
            Self::AesGcm(buf) => buf.zeroize(),
        }
    }
}

impl ZeroizeOnDrop for NonceBytes {}

/// Map key identifying a skipped message by `(remote_dh_public, counter)`.
type SkippedKeyId = ([u8; 32], u64);

/// Batch of heap-boxed skipped message keys prepared during transactional trial decryption.
type SkippedKeyBatch = Vec<(SkippedKeyId, Box<SkippedKeyEntry>)>;

/// Single skipped out-of-order message key + deterministic nonce, zeroized on drop.
struct SkippedKeyEntry {
    epoch: u64,
    msg_key: SecretKey,
    nonce: NonceBytes,
}

impl Zeroize for SkippedKeyEntry {
    fn zeroize(&mut self) {
        self.epoch = 0;
        self.msg_key.zeroize();
        self.nonce.zeroize();
    }
}

impl Drop for SkippedKeyEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SkippedKeyEntry {}

/// Builds the fixed-size HKDF salt binding suite, conversation ID, and optional session salt.
///
/// HMAC zero-pads short keys, so using the raw variable-length ID as salt would give IDs that
/// differ only in trailing NUL bytes the same keys. Hashing the length-prefixed ID avoids that.
fn conversation_hkdf_salt(
    suite: CommSuite,
    conversation_id: &[u8],
    session_salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CommsError> {
    let id_len =
        u32::try_from(conversation_id.len()).map_err(|_| CommsError::KeyDerivationFailed)?;
    let mut hasher = Sha256::new();
    hasher.update(suite.wire_id().to_be_bytes());
    hasher.update(id_len.to_be_bytes());
    hasher.update(conversation_id);
    hasher.update(session_salt);
    Ok(Zeroizing::new(hasher.finalize().into()))
}

/// Derives the initial root key from the handshake shared secret, suite, and conversation ID.
fn kdf_root_init(
    suite: CommSuite,
    conversation_id: &[u8],
    initial_shared: &SecretKey,
) -> Result<SecretKey, CommsError> {
    let salt = conversation_hkdf_salt(suite, conversation_id, &[])?;
    let hk = Hkdf::<Sha256>::new(Some(salt.as_slice()), initial_shared.as_bytes());
    let root = SecretKey::try_new_with(|dst| {
        hk.expand(hkdf_labels::ROOT_INIT, dst)
            .map_err(|_| CommsError::KeyDerivationFailed)
    })?;
    if root.is_all_zero() {
        return Err(CommsError::KeyDerivationFailed);
    }
    Ok(root)
}

/// Advances `(root_key, dh_shared)` into `(next_root_key, new_chain_key)` via HKDF-SHA256.
fn kdf_dh_ratchet(
    suite: CommSuite,
    root_key: &SecretKey,
    dh_shared: &SecretKey,
) -> Result<(SecretKey, SecretKey), CommsError> {
    let hk = Hkdf::<Sha256>::new(Some(root_key.as_bytes()), dh_shared.as_bytes());
    let mut info = Vec::with_capacity(hkdf_labels::DH_RATCHET.len() + 2);
    info.extend_from_slice(hkdf_labels::DH_RATCHET);
    info.extend_from_slice(&suite.wire_id().to_be_bytes());

    let mut okm = Zeroizing::new([0u8; KEY_LEN * 2]);
    hk.expand(&info, okm.as_mut())
        .map_err(|_| CommsError::KeyDerivationFailed)?;

    let root_slice = okm.get(0..KEY_LEN).ok_or(CommsError::KeyDerivationFailed)?;
    let chain_slice = okm
        .get(KEY_LEN..KEY_LEN * 2)
        .ok_or(CommsError::KeyDerivationFailed)?;
    let next_root = SecretKey::from_slice(root_slice)?;
    let next_chain = SecretKey::from_slice(chain_slice)?;
    if next_root.is_all_zero() || next_chain.is_all_zero() {
        return Err(CommsError::KeyDerivationFailed);
    }
    Ok((next_root, next_chain))
}

/// Advances a symmetric chain key by one message step, producing
/// `(next_chain_key, single_use_msg_key, deterministic_nonce)`.
fn kdf_chain_step(
    suite: CommSuite,
    chain_key: &SecretKey,
    epoch: u64,
    counter: u64,
) -> Result<(SecretKey, SecretKey, NonceBytes), CommsError> {
    let salt = Zeroizing::new(suite.wire_id().to_be_bytes());
    let hk = Hkdf::<Sha256>::new(Some(salt.as_slice()), chain_key.as_bytes());

    let mut step_info = Vec::with_capacity(hkdf_labels::CHAIN_STEP.len() + 16);
    step_info.extend_from_slice(hkdf_labels::CHAIN_STEP);
    step_info.extend_from_slice(&epoch.to_be_bytes());
    step_info.extend_from_slice(&counter.to_be_bytes());

    let mut key_info = Vec::with_capacity(hkdf_labels::MESSAGE_KEY.len() + 16);
    key_info.extend_from_slice(hkdf_labels::MESSAGE_KEY);
    key_info.extend_from_slice(&epoch.to_be_bytes());
    key_info.extend_from_slice(&counter.to_be_bytes());

    let mut nonce_info = Vec::with_capacity(hkdf_labels::MESSAGE_NONCE.len() + 16);
    nonce_info.extend_from_slice(hkdf_labels::MESSAGE_NONCE);
    nonce_info.extend_from_slice(&epoch.to_be_bytes());
    nonce_info.extend_from_slice(&counter.to_be_bytes());

    let next_chain = SecretKey::try_new_with(|dst| {
        hk.expand(&step_info, dst)
            .map_err(|_| CommsError::KeyDerivationFailed)
    })?;
    let msg_key = SecretKey::try_new_with(|dst| {
        hk.expand(&key_info, dst)
            .map_err(|_| CommsError::KeyDerivationFailed)
    })?;
    let mut nonce_buf = NonceBytes::new_for_suite(suite);
    hk.expand(&nonce_info, nonce_buf.as_mut_slice())
        .map_err(|_| CommsError::KeyDerivationFailed)?;

    if next_chain.is_all_zero() || msg_key.is_all_zero() {
        return Err(CommsError::KeyDerivationFailed);
    }
    Ok((next_chain, msg_key, nonce_buf))
}

/// Copies a `SecretKey` strictly within this module for transactional trial decryption so
/// failed decrypt attempts leave session state untouched while temporary keys are zeroized.
fn clone_key_for_trial(key: &SecretKey) -> SecretKey {
    SecretKey::new_with(|dst| dst.copy_from_slice(key.as_bytes()))
}

/// Optional forward-secret symmetric + X25519 DH ratchet session.
///
/// Guarantees:
/// - Rejects non-forward-secret suites fail-closed.
/// - Immediately zeroizes consumed message keys and superseded chain/root/DH keys.
/// - Transactional decryption: forged or tampered packets never mutate session state.
/// - Bounded out-of-order skipped-key store (`MAX_SKIPPED_KEYS`) with replay rejection.
pub struct FsSession {
    suite: CommSuite,
    conversation_id: Vec<u8>,
    local_id: Vec<u8>,
    root_key: SecretKey,
    dh_local: RatchetKeyPair,
    dh_remote: Option<[u8; 32]>,
    send_chain: Option<SecretKey>,
    recv_chain: Option<SecretKey>,
    send_epoch: u64,
    prev_send_chain_len: u64,
    send_counter: u64,
    recv_epoch: u64,
    recv_counter: u64,
    needs_send_ratchet: bool,
    /// Boxed entries pin secret keys/nonces at stable heap addresses so B-tree rebalancing,
    /// eviction, and removal move only 8-byte pointers while `Zeroize`/`Drop` wipes in place.
    skipped_keys: BTreeMap<SkippedKeyId, Box<SkippedKeyEntry>>,
    skipped_order: VecDeque<SkippedKeyId>,
    seen_remote_dh_keys: BTreeSet<[u8; 32]>,
    seen_remote_dh_order: VecDeque<[u8; 32]>,
}

impl FsSession {
    /// Initializes the initiator side of a forward-secret ratchet session.
    ///
    /// Performs the initial X25519 DH ratchet step against `remote_dh_public` using a fresh
    /// ephemeral keypair generated from `rng`, establishing sending epoch 1.
    pub fn init_initiator<R: RngCore + CryptoRng>(
        suite: CommSuite,
        conversation_id: Vec<u8>,
        local_id: Vec<u8>,
        initial_shared: &SecretKey,
        remote_dh_public: [u8; 32],
        rng: &mut R,
    ) -> Result<Self, CommsError> {
        if !suite.is_forward_secret() {
            return Err(CommsError::NonForwardSecretNotPermitted);
        }
        if initial_shared.is_all_zero() {
            return Err(CommsError::WeakOrLowOrderKey);
        }
        ensure_nonzero_public_key(&remote_dh_public)?;

        let root_0 = kdf_root_init(suite, &conversation_id, initial_shared)?;
        let dh_local = RatchetKeyPair::generate(rng);
        let dh_out = dh_local.diffie_hellman_checked(&remote_dh_public)?;
        let (root_1, send_chain) = kdf_dh_ratchet(suite, &root_0, &dh_out)?;

        Ok(Self {
            suite,
            conversation_id,
            local_id,
            root_key: root_1,
            dh_local,
            dh_remote: Some(remote_dh_public),
            send_chain: Some(send_chain),
            recv_chain: None,
            send_epoch: 1,
            prev_send_chain_len: 0,
            send_counter: 0,
            recv_epoch: 0,
            recv_counter: 0,
            needs_send_ratchet: false,
            skipped_keys: BTreeMap::new(),
            skipped_order: VecDeque::new(),
            seen_remote_dh_keys: BTreeSet::new(),
            seen_remote_dh_order: VecDeque::new(),
        })
    }

    /// Initializes the responder side of a forward-secret ratchet session.
    ///
    /// The responder's `local_dh` public key must have been supplied to the initiator.
    pub fn init_responder(
        suite: CommSuite,
        conversation_id: Vec<u8>,
        local_id: Vec<u8>,
        initial_shared: &SecretKey,
        local_dh: RatchetKeyPair,
    ) -> Result<Self, CommsError> {
        if !suite.is_forward_secret() {
            return Err(CommsError::NonForwardSecretNotPermitted);
        }
        if initial_shared.is_all_zero() {
            return Err(CommsError::WeakOrLowOrderKey);
        }
        ensure_nonzero_public_key(&local_dh.public_bytes())?;

        let root_0 = kdf_root_init(suite, &conversation_id, initial_shared)?;

        Ok(Self {
            suite,
            conversation_id,
            local_id,
            root_key: root_0,
            dh_local: local_dh,
            dh_remote: None,
            send_chain: None,
            recv_chain: None,
            send_epoch: 0,
            prev_send_chain_len: 0,
            send_counter: 0,
            recv_epoch: 0,
            recv_counter: 0,
            needs_send_ratchet: true,
            skipped_keys: BTreeMap::new(),
            skipped_order: VecDeque::new(),
            seen_remote_dh_keys: BTreeSet::new(),
            seen_remote_dh_order: VecDeque::new(),
        })
    }

    /// Executes an explicit X25519 DH ratchet step, returning the new local public key.
    ///
    /// Generates fresh X25519 ephemeral entropy, mixes it into `root_key`, replaces the sending
    /// chain key, increments `send_epoch`, and immediately zeroizes the previous DH secret,
    /// root key, and sending chain key.
    ///
    /// The peer has to receive at least one message of every epoch. Calling this again before a
    /// message of the current epoch arrived ends the session: neither side can decrypt new messages
    /// of the other after that. This includes stepping twice in a row and, for an initiator, stepping
    /// before the first message. If the messages go through a [`crate::OfflineQueue`], check
    /// [`crate::OfflineQueue::peer_reaches_current_epoch`] before calling this.
    pub fn ratchet_dh_step<R: RngCore + CryptoRng>(
        &mut self,
        rng: &mut R,
    ) -> Result<[u8; 32], CommsError> {
        let remote_pk = self.dh_remote.ok_or(CommsError::EpochMismatch)?;
        let next_epoch = self
            .send_epoch
            .checked_add(1)
            .ok_or(CommsError::CounterOverflow)?;

        let new_dh = RatchetKeyPair::generate(rng);
        let dh_out = new_dh.diffie_hellman_checked(&remote_pk)?;
        let (new_root, new_send_chain) = kdf_dh_ratchet(self.suite, &self.root_key, &dh_out)?;

        // Explicitly zeroize superseded secrets before replacing them.
        self.root_key.zeroize();
        if let Some(ref mut old_send) = self.send_chain {
            old_send.zeroize();
        }
        self.dh_local.wipe_in_place();

        self.root_key = new_root;
        self.send_chain = Some(new_send_chain);
        self.dh_local = new_dh;
        self.prev_send_chain_len = self.send_counter;
        self.send_counter = 0;
        self.send_epoch = next_epoch;
        self.needs_send_ratchet = false;
        Ok(self.dh_local.public_bytes())
    }

    /// Encrypts and authenticates `plaintext`, binding `retention`, explicit `sent_at` timestamp,
    /// and optional padding block size into AEAD AAD, then advances and zeroizes the consumed
    /// sending chain key.
    pub fn encrypt<R: RngCore + CryptoRng>(
        &mut self,
        plaintext: &[u8],
        retention: RetentionPolicy,
        sent_at: u64,
        padding_block_size: Option<usize>,
        rng: &mut R,
    ) -> Result<RatchetMessage, CommsError> {
        retention.validate()?;
        let padding_u32 = match padding_block_size {
            Some(bs) => {
                validate_block_size(bs)?;
                Some(u32::try_from(bs).map_err(|_| CommsError::InvalidBlockSize)?)
            }
            None => None,
        };

        if self.needs_send_ratchet || self.send_chain.is_none() {
            let _ = self.ratchet_dh_step(rng)?;
        }

        let next_counter = self
            .send_counter
            .checked_add(1)
            .ok_or(CommsError::CounterOverflow)?;
        let current_chain = self.send_chain.as_ref().ok_or(CommsError::EpochMismatch)?;
        let (next_chain, msg_key, nonce) = kdf_chain_step(
            self.suite,
            current_chain,
            self.send_epoch,
            self.send_counter,
        )?;

        let dh_public = self.dh_local.public_bytes();
        let aad = AadContext {
            protocol_version: PROTOCOL_VERSION,
            suite: self.suite,
            conversation_id: self.conversation_id.clone(),
            sender_id: self.local_id.clone(),
            epoch: self.send_epoch,
            counter: self.send_counter,
            prev_chain_len: Some(self.prev_send_chain_len),
            dh_public: Some(dh_public),
            retention,
            sent_at,
            padding_block_size: padding_u32,
        }
        .to_canonical_bytes()?;

        let ciphertext = match padding_block_size {
            Some(bs) => seal_padded(self.suite, &msg_key, nonce.as_slice(), plaintext, &aad, bs)?,
            None => aead_encrypt(self.suite, &msg_key, nonce.as_slice(), plaintext, &aad)?,
        };

        // Immediately zeroize consumed chain key; `msg_key` and `nonce` zeroize on drop.
        if let Some(ref mut old_chain) = self.send_chain {
            old_chain.zeroize();
        }
        self.send_chain = Some(next_chain);

        let header = RatchetHeader {
            protocol_version: PROTOCOL_VERSION,
            suite: self.suite,
            sender_id: self.local_id.clone(),
            dh_public,
            epoch: self.send_epoch,
            prev_chain_len: self.prev_send_chain_len,
            counter: self.send_counter,
            retention,
            sent_at,
            padding_block_size: padding_u32,
        };
        self.send_counter = next_counter;

        Ok(RatchetMessage { header, ciphertext })
    }

    /// Authenticates and decrypts a ratcheted message.
    ///
    /// Transactional: if authentication or header validation fails, session state is completely
    /// unmodified and all trial-derived keys are immediately zeroized.
    pub fn decrypt(&mut self, message: &RatchetMessage) -> Result<PlaintextBuf, CommsError> {
        let hdr = &message.header;
        if hdr.protocol_version != PROTOCOL_VERSION {
            return Err(CommsError::UnsupportedProtocolVersion);
        }
        if hdr.suite != self.suite {
            return Err(CommsError::UnsupportedSuite);
        }
        hdr.retention.validate()?;
        let padding_usize = match hdr.padding_block_size {
            Some(bs) => {
                let u = usize::try_from(bs).map_err(|_| CommsError::InvalidBlockSize)?;
                validate_block_size(u)?;
                Some(u)
            }
            None => None,
        };
        ensure_nonzero_public_key(&hdr.dh_public)?;

        let aad = AadContext {
            protocol_version: hdr.protocol_version,
            suite: hdr.suite,
            conversation_id: self.conversation_id.clone(),
            sender_id: hdr.sender_id.clone(),
            epoch: hdr.epoch,
            counter: hdr.counter,
            prev_chain_len: Some(hdr.prev_chain_len),
            dh_public: Some(hdr.dh_public),
            retention: hdr.retention,
            sent_at: hdr.sent_at,
            padding_block_size: hdr.padding_block_size,
        }
        .to_canonical_bytes()?;

        // Path A: Check bounded skipped-key cache FIRST (handles genuine delayed messages).
        let skip_id = (hdr.dh_public, hdr.counter);
        if let Some(entry) = self.skipped_keys.get(&skip_id) {
            if entry.epoch != hdr.epoch {
                return Err(CommsError::EpochMismatch);
            }
            let plaintext = Self::open_with_optional_padding(
                self.suite,
                &entry.msg_key,
                entry.nonce.as_slice(),
                &message.ciphertext,
                &aad,
                padding_usize,
            )?;
            // Only remove and zeroize the skipped key AFTER AEAD authentication succeeds.
            if let Some(mut removed) = self.skipped_keys.remove(&skip_id) {
                removed.zeroize();
            }
            self.skipped_order.retain(|k| k != &skip_id);
            return Ok(plaintext);
        }

        // Path B: Same remote DH key as active receiving chain.
        if self.dh_remote == Some(hdr.dh_public) && self.recv_chain.is_some() {
            if hdr.epoch != self.recv_epoch {
                return Err(CommsError::EpochMismatch);
            }
            if hdr.counter < self.recv_counter {
                return Err(CommsError::ReplayDetected);
            }
            let skip_count = hdr.counter - self.recv_counter;
            if skip_count > MAX_SKIPPED_KEYS as u64 {
                return Err(CommsError::TooManySkippedMessages);
            }

            let next_recv_counter = hdr
                .counter
                .checked_add(1)
                .ok_or(CommsError::CounterOverflow)?;
            let start_chain = self.recv_chain.as_ref().ok_or(CommsError::EpochMismatch)?;
            let mut trial_chain = clone_key_for_trial(start_chain);
            let mut pending_skips: SkippedKeyBatch =
                Vec::with_capacity(usize::try_from(skip_count).unwrap_or(0));

            for c in self.recv_counter..hdr.counter {
                let (next_ck, mk, nonce) = kdf_chain_step(self.suite, &trial_chain, hdr.epoch, c)?;
                trial_chain.zeroize();
                trial_chain = next_ck;
                pending_skips.push((
                    (hdr.dh_public, c),
                    Box::new(SkippedKeyEntry {
                        epoch: hdr.epoch,
                        msg_key: mk,
                        nonce,
                    }),
                ));
            }

            let (final_chain, msg_key, nonce) =
                kdf_chain_step(self.suite, &trial_chain, hdr.epoch, hdr.counter)?;
            trial_chain.zeroize();

            let plaintext = Self::open_with_optional_padding(
                self.suite,
                &msg_key,
                nonce.as_slice(),
                &message.ciphertext,
                &aad,
                padding_usize,
            )?;

            // Commit only after AEAD authentication succeeds.
            if let Some(ref mut old_recv) = self.recv_chain {
                old_recv.zeroize();
            }
            self.recv_chain = Some(final_chain);
            self.recv_counter = next_recv_counter;
            self.insert_skipped_entries(pending_skips);
            return Ok(plaintext);
        }

        // Path C: New remote DH public key -> transactional DH ratchet step.
        if hdr.epoch == 0 {
            return Err(CommsError::EpochMismatch);
        }
        if hdr.epoch <= self.recv_epoch {
            return Err(CommsError::ReplayDetected);
        }
        if self.seen_remote_dh_keys.contains(&hdr.dh_public) {
            return Err(CommsError::ReplayDetected);
        }

        let prev_skips: u64 = if self.recv_chain.is_some() {
            if hdr.prev_chain_len < self.recv_counter {
                return Err(CommsError::InvalidHeader);
            }
            hdr.prev_chain_len - self.recv_counter
        } else {
            0
        };
        let new_skips = hdr.counter;
        let total_skips = prev_skips
            .checked_add(new_skips)
            .ok_or(CommsError::TooManySkippedMessages)?;
        if total_skips > MAX_SKIPPED_KEYS as u64 {
            return Err(CommsError::TooManySkippedMessages);
        }

        let next_recv_counter = hdr
            .counter
            .checked_add(1)
            .ok_or(CommsError::CounterOverflow)?;

        let mut pending_skips: SkippedKeyBatch =
            Vec::with_capacity(usize::try_from(total_skips).unwrap_or(0));

        // 1. Collect skipped keys from previous receiving chain (if active).
        if let (Some(prev_chain), Some(prev_dh)) = (self.recv_chain.as_ref(), self.dh_remote) {
            let mut trial_prev = clone_key_for_trial(prev_chain);
            for c in self.recv_counter..hdr.prev_chain_len {
                let (next_ck, mk, nonce) =
                    kdf_chain_step(self.suite, &trial_prev, self.recv_epoch, c)?;
                trial_prev.zeroize();
                trial_prev = next_ck;
                pending_skips.push((
                    (prev_dh, c),
                    Box::new(SkippedKeyEntry {
                        epoch: self.recv_epoch,
                        msg_key: mk,
                        nonce,
                    }),
                ));
            }
            trial_prev.zeroize();
        }

        // 2. Trial-compute X25519 DH + KDF_RK + new receiving chain up to hdr.counter.
        let dh_out = self.dh_local.diffie_hellman_checked(&hdr.dh_public)?;
        let (cand_root, mut trial_new_chain) = kdf_dh_ratchet(self.suite, &self.root_key, &dh_out)?;

        for c in 0..hdr.counter {
            let (next_ck, mk, nonce) = kdf_chain_step(self.suite, &trial_new_chain, hdr.epoch, c)?;
            trial_new_chain.zeroize();
            trial_new_chain = next_ck;
            pending_skips.push((
                (hdr.dh_public, c),
                Box::new(SkippedKeyEntry {
                    epoch: hdr.epoch,
                    msg_key: mk,
                    nonce,
                }),
            ));
        }

        let (final_recv_chain, msg_key, nonce) =
            kdf_chain_step(self.suite, &trial_new_chain, hdr.epoch, hdr.counter)?;
        trial_new_chain.zeroize();

        // 3. Authenticate and decrypt BEFORE mutating any session state.
        let plaintext = Self::open_with_optional_padding(
            self.suite,
            &msg_key,
            nonce.as_slice(),
            &message.ciphertext,
            &aad,
            padding_usize,
        )?;

        // 4. Commit authenticated DH ratchet transition and zeroize superseded keys.
        if let Some(old_remote) = self.dh_remote {
            self.record_seen_remote_dh(old_remote);
        }
        self.root_key.zeroize();
        if let Some(ref mut old_recv) = self.recv_chain {
            old_recv.zeroize();
        }
        if let Some(ref mut old_send) = self.send_chain {
            old_send.zeroize();
        }
        self.root_key = cand_root;
        self.dh_remote = Some(hdr.dh_public);
        self.recv_chain = Some(final_recv_chain);
        self.send_chain = None;
        self.recv_epoch = hdr.epoch;
        self.recv_counter = next_recv_counter;
        self.needs_send_ratchet = true;
        self.insert_skipped_entries(pending_skips);

        Ok(plaintext)
    }

    fn open_with_optional_padding(
        suite: CommSuite,
        key: &SecretKey,
        nonce: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
        padding_block_size: Option<usize>,
    ) -> Result<PlaintextBuf, CommsError> {
        match padding_block_size {
            Some(bs) => open_padded(suite, key, nonce, ciphertext, aad, bs),
            None => aead_decrypt(suite, key, nonce, ciphertext, aad),
        }
    }

    fn insert_skipped_entries(&mut self, entries: SkippedKeyBatch) {
        for (id, entry) in entries {
            while self.skipped_keys.len() >= MAX_SKIPPED_KEYS {
                if let Some(oldest_id) = self.skipped_order.pop_front() {
                    if let Some(mut evicted) = self.skipped_keys.remove(&oldest_id) {
                        evicted.zeroize();
                    }
                } else {
                    break;
                }
            }
            if let Some(mut replaced) = self.skipped_keys.insert(id, entry) {
                replaced.zeroize();
            } else {
                self.skipped_order.push_back(id);
            }
        }
    }

    fn record_seen_remote_dh(&mut self, dh: [u8; 32]) {
        if self.seen_remote_dh_keys.contains(&dh) {
            return;
        }
        while self.seen_remote_dh_keys.len() >= MAX_SEEN_REMOTE_DH_KEYS {
            if let Some(oldest) = self.seen_remote_dh_order.pop_front() {
                self.seen_remote_dh_keys.remove(&oldest);
            } else {
                break;
            }
        }
        self.seen_remote_dh_keys.insert(dh);
        self.seen_remote_dh_order.push_back(dh);
    }

    /// Returns the active communication suite.
    #[must_use]
    pub fn suite(&self) -> CommSuite {
        self.suite
    }

    /// Returns the conversation identifier.
    #[must_use]
    pub fn conversation_id(&self) -> &[u8] {
        &self.conversation_id
    }

    /// Returns the current sending epoch.
    #[must_use]
    pub fn send_epoch(&self) -> u64 {
        self.send_epoch
    }

    /// Returns the latest authenticated receiving epoch.
    #[must_use]
    pub fn recv_epoch(&self) -> u64 {
        self.recv_epoch
    }

    /// Returns the current sending message counter.
    #[must_use]
    pub fn send_counter(&self) -> u64 {
        self.send_counter
    }

    /// Returns the next expected receiving message counter.
    #[must_use]
    pub fn recv_counter(&self) -> u64 {
        self.recv_counter
    }

    /// Returns the local X25519 ratchet public key bytes.
    #[must_use]
    pub fn local_dh_public(&self) -> [u8; 32] {
        self.dh_local.public_bytes()
    }

    /// Returns the number of currently buffered skipped message keys.
    #[must_use]
    pub fn skipped_key_count(&self) -> usize {
        self.skipped_keys.len()
    }
}

impl Zeroize for FsSession {
    fn zeroize(&mut self) {
        self.root_key.zeroize();
        self.dh_local.wipe_in_place();
        if let Some(ref mut ck) = self.send_chain {
            ck.zeroize();
        }
        self.send_chain = None;
        if let Some(ref mut ck) = self.recv_chain {
            ck.zeroize();
        }
        self.recv_chain = None;
        for entry in self.skipped_keys.values_mut() {
            entry.zeroize();
        }
        self.skipped_keys.clear();
        self.skipped_order.clear();
    }
}

impl Drop for FsSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for FsSession {}

impl fmt::Debug for FsSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FsSession")
            .field("suite", &self.suite)
            .field("send_epoch", &self.send_epoch)
            .field("recv_epoch", &self.recv_epoch)
            .field("send_counter", &self.send_counter)
            .field("recv_counter", &self.recv_counter)
            .field("skipped_keys", &self.skipped_keys.len())
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

/// Authenticated message emitted by [`StaticPskSession`] (non-forward-secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticPskMessage {
    /// Experimental protocol version.
    pub protocol_version: u16,
    /// Communication suite (always [`CommSuite::StaticPskXChaCha20Poly1305V0Exp`]).
    pub suite: CommSuite,
    /// Opaque sender identifier.
    pub sender_id: Vec<u8>,
    /// Random salt of the sending session instance, bound into key/nonce derivation and AAD.
    pub session_salt: [u8; 32],
    /// Monotonic counter bound into key/nonce derivation and AAD.
    pub counter: u64,
    /// Retention policy bound into AAD.
    pub retention: RetentionPolicy,
    /// Caller-supplied sending timestamp (Unix epoch seconds) bound into AAD.
    pub sent_at: u64,
    /// Optional power-of-two padding block size.
    pub padding_block_size: Option<u32>,
    /// AEAD ciphertext including 16-byte tag.
    pub ciphertext: Vec<u8>,
}

/// Non-secret receive position within one peer session of a [`StaticPskSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticPskReceiveState {
    /// Session salt carried by the peer's messages ([`StaticPskMessage::session_salt`]).
    pub peer_salt: [u8; 32],
    /// Lowest counter still accepted from that peer session.
    pub next_counter: u64,
}

/// Explicitly opt-in, **NON-forward-secret** static pre-shared-key session.
///
/// Compromise of the static PSK compromises all past and future messages in this session.
/// Requires `SuitePolicy::allow_non_forward_secret == true` to construct.
///
/// # Restarts
///
/// - **Sending:** every instance draws a fresh random 256-bit salt that enters key and nonce
///   derivation, so a session recreated with the same PSK, conversation, and local ID does not
///   repeat a `(key, nonce)` pair. This depends on the RNG passed to the constructor.
/// - **Receiving:** replays are rejected per peer salt, and that record lives in memory. A
///   receiver recreated with [`StaticPskSession::new`] accepts old messages again. To keep replay
///   rejection across a restart, persist [`StaticPskSession::receive_state`] after each decrypted
///   message and recreate the session with [`StaticPskSession::resume`]. The state is not secret,
///   but restoring an older copy re-admits the messages received since.
pub struct StaticPskSession {
    conversation_id: Vec<u8>,
    local_id: Vec<u8>,
    psk: SecretKey,
    local_salt: [u8; 32],
    send_counter: u64,
    /// Next accepted counter per peer session salt.
    peer_sessions: BTreeMap<[u8; 32], u64>,
}

impl StaticPskSession {
    /// Creates a static PSK session only if `policy.allow_non_forward_secret == true` and
    /// `CommSuite::StaticPskXChaCha20Poly1305V0Exp` is permitted by `policy`.
    ///
    /// Starts with an empty receive state; see [`StaticPskSession::resume`] for restarts.
    pub fn new<R: RngCore + CryptoRng>(
        policy: &SuitePolicy,
        conversation_id: Vec<u8>,
        local_id: Vec<u8>,
        psk: SecretKey,
        rng: &mut R,
    ) -> Result<Self, CommsError> {
        Self::resume(policy, conversation_id, local_id, psk, &[], rng)
    }

    /// Recreates a session after a restart from a persisted [`StaticPskSession::receive_state`].
    ///
    /// Sending always starts a new session salt. Fails with [`CommsError::InvalidHeader`] if
    /// `receive_state` lists a peer salt twice and with [`CommsError::PeerSessionLimitReached`] if
    /// it holds more than [`MAX_STATIC_PSK_PEER_SESSIONS`] entries.
    pub fn resume<R: RngCore + CryptoRng>(
        policy: &SuitePolicy,
        conversation_id: Vec<u8>,
        local_id: Vec<u8>,
        psk: SecretKey,
        receive_state: &[StaticPskReceiveState],
        rng: &mut R,
    ) -> Result<Self, CommsError> {
        let suite = CommSuite::StaticPskXChaCha20Poly1305V0Exp;
        let _ = policy.negotiate(PROTOCOL_VERSION, &[suite.wire_id()], None)?;
        if psk.is_all_zero() {
            return Err(CommsError::WeakOrLowOrderKey);
        }
        if receive_state.len() > MAX_STATIC_PSK_PEER_SESSIONS {
            return Err(CommsError::PeerSessionLimitReached);
        }
        let mut peer_sessions = BTreeMap::new();
        for peer in receive_state {
            if peer_sessions
                .insert(peer.peer_salt, peer.next_counter)
                .is_some()
            {
                return Err(CommsError::InvalidHeader);
            }
        }
        let mut local_salt = [0u8; 32];
        rng.fill_bytes(&mut local_salt);
        Ok(Self {
            conversation_id,
            local_id,
            psk,
            local_salt,
            send_counter: 0,
            peer_sessions,
        })
    }

    /// Returns the non-secret receive position of every peer session seen so far, in salt order.
    #[must_use]
    pub fn receive_state(&self) -> Vec<StaticPskReceiveState> {
        self.peer_sessions
            .iter()
            .map(|(&peer_salt, &next_counter)| StaticPskReceiveState {
                peer_salt,
                next_counter,
            })
            .collect()
    }

    fn derive_msg_key_and_nonce(
        &self,
        sender_id: &[u8],
        session_salt: &[u8; 32],
        counter: u64,
    ) -> Result<(SecretKey, NonceBytes), CommsError> {
        let suite = CommSuite::StaticPskXChaCha20Poly1305V0Exp;
        let salt = conversation_hkdf_salt(suite, &self.conversation_id, session_salt)?;
        let hk = Hkdf::<Sha256>::new(Some(salt.as_slice()), self.psk.as_bytes());

        let mut key_info =
            Vec::with_capacity(hkdf_labels::STATIC_PSK_MESSAGE_KEY.len() + 8 + sender_id.len());
        key_info.extend_from_slice(hkdf_labels::STATIC_PSK_MESSAGE_KEY);
        key_info.extend_from_slice(&counter.to_be_bytes());
        key_info.extend_from_slice(sender_id);

        let mut nonce_info =
            Vec::with_capacity(hkdf_labels::STATIC_PSK_MESSAGE_NONCE.len() + 8 + sender_id.len());
        nonce_info.extend_from_slice(hkdf_labels::STATIC_PSK_MESSAGE_NONCE);
        nonce_info.extend_from_slice(&counter.to_be_bytes());
        nonce_info.extend_from_slice(sender_id);

        let msg_key = SecretKey::try_new_with(|dst| {
            hk.expand(&key_info, dst)
                .map_err(|_| CommsError::KeyDerivationFailed)
        })?;
        let mut nonce_buf = NonceBytes::new_for_suite(suite);
        hk.expand(&nonce_info, nonce_buf.as_mut_slice())
            .map_err(|_| CommsError::KeyDerivationFailed)?;

        if msg_key.is_all_zero() {
            return Err(CommsError::KeyDerivationFailed);
        }
        Ok((msg_key, nonce_buf))
    }

    /// Encrypts a message under the static PSK with a strictly monotonic counter, binding
    /// `retention` and explicit `sent_at` timestamp into AEAD AAD.
    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        retention: RetentionPolicy,
        sent_at: u64,
        padding_block_size: Option<usize>,
    ) -> Result<StaticPskMessage, CommsError> {
        let suite = CommSuite::StaticPskXChaCha20Poly1305V0Exp;
        retention.validate()?;
        let padding_u32 = match padding_block_size {
            Some(bs) => {
                validate_block_size(bs)?;
                Some(u32::try_from(bs).map_err(|_| CommsError::InvalidBlockSize)?)
            }
            None => None,
        };
        let next_counter = self
            .send_counter
            .checked_add(1)
            .ok_or(CommsError::CounterOverflow)?;
        let (msg_key, nonce) =
            self.derive_msg_key_and_nonce(&self.local_id, &self.local_salt, self.send_counter)?;
        let mut aad = AadContext {
            protocol_version: PROTOCOL_VERSION,
            suite,
            conversation_id: self.conversation_id.clone(),
            sender_id: self.local_id.clone(),
            epoch: 0,
            counter: self.send_counter,
            prev_chain_len: None,
            dh_public: None,
            retention,
            sent_at,
            padding_block_size: padding_u32,
        }
        .to_canonical_bytes()?;
        // Fixed-size suffix to a length-prefixed encoding, so the combined AAD stays unambiguous.
        aad.extend_from_slice(&self.local_salt);

        let ciphertext = match padding_block_size {
            Some(bs) => seal_padded(suite, &msg_key, nonce.as_slice(), plaintext, &aad, bs)?,
            None => aead_encrypt(suite, &msg_key, nonce.as_slice(), plaintext, &aad)?,
        };

        let counter = self.send_counter;
        self.send_counter = next_counter;
        Ok(StaticPskMessage {
            protocol_version: PROTOCOL_VERSION,
            suite,
            sender_id: self.local_id.clone(),
            session_salt: self.local_salt,
            counter,
            retention,
            sent_at,
            padding_block_size: padding_u32,
            ciphertext,
        })
    }

    /// Decrypts a static PSK message, rejecting self-reflected messages and, within each peer
    /// session salt, replayed or out-of-order counters fail-closed.
    ///
    /// An unseen salt means the peer recreated its session and starts a new receive position once
    /// the message authenticates. A message this receiver has no record of is indistinguishable
    /// from a new one, so persist [`StaticPskSession::receive_state`] to keep replay rejection
    /// across restarts.
    pub fn decrypt(&mut self, message: &StaticPskMessage) -> Result<PlaintextBuf, CommsError> {
        // AUD-013: reject reflected packets purporting to come from our own local_id.
        if message.sender_id == self.local_id {
            return Err(CommsError::InvalidHeader);
        }
        let suite = CommSuite::StaticPskXChaCha20Poly1305V0Exp;
        if message.protocol_version != PROTOCOL_VERSION {
            return Err(CommsError::UnsupportedProtocolVersion);
        }
        if message.suite != suite {
            return Err(CommsError::UnsupportedSuite);
        }
        message.retention.validate()?;
        let padding_usize = match message.padding_block_size {
            Some(bs) => {
                let u = usize::try_from(bs).map_err(|_| CommsError::InvalidBlockSize)?;
                validate_block_size(u)?;
                Some(u)
            }
            None => None,
        };
        let known_peer = self.peer_sessions.get(&message.session_salt).copied();
        if known_peer.is_some_and(|next| message.counter < next) {
            return Err(CommsError::ReplayDetected);
        }
        let next_expected = message
            .counter
            .checked_add(1)
            .ok_or(CommsError::CounterOverflow)?;

        let (msg_key, nonce) = self.derive_msg_key_and_nonce(
            &message.sender_id,
            &message.session_salt,
            message.counter,
        )?;
        let mut aad = AadContext {
            protocol_version: message.protocol_version,
            suite,
            conversation_id: self.conversation_id.clone(),
            sender_id: message.sender_id.clone(),
            epoch: 0,
            counter: message.counter,
            prev_chain_len: None,
            dh_public: None,
            retention: message.retention,
            sent_at: message.sent_at,
            padding_block_size: message.padding_block_size,
        }
        .to_canonical_bytes()?;
        aad.extend_from_slice(&message.session_salt);

        let plaintext = match padding_usize {
            Some(bs) => open_padded(
                suite,
                &msg_key,
                nonce.as_slice(),
                &message.ciphertext,
                &aad,
                bs,
            )?,
            None => aead_decrypt(suite, &msg_key, nonce.as_slice(), &message.ciphertext, &aad)?,
        };
        if known_peer.is_none() && self.peer_sessions.len() >= MAX_STATIC_PSK_PEER_SESSIONS {
            return Err(CommsError::PeerSessionLimitReached);
        }
        self.peer_sessions
            .insert(message.session_salt, next_expected);
        Ok(plaintext)
    }

    /// Returns the conversation identifier.
    #[must_use]
    pub fn conversation_id(&self) -> &[u8] {
        &self.conversation_id
    }
}

impl Zeroize for StaticPskSession {
    fn zeroize(&mut self) {
        self.psk.zeroize();
    }
}

impl Drop for StaticPskSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for StaticPskSession {}

impl fmt::Debug for StaticPskSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticPskSession")
            .field("send_counter", &self.send_counter)
            .field("peer_sessions", &self.peer_sessions.len())
            .field("psk", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    struct UnitTestRng {
        seed: [u8; 32],
        counter: u64,
        buf: [u8; 32],
        pos: usize,
    }

    impl UnitTestRng {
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
            h.update(b"cipherrep.unit-test-rng.v0");
            h.update(self.seed);
            h.update(self.counter.to_be_bytes());
            self.buf.copy_from_slice(h.finalize().as_slice());
            self.counter = self.counter.wrapping_add(1);
            self.pos = 0;
        }
    }

    impl RngCore for UnitTestRng {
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

    impl CryptoRng for UnitTestRng {}

    /// White-box test helper cloning full live session state to simulate a total memory compromise.
    fn snapshot_compromised_session(src: &FsSession) -> FsSession {
        let dh_bytes = src.dh_local.secret.to_bytes();
        let dh_secret = StaticSecret::from(dh_bytes);
        let dh_pub = PublicKey::from(&dh_secret).to_bytes();
        FsSession {
            suite: src.suite,
            conversation_id: src.conversation_id.clone(),
            local_id: src.local_id.clone(),
            root_key: clone_key_for_trial(&src.root_key),
            dh_local: RatchetKeyPair {
                secret: dh_secret,
                public: dh_pub,
            },
            dh_remote: src.dh_remote,
            send_chain: src.send_chain.as_ref().map(clone_key_for_trial),
            recv_chain: src.recv_chain.as_ref().map(clone_key_for_trial),
            send_epoch: src.send_epoch,
            prev_send_chain_len: src.prev_send_chain_len,
            send_counter: src.send_counter,
            recv_epoch: src.recv_epoch,
            recv_counter: src.recv_counter,
            needs_send_ratchet: src.needs_send_ratchet,
            skipped_keys: BTreeMap::new(),
            skipped_order: VecDeque::new(),
            seen_remote_dh_keys: src.seen_remote_dh_keys.clone(),
            seen_remote_dh_order: src.seen_remote_dh_order.clone(),
        }
    }

    #[test]
    fn forward_secrecy_compromised_current_state_cannot_decrypt_past_messages()
    -> Result<(), CommsError> {
        let mut a_rng = UnitTestRng::new(1);
        let mut b_rng = UnitTestRng::new(2);
        let shared = SecretKey::generate(&mut a_rng);
        let bob_kp = RatchetKeyPair::generate(&mut b_rng);

        let mut alice = FsSession::init_initiator(
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
            b"conv-fs-proof".to_vec(),
            b"alice".to_vec(),
            &shared,
            bob_kp.public_bytes(),
            &mut a_rng,
        )?;
        let mut bob = FsSession::init_responder(
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
            b"conv-fs-proof".to_vec(),
            b"bob".to_vec(),
            &shared,
            bob_kp,
        )?;

        // Record Alice's epoch-1 initial chain key before sending m0 to confirm it mutates.
        let initial_send_chain = alice
            .send_chain
            .as_ref()
            .map(clone_key_for_trial)
            .ok_or(CommsError::EpochMismatch)?;

        let m0 = alice.encrypt(
            b"secret-past-0",
            RetentionPolicy::NoExpiry,
            1_000,
            None,
            &mut a_rng,
        )?;
        let m1 = alice.encrypt(
            b"secret-past-1",
            RetentionPolicy::NoExpiry,
            1_001,
            None,
            &mut a_rng,
        )?;
        let m2 = alice.encrypt(
            b"secret-past-2",
            RetentionPolicy::NoExpiry,
            1_002,
            None,
            &mut a_rng,
        )?;
        assert_eq!(bob.decrypt(&m0)?.as_slice(), b"secret-past-0");
        assert_eq!(bob.decrypt(&m1)?.as_slice(), b"secret-past-1");
        assert_eq!(bob.decrypt(&m2)?.as_slice(), b"secret-past-2");

        // Chain keys have strictly ratcheted forward; prior chain key is gone.
        let current_send_chain = alice.send_chain.as_ref().ok_or(CommsError::EpochMismatch)?;
        assert_ne!(current_send_chain, &initial_send_chain);
        let current_recv_chain = bob.recv_chain.as_ref().ok_or(CommsError::EpochMismatch)?;
        assert_ne!(current_recv_chain, &initial_send_chain);

        // Even if an attacker compromises ALL current keys of Alice and Bob after m2 and tries
        // deriving keys from current_recv_chain / current_send_chain / root_key at m0's coordinates,
        // m0 CANNOT be decrypted!
        let aad_m0 = AadContext {
            protocol_version: PROTOCOL_VERSION,
            suite: alice.suite,
            conversation_id: alice.conversation_id.clone(),
            sender_id: m0.header.sender_id.clone(),
            epoch: m0.header.epoch,
            counter: m0.header.counter,
            prev_chain_len: Some(m0.header.prev_chain_len),
            dh_public: Some(m0.header.dh_public),
            retention: m0.header.retention,
            sent_at: m0.header.sent_at,
            padding_block_size: m0.header.padding_block_size,
        }
        .to_canonical_bytes()?;

        for compromised_key in [
            current_send_chain,
            current_recv_chain,
            &alice.root_key,
            &bob.root_key,
        ] {
            let (_, cand_mk, cand_nonce) = kdf_chain_step(
                alice.suite,
                compromised_key,
                m0.header.epoch,
                m0.header.counter,
            )?;
            assert_eq!(
                aead_decrypt(
                    alice.suite,
                    &cand_mk,
                    cand_nonce.as_slice(),
                    &m0.ciphertext,
                    &aad_m0
                ),
                Err(CommsError::AuthenticationFailed)
            );
        }
        assert_eq!(bob.skipped_key_count(), 0);
        Ok(())
    }

    #[test]
    fn post_compromise_security_dh_ratchet_heals_after_full_state_exposure()
    -> Result<(), CommsError> {
        let mut a_rng = UnitTestRng::new(11);
        let mut b_rng = UnitTestRng::new(22);
        let shared = SecretKey::generate(&mut a_rng);
        let bob_kp = RatchetKeyPair::generate(&mut b_rng);

        let mut alice = FsSession::init_initiator(
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
            b"conv-pcs-proof".to_vec(),
            b"alice".to_vec(),
            &shared,
            bob_kp.public_bytes(),
            &mut a_rng,
        )?;
        let mut bob = FsSession::init_responder(
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
            b"conv-pcs-proof".to_vec(),
            b"bob".to_vec(),
            &shared,
            bob_kp,
        )?;

        let m0 = alice.encrypt(
            b"pre-compromise",
            RetentionPolicy::NoExpiry,
            1_000,
            None,
            &mut a_rng,
        )?;
        assert_eq!(bob.decrypt(&m0)?.as_slice(), b"pre-compromise");

        // Adversary captures a COMPLETE memory dump of Bob's live session right now!
        let mut attacker_as_bob = snapshot_compromised_session(&bob);

        // Sanity check: before a fresh DH ratchet, attacker CAN decrypt Alice's next message in
        // the already-compromised epoch-1 symmetric chain (proving compromise is genuine!).
        let m1 = alice.encrypt(
            b"same-chain-exposed",
            RetentionPolicy::NoExpiry,
            1_001,
            None,
            &mut a_rng,
        )?;
        assert_eq!(bob.decrypt(&m1)?.as_slice(), b"same-chain-exposed");
        assert_eq!(
            attacker_as_bob.decrypt(&m1)?.as_slice(),
            b"same-chain-exposed"
        );

        // Now Bob replies -> Bob generates a fresh X25519 ephemeral keypair (unknown to attacker!),
        // and Alice receives it and replies with her own fresh X25519 ephemeral keypair!
        let reply = bob.encrypt(
            b"bob-fresh-dh",
            RetentionPolicy::NoExpiry,
            1_002,
            None,
            &mut b_rng,
        )?;
        assert_eq!(alice.decrypt(&reply)?.as_slice(), b"bob-fresh-dh");

        let healed_msg = alice.encrypt(
            b"post-compromise-healed-secret",
            RetentionPolicy::NoExpiry,
            1_003,
            None,
            &mut a_rng,
        )?;

        // Legitimate Bob decrypts the healed message cleanly...
        assert_eq!(
            bob.decrypt(&healed_msg)?.as_slice(),
            b"post-compromise-healed-secret"
        );
        // ...while the attacker holding Bob's pre-ratchet state FAILS CLOSED because attacker
        // does not possess Bob's fresh DH private key!
        assert_eq!(
            attacker_as_bob.decrypt(&healed_msg),
            Err(CommsError::AuthenticationFailed)
        );
        Ok(())
    }

    #[test]
    fn skipped_key_eviction_bounds_memory_and_zeroizes_evicted_entries() -> Result<(), CommsError> {
        let mut a_rng = UnitTestRng::new(31);
        let mut b_rng = UnitTestRng::new(32);
        let shared = SecretKey::generate(&mut a_rng);
        let bob_kp = RatchetKeyPair::generate(&mut b_rng);

        let mut alice = FsSession::init_initiator(
            CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
            b"conv-evict".to_vec(),
            b"alice".to_vec(),
            &shared,
            bob_kp.public_bytes(),
            &mut a_rng,
        )?;
        let mut bob = FsSession::init_responder(
            CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
            b"conv-evict".to_vec(),
            b"bob".to_vec(),
            &shared,
            bob_kp,
        )?;

        // Skip 50 messages in epoch 1 (within MAX_SKIPPED_KEYS=64).
        let mut e1_msgs = Vec::new();
        for i in 0..51usize {
            e1_msgs.push(alice.encrypt(
                format!("e1-{i}").as_bytes(),
                RetentionPolicy::NoExpiry,
                1_000 + i as u64,
                None,
                &mut a_rng,
            )?);
        }
        if let Some(last_e1) = e1_msgs.last() {
            assert_eq!(bob.decrypt(last_e1)?.as_slice(), b"e1-50");
        }
        assert_eq!(bob.skipped_key_count(), 50);

        // Ratchet to epoch 2 and skip 30 more messages -> total 80 skipped, bounded to MAX_SKIPPED_KEYS (64)!
        let _ = alice.ratchet_dh_step(&mut a_rng)?;
        let mut e2_msgs = Vec::new();
        for i in 0..31usize {
            e2_msgs.push(alice.encrypt(
                format!("e2-{i}").as_bytes(),
                RetentionPolicy::NoExpiry,
                2_000 + i as u64,
                None,
                &mut a_rng,
            )?);
        }
        if let Some(last_e2) = e2_msgs.last() {
            assert_eq!(bob.decrypt(last_e2)?.as_slice(), b"e2-30");
        }
        assert_eq!(bob.skipped_key_count(), MAX_SKIPPED_KEYS);

        // Oldest skipped message (e1_msgs[0]) was evicted and must now be rejected.
        if let Some(evicted_msg) = e1_msgs.first() {
            assert_eq!(bob.decrypt(evicted_msg), Err(CommsError::ReplayDetected));
        }
        Ok(())
    }

    #[test]
    fn skipped_key_entry_heap_address_is_pinned_across_btree_rebalancing_and_removal()
    -> Result<(), CommsError> {
        let mut a_rng = UnitTestRng::new(41);
        let mut b_rng = UnitTestRng::new(42);
        let shared = SecretKey::generate(&mut a_rng);
        let bob_kp = RatchetKeyPair::generate(&mut b_rng);

        let mut alice = FsSession::init_initiator(
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
            b"conv-pinned-skip".to_vec(),
            b"alice".to_vec(),
            &shared,
            bob_kp.public_bytes(),
            &mut a_rng,
        )?;
        let mut bob = FsSession::init_responder(
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
            b"conv-pinned-skip".to_vec(),
            b"bob".to_vec(),
            &shared,
            bob_kp,
        )?;

        // Buffer 30 skipped keys in epoch 1 (counters 0..30).
        let mut e1_msgs = Vec::new();
        for i in 0..31usize {
            e1_msgs.push(alice.encrypt(
                format!("pin-e1-{i}").as_bytes(),
                RetentionPolicy::NoExpiry,
                1_000 + i as u64,
                None,
                &mut a_rng,
            )?);
        }
        let e1_dh = alice.local_dh_public();
        if let Some(last) = e1_msgs.last() {
            let _ = bob.decrypt(last)?;
        }
        let target_key = (e1_dh, 25u64);
        let initial_ref: &SkippedKeyEntry = bob
            .skipped_keys
            .get(&target_key)
            .ok_or(CommsError::MessageNotFound)?;
        let initial_addr = core::ptr::from_ref(initial_ref) as usize;

        // Ratchet to epoch 2 and insert 40 more skipped keys, forcing BTreeMap splits & oldest evictions.
        let _ = alice.ratchet_dh_step(&mut a_rng)?;
        let mut e2_msgs = Vec::new();
        for i in 0..41usize {
            e2_msgs.push(alice.encrypt(
                format!("pin-e2-{i}").as_bytes(),
                RetentionPolicy::NoExpiry,
                2_000 + i as u64,
                None,
                &mut a_rng,
            )?);
        }
        if let Some(last) = e2_msgs.last() {
            let _ = bob.decrypt(last)?;
        }

        let after_rebalance_ref: &SkippedKeyEntry = bob
            .skipped_keys
            .get(&target_key)
            .ok_or(CommsError::MessageNotFound)?;
        let after_rebalance_addr = core::ptr::from_ref(after_rebalance_ref) as usize;
        assert_eq!(after_rebalance_addr, initial_addr);

        let mut removed = bob
            .skipped_keys
            .remove(&target_key)
            .ok_or(CommsError::MessageNotFound)?;
        let after_remove_ref: &SkippedKeyEntry = &removed;
        let after_remove_addr = core::ptr::from_ref(after_remove_ref) as usize;
        assert_eq!(after_remove_addr, initial_addr);
        removed.zeroize();
        Ok(())
    }
}
