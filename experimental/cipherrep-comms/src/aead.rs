//! Authenticated encryption (XChaCha20-Poly1305 & AES-256-GCM), zeroizing secret containers,
//! canonical AAD construction, and constant-time-safe padded plaintext framing.

use aes_gcm::{
    Aes256Gcm, Nonce as AesGcmNonce,
    aead::{Aead, KeyInit, Payload},
};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use core::fmt;
use rand_core::{CryptoRng, RngCore};
use subtle::{Choice, ConstantTimeEq, ConstantTimeLess};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::CommsError;
use crate::retention::RetentionPolicy;
use crate::suite::CommSuite;

/// Symmetric key length in bytes (256 bits).
pub const KEY_LEN: usize = 32;
/// AEAD authentication tag length in bytes (128 bits).
pub const TAG_LEN: usize = 16;
/// XChaCha20-Poly1305 nonce length in bytes (192 bits).
pub const XCHACHA_NONCE_LEN: usize = 24;
/// AES-256-GCM nonce length in bytes (96 bits).
pub const AES_GCM_NONCE_LEN: usize = 12;
/// Minimum permitted padding block size in bytes (must be a power of two).
pub const MIN_PADDING_BLOCK_SIZE: usize = 16;
/// Default padding block size in bytes for length-leakage mitigation.
pub const DEFAULT_PADDING_BLOCK_SIZE: usize = 256;
/// Maximum permitted padding block size in bytes (must be a power of two).
pub const MAX_PADDING_BLOCK_SIZE: usize = 65_536;
/// Maximum permitted plaintext payload length in bytes (16 MiB).
pub const MAX_PLAINTEXT_LEN: usize = 16 * 1024 * 1024;
/// Maximum permitted length for conversation/sender AAD metadata fields (64 KiB).
pub(crate) const MAX_AAD_FIELD_LEN: usize = 65_536;
/// Canonical domain prefix bound into every AEAD associated-data buffer.
const AAD_DOMAIN_TAG: &[u8] = b"cipherrep.exp.comms.v0.aad\0";

/// 256-bit secret key material with automatic zeroization on drop and redacted `Debug`.
///
/// Intentionally does NOT implement `Copy`, `Clone`, or `Serialize` to prevent untracked
/// secret copies in memory or serialized outputs.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; KEY_LEN]);

impl SecretKey {
    /// Constructs an all-zero [`SecretKey`] placeholder strictly for in-place crate-internal
    /// population (for example, direct HKDF expansion into heap-boxed or caller-owned buffers).
    #[must_use]
    pub(crate) fn zeroed() -> Self {
        Self([0u8; KEY_LEN])
    }

    /// Allocates an all-zero [`SecretKey`] directly on the heap for in-place population
    /// without staging secret bytes on the stack (`W4-AUD-003`).
    #[must_use]
    pub(crate) fn new_boxed_zeroed() -> Box<Self> {
        Box::new(Self([0u8; KEY_LEN]))
    }

    /// Populates this [`SecretKey`] in place via a fallible writer closure.
    ///
    /// Zeroizes the buffer before returning if `f` fails so partial key material never survives.
    pub(crate) fn try_write_in_place<F, E>(&mut self, f: F) -> Result<(), E>
    where
        F: FnOnce(&mut [u8; KEY_LEN]) -> Result<(), E>,
    {
        if let Err(err) = f(&mut self.0) {
            self.zeroize();
            return Err(err);
        }
        Ok(())
    }

    /// Constructs a [`SecretKey`] in place via a fallible writer closure, avoiding intermediate
    /// unzeroized `[u8; 32]` stack copies.
    ///
    /// If `f` returns an error, any bytes written to the buffer are still zeroized on drop.
    pub fn try_new_with<F, E>(f: F) -> Result<Self, E>
    where
        F: FnOnce(&mut [u8; KEY_LEN]) -> Result<(), E>,
    {
        let mut key = Self([0u8; KEY_LEN]);
        f(&mut key.0)?;
        Ok(key)
    }

    /// Constructs a [`SecretKey`] in place via an infallible writer closure, avoiding
    /// intermediate unzeroized `[u8; 32]` stack copies.
    #[must_use]
    pub fn new_with<F>(f: F) -> Self
    where
        F: FnOnce(&mut [u8; KEY_LEN]),
    {
        let mut key = Self([0u8; KEY_LEN]);
        f(&mut key.0);
        key
    }

    /// Constructs a heap-pinned `Box<SecretKey>` in place via an infallible writer closure
    /// without staging secret bytes in a stack temporary (`W4-AUD-003`).
    #[must_use]
    pub fn new_boxed_with<F>(f: F) -> Box<Self>
    where
        F: FnOnce(&mut [u8; KEY_LEN]),
    {
        let mut key = Self::new_boxed_zeroed();
        f(&mut key.0);
        key
    }

    /// Wraps raw 32-byte key material and zeroizes the local parameter buffer before returning.
    #[must_use]
    pub fn from_bytes(mut bytes: [u8; KEY_LEN]) -> Self {
        let key = Self::new_with(|dst| dst.copy_from_slice(&bytes));
        bytes.zeroize();
        key
    }

    /// Wraps raw 32-byte key material directly into a heap-pinned `Box<SecretKey>` and
    /// zeroizes the local parameter buffer before returning (`W4-AUD-003`).
    #[must_use]
    pub fn from_bytes_boxed(mut bytes: [u8; KEY_LEN]) -> Box<Self> {
        let key = Self::new_boxed_with(|dst| dst.copy_from_slice(&bytes));
        bytes.zeroize();
        key
    }

    /// Moves this [`SecretKey`] into a heap-pinned `Box<SecretKey>` and explicitly zeroizes
    /// the stack-resident source buffer before returning (`W4-AUD-003`).
    #[must_use]
    pub fn into_boxed(mut self) -> Box<Self> {
        let mut boxed = Self::new_boxed_zeroed();
        boxed.0.copy_from_slice(&self.0);
        self.zeroize();
        boxed
    }

    /// Parses a 32-byte slice into a [`SecretKey`] in place, failing closed on length mismatch.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CommsError> {
        if slice.len() != KEY_LEN {
            return Err(CommsError::InvalidKeyLength);
        }
        Ok(Self::new_with(|dst| dst.copy_from_slice(slice)))
    }

    /// Generates a fresh 256-bit key in place from an injected cryptographic RNG.
    #[must_use]
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self::new_with(|dst| rng.fill_bytes(dst))
    }

    /// Generates a fresh 256-bit key directly into a heap-pinned `Box<SecretKey>` from an
    /// injected cryptographic RNG (`W4-AUD-003`).
    #[must_use]
    pub fn generate_boxed<R: RngCore + CryptoRng>(rng: &mut R) -> Box<Self> {
        Self::new_boxed_with(|dst| rng.fill_bytes(dst))
    }

    /// Generates a fresh 256-bit key using OS randomness (`rand_core::OsRng`).
    #[cfg(feature = "os-rng")]
    #[must_use]
    pub fn generate_os() -> Self {
        let mut rng = rand_core::OsRng;
        Self::generate(&mut rng)
    }

    /// Exposes the raw 32-byte key slice by immutable reference.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Returns `true` if every byte of the key is zero (evaluated in constant time).
    #[must_use]
    pub fn is_all_zero(&self) -> bool {
        bool::from(self.0.ct_eq(&[0u8; KEY_LEN]))
    }
}

/// Conversion into a heap-pinned `Box<SecretKey>` that explicitly zeroizes any stack-resident
/// source [`SecretKey`] after moving into heap storage (`W4-AUD-003`).
pub trait IntoBoxedSecretKey {
    /// Converts `self` into a heap-pinned `Box<SecretKey>`, wiping any stack source bytes.
    fn into_boxed_secret_key(self) -> Box<SecretKey>;
}

impl IntoBoxedSecretKey for Box<SecretKey> {
    #[inline]
    fn into_boxed_secret_key(self) -> Box<SecretKey> {
        self
    }
}

impl IntoBoxedSecretKey for SecretKey {
    #[inline]
    fn into_boxed_secret_key(self) -> Box<SecretKey> {
        self.into_boxed()
    }
}

impl ConstantTimeEq for SecretKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for SecretKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SecretKey {}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Sensitive plaintext buffer with full-capacity zeroization on drop and redacted `Debug`.
///
/// Intentionally does NOT implement `Copy`, `Clone`, or `Serialize`.
pub struct PlaintextBuf(Vec<u8>);

impl PlaintextBuf {
    /// Wraps an owned plaintext vector in a zeroizing container.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Wraps an owned byte vector in a full-capacity zeroizing container.
    ///
    /// Identical to [`PlaintextBuf::new`]; preferred at security boundaries where callers must
    /// immediately take ownership of sensitive heap buffers before fallible checks.
    #[must_use]
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Copies a plaintext slice into a new zeroizing container.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// Borrows the plaintext bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Mutably borrows the underlying byte slice within this crate without unwrapping the
    /// full-capacity zeroizing guard.
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }

    /// Returns the plaintext byte length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the plaintext is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Zeroize for PlaintextBuf {
    fn zeroize(&mut self) {
        // Fill allocated spare capacity before zeroizing so tail bytes are wiped too.
        let cap = self.0.capacity();
        if cap > self.0.len() {
            self.0.resize(cap, 0u8);
        }
        self.0.zeroize();
    }
}

impl Drop for PlaintextBuf {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PlaintextBuf {}

impl ConstantTimeEq for PlaintextBuf {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.as_slice().ct_eq(other.0.as_slice())
    }
}

impl PartialEq for PlaintextBuf {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for PlaintextBuf {}

impl fmt::Debug for PlaintextBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PlaintextBuf([REDACTED])")
    }
}

/// Canonical AEAD associated-data (AAD) binding context.
///
/// Binds protocol version, suite identifier, conversation context, sender identity,
/// ratchet epoch/counter, optional previous chain length, optional DH public key,
/// retention policy, sending timestamp (`sent_at`), and optional padding block size so
/// tampering with any metadata field causes AEAD authentication failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AadContext {
    /// Experimental protocol version.
    pub protocol_version: u16,
    /// Communication suite used for encryption.
    pub suite: CommSuite,
    /// Opaque conversation identifier bytes.
    pub conversation_id: Vec<u8>,
    /// Opaque sender identifier bytes.
    pub sender_id: Vec<u8>,
    /// Ratchet epoch (or 0 for static PSK).
    pub epoch: u64,
    /// Per-epoch monotonic message counter.
    pub counter: u64,
    /// Previous sending chain length bound into AAD for ratcheted messages (`None` for static PSK).
    pub prev_chain_len: Option<u64>,
    /// Optional sender ratchet X25519 public key bound into AAD.
    pub dh_public: Option<[u8; 32]>,
    /// Retention policy bound into AAD so TTL tampering fails authentication.
    pub retention: RetentionPolicy,
    /// Explicit caller-supplied sending timestamp (Unix epoch seconds) bound into AAD so
    /// queue/relay `AfterSend` expiry tampering fails authentication (`W4-AUD-002`).
    pub sent_at: u64,
    /// Optional power-of-two padding block size bound into AAD to prevent padding-strip tampering.
    pub padding_block_size: Option<u32>,
}

impl AadContext {
    /// Serializes this context into unambiguous length-prefixed canonical bytes.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CommsError> {
        self.retention.validate()?;
        if let Some(bs) = self.padding_block_size {
            let bs_usize = usize::try_from(bs).map_err(|_| CommsError::InvalidBlockSize)?;
            validate_block_size(bs_usize)?;
        }
        if self.conversation_id.len() > MAX_AAD_FIELD_LEN
            || self.sender_id.len() > MAX_AAD_FIELD_LEN
        {
            return Err(CommsError::PlaintextTooLarge);
        }

        let retention_bytes = self.retention.to_canonical_bytes();
        let conv_len =
            u32::try_from(self.conversation_id.len()).map_err(|_| CommsError::PlaintextTooLarge)?;
        let sender_len =
            u32::try_from(self.sender_id.len()).map_err(|_| CommsError::PlaintextTooLarge)?;
        let retention_len =
            u32::try_from(retention_bytes.len()).map_err(|_| CommsError::InvalidRetentionPolicy)?;

        let total_cap = AAD_DOMAIN_TAG
            .len()
            .saturating_add(2)
            .saturating_add(2)
            .saturating_add(4)
            .saturating_add(self.conversation_id.len())
            .saturating_add(4)
            .saturating_add(self.sender_id.len())
            .saturating_add(8)
            .saturating_add(8)
            .saturating_add(9)
            .saturating_add(33)
            .saturating_add(4)
            .saturating_add(retention_bytes.len())
            .saturating_add(8)
            .saturating_add(5);

        let mut out = Vec::with_capacity(total_cap);
        out.extend_from_slice(AAD_DOMAIN_TAG);
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        out.extend_from_slice(&self.suite.wire_id().to_be_bytes());
        out.extend_from_slice(&conv_len.to_be_bytes());
        out.extend_from_slice(&self.conversation_id);
        out.extend_from_slice(&sender_len.to_be_bytes());
        out.extend_from_slice(&self.sender_id);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.counter.to_be_bytes());
        match self.prev_chain_len {
            Some(prev_len) => {
                out.push(1u8);
                out.extend_from_slice(&prev_len.to_be_bytes());
            }
            None => {
                out.push(0u8);
            }
        }
        match self.dh_public {
            Some(pk) => {
                out.push(1u8);
                out.extend_from_slice(&pk);
            }
            None => {
                out.push(0u8);
            }
        }
        out.extend_from_slice(&retention_len.to_be_bytes());
        out.extend_from_slice(&retention_bytes);
        out.extend_from_slice(&self.sent_at.to_be_bytes());
        match self.padding_block_size {
            Some(bs) => {
                out.push(1u8);
                out.extend_from_slice(&bs.to_be_bytes());
            }
            None => {
                out.push(0u8);
            }
        }
        Ok(out)
    }
}

/// Validates that `block_size` is a power of two within `[MIN_PADDING_BLOCK_SIZE, MAX_PADDING_BLOCK_SIZE]`.
///
/// Requiring a power of two guarantees block-rounding uses pure bitmask operations with zero
/// hardware division instructions on secret plaintext lengths.
pub(crate) fn validate_block_size(block_size: usize) -> Result<(), CommsError> {
    if !(MIN_PADDING_BLOCK_SIZE..=MAX_PADDING_BLOCK_SIZE).contains(&block_size)
        || !block_size.is_power_of_two()
    {
        return Err(CommsError::InvalidBlockSize);
    }
    Ok(())
}

/// Pads `plaintext` with a 4-byte big-endian length prefix and zero trailing bytes to the
/// smallest multiple of `block_size` that fits `4 + plaintext.len()`.
///
/// Returns a [`PlaintextBuf`] so full heap capacity (`0..capacity`) of the padded plaintext
/// buffer is automatically wiped on drop (avoiding spare-capacity partial wipes).
pub fn pad_to_block(plaintext: &[u8], block_size: usize) -> Result<PlaintextBuf, CommsError> {
    validate_block_size(block_size)?;
    if plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(CommsError::PlaintextTooLarge);
    }

    let len_u32 = u32::try_from(plaintext.len()).map_err(|_| CommsError::PlaintextTooLarge)?;
    let raw_len = plaintext
        .len()
        .checked_add(4)
        .ok_or(CommsError::PlaintextTooLarge)?;
    let mask = block_size - 1;
    let padded_len = raw_len
        .checked_add(mask)
        .ok_or(CommsError::PlaintextTooLarge)?
        & !mask;

    let mut out = PlaintextBuf::from_vec(vec![0u8; padded_len]);
    let prefix = out
        .as_mut_slice()
        .get_mut(0..4)
        .ok_or(CommsError::InvalidPadding)?;
    prefix.copy_from_slice(&len_u32.to_be_bytes());
    let payload_slot = out
        .as_mut_slice()
        .get_mut(4..raw_len)
        .ok_or(CommsError::InvalidPadding)?;
    payload_slot.copy_from_slice(plaintext);
    Ok(out)
}

/// Validates and removes block padding in constant time with respect to secret length and pad bytes.
///
/// Public buffer-size and block-size invariants are validated first; all checks depending on
/// the secret embedded length prefix and padding bytes are evaluated without secret-dependent
/// early exits or hardware division instructions.
///
/// # Security Note (Post-AEAD & Local Allocator Side-Channel Trade-Off)
///
/// When called through [`open_padded`], `unpad_checked` executes **strictly after** AEAD tag
/// verification (`aead_decrypt`) has succeeded; it is therefore **not** exposed as a remote
/// network padding oracle. After padding validation succeeds, constructing the returned
/// [`PlaintextBuf`] allocates and copies exact `plaintext_len` bytes on the local heap, so a
/// co-located microarchitectural or heap-allocator observer may still infer exact unpadded
/// `plaintext_len` within the padding bucket. Callers requiring local (same-host) length hiding
/// should retain fixed-bucket storage alongside a separate length field.
pub fn unpad_checked(padded: &[u8], block_size: usize) -> Result<PlaintextBuf, CommsError> {
    validate_block_size(block_size)?;
    let mask = block_size - 1;
    if padded.len() < block_size || (padded.len() & mask) != 0 {
        return Err(CommsError::InvalidPadding);
    }

    let prefix = padded.get(0..4).ok_or(CommsError::InvalidPadding)?;
    let prefix_arr: [u8; 4] = prefix.try_into().map_err(|_| CommsError::InvalidPadding)?;
    let claimed_len_u32 = u32::from_be_bytes(prefix_arr);
    let claimed_len = u64::from(claimed_len_u32);
    let payload_end = 4u64.saturating_add(claimed_len);

    let total_len = u64::try_from(padded.len()).map_err(|_| CommsError::InvalidPadding)?;
    let max_pt = u64::try_from(MAX_PLAINTEXT_LEN).map_err(|_| CommsError::InvalidPadding)?;
    let block_u64 = u64::try_from(block_size).map_err(|_| CommsError::InvalidBlockSize)?;

    // Constant-time checks:
    // 1. claimed_len <= MAX_PLAINTEXT_LEN
    let within_max = !max_pt.ct_lt(&claimed_len);
    // 2. 4 + claimed_len <= padded.len()
    let fits_buf = !total_len.ct_lt(&payload_end);
    // 3. padded.len() - (4 + claimed_len) < block_size (canonical minimal padding)
    let pad_bytes = total_len.saturating_sub(payload_end);
    let minimal_pad = pad_bytes.ct_lt(&block_u64);

    // 4. Every byte at index >= payload_end MUST be 0x00 (scanned over the entire tail without early exit).
    let mut bad_pad = Choice::from(0u8);
    for (idx, &byte) in padded.iter().enumerate().skip(4) {
        let idx_u64 = u64::try_from(idx).map_err(|_| CommsError::InvalidPadding)?;
        let in_pad_region = !idx_u64.ct_lt(&payload_end);
        let byte_nonzero = !byte.ct_eq(&0u8);
        bad_pad |= in_pad_region & byte_nonzero;
    }

    let valid = within_max & fits_buf & minimal_pad & !bad_pad;
    if !bool::from(valid) {
        return Err(CommsError::InvalidPadding);
    }

    let end_usize = usize::try_from(payload_end).map_err(|_| CommsError::InvalidPadding)?;
    let payload = padded.get(4..end_usize).ok_or(CommsError::InvalidPadding)?;
    Ok(PlaintextBuf::from_slice(payload))
}

/// Authenticates and encrypts `plaintext` with `aad` using the AEAD selected by `suite`.
///
/// Rejects all-zero keys and mismatched nonce lengths fail-closed.
pub fn aead_encrypt(
    suite: CommSuite,
    key: &SecretKey,
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CommsError> {
    if key.is_all_zero() {
        return Err(CommsError::WeakOrLowOrderKey);
    }
    if plaintext.len() > MAX_PLAINTEXT_LEN.saturating_add(MAX_PADDING_BLOCK_SIZE) {
        return Err(CommsError::PlaintextTooLarge);
    }
    if nonce.len() != suite.nonce_len() {
        return Err(CommsError::InvalidNonceLength);
    }

    let payload = Payload {
        msg: plaintext,
        aad,
    };

    match suite {
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp
        | CommSuite::StaticPskXChaCha20Poly1305V0Exp => {
            let mut nonce_arr = Zeroizing::new([0u8; XCHACHA_NONCE_LEN]);
            nonce_arr.copy_from_slice(nonce);
            let xnonce: &XNonce = (&*nonce_arr).into();
            let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
            cipher
                .encrypt(xnonce, payload)
                .map_err(|_| CommsError::AuthenticationFailed)
        }
        CommSuite::Aes256GcmX25519HkdfSha256V0Exp => {
            let mut nonce_arr = Zeroizing::new([0u8; AES_GCM_NONCE_LEN]);
            nonce_arr.copy_from_slice(nonce);
            let gcm_nonce: &AesGcmNonce<_> = (&*nonce_arr).into();
            let cipher = Aes256Gcm::new(key.as_bytes().into());
            cipher
                .encrypt(gcm_nonce, payload)
                .map_err(|_| CommsError::AuthenticationFailed)
        }
    }
}

/// Authenticates and decrypts `ciphertext` with `aad` using the AEAD selected by `suite`.
///
/// Returns plaintext wrapped in [`PlaintextBuf`] (full-capacity zeroization on drop).
pub fn aead_decrypt(
    suite: CommSuite,
    key: &SecretKey,
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<PlaintextBuf, CommsError> {
    if key.is_all_zero() {
        return Err(CommsError::WeakOrLowOrderKey);
    }
    if nonce.len() != suite.nonce_len() {
        return Err(CommsError::InvalidNonceLength);
    }
    if ciphertext.len() < suite.tag_len() {
        return Err(CommsError::AuthenticationFailed);
    }

    let payload = Payload {
        msg: ciphertext,
        aad,
    };

    let decrypted = match suite {
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp
        | CommSuite::StaticPskXChaCha20Poly1305V0Exp => {
            let mut nonce_arr = Zeroizing::new([0u8; XCHACHA_NONCE_LEN]);
            nonce_arr.copy_from_slice(nonce);
            let xnonce: &XNonce = (&*nonce_arr).into();
            let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
            cipher
                .decrypt(xnonce, payload)
                .map_err(|_| CommsError::AuthenticationFailed)?
        }
        CommSuite::Aes256GcmX25519HkdfSha256V0Exp => {
            let mut nonce_arr = Zeroizing::new([0u8; AES_GCM_NONCE_LEN]);
            nonce_arr.copy_from_slice(nonce);
            let gcm_nonce: &AesGcmNonce<_> = (&*nonce_arr).into();
            let cipher = Aes256Gcm::new(key.as_bytes().into());
            cipher
                .decrypt(gcm_nonce, payload)
                .map_err(|_| CommsError::AuthenticationFailed)?
        }
    };

    Ok(PlaintextBuf::new(decrypted))
}

/// Pads `plaintext` to `block_size` and encrypts with AEAD, zeroizing the padded buffer on exit.
pub fn seal_padded(
    suite: CommSuite,
    key: &SecretKey,
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    block_size: usize,
) -> Result<Vec<u8>, CommsError> {
    let padded = pad_to_block(plaintext, block_size)?;
    aead_encrypt(suite, key, nonce, padded.as_slice(), aad)
}

/// Decrypts with AEAD and validates/removes block padding, zeroizing intermediate buffers on exit.
pub fn open_padded(
    suite: CommSuite,
    key: &SecretKey,
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
    block_size: usize,
) -> Result<PlaintextBuf, CommsError> {
    let decrypted_padded = aead_decrypt(suite, key, nonce, ciphertext, aad)?;
    unpad_checked(decrypted_padded.as_slice(), block_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plaintext_buf_zeroize_wipes_spare_capacity_and_pad_returns_plaintext_buf()
    -> Result<(), CommsError> {
        let mut raw = Vec::with_capacity(128);
        raw.extend_from_slice(&[0xABu8; 64]);
        raw.truncate(16);
        assert!(raw.capacity() >= 128);
        let mut buf = PlaintextBuf::from_vec(raw);
        buf.zeroize();
        assert!(buf.is_empty());

        let mut padded: PlaintextBuf = pad_to_block(b"secret-payload", 64)?;
        assert_eq!(padded.len(), 64);
        padded.zeroize();
        assert!(padded.is_empty());
        Ok(())
    }
}
