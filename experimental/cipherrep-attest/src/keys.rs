//! Issuer/holder Ed25519 key wrappers, key rotation registry, and error vocabulary for
//! `experimental/cipherrep-attest` (`experimental-unqualified`).

use std::collections::BTreeMap;
use std::fmt;

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum identifier or opaque string length in experimental attestation records (64 KiB).
pub const MAX_FIELD_LEN: usize = 65_536;

/// Errors returned by the experimental attestation, holder-binding, rotation, and revocation engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestError {
    /// Input string, timestamp window, rating range, or index is malformed or out of bounds.
    InvalidInput(&'static str),
    /// Issuer or key ID is unknown in the verifier's pinned key ring.
    UnknownKey,
    /// Issuer key is revoked or outside its valid issuance window.
    KeyRevokedOrInactive,
    /// Strict Ed25519 signature verification failed.
    InvalidSignature,
    /// Domain, policy, epoch, issuer, audience, or authorization reference mismatch (substitution rejected).
    ScopeMismatch,
    /// Holder binding key in presentation does not match the subject/holder bound in the credential.
    HolderMismatch,
    /// Credential, authorization, or presentation is not yet valid (`now < issued_at`).
    NotYetValid,
    /// Credential, authorization, or presentation has expired (`now >= expires_at`).
    Expired,
    /// Offline status-list snapshot is expired or exceeds `max_list_age`.
    StaleStatusList,
    /// Credential status bit indicates permanent revocation (`1`).
    RevokedCredential,
    /// Credential status bits indicate suspension (`2`, fails closed).
    SuspendedCredential,
    /// One-use authorization nonce or verifier challenge was already consumed (replay rejected).
    ReplayDetected,
}

/// Lifecycle state of an issuer verification key in [`IssuerKeyRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyState {
    /// Key is active for signing new credentials and verifying existing credentials.
    Active,
    /// Key was rotated out of signing duty, but pre-rotation credentials issued within
    /// `[valid_from, valid_until)` still verify.
    GraceVerifyOnly,
    /// Key was compromised or retired without grace; all credentials signed by it fail closed.
    Revoked,
}

/// Public key record pinned by a verifier for an issuer key rotation lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerKeyRecord {
    /// Issuer identifier owning this key.
    pub issuer_id: String,
    /// Key identifier unique per issuer.
    pub key_id: String,
    /// Ed25519 public verifying key.
    pub verifying_key: VerifyingKey,
    /// Stand-in inclusive start timestamp for credentials issued by this key.
    pub valid_from: u64,
    /// Stand-in exclusive end timestamp for credentials issued by this key.
    pub valid_until: u64,
    /// Current key lifecycle state.
    pub state: KeyState,
}

/// Verifier-pinned issuer key registry supporting multi-key rotation and emergency revocation.
#[derive(Debug, Default, Clone)]
pub struct IssuerKeyRing {
    keys: BTreeMap<(String, String), IssuerKeyRecord>,
}

impl IssuerKeyRing {
    /// Create an empty issuer key ring.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register or replace an issuer key record.
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] on empty IDs or invalid validity window.
    pub fn insert(&mut self, record: IssuerKeyRecord) -> Result<(), AttestError> {
        if record.issuer_id.is_empty()
            || record.key_id.is_empty()
            || record.issuer_id.len() > MAX_FIELD_LEN
            || record.key_id.len() > MAX_FIELD_LEN
            || record.valid_until <= record.valid_from
        {
            return Err(AttestError::InvalidInput("issuer_key_record"));
        }
        self.keys
            .insert((record.issuer_id.clone(), record.key_id.clone()), record);
        Ok(())
    }

    /// Rotate an issuer from `old_key_id` (moved to [`KeyState::GraceVerifyOnly`]) to a newly
    /// registered `Active` key record.
    ///
    /// # Errors
    /// Returns [`AttestError::UnknownKey`] if `old_key_id` is not registered, or
    /// [`AttestError::InvalidInput`] if the new record is invalid or mismatched.
    pub fn rotate_key(
        &mut self,
        issuer_id: &str,
        old_key_id: &str,
        new_record: IssuerKeyRecord,
    ) -> Result<(), AttestError> {
        if new_record.issuer_id != issuer_id || new_record.key_id == old_key_id {
            return Err(AttestError::InvalidInput("key_rotation"));
        }
        let Some(old) = self
            .keys
            .get_mut(&(issuer_id.to_owned(), old_key_id.to_owned()))
        else {
            return Err(AttestError::UnknownKey);
        };
        if old.state != KeyState::Revoked {
            old.state = KeyState::GraceVerifyOnly;
        }
        self.insert(new_record)
    }

    /// Immediately revoke an issuer key so all signatures under it fail closed.
    ///
    /// # Errors
    /// Returns [`AttestError::UnknownKey`] if `(issuer_id, key_id)` is absent.
    pub fn revoke_key(&mut self, issuer_id: &str, key_id: &str) -> Result<(), AttestError> {
        let Some(rec) = self
            .keys
            .get_mut(&(issuer_id.to_owned(), key_id.to_owned()))
        else {
            return Err(AttestError::UnknownKey);
        };
        rec.state = KeyState::Revoked;
        Ok(())
    }

    /// Look up a key for verifying a credential/status-list issued at `credential_issued_at`.
    ///
    /// # Errors
    /// Returns [`AttestError::UnknownKey`] or [`AttestError::KeyRevokedOrInactive`].
    pub fn lookup_for_verification(
        &self,
        issuer_id: &str,
        key_id: &str,
        credential_issued_at: u64,
    ) -> Result<VerifyingKey, AttestError> {
        let Some(rec) = self.keys.get(&(issuer_id.to_owned(), key_id.to_owned())) else {
            return Err(AttestError::UnknownKey);
        };
        match rec.state {
            KeyState::Revoked => return Err(AttestError::KeyRevokedOrInactive),
            KeyState::Active | KeyState::GraceVerifyOnly => {
                if credential_issued_at < rec.valid_from || credential_issued_at >= rec.valid_until
                {
                    return Err(AttestError::KeyRevokedOrInactive);
                }
            }
        }
        Ok(rec.verifying_key)
    }
}

/// Ed25519 issuer signer with `ZeroizeOnDrop` and redacted `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct IssuerSigner {
    #[zeroize(skip)]
    issuer_id: String,
    #[zeroize(skip)]
    key_id: String,
    signing_key: SigningKey,
}

impl fmt::Debug for IssuerSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuerSigner")
            .field("issuer_id", &self.issuer_id)
            .field("key_id", &self.key_id)
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl IssuerSigner {
    /// Generate a new issuer signing key from an injected RNG.
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] on empty/oversized IDs.
    pub fn generate<R: RngCore + CryptoRng>(
        issuer_id: impl Into<String>,
        key_id: impl Into<String>,
        rng: &mut R,
    ) -> Result<Self, AttestError> {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        Self::from_seed(issuer_id, key_id, seed)
    }

    /// Construct from an explicit 32-byte seed (consumed and zeroized).
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] on empty/oversized IDs.
    pub fn from_seed(
        issuer_id: impl Into<String>,
        key_id: impl Into<String>,
        mut seed: [u8; 32],
    ) -> Result<Self, AttestError> {
        let issuer_id = issuer_id.into();
        let key_id = key_id.into();
        if issuer_id.is_empty()
            || key_id.is_empty()
            || issuer_id.len() > MAX_FIELD_LEN
            || key_id.len() > MAX_FIELD_LEN
        {
            seed.zeroize();
            return Err(AttestError::InvalidInput("issuer_signer_id"));
        }
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Self {
            issuer_id,
            key_id,
            signing_key,
        })
    }

    /// Issuer identifier.
    #[must_use]
    pub fn issuer_id(&self) -> &str {
        &self.issuer_id
    }

    /// Key identifier.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Public verifying key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Build an `Active` [`IssuerKeyRecord`] for verifier key-ring registration.
    #[must_use]
    pub fn active_record(&self, valid_from: u64, valid_until: u64) -> IssuerKeyRecord {
        IssuerKeyRecord {
            issuer_id: self.issuer_id.clone(),
            key_id: self.key_id.clone(),
            verifying_key: self.verifying_key(),
            valid_from,
            valid_until,
            state: KeyState::Active,
        }
    }

    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }
}

/// Ed25519 holder/rater key pair with `ZeroizeOnDrop` and redacted `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct HolderKeyPair {
    signing_key: SigningKey,
    pseudonym_secret: [u8; 32],
}

impl fmt::Debug for HolderKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HolderKeyPair")
            .field("signing_key", &"[REDACTED]")
            .field("pseudonym_secret", &"[REDACTED]")
            .finish()
    }
}

impl HolderKeyPair {
    /// Construct from explicit 32-byte signing and pseudonym seeds (consumed and zeroized).
    #[must_use]
    pub fn from_seeds(mut sig_seed: [u8; 32], pseudonym_secret: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&sig_seed);
        sig_seed.zeroize();
        Self {
            signing_key,
            pseudonym_secret,
        }
    }

    /// Public holder binding key (32-byte Ed25519 public key).
    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Public verifying key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub(crate) fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub(crate) fn pseudonym_secret(&self) -> &[u8; 32] {
        &self.pseudonym_secret
    }
}

pub(crate) fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), AttestError> {
    if bytes.len() > MAX_FIELD_LEN {
        return Err(AttestError::InvalidInput("field_length"));
    }
    let len = u32::try_from(bytes.len()).map_err(|_| AttestError::InvalidInput("field_length"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}
