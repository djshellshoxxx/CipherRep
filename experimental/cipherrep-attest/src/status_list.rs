//! Compact bitstring status-list revocation mechanics modeled on `draft-ietf-oauth-status-list`
//! (offline signed snapshot bound; `experimental-unqualified`).
//!
//! Uses shift/mask bit indexing (zero division or modulo operations) and strict Ed25519
//! verification over a domain-separated canonical transcript.

use ed25519_dalek::{Signature, Signer};

use crate::keys::{AttestError, IssuerKeyRing, IssuerSigner, push_len_prefixed};

/// Domain prefix for signed offline status lists.
pub const DOMAIN_STATUS_LIST: &[u8] = b"cipherrep.exp.attest.v0.statuslist.v1\x00";

/// Bit width per status entry (`draft-ietf-oauth-status-list` §4 supports 1, 2, 4, 8;
/// this prototype exercises 1-bit and 2-bit compact lists).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BitsPerStatus {
    /// 1 bit per credential: `0 = Valid`, `1 = Invalid/Revoked` (8 entries per byte).
    OneBit = 1,
    /// 2 bits per credential: `0 = Valid`, `1 = Revoked`, `2 = Suspended`, `3 = Reserved` (4 entries per byte).
    TwoBit = 2,
}

/// Decoded credential status entry from a compact bitstring status list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialStatus {
    /// Credential is active (`0`).
    Valid = 0,
    /// Credential is permanently revoked (`1`).
    Revoked = 1,
    /// Credential is temporarily suspended (`2`, 2-bit mode only).
    Suspended = 2,
    /// Reserved / unrecognized status value (`3`, fails closed).
    Reserved = 3,
}

/// Compact bitstring storage supporting shift/mask indexing (no division/modulo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusBitstring {
    bits: BitsPerStatus,
    capacity: u32,
    bytes: Vec<u8>,
}

impl StatusBitstring {
    /// Allocate a zero-initialized (all `Valid`) status bitstring for `capacity` entries.
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] if `capacity == 0`.
    pub fn new(bits: BitsPerStatus, capacity: u32) -> Result<Self, AttestError> {
        if capacity == 0 {
            return Err(AttestError::InvalidInput("status_list_capacity"));
        }
        let byte_len = required_byte_len(bits, capacity);
        Ok(Self {
            bits,
            capacity,
            bytes: vec![0u8; byte_len],
        })
    }

    /// Reconstruct from raw packed bytes, verifying exact length for `(bits, capacity)`.
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] if `capacity == 0` or byte length mismatches.
    pub fn from_bytes(
        bits: BitsPerStatus,
        capacity: u32,
        bytes: Vec<u8>,
    ) -> Result<Self, AttestError> {
        if capacity == 0 || bytes.len() != required_byte_len(bits, capacity) {
            return Err(AttestError::InvalidInput("status_list_bytes"));
        }
        Ok(Self {
            bits,
            capacity,
            bytes,
        })
    }

    /// Bit width per status entry.
    #[must_use]
    pub const fn bits(&self) -> BitsPerStatus {
        self.bits
    }

    /// Maximum number of indexed credentials in this list.
    #[must_use]
    pub const fn capacity(&self) -> u32 {
        self.capacity
    }

    /// Raw packed bitstring bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Set the status value at `index`.
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] if `index >= capacity` or `status` cannot be
    /// encoded in 1-bit mode.
    pub fn set(&mut self, index: u32, status: CredentialStatus) -> Result<(), AttestError> {
        if index >= self.capacity {
            return Err(AttestError::InvalidInput("status_index"));
        }
        let val = status as u8;
        match self.bits {
            BitsPerStatus::OneBit => {
                if val > 1 {
                    return Err(AttestError::InvalidInput("status_code_1bit"));
                }
                let byte_idx = (index >> 3) as usize;
                let shift = (index & 7) as u8;
                let Some(slot) = self.bytes.get_mut(byte_idx) else {
                    return Err(AttestError::InvalidInput("status_index"));
                };
                *slot = (*slot & !(1u8 << shift)) | (val << shift);
            }
            BitsPerStatus::TwoBit => {
                let byte_idx = (index >> 2) as usize;
                let shift = ((index & 3) << 1) as u8;
                let Some(slot) = self.bytes.get_mut(byte_idx) else {
                    return Err(AttestError::InvalidInput("status_index"));
                };
                *slot = (*slot & !(0b11u8 << shift)) | ((val & 0b11) << shift);
            }
        }
        Ok(())
    }

    /// Read the status value at `index` using shift/mask bit operations only.
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] if `index >= capacity`.
    pub fn get(&self, index: u32) -> Result<CredentialStatus, AttestError> {
        if index >= self.capacity {
            return Err(AttestError::InvalidInput("status_index"));
        }
        let code = match self.bits {
            BitsPerStatus::OneBit => {
                let byte_idx = (index >> 3) as usize;
                let shift = (index & 7) as u8;
                let Some(&b) = self.bytes.get(byte_idx) else {
                    return Err(AttestError::InvalidInput("status_index"));
                };
                (b >> shift) & 1u8
            }
            BitsPerStatus::TwoBit => {
                let byte_idx = (index >> 2) as usize;
                let shift = ((index & 3) << 1) as u8;
                let Some(&b) = self.bytes.get(byte_idx) else {
                    return Err(AttestError::InvalidInput("status_index"));
                };
                (b >> shift) & 0b11u8
            }
        };
        Ok(match code {
            0 => CredentialStatus::Valid,
            1 => CredentialStatus::Revoked,
            2 => CredentialStatus::Suspended,
            _ => CredentialStatus::Reserved,
        })
    }
}

#[inline]
fn required_byte_len(bits: BitsPerStatus, capacity: u32) -> usize {
    let cap = usize::try_from(capacity).unwrap_or(usize::MAX);
    match bits {
        BitsPerStatus::OneBit => (cap.saturating_add(7)) >> 3,
        BitsPerStatus::TwoBit => (cap.saturating_add(3)) >> 2,
    }
}

/// Offline-verifiable issuer-signed status list snapshot (`draft-ietf-oauth-status-list` style).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedStatusList {
    /// Issuer identifier signing this status list.
    pub issuer_id: String,
    /// Issuer key identifier used to sign this status list.
    pub key_id: String,
    /// Unique identifier of this status list.
    pub list_id: String,
    /// Stand-in issuance timestamp (inclusive lower bound).
    pub issued_at: u64,
    /// Stand-in expiration timestamp (exclusive upper bound).
    pub expires_at: u64,
    /// Packed status bitstring.
    pub bitstring: StatusBitstring,
    /// Raw 64-byte Ed25519 signature over the canonical status-list transcript.
    pub signature: [u8; 64],
}

impl SignedStatusList {
    /// Sign a [`StatusBitstring`] snapshot with `signer`.
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] on empty `list_id` or non-positive validity window.
    pub fn sign(
        signer: &IssuerSigner,
        list_id: impl Into<String>,
        issued_at: u64,
        expires_at: u64,
        bitstring: StatusBitstring,
    ) -> Result<Self, AttestError> {
        let list_id = list_id.into();
        if list_id.is_empty() || expires_at <= issued_at {
            return Err(AttestError::InvalidInput("status_list_window"));
        }
        let transcript = status_list_transcript(
            signer.issuer_id(),
            signer.key_id(),
            &list_id,
            issued_at,
            expires_at,
            &bitstring,
        )?;
        let sig = signer.signing_key().sign(&transcript);
        Ok(Self {
            issuer_id: signer.issuer_id().to_owned(),
            key_id: signer.key_id().to_owned(),
            list_id,
            issued_at,
            expires_at,
            bitstring,
            signature: sig.to_bytes(),
        })
    }

    /// Approximate serialized byte length (metadata header + bitstring + 64-byte signature).
    #[must_use]
    pub fn encoded_byte_len(&self) -> usize {
        self.issuer_id.len()
            + self.key_id.len()
            + self.list_id.len()
            + 33
            + self.bitstring.as_bytes().len()
            + 64
    }

    /// Verify signature, issuer key validity, offline snapshot freshness, and credential status at `index`.
    ///
    /// Fails closed on unknown/revoked issuer key, invalid signature, not-yet-valid or expired/stale
    /// status list, out-of-range index, or any non-`Valid` status code (`Revoked`, `Suspended`, `Reserved`).
    ///
    /// # Errors
    /// Returns [`AttestError`] on any failed check.
    pub fn verify_entry_active(
        &self,
        expected_issuer: &str,
        expected_list_id: &str,
        index: u32,
        now: u64,
        max_list_age: u64,
        keyring: &IssuerKeyRing,
    ) -> Result<(), AttestError> {
        if self.issuer_id != expected_issuer || self.list_id != expected_list_id {
            return Err(AttestError::ScopeMismatch);
        }
        if self.expires_at <= self.issued_at {
            return Err(AttestError::InvalidInput("status_list_window"));
        }
        if now < self.issued_at {
            return Err(AttestError::NotYetValid);
        }
        if now >= self.expires_at || now.saturating_sub(self.issued_at) > max_list_age {
            return Err(AttestError::StaleStatusList);
        }
        let vk = keyring.lookup_for_verification(&self.issuer_id, &self.key_id, self.issued_at)?;
        let transcript = status_list_transcript(
            &self.issuer_id,
            &self.key_id,
            &self.list_id,
            self.issued_at,
            self.expires_at,
            &self.bitstring,
        )?;
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&transcript, &sig)
            .map_err(|_| AttestError::InvalidSignature)?;

        match self.bitstring.get(index)? {
            CredentialStatus::Valid => Ok(()),
            CredentialStatus::Revoked => Err(AttestError::RevokedCredential),
            CredentialStatus::Suspended => Err(AttestError::SuspendedCredential),
            CredentialStatus::Reserved => Err(AttestError::InvalidInput("reserved_status")),
        }
    }
}

fn status_list_transcript(
    issuer_id: &str,
    key_id: &str,
    list_id: &str,
    issued_at: u64,
    expires_at: u64,
    bitstring: &StatusBitstring,
) -> Result<Vec<u8>, AttestError> {
    let mut out = Vec::with_capacity(
        DOMAIN_STATUS_LIST.len()
            + issuer_id.len()
            + key_id.len()
            + list_id.len()
            + bitstring.as_bytes().len()
            + 40,
    );
    out.extend_from_slice(DOMAIN_STATUS_LIST);
    push_len_prefixed(&mut out, issuer_id.as_bytes())?;
    push_len_prefixed(&mut out, key_id.as_bytes())?;
    push_len_prefixed(&mut out, list_id.as_bytes())?;
    out.extend_from_slice(&issued_at.to_be_bytes());
    out.extend_from_slice(&expires_at.to_be_bytes());
    out.push(bitstring.bits() as u8);
    out.extend_from_slice(&bitstring.capacity().to_be_bytes());
    push_len_prefixed(&mut out, bitstring.as_bytes())?;
    Ok(out)
}
