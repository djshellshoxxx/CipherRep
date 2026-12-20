//! Strictly gated, **UNQUALIFIED RESEARCH SKELETON** for authenticated one-time pad messaging (`CR-COM-001`).
//!
//! # WARNING — UNQUALIFIED RESEARCH ONLY
//!
//! This module is compiled **only** when the opt-in Cargo feature `experimental-otp-research`
//! is enabled (disabled by default). It is **NOT** qualified for production use. One-time pads
//! require out-of-band physically secure key pre-distribution at least as large as all messages
//! ever transmitted, fail catastrophically if any pad byte is ever reused across parties, and
//! are included solely as a tightly-bounded research artifact under `CR-COM-001`.

use core::fmt;

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aead::{KEY_LEN, PlaintextBuf, SecretKey};
use crate::error::CommsError;
use crate::suite::hkdf_labels;

/// Canonical domain separator for independent OTP HMAC-SHA256 authentication.
const OTP_HMAC_DOMAIN: &[u8] = b"cipherrep.exp.comms.v0.otp-etm-hmac-sha256\0";

type HmacSha256 = Hmac<Sha256>;

/// Authenticated one-time pad ciphertext (encrypt-then-MAC with independent HMAC-SHA256).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpCiphertext {
    /// Starting byte offset into the pre-distributed pad consumed by this message.
    pub offset: usize,
    /// XOR-encrypted payload bytes.
    pub ciphertext: Vec<u8>,
    /// Independent 256-bit HMAC-SHA256 authentication tag over domain, offset, AAD, and ciphertext.
    pub mac_tag: [u8; 32],
}

/// Strictly monotonic, zero-reuse, HMAC-SHA256-authenticated one-time pad stream.
///
/// Security invariants (research skeleton only — unqualified):
/// - Pre-distributed pad material must be strictly `>= plaintext.len()` (fails closed with
///   [`CommsError::KeyExhausted`] otherwise).
/// - Offset advances strictly monotonically with zero reuse; non-empty payloads are required so
///   every message advances the pad cursor.
/// - Independent Encrypt-then-MAC authentication via HMAC-SHA256 (never bare XOR without MAC!).
/// - On decryption, the HMAC tag is verified in constant time **before** consuming or zeroizing
///   any pad bytes so forged packets cannot drain the pad.
/// - Consumed pad slices are zeroized in place immediately upon use.
pub struct OtpPad {
    pad: PlaintextBuf,
    offset: usize,
    mac_key: SecretKey,
}

impl OtpPad {
    /// Constructs an authenticated OTP stream from pre-distributed `pad_material` and an
    /// independent `mac_key`.
    ///
    /// Immediately wraps `pad_material` in [`PlaintextBuf::from_vec`] before any fallible
    /// validation so every error path wipes full heap capacity prior to deallocation.
    /// Fails closed on empty pad material or an all-zero MAC key.
    pub fn new(pad_material: Vec<u8>, mac_key: SecretKey) -> Result<Self, CommsError> {
        // AUD-005: guard full heap capacity BEFORE any fallible check so error paths wipe pad bytes.
        let pad = PlaintextBuf::from_vec(pad_material);
        if pad.is_empty() {
            return Err(CommsError::KeyExhausted);
        }
        if mac_key.is_all_zero() {
            return Err(CommsError::WeakOrLowOrderKey);
        }
        Ok(Self {
            pad,
            offset: 0,
            mac_key,
        })
    }

    /// Returns the number of unconsumed pad bytes remaining.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.pad.len().saturating_sub(self.offset)
    }

    /// Returns the current monotonic pad offset.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the original total pad length in bytes.
    #[must_use]
    pub fn total_len(&self) -> usize {
        self.pad.len()
    }

    fn compute_mac(
        &self,
        offset: usize,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<[u8; 32], CommsError> {
        let offset_u64 = u64::try_from(offset).map_err(|_| CommsError::CounterOverflow)?;
        let aad_len_u64 = u64::try_from(aad.len()).map_err(|_| CommsError::PlaintextTooLarge)?;
        let ct_len_u64 =
            u64::try_from(ciphertext.len()).map_err(|_| CommsError::PlaintextTooLarge)?;

        // Derive an offset-bound per-message HMAC key and zeroize inputs/outputs on return.
        let salt = Zeroizing::new(offset_u64.to_be_bytes());
        let hk = Hkdf::<Sha256>::new(Some(salt.as_slice()), self.mac_key.as_bytes());
        let mut msg_mac_key = Zeroizing::new([0u8; KEY_LEN]);
        hk.expand(hkdf_labels::OTP_MAC_KEY, msg_mac_key.as_mut())
            .map_err(|_| CommsError::KeyDerivationFailed)?;

        let mut mac = HmacSha256::new_from_slice(msg_mac_key.as_ref())
            .map_err(|_| CommsError::KeyDerivationFailed)?;
        mac.update(OTP_HMAC_DOMAIN);
        mac.update(&offset_u64.to_be_bytes());
        mac.update(&aad_len_u64.to_be_bytes());
        mac.update(aad);
        mac.update(&ct_len_u64.to_be_bytes());
        mac.update(ciphertext);

        let result = mac.finalize().into_bytes();
        let tag: [u8; 32] = result
            .as_slice()
            .try_into()
            .map_err(|_| CommsError::AuthenticationFailed)?;
        Ok(tag)
    }

    /// Encrypts non-empty `plaintext` with the next unconsumed pad slice, immediately zeroizes
    /// the consumed pad slice, advances `offset` monotonically, and attaches an independent
    /// HMAC-SHA256 authentication tag.
    pub fn encrypt(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<OtpCiphertext, CommsError> {
        if plaintext.is_empty() {
            return Err(CommsError::InvalidHeader);
        }
        if plaintext.len() > self.remaining() {
            return Err(CommsError::KeyExhausted);
        }

        let start = self.offset;
        let end = start
            .checked_add(plaintext.len())
            .ok_or(CommsError::KeyExhausted)?;

        let mut ciphertext = Vec::with_capacity(plaintext.len());
        {
            let pad_slice = self
                .pad
                .as_mut_slice()
                .get_mut(start..end)
                .ok_or(CommsError::KeyExhausted)?;
            for (&pt_byte, &pad_byte) in plaintext.iter().zip(pad_slice.iter()) {
                ciphertext.push(pt_byte ^ pad_byte);
            }
            // Immediately zeroize consumed pad slice so it can never be recovered or reused.
            pad_slice.zeroize();
        }
        self.offset = end;

        let mac_tag = self.compute_mac(start, aad, &ciphertext)?;
        Ok(OtpCiphertext {
            offset: start,
            ciphertext,
            mac_tag,
        })
    }

    /// Verifies the independent HMAC-SHA256 tag in constant time **first**, then decrypts
    /// `message`, immediately zeroizes the consumed (and any skipped) pad slice, and advances
    /// `offset` strictly monotonically.
    pub fn decrypt(
        &mut self,
        message: &OtpCiphertext,
        aad: &[u8],
    ) -> Result<PlaintextBuf, CommsError> {
        if message.ciphertext.is_empty() {
            return Err(CommsError::InvalidHeader);
        }
        if message.offset < self.offset {
            return Err(CommsError::ReplayDetected);
        }
        let end = message
            .offset
            .checked_add(message.ciphertext.len())
            .ok_or(CommsError::KeyExhausted)?;
        if end > self.pad.len() {
            return Err(CommsError::KeyExhausted);
        }

        // Encrypt-then-MAC: authenticate in constant time BEFORE touching or consuming pad bytes.
        let expected_tag = self.compute_mac(message.offset, aad, &message.ciphertext)?;
        if !bool::from(expected_tag.ct_eq(&message.mac_tag)) {
            return Err(CommsError::AuthenticationFailed);
        }

        let mut plaintext = PlaintextBuf::from_vec(vec![0u8; message.ciphertext.len()]);
        {
            let pad_slice = self
                .pad
                .as_slice()
                .get(message.offset..end)
                .ok_or(CommsError::KeyExhausted)?;
            for (dst, (&ct_byte, &pad_byte)) in plaintext
                .as_mut_slice()
                .iter_mut()
                .zip(message.ciphertext.iter().zip(pad_slice.iter()))
            {
                *dst = ct_byte ^ pad_byte;
            }
        }

        // Zeroize any skipped range plus the consumed slice immediately upon use.
        if let Some(wipe_slice) = self.pad.as_mut_slice().get_mut(self.offset..end) {
            wipe_slice.zeroize();
        }
        self.offset = end;

        Ok(plaintext)
    }
}

impl Zeroize for OtpPad {
    fn zeroize(&mut self) {
        self.pad.zeroize();
        self.offset = 0;
        self.mac_key.zeroize();
    }
}

impl Drop for OtpPad {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for OtpPad {}

impl fmt::Debug for OtpPad {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpPad")
            .field("offset", &self.offset)
            .field("remaining", &self.remaining())
            .field("pad", &"[REDACTED]")
            .field("mac_key", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumed_pad_slice_is_immediately_zeroized_on_encrypt_and_decrypt() -> Result<(), CommsError>
    {
        let pad_bytes = vec![0xFFu8; 24];
        let mut sender = OtpPad::new(pad_bytes.clone(), SecretKey::from_bytes([0x22u8; 32]))?;
        let mut receiver = OtpPad::new(pad_bytes, SecretKey::from_bytes([0x22u8; 32]))?;

        // Verify internal pad storage uses full-capacity zeroizing PlaintextBuf (AUD-005).
        let _: &PlaintextBuf = &sender.pad;

        let msg = sender.encrypt(b"twelve-bytes", b"aad")?;
        // First 12 bytes of sender pad MUST be zeroized; last 12 bytes remain unconsumed (0xFF).
        let sender_consumed = sender
            .pad
            .as_slice()
            .get(0..12)
            .ok_or(CommsError::KeyExhausted)?;
        let sender_unconsumed = sender
            .pad
            .as_slice()
            .get(12..24)
            .ok_or(CommsError::KeyExhausted)?;
        assert!(sender_consumed.iter().all(|&b| b == 0));
        assert!(sender_unconsumed.iter().all(|&b| b == 0xFF));

        let pt = receiver.decrypt(&msg, b"aad")?;
        assert_eq!(pt.as_slice(), b"twelve-bytes");
        let recv_consumed = receiver
            .pad
            .as_slice()
            .get(0..12)
            .ok_or(CommsError::KeyExhausted)?;
        let recv_unconsumed = receiver
            .pad
            .as_slice()
            .get(12..24)
            .ok_or(CommsError::KeyExhausted)?;
        assert!(recv_consumed.iter().all(|&b| b == 0));
        assert!(recv_unconsumed.iter().all(|&b| b == 0xFF));
        Ok(())
    }

    #[test]
    fn constructor_error_paths_accept_and_reject_spare_capacity_pads_fail_closed() {
        // Non-empty pad with spare heap capacity + all-zero MAC key -> fails closed via PlaintextBuf guard.
        let mut pad_with_spare = Vec::with_capacity(128);
        pad_with_spare.extend_from_slice(&[0xEEu8; 48]);
        assert_eq!(
            OtpPad::new(pad_with_spare, SecretKey::from_bytes([0u8; 32])).err(),
            Some(CommsError::WeakOrLowOrderKey)
        );

        // Empty pad with allocated spare heap capacity -> fails closed via PlaintextBuf guard.
        let mut empty_with_spare = Vec::with_capacity(64);
        empty_with_spare.extend_from_slice(&[0xDDu8; 32]);
        empty_with_spare.clear();
        assert_eq!(
            OtpPad::new(empty_with_spare, SecretKey::from_bytes([0x33u8; 32])).err(),
            Some(CommsError::KeyExhausted)
        );
    }
}
