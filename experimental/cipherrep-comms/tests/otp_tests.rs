//! TDD tests for the strictly feature-gated research OTP module (`otp.rs`).
//!
//! Compiled ONLY when `--features experimental-otp-research` is explicitly enabled.

#![cfg(feature = "experimental-otp-research")]

use cipherrep_comms::CommsError;
use cipherrep_comms::aead::SecretKey;
use cipherrep_comms::otp::OtpPad;

fn make_pair(pad_len: usize) -> Result<(OtpPad, OtpPad), CommsError> {
    let pad: Vec<u8> = (0..pad_len)
        .map(|i| (i as u8).wrapping_mul(73).wrapping_add(0xA5))
        .collect();
    let mac_key_a = SecretKey::from_bytes([0x4Bu8; 32]);
    let mac_key_b = SecretKey::from_bytes([0x4Bu8; 32]);
    let sender = OtpPad::new(pad.clone(), mac_key_a)?;
    let receiver = OtpPad::new(pad, mac_key_b)?;
    Ok((sender, receiver))
}

#[test]
fn otp_roundtrip_monotonic_offset_and_exhaustion() -> Result<(), CommsError> {
    let (mut sender, mut receiver) = make_pair(32)?;
    assert_eq!(sender.remaining(), 32);
    assert_eq!(sender.offset(), 0);

    let m1 = sender.encrypt(b"0123456789abcdef", b"aad-1")?; // 16 bytes
    assert_eq!(m1.offset, 0);
    assert_eq!(sender.offset(), 16);
    assert_eq!(sender.remaining(), 16);

    let m2 = sender.encrypt(b"fedcba9876543210", b"aad-2")?; // 16 bytes -> exact exhaustion
    assert_eq!(m2.offset, 16);
    assert_eq!(sender.offset(), 32);
    assert_eq!(sender.remaining(), 0);

    // 1 extra byte fails closed with KeyExhausted.
    assert_eq!(
        sender.encrypt(b"x", b"aad-3"),
        Err(CommsError::KeyExhausted)
    );

    // Decrypt in order.
    assert_eq!(
        receiver.decrypt(&m1, b"aad-1")?.as_slice(),
        b"0123456789abcdef"
    );
    assert_eq!(
        receiver.decrypt(&m2, b"aad-2")?.as_slice(),
        b"fedcba9876543210"
    );
    assert_eq!(receiver.remaining(), 0);

    // Replaying already-consumed m1 or m2 fails closed with ReplayDetected.
    assert_eq!(
        receiver.decrypt(&m1, b"aad-1"),
        Err(CommsError::ReplayDetected)
    );
    assert_eq!(
        receiver.decrypt(&m2, b"aad-2"),
        Err(CommsError::ReplayDetected)
    );
    Ok(())
}

#[test]
fn otp_hmac_rejects_tampering_without_draining_pad() -> Result<(), CommsError> {
    let (mut sender, mut receiver) = make_pair(32)?;
    let m1 = sender.encrypt(b"authentic-otp-msg", b"ctx-1")?;

    // Tampered ciphertext fails HMAC-SHA256 authentication.
    let mut bad_ct = m1.clone();
    if let Some(first) = bad_ct.ciphertext.first_mut() {
        *first ^= 0x80;
    }
    assert_eq!(
        receiver.decrypt(&bad_ct, b"ctx-1"),
        Err(CommsError::AuthenticationFailed)
    );
    // Receiver pad was NOT drained by forged packet!
    assert_eq!(receiver.offset(), 0);
    assert_eq!(receiver.remaining(), 32);

    // Tampered AAD fails HMAC-SHA256 authentication.
    assert_eq!(
        receiver.decrypt(&m1, b"ctx-tampered"),
        Err(CommsError::AuthenticationFailed)
    );
    assert_eq!(receiver.offset(), 0);

    // Tampered MAC tag fails authentication.
    let mut bad_tag = m1.clone();
    if let Some(first) = bad_tag.mac_tag.first_mut() {
        *first ^= 0x01;
    }
    assert_eq!(
        receiver.decrypt(&bad_tag, b"ctx-1"),
        Err(CommsError::AuthenticationFailed)
    );
    assert_eq!(receiver.offset(), 0);

    // Genuine message still decrypts cleanly!
    assert_eq!(
        receiver.decrypt(&m1, b"ctx-1")?.as_slice(),
        b"authentic-otp-msg"
    );
    Ok(())
}

#[test]
fn otp_rejects_empty_pad_zero_mac_key_and_redacts_debug() -> Result<(), CommsError> {
    assert_eq!(
        OtpPad::new(Vec::new(), SecretKey::from_bytes([0x11; 32])).err(),
        Some(CommsError::KeyExhausted)
    );
    assert_eq!(
        OtpPad::new(vec![0xAA; 16], SecretKey::from_bytes([0x00; 32])).err(),
        Some(CommsError::WeakOrLowOrderKey)
    );
    let (sender, _) = make_pair(16)?;
    let dbg = format!("{sender:?}");
    assert!(dbg.contains("REDACTED"));
    Ok(())
}

#[test]
fn otp_new_error_paths_with_spare_capacity_fail_closed() {
    let mut padded_vec = Vec::with_capacity(256);
    padded_vec.extend_from_slice(&[0xCCu8; 64]);
    assert_eq!(
        OtpPad::new(padded_vec, SecretKey::from_bytes([0u8; 32])).err(),
        Some(CommsError::WeakOrLowOrderKey)
    );

    let mut cleared_vec = Vec::with_capacity(128);
    cleared_vec.extend_from_slice(&[0xBBu8; 32]);
    cleared_vec.clear();
    assert_eq!(
        OtpPad::new(cleared_vec, SecretKey::from_bytes([0x55u8; 32])).err(),
        Some(CommsError::KeyExhausted)
    );
}
