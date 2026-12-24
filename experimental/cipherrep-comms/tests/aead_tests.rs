//! Tests for AEAD encryption/decryption, AAD binding, padded framing, and secret redaction (`aead.rs`).

use cipherrep_comms::CommsError;
use cipherrep_comms::aead::{
    AES_GCM_NONCE_LEN, AadContext, DEFAULT_PADDING_BLOCK_SIZE, KEY_LEN, MAX_PADDING_BLOCK_SIZE,
    MIN_PADDING_BLOCK_SIZE, PlaintextBuf, SecretKey, XCHACHA_NONCE_LEN, aead_decrypt, aead_encrypt,
    open_padded, pad_to_block, seal_padded, unpad_checked,
};
use cipherrep_comms::retention::RetentionPolicy;
use cipherrep_comms::suite::{CommSuite, PROTOCOL_VERSION};

fn sample_key() -> SecretKey {
    let mut raw = [0u8; KEY_LEN];
    for (i, slot) in raw.iter_mut().enumerate() {
        *slot = (i as u8).wrapping_mul(13).wrapping_add(0x5A);
    }
    SecretKey::from_bytes(raw)
}

fn sample_aad(suite: CommSuite, retention: RetentionPolicy) -> Result<Vec<u8>, CommsError> {
    let ctx = AadContext {
        protocol_version: PROTOCOL_VERSION,
        suite,
        conversation_id: b"conv-alpha-01".to_vec(),
        sender_id: b"alice".to_vec(),
        epoch: 1,
        counter: 7,
        prev_chain_len: Some(3),
        dh_public: Some([0x33u8; 32]),
        retention,
        sent_at: 1_000,
        padding_block_size: None,
    };
    ctx.to_canonical_bytes()
}

#[test]
fn roundtrip_xchacha20_poly1305_and_aes256_gcm() -> Result<(), CommsError> {
    let key = sample_key();
    let msg = b"cipherrep experimental confidential message";

    // XChaCha20-Poly1305 (192-bit nonce)
    let x_suite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;
    let x_nonce = [0x11u8; XCHACHA_NONCE_LEN];
    let x_aad = sample_aad(x_suite, RetentionPolicy::AfterSend { ttl_secs: 60 })?;
    let x_ct = aead_encrypt(x_suite, &key, &x_nonce, msg, &x_aad)?;
    assert_eq!(x_ct.len(), msg.len() + x_suite.tag_len());
    let x_pt = aead_decrypt(x_suite, &key, &x_nonce, &x_ct, &x_aad)?;
    assert_eq!(x_pt.as_slice(), msg);

    // AES-256-GCM (96-bit nonce)
    let a_suite = CommSuite::Aes256GcmX25519HkdfSha256V0Exp;
    let a_nonce = [0x22u8; AES_GCM_NONCE_LEN];
    let a_aad = sample_aad(a_suite, RetentionPolicy::AfterRead { ttl_secs: 30 })?;
    let a_ct = aead_encrypt(a_suite, &key, &a_nonce, msg, &a_aad)?;
    assert_eq!(a_ct.len(), msg.len() + a_suite.tag_len());
    let a_pt = aead_decrypt(a_suite, &key, &a_nonce, &a_ct, &a_aad)?;
    assert_eq!(a_pt.as_slice(), msg);

    Ok(())
}

#[test]
fn tampered_ciphertext_and_tampered_aad_fail_closed() -> Result<(), CommsError> {
    let key = sample_key();
    let msg = b"authenticated payload";
    let x_suite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;
    let nonce = [0x44u8; XCHACHA_NONCE_LEN];
    let aad = sample_aad(x_suite, RetentionPolicy::AfterSend { ttl_secs: 120 })?;
    let ct = aead_encrypt(x_suite, &key, &nonce, msg, &aad)?;

    // Flip a bit in ciphertext
    let mut bad_ct = ct.clone();
    if let Some(first) = bad_ct.first_mut() {
        *first ^= 0x01;
    }
    assert_eq!(
        aead_decrypt(x_suite, &key, &nonce, &bad_ct, &aad),
        Err(CommsError::AuthenticationFailed)
    );

    // Tamper retention TTL in AAD (120 -> 121)
    let tampered_ttl_aad = sample_aad(x_suite, RetentionPolicy::AfterSend { ttl_secs: 121 })?;
    assert_eq!(
        aead_decrypt(x_suite, &key, &nonce, &ct, &tampered_ttl_aad),
        Err(CommsError::AuthenticationFailed)
    );

    // Tamper suite ID in AAD
    let tampered_suite_aad = sample_aad(
        CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
        RetentionPolicy::AfterSend { ttl_secs: 120 },
    )?;
    assert_eq!(
        aead_decrypt(x_suite, &key, &nonce, &ct, &tampered_suite_aad),
        Err(CommsError::AuthenticationFailed)
    );

    // Wrong nonce length fails closed
    assert_eq!(
        aead_encrypt(x_suite, &key, &[0u8; 12], msg, &aad),
        Err(CommsError::InvalidNonceLength)
    );
    assert_eq!(
        aead_encrypt(
            CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
            &key,
            &[0u8; 24],
            msg,
            &aad
        ),
        Err(CommsError::InvalidNonceLength)
    );
    Ok(())
}

#[test]
fn padding_roundtrips_all_boundary_lengths_and_rejects_malformed_padding() -> Result<(), CommsError>
{
    for block_size in [
        MIN_PADDING_BLOCK_SIZE,
        64,
        DEFAULT_PADDING_BLOCK_SIZE,
        MAX_PADDING_BLOCK_SIZE,
    ] {
        let boundary_lengths = [
            0usize,
            1,
            block_size - 5,
            block_size - 4,
            block_size - 3,
            block_size - 1,
            block_size,
            block_size + 1,
        ];
        for len in boundary_lengths {
            let input: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(37).wrapping_add(1))
                .collect();
            let padded: PlaintextBuf = pad_to_block(&input, block_size)?;
            assert_eq!(padded.len() % block_size, 0);
            assert!(padded.len() >= input.len() + 4);
            assert!(padded.len() - (input.len() + 4) < block_size);

            let unpadded = unpad_checked(padded.as_slice(), block_size)?;
            assert_eq!(unpadded.as_slice(), input.as_slice());

            // Corrupt trailing padding byte when padding exists -> must fail closed.
            if padded.len() > input.len() + 4 {
                let mut corrupted = padded.as_slice().to_vec();
                if let Some(last) = corrupted.last_mut() {
                    *last = 0x01;
                }
                assert_eq!(
                    unpad_checked(&corrupted, block_size),
                    Err(CommsError::InvalidPadding)
                );
            }
        }
    }

    // Over-padded buffer (extra unused full zero block) must be rejected.
    let mut over_padded = vec![0u8; MIN_PADDING_BLOCK_SIZE * 2];
    // Length prefix = 0, fits in 1 block (16 bytes), not 32 bytes.
    assert_eq!(
        unpad_checked(&over_padded, MIN_PADDING_BLOCK_SIZE),
        Err(CommsError::InvalidPadding)
    );

    // Claimed length exceeding buffer must be rejected.
    let huge_len = (MIN_PADDING_BLOCK_SIZE as u32 * 4).to_be_bytes();
    for (dst, src) in over_padded.iter_mut().zip(huge_len.iter()) {
        *dst = *src;
    }
    assert_eq!(
        unpad_checked(&over_padded, MIN_PADDING_BLOCK_SIZE),
        Err(CommsError::InvalidPadding)
    );

    // Invalid block sizes (0, non-power-of-two, below min, above max) fail closed.
    for bad_bs in [0usize, 1, 8, 24, 100, MAX_PADDING_BLOCK_SIZE * 2] {
        assert_eq!(
            pad_to_block(b"abc", bad_bs),
            Err(CommsError::InvalidBlockSize)
        );
    }

    // Seal & open padded end-to-end on both AEAD suites hides length differences within same block.
    let key = sample_key();
    let aad = sample_aad(
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        RetentionPolicy::NoExpiry,
    )?;
    let nonce = [0x77u8; XCHACHA_NONCE_LEN];
    let short_ct = seal_padded(
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        &key,
        &nonce,
        b"hi",
        &aad,
        DEFAULT_PADDING_BLOCK_SIZE,
    )?;
    let medium_ct = seal_padded(
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        &key,
        &nonce,
        b"this is a much longer confidential message within one 256-byte block",
        &aad,
        DEFAULT_PADDING_BLOCK_SIZE,
    )?;
    assert_eq!(short_ct.len(), medium_ct.len());
    assert_eq!(
        open_padded(
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
            &key,
            &nonce,
            &short_ct,
            &aad,
            DEFAULT_PADDING_BLOCK_SIZE
        )?
        .as_slice(),
        b"hi"
    );
    Ok(())
}

#[test]
fn debug_formatting_redacts_secrets_and_plaintexts() -> Result<(), CommsError> {
    let key = SecretKey::from_slice(&[0xABu8; KEY_LEN])?;
    let key_dbg = format!("{key:?}");
    assert!(key_dbg.contains("REDACTED"));
    assert!(!key_dbg.contains("171")); // decimal 0xAB
    assert!(!key_dbg.to_ascii_lowercase().contains("ab"));

    let pt = PlaintextBuf::from_slice(b"SUPER_SECRET_PLAINTEXT_SENTINEL");
    let pt_dbg = format!("{pt:?}");
    assert!(pt_dbg.contains("REDACTED"));
    assert!(!pt_dbg.contains("SUPER_SECRET"));
    assert!(!pt_dbg.contains("83")); // 'S' ASCII

    let zero_key = SecretKey::from_bytes([0u8; KEY_LEN]);
    assert!(zero_key.is_all_zero());
    assert!(!key.is_all_zero());
    Ok(())
}

#[test]
fn aad_context_canonically_binds_prev_chain_len() -> Result<(), CommsError> {
    let base = AadContext {
        protocol_version: PROTOCOL_VERSION,
        suite: CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        conversation_id: b"conv-pcl".to_vec(),
        sender_id: b"alice".to_vec(),
        epoch: 2,
        counter: 0,
        prev_chain_len: None,
        dh_public: Some([0x11u8; 32]),
        retention: RetentionPolicy::NoExpiry,
        sent_at: 1_000,
        padding_block_size: None,
    };
    let mut with_zero = base.clone();
    with_zero.prev_chain_len = Some(0);
    let mut with_five = base.clone();
    with_five.prev_chain_len = Some(5);

    let b_none = base.to_canonical_bytes()?;
    let b_zero = with_zero.to_canonical_bytes()?;
    let b_five = with_five.to_canonical_bytes()?;

    assert_ne!(b_none, b_zero);
    assert_ne!(b_zero, b_five);
    assert_ne!(b_none, b_five);
    Ok(())
}

#[test]
fn secret_key_try_new_with_and_new_with_construct_in_place() -> Result<(), CommsError> {
    let k1 = SecretKey::try_new_with::<_, CommsError>(|dst| {
        for (i, slot) in dst.iter_mut().enumerate() {
            *slot = (i as u8).wrapping_add(1);
        }
        Ok(())
    })?;
    let k2 = SecretKey::new_with(|dst| {
        for (i, slot) in dst.iter_mut().enumerate() {
            *slot = (i as u8).wrapping_add(1);
        }
    });
    assert_eq!(k1, k2);
    assert!(!k1.is_all_zero());

    let err = SecretKey::try_new_with::<_, CommsError>(|dst| {
        dst.fill(0xFE);
        Err(CommsError::KeyDerivationFailed)
    });
    assert_eq!(err, Err(CommsError::KeyDerivationFailed));
    Ok(())
}

#[test]
fn aad_context_canonically_binds_sent_at() -> Result<(), CommsError> {
    let base = AadContext {
        protocol_version: PROTOCOL_VERSION,
        suite: CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        conversation_id: b"conv-sent-at".to_vec(),
        sender_id: b"alice".to_vec(),
        epoch: 1,
        counter: 0,
        prev_chain_len: Some(0),
        dh_public: Some([0x22u8; 32]),
        retention: RetentionPolicy::AfterSend { ttl_secs: 60 },
        sent_at: 1_000,
        padding_block_size: None,
    };
    let mut tampered_max = base.clone();
    tampered_max.sent_at = u64::MAX;
    let mut tampered_zero = base.clone();
    tampered_zero.sent_at = 0;

    let b_orig = base.to_canonical_bytes()?;
    let b_max = tampered_max.to_canonical_bytes()?;
    let b_zero = tampered_zero.to_canonical_bytes()?;

    assert_ne!(b_orig, b_max);
    assert_ne!(b_orig, b_zero);
    assert_ne!(b_max, b_zero);
    Ok(())
}
