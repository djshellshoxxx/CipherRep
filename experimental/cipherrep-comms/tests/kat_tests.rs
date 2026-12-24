//! Deterministic Known-Answer Tests (KATs), combined ratchet+vault stress tests,
//! and optional `os-rng` integration tests.
//!
//! All KAT expected ciphertexts were independently computed using Python `cryptography` (OpenSSL)
//! against the normative `cipherrep.exp.comms.v0.*` domain separation labels and canonical AAD.

mod common;

use cipherrep_comms::CommsError;
use cipherrep_comms::aead::{SecretKey, aead_decrypt, aead_encrypt};
use cipherrep_comms::ratchet::{FsSession, RatchetKeyPair, StaticPskSession};
use cipherrep_comms::retention::{
    EvidenceId, MessageId, ReputationEvidenceRecord, RetentionPolicy, VaultCompartment,
};
use cipherrep_comms::suite::{CommSuite, SuitePolicy};
use common::DeterministicTestRng;

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[test]
fn kat_aead_aes256_gcm_matches_independent_openssl_vector() -> Result<(), CommsError> {
    let mut key_bytes = [0u8; 32];
    for (i, slot) in key_bytes.iter_mut().enumerate() {
        *slot = 0x10u8.wrapping_add(i as u8);
    }
    let mut nonce = [0u8; 12];
    for (i, slot) in nonce.iter_mut().enumerate() {
        *slot = 0xA0u8.wrapping_add(i as u8);
    }
    let key = SecretKey::from_bytes(key_bytes);
    let pt = b"cipherrep-aes256gcm-kat-plaintext-v0";
    let aad = b"cipherrep-aes256gcm-kat-aad-v0";

    let ct = aead_encrypt(
        CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
        &key,
        &nonce,
        pt,
        aad,
    )?;
    assert_eq!(
        to_hex(&ct),
        "caa64f9e1b5d6e76ac206ab2f937b68d0b448e510bb171ad0630f91e631862d759da481884bd3545bc85defe36dba1071572d452"
    );
    let decrypted = aead_decrypt(
        CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
        &key,
        &nonce,
        &ct,
        aad,
    )?;
    assert_eq!(decrypted.as_slice(), pt);
    Ok(())
}

#[test]
fn kat_aead_xchacha20_poly1305_matches_independent_openssl_vector() -> Result<(), CommsError> {
    let mut key_bytes = [0u8; 32];
    for (i, slot) in key_bytes.iter_mut().enumerate() {
        *slot = 0x80u8.wrapping_add(i as u8);
    }
    let mut nonce = [0u8; 24];
    for (i, slot) in nonce.iter_mut().enumerate() {
        *slot = 0x40u8.wrapping_add(i as u8);
    }
    let key = SecretKey::from_bytes(key_bytes);
    let pt = b"cipherrep-xchacha20poly1305-kat-plaintext-v0";
    let aad = b"cipherrep-xchacha20poly1305-kat-aad-v0";

    let ct = aead_encrypt(
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        &key,
        &nonce,
        pt,
        aad,
    )?;
    assert_eq!(
        to_hex(&ct),
        "9265039c3e82863f8b3f0fb09ecffe3d5375421e6a28e5ddf98ac021293479e5705071144519fa0545fe97797692f40cb1f5ce17aa7fe10b97c78ce5"
    );
    let decrypted = aead_decrypt(
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        &key,
        &nonce,
        &ct,
        aad,
    )?;
    assert_eq!(decrypted.as_slice(), pt);
    Ok(())
}

#[test]
fn kat_fs_session_aes256_gcm_matches_independent_openssl_vector() -> Result<(), CommsError> {
    let mut alice_rng = DeterministicTestRng::from_seed([0x01; 32]);
    let mut bob_rng = DeterministicTestRng::from_seed([0x02; 32]);
    let shared = SecretKey::from_bytes([0x31; 32]);

    let bob_kp = RatchetKeyPair::generate(&mut bob_rng);
    let bob_pub = bob_kp.public_bytes();
    assert_eq!(
        to_hex(&bob_pub),
        "ac738f18f46747da229091d59c4afb87957fbbff7a8e81584976bf10555d9505"
    );

    let mut alice = FsSession::init_initiator(
        CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
        b"kat-conv-aes-v0".to_vec(),
        b"kat-alice".to_vec(),
        &shared,
        bob_pub,
        &mut alice_rng,
    )?;
    assert_eq!(
        to_hex(&alice.local_dh_public()),
        "2836d50932c20df2a231292c9681eddaace704f3e44ead2ad50ab4069e2d6718"
    );

    let mut bob = FsSession::init_responder(
        CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
        b"kat-conv-aes-v0".to_vec(),
        b"kat-bob".to_vec(),
        &shared,
        bob_kp,
    )?;

    let msg0 = alice.encrypt(
        b"cipherrep-fs-kat-message-0",
        RetentionPolicy::AfterSend { ttl_secs: 300 },
        1_700_000_000,
        None,
        &mut alice_rng,
    )?;
    assert_eq!(
        to_hex(&msg0.ciphertext),
        "0075b2f965c7708c231b745d7cff3fb9b3d142d7b2b074607840379b95ec5f97f5af90d7150fb56be67a"
    );
    assert_eq!(
        bob.decrypt(&msg0)?.as_slice(),
        b"cipherrep-fs-kat-message-0"
    );
    Ok(())
}

#[test]
fn kat_fs_session_xchacha20_poly1305_matches_independent_openssl_vectors() -> Result<(), CommsError>
{
    let mut alice_rng = DeterministicTestRng::from_seed([0x01; 32]);
    let mut bob_rng = DeterministicTestRng::from_seed([0x02; 32]);
    let shared = SecretKey::from_bytes([0x31; 32]);

    let bob_kp = RatchetKeyPair::generate(&mut bob_rng);
    let bob_pub = bob_kp.public_bytes();

    let mut alice = FsSession::init_initiator(
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        b"kat-conv-xchacha-v0".to_vec(),
        b"kat-alice".to_vec(),
        &shared,
        bob_pub,
        &mut alice_rng,
    )?;
    let mut bob = FsSession::init_responder(
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        b"kat-conv-xchacha-v0".to_vec(),
        b"kat-bob".to_vec(),
        &shared,
        bob_kp,
    )?;

    let msg0 = alice.encrypt(
        b"cipherrep-fs-xchacha-msg-0",
        RetentionPolicy::NoExpiry,
        1_700_000_000,
        None,
        &mut alice_rng,
    )?;
    assert_eq!(
        to_hex(&msg0.ciphertext),
        "c231cf3f7a4cb5ea8496808989871011efdcba33f6801dc425923e2b6a9f01d7f89f32b2c239d2d2834d"
    );

    let msg1 = alice.encrypt(
        b"cipherrep-fs-xchacha-msg-1",
        RetentionPolicy::AfterRead { ttl_secs: 45 },
        1_700_000_005,
        None,
        &mut alice_rng,
    )?;
    assert_eq!(
        to_hex(&msg1.ciphertext),
        "4b0089977acb54674d8199bdae0fa519af8658e3cdec369e029c45994f5c45465c99f3ad411480ddfc7c"
    );

    assert_eq!(
        bob.decrypt(&msg0)?.as_slice(),
        b"cipherrep-fs-xchacha-msg-0"
    );
    assert_eq!(
        bob.decrypt(&msg1)?.as_slice(),
        b"cipherrep-fs-xchacha-msg-1"
    );
    Ok(())
}

#[test]
fn kat_static_psk_session_matches_independent_openssl_vector() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0x03; 32]);
    let policy = SuitePolicy::with_non_forward_secret_opt_in(vec![
        CommSuite::StaticPskXChaCha20Poly1305V0Exp,
    ])?;
    let mut alice = StaticPskSession::new(
        &policy,
        b"kat-conv-psk-v1".to_vec(),
        b"kat-alice".to_vec(),
        SecretKey::from_bytes([0x41; 32]),
        &mut rng,
    )?;
    let msg = alice.encrypt(
        b"cipherrep-static-psk-msg-0",
        RetentionPolicy::NoExpiry,
        1_700_000_000,
        None,
    )?;
    assert_eq!(
        to_hex(&msg.session_salt),
        "dbd2ce305038b06fb72df708460c649e904d6703a580df469823443daca6a77d"
    );
    assert_eq!(
        to_hex(&msg.ciphertext),
        "2efb75918776c90865a6d763c5976c81040bea4466a09d35a13f2f6ce7b16984207ea63bbd012d347251"
    );
    Ok(())
}

#[test]
fn stress_combined_ratchet_and_vault_purges_preserve_evidence() -> Result<(), CommsError> {
    let mut alice_rng = DeterministicTestRng::from_seed([0xA1; 32]);
    let mut bob_rng = DeterministicTestRng::from_seed([0xB2; 32]);
    let shared = SecretKey::generate(&mut alice_rng);
    let bob_kp = RatchetKeyPair::generate(&mut bob_rng);
    let bob_pub = bob_kp.public_bytes();

    let mut alice = FsSession::init_initiator(
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        b"conv-stress-vault".to_vec(),
        b"alice".to_vec(),
        &shared,
        bob_pub,
        &mut alice_rng,
    )?;
    let mut bob = FsSession::init_responder(
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        b"conv-stress-vault".to_vec(),
        b"bob".to_vec(),
        &shared,
        bob_kp,
    )?;
    let mut vault = VaultCompartment::new(SecretKey::generate(&mut bob_rng), &mut bob_rng)?;

    // Seed 50 immutable reputation evidence records.
    for ev_idx in 0u32..50 {
        let mut id = [0u8; 16];
        if let Some(slot) = id.get_mut(0..4) {
            slot.copy_from_slice(&ev_idx.to_be_bytes());
        }
        vault.record_evidence(ReputationEvidenceRecord {
            evidence_id: EvidenceId(id),
            recorded_at: 100 + u64::from(ev_idx),
            domain_id: "marketplace.v0".to_string(),
            payload_digest: [ev_idx as u8; 32],
            opaque_payload: ev_idx.to_be_bytes().to_vec(),
        })?;
    }

    let mut total_purged = 0usize;
    let total_msgs: u32 = 2_040;
    for i in 0u32..total_msgs {
        let now = 1_000 + u64::from(i);
        let policy = if i % 2 == 0 {
            RetentionPolicy::AfterSend { ttl_secs: 20 }
        } else {
            RetentionPolicy::AfterRead { ttl_secs: 10 }
        };
        let wire = alice.encrypt(
            format!("chat-{i}").as_bytes(),
            policy,
            now,
            Some(64),
            &mut alice_rng,
        )?;
        let pt = bob.decrypt(&wire)?;

        let mut msg_id = [0u8; 16];
        if let Some(slot) = msg_id.get_mut(0..4) {
            slot.copy_from_slice(&i.to_be_bytes());
        }
        let id = MessageId(msg_id);
        vault.store_message(
            id,
            pt.as_slice(),
            wire.header.retention,
            wire.header.sent_at,
            Some(64),
        )?;
        if matches!(policy, RetentionPolicy::AfterRead { .. }) {
            vault.mark_read(&id, now)?;
        }

        if i % 50 == 49 {
            let report = vault.purge_expired(now);
            total_purged += report.purged_messages;
            assert_eq!(report.untouched_evidence_records, 50);
        }
    }

    // Final purge well after all TTLs -> zero conversational messages left, all 50 evidence intact!
    let final_report = vault.purge_expired(100_000);
    total_purged += final_report.purged_messages;
    assert_eq!(total_purged, total_msgs as usize);
    assert_eq!(final_report.remaining_messages, 0);
    assert_eq!(vault.message_count(), 0);
    assert_eq!(vault.evidence_ledger().len(), 50);
    Ok(())
}

#[cfg(feature = "os-rng")]
#[test]
fn os_rng_feature_end_to_end_fs_session_exchange() -> Result<(), CommsError> {
    let mut os_rng = rand_core::OsRng;
    let shared = SecretKey::generate_os();
    let bob_kp = RatchetKeyPair::generate_os();
    let bob_pub = bob_kp.public_bytes();

    let mut alice = FsSession::init_initiator(
        CommSuite::default_forward_secret(),
        b"conv-os-rng".to_vec(),
        b"alice".to_vec(),
        &shared,
        bob_pub,
        &mut os_rng,
    )?;
    let mut bob = FsSession::init_responder(
        CommSuite::default_forward_secret(),
        b"conv-os-rng".to_vec(),
        b"bob".to_vec(),
        &shared,
        bob_kp,
    )?;

    let m1 = alice.encrypt(
        b"os-rng forward secret msg",
        RetentionPolicy::AfterSend { ttl_secs: 60 },
        1_700_000_000,
        Some(256),
        &mut os_rng,
    )?;
    assert_eq!(bob.decrypt(&m1)?.as_slice(), b"os-rng forward secret msg");

    let m2 = bob.encrypt(
        b"os-rng reply with fresh dh",
        RetentionPolicy::AfterRead { ttl_secs: 30 },
        1_700_000_010,
        Some(256),
        &mut os_rng,
    )?;
    assert_eq!(
        alice.decrypt(&m2)?.as_slice(),
        b"os-rng reply with fresh dh"
    );
    Ok(())
}
