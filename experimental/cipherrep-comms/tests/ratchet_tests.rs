//! Comprehensive TDD tests for forward-secret ratchet sessions and static PSK mode (`ratchet.rs`).

mod common;

use cipherrep_comms::CommsError;
use cipherrep_comms::aead::{DEFAULT_PADDING_BLOCK_SIZE, SecretKey};
use cipherrep_comms::ratchet::{
    FsSession, MAX_SKIPPED_KEYS, MAX_STATIC_PSK_PEER_SESSIONS, RatchetKeyPair,
    StaticPskReceiveState, StaticPskSession,
};
use cipherrep_comms::retention::RetentionPolicy;
use cipherrep_comms::suite::{CommSuite, SuitePolicy};
use common::DeterministicTestRng;

fn establish_pair(
    suite: CommSuite,
    seed: u8,
) -> Result<
    (
        FsSession,
        FsSession,
        DeterministicTestRng,
        DeterministicTestRng,
    ),
    CommsError,
> {
    let mut alice_rng = DeterministicTestRng::from_seed([seed; 32]);
    let mut bob_rng = DeterministicTestRng::from_seed([seed.wrapping_add(1); 32]);

    // Simulate initial authenticated X25519 handshake shared secret.
    let alice_init_kp = RatchetKeyPair::generate(&mut alice_rng);
    let bob_init_kp = RatchetKeyPair::generate(&mut bob_rng);
    let alice_shared = alice_init_kp.diffie_hellman_checked(&bob_init_kp.public_bytes())?;
    let bob_shared = bob_init_kp.diffie_hellman_checked(&alice_init_kp.public_bytes())?;
    assert_eq!(alice_shared, bob_shared);

    let bob_ratchet_kp = RatchetKeyPair::generate(&mut bob_rng);
    let bob_ratchet_pub = bob_ratchet_kp.public_bytes();

    let conv = b"conv-ratchet-01".to_vec();
    let alice = FsSession::init_initiator(
        suite,
        conv.clone(),
        b"alice".to_vec(),
        &alice_shared,
        bob_ratchet_pub,
        &mut alice_rng,
    )?;
    let bob = FsSession::init_responder(suite, conv, b"bob".to_vec(), &bob_shared, bob_ratchet_kp)?;
    Ok((alice, bob, alice_rng, bob_rng))
}

#[test]
fn bidirectional_ratchet_roundtrip_both_fs_suites() -> Result<(), CommsError> {
    for (idx, suite) in [
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
    ]
    .into_iter()
    .enumerate()
    {
        let (mut alice, mut bob, mut a_rng, mut b_rng) =
            establish_pair(suite, 10 + (idx as u8) * 4)?;

        let m1 = alice.encrypt(
            b"hello bob from alice",
            RetentionPolicy::AfterSend { ttl_secs: 60 },
            1_000,
            Some(DEFAULT_PADDING_BLOCK_SIZE),
            &mut a_rng,
        )?;
        let pt1 = bob.decrypt(&m1)?;
        assert_eq!(pt1.as_slice(), b"hello bob from alice");

        // Bob replies (triggers Bob's DH ratchet step).
        let m2 = bob.encrypt(
            b"hello alice from bob",
            RetentionPolicy::AfterRead { ttl_secs: 30 },
            1_001,
            Some(64),
            &mut b_rng,
        )?;
        assert_eq!(m2.header.epoch, 1);
        let pt2 = alice.decrypt(&m2)?;
        assert_eq!(pt2.as_slice(), b"hello alice from bob");

        // Alice replies (triggers Alice's DH ratchet step -> epoch 2).
        let m3 = alice.encrypt(
            b"second epoch message",
            RetentionPolicy::NoExpiry,
            1_002,
            None,
            &mut a_rng,
        )?;
        assert_eq!(m3.header.epoch, 2);
        let pt3 = bob.decrypt(&m3)?;
        assert_eq!(pt3.as_slice(), b"second epoch message");
    }
    Ok(())
}

#[test]
fn out_of_order_delivery_within_bound_and_replay_rejection() -> Result<(), CommsError> {
    let (mut alice, mut bob, mut a_rng, _b_rng) =
        establish_pair(CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp, 20)?;

    let m0 = alice.encrypt(b"msg-0", RetentionPolicy::NoExpiry, 1_000, None, &mut a_rng)?;
    let m1 = alice.encrypt(b"msg-1", RetentionPolicy::NoExpiry, 1_001, None, &mut a_rng)?;
    let m2 = alice.encrypt(b"msg-2", RetentionPolicy::NoExpiry, 1_002, None, &mut a_rng)?;
    let m3 = alice.encrypt(b"msg-3", RetentionPolicy::NoExpiry, 1_003, None, &mut a_rng)?;

    // Deliver m3 first (skips 0, 1, 2).
    assert_eq!(bob.decrypt(&m3)?.as_slice(), b"msg-3");
    assert_eq!(bob.skipped_key_count(), 3);

    // Deliver m1 out of order (consumes skipped key 1).
    assert_eq!(bob.decrypt(&m1)?.as_slice(), b"msg-1");
    assert_eq!(bob.skipped_key_count(), 2);

    // Replaying m1 MUST fail closed!
    assert_eq!(bob.decrypt(&m1), Err(CommsError::ReplayDetected));
    // Replaying m3 MUST fail closed!
    assert_eq!(bob.decrypt(&m3), Err(CommsError::ReplayDetected));

    // Remaining skipped messages m0 and m2 still succeed once each.
    assert_eq!(bob.decrypt(&m2)?.as_slice(), b"msg-2");
    assert_eq!(bob.decrypt(&m0)?.as_slice(), b"msg-0");
    assert_eq!(bob.skipped_key_count(), 0);

    // Replaying m0 and m2 fails closed.
    assert_eq!(bob.decrypt(&m0), Err(CommsError::ReplayDetected));
    assert_eq!(bob.decrypt(&m2), Err(CommsError::ReplayDetected));
    Ok(())
}

#[test]
fn cross_epoch_out_of_order_and_old_epoch_replay_rejection() -> Result<(), CommsError> {
    let (mut alice, mut bob, mut a_rng, _b_rng) =
        establish_pair(CommSuite::Aes256GcmX25519HkdfSha256V0Exp, 30)?;

    let e1_m0 = alice.encrypt(b"e1-0", RetentionPolicy::NoExpiry, 1_000, None, &mut a_rng)?;
    let e1_m1 = alice.encrypt(b"e1-1", RetentionPolicy::NoExpiry, 1_001, None, &mut a_rng)?;

    // Bob receives e1_m0 only; e1_m1 is delayed in transit.
    assert_eq!(bob.decrypt(&e1_m0)?.as_slice(), b"e1-0");

    // Alice performs explicit DH ratchet to epoch 2 and sends e2_m0.
    let new_pub = alice.ratchet_dh_step(&mut a_rng)?;
    assert_eq!(alice.send_epoch(), 2);
    let e2_m0 = alice.encrypt(b"e2-0", RetentionPolicy::NoExpiry, 1_002, None, &mut a_rng)?;
    assert_eq!(e2_m0.header.dh_public, new_pub);

    // Bob receives epoch 2 first (buffers skipped key for e1_m1).
    assert_eq!(bob.decrypt(&e2_m0)?.as_slice(), b"e2-0");
    assert_eq!(bob.recv_epoch(), 2);

    // Delayed e1_m1 arrives and succeeds once!
    assert_eq!(bob.decrypt(&e1_m1)?.as_slice(), b"e1-1");
    // Replaying e1_m1 or e1_m0 after epoch 2 MUST be rejected!
    assert_eq!(bob.decrypt(&e1_m1), Err(CommsError::ReplayDetected));
    assert_eq!(bob.decrypt(&e1_m0), Err(CommsError::ReplayDetected));
    Ok(())
}

#[test]
fn skipped_key_dos_and_forged_packet_do_not_corrupt_session() -> Result<(), CommsError> {
    let (mut alice, mut bob, mut a_rng, _b_rng) =
        establish_pair(CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp, 40)?;

    let m0 = alice.encrypt(
        b"valid-0",
        RetentionPolicy::NoExpiry,
        1_000,
        None,
        &mut a_rng,
    )?;
    assert_eq!(bob.decrypt(&m0)?.as_slice(), b"valid-0");

    // Forge a message jumping way past MAX_SKIPPED_KEYS -> fail closed immediately.
    let mut dos_msg = m0.clone();
    dos_msg.header.counter = (MAX_SKIPPED_KEYS as u64) + 50;
    assert_eq!(
        bob.decrypt(&dos_msg),
        Err(CommsError::TooManySkippedMessages)
    );

    // Forge a packet claiming a brand new DH key and higher epoch with bogus ciphertext ->
    // MUST fail authentication and MUST NOT desynchronize Bob's session!
    let mut forged_dh = m0.clone();
    forged_dh.header.epoch = 99;
    forged_dh.header.counter = 0;
    forged_dh.header.prev_chain_len = 1;
    let fake_kp = RatchetKeyPair::generate(&mut a_rng);
    forged_dh.header.dh_public = fake_kp.public_bytes();
    assert_eq!(
        bob.decrypt(&forged_dh),
        Err(CommsError::AuthenticationFailed)
    );

    // Tamper retention policy in valid message header -> fails AAD authentication!
    let mut m1 = alice.encrypt(
        b"valid-1",
        RetentionPolicy::AfterSend { ttl_secs: 60 },
        1_001,
        None,
        &mut a_rng,
    )?;
    let mut tampered_ttl = m1.clone();
    tampered_ttl.header.retention = RetentionPolicy::AfterSend { ttl_secs: 999_999 };
    assert_eq!(
        bob.decrypt(&tampered_ttl),
        Err(CommsError::AuthenticationFailed)
    );

    // Authentic m1 STILL decrypts cleanly because forged packets did not mutate Bob!
    assert_eq!(bob.decrypt(&m1)?.as_slice(), b"valid-1");
    // Ensure m1 cannot be replayed now.
    m1.header.counter = 1;
    assert_eq!(bob.decrypt(&m1), Err(CommsError::ReplayDetected));
    Ok(())
}

#[test]
fn low_order_and_all_zero_x25519_keys_are_rejected_fail_closed() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0x55; 32]);
    let kp = RatchetKeyPair::generate(&mut rng);
    let shared = SecretKey::generate(&mut rng);

    // All-zero public key.
    let zero_pk = [0u8; 32];
    assert_eq!(
        kp.diffie_hellman_checked(&zero_pk),
        Err(CommsError::WeakOrLowOrderKey)
    );
    assert_eq!(
        FsSession::init_initiator(
            CommSuite::default_forward_secret(),
            b"conv".to_vec(),
            b"alice".to_vec(),
            &shared,
            zero_pk,
            &mut rng,
        )
        .err(),
        Some(CommsError::WeakOrLowOrderKey)
    );

    // Non-zero RFC 7748 low-order point (order 8).
    let low_order_pk: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];
    assert_eq!(
        kp.diffie_hellman_checked(&low_order_pk),
        Err(CommsError::WeakOrLowOrderKey)
    );

    // All-zero initial shared secret rejected too.
    let zero_shared = SecretKey::from_bytes([0u8; 32]);
    assert_eq!(
        FsSession::init_responder(
            CommSuite::default_forward_secret(),
            b"conv".to_vec(),
            b"bob".to_vec(),
            &zero_shared,
            kp,
        )
        .err(),
        Some(CommsError::WeakOrLowOrderKey)
    );
    Ok(())
}

#[test]
fn non_fs_suite_rejected_by_fs_session_and_gated_in_static_psk() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0x66; 32]);
    let shared = SecretKey::generate(&mut rng);
    let bob_kp = RatchetKeyPair::generate(&mut rng);

    assert_eq!(
        FsSession::init_initiator(
            CommSuite::StaticPskXChaCha20Poly1305V0Exp,
            b"conv".to_vec(),
            b"alice".to_vec(),
            &shared,
            bob_kp.public_bytes(),
            &mut rng,
        )
        .err(),
        Some(CommsError::NonForwardSecretNotPermitted)
    );

    // StaticPskSession refuses default FS-only policy.
    let default_policy = SuitePolicy::default_forward_secret();
    assert_eq!(
        StaticPskSession::new(
            &default_policy,
            b"conv".to_vec(),
            b"alice".to_vec(),
            SecretKey::from_bytes([0x77; 32]),
            &mut rng,
        )
        .err(),
        Some(CommsError::NonForwardSecretNotPermitted)
    );

    // Explicit opt-in works and enforces replay protection.
    let opt_in = SuitePolicy::with_non_forward_secret_opt_in(vec![
        CommSuite::StaticPskXChaCha20Poly1305V0Exp,
    ])?;
    let mut sender = StaticPskSession::new(
        &opt_in,
        b"conv-psk".to_vec(),
        b"alice".to_vec(),
        SecretKey::from_bytes([0x88; 32]),
        &mut rng,
    )?;
    let mut receiver = StaticPskSession::new(
        &opt_in,
        b"conv-psk".to_vec(),
        b"bob".to_vec(),
        SecretKey::from_bytes([0x88; 32]),
        &mut rng,
    )?;

    let msg = sender.encrypt(
        b"static-psk-payload",
        RetentionPolicy::NoExpiry,
        1_000,
        Some(64),
    )?;
    assert_eq!(receiver.decrypt(&msg)?.as_slice(), b"static-psk-payload");
    assert_eq!(receiver.decrypt(&msg), Err(CommsError::ReplayDetected));
    Ok(())
}

#[test]
fn debug_formatting_redacts_session_and_keypair_secrets() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0x99; 32]);
    let sentinel_shared = SecretKey::from_bytes([0xDEu8; 32]); // decimal 222
    let bob_kp = RatchetKeyPair::generate(&mut rng);
    let bob_pub = bob_kp.public_bytes();
    let alice = FsSession::init_initiator(
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        b"conv-debug-check".to_vec(),
        b"alice".to_vec(),
        &sentinel_shared,
        bob_pub,
        &mut rng,
    )?;

    // The initial shared fixture is not retained by FsSession, and the key
    // pair has its own fixture. Check only the approved public Debug shape.
    // Do not print the actual formatted value if this assertion fails.
    let dbg = format!("{alice:?}");
    assert!(
        dbg == concat!(
            "FsSession { suite: XChaCha20Poly1305X25519HkdfSha256V0Exp, ",
            "send_epoch: 1, recv_epoch: 0, send_counter: 0, recv_counter: 0, ",
            "skipped_keys: 0, secrets: \"[REDACTED]\" }"
        ),
        "FsSession Debug output differs from the public field allowlist"
    );

    let kp_dbg = format!("{bob_kp:?}");
    assert!(
        kp_dbg == "RatchetKeyPair([REDACTED])",
        "RatchetKeyPair Debug output differs from the redacted form"
    );

    let opt_in = SuitePolicy::with_non_forward_secret_opt_in(vec![
        CommSuite::StaticPskXChaCha20Poly1305V0Exp,
    ])?;
    let psk_sess = StaticPskSession::new(
        &opt_in,
        b"conv-psk-dbg".to_vec(),
        b"alice".to_vec(),
        SecretKey::from_bytes([0xEFu8; 32]), // decimal 239
        &mut rng,
    )?;
    let psk_dbg = format!("{psk_sess:?}");
    assert!(psk_dbg.contains("REDACTED"));
    assert!(!psk_dbg.contains("239"));
    assert!(!psk_dbg.to_ascii_lowercase().contains("efefef"));
    Ok(())
}

#[test]
fn stress_test_over_2000_ratcheted_messages_with_reordering_and_dh_steps() -> Result<(), CommsError>
{
    let (mut alice, mut bob, mut a_rng, mut b_rng) =
        establish_pair(CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp, 80)?;

    let mut delivered = 0usize;
    let total_batches = 220usize; // 220 * 10 = 2,200 messages!
    for batch in 0..total_batches {
        // Alternate sender every batch so DH ratchets fire continuously.
        let mut queue = Vec::with_capacity(10);
        if batch % 2 == 0 {
            if batch % 6 == 0 && batch > 0 {
                let _ = alice.ratchet_dh_step(&mut a_rng)?;
            }
            for i in 0..10usize {
                let payload = format!("a-b{batch}-m{i}");
                let msg = alice.encrypt(
                    payload.as_bytes(),
                    RetentionPolicy::AfterSend { ttl_secs: 300 },
                    1_000 + (batch * 10 + i) as u64,
                    if i % 3 == 0 { Some(64) } else { None },
                    &mut a_rng,
                )?;
                queue.push((payload, msg));
            }
            // Deliver in reversed/interleaved order to exercise skipped-key handling heavily.
            for (expected, msg) in queue.into_iter().rev() {
                let pt = bob.decrypt(&msg)?;
                assert_eq!(pt.as_slice(), expected.as_bytes());
                delivered += 1;
            }
        } else {
            for i in 0..10usize {
                let payload = format!("b-b{batch}-m{i}");
                let msg = bob.encrypt(
                    payload.as_bytes(),
                    RetentionPolicy::AfterRead { ttl_secs: 120 },
                    1_000 + (batch * 10 + i) as u64,
                    if i % 2 == 0 { Some(128) } else { None },
                    &mut b_rng,
                )?;
                queue.push((payload, msg));
            }
            for (expected, msg) in queue.into_iter().rev() {
                let pt = alice.decrypt(&msg)?;
                assert_eq!(pt.as_slice(), expected.as_bytes());
                delivered += 1;
            }
        }
    }

    assert_eq!(delivered, 2_200);
    assert_eq!(alice.skipped_key_count(), 0);
    assert_eq!(bob.skipped_key_count(), 0);
    Ok(())
}

#[test]
fn tampering_prev_chain_len_on_dh_ratchet_fails_aead_and_preserves_state() -> Result<(), CommsError>
{
    for (idx, suite) in [
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
    ]
    .into_iter()
    .enumerate()
    {
        let (mut alice, mut bob, mut a_rng, _b_rng) = establish_pair(suite, 110 + (idx as u8) * 4)?;

        let e1_m0 = alice.encrypt(
            b"epoch1-msg0",
            RetentionPolicy::NoExpiry,
            1_000,
            None,
            &mut a_rng,
        )?;
        let e1_m1 = alice.encrypt(
            b"epoch1-msg1",
            RetentionPolicy::NoExpiry,
            1_001,
            None,
            &mut a_rng,
        )?;
        let e1_m2 = alice.encrypt(
            b"epoch1-msg2",
            RetentionPolicy::NoExpiry,
            1_002,
            None,
            &mut a_rng,
        )?;

        // Bob receives e1_m0; e1_m1 and e1_m2 are delayed in transit.
        assert_eq!(bob.decrypt(&e1_m0)?.as_slice(), b"epoch1-msg0");
        assert_eq!(bob.recv_epoch(), 1);
        assert_eq!(bob.recv_counter(), 1);
        assert_eq!(bob.skipped_key_count(), 0);

        // Alice DH-ratchets to epoch 2 (prev_chain_len == 3) and sends e2_m0.
        let _ = alice.ratchet_dh_step(&mut a_rng)?;
        let e2_m0 = alice.encrypt(
            b"epoch2-msg0",
            RetentionPolicy::NoExpiry,
            1_003,
            None,
            &mut a_rng,
        )?;
        assert_eq!(e2_m0.header.epoch, 2);
        assert_eq!(e2_m0.header.prev_chain_len, 3);

        // Attack 1 (silent message loss): MITM lowers prev_chain_len to bob.recv_counter (1).
        let mut tampered_down = e2_m0.clone();
        tampered_down.header.prev_chain_len = 1;
        assert_eq!(
            bob.decrypt(&tampered_down),
            Err(CommsError::AuthenticationFailed)
        );
        assert_eq!(bob.recv_epoch(), 1);
        assert_eq!(bob.recv_counter(), 1);
        assert_eq!(bob.skipped_key_count(), 0);

        // Attack 2 (skipped-key eviction DoS): MITM inflates prev_chain_len by MAX_SKIPPED_KEYS.
        let mut tampered_up = e2_m0.clone();
        tampered_up.header.prev_chain_len = 1 + (MAX_SKIPPED_KEYS as u64);
        assert_eq!(
            bob.decrypt(&tampered_up),
            Err(CommsError::AuthenticationFailed)
        );
        assert_eq!(bob.recv_epoch(), 1);
        assert_eq!(bob.recv_counter(), 1);
        assert_eq!(bob.skipped_key_count(), 0);

        // Authentic e2_m0 still decrypts cleanly and buffers skipped keys for e1_m1 & e1_m2.
        assert_eq!(bob.decrypt(&e2_m0)?.as_slice(), b"epoch2-msg0");
        assert_eq!(bob.recv_epoch(), 2);
        assert_eq!(bob.skipped_key_count(), 2);
        assert_eq!(bob.decrypt(&e1_m1)?.as_slice(), b"epoch1-msg1");
        assert_eq!(bob.decrypt(&e1_m2)?.as_slice(), b"epoch1-msg2");
        assert_eq!(bob.skipped_key_count(), 0);
    }
    Ok(())
}

#[test]
fn static_psk_session_rejects_self_reflection_and_preserves_recv_counter() -> Result<(), CommsError>
{
    let mut rng = DeterministicTestRng::from_seed([0x9A; 32]);
    let opt_in = SuitePolicy::with_non_forward_secret_opt_in(vec![
        CommSuite::StaticPskXChaCha20Poly1305V0Exp,
    ])?;
    let mut alice = StaticPskSession::new(
        &opt_in,
        b"conv-psk-reflect".to_vec(),
        b"alice".to_vec(),
        SecretKey::from_bytes([0x9Au8; 32]),
        &mut rng,
    )?;
    let mut bob = StaticPskSession::new(
        &opt_in,
        b"conv-psk-reflect".to_vec(),
        b"bob".to_vec(),
        SecretKey::from_bytes([0x9Au8; 32]),
        &mut rng,
    )?;

    let alice_m0 = alice.encrypt(b"alice-outgoing-0", RetentionPolicy::NoExpiry, 1_000, None)?;
    // Active MITM reflects Alice's own message back to Alice -> MUST fail closed!
    assert_eq!(alice.decrypt(&alice_m0), Err(CommsError::InvalidHeader));

    // Bob can still decrypt Alice's message, and Bob's counter-0 message still decrypts on Alice
    // (confirming the reflected packet did NOT advance Alice's recv counter).
    assert_eq!(bob.decrypt(&alice_m0)?.as_slice(), b"alice-outgoing-0");
    let bob_m0 = bob.encrypt(b"bob-outgoing-0", RetentionPolicy::NoExpiry, 1_001, None)?;
    assert_eq!(alice.decrypt(&bob_m0)?.as_slice(), b"bob-outgoing-0");
    Ok(())
}

#[test]
fn tampering_sent_at_fails_aead_and_preserves_session_state() -> Result<(), CommsError> {
    for (idx, suite) in [
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
    ]
    .into_iter()
    .enumerate()
    {
        let (mut alice, mut bob, mut a_rng, _b_rng) = establish_pair(suite, 130 + (idx as u8) * 4)?;
        let authentic = alice.encrypt(
            b"ephemeral-sent-at-bound",
            RetentionPolicy::AfterSend { ttl_secs: 60 },
            1_000,
            Some(64),
            &mut a_rng,
        )?;
        assert_eq!(authentic.header.sent_at, 1_000);

        // Attack 1: Relay rewrites sent_at = u64::MAX to defeat AfterSend expiry indefinitely.
        let mut tampered_max = authentic.clone();
        tampered_max.header.sent_at = u64::MAX;
        assert_eq!(
            bob.decrypt(&tampered_max),
            Err(CommsError::AuthenticationFailed)
        );

        // Attack 2: Relay rewrites sent_at = 0 to trigger premature drop.
        let mut tampered_zero = authentic.clone();
        tampered_zero.header.sent_at = 0;
        assert_eq!(
            bob.decrypt(&tampered_zero),
            Err(CommsError::AuthenticationFailed)
        );

        // Attack 3: Off-by-one sent_at mutation.
        let mut tampered_plus1 = authentic.clone();
        tampered_plus1.header.sent_at = 1_001;
        assert_eq!(
            bob.decrypt(&tampered_plus1),
            Err(CommsError::AuthenticationFailed)
        );

        // Authentic message still decrypts cleanly because failed attempts did not mutate Bob!
        assert_eq!(
            bob.decrypt(&authentic)?.as_slice(),
            b"ephemeral-sent-at-bound"
        );
    }

    // Same authentication guarantee for StaticPskMessage.
    let mut rng = DeterministicTestRng::from_seed([0x9B; 32]);
    let opt_in = SuitePolicy::with_non_forward_secret_opt_in(vec![
        CommSuite::StaticPskXChaCha20Poly1305V0Exp,
    ])?;
    let mut s_alice = StaticPskSession::new(
        &opt_in,
        b"conv-psk-sent-at".to_vec(),
        b"alice".to_vec(),
        SecretKey::from_bytes([0x9Bu8; 32]),
        &mut rng,
    )?;
    let mut s_bob = StaticPskSession::new(
        &opt_in,
        b"conv-psk-sent-at".to_vec(),
        b"bob".to_vec(),
        SecretKey::from_bytes([0x9Bu8; 32]),
        &mut rng,
    )?;

    let psk_msg = s_alice.encrypt(
        b"psk-sent-at-bound",
        RetentionPolicy::AfterSend { ttl_secs: 30 },
        2_000,
        None,
    )?;
    assert_eq!(psk_msg.sent_at, 2_000);

    let mut psk_max = psk_msg.clone();
    psk_max.sent_at = u64::MAX;
    assert_eq!(
        s_bob.decrypt(&psk_max),
        Err(CommsError::AuthenticationFailed)
    );

    let mut psk_zero = psk_msg.clone();
    psk_zero.sent_at = 0;
    assert_eq!(
        s_bob.decrypt(&psk_zero),
        Err(CommsError::AuthenticationFailed)
    );

    assert_eq!(s_bob.decrypt(&psk_msg)?.as_slice(), b"psk-sent-at-bound");
    Ok(())
}

fn psk_session(
    conversation_id: &[u8],
    local_id: &[u8],
    receive_state: &[StaticPskReceiveState],
    rng: &mut DeterministicTestRng,
) -> Result<StaticPskSession, CommsError> {
    let policy = SuitePolicy::with_non_forward_secret_opt_in(vec![
        CommSuite::StaticPskXChaCha20Poly1305V0Exp,
    ])?;
    StaticPskSession::resume(
        &policy,
        conversation_id.to_vec(),
        local_id.to_vec(),
        SecretKey::from_bytes([0x5C; 32]),
        receive_state,
        rng,
    )
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

#[test]
fn recreated_static_psk_session_does_not_reuse_keystream() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0xA1; 32]);
    let p1 = b"first run, first message";
    let p2 = b"second run, message zero";
    let mut bob = psk_session(b"conv", b"bob", &[], &mut rng)?;

    let m1 = psk_session(b"conv", b"alice", &[], &mut rng)?.encrypt(
        p1,
        RetentionPolicy::NoExpiry,
        1_000,
        None,
    )?;
    let m2 = psk_session(b"conv", b"alice", &[], &mut rng)?.encrypt(
        p2,
        RetentionPolicy::NoExpiry,
        1_000,
        None,
    )?;
    assert_eq!((m1.counter, m2.counter), (0, 0));
    assert_ne!(m1.session_salt, m2.session_salt);
    // Equal key and nonce would make the ciphertext XOR equal the plaintext XOR.
    assert_ne!(
        xor(&m1.ciphertext, &m2.ciphertext).get(..p1.len()),
        Some(xor(p1, p2).as_slice())
    );

    // A running receiver follows the peer across its restart and still rejects both replays.
    assert_eq!(bob.decrypt(&m1)?.as_slice(), p1);
    assert_eq!(bob.decrypt(&m2)?.as_slice(), p2);
    assert_eq!(bob.decrypt(&m1), Err(CommsError::ReplayDetected));
    assert_eq!(bob.decrypt(&m2), Err(CommsError::ReplayDetected));
    Ok(())
}

#[test]
fn static_psk_session_salt_is_authenticated() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0xA2; 32]);
    let mut alice = psk_session(b"conv", b"alice", &[], &mut rng)?;
    let mut bob = psk_session(b"conv", b"bob", &[], &mut rng)?;
    let msg = alice.encrypt(b"salted", RetentionPolicy::NoExpiry, 1_000, None)?;

    let mut tampered = msg.clone();
    tampered.session_salt[0] ^= 0x01;
    assert_eq!(
        bob.decrypt(&tampered),
        Err(CommsError::AuthenticationFailed)
    );
    assert!(bob.receive_state().is_empty());
    assert_eq!(bob.decrypt(&msg)?.as_slice(), b"salted");
    Ok(())
}

#[test]
fn static_psk_receive_state_keeps_replay_rejection_across_receiver_restart()
-> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0xA3; 32]);
    let mut alice = psk_session(b"conv", b"alice", &[], &mut rng)?;
    let mut bob = psk_session(b"conv", b"bob", &[], &mut rng)?;
    let old = alice.encrypt(b"old", RetentionPolicy::NoExpiry, 1_000, None)?;
    let fresh = alice.encrypt(b"fresh", RetentionPolicy::NoExpiry, 1_001, None)?;
    assert_eq!(bob.decrypt(&old)?.as_slice(), b"old");

    let state = bob.receive_state();
    assert_eq!(
        state,
        vec![StaticPskReceiveState {
            peer_salt: old.session_salt,
            next_counter: 1,
        }]
    );
    drop(bob);

    let mut resumed = psk_session(b"conv", b"bob", &state, &mut rng)?;
    assert_eq!(resumed.decrypt(&old), Err(CommsError::ReplayDetected));
    assert_eq!(resumed.decrypt(&fresh)?.as_slice(), b"fresh");

    // Documented limit: without the persisted state the old message is accepted again.
    let mut amnesiac = psk_session(b"conv", b"bob", &[], &mut rng)?;
    assert_eq!(amnesiac.decrypt(&old)?.as_slice(), b"old");
    Ok(())
}

#[test]
fn static_psk_receive_state_is_validated_and_bounded() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0xA4; 32]);
    let entry = |i: usize| {
        let mut peer_salt = [0u8; 32];
        for (slot, byte) in peer_salt.iter_mut().zip(i.to_be_bytes()) {
            *slot = byte;
        }
        StaticPskReceiveState {
            peer_salt,
            next_counter: 1,
        }
    };
    assert_eq!(
        psk_session(b"conv", b"bob", &[entry(1), entry(1)], &mut rng).err(),
        Some(CommsError::InvalidHeader)
    );
    let mut state: Vec<_> = (0..=MAX_STATIC_PSK_PEER_SESSIONS).map(entry).collect();
    assert_eq!(
        psk_session(b"conv", b"bob", &state, &mut rng).err(),
        Some(CommsError::PeerSessionLimitReached)
    );

    // A full table refuses new peer sessions rather than forgetting an old one.
    let _ = state.pop();
    let mut bob = psk_session(b"conv", b"bob", &state, &mut rng)?;
    let msg = psk_session(b"conv", b"alice", &[], &mut rng)?.encrypt(
        b"one session too many",
        RetentionPolicy::NoExpiry,
        1_000,
        None,
    )?;
    assert_eq!(bob.decrypt(&msg), Err(CommsError::PeerSessionLimitReached));
    assert_eq!(bob.receive_state(), state);
    Ok(())
}

#[test]
fn conversation_ids_differing_in_trailing_nul_bytes_get_distinct_keys() -> Result<(), CommsError> {
    let plaintext = b"same plaintext in both conversations";

    // Identical RNG streams leave the conversation ID as the only difference.
    let psk_ct = |conv: &[u8]| -> Result<Vec<u8>, CommsError> {
        let mut rng = DeterministicTestRng::from_seed([0xA5; 32]);
        let msg = psk_session(conv, b"alice", &[], &mut rng)?.encrypt(
            plaintext,
            RetentionPolicy::NoExpiry,
            1_000,
            None,
        )?;
        Ok(msg.ciphertext)
    };
    let fs_ct = |conv: &[u8]| -> Result<Vec<u8>, CommsError> {
        let mut rng = DeterministicTestRng::from_seed([0xA6; 32]);
        let peer = RatchetKeyPair::generate(&mut rng);
        let msg = FsSession::init_initiator(
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
            conv.to_vec(),
            b"alice".to_vec(),
            &SecretKey::from_bytes([0x5D; 32]),
            peer.public_bytes(),
            &mut rng,
        )?
        .encrypt(plaintext, RetentionPolicy::NoExpiry, 1_000, None, &mut rng)?;
        Ok(msg.ciphertext)
    };

    // The AAD differs either way and only affects the tag, so compare the keystream part.
    let body = ..plaintext.len();
    assert_ne!(psk_ct(b"conv")?.get(body), psk_ct(b"conv\0")?.get(body));
    assert_ne!(fs_ct(b"conv")?.get(body), fs_ct(b"conv\0")?.get(body));
    Ok(())
}

#[test]
fn protocol_version_0_messages_are_rejected() -> Result<(), CommsError> {
    let (mut alice, mut bob, mut a_rng, _b_rng) =
        establish_pair(CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp, 0xA7)?;
    let mut old = alice.encrypt(b"old", RetentionPolicy::NoExpiry, 1_000, None, &mut a_rng)?;
    old.header.protocol_version = 0;
    assert_eq!(
        bob.decrypt(&old),
        Err(CommsError::UnsupportedProtocolVersion)
    );

    let mut old_psk = psk_session(b"conv", b"alice", &[], &mut a_rng)?.encrypt(
        b"old",
        RetentionPolicy::NoExpiry,
        1_000,
        None,
    )?;
    old_psk.protocol_version = 0;
    assert_eq!(
        psk_session(b"conv", b"bob", &[], &mut a_rng)?.decrypt(&old_psk),
        Err(CommsError::UnsupportedProtocolVersion)
    );
    Ok(())
}
