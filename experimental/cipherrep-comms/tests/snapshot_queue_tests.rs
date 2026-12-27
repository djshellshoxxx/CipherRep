//! Comprehensive TDD tests for encrypted compartment snapshots, expiry across restart,
//! backup rollback detection, bounded ciphertext-only offline queues, and clock uncertainty
//! (`snapshot.rs`, `queue.rs`, `CR-COM-001`).

mod common;

use cipherrep_comms::CommsError;
use cipherrep_comms::aead::{DEFAULT_PADDING_BLOCK_SIZE, SecretKey};
use cipherrep_comms::queue::{
    MAX_EXPIRING_RATCHET_GAP, OfflineQueue, QueuedEnvelope, QueuedPayload,
};
use cipherrep_comms::ratchet::{
    FsSession, MAX_SKIPPED_KEYS, RatchetKeyPair, RatchetMessage, StaticPskSession,
};
use cipherrep_comms::retention::{
    EvidenceId, EvidenceLedger, MessageId, ReputationEvidenceRecord, RetentionPolicy,
    VaultCompartment,
};
use cipherrep_comms::snapshot::{
    EVIDENCE_SNAPSHOT_DOMAIN, EncryptedEvidenceSnapshot, EncryptedVaultSnapshot,
    EvidenceRestoreReport, MAX_SNAPSHOT_PAYLOAD_LEN, MAX_SNAPSHOT_RECORDS, VAULT_SNAPSHOT_DOMAIN,
    VaultRestoreReport,
};
use cipherrep_comms::suite::{CommSuite, PLAINTEXT_WIRE_ID, PROTOCOL_VERSION, SuitePolicy};
use common::DeterministicTestRng;

fn sample_evidence(id_byte: u8, recorded_at: u64) -> ReputationEvidenceRecord {
    ReputationEvidenceRecord {
        evidence_id: EvidenceId([id_byte; 16]),
        recorded_at,
        domain_id: format!("marketplace.rating.v0.{id_byte}"),
        payload_digest: [id_byte.wrapping_add(0x11); 32],
        opaque_payload: vec![0xCA, 0xFE, 0xBA, id_byte],
    }
}

fn establish_fs_pair(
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

    let alice_init = RatchetKeyPair::generate(&mut alice_rng);
    let bob_init = RatchetKeyPair::generate(&mut bob_rng);
    let shared_a = alice_init.diffie_hellman_checked(&bob_init.public_bytes())?;
    let shared_b = bob_init.diffie_hellman_checked(&alice_init.public_bytes())?;
    assert_eq!(shared_a, shared_b);

    let bob_ratchet = RatchetKeyPair::generate(&mut bob_rng);
    let bob_pub = bob_ratchet.public_bytes();

    let conv = b"conv-qual-snapshot-queue".to_vec();
    let alice = FsSession::init_initiator(
        suite,
        conv.clone(),
        b"alice".to_vec(),
        &shared_a,
        bob_pub,
        &mut alice_rng,
    )?;
    let bob = FsSession::init_responder(suite, conv, b"bob".to_vec(), &shared_b, bob_ratchet)?;
    Ok((alice, bob, alice_rng, bob_rng))
}

#[test]
fn vault_and_evidence_snapshot_export_restart_import_purges_expired_and_preserves_evidence()
-> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0x21u8; 32]);
    let backup_key = SecretKey::from_bytes([0xA1u8; 32]);
    let storage_key_v1 = SecretKey::from_bytes([0x11u8; 32]);
    let storage_key_v2 = SecretKey::from_bytes([0x22u8; 32]);

    let ev1 = sample_evidence(1, 900);
    let ev2 = sample_evidence(2, 950);
    let ev3 = sample_evidence(3, 1_000);

    let id_send_exp = MessageId([0x01u8; 16]);
    let id_send_live = MessageId([0x02u8; 16]);
    let id_read_exp = MessageId([0x03u8; 16]);
    let id_read_unread = MessageId([0x04u8; 16]);
    let id_read_live = MessageId([0x05u8; 16]);
    let id_no_expiry = MessageId([0x06u8; 16]);

    let (vault_bytes, evidence_bytes) = {
        let mut vault = VaultCompartment::new(storage_key_v1, &mut rng)?;
        vault.record_evidence(ev1.clone())?;
        vault.record_evidence(ev2.clone())?;
        vault.record_evidence(ev3.clone())?;

        vault.store_message(
            id_send_exp,
            b"after-send-expired-while-offline",
            RetentionPolicy::AfterSend { ttl_secs: 60 },
            1_000,
            None,
        )?;
        vault.store_message(
            id_send_live,
            b"after-send-still-live-after-restart",
            RetentionPolicy::AfterSend { ttl_secs: 300 },
            1_000,
            Some(DEFAULT_PADDING_BLOCK_SIZE),
        )?;
        vault.store_message(
            id_read_exp,
            b"after-read-expired-while-offline",
            RetentionPolicy::AfterRead { ttl_secs: 30 },
            1_000,
            None,
        )?;
        vault.mark_read(&id_read_exp, 1_020)?; // expires at 1_050

        vault.store_message(
            id_read_unread,
            b"after-read-never-opened-yet",
            RetentionPolicy::AfterRead { ttl_secs: 30 },
            1_000,
            Some(64),
        )?;
        vault.store_message(
            id_read_live,
            b"after-read-timer-persists-across-restart",
            RetentionPolicy::AfterRead { ttl_secs: 100 },
            1_000,
            None,
        )?;
        vault.mark_read(&id_read_live, 1_020)?; // expires at 1_120

        vault.store_message(
            id_no_expiry,
            b"permanent-conversational-note",
            RetentionPolicy::NoExpiry,
            1_000,
            Some(64),
        )?;

        let vault_snap = vault.export_snapshot(
            &backup_key,
            1,
            CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
            1_020,
            &mut rng,
        )?;
        let evidence_snap = vault.evidence_ledger().export_snapshot(
            &backup_key,
            1,
            CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
            &mut rng,
        )?;
        assert_eq!(vault_snap.record_count, 6);
        assert_eq!(evidence_snap.record_count, 3);

        (vault_snap.to_bytes()?, evidence_snap.to_bytes()?)
    }; // Original `vault` dropped and zeroized here (simulated process restart).

    let parsed_vault_snap = EncryptedVaultSnapshot::from_bytes(&vault_bytes)?;
    let parsed_evidence_snap = EncryptedEvidenceSnapshot::from_bytes(&evidence_bytes)?;

    // Restart occurs at restore_now = 1_100:
    // - id_send_exp (1_000 + 60 = 1_060) and id_read_exp (1_020 + 30 = 1_050) MUST be purged BEFORE return!
    let (mut restored_vault, vault_report) = VaultCompartment::import_snapshot(
        &parsed_vault_snap,
        &backup_key,
        storage_key_v2,
        1,
        1_100,
        &mut rng,
    )?;
    assert_eq!(
        vault_report,
        VaultRestoreReport {
            generation: 1,
            restored_count: 4,
            purged_on_restore: 2,
        }
    );
    assert_eq!(restored_vault.message_count(), 4);

    // Expired messages cannot be decrypted after restart.
    assert!(!restored_vault.contains_message(&id_send_exp));
    assert!(!restored_vault.contains_message(&id_read_exp));
    assert_eq!(
        restored_vault.read_message(&id_send_exp, 1_100),
        Err(CommsError::MessageNotFound)
    );
    assert_eq!(
        restored_vault.read_message(&id_read_exp, 1_100),
        Err(CommsError::MessageNotFound)
    );

    // Non-expired messages decrypt cleanly under the newly rotated storage key.
    assert_eq!(
        restored_vault
            .read_message(&id_send_live, 1_100)?
            .as_slice(),
        b"after-send-still-live-after-restart"
    );
    assert_eq!(
        restored_vault
            .read_message(&id_read_unread, 1_100)?
            .as_slice(),
        b"after-read-never-opened-yet"
    );
    assert_eq!(
        restored_vault
            .read_message(&id_read_live, 1_119)?
            .as_slice(),
        b"after-read-timer-persists-across-restart"
    );
    assert_eq!(
        restored_vault
            .read_message(&id_no_expiry, 1_100)?
            .as_slice(),
        b"permanent-conversational-note"
    );

    // Latched first-read timestamp (1_020) persisted across restart -> expires at 1_120!
    assert_eq!(
        restored_vault.read_message(&id_read_live, 1_120),
        Err(CommsError::MessageExpired)
    );

    // Unread AfterRead message stays readable far later until first read, then expires on schedule.
    assert_eq!(
        restored_vault
            .read_message(&id_read_unread, 5_000)?
            .as_slice(),
        b"after-read-never-opened-yet"
    );
    restored_vault.mark_read(&id_read_unread, 5_000)?;
    assert_eq!(
        restored_vault
            .read_message(&id_read_unread, 5_029)?
            .as_slice(),
        b"after-read-never-opened-yet"
    );
    assert_eq!(
        restored_vault.read_message(&id_read_unread, 5_030),
        Err(CommsError::MessageExpired)
    );

    // Independently restore EvidenceLedger and verify 100% bit-exact preservation.
    let (restored_evidence, ev_report) =
        EvidenceLedger::import_snapshot(&parsed_evidence_snap, &backup_key, 1, 3)?;
    assert_eq!(
        ev_report,
        EvidenceRestoreReport {
            generation: 1,
            restored_count: 3,
        }
    );
    assert_eq!(restored_evidence.len(), 3);
    assert_eq!(restored_evidence.get(&ev1.evidence_id), Some(&ev1));
    assert_eq!(restored_evidence.get(&ev2.evidence_id), Some(&ev2));
    assert_eq!(restored_evidence.get(&ev3.evidence_id), Some(&ev3));

    // Empty vault and empty evidence snapshots also roundtrip cleanly.
    let empty_vault = VaultCompartment::new(SecretKey::from_bytes([0x33u8; 32]), &mut rng)?;
    let empty_v_snap = empty_vault.export_snapshot(
        &backup_key,
        0,
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        0,
        &mut rng,
    )?;
    let (empty_v_restored, empty_v_report) = VaultCompartment::import_snapshot(
        &EncryptedVaultSnapshot::from_bytes(&empty_v_snap.to_bytes()?)?,
        &backup_key,
        SecretKey::from_bytes([0x44u8; 32]),
        0,
        0,
        &mut rng,
    )?;
    assert_eq!(empty_v_restored.message_count(), 0);
    assert_eq!(
        empty_v_report,
        VaultRestoreReport {
            generation: 0,
            restored_count: 0,
            purged_on_restore: 0,
        }
    );

    let empty_ledger = EvidenceLedger::default();
    let empty_e_snap = empty_ledger.export_snapshot(
        &backup_key,
        0,
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        &mut rng,
    )?;
    let (empty_e_restored, empty_e_report) = EvidenceLedger::import_snapshot(
        &EncryptedEvidenceSnapshot::from_bytes(&empty_e_snap.to_bytes()?)?,
        &backup_key,
        0,
        0,
    )?;
    assert!(empty_e_restored.is_empty());
    assert_eq!(
        empty_e_report,
        EvidenceRestoreReport {
            generation: 0,
            restored_count: 0,
        }
    );
    Ok(())
}

#[test]
fn restoring_older_or_purged_vault_snapshot_never_deletes_or_modifies_evidence()
-> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0x44u8; 32]);
    let backup_key = SecretKey::from_bytes([0xB2u8; 32]);
    let suite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;

    let ev1 = sample_evidence(10, 1_000);
    let ev2 = sample_evidence(11, 1_010);
    let ev3 = sample_evidence(12, 1_020);
    let ev4 = sample_evidence(13, 1_030);

    let mut vault = VaultCompartment::new(SecretKey::from_bytes([0x55u8; 32]), &mut rng)?;
    vault.record_evidence(ev1.clone())?;
    vault.record_evidence(ev2.clone())?;

    let m1 = MessageId([0xA1u8; 16]);
    let m2 = MessageId([0xA2u8; 16]);
    vault.store_message(
        m1,
        b"gen1-msg-1",
        RetentionPolicy::AfterSend { ttl_secs: 60 },
        1_000,
        None,
    )?;
    vault.store_message(m2, b"gen1-msg-2", RetentionPolicy::NoExpiry, 1_000, None)?;
    let snap_gen1 = vault.export_snapshot(&backup_key, 1, suite, 1_000, &mut rng)?;

    // Record more immutable evidence, purge expired m1, and export gen2 snapshot.
    vault.record_evidence(ev3.clone())?;
    vault.record_evidence(ev4.clone())?;
    let purge = vault.purge_expired(1_060);
    assert_eq!(purge.purged_messages, 1);
    assert_eq!(purge.untouched_evidence_records, 4);
    let snap_gen2 = vault.export_snapshot(&backup_key, 2, suite, 1_060, &mut rng)?;

    // Restoring gen2 snapshot (1 message) leaves all 4 evidence records completely untouched.
    let rep2 = vault.restore_messages_from_snapshot(&snap_gen2, &backup_key, 2, 1_070)?;
    assert_eq!(rep2.restored_count, 1);
    assert_eq!(rep2.purged_on_restore, 0);
    assert_eq!(vault.evidence_ledger().len(), 4);

    // Restoring older gen1 snapshot (when caller explicitly allows min_gen = 1) restores gen1
    // messages (purging expired m1 at 1_070) and STILL leaves ALL 4 evidence records intact!
    let rep1 = vault.restore_messages_from_snapshot(&snap_gen1, &backup_key, 1, 1_070)?;
    assert_eq!(rep1.restored_count, 1);
    assert_eq!(rep1.purged_on_restore, 1);
    assert_eq!(vault.evidence_ledger().len(), 4);
    for ev in [&ev1, &ev2, &ev3, &ev4] {
        assert_eq!(vault.evidence_ledger().get(&ev.evidence_id), Some(ev));
    }

    // Failed restore (rollback rejected) is transactional: preserves both messages and evidence!
    assert_eq!(
        vault.restore_messages_from_snapshot(&snap_gen1, &backup_key, 2, 1_070),
        Err(CommsError::SnapshotRollbackRejected)
    );
    assert_eq!(vault.read_message(&m2, 1_070)?.as_slice(), b"gen1-msg-2");
    assert_eq!(vault.evidence_ledger().len(), 4);
    Ok(())
}

#[test]
fn snapshot_rollback_protection_and_evidence_monotonicity_fail_closed() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0x66u8; 32]);
    let backup_key = SecretKey::from_bytes([0xC3u8; 32]);
    let suite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;

    // 1. Vault rollback rejection.
    let mut vault = VaultCompartment::new(SecretKey::from_bytes([0x77u8; 32]), &mut rng)?;
    vault.store_message(
        MessageId([0x10u8; 16]),
        b"state-gen-5",
        RetentionPolicy::NoExpiry,
        1_000,
        None,
    )?;
    let v_snap_gen5 = vault.export_snapshot(&backup_key, 5, suite, 1_000, &mut rng)?;
    assert_eq!(
        VaultCompartment::import_snapshot(
            &v_snap_gen5,
            &backup_key,
            SecretKey::from_bytes([0x88u8; 32]),
            6,
            1_010,
            &mut rng
        )
        .err(),
        Some(CommsError::SnapshotRollbackRejected)
    );

    // 2. Evidence rollback rejection + record-count truncation rejection.
    let ev1 = sample_evidence(21, 1_000);
    let ev2 = sample_evidence(22, 1_010);
    let ev3 = sample_evidence(23, 1_020);

    let mut ledger_small = EvidenceLedger::default();
    ledger_small.append(ev1.clone())?;
    let ev_snap_gen3_1rec = ledger_small.export_snapshot(&backup_key, 3, suite, &mut rng)?;
    // Higher generation (10) but TRUNCATED to 1 record!
    let ev_snap_gen10_truncated = ledger_small.export_snapshot(&backup_key, 10, suite, &mut rng)?;

    let mut ledger_full = EvidenceLedger::default();
    ledger_full.append(ev1.clone())?;
    ledger_full.append(ev2.clone())?;
    let ev_snap_gen5_2rec = ledger_full.export_snapshot(&backup_key, 5, suite, &mut rng)?;

    // Rollback generation rejected.
    assert_eq!(
        EvidenceLedger::import_snapshot(&ev_snap_gen3_1rec, &backup_key, 4, 1).err(),
        Some(CommsError::SnapshotRollbackRejected)
    );
    // Truncated record count rejected even when generation >= min_accepted_generation!
    assert_eq!(
        EvidenceLedger::import_snapshot(&ev_snap_gen10_truncated, &backup_key, 5, 2).err(),
        Some(CommsError::EvidenceImmutabilityViolation)
    );

    // 3. Monotonic restore on live EvidenceLedger rejects both missing and tampered prior records!
    let mut forged_same_count = EvidenceLedger::default();
    forged_same_count.append(ev1.clone())?;
    let mut altered_ev2 = ev2.clone();
    altered_ev2.opaque_payload = vec![0x00, 0x00, 0x00, 0x00];
    forged_same_count.append(altered_ev2)?;
    let ev_snap_gen11_altered =
        forged_same_count.export_snapshot(&backup_key, 11, suite, &mut rng)?;

    assert_eq!(
        ledger_full.restore_monotonic_from_snapshot(&ev_snap_gen11_altered, &backup_key, 5),
        Err(CommsError::EvidenceImmutabilityViolation)
    );
    // Original ledger_full was NOT modified!
    assert_eq!(ledger_full.get(&ev2.evidence_id), Some(&ev2));

    // Strict superset snapshot at generation 12 succeeds!
    let mut ledger_superset = EvidenceLedger::default();
    ledger_superset.append(ev1.clone())?;
    ledger_superset.append(ev2.clone())?;
    ledger_superset.append(ev3.clone())?;
    let ev_snap_gen12_superset =
        ledger_superset.export_snapshot(&backup_key, 12, suite, &mut rng)?;

    let report =
        ledger_full.restore_monotonic_from_snapshot(&ev_snap_gen12_superset, &backup_key, 5)?;
    assert_eq!(
        report,
        EvidenceRestoreReport {
            generation: 12,
            restored_count: 3,
        }
    );
    assert_eq!(ledger_full.len(), 3);
    assert_eq!(ledger_full.get(&ev3.evidence_id), Some(&ev3));

    // And the earlier gen 5 snapshot is now rejected as a rollback!
    assert_eq!(
        ledger_full.restore_monotonic_from_snapshot(&ev_snap_gen5_2rec, &backup_key, 12),
        Err(CommsError::SnapshotRollbackRejected)
    );
    Ok(())
}

#[test]
fn vault_restores_evidence_independently_and_only_as_an_unchanged_superset()
-> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0x89; 32]);
    let backup_key = SecretKey::from_bytes([0xA1; 32]);
    let mut source = VaultCompartment::new(SecretKey::from_bytes([0xB1; 32]), &mut rng)?;
    let id = MessageId([3; 16]);
    source.store_message(id, b"unrelated", RetentionPolicy::NoExpiry, 10, None)?;
    let messages = source.export_snapshot(&backup_key, 4, SNAPSHOT_SUITE, 11, &mut rng)?;
    let first = sample_evidence(1, 11);
    let second = sample_evidence(2, 12);
    source.record_evidence(first.clone())?;
    let small =
        source
            .evidence_ledger()
            .export_snapshot(&backup_key, 5, SNAPSHOT_SUITE, &mut rng)?;
    source.record_evidence(second.clone())?;
    let full =
        source
            .evidence_ledger()
            .export_snapshot(&backup_key, 6, SNAPSHOT_SUITE, &mut rng)?;

    let (mut vault, _) = VaultCompartment::import_snapshot(
        &messages,
        &backup_key,
        SecretKey::from_bytes([0xC1; 32]),
        4,
        13,
        &mut rng,
    )?;
    // Even a fresh ledger enforces the caller's independent record-count floor.
    assert_eq!(
        vault.restore_evidence_from_snapshot(&small, &backup_key, 5, 2),
        Err(CommsError::EvidenceImmutabilityViolation)
    );
    assert!(vault.evidence_ledger().is_empty());
    assert_eq!(
        vault
            .restore_evidence_from_snapshot(&small, &backup_key, 5, 1)?
            .restored_count,
        1
    );

    let mut changed = EvidenceLedger::default();
    changed.append(sample_evidence(1, 15))?;
    changed.append(second.clone())?;
    let changed = changed.export_snapshot(&backup_key, 7, SNAPSHOT_SUITE, &mut rng)?;
    assert_eq!(
        vault.restore_evidence_from_snapshot(&changed, &backup_key, 5, 0),
        Err(CommsError::EvidenceImmutabilityViolation)
    );
    assert_eq!(
        vault.restore_evidence_from_snapshot(&full, &backup_key, 7, 1),
        Err(CommsError::SnapshotRollbackRejected)
    );
    let wrong_key = SecretKey::from_bytes([0xD1; 32]);
    assert_eq!(
        vault.restore_evidence_from_snapshot(&full, &wrong_key, 6, 1),
        Err(CommsError::AuthenticationFailed)
    );
    assert_eq!(vault.evidence_ledger().len(), 1);
    assert_eq!(
        vault.evidence_ledger().get(&first.evidence_id),
        Some(&first)
    );

    let report = vault.restore_evidence_from_snapshot(&full, &backup_key, 6, 1)?;
    assert_eq!(
        report,
        EvidenceRestoreReport {
            generation: 6,
            restored_count: 2
        }
    );
    // A low caller floor cannot remove live records.
    assert_eq!(
        vault.restore_evidence_from_snapshot(&small, &backup_key, 5, 0),
        Err(CommsError::EvidenceImmutabilityViolation)
    );
    assert_eq!(vault.evidence_ledger().len(), 2);
    assert_eq!(
        vault.evidence_ledger().get(&first.evidence_id),
        Some(&first)
    );
    assert_eq!(
        vault.evidence_ledger().get(&second.evidence_id),
        Some(&second)
    );
    assert_eq!(vault.read_message(&id, 14)?.as_slice(), b"unrelated");
    Ok(())
}

#[test]
fn snapshot_cross_compartment_substitution_tampering_and_debug_redaction() -> Result<(), CommsError>
{
    let mut rng = DeterministicTestRng::from_seed([0x88u8; 32]);
    let backup_key = SecretKey::from_bytes([0xD4u8; 32]);
    let wrong_key = SecretKey::from_bytes([0xD5u8; 32]);
    let zero_key = SecretKey::from_bytes([0u8; 32]);
    let suite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;

    let mut vault = VaultCompartment::new(SecretKey::from_bytes([0x99u8; 32]), &mut rng)?;
    vault.store_message(
        MessageId([0x33u8; 16]),
        b"top-secret-vault-payload",
        RetentionPolicy::NoExpiry,
        1_000,
        None,
    )?;
    vault.record_evidence(sample_evidence(0x44, 1_000))?;

    let vault_snap = vault.export_snapshot(&backup_key, 7, suite, 1_000, &mut rng)?;
    let evidence_snap = vault
        .evidence_ledger()
        .export_snapshot(&backup_key, 7, suite, &mut rng)?;

    let vault_bytes = vault_snap.to_bytes()?;
    let evidence_bytes = evidence_snap.to_bytes()?;

    // 1. Wire-level cross-compartment domain mismatch.
    assert_eq!(
        EncryptedVaultSnapshot::from_bytes(&evidence_bytes),
        Err(CommsError::SnapshotDomainMismatch)
    );
    assert_eq!(
        EncryptedEvidenceSnapshot::from_bytes(&vault_bytes),
        Err(CommsError::SnapshotDomainMismatch)
    );

    // 2. Struct-level domain field mismatch.
    let mut wrong_domain_v = vault_snap.clone();
    wrong_domain_v.domain = EVIDENCE_SNAPSHOT_DOMAIN.to_string();
    assert_eq!(
        VaultCompartment::import_snapshot(
            &wrong_domain_v,
            &backup_key,
            SecretKey::from_bytes([0xAAu8; 32]),
            1,
            1_000,
            &mut rng
        )
        .err(),
        Some(CommsError::SnapshotDomainMismatch)
    );

    // 3. Cryptographic domain separation (even if domain string is forged to match target!).
    let forged_vault_from_evidence = EncryptedVaultSnapshot {
        domain: VAULT_SNAPSHOT_DOMAIN.to_string(),
        protocol_version: evidence_snap.protocol_version,
        suite: evidence_snap.suite,
        generation: evidence_snap.generation,
        record_count: evidence_snap.record_count,
        nonce: evidence_snap.nonce,
        ciphertext: evidence_snap.ciphertext.clone(),
    };
    assert_eq!(
        VaultCompartment::import_snapshot(
            &forged_vault_from_evidence,
            &backup_key,
            SecretKey::from_bytes([0xAAu8; 32]),
            1,
            1_000,
            &mut rng
        )
        .err(),
        Some(CommsError::AuthenticationFailed)
    );

    let forged_evidence_from_vault = EncryptedEvidenceSnapshot {
        domain: EVIDENCE_SNAPSHOT_DOMAIN.to_string(),
        protocol_version: vault_snap.protocol_version,
        suite: vault_snap.suite,
        generation: vault_snap.generation,
        record_count: vault_snap.record_count,
        nonce: vault_snap.nonce,
        ciphertext: vault_snap.ciphertext.clone(),
    };
    assert_eq!(
        EvidenceLedger::import_snapshot(&forged_evidence_from_vault, &backup_key, 1, 0).err(),
        Some(CommsError::AuthenticationFailed)
    );

    // 4. Tampered ciphertext, generation (trying to bypass rollback!), suite, record_count, nonce, wrong key.
    let mut bad_ct = vault_snap.clone();
    if let Some(first) = bad_ct.ciphertext.first_mut() {
        *first ^= 0x01;
    }
    assert_eq!(
        VaultCompartment::import_snapshot(
            &bad_ct,
            &backup_key,
            SecretKey::from_bytes([0xAAu8; 32]),
            1,
            1_000,
            &mut rng
        )
        .err(),
        Some(CommsError::AuthenticationFailed)
    );

    let mut bumped_gen = vault_snap.clone();
    bumped_gen.generation = 999;
    assert_eq!(
        VaultCompartment::import_snapshot(
            &bumped_gen,
            &backup_key,
            SecretKey::from_bytes([0xAAu8; 32]),
            999,
            1_000,
            &mut rng
        )
        .err(),
        Some(CommsError::AuthenticationFailed)
    );

    let mut bad_suite = vault_snap.clone();
    bad_suite.suite = CommSuite::Aes256GcmX25519HkdfSha256V0Exp;
    assert_eq!(
        VaultCompartment::import_snapshot(
            &bad_suite,
            &backup_key,
            SecretKey::from_bytes([0xAAu8; 32]),
            1,
            1_000,
            &mut rng
        )
        .err(),
        Some(CommsError::AuthenticationFailed)
    );

    let mut bad_count = vault_snap.clone();
    bad_count.record_count = 2;
    assert_eq!(
        VaultCompartment::import_snapshot(
            &bad_count,
            &backup_key,
            SecretKey::from_bytes([0xAAu8; 32]),
            1,
            1_000,
            &mut rng
        )
        .err(),
        Some(CommsError::AuthenticationFailed)
    );

    let mut bad_nonce = vault_snap.clone();
    if let Some(first) = bad_nonce.nonce.first_mut() {
        *first ^= 0x80;
    }
    assert_eq!(
        VaultCompartment::import_snapshot(
            &bad_nonce,
            &backup_key,
            SecretKey::from_bytes([0xAAu8; 32]),
            1,
            1_000,
            &mut rng
        )
        .err(),
        Some(CommsError::AuthenticationFailed)
    );

    assert_eq!(
        VaultCompartment::import_snapshot(
            &vault_snap,
            &wrong_key,
            SecretKey::from_bytes([0xAAu8; 32]),
            1,
            1_000,
            &mut rng
        )
        .err(),
        Some(CommsError::AuthenticationFailed)
    );

    // 5. All-zero keys & unsupported protocol version.
    assert_eq!(
        vault.export_snapshot(&zero_key, 8, suite, 1_000, &mut rng),
        Err(CommsError::WeakOrLowOrderKey)
    );
    assert_eq!(
        VaultCompartment::import_snapshot(
            &vault_snap,
            &backup_key,
            SecretKey::from_bytes([0u8; 32]),
            1,
            1_000,
            &mut rng
        )
        .err(),
        Some(CommsError::WeakOrLowOrderKey)
    );

    let mut bad_ver = vault_snap.clone();
    bad_ver.protocol_version = PROTOCOL_VERSION + 1;
    assert_eq!(
        VaultCompartment::import_snapshot(
            &bad_ver,
            &backup_key,
            SecretKey::from_bytes([0xAAu8; 32]),
            1,
            1_000,
            &mut rng
        )
        .err(),
        Some(CommsError::UnsupportedProtocolVersion)
    );

    // 6. Wire truncation, trailing garbage, and plaintext suite wire ID injection.
    if let Some(truncated) = vault_bytes.get(..vault_bytes.len().saturating_sub(1)) {
        assert_eq!(
            EncryptedVaultSnapshot::from_bytes(truncated),
            Err(CommsError::InvalidSnapshot)
        );
    }
    let mut with_trailing = vault_bytes.clone();
    with_trailing.push(0x00);
    assert_eq!(
        EncryptedVaultSnapshot::from_bytes(&with_trailing),
        Err(CommsError::InvalidSnapshot)
    );

    // Patch suite_wire_id offset: 2 (domain_len) + domain.len() + 2 (protocol_version).
    let mut plaintext_suite_bytes = vault_bytes;
    let suite_offset = 2 + VAULT_SNAPSHOT_DOMAIN.len() + 2;
    if let Some(suite_slot) = plaintext_suite_bytes.get_mut(suite_offset..suite_offset + 2) {
        suite_slot.copy_from_slice(&PLAINTEXT_WIRE_ID.to_be_bytes());
    }
    assert_eq!(
        EncryptedVaultSnapshot::from_bytes(&plaintext_suite_bytes),
        Err(CommsError::PlaintextFallbackForbidden)
    );

    // 7. Redacted Debug never dumps ciphertext bytes or plaintext.
    let v_dbg = format!("{vault_snap:?}");
    let e_dbg = format!("{evidence_snap:?}");
    assert!(v_dbg.contains("REDACTED"));
    assert!(e_dbg.contains("REDACTED"));
    assert!(!v_dbg.contains("top-secret-vault-payload"));
    Ok(())
}

#[test]
fn offline_queue_bounded_dedup_pruning_and_live_session_delivery() -> Result<(), CommsError> {
    let (mut alice, mut bob, mut a_rng, _b_rng) =
        establish_fs_pair(CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp, 0x30)?;

    // Zero-capacity queue always fails closed with QueueFull.
    let mut zero_q = OfflineQueue::new(0);
    let m_zero = alice.encrypt(
        b"cannot-fit",
        RetentionPolicy::NoExpiry,
        1_000,
        None,
        &mut a_rng,
    )?;
    assert_eq!(
        zero_q.enqueue_ratchet(MessageId([0xF0u8; 16]), m_zero.clone(), 1_000),
        Err(CommsError::QueueFull)
    );
    // Deliver m_zero directly so Bob stays in sync before main queue test.
    assert_eq!(bob.decrypt(&m_zero)?.as_slice(), b"cannot-fit");

    // Bounded queue of capacity 3.
    let mut queue = OfflineQueue::new(3);
    assert_eq!(queue.max_queue_len(), 3);
    assert!(queue.is_empty());

    let m1 = alice.encrypt(
        b"ephemeral-short-after-send",
        RetentionPolicy::AfterSend { ttl_secs: 60 },
        1_000,
        Some(64),
        &mut a_rng,
    )?;
    let m2 = alice.encrypt(
        b"unread-after-read-must-survive-queue",
        RetentionPolicy::AfterRead { ttl_secs: 10 },
        1_000,
        None,
        &mut a_rng,
    )?;
    let m3 = alice.encrypt(
        b"no-expiry-must-survive-queue",
        RetentionPolicy::NoExpiry,
        1_000,
        Some(128),
        &mut a_rng,
    )?;
    let m4 = alice.encrypt(
        b"fourth-message-waits-for-slot",
        RetentionPolicy::AfterSend { ttl_secs: 500 },
        1_000,
        None,
        &mut a_rng,
    )?;

    let id1 = MessageId([1u8; 16]);
    let id2 = MessageId([2u8; 16]);
    let id3 = MessageId([3u8; 16]);
    let id4 = MessageId([4u8; 16]);

    // Mismatched retention metadata vs authenticated header fails closed!
    assert_eq!(
        queue.enqueue(QueuedEnvelope {
            id: id1,
            payload: QueuedPayload::Ratchet(m1.clone()),
            retention: RetentionPolicy::NoExpiry,
            sent_at: 1_000,
        }),
        Err(CommsError::InvalidRetentionPolicy)
    );

    queue.enqueue_ratchet(id1, m1.clone(), 1_000)?;
    // Duplicate ID rejected immediately.
    assert_eq!(
        queue.enqueue_ratchet(id1, m1.clone(), 1_000),
        Err(CommsError::DuplicateMessageId)
    );

    queue.enqueue_ratchet(id2, m2, 1_000)?;
    queue.enqueue_ratchet(id3, m3, 1_000)?;
    assert_eq!(queue.len(), 3);

    // Queue full rejects new message, while duplicate ID still reports DuplicateMessageId.
    assert_eq!(
        queue.enqueue_ratchet(id4, m4.clone(), 1_000),
        Err(CommsError::QueueFull)
    );
    assert_eq!(
        queue.enqueue_ratchet(id2, m1, 1_000),
        Err(CommsError::DuplicateMessageId)
    );

    // Redacted Debug never dumps raw ciphertext bytes or plaintext.
    let q_dbg = format!("{queue:?}");
    assert!(q_dbg.contains("REDACTED"));
    assert!(!q_dbg.contains("ephemeral-short-after-send"));

    // At t = 1_060: m1 (AfterSend 60) expires while peer is offline!
    // prune_expired drops ONLY m1 BEFORE transmission; unread AfterRead (m2) and NoExpiry (m3) survive!
    let pruned = queue.prune_expired(1_060);
    assert_eq!(pruned, 1);
    assert_eq!(queue.len(), 2);
    assert!(!queue.contains(&id1));
    assert!(queue.contains(&id2));
    assert!(queue.contains(&id3));

    // Slot freed by pruning allows enqueuing m4 with its authentic sent_at = 1_000!
    queue.enqueue_ratchet(id4, m4, 1_000)?;
    assert_eq!(queue.len(), 3);

    // First pop at t = 1_100 delivers id2, id3 in strict FIFO order!
    let env2 = queue
        .pop_next_deliverable(1_100)
        .ok_or(CommsError::MessageNotFound)?;
    assert_eq!(env2.id, id2);
    let env2_dbg = format!("{env2:?}");
    assert!(env2_dbg.contains("REDACTED"));

    let env3 = queue
        .pop_next_deliverable(1_100)
        .ok_or(CommsError::MessageNotFound)?;
    assert_eq!(env3.id, id3);

    // Advance past m4's expiry (1_000 + 500 = 1_500): pop_next_deliverable skips expired m4 automatically!
    assert!(queue.pop_next_deliverable(1_500).is_none());
    assert!(queue.is_empty());

    // Deliver env2 and env3 into live FsSession Bob (even though m1 was skipped/pruned before delivery!).
    if let QueuedPayload::Ratchet(ref msg2) = env2.payload {
        assert_eq!(
            bob.decrypt(msg2)?.as_slice(),
            b"unread-after-read-must-survive-queue"
        );
        // Replay on re-delivery MUST fail closed!
        assert_eq!(bob.decrypt(msg2), Err(CommsError::ReplayDetected));
    } else {
        return Err(CommsError::InvalidHeader);
    }

    if let QueuedPayload::Ratchet(ref msg3) = env3.payload {
        assert_eq!(
            bob.decrypt(msg3)?.as_slice(),
            b"no-expiry-must-survive-queue"
        );
        assert_eq!(bob.decrypt(msg3), Err(CommsError::ReplayDetected));
    } else {
        return Err(CommsError::InvalidHeader);
    }

    // Also verify StaticPskMessage works cleanly through OfflineQueue!
    let psk_policy = SuitePolicy::with_non_forward_secret_opt_in(vec![
        CommSuite::StaticPskXChaCha20Poly1305V0Exp,
    ])?;
    let psk_a = SecretKey::from_bytes([0x7Au8; 32]);
    let psk_b = SecretKey::from_bytes([0x7Au8; 32]);
    let mut s_alice = StaticPskSession::new(
        &psk_policy,
        b"psk-conv".to_vec(),
        b"alice".to_vec(),
        psk_a,
        &mut a_rng,
    )?;
    let mut s_bob = StaticPskSession::new(
        &psk_policy,
        b"psk-conv".to_vec(),
        b"bob".to_vec(),
        psk_b,
        &mut a_rng,
    )?;

    let psk_exp = s_alice.encrypt(
        b"psk-expired",
        RetentionPolicy::AfterSend { ttl_secs: 15 },
        2_000,
        None,
    )?;
    let psk_live = s_alice.encrypt(b"psk-delivered", RetentionPolicy::NoExpiry, 2_000, Some(64))?;

    queue.enqueue_static_psk(MessageId([0xB1u8; 16]), psk_exp, 2_000)?;
    queue.enqueue_static_psk(MessageId([0xB2u8; 16]), psk_live, 2_000)?;

    // Pop at t = 2_015 skips expired psk_exp automatically and returns psk_live!
    let delivered_psk = queue
        .pop_next_deliverable(2_015)
        .ok_or(CommsError::MessageNotFound)?;
    assert_eq!(delivered_psk.id, MessageId([0xB2u8; 16]));
    if let QueuedPayload::StaticPsk(ref msg) = delivered_psk.payload {
        assert_eq!(s_bob.decrypt(msg)?.as_slice(), b"psk-delivered");
        assert_eq!(s_bob.decrypt(msg), Err(CommsError::ReplayDetected));
    } else {
        return Err(CommsError::InvalidHeader);
    }
    Ok(())
}

#[test]
fn clock_uncertainty_backward_jumps_u64_max_and_clock_independent_ratchet() -> Result<(), CommsError>
{
    let mut rng = DeterministicTestRng::from_seed([0x9Cu8; 32]);
    let backup_key = SecretKey::from_bytes([0xE1u8; 32]);
    let suite = CommSuite::Aes256GcmX25519HkdfSha256V0Exp;

    // 1. Backward wall-clock jump across restart & u64::MAX boundary in VaultCompartment snapshots.
    let mut vault = VaultCompartment::new(SecretKey::from_bytes([0xE2u8; 32]), &mut rng)?;
    let id_normal = MessageId([0x51u8; 16]);
    let id_read = MessageId([0x52u8; 16]);
    let id_max_live = MessageId([0x53u8; 16]);
    let id_max_exact = MessageId([0x54u8; 16]);
    let id_max_sent = MessageId([0x55u8; 16]);

    vault.store_message(
        id_normal,
        b"normal-after-send",
        RetentionPolicy::AfterSend { ttl_secs: 60 },
        10_000,
        None,
    )?;
    vault.store_message(
        id_read,
        b"normal-after-read",
        RetentionPolicy::AfterRead { ttl_secs: 30 },
        10_000,
        None,
    )?;
    // Non-monotonic mark_read (now < sent_at) fails closed BEFORE export!
    assert_eq!(
        vault.mark_read(&id_read, 9_999),
        Err(CommsError::InvalidRetentionPolicy)
    );
    vault.mark_read(&id_read, 10_010)?; // expires at 10_040

    vault.store_message(
        id_max_live,
        b"u64-max-minus-5-survives",
        RetentionPolicy::AfterSend { ttl_secs: 10 },
        u64::MAX - 5,
        None,
    )?;
    vault.store_message(
        id_max_exact,
        b"u64-max-minus-10-expires",
        RetentionPolicy::AfterSend { ttl_secs: 10 },
        u64::MAX - 10,
        None,
    )?;
    vault.store_message(
        id_max_sent,
        b"u64-max-sent-survives",
        RetentionPolicy::AfterSend { ttl_secs: 1 },
        u64::MAX,
        None,
    )?;

    let snap = vault.export_snapshot(&backup_key, 1, suite, 10_010, &mut rng)?;

    // Backward wall-clock jump: restore_now = 500 (< sent_at = 10_000 and < read_at = 10_010).
    // Must NOT underflow or prematurely purge any message!
    let (mut restored_back, rep_back) = VaultCompartment::import_snapshot(
        &snap,
        &backup_key,
        SecretKey::from_bytes([0xE3u8; 32]),
        1,
        500,
        &mut rng,
    )?;
    assert_eq!(rep_back.restored_count, 5);
    assert_eq!(rep_back.purged_on_restore, 0);

    // Non-monotonic mark_read STILL fails closed AFTER restore!
    assert_eq!(
        restored_back.mark_read(&id_normal, 9_999),
        Err(CommsError::InvalidRetentionPolicy)
    );
    // Once clock recovers to 10_040, id_read expires cleanly while id_normal survives until 10_060!
    assert_eq!(
        restored_back.read_message(&id_read, 10_040),
        Err(CommsError::MessageExpired)
    );
    assert_eq!(
        restored_back.read_message(&id_normal, 10_059)?.as_slice(),
        b"normal-after-send"
    );
    assert_eq!(
        restored_back.read_message(&id_normal, 10_060),
        Err(CommsError::MessageExpired)
    );

    // Restore at restore_now = u64::MAX:
    // - id_normal, id_read, id_max_exact expire (3 purged)
    // - id_max_live (elapsed 5 < 10) and id_max_sent (elapsed 0 < 1) MUST survive (2 restored)!
    let (mut restored_max, rep_max) = VaultCompartment::import_snapshot(
        &snap,
        &backup_key,
        SecretKey::from_bytes([0xE4u8; 32]),
        1,
        u64::MAX,
        &mut rng,
    )?;
    assert_eq!(rep_max.purged_on_restore, 3);
    assert_eq!(rep_max.restored_count, 2);
    assert_eq!(
        restored_max
            .read_message(&id_max_live, u64::MAX)?
            .as_slice(),
        b"u64-max-minus-5-survives"
    );
    assert_eq!(
        restored_max
            .read_message(&id_max_sent, u64::MAX)?
            .as_slice(),
        b"u64-max-sent-survives"
    );

    // 2. OfflineQueue backward wall-clock jump & u64::MAX boundaries + clock-independent FsSession ratcheting.
    let (mut alice, mut bob, mut a_rng, mut b_rng) = establish_fs_pair(suite, 0x50)?;
    let mut queue = OfflineQueue::new(8);

    let q_live = alice.encrypt(
        b"queue-u64-max-live",
        RetentionPolicy::AfterSend { ttl_secs: 10 },
        u64::MAX - 5,
        None,
        &mut a_rng,
    )?;
    let q_exp = alice.encrypt(
        b"queue-u64-max-exp",
        RetentionPolicy::AfterSend { ttl_secs: 10 },
        u64::MAX - 10,
        None,
        &mut a_rng,
    )?;
    let q_back = alice.encrypt(
        b"queue-backward-clock-ok",
        RetentionPolicy::AfterSend { ttl_secs: 5 },
        10_000,
        None,
        &mut a_rng,
    )?;

    queue.enqueue_ratchet(MessageId([0x61u8; 16]), q_live, u64::MAX - 5)?;
    queue.enqueue_ratchet(MessageId([0x62u8; 16]), q_exp, u64::MAX - 10)?;
    queue.enqueue_ratchet(MessageId([0x63u8; 16]), q_back, 10_000)?;

    // Backward wall-clock jump (now = 0) prunes NOTHING.
    assert_eq!(queue.prune_expired(0), 0);
    assert_eq!(queue.len(), 3);

    // At now = u64::MAX: q_exp and q_back expire (2 pruned), q_live survives (1 left)!
    assert_eq!(queue.prune_expired(u64::MAX), 2);
    assert_eq!(queue.len(), 1);
    let survivor = queue
        .pop_next_deliverable(u64::MAX)
        .ok_or(CommsError::MessageNotFound)?;
    if let QueuedPayload::Ratchet(ref msg) = survivor.payload {
        assert_eq!(bob.decrypt(msg)?.as_slice(), b"queue-u64-max-live");
    } else {
        return Err(CommsError::InvalidHeader);
    }

    // Prove FsSession DH ratcheting and bidirectional messaging operate 100% independently of wall clock.
    for epoch_round in 0u64..4 {
        let reply = bob.encrypt(
            format!("bob-clock-free-{epoch_round}").as_bytes(),
            RetentionPolicy::AfterSend { ttl_secs: 1 },
            epoch_round,
            Some(32),
            &mut b_rng,
        )?;
        assert_eq!(
            alice.decrypt(&reply)?.as_slice(),
            format!("bob-clock-free-{epoch_round}").as_bytes()
        );
        let follow = alice.encrypt(
            format!("alice-clock-free-{epoch_round}").as_bytes(),
            RetentionPolicy::AfterRead { ttl_secs: 1 },
            u64::MAX - epoch_round,
            Some(64),
            &mut a_rng,
        )?;
        assert_eq!(
            bob.decrypt(&follow)?.as_slice(),
            format!("alice-clock-free-{epoch_round}").as_bytes()
        );
    }
    Ok(())
}

#[test]
fn offline_queue_rejects_mismatched_sent_at_and_blocks_expiry_bypass() -> Result<(), CommsError> {
    let (mut alice, mut bob, mut a_rng, _b_rng) =
        establish_fs_pair(CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp, 0x71)?;
    let mut queue = OfflineQueue::new(8);

    let authentic = alice.encrypt(
        b"after-send-authentic-ts",
        RetentionPolicy::AfterSend { ttl_secs: 60 },
        1_000,
        Some(64),
        &mut a_rng,
    )?;

    // Attempt 1: Relay wraps authentic payload in QueuedEnvelope with forged sent_at = u64::MAX.
    assert_eq!(
        queue.enqueue(QueuedEnvelope {
            id: MessageId([0xC1u8; 16]),
            payload: QueuedPayload::Ratchet(authentic.clone()),
            retention: authentic.header.retention,
            sent_at: u64::MAX,
        }),
        Err(CommsError::InvalidHeader)
    );
    assert!(queue.is_empty());

    // Attempt 2: Relay passes forged sent_at = 0 via enqueue_ratchet to trigger premature drop.
    assert_eq!(
        queue.enqueue_ratchet(MessageId([0xC2u8; 16]), authentic.clone(), 0),
        Err(CommsError::InvalidHeader)
    );
    assert!(queue.is_empty());

    // Attempt 3: Relay rewrites BOTH header.sent_at and envelope.sent_at to u64::MAX to pass queue
    // admission -> recipient AEAD verification MUST still fail closed!
    let mut tampered = authentic.clone();
    tampered.header.sent_at = u64::MAX;
    queue.enqueue_ratchet(MessageId([0xC3u8; 16]), tampered, u64::MAX)?;
    let popped_tampered = queue
        .pop_next_deliverable(5_000)
        .ok_or(CommsError::MessageNotFound)?;
    if let QueuedPayload::Ratchet(ref msg) = popped_tampered.payload {
        assert_eq!(bob.decrypt(msg), Err(CommsError::AuthenticationFailed));
    } else {
        return Err(CommsError::InvalidHeader);
    }

    // Matching authentic sent_at succeeds and decrypts cleanly.
    queue.enqueue_ratchet(MessageId([0xC4u8; 16]), authentic, 1_000)?;
    let delivered = queue
        .pop_next_deliverable(1_059)
        .ok_or(CommsError::MessageNotFound)?;
    if let QueuedPayload::Ratchet(ref msg) = delivered.payload {
        assert_eq!(bob.decrypt(msg)?.as_slice(), b"after-send-authentic-ts");
    } else {
        return Err(CommsError::InvalidHeader);
    }

    // Same mismatch rejection for StaticPskMessage.
    let psk_policy = SuitePolicy::with_non_forward_secret_opt_in(vec![
        CommSuite::StaticPskXChaCha20Poly1305V0Exp,
    ])?;
    let mut s_alice = StaticPskSession::new(
        &psk_policy,
        b"psk-sent-at-q".to_vec(),
        b"alice".to_vec(),
        SecretKey::from_bytes([0x7Bu8; 32]),
        &mut a_rng,
    )?;
    let psk_msg = s_alice.encrypt(
        b"psk-q-ts",
        RetentionPolicy::AfterSend { ttl_secs: 30 },
        2_000,
        None,
    )?;
    assert_eq!(
        queue.enqueue_static_psk(MessageId([0xC5u8; 16]), psk_msg.clone(), u64::MAX),
        Err(CommsError::InvalidHeader)
    );
    assert_eq!(
        queue.enqueue_static_psk(MessageId([0xC6u8; 16]), psk_msg, 0),
        Err(CommsError::InvalidHeader)
    );
    Ok(())
}

#[test]
fn offline_queue_rejects_oversized_ciphertext_and_enforces_max_total_bytes()
-> Result<(), CommsError> {
    use cipherrep_comms::aead::{MAX_PADDING_BLOCK_SIZE, MAX_PLAINTEXT_LEN};
    let (mut alice, _bob, mut a_rng, _b_rng) =
        establish_fs_pair(CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp, 0x79)?;

    let suite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;
    let max_ct = MAX_PLAINTEXT_LEN + MAX_PADDING_BLOCK_SIZE + suite.tag_len();

    // 1. Oversized ciphertext (1 byte above MAX_PLAINTEXT_LEN + MAX_PADDING_BLOCK_SIZE + tag_len)
    //    MUST be rejected fail-closed with PlaintextTooLarge!
    let mut oversized = alice.encrypt(
        b"seed",
        RetentionPolicy::AfterSend { ttl_secs: 60 },
        1_000,
        None,
        &mut a_rng,
    )?;
    oversized.ciphertext = vec![0x5Au8; max_ct + 1];
    let mut big_q = OfflineQueue::with_limits(8, max_ct.saturating_mul(2));
    assert_eq!(
        big_q.enqueue_ratchet(MessageId([0xD1u8; 16]), oversized, 1_000),
        Err(CommsError::PlaintextTooLarge)
    );
    assert_eq!(big_q.len(), 0);
    assert_eq!(big_q.current_total_bytes(), 0);

    // 2. Total byte cap (max_total_bytes) enforced independently of entry count!
    //    Each 64-byte padded message has ciphertext length = 64 + 16 = 80 bytes, and the 5-byte
    //    sender ID counts as well.
    let m1 = alice.encrypt(
        b"msg-one",
        RetentionPolicy::AfterSend { ttl_secs: 30 },
        1_000,
        Some(64),
        &mut a_rng,
    )?;
    let m2 = alice.encrypt(
        b"msg-two",
        RetentionPolicy::NoExpiry,
        1_000,
        Some(64),
        &mut a_rng,
    )?;
    let m3 = alice.encrypt(
        b"msg-three",
        RetentionPolicy::NoExpiry,
        1_000,
        Some(64),
        &mut a_rng,
    )?;
    assert_eq!(m1.ciphertext.len(), 80);

    // Zero byte budget always rejects with QueueFull.
    let mut zero_bytes_q = OfflineQueue::with_limits(8, 0);
    assert_eq!(
        zero_bytes_q.enqueue_ratchet(MessageId([0xD2u8; 16]), m1.clone(), 1_000),
        Err(CommsError::QueueFull)
    );

    // Budget = 128 bytes: fits m1 (85 B) but rejects m2 (85 + 85 = 170 B > 128 B).
    let mut bounded = OfflineQueue::with_limits(10, 128);
    assert_eq!(bounded.max_total_bytes(), 128);
    assert_eq!(bounded.current_total_bytes(), 0);

    let id1 = MessageId([0xD3u8; 16]);
    let id2 = MessageId([0xD4u8; 16]);
    let id3 = MessageId([0xD5u8; 16]);
    bounded.enqueue_ratchet(id1, m1.clone(), 1_000)?;
    assert_eq!(bounded.current_total_bytes(), 85);

    // Duplicate ID still reports DuplicateMessageId even when bytes would exceed budget.
    assert_eq!(
        bounded.enqueue_ratchet(id1, m1, 1_000),
        Err(CommsError::DuplicateMessageId)
    );
    // New envelope exceeding byte budget fails with QueueFull without mutating byte accounting.
    assert_eq!(
        bounded.enqueue_ratchet(id2, m2.clone(), 1_000),
        Err(CommsError::QueueFull)
    );
    assert_eq!(bounded.len(), 1);
    assert_eq!(bounded.current_total_bytes(), 85);

    // Pruning expired m1 reclaims its 85 bytes -> m2 now fits!
    assert_eq!(bounded.prune_expired(1_030), 1);
    assert_eq!(bounded.current_total_bytes(), 0);
    bounded.enqueue_ratchet(id2, m2, 1_000)?;
    assert_eq!(bounded.current_total_bytes(), 85);

    // Popping m2 reclaims its 85 bytes -> m3 now fits!
    let popped = bounded
        .pop_next_deliverable(1_030)
        .ok_or(CommsError::MessageNotFound)?;
    assert_eq!(popped.id, id2);
    assert_eq!(bounded.current_total_bytes(), 0);
    drop(popped);

    bounded.enqueue_ratchet(id3, m3, 1_000)?;
    assert_eq!(bounded.current_total_bytes(), 85);
    Ok(())
}

const SNAPSHOT_SUITE: CommSuite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;

#[test]
fn restore_keeps_first_read_time_and_does_not_revive_expired_read_messages()
-> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0xC1; 32]);
    let backup_key = SecretKey::from_bytes([0xC2; 32]);
    let mut vault = VaultCompartment::new(SecretKey::from_bytes([0xC3; 32]), &mut rng)?;
    let id = MessageId([0x01; 16]);
    let unread = MessageId([0x02; 16]);
    for id in [id, unread] {
        vault.store_message(
            id,
            b"burn",
            RetentionPolicy::AfterRead { ttl_secs: 10 },
            1_000,
            None,
        )?;
    }
    let snap = vault.export_snapshot(&backup_key, 1, SNAPSHOT_SUITE, 1_000, &mut rng)?;

    // Still stored: the restore keeps read_at = 1001 and with it the deadline of 1011.
    vault.mark_read(&id, 1_001)?;
    let report = vault.restore_messages_from_snapshot(&snap, &backup_key, 1, 1_005)?;
    assert_eq!((report.restored_count, report.purged_on_restore), (2, 0));
    assert_eq!(vault.read_message(&id, 1_010)?.as_slice(), b"burn");
    // A later read cannot move the deadline either.
    vault.mark_read(&id, 1_009)?;
    assert_eq!(
        vault.read_message(&id, 1_011),
        Err(CommsError::MessageExpired)
    );

    // Already expired and removed: the snapshot copy is purged again, now and on a second restore.
    for now in [1_012, 1_013] {
        let report = vault.restore_messages_from_snapshot(&snap, &backup_key, 1, now)?;
        assert_eq!((report.restored_count, report.purged_on_restore), (1, 1));
        assert_eq!(
            vault.read_message(&id, now),
            Err(CommsError::MessageNotFound)
        );
        assert_eq!(vault.read_message(&unread, now)?.as_slice(), b"burn");
    }

    // A different message that reuses the ID is not affected by the old read time.
    let mut other = VaultCompartment::new(SecretKey::from_bytes([0xC4; 32]), &mut rng)?;
    other.store_message(
        id,
        b"new message",
        RetentionPolicy::AfterRead { ttl_secs: 10 },
        2_000,
        None,
    )?;
    let newer = other.export_snapshot(&backup_key, 2, SNAPSHOT_SUITE, 2_000, &mut rng)?;
    vault.restore_messages_from_snapshot(&newer, &backup_key, 2, 2_000)?;
    assert_eq!(vault.read_message(&id, 9_000)?.as_slice(), b"new message");
    Ok(())
}

#[test]
fn vault_snapshot_length_does_not_reveal_padded_plaintext_length_or_read_state()
-> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0xC5; 32]);
    let backup_key = SecretKey::from_bytes([0xC6; 32]);
    let id = MessageId([0x01; 16]);
    let mut lengths = Vec::new();
    for len in [2usize, 3, 200] {
        let body = vec![0x61u8; len];
        let mut vault = VaultCompartment::new(SecretKey::from_bytes([0xC7; 32]), &mut rng)?;
        vault.store_message(
            id,
            &body,
            RetentionPolicy::AfterRead { ttl_secs: 500 },
            1_000,
            Some(256),
        )?;
        let unread = vault.export_snapshot(&backup_key, 1, SNAPSHOT_SUITE, 1_000, &mut rng)?;
        vault.mark_read(&id, 1_001)?;
        let read = vault.export_snapshot(&backup_key, 2, SNAPSHOT_SUITE, 1_002, &mut rng)?;
        lengths.extend([unread.ciphertext.len(), read.ciphertext.len()]);

        let (mut restored, _) = VaultCompartment::import_snapshot(
            &read,
            &backup_key,
            SecretKey::from_bytes([0xC8; 32]),
            2,
            1_002,
            &mut rng,
        )?;
        assert_eq!(restored.read_message(&id, 1_003)?.as_slice(), body);
    }
    lengths.dedup();
    assert_eq!(lengths.len(), 1, "{lengths:?}");
    Ok(())
}

fn evidence(id: u32, domain_len: usize, payload_len: usize) -> ReputationEvidenceRecord {
    let mut evidence_id = [0u8; 16];
    for (slot, byte) in evidence_id.iter_mut().zip(id.to_be_bytes()) {
        *slot = byte;
    }
    ReputationEvidenceRecord {
        evidence_id: EvidenceId(evidence_id),
        recorded_at: 1_000,
        domain_id: "d".repeat(domain_len),
        payload_digest: [0x11; 32],
        opaque_payload: vec![0x22; payload_len],
    }
}

#[test]
fn vault_refuses_messages_that_would_block_later_exports() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0xC9; 32]);
    let backup_key = SecretKey::from_bytes([0xCA; 32]);
    let mut vault = VaultCompartment::new(SecretKey::from_bytes([0xCB; 32]), &mut rng)?;
    let id = |n: u8| MessageId([n; 16]);
    // Fixed fields of one NoExpiry record without padding, and the payload header.
    let overhead = 16 + 8 + 9 + 1 + 1 + 1 + 4;
    let capacity = MAX_SNAPSHOT_PAYLOAD_LEN - 16;

    let largest = vec![0x33u8; capacity - overhead];
    let too_large = vec![0x33u8; capacity - overhead + 1];
    assert_eq!(
        vault.store_message(id(1), &too_large, RetentionPolicy::NoExpiry, 1_000, None),
        Err(CommsError::PlaintextTooLarge)
    );
    let ttl = RetentionPolicy::AfterSend { ttl_secs: 10 };
    vault.store_message(id(2), b"short", ttl, 1_000, None)?;
    assert_eq!(
        vault.store_message(id(3), &largest, RetentionPolicy::NoExpiry, 1_000, None),
        Err(CommsError::CompartmentFull)
    );
    assert_eq!(vault.message_count(), 1);
    let small = vault.export_snapshot(&backup_key, 1, SNAPSHOT_SUITE, 1_000, &mut rng)?;

    // Purging releases the space, and a vault filled to the last byte still exports.
    vault.purge_expired(1_010);
    vault.store_message(id(3), &largest, RetentionPolicy::NoExpiry, 1_010, None)?;
    assert_eq!(
        vault.store_message(id(4), b"", RetentionPolicy::NoExpiry, 1_010, None),
        Err(CommsError::CompartmentFull)
    );
    let full = vault.export_snapshot(&backup_key, 2, SNAPSHOT_SUITE, 1_010, &mut rng)?;
    assert_eq!(full.ciphertext.len(), MAX_SNAPSHOT_PAYLOAD_LEN + 16);

    // A restore replaces the accounting along with the messages.
    vault.restore_messages_from_snapshot(&small, &backup_key, 1, 1_000)?;
    vault.store_message(id(4), b"", RetentionPolicy::NoExpiry, 1_010, None)?;
    let (mut imported, _) = VaultCompartment::import_snapshot(
        &small,
        &backup_key,
        SecretKey::from_bytes([0xCC; 32]),
        1,
        1_000,
        &mut rng,
    )?;
    for restored in [&mut vault, &mut imported] {
        assert_eq!(
            restored.store_message(id(5), &largest, RetentionPolicy::NoExpiry, 1_010, None),
            Err(CommsError::CompartmentFull)
        );
    }
    Ok(())
}

#[test]
fn removing_a_message_frees_a_full_vault() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0xD5; 32]);
    let mut vault = VaultCompartment::new(SecretKey::from_bytes([0xD7; 32]), &mut rng)?;
    vault.record_evidence(sample_evidence(1, 1_000))?;
    let id = |n: u8| MessageId([n; 16]);
    let burn = RetentionPolicy::AfterRead { ttl_secs: 10 };
    // Both messages fill the vault to the last byte, so the second one only fits if removing the first
    // released all of its space. A record has 40 bytes of fixed fields, or 48 with a TTL.
    let largest = vec![0x33u8; MAX_SNAPSHOT_PAYLOAD_LEN - 16 - 40];
    let largest_with_ttl = vec![0x33u8; largest.len() - 8];
    for (body, retention) in [
        (&largest, RetentionPolicy::NoExpiry),
        (&largest_with_ttl, burn),
    ] {
        vault.store_message(id(1), body, retention, 1_000, None)?;
        // Neither message ever expires, so nothing but a removal makes room.
        assert_eq!(vault.purge_expired(u64::MAX).purged_messages, 0);
        assert_eq!(
            vault.store_message(id(2), b"", RetentionPolicy::NoExpiry, 1_000, None),
            Err(CommsError::CompartmentFull)
        );
        vault.remove_message(&id(1))?;
        assert_eq!(
            vault.read_message(&id(1), 1_000),
            Err(CommsError::MessageNotFound)
        );
        assert_eq!(
            vault.remove_message(&id(1)),
            Err(CommsError::MessageNotFound)
        );
    }

    // Only the named message is removed.
    for n in [2, 3] {
        vault.store_message(id(n), b"small", RetentionPolicy::NoExpiry, 1_000, None)?;
    }
    vault.remove_message(&id(2))?;
    assert_eq!(vault.message_count(), 1);
    assert_eq!(vault.read_message(&id(3), 1_000)?.as_slice(), b"small");
    assert_eq!(vault.evidence_ledger().len(), 1);
    Ok(())
}

#[test]
fn restoring_does_not_revive_a_read_message_that_was_removed() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0xD8; 32]);
    let backup_key = SecretKey::from_bytes([0xD9; 32]);
    let mut vault = VaultCompartment::new(SecretKey::from_bytes([0xDA; 32]), &mut rng)?;
    let (read, unread) = (MessageId([1; 16]), MessageId([2; 16]));
    let burn = RetentionPolicy::AfterRead { ttl_secs: 100 };
    for id in [read, unread] {
        vault.store_message(id, b"burn", burn, 1_000, None)?;
    }
    let snap = vault.export_snapshot(&backup_key, 1, SNAPSHOT_SUITE, 1_000, &mut rng)?;
    vault.mark_read(&read, 1_001)?;
    vault.remove_message(&read)?;
    vault.remove_message(&unread)?;

    // Before and after the deadline of 1101, and again on a second restore.
    for now in [1_002, 1_003, 1_101] {
        let report = vault.restore_messages_from_snapshot(&snap, &backup_key, 1, now)?;
        assert_eq!((report.restored_count, report.purged_on_restore), (1, 1));
        assert!(!vault.contains_message(&read));
        // A message nobody read comes back from the backup.
        assert_eq!(vault.read_message(&unread, now)?.as_slice(), b"burn");
    }

    // Another message that uses the same ID in the meantime does not bring it back either.
    vault.remove_message(&unread)?;
    vault.store_message(read, b"unrelated", RetentionPolicy::NoExpiry, 1_004, None)?;
    let report = vault.restore_messages_from_snapshot(&snap, &backup_key, 1, 1_005)?;
    assert_eq!((report.restored_count, report.purged_on_restore), (1, 1));
    assert!(!vault.contains_message(&read));

    // If the caller stores the same message again, a restore keeps it, with its old deadline. A
    // different message with the same ID is not affected at all.
    vault.store_message(read, b"burn", burn, 1_000, None)?;
    vault.restore_messages_from_snapshot(&snap, &backup_key, 1, 1_050)?;
    assert!(vault.contains_message(&read));
    assert_eq!(
        vault.read_message(&read, 1_101),
        Err(CommsError::MessageExpired)
    );
    let mut other = VaultCompartment::new(SecretKey::from_bytes([0xDB; 32]), &mut rng)?;
    other.store_message(read, b"new message", burn, 2_000, None)?;
    let newer = other.export_snapshot(&backup_key, 2, SNAPSHOT_SUITE, 2_000, &mut rng)?;
    vault.restore_messages_from_snapshot(&newer, &backup_key, 2, 2_000)?;
    assert_eq!(vault.read_message(&read, 9_000)?.as_slice(), b"new message");
    Ok(())
}

#[test]
fn evidence_ledger_refuses_records_that_would_block_later_exports() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0xCD; 32]);
    let backup_key = SecretKey::from_bytes([0xCE; 32]);
    let mut ledger = EvidenceLedger::default();
    ledger.append(evidence(0, 8, 8))?;

    assert_eq!(
        ledger.append(evidence(1, 65_537, 8)),
        Err(CommsError::PlaintextTooLarge)
    );
    assert_eq!(
        ledger.append(evidence(1, 8, MAX_SNAPSHOT_PAYLOAD_LEN)),
        Err(CommsError::PlaintextTooLarge)
    );
    for n in 1..=15 {
        ledger.append(evidence(n, 65_536, 1 << 20))?;
    }
    assert_eq!(
        ledger.append(evidence(16, 8, 1 << 20)),
        Err(CommsError::CompartmentFull)
    );
    assert_eq!(
        ledger.append(evidence(0, 65_537, 8)),
        Err(CommsError::EvidenceImmutabilityViolation)
    );
    assert_eq!(ledger.len(), 16);

    let snap = ledger.export_snapshot(&backup_key, 1, SNAPSHOT_SUITE, &mut rng)?;
    let (mut restored, _) = EvidenceLedger::import_snapshot(&snap, &backup_key, 1, 16)?;
    assert_eq!(restored.len(), 16);
    assert_eq!(
        restored.append(evidence(16, 8, 1 << 20)),
        Err(CommsError::CompartmentFull)
    );
    Ok(())
}

#[test]
fn compartments_refuse_more_records_than_one_snapshot_holds() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0xCF; 32]);
    let backup_key = SecretKey::from_bytes([0xD0; 32]);
    let count = u32::try_from(MAX_SNAPSHOT_RECORDS).map_err(|_| CommsError::InvalidSnapshot)?;
    let mut ledger = EvidenceLedger::default();
    for n in 0..count {
        ledger.append(evidence(n, 1, 0))?;
    }
    assert_eq!(
        ledger.append(evidence(count, 1, 0)),
        Err(CommsError::CompartmentFull)
    );
    ledger.export_snapshot(&backup_key, 1, SNAPSHOT_SUITE, &mut rng)?;

    let mut vault = VaultCompartment::new(SecretKey::from_bytes([0xD1; 32]), &mut rng)?;
    let mut store = |n: u32| {
        let id = MessageId(evidence(n, 0, 0).evidence_id.0);
        vault.store_message(id, b"", RetentionPolicy::NoExpiry, 1_000, None)
    };
    for n in 0..count {
        store(n)?;
    }
    assert_eq!(store(count), Err(CommsError::CompartmentFull));
    vault.export_snapshot(&backup_key, 1, SNAPSHOT_SUITE, 1_000, &mut rng)?;
    Ok(())
}

#[test]
fn version_0_snapshots_are_rejected() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0xD2; 32]);
    let backup_key = SecretKey::from_bytes([0xD3; 32]);
    let mut vault = VaultCompartment::new(SecretKey::from_bytes([0xD4; 32]), &mut rng)?;
    let mut old = vault.export_snapshot(&backup_key, 1, SNAPSHOT_SUITE, 1_000, &mut rng)?;
    old.protocol_version = 0;
    assert_eq!(
        vault.restore_messages_from_snapshot(&old, &backup_key, 1, 1_000),
        Err(CommsError::UnsupportedProtocolVersion)
    );
    let mut old_evidence =
        EvidenceLedger::default().export_snapshot(&backup_key, 1, SNAPSHOT_SUITE, &mut rng)?;
    old_evidence.protocol_version = 0;
    assert_eq!(
        EvidenceLedger::import_snapshot(&old_evidence, &backup_key, 1, 0).err(),
        Some(CommsError::UnsupportedProtocolVersion)
    );
    Ok(())
}

#[test]
fn offline_queue_counts_sender_id_and_rejects_undeliverable_metadata() -> Result<(), CommsError> {
    let (mut alice, _bob, mut rng, _) = establish_fs_pair(SNAPSHOT_SUITE, 0x7D)?;
    let base = alice.encrypt(b"", RetentionPolicy::NoExpiry, 1_000, None, &mut rng)?;
    let with = |sender_len: usize, padding: Option<u32>| {
        let mut msg = base.clone();
        msg.header.sender_id = vec![0x61; sender_len];
        msg.header.padding_block_size = padding;
        msg
    };
    let mut queue = OfflineQueue::with_limits(4, 1_024);
    let id = |n: u8| MessageId([n; 16]);
    assert_eq!(
        queue.enqueue_ratchet(id(1), with(65_537, None), 1_000),
        Err(CommsError::PlaintextTooLarge)
    );
    assert_eq!(
        queue.enqueue_ratchet(id(1), with(5, Some(7)), 1_000),
        Err(CommsError::InvalidBlockSize)
    );
    // The 16-byte tag and the sender ID share the budget.
    assert_eq!(
        queue.enqueue_ratchet(id(1), with(1_009, None), 1_000),
        Err(CommsError::QueueFull)
    );
    queue.enqueue_ratchet(id(1), with(1_008, None), 1_000)?;
    assert_eq!(queue.current_total_bytes(), 1_024);
    assert!(queue.pop_next_deliverable(1_000).is_some());
    assert_eq!(queue.current_total_bytes(), 0);

    let mut psk = StaticPskSession::new(
        &SuitePolicy::with_non_forward_secret_opt_in(vec![
            CommSuite::StaticPskXChaCha20Poly1305V0Exp,
        ])?,
        b"conv".to_vec(),
        b"alice".to_vec(),
        SecretKey::from_bytes([0x7E; 32]),
        &mut rng,
    )?;
    let mut msg = psk.encrypt(b"", RetentionPolicy::NoExpiry, 1_000, None)?;
    msg.sender_id = vec![0x61; 65_537];
    assert_eq!(
        queue.enqueue_static_psk(id(2), msg, 1_000),
        Err(CommsError::PlaintextTooLarge)
    );
    Ok(())
}

const TTL: RetentionPolicy = RetentionPolicy::AfterSend { ttl_secs: 10 };
const KEEP: RetentionPolicy = RetentionPolicy::NoExpiry;

/// Alice's session together with the queue that carries its messages.
struct QueuedSender {
    session: FsSession,
    rng: DeterministicTestRng,
    queue: OfflineQueue,
    next_id: u64,
}

impl QueuedSender {
    fn new(session: FsSession, rng: DeterministicTestRng) -> Self {
        Self {
            session,
            rng,
            queue: OfflineQueue::default(),
            next_id: 0,
        }
    }

    fn encrypt(
        &mut self,
        retention: RetentionPolicy,
        now: u64,
    ) -> Result<RatchetMessage, CommsError> {
        self.session
            .encrypt(b"message", retention, now, None, &mut self.rng)
    }

    /// The documented check before an explicit DH step.
    fn may_step(&self) -> bool {
        self.queue
            .peer_reaches_current_epoch(self.session.send_epoch())
    }

    /// Encrypts one message and offers it to the queue.
    fn send(&mut self, retention: RetentionPolicy, now: u64) -> Result<(), CommsError> {
        let message = self.encrypt(retention, now)?;
        let mut id = [0u8; 16];
        for (slot, byte) in id.iter_mut().zip(self.next_id.to_be_bytes()) {
            *slot = byte;
        }
        self.next_id += 1;
        self.queue.enqueue_ratchet(MessageId(id), message, now)
    }
}

fn receive(bob: &mut FsSession, envelope: &QueuedEnvelope) -> Result<(), CommsError> {
    match &envelope.payload {
        QueuedPayload::Ratchet(message) => bob.decrypt(message).map(|_| ()),
        QueuedPayload::StaticPsk(_) => Err(CommsError::UnsupportedSuite),
    }
}

#[test]
fn pruning_any_number_of_expired_envelopes_keeps_an_anchored_session_usable()
-> Result<(), CommsError> {
    let (alice, mut bob, a_rng, mut b_rng) = establish_fs_pair(SNAPSHOT_SUITE, 0x81)?;
    let mut alice = QueuedSender::new(alice, a_rng);

    let mut anchors = 0;
    for _ in 0..4 {
        for _ in 0..MAX_EXPIRING_RATCHET_GAP {
            assert!(!alice.queue.ratchet_anchor_required());
            alice.send(TTL, 1_000)?;
        }
        // The caller did not check first, so this message is lost, but the session is not.
        assert!(alice.queue.ratchet_anchor_required());
        assert_eq!(
            alice.send(TTL, 1_000),
            Err(CommsError::RatchetAnchorRequired)
        );
        alice.send(KEEP, 1_000)?;
        anchors += 1;
    }
    let pruned = alice.queue.prune_expired(1_010);
    assert_eq!(pruned, 4 * MAX_EXPIRING_RATCHET_GAP);
    assert!(pruned > MAX_SKIPPED_KEYS);
    assert!(!alice.queue.session_reset_required());

    for _ in 0..anchors {
        let envelope = alice
            .queue
            .pop_next_deliverable(1_010)
            .ok_or(CommsError::MessageNotFound)?;
        receive(&mut bob, &envelope)?;
    }
    // Both directions still work, including the DH step that follows Bob's reply.
    let reply = bob.encrypt(b"reply", KEEP, 1_011, None, &mut b_rng)?;
    alice.session.decrypt(&reply)?;
    let live = alice.encrypt(KEEP, 1_012)?;
    bob.decrypt(&live)?;
    Ok(())
}

#[test]
fn queue_signals_when_pruning_exceeds_what_the_peer_can_skip() -> Result<(), CommsError> {
    let (alice, mut bob, a_rng, mut b_rng) = establish_fs_pair(SNAPSHOT_SUITE, 0x82)?;
    let mut alice = QueuedSender::new(alice, a_rng);

    // The caller ignores every refusal and drops the refused messages.
    for n in 0..=MAX_SKIPPED_KEYS {
        let expected = if n < MAX_EXPIRING_RATCHET_GAP {
            Ok(())
        } else {
            Err(CommsError::RatchetAnchorRequired)
        };
        assert_eq!(alice.send(TTL, 1_000), expected);
    }
    // The queued envelopes would still bridge the gap, so nothing is lost until they expire.
    assert!(!alice.queue.session_reset_required());
    assert!(alice.queue.pop_next_deliverable(1_010).is_none());
    assert!(alice.queue.session_reset_required());

    let live = alice.encrypt(KEEP, 1_011)?;
    assert_eq!(bob.decrypt(&live), Err(CommsError::TooManySkippedMessages));
    assert_eq!(
        alice.send(KEEP, 1_011),
        Err(CommsError::SessionResetRequired)
    );

    // Static PSK messages are independent of the ratchet and stay queued through the reset.
    let mut psk = StaticPskSession::new(
        &SuitePolicy::with_non_forward_secret_opt_in(vec![
            CommSuite::StaticPskXChaCha20Poly1305V0Exp,
        ])?,
        b"conv".to_vec(),
        b"alice".to_vec(),
        SecretKey::from_bytes([0x83; 32]),
        &mut b_rng,
    )?;
    let independent = psk.encrypt(b"psk", KEEP, 1_011, None)?;
    alice
        .queue
        .enqueue_static_psk(MessageId([0xFF; 16]), independent, 1_011)?;

    let (new_session, mut bob, _, _) = establish_fs_pair(SNAPSHOT_SUITE, 0x84)?;
    alice.session = new_session;
    assert_eq!(alice.queue.discard_ratchet_session(), 0);
    assert_eq!(alice.queue.len(), 1);
    assert!(!alice.queue.session_reset_required());
    alice.send(KEEP, 1_012)?;
    assert!(alice.queue.pop_next_deliverable(1_012).is_some());
    let envelope = alice
        .queue
        .pop_next_deliverable(1_012)
        .ok_or(CommsError::MessageNotFound)?;
    receive(&mut bob, &envelope)
}

#[test]
fn queue_signals_when_a_whole_dh_epoch_is_pruned() -> Result<(), CommsError> {
    // Without an anchor in the middle epoch the peer never sees its DH key.
    let (alice, mut bob, a_rng, mut b_rng) = establish_fs_pair(SNAPSHOT_SUITE, 0x85)?;
    let mut alice = QueuedSender::new(alice, a_rng);
    assert!(!alice.may_step());
    let first = alice.encrypt(KEEP, 1_000)?;
    bob.decrypt(&first)?;
    alice.session.ratchet_dh_step(&mut alice.rng)?;
    alice.send(TTL, 1_000)?;
    assert!(!alice.may_step());
    assert_eq!(alice.queue.prune_expired(1_010), 1);
    // One lost message is fine by itself; the step out of its epoch is not.
    assert!(!alice.queue.session_reset_required());
    alice.session.ratchet_dh_step(&mut alice.rng)?;
    let live = alice.encrypt(KEEP, 1_010)?;
    assert_eq!(bob.decrypt(&live), Err(CommsError::AuthenticationFailed));
    let reply = bob.encrypt(b"reply", KEEP, 1_010, None, &mut b_rng)?;
    assert_eq!(
        alice.session.decrypt(&reply),
        Err(CommsError::AuthenticationFailed)
    );
    assert_eq!(
        alice
            .queue
            .enqueue_ratchet(MessageId([0xFE; 16]), live, 1_010),
        Err(CommsError::SessionResetRequired)
    );
    assert!(alice.queue.session_reset_required());

    // The same steps with an anchor before the second DH step.
    let (alice, mut bob, a_rng, _) = establish_fs_pair(SNAPSHOT_SUITE, 0x86)?;
    let mut alice = QueuedSender::new(alice, a_rng);
    let first = alice.encrypt(KEEP, 1_000)?;
    bob.decrypt(&first)?;
    alice.session.ratchet_dh_step(&mut alice.rng)?;
    alice.send(TTL, 1_000)?;
    alice.send(KEEP, 1_000)?;
    assert!(alice.may_step());
    alice.session.ratchet_dh_step(&mut alice.rng)?;
    alice.send(TTL, 1_000)?;
    alice.send(KEEP, 1_000)?;
    assert_eq!(alice.queue.prune_expired(1_010), 2);
    assert!(!alice.queue.session_reset_required());
    while let Some(envelope) = alice.queue.pop_next_deliverable(1_010) {
        receive(&mut bob, &envelope)?;
    }
    let live = alice.encrypt(KEEP, 1_011)?;
    bob.decrypt(&live)?;
    Ok(())
}

#[test]
fn queue_counts_refused_messages_as_lost_and_unseen_ones_as_delivered() -> Result<(), CommsError> {
    let (alice, mut bob, a_rng, _) = establish_fs_pair(SNAPSHOT_SUITE, 0x87)?;
    let mut alice = QueuedSender::new(alice, a_rng);
    alice.queue = OfflineQueue::new(1);

    // Sent while online, without the queue.
    alice.send(KEEP, 1_000)?;
    let queued = alice
        .queue
        .pop_next_deliverable(1_000)
        .ok_or(CommsError::MessageNotFound)?;
    receive(&mut bob, &queued)?;
    for _ in 0..2 * MAX_SKIPPED_KEYS {
        let direct = alice.encrypt(KEEP, 1_000)?;
        bob.decrypt(&direct)?;
    }
    alice.send(KEEP, 1_000)?;
    assert!(!alice.queue.session_reset_required());

    // Offline with a full queue: the peer can skip 64 refused messages, but not 65.
    for _ in 0..MAX_SKIPPED_KEYS {
        assert_eq!(alice.send(KEEP, 1_000), Err(CommsError::QueueFull));
    }
    let mut last = alice.encrypt(KEEP, 1_000)?;
    assert_eq!(
        alice
            .queue
            .enqueue_ratchet(MessageId([0xFD; 16]), last, 1_000),
        Err(CommsError::QueueFull)
    );
    assert_eq!(
        alice.send(KEEP, 1_000),
        Err(CommsError::SessionResetRequired)
    );
    let queued = alice
        .queue
        .pop_next_deliverable(1_000)
        .ok_or(CommsError::MessageNotFound)?;
    receive(&mut bob, &queued)?;
    last = alice.encrypt(KEEP, 1_000)?;
    assert_eq!(bob.decrypt(&last), Err(CommsError::TooManySkippedMessages));
    Ok(())
}

/// Runs random traffic through the queue and compares its verdict with a real receiver.
#[test]
fn queue_reset_signal_matches_a_real_receiver() -> Result<(), CommsError> {
    use rand_core::RngCore;

    let mut resets = 0;
    let mut survivors = 0;
    for seed in 0..24u8 {
        let (alice, mut bob, a_rng, mut b_rng) = establish_fs_pair(SNAPSHOT_SUITE, seed)?;
        let mut alice = QueuedSender::new(alice, a_rng);
        let mut dice = DeterministicTestRng::from_seed([seed ^ 0xA5; 32]);
        // Half of the callers follow the documented rules, the others ignore them.
        let careful = seed.is_multiple_of(2);
        let mut now = 1_000u64;
        for _ in 0..600 {
            let action = dice.next_u32() % 100;
            match action {
                0..=69 | 95..=97 => {
                    if action >= 95 {
                        if careful && !alice.may_step() {
                            continue;
                        }
                        alice.session.ratchet_dh_step(&mut alice.rng)?;
                    }
                    let must_keep = careful && alice.queue.ratchet_anchor_required();
                    let retention = if must_keep || dice.next_u32().is_multiple_of(100) {
                        KEEP
                    } else {
                        RetentionPolicy::AfterSend {
                            ttl_secs: 1 + u64::from(dice.next_u32() % 40),
                        }
                    };
                    match alice.send(retention, now) {
                        Ok(()) => {}
                        Err(CommsError::RatchetAnchorRequired) if !careful => {}
                        Err(CommsError::SessionResetRequired) if !careful => break,
                        Err(other) => return Err(other),
                    }
                }
                70..=89 => now += u64::from(dice.next_u32() % 8),
                90..=91 => {
                    alice.queue.prune_expired(now);
                }
                92..=94 => {
                    if let Some(envelope) = alice.queue.pop_next_deliverable(now)
                        && !alice.queue.session_reset_required()
                    {
                        receive(&mut bob, &envelope)?;
                    }
                }
                _ => {
                    // A reply that starts a new epoch on both sides, once Bob has caught up.
                    if alice.queue.is_empty()
                        && !alice.queue.session_reset_required()
                        && bob.recv_epoch() == alice.session.send_epoch()
                    {
                        let reply = bob.encrypt(b"reply", KEEP, now, None, &mut b_rng)?;
                        alice.session.decrypt(&reply)?;
                    }
                }
            }
            if alice.queue.session_reset_required() {
                break;
            }
        }

        let reset = alice.queue.session_reset_required();
        assert!(!(careful && reset), "seed {seed}");
        while let Some(envelope) = alice.queue.pop_next_deliverable(now) {
            let received = receive(&mut bob, &envelope);
            assert!(reset || received.is_ok(), "seed {seed}: {received:?}");
        }
        let live = alice.encrypt(KEEP, now)?;
        assert_eq!(bob.decrypt(&live).is_err(), reset, "seed {seed}");
        if reset {
            resets += 1;
        } else {
            survivors += 1;
        }
    }
    // Both outcomes have to occur for the comparison to mean anything.
    println!("{resets} resets, {survivors} survivors");
    assert!(resets >= 6 && survivors >= 12);
    Ok(())
}

/// Delivers everything that is still queued and returns how many messages the peer rejected.
fn deliver_all(alice: &mut QueuedSender, bob: &mut FsSession, now: u64) -> usize {
    core::iter::from_fn(|| alice.queue.pop_next_deliverable(now))
        .filter(|envelope| receive(bob, envelope).is_err())
        .count()
}

#[test]
fn queueing_an_undelivered_envelope_again_does_not_end_the_session() -> Result<(), CommsError> {
    for backlog in [65usize, 66, 67, 100, 500] {
        let (alice, mut bob, a_rng, _) = establish_fs_pair(SNAPSHOT_SUITE, 0x91)?;
        let mut alice = QueuedSender::new(alice, a_rng);
        for _ in 0..backlog {
            alice.send(KEEP, 1_000)?;
        }
        let failed = alice
            .queue
            .pop_next_deliverable(1_000)
            .ok_or(CommsError::MessageNotFound)?;
        alice.queue.enqueue(failed)?;
        assert_eq!(alice.send(KEEP, 1_000), Ok(()), "backlog {backlog}");
        assert!(!alice.queue.session_reset_required());
        assert!(!alice.queue.ratchet_anchor_required());
        assert_eq!(alice.queue.len(), backlog + 1);
        assert_eq!(deliver_all(&mut alice, &mut bob, 1_000), 0);
    }
    Ok(())
}

#[test]
fn retrying_a_refused_message_later_does_not_end_the_session() -> Result<(), CommsError> {
    let (alice, mut bob, a_rng, _) = establish_fs_pair(SNAPSHOT_SUITE, 0x92)?;
    let mut alice = QueuedSender::new(alice, a_rng);
    alice.send(KEEP, 1_000)?;
    let refused = alice.encrypt(KEEP, 1_000)?;
    assert_eq!(
        alice
            .queue
            .enqueue_ratchet(MessageId([0; 16]), refused.clone(), 1_000),
        Err(CommsError::DuplicateMessageId)
    );
    for _ in 0..70 {
        alice.send(KEEP, 1_000)?;
    }
    alice
        .queue
        .enqueue_ratchet(MessageId([0xFC; 16]), refused, 1_000)?;
    alice.send(KEEP, 1_000)?;
    assert!(!alice.queue.session_reset_required());
    assert!(!alice.queue.ratchet_anchor_required());
    assert_eq!(deliver_all(&mut alice, &mut bob, 1_000), 0);
    Ok(())
}

#[test]
fn an_epoch_without_messages_is_not_reported_as_reached() -> Result<(), CommsError> {
    // The initiator steps before its first message, or twice in a row. In both cases the peer misses
    // an epoch and the session is over, so the check has to say so before the step.
    for messages_before in [0, 1] {
        let (alice, mut bob, a_rng, _) = establish_fs_pair(SNAPSHOT_SUITE, 0x93)?;
        let mut alice = QueuedSender::new(alice, a_rng);
        for _ in 0..messages_before {
            alice.send(KEEP, 1_000)?;
            assert!(alice.may_step());
            alice.session.ratchet_dh_step(&mut alice.rng)?;
        }
        assert!(!alice.may_step());
        alice.session.ratchet_dh_step(&mut alice.rng)?;
        assert!(!alice.may_step());
        assert_eq!(deliver_all(&mut alice, &mut bob, 1_000), 0);
        let live = alice.encrypt(KEEP, 1_000)?;
        assert!(bob.decrypt(&live).is_err());
    }

    // With a message in every epoch the session survives, whether it is still queued or not.
    let (alice, mut bob, a_rng, _) = establish_fs_pair(SNAPSHOT_SUITE, 0x94)?;
    let mut alice = QueuedSender::new(alice, a_rng);
    for epoch in 0..6 {
        alice.send(KEEP, 1_000)?;
        if epoch % 2 == 0 {
            assert_eq!(deliver_all(&mut alice, &mut bob, 1_000), 0);
        }
        assert!(alice.may_step());
        alice.session.ratchet_dh_step(&mut alice.rng)?;
        assert!(!alice.may_step());
    }
    alice.send(KEEP, 1_000)?;
    assert_eq!(deliver_all(&mut alice, &mut bob, 1_000), 0);
    Ok(())
}

fn pop(alice: &mut QueuedSender, now: u64) -> Result<QueuedEnvelope, CommsError> {
    alice
        .queue
        .pop_next_deliverable(now)
        .ok_or(CommsError::MessageNotFound)
}

#[test]
fn requeue_front_restores_the_state_before_the_pop() -> Result<(), CommsError> {
    let (alice, mut bob, a_rng, _) = establish_fs_pair(SNAPSHOT_SUITE, 0x95)?;
    let mut alice = QueuedSender::new(alice, a_rng);
    alice.queue = OfflineQueue::new(80);
    for _ in 0..80 {
        alice.send(KEEP, 1_000)?;
    }
    let bytes = alice.queue.current_total_bytes();
    for _ in 0..3 {
        let failed = pop(&mut alice, 1_000)?;
        let id = failed.id;
        assert!(!alice.queue.contains(&id));
        alice.queue.requeue_front(failed)?;
        assert!(alice.queue.contains(&id));
        assert_eq!(alice.queue.len(), 80);
        assert_eq!(alice.queue.current_total_bytes(), bytes);
    }

    // Several failures at once keep the sending order, whatever order they are handed back in.
    let mut failed = Vec::new();
    for _ in 0..70 {
        failed.push(pop(&mut alice, 1_000)?);
    }
    failed.rotate_left(33);
    failed.swap(3, 60);
    for envelope in failed {
        alice.queue.requeue_front(envelope)?;
    }
    assert!(!alice.queue.session_reset_required());
    assert_eq!(alice.queue.current_total_bytes(), bytes);
    assert_eq!(deliver_all(&mut alice, &mut bob, 1_000), 0);
    assert_eq!(alice.queue.current_total_bytes(), 0);
    alice.send(KEEP, 1_000)?;
    assert_eq!(deliver_all(&mut alice, &mut bob, 1_000), 0);
    Ok(())
}

#[test]
fn requeue_front_applies_the_queue_limits() -> Result<(), CommsError> {
    let (alice, _bob, a_rng, _) = establish_fs_pair(SNAPSHOT_SUITE, 0x96)?;
    let mut alice = QueuedSender::new(alice, a_rng);

    // Envelope count.
    alice.queue = OfflineQueue::new(1);
    alice.send(KEEP, 1_000)?;
    let failed = pop(&mut alice, 1_000)?;
    let bytes = failed.payload.ciphertext_len() + b"alice".len();
    alice.send(KEEP, 1_000)?;
    assert_eq!(
        alice.queue.requeue_front(failed),
        Err(CommsError::QueueFull)
    );

    // Bytes.
    alice.queue = OfflineQueue::with_limits(4, 2 * bytes - 1);
    alice.send(KEEP, 1_000)?;
    let failed = pop(&mut alice, 1_000)?;
    alice.send(KEEP, 1_000)?;
    assert_eq!(
        alice.queue.requeue_front(failed),
        Err(CommsError::QueueFull)
    );
    assert_eq!(alice.queue.current_total_bytes(), bytes);

    // An ID that was used again since the pop, and an envelope that is handed back twice.
    alice.queue = OfflineQueue::default();
    alice.send(KEEP, 1_000)?;
    let failed = pop(&mut alice, 1_000)?;
    let id = failed.id;
    let QueuedPayload::Ratchet(message) = &failed.payload else {
        return Err(CommsError::UnsupportedSuite);
    };
    let copy = message.clone();
    let other = alice.encrypt(KEEP, 1_000)?;
    alice.queue.enqueue_ratchet(id, other, 1_000)?;
    assert_eq!(
        alice.queue.requeue_front(failed),
        Err(CommsError::DuplicateMessageId)
    );
    assert!(alice.queue.contains(&id));
    assert_eq!(
        alice.queue.requeue_front(QueuedEnvelope {
            id,
            payload: QueuedPayload::Ratchet(copy.clone()),
            retention: KEEP,
            sent_at: 1_000,
        }),
        Err(CommsError::DuplicateMessageId)
    );
    assert_eq!(alice.queue.len(), 1);
    assert_eq!(alice.queue.current_total_bytes(), bytes);
    assert!(!alice.queue.session_reset_required());

    // The old session is gone, so its envelopes cannot come back.
    assert_eq!(alice.queue.discard_ratchet_session(), 1);
    assert_eq!(
        alice.queue.requeue_front(QueuedEnvelope {
            id,
            payload: QueuedPayload::Ratchet(copy),
            retention: KEEP,
            sent_at: 1_000,
        }),
        Err(CommsError::EpochMismatch)
    );
    assert!(alice.queue.is_empty());
    Ok(())
}

#[test]
fn requeue_front_keeps_static_psk_messages_in_sending_order() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0x97; 32]);
    let policy = SuitePolicy::with_non_forward_secret_opt_in(vec![
        CommSuite::StaticPskXChaCha20Poly1305V0Exp,
    ])?;
    let mut session = |local: &[u8]| {
        StaticPskSession::new(
            &policy,
            b"conv".to_vec(),
            local.to_vec(),
            SecretKey::from_bytes([0x98; 32]),
            &mut rng,
        )
    };
    let (mut alice, mut bob) = (session(b"alice")?, session(b"bob")?);
    let mut queue = OfflineQueue::default();
    for n in 0..4u8 {
        let message = alice.encrypt(&[n], KEEP, 1_000, None)?;
        queue.enqueue_static_psk(MessageId([n; 16]), message, 1_000)?;
    }
    let failed: Vec<_> = (0..3)
        .filter_map(|_| queue.pop_next_deliverable(1_000))
        .collect();
    for envelope in failed {
        queue.requeue_front(envelope)?;
    }
    for n in 0..4u8 {
        let envelope = queue
            .pop_next_deliverable(1_000)
            .ok_or(CommsError::MessageNotFound)?;
        let QueuedPayload::StaticPsk(message) = &envelope.payload else {
            return Err(CommsError::UnsupportedSuite);
        };
        assert_eq!(bob.decrypt(message)?.as_slice(), &[n]);
    }
    Ok(())
}

#[test]
fn queue_signals_a_reset_when_handed_back_envelopes_are_lost_after_all() -> Result<(), CommsError> {
    // `arrives` says whether the peer got the last one, which it cannot decrypt without the others.
    for arrives in [false, true] {
        let (alice, mut bob, a_rng, _) = establish_fs_pair(SNAPSHOT_SUITE, 0x99)?;
        let mut alice = QueuedSender::new(alice, a_rng);
        let mut popped = Vec::new();
        for _ in 0..MAX_SKIPPED_KEYS + 6 {
            alice.send(TTL, 1_000)?;
            popped.push(pop(&mut alice, 1_000)?);
        }
        if arrives {
            let last = popped.pop().ok_or(CommsError::MessageNotFound)?;
            assert_eq!(
                receive(&mut bob, &last),
                Err(CommsError::TooManySkippedMessages)
            );
        }
        for envelope in popped.into_iter().rev() {
            alice.queue.requeue_front(envelope)?;
            // The envelopes can still be delivered.
            assert!(!alice.queue.session_reset_required());
        }
        alice.queue.prune_expired(1_010);
        assert!(alice.queue.session_reset_required());
        let live = alice.encrypt(KEEP, 1_010)?;
        assert_eq!(bob.decrypt(&live), Err(CommsError::TooManySkippedMessages));
    }

    // An anchor that is refused when it comes back is lost, and the queue has to notice.
    let (alice, mut bob, a_rng, _) = establish_fs_pair(SNAPSHOT_SUITE, 0x9A)?;
    let mut alice = QueuedSender::new(alice, a_rng);
    alice.queue = OfflineQueue::new(MAX_EXPIRING_RATCHET_GAP);
    for _ in 1..MAX_EXPIRING_RATCHET_GAP {
        alice.send(TTL, 1_000)?;
    }
    alice.send(KEEP, 1_000)?;
    alice.queue.prune_expired(1_010);
    let anchor = pop(&mut alice, 1_010)?;
    for _ in 0..MAX_EXPIRING_RATCHET_GAP {
        alice.send(TTL, 1_010)?;
    }
    assert_eq!(
        alice.queue.requeue_front(anchor),
        Err(CommsError::QueueFull)
    );
    assert!(!alice.queue.session_reset_required());
    assert_eq!(alice.send(KEEP, 1_010), Err(CommsError::QueueFull));
    alice.queue.prune_expired(1_020);
    assert!(alice.queue.session_reset_required());
    let live = alice.encrypt(KEEP, 1_020)?;
    assert_eq!(bob.decrypt(&live), Err(CommsError::TooManySkippedMessages));
    Ok(())
}

/// Bob, and what is needed to compare him with the queue.
struct Receiver {
    session: FsSession,
    rng: DeterministicTestRng,
}

impl Receiver {
    /// Delivers an envelope. The peer may reject it only if it had already passed its position, or if
    /// the queue was wrong about an earlier one (`excused`).
    fn take(&mut self, envelope: &QueuedEnvelope, excused: bool) {
        let QueuedPayload::Ratchet(message) = &envelope.payload else {
            return;
        };
        let at = (message.header.epoch, message.header.counter);
        let passed = at < (self.session.recv_epoch(), self.session.recv_counter());
        let received = self.session.decrypt(message);
        assert!(
            received.is_ok() || passed || excused,
            "{at:?}: {received:?}"
        );
    }
}

/// Like `queue_reset_signal_matches_a_real_receiver`, but sends fail and are handed back in any order,
/// and refused messages are offered again later.
#[test]
fn queue_verdict_matches_a_real_receiver_when_sends_fail() -> Result<(), CommsError> {
    use rand_core::RngCore;

    let (mut resets, mut survivors, mut handed_back, mut retried) = (0, 0, 0, 0);
    for seed in 0..120u8 {
        let (session, bob, a_rng, b_rng) = establish_fs_pair(SNAPSHOT_SUITE, seed)?;
        let mut alice = QueuedSender::new(session, a_rng);
        let mut bob = Receiver {
            session: bob,
            rng: b_rng,
        };
        let mut dice = DeterministicTestRng::from_seed([seed ^ 0x5A; 32]);
        let mut roll = |sides: u32| dice.next_u32() % sides;
        // A third of the callers follow the documented rules, the others ignore them.
        let careful = seed.is_multiple_of(3);
        if !careful && roll(2) == 0 {
            alice.queue = OfflineQueue::new(1 + roll(40) as usize);
        }
        let anchor_every = [12, 60, 400].get(roll(3) as usize).copied().unwrap_or(12);
        // How often the sender is online, and how often a careless one steps without checking.
        let online = 1 + roll(16);
        let careless_step = 1 + roll(4);
        let mut refused: Vec<(MessageId, RatchetMessage)> = Vec::new();
        let mut now = 1_000u64;
        for _ in 0..40 + roll(360) {
            match roll(100) {
                action @ 0..=59 => {
                    if action < 4 && (alice.may_step() || (!careful && roll(careless_step) == 0)) {
                        alice.session.ratchet_dh_step(&mut alice.rng)?;
                        assert!(!alice.may_step());
                    }
                    let must_keep = careful && alice.queue.ratchet_anchor_required();
                    let retention = if must_keep || roll(anchor_every) == 0 {
                        KEEP
                    } else {
                        RetentionPolicy::AfterSend {
                            ttl_secs: 1 + u64::from(roll(60)),
                        }
                    };
                    let message = alice.encrypt(retention, now)?;
                    let mut id = [0u8; 16];
                    alice.rng.fill_bytes(&mut id);
                    let id = MessageId(id);
                    match alice.queue.enqueue_ratchet(id, message.clone(), now) {
                        Ok(()) => {}
                        Err(CommsError::SessionResetRequired) if !careful => {}
                        Err(CommsError::QueueFull | CommsError::RatchetAnchorRequired)
                            if !careful =>
                        {
                            refused.push((id, message));
                        }
                        Err(other) => return Err(other),
                    }
                }
                60..=69 if !refused.is_empty() => {
                    let pick = roll(u32::try_from(refused.len()).unwrap_or(1)) as usize;
                    let (id, message) = refused.swap_remove(pick);
                    let sent_at = message.header.sent_at;
                    match alice.queue.enqueue_ratchet(id, message.clone(), sent_at) {
                        Ok(()) => retried += 1,
                        Err(CommsError::QueueFull | CommsError::RatchetAnchorRequired) => {
                            refused.push((id, message));
                        }
                        Err(other) => return Err(other),
                    }
                }
                60..=73 => now += u64::from(roll(8)),
                74..=79 => {
                    alice.queue.prune_expired(now);
                }
                80..=95 if roll(16) < online => {
                    // Several envelopes are on their way at once and some of them fail.
                    let batch = if careful { 1 } else { 1 + roll(90) };
                    let failing = roll(4) * 100 / 3;
                    let mut failed = Vec::new();
                    let mut gap = false;
                    for _ in 0..batch {
                        let Some(envelope) = alice.queue.pop_next_deliverable(now) else {
                            break;
                        };
                        if roll(100) < failing {
                            failed.push(envelope);
                        } else {
                            gap |= !failed.is_empty() || alice.queue.session_reset_required();
                            bob.take(&envelope, gap);
                        }
                    }
                    while !failed.is_empty() {
                        let pick = roll(u32::try_from(failed.len()).unwrap_or(1)) as usize;
                        let envelope = failed.swap_remove(pick);
                        // Nothing was queued since the pop, so neither way may refuse it.
                        if roll(3) == 0 {
                            alice.queue.enqueue(envelope)?;
                        } else {
                            alice.queue.requeue_front(envelope)?;
                        }
                        handed_back += 1;
                    }
                }
                _ => {
                    // Bob has caught up and replies, which starts a new epoch on both sides.
                    if alice.queue.is_empty()
                        && refused.is_empty()
                        && !alice.queue.session_reset_required()
                        && bob.session.recv_epoch() == alice.session.send_epoch()
                    {
                        let reply = bob.session.encrypt(b"r", KEEP, now, None, &mut bob.rng)?;
                        alice.session.decrypt(&reply)?;
                    }
                }
            }
            if alice.queue.session_reset_required() {
                break;
            }
        }

        let signalled = alice.queue.session_reset_required();
        assert!(!(careful && signalled), "seed {seed}");
        while let Some(envelope) = alice.queue.pop_next_deliverable(now) {
            bob.take(&envelope, alice.queue.session_reset_required());
        }
        // The next message shows the truth: the peer can decrypt it exactly if the queue accepts it.
        let live = alice.encrypt(KEEP, now)?;
        let offered = alice
            .queue
            .enqueue_ratchet(MessageId([0xFF; 16]), live.clone(), now);
        let received = bob.session.decrypt(&live);
        assert_eq!(
            offered.is_ok(),
            received.is_ok(),
            "seed {seed}: {offered:?}, {received:?}"
        );
        assert!(!signalled || received.is_err(), "seed {seed}");
        if received.is_err() {
            resets += 1;
        } else {
            survivors += 1;
        }
    }
    println!(
        "{resets} resets, {survivors} survivors, {handed_back} handed back, {retried} retried"
    );
    assert!(resets >= 20 && survivors >= 50 && handed_back >= 1_000 && retried >= 100);
    Ok(())
}
