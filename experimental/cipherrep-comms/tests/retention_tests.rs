//! TDD tests for authenticated retention policies, local vault purging, and evidence separation (`retention.rs`).

mod common;

use cipherrep_comms::CommsError;
use cipherrep_comms::aead::{DEFAULT_PADDING_BLOCK_SIZE, SecretKey};
use cipherrep_comms::retention::{
    EvidenceId, MessageId, ReputationEvidenceRecord, RetentionPolicy, VaultCompartment,
};
use common::DeterministicTestRng;

fn sample_storage_key() -> SecretKey {
    SecretKey::from_bytes([0x5Cu8; 32])
}

fn sample_evidence(id_byte: u8) -> ReputationEvidenceRecord {
    ReputationEvidenceRecord {
        evidence_id: EvidenceId([id_byte; 16]),
        recorded_at: 1_000,
        domain_id: "marketplace.rating.v0".to_string(),
        payload_digest: [id_byte.wrapping_add(1); 32],
        opaque_payload: vec![0xDE, 0xAD, 0xBE, id_byte],
    }
}

#[test]
fn retention_policy_canonical_roundtrip_and_validation() -> Result<(), CommsError> {
    for policy in [
        RetentionPolicy::NoExpiry,
        RetentionPolicy::AfterSend { ttl_secs: 1 },
        RetentionPolicy::AfterSend { ttl_secs: 86_400 },
        RetentionPolicy::AfterRead { ttl_secs: 30 },
    ] {
        policy.validate()?;
        let bytes = policy.to_canonical_bytes();
        assert_eq!(RetentionPolicy::from_canonical_bytes(&bytes)?, policy);
    }

    // Zero TTL fails closed.
    assert_eq!(
        RetentionPolicy::AfterSend { ttl_secs: 0 }.validate(),
        Err(CommsError::InvalidRetentionPolicy)
    );
    assert_eq!(
        RetentionPolicy::AfterRead { ttl_secs: 0 }.validate(),
        Err(CommsError::InvalidRetentionPolicy)
    );

    // Malformed canonical bytes fail closed.
    assert_eq!(
        RetentionPolicy::from_canonical_bytes(&[]),
        Err(CommsError::InvalidRetentionPolicy)
    );
    assert_eq!(
        RetentionPolicy::from_canonical_bytes(&[0x00, 0x01]),
        Err(CommsError::InvalidRetentionPolicy)
    );
    assert_eq!(
        RetentionPolicy::from_canonical_bytes(&[0x01, 0, 0, 0, 0, 0, 0, 0, 0]),
        Err(CommsError::InvalidRetentionPolicy)
    );
    assert_eq!(
        RetentionPolicy::from_canonical_bytes(&[0xFF]),
        Err(CommsError::InvalidRetentionPolicy)
    );

    // Exact boundary semantics: expires at `t >= base + ttl`.
    let after_send = RetentionPolicy::AfterSend { ttl_secs: 60 };
    assert!(!after_send.is_expired(1_000, None, 1_059));
    assert!(after_send.is_expired(1_000, None, 1_060));

    let after_read = RetentionPolicy::AfterRead { ttl_secs: 30 };
    assert!(!after_read.is_expired(1_000, None, 9_999));
    assert!(!after_read.is_expired(1_000, Some(2_000), 2_029));
    assert!(after_read.is_expired(1_000, Some(2_000), 2_030));

    assert!(!RetentionPolicy::NoExpiry.is_expired(1_000, Some(1_000), u64::MAX));
    Ok(())
}

#[test]
fn vault_purges_after_send_and_after_read_while_preserving_evidence_100_percent()
-> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0x4C; 32]);
    let mut vault = VaultCompartment::new(sample_storage_key(), &mut rng)?;

    // Record immutable reputation evidence records in the separate compartment.
    let ev1 = sample_evidence(0x01);
    let ev2 = sample_evidence(0x02);
    vault.record_evidence(ev1.clone())?;
    vault.record_evidence(ev2.clone())?;
    // Duplicate evidence ID is rejected (immutable ledger).
    assert_eq!(
        vault.record_evidence(ev1.clone()),
        Err(CommsError::EvidenceImmutabilityViolation)
    );

    // Store three conversational messages with different retention policies.
    let id_send = MessageId([1u8; 16]);
    let id_read = MessageId([2u8; 16]);
    let id_keep = MessageId([3u8; 16]);

    vault.store_message(
        id_send,
        b"ephemeral after-send secret",
        RetentionPolicy::AfterSend { ttl_secs: 60 },
        1_000,
        Some(DEFAULT_PADDING_BLOCK_SIZE),
    )?;
    vault.store_message(
        id_read,
        b"ephemeral after-read secret",
        RetentionPolicy::AfterRead { ttl_secs: 30 },
        1_000,
        Some(64),
    )?;
    vault.store_message(
        id_keep,
        b"non-expiring conversational note",
        RetentionPolicy::NoExpiry,
        1_000,
        None,
    )?;

    assert_eq!(vault.message_count(), 3);

    // At t = 1_059: all messages readable; mark id_read as read at t = 1_050.
    assert_eq!(
        vault.read_message(&id_send, 1_059)?.as_slice(),
        b"ephemeral after-send secret"
    );
    vault.mark_read(&id_read, 1_050)?;
    // Calling mark_read again at 1_070 MUST NOT reset the first-read timer!
    vault.mark_read(&id_read, 1_070)?;
    assert_eq!(
        vault.read_message(&id_read, 1_079)?.as_slice(),
        b"ephemeral after-read secret"
    );

    // At t = 1_060: id_send is expired; purge removes ONLY id_send.
    let r1 = vault.purge_expired(1_060);
    assert_eq!(r1.purged_messages, 1);
    assert_eq!(r1.remaining_messages, 2);
    assert_eq!(r1.untouched_evidence_records, 2);
    assert!(!vault.contains_message(&id_send));
    assert_eq!(
        vault.read_message(&id_send, 1_060),
        Err(CommsError::MessageNotFound)
    );

    // At t = 1_080: id_read expired (1_050 + 30 = 1_080, proving mark_read at 1_070 did not extend!).
    // Even before purge_expired, read_message fails closed with MessageExpired and removes it!
    assert_eq!(
        vault.read_message(&id_read, 1_080),
        Err(CommsError::MessageExpired)
    );
    assert!(!vault.contains_message(&id_read));
    assert_eq!(vault.message_count(), 1);

    // Purge far in the future (u64::MAX): id_keep stays, evidence stays 100% intact!
    let r2 = vault.purge_expired(u64::MAX);
    assert_eq!(r2.purged_messages, 0);
    assert_eq!(r2.remaining_messages, 1);
    assert_eq!(r2.untouched_evidence_records, 2);

    assert_eq!(
        vault.read_message(&id_keep, u64::MAX)?.as_slice(),
        b"non-expiring conversational note"
    );

    // Verify ReputationEvidenceRecord compartment is 100% intact and bit-identical!
    assert_eq!(vault.evidence_ledger().len(), 2);
    assert_eq!(vault.evidence_ledger().get(&ev1.evidence_id), Some(&ev1));
    assert_eq!(vault.evidence_ledger().get(&ev2.evidence_id), Some(&ev2));
    Ok(())
}

#[test]
fn vault_rejects_zero_key_duplicate_message_id_and_redacts_debug() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0x4C; 32]);
    assert_eq!(
        VaultCompartment::new(SecretKey::from_bytes([0u8; 32]), &mut rng).err(),
        Some(CommsError::WeakOrLowOrderKey)
    );

    let mut vault = VaultCompartment::new(sample_storage_key(), &mut rng)?;
    let id = MessageId([9u8; 16]);
    vault.store_message(
        id,
        b"first",
        RetentionPolicy::AfterSend { ttl_secs: 10 },
        100,
        None,
    )?;
    assert_eq!(
        vault.store_message(id, b"overwrite", RetentionPolicy::NoExpiry, 100, None),
        Err(CommsError::ReplayDetected)
    );

    let dbg = format!("{vault:?}");
    assert!(dbg.contains("REDACTED"));
    assert!(!dbg.contains("first"));
    Ok(())
}

#[test]
fn u64_max_boundary_does_not_prematurely_expire() -> Result<(), CommsError> {
    // AfterSend: sent_at = u64::MAX - 5, ttl_secs = 10, now = u64::MAX -> elapsed = 5 < 10 -> NOT expired!
    let after_send_10 = RetentionPolicy::AfterSend { ttl_secs: 10 };
    assert!(!after_send_10.is_expired(u64::MAX - 5, None, u64::MAX));
    assert!(after_send_10.is_expired(u64::MAX - 10, None, u64::MAX));
    assert!(!RetentionPolicy::AfterSend { ttl_secs: 1 }.is_expired(u64::MAX, None, u64::MAX));

    // AfterRead: read_at = u64::MAX - 5, ttl_secs = 10, now = u64::MAX -> NOT expired!
    let after_read_10 = RetentionPolicy::AfterRead { ttl_secs: 10 };
    assert!(!after_read_10.is_expired(u64::MAX - 20, Some(u64::MAX - 5), u64::MAX));
    assert!(after_read_10.is_expired(u64::MAX - 20, Some(u64::MAX - 10), u64::MAX));
    assert!(!RetentionPolicy::AfterRead { ttl_secs: 1 }.is_expired(
        u64::MAX,
        Some(u64::MAX),
        u64::MAX
    ));

    // VaultCompartment must retain and read a u64::MAX-adjacent message without premature purge.
    let mut rng = DeterministicTestRng::from_seed([0x4C; 32]);
    let mut vault = VaultCompartment::new(sample_storage_key(), &mut rng)?;
    let id = MessageId([0xEEu8; 16]);
    vault.store_message(
        id,
        b"near-u64-max-payload",
        after_send_10,
        u64::MAX - 5,
        None,
    )?;
    let report = vault.purge_expired(u64::MAX);
    assert_eq!(report.purged_messages, 0);
    assert_eq!(report.remaining_messages, 1);
    assert_eq!(
        vault.read_message(&id, u64::MAX)?.as_slice(),
        b"near-u64-max-payload"
    );
    Ok(())
}

#[test]
fn mark_read_rejects_timestamp_before_sent_at() -> Result<(), CommsError> {
    let mut rng = DeterministicTestRng::from_seed([0x4C; 32]);
    let mut vault = VaultCompartment::new(sample_storage_key(), &mut rng)?;
    let id = MessageId([0xDDu8; 16]);
    vault.store_message(
        id,
        b"after-read-monotonicity",
        RetentionPolicy::AfterRead { ttl_secs: 30 },
        1_000,
        None,
    )?;

    // Reject now < sent_at without latching read_at or purging the message.
    assert_eq!(
        vault.mark_read(&id, 999),
        Err(CommsError::InvalidRetentionPolicy)
    );
    assert!(vault.contains_message(&id));

    // If 999 had been latched, 999 + 30 == 1_029 would falsely expire the message.
    assert_eq!(
        vault.read_message(&id, 1_029)?.as_slice(),
        b"after-read-monotonicity"
    );

    // Valid mark_read at 1_050 latches read_at = 1_050 (expires at 1_080).
    vault.mark_read(&id, 1_050)?;
    assert_eq!(
        vault.read_message(&id, 1_079)?.as_slice(),
        b"after-read-monotonicity"
    );
    assert_eq!(
        vault.read_message(&id, 1_080),
        Err(CommsError::MessageExpired)
    );
    Ok(())
}
