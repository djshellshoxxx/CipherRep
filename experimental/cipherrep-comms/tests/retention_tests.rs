//! TDD tests for authenticated retention policies, local vault purging, and evidence separation (`retention.rs`).

use cipherrep_comms::CommsError;
use cipherrep_comms::aead::{DEFAULT_PADDING_BLOCK_SIZE, SecretKey};
use cipherrep_comms::retention::{
    EvidenceId, MessageId, ReputationEvidenceRecord, RetentionPolicy, VaultCompartment,
};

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
    let mut vault = VaultCompartment::new(sample_storage_key())?;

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
    assert_eq!(
        VaultCompartment::new(SecretKey::from_bytes([0u8; 32])).err(),
        Some(CommsError::WeakOrLowOrderKey)
    );

    let mut vault = VaultCompartment::new(sample_storage_key())?;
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
