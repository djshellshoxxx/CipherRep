//! Deterministic SplitMix64 fuzz and stress qualification suite (`CR-COM-001`, 22,000+ iterations).
//!
//! Covers:
//! 1. 10,000 iterations of malformed, truncated, random, and mutated vault/evidence snapshot wire
//!    bytes and cross-compartment substitutions -> always fail closed, zero panics.
//! 2. 10,000 iterations of `pad_to_block` / `unpad_checked` boundary lengths, invalid block sizes,
//!    and corrupted length-prefix / padding-tail bytes -> exact roundtrip & fail-closed, zero panics.
//! 3. 2,000 interleaved state-machine steps (1,000 per suite across XChaCha20-Poly1305 and
//!    AES-256-GCM) combining `FsSession` encrypt/decrypt, DH ratcheting, out-of-order delivery,
//!    `OfflineQueue` pruning/delivery, `VaultCompartment` expiry/snapshots/restart/rollback checks,
//!    clock uncertainty (backward jumps), and continuous `EvidenceLedger` immutability invariants.

use std::collections::BTreeMap;

use cipherrep_comms::CommsError;
use cipherrep_comms::aead::{SecretKey, pad_to_block, unpad_checked};
use cipherrep_comms::queue::{OfflineQueue, QueuedPayload};
use cipherrep_comms::ratchet::{FsSession, RatchetKeyPair, RatchetMessage};
use cipherrep_comms::retention::{
    EvidenceId, EvidenceLedger, MessageId, ReputationEvidenceRecord, RetentionPolicy,
    VaultCompartment,
};
use cipherrep_comms::snapshot::{
    EVIDENCE_SNAPSHOT_DOMAIN, EncryptedEvidenceSnapshot, EncryptedVaultSnapshot,
    VAULT_SNAPSHOT_DOMAIN,
};
use cipherrep_comms::suite::{CommSuite, PLAINTEXT_WIRE_ID};
use rand_core::{CryptoRng, Error as RandError, RngCore};

/// Deterministic SplitMix64 PRNG strictly for reproducible fuzz and stress test harnesses.
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64_raw(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize_bound(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive <= 1 {
            return 0;
        }
        let val = self.next_u64_raw() as usize;
        val % upper_exclusive
    }

    fn fill_random_vec(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.fill_bytes(&mut out);
        out
    }

    fn next_bytes_16(&mut self) -> [u8; 16] {
        let mut out = [0u8; 16];
        self.fill_bytes(&mut out);
        out
    }

    fn next_bytes_32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.fill_bytes(&mut out);
        out
    }
}

impl RngCore for SplitMix64 {
    fn next_u32(&mut self) -> u32 {
        (self.next_u64_raw() >> 32) as u32
    }

    fn next_u64(&mut self) -> u64 {
        self.next_u64_raw()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let (chunks, rem) = dest.as_chunks_mut::<8>();
        for chunk in chunks {
            *chunk = self.next_u64_raw().to_le_bytes();
        }
        if !rem.is_empty() {
            let tail = self.next_u64_raw().to_le_bytes();
            if let Some(src) = tail.get(..rem.len()) {
                rem.copy_from_slice(src);
            }
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

// Marker trait implemented strictly for deterministic fuzz test harness.
impl CryptoRng for SplitMix64 {}

#[test]
fn fuzz_snapshot_bytes_truncations_and_mutations_10000_iters() -> Result<(), CommsError> {
    const ITERATIONS: usize = 10_000;
    let mut rng = SplitMix64::new(0xC1FE_2201_5AA5_1337);
    let backup_key = SecretKey::from_bytes([0x5Au8; 32]);
    let suite = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;

    // Prepare valid baseline vault and evidence snapshots to mutate.
    let mut vault = VaultCompartment::new(SecretKey::from_bytes([0x1Au8; 32]), &mut rng)?;
    vault.store_message(
        MessageId([0x01u8; 16]),
        b"fuzz-baseline-vault-msg-1",
        RetentionPolicy::AfterSend { ttl_secs: 120 },
        1_000,
        Some(64),
    )?;
    vault.store_message(
        MessageId([0x02u8; 16]),
        b"fuzz-baseline-vault-msg-2",
        RetentionPolicy::AfterRead { ttl_secs: 60 },
        1_000,
        None,
    )?;
    vault.mark_read(&MessageId([0x02u8; 16]), 1_010)?;

    let mut ledger = EvidenceLedger::default();
    ledger.append(ReputationEvidenceRecord {
        evidence_id: EvidenceId([0xA1u8; 16]),
        recorded_at: 1_000,
        domain_id: "cipherrep.fuzz.evidence.v0".to_string(),
        payload_digest: [0x77u8; 32],
        opaque_payload: b"evidence-payload-immutable".to_vec(),
    })?;

    let valid_vault_snap = vault.export_snapshot(&backup_key, 42, suite, 1_010, &mut rng)?;
    let valid_evidence_snap = ledger.export_snapshot(&backup_key, 42, suite, &mut rng)?;
    let valid_vault_bytes = valid_vault_snap.to_bytes()?;
    let valid_evidence_bytes = valid_evidence_snap.to_bytes()?;

    let mut parsed_rejections = 0usize;
    let mut auth_or_policy_rejections = 0usize;

    for iter in 0..ITERATIONS {
        match iter % 5 {
            0 => {
                // Pure random bytes fed to both snapshot parsers -> always fail closed.
                let len = rng.next_usize_bound(256);
                let garbage = rng.fill_random_vec(len);
                assert!(EncryptedVaultSnapshot::from_bytes(&garbage).is_err());
                assert!(EncryptedEvidenceSnapshot::from_bytes(&garbage).is_err());
                parsed_rejections += 1;
            }
            1 => {
                // Random truncation of valid vault or evidence snapshot bytes.
                let src = if iter & 1 == 0 {
                    &valid_vault_bytes
                } else {
                    &valid_evidence_bytes
                };
                let cut = rng.next_usize_bound(src.len());
                if let Some(truncated) = src.get(..cut) {
                    if iter & 1 == 0 {
                        assert!(EncryptedVaultSnapshot::from_bytes(truncated).is_err());
                    } else {
                        assert!(EncryptedEvidenceSnapshot::from_bytes(truncated).is_err());
                    }
                    parsed_rejections += 1;
                }
            }
            2 => {
                // Random trailing byte append to valid snapshot bytes -> must fail closed.
                let mut extended = if iter & 1 == 0 {
                    valid_vault_bytes.clone()
                } else {
                    valid_evidence_bytes.clone()
                };
                let extra_len = 1 + rng.next_usize_bound(32);
                let extra = rng.fill_random_vec(extra_len);
                extended.extend_from_slice(&extra);
                if iter & 1 == 0 {
                    assert!(EncryptedVaultSnapshot::from_bytes(&extended).is_err());
                } else {
                    assert!(EncryptedEvidenceSnapshot::from_bytes(&extended).is_err());
                }
                parsed_rejections += 1;
            }
            3 => {
                // Single or multi-byte random bitflip in valid vault snapshot bytes -> either
                // parse fails OR authenticated import fails (NEVER succeeds!).
                let mut mutated = valid_vault_bytes.clone();
                let flips = 1 + rng.next_usize_bound(4);
                let mut changed = false;
                for _ in 0..flips {
                    let pos = rng.next_usize_bound(mutated.len());
                    let mask = ((rng.next_u64_raw() & 0xFF) as u8) | 1u8;
                    if let Some(slot) = mutated.get_mut(pos) {
                        *slot ^= mask;
                        changed = true;
                    }
                }
                if changed && mutated != valid_vault_bytes {
                    match EncryptedVaultSnapshot::from_bytes(&mutated) {
                        Err(_) => parsed_rejections += 1,
                        Ok(snap) => {
                            let res = VaultCompartment::import_snapshot(
                                &snap,
                                &backup_key,
                                SecretKey::from_bytes([0x2Bu8; 32]),
                                0,
                                1_000,
                                &mut rng,
                            );
                            assert!(res.is_err());
                            auth_or_policy_rejections += 1;
                        }
                    }
                }
            }
            _ => {
                // Single or multi-byte random bitflip in valid evidence snapshot bytes OR
                // cross-compartment / plaintext suite injection -> always fails closed!
                if iter % 15 == 4 {
                    // Inject plaintext wire ID 0x0000 into valid evidence snapshot.
                    let mut pt_bytes = valid_evidence_bytes.clone();
                    let suite_off = 2 + EVIDENCE_SNAPSHOT_DOMAIN.len() + 2;
                    if let Some(slot) = pt_bytes.get_mut(suite_off..suite_off + 2) {
                        slot.copy_from_slice(&PLAINTEXT_WIRE_ID.to_be_bytes());
                    }
                    assert_eq!(
                        EncryptedEvidenceSnapshot::from_bytes(&pt_bytes),
                        Err(CommsError::PlaintextFallbackForbidden)
                    );
                    parsed_rejections += 1;
                } else if iter % 15 == 9 {
                    // Cross-compartment domain swap with identical ciphertext/nonce.
                    let forged = EncryptedVaultSnapshot {
                        domain: VAULT_SNAPSHOT_DOMAIN.to_string(),
                        protocol_version: valid_evidence_snap.protocol_version,
                        suite: valid_evidence_snap.suite,
                        generation: valid_evidence_snap.generation,
                        record_count: valid_evidence_snap.record_count,
                        nonce: valid_evidence_snap.nonce,
                        ciphertext: valid_evidence_snap.ciphertext.clone(),
                    };
                    assert_eq!(
                        VaultCompartment::import_snapshot(
                            &forged,
                            &backup_key,
                            SecretKey::from_bytes([0x3Cu8; 32]),
                            0,
                            1_000,
                            &mut rng
                        )
                        .err(),
                        Some(CommsError::AuthenticationFailed)
                    );
                    auth_or_policy_rejections += 1;
                } else {
                    let mut mutated = valid_evidence_bytes.clone();
                    let pos = rng.next_usize_bound(mutated.len());
                    let mask = ((rng.next_u64_raw() & 0xFF) as u8) | 1u8;
                    if let Some(slot) = mutated.get_mut(pos) {
                        *slot ^= mask;
                    }
                    if mutated != valid_evidence_bytes {
                        match EncryptedEvidenceSnapshot::from_bytes(&mutated) {
                            Err(_) => parsed_rejections += 1,
                            Ok(snap) => {
                                let res = EvidenceLedger::import_snapshot(&snap, &backup_key, 0, 0);
                                assert!(res.is_err());
                                auth_or_policy_rejections += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    assert!(parsed_rejections > 0);
    assert!(auth_or_policy_rejections > 0);
    assert_eq!(parsed_rejections + auth_or_policy_rejections, ITERATIONS);
    Ok(())
}

#[test]
fn fuzz_padding_roundtrip_and_corruptions_10000_iters() -> Result<(), CommsError> {
    const ITERATIONS: usize = 10_000;
    const VALID_BLOCK_SIZES: [usize; 13] = [
        16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16_384, 32_768, 65_536,
    ];
    const INVALID_BLOCK_SIZES: [usize; 10] = [0, 1, 2, 7, 15, 17, 24, 48, 100, 131_072];

    let mut rng = SplitMix64::new(0x0BAD_F00D_7777_4242);

    for iter in 0..ITERATIONS {
        // Test invalid block sizes periodically.
        if iter % 20 == 0 {
            let idx = rng.next_usize_bound(INVALID_BLOCK_SIZES.len());
            if let Some(&bad_bs) = INVALID_BLOCK_SIZES.get(idx) {
                assert_eq!(
                    pad_to_block(b"test", bad_bs),
                    Err(CommsError::InvalidBlockSize)
                );
                assert_eq!(
                    unpad_checked(&[0u8; 32], bad_bs),
                    Err(CommsError::InvalidBlockSize)
                );
            }
        }

        // Select valid power-of-two block size (bias toward smaller blocks for fast high-coverage runs,
        // while still hitting all 13 block sizes up to 65,536 bytes!).
        let bs_idx = if iter % 16 == 0 {
            rng.next_usize_bound(VALID_BLOCK_SIZES.len())
        } else {
            rng.next_usize_bound(8) // 16..=2048
        };
        let block_size = VALID_BLOCK_SIZES
            .get(bs_idx)
            .copied()
            .ok_or(CommsError::InvalidBlockSize)?;

        let pt_len = if iter % 25 == 0 {
            // Hit exact boundary lengths around block_size - 4 and 0.
            match (iter / 25) % 4 {
                0 => 0,
                1 => block_size.saturating_sub(4),
                2 => block_size.saturating_sub(3),
                _ => block_size.saturating_sub(5),
            }
        } else {
            rng.next_usize_bound(1_025)
        };
        let plaintext = rng.fill_random_vec(pt_len);

        let padded = pad_to_block(&plaintext, block_size)?;
        assert_eq!(padded.len() & (block_size - 1), 0);
        assert!(padded.len() >= pt_len + 4);
        assert!(padded.len() - (pt_len + 4) < block_size);

        // Exact round-trip check.
        let unpadded = unpad_checked(padded.as_slice(), block_size)?;
        assert_eq!(unpadded.as_slice(), plaintext.as_slice());

        // Targeted corruption tests on padded buffer.
        match iter % 4 {
            0 => {
                // Corrupt a byte in the trailing zero-padding region (when pad bytes exist).
                let pad_start = 4 + pt_len;
                if pad_start < padded.len() {
                    let mut mutated = padded.as_slice().to_vec();
                    let pad_offset = pad_start + rng.next_usize_bound(padded.len() - pad_start);
                    let nonzero = ((rng.next_u64_raw() & 0xFF) as u8) | 1u8;
                    if let Some(slot) = mutated.get_mut(pad_offset) {
                        *slot = nonzero;
                    }
                    assert_eq!(
                        unpad_checked(&mutated, block_size),
                        Err(CommsError::InvalidPadding)
                    );
                }
            }
            1 => {
                // Corrupt the 4-byte length prefix to an out-of-range or non-minimal length.
                let mut mutated = padded.as_slice().to_vec();
                let bogus_len: u32 = if iter & 1 == 0 {
                    // Exceeds buffer size.
                    u32::try_from(padded.len()).unwrap_or(u32::MAX)
                } else if padded.len() > block_size {
                    // Too short (non-minimal padding).
                    0
                } else {
                    u32::MAX
                };
                if let Some(prefix) = mutated.get_mut(0..4) {
                    prefix.copy_from_slice(&bogus_len.to_be_bytes());
                }
                assert_eq!(
                    unpad_checked(&mutated, block_size),
                    Err(CommsError::InvalidPadding)
                );
            }
            2 => {
                // Truncate by 1..block_size bytes -> not a multiple of block_size or too short.
                let drop_bytes = 1 + rng.next_usize_bound(block_size.min(padded.len()));
                if let Some(truncated) = padded.as_slice().get(..padded.len() - drop_bytes)
                    && (truncated.len() < block_size || (truncated.len() & (block_size - 1)) != 0)
                {
                    assert_eq!(
                        unpad_checked(truncated, block_size),
                        Err(CommsError::InvalidPadding)
                    );
                }
            }
            _ => {
                // Feed completely arbitrary random bytes -> must NEVER panic!
                let rand_len = rng.next_usize_bound(512);
                let rand_buf = rng.fill_random_vec(rand_len);
                let _ = unpad_checked(&rand_buf, block_size);
            }
        }
    }

    Ok(())
}

struct OracleMessage {
    plaintext: Vec<u8>,
    retention: RetentionPolicy,
    sent_at: u64,
    read_at: Option<u64>,
}

impl OracleMessage {
    fn is_expired(&self, now: u64) -> bool {
        self.retention.is_expired(self.sent_at, self.read_at, now)
    }
}

struct PendingPacket {
    id: MessageId,
    msg: RatchetMessage,
    plaintext: Vec<u8>,
    sent_at: u64,
    epoch: u64,
}

fn verify_evidence_invariant(
    vault: &VaultCompartment,
    standalone_ledger: &EvidenceLedger,
    oracle_evidence: &BTreeMap<EvidenceId, ReputationEvidenceRecord>,
) {
    assert_eq!(standalone_ledger.len(), oracle_evidence.len());
    assert_eq!(vault.evidence_ledger().len(), oracle_evidence.len());
    for (id, expected) in oracle_evidence {
        assert_eq!(standalone_ledger.get(id), Some(expected));
        assert_eq!(vault.evidence_ledger().get(id), Some(expected));
    }
}

fn run_interleaved_state_machine(
    suite: CommSuite,
    seed: u64,
    steps: usize,
) -> Result<(), CommsError> {
    let mut rng = SplitMix64::new(seed);

    // Establish Alice <-> Bob FsSession pair.
    let alice_init = RatchetKeyPair::generate(&mut rng);
    let bob_init = RatchetKeyPair::generate(&mut rng);
    let shared = alice_init.diffie_hellman_checked(&bob_init.public_bytes())?;
    let bob_ratchet = RatchetKeyPair::generate(&mut rng);
    let bob_pub = bob_ratchet.public_bytes();

    let conv = b"conv-fuzz-interleaved".to_vec();
    let mut alice = FsSession::init_initiator(
        suite,
        conv.clone(),
        b"alice".to_vec(),
        &shared,
        bob_pub,
        &mut rng,
    )?;
    let mut bob = FsSession::init_responder(suite, conv, b"bob".to_vec(), &shared, bob_ratchet)?;

    let backup_key = SecretKey::generate(&mut rng);
    let mut vault = VaultCompartment::new(SecretKey::generate(&mut rng), &mut rng)?;
    let mut standalone_evidence = EvidenceLedger::default();
    let mut offline_queue = OfflineQueue::new(8);

    // Reference oracles.
    let mut oracle_msgs: BTreeMap<MessageId, OracleMessage> = BTreeMap::new();
    let mut oracle_evidence: BTreeMap<EvidenceId, ReputationEvidenceRecord> = BTreeMap::new();
    let mut queued_plaintexts: BTreeMap<MessageId, Vec<u8>> = BTreeMap::new();

    // Delayed out-of-order buffers (bounded well below MAX_SKIPPED_KEYS).
    let mut ooo_a_to_b: Vec<PendingPacket> = Vec::new();
    let mut ooo_b_to_a: Vec<PendingPacket> = Vec::new();
    let mut delivered_replay_sample: Option<(bool, RatchetMessage)> = None;

    let mut now: u64 = 10_000;
    let mut vault_gen: u64 = 0;
    let mut evidence_gen: u64 = 0;
    let mut last_vault_snap: Option<EncryptedVaultSnapshot> = None;
    let mut last_evidence_snap: Option<EncryptedEvidenceSnapshot> = None;
    let mut early_purged_vault_snap: Option<EncryptedVaultSnapshot> = None;

    let mut a_last_acked_epoch: u64 = 0;
    let mut b_last_acked_epoch: u64 = 0;
    let mut seq_id: u64 = 1;
    let mut ev_seq: u64 = 1;

    for _step in 0..steps {
        let action = rng.next_usize_bound(100);

        match action {
            // 0..24: Alice encrypts -> direct deliver, OOO buffer, or OfflineQueue.
            0..=23 => {
                let pt_len = rng.next_usize_bound(192);
                let plaintext = rng.fill_random_vec(pt_len);
                let retention = match rng.next_usize_bound(3) {
                    0 => RetentionPolicy::NoExpiry,
                    1 => RetentionPolicy::AfterSend {
                        ttl_secs: 5 + (rng.next_u64_raw() % 120),
                    },
                    _ => RetentionPolicy::AfterRead {
                        ttl_secs: 5 + (rng.next_u64_raw() % 120),
                    },
                };
                let pad_bs = match rng.next_usize_bound(4) {
                    0 => None,
                    1 => Some(16),
                    2 => Some(64),
                    _ => Some(256),
                };

                let mut id_bytes = [0u8; 16];
                if let Some(lo) = id_bytes.get_mut(0..8) {
                    lo.copy_from_slice(&seq_id.to_be_bytes());
                }
                if let Some(hi) = id_bytes.get_mut(8..16) {
                    hi.copy_from_slice(&rng.next_u64_raw().to_be_bytes());
                }
                seq_id = seq_id.wrapping_add(1);
                let msg_id = MessageId(id_bytes);
                let sent_at = now;

                let msg = alice.encrypt(&plaintext, retention, sent_at, pad_bs, &mut rng)?;
                let epoch = msg.header.epoch;

                // Ensure the first message of any new epoch is delivered promptly so DH ratchet
                // epochs stay synchronized; subsequent messages can go to OfflineQueue or OOO!
                let must_deliver_now = epoch > a_last_acked_epoch;
                let mode = if must_deliver_now {
                    0
                } else {
                    rng.next_usize_bound(3)
                };

                match mode {
                    0 => {
                        let decrypted = bob.decrypt(&msg)?;
                        assert_eq!(decrypted.as_slice(), plaintext.as_slice());
                        a_last_acked_epoch = a_last_acked_epoch.max(epoch);
                        delivered_replay_sample = Some((true, msg));

                        vault.store_message(msg_id, &plaintext, retention, sent_at, pad_bs)?;
                        oracle_msgs.insert(
                            msg_id,
                            OracleMessage {
                                plaintext,
                                retention,
                                sent_at,
                                read_at: None,
                            },
                        );
                    }
                    1 if ooo_a_to_b.len() < 6 => {
                        ooo_a_to_b.push(PendingPacket {
                            id: msg_id,
                            msg,
                            plaintext,
                            sent_at,
                            epoch,
                        });
                    }
                    _ => {
                        // Enqueue into bounded ciphertext-only OfflineQueue.
                        match offline_queue.enqueue_ratchet(msg_id, msg.clone(), sent_at) {
                            Ok(()) => {
                                // Duplicate ID check on active queued item!
                                assert_eq!(
                                    offline_queue.enqueue_ratchet(msg_id, msg, sent_at),
                                    Err(CommsError::DuplicateMessageId)
                                );
                                queued_plaintexts.insert(msg_id, plaintext);
                            }
                            Err(CommsError::QueueFull) => {
                                // Queue bounded capacity reached; deliver directly so ratchet stays synced.
                                let decrypted = bob.decrypt(&msg)?;
                                assert_eq!(decrypted.as_slice(), plaintext.as_slice());
                                a_last_acked_epoch = a_last_acked_epoch.max(epoch);
                                vault.store_message(
                                    msg_id, &plaintext, retention, sent_at, pad_bs,
                                )?;
                                oracle_msgs.insert(
                                    msg_id,
                                    OracleMessage {
                                        plaintext,
                                        retention,
                                        sent_at,
                                        read_at: None,
                                    },
                                );
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
            }

            // 24..39: Bob replies to Alice (once Bob has received Alice's first epoch).
            24..=39 => {
                if bob.recv_epoch() >= 1 {
                    let pt_len = rng.next_usize_bound(128);
                    let plaintext = rng.fill_random_vec(pt_len);
                    let retention = if rng.next_u64_raw() & 1 == 0 {
                        RetentionPolicy::NoExpiry
                    } else {
                        RetentionPolicy::AfterSend { ttl_secs: 45 }
                    };
                    let msg = bob.encrypt(&plaintext, retention, now, Some(64), &mut rng)?;
                    let epoch = msg.header.epoch;
                    if epoch > b_last_acked_epoch || ooo_b_to_a.len() >= 6 {
                        let decrypted = alice.decrypt(&msg)?;
                        assert_eq!(decrypted.as_slice(), plaintext.as_slice());
                        b_last_acked_epoch = b_last_acked_epoch.max(epoch);
                        delivered_replay_sample = Some((false, msg));
                    } else {
                        ooo_b_to_a.push(PendingPacket {
                            id: MessageId(rng.next_bytes_16()),
                            msg,
                            plaintext,
                            sent_at: now,
                            epoch,
                        });
                    }
                }
            }

            // 40..49: Explicit DH ratchet step (only when prior DH epoch is synchronized).
            40..=49 => {
                if rng.next_u64_raw() & 1 == 0 {
                    if alice.send_epoch() >= 1
                        && a_last_acked_epoch >= alice.send_epoch()
                        && b_last_acked_epoch >= bob.send_epoch()
                    {
                        // Drain any queued/ooo A->B packets from the prior epoch first so
                        // skipped keys stay strictly bounded below MAX_SKIPPED_KEYS.
                        while let Some(env) = offline_queue.pop_next_deliverable(now) {
                            if let QueuedPayload::Ratchet(ref m) = env.payload {
                                let pt = bob.decrypt(m)?;
                                if let Some(expected) = queued_plaintexts.remove(&env.id) {
                                    assert_eq!(pt.as_slice(), expected.as_slice());
                                    vault.store_message(
                                        env.id,
                                        &expected,
                                        env.retention,
                                        env.sent_at,
                                        m.header.padding_block_size.map(|v| v as usize),
                                    )?;
                                    oracle_msgs.insert(
                                        env.id,
                                        OracleMessage {
                                            plaintext: expected,
                                            retention: env.retention,
                                            sent_at: env.sent_at,
                                            read_at: None,
                                        },
                                    );
                                }
                            }
                        }
                        while let Some(pkt) = ooo_a_to_b.pop() {
                            let pt = bob.decrypt(&pkt.msg)?;
                            assert_eq!(pt.as_slice(), pkt.plaintext.as_slice());
                            vault.store_message(
                                pkt.id,
                                &pkt.plaintext,
                                pkt.msg.header.retention,
                                pkt.sent_at,
                                pkt.msg.header.padding_block_size.map(|v| v as usize),
                            )?;
                            oracle_msgs.insert(
                                pkt.id,
                                OracleMessage {
                                    plaintext: pkt.plaintext,
                                    retention: pkt.msg.header.retention,
                                    sent_at: pkt.sent_at,
                                    read_at: None,
                                },
                            );
                        }
                        let new_pub = alice.ratchet_dh_step(&mut rng)?;
                        let sync_msg = alice.encrypt(
                            b"alice-dh-ratchet-sync",
                            RetentionPolicy::NoExpiry,
                            now,
                            None,
                            &mut rng,
                        )?;
                        assert_eq!(sync_msg.header.dh_public, new_pub);
                        assert_eq!(bob.decrypt(&sync_msg)?.as_slice(), b"alice-dh-ratchet-sync");
                        a_last_acked_epoch = alice.send_epoch();
                    }
                } else if bob.send_epoch() >= 1
                    && b_last_acked_epoch >= bob.send_epoch()
                    && a_last_acked_epoch >= alice.send_epoch()
                {
                    while let Some(pkt) = ooo_b_to_a.pop() {
                        let pt = alice.decrypt(&pkt.msg)?;
                        assert_eq!(pt.as_slice(), pkt.plaintext.as_slice());
                    }
                    let new_pub = bob.ratchet_dh_step(&mut rng)?;
                    let sync_msg = bob.encrypt(
                        b"bob-dh-ratchet-sync",
                        RetentionPolicy::NoExpiry,
                        now,
                        None,
                        &mut rng,
                    )?;
                    assert_eq!(sync_msg.header.dh_public, new_pub);
                    assert_eq!(alice.decrypt(&sync_msg)?.as_slice(), b"bob-dh-ratchet-sync");
                    b_last_acked_epoch = bob.send_epoch();
                }
            }

            // 50..61: Deliver from OfflineQueue (or prune expired) + test replay rejection.
            50..=61 => {
                if rng.next_u64_raw() & 1 == 0 {
                    let _ = offline_queue.prune_expired(now);
                }
                if let Some(env) = offline_queue.pop_next_deliverable(now)
                    && let QueuedPayload::Ratchet(ref m) = env.payload
                {
                    let pt = bob.decrypt(m)?;
                    a_last_acked_epoch = a_last_acked_epoch.max(m.header.epoch);
                    // Immediate replay check on freshly delivered envelope!
                    assert_eq!(bob.decrypt(m), Err(CommsError::ReplayDetected));
                    if let Some(expected) = queued_plaintexts.remove(&env.id) {
                        assert_eq!(pt.as_slice(), expected.as_slice());
                        vault.store_message(
                            env.id,
                            &expected,
                            env.retention,
                            env.sent_at,
                            m.header.padding_block_size.map(|v| v as usize),
                        )?;
                        oracle_msgs.insert(
                            env.id,
                            OracleMessage {
                                plaintext: expected,
                                retention: env.retention,
                                sent_at: env.sent_at,
                                read_at: None,
                            },
                        );
                    }
                } else if let Some((to_bob, ref replayed)) = delivered_replay_sample {
                    if to_bob {
                        assert_eq!(bob.decrypt(replayed), Err(CommsError::ReplayDetected));
                    } else {
                        assert_eq!(alice.decrypt(replayed), Err(CommsError::ReplayDetected));
                    }
                }
            }

            // 62..69: Deliver a random out-of-order buffered packet.
            62..=69 => {
                if !ooo_a_to_b.is_empty() && (rng.next_u64_raw() & 1 == 0 || ooo_b_to_a.is_empty())
                {
                    let idx = rng.next_usize_bound(ooo_a_to_b.len());
                    let pkt = ooo_a_to_b.swap_remove(idx);
                    let pt = bob.decrypt(&pkt.msg)?;
                    assert_eq!(pt.as_slice(), pkt.plaintext.as_slice());
                    a_last_acked_epoch = a_last_acked_epoch.max(pkt.epoch);
                    vault.store_message(
                        pkt.id,
                        &pkt.plaintext,
                        pkt.msg.header.retention,
                        pkt.sent_at,
                        pkt.msg.header.padding_block_size.map(|v| v as usize),
                    )?;
                    oracle_msgs.insert(
                        pkt.id,
                        OracleMessage {
                            plaintext: pkt.plaintext,
                            retention: pkt.msg.header.retention,
                            sent_at: pkt.sent_at,
                            read_at: None,
                        },
                    );
                } else if !ooo_b_to_a.is_empty() {
                    let idx = rng.next_usize_bound(ooo_b_to_a.len());
                    let pkt = ooo_b_to_a.swap_remove(idx);
                    let pt = alice.decrypt(&pkt.msg)?;
                    assert_eq!(pt.as_slice(), pkt.plaintext.as_slice());
                    b_last_acked_epoch = b_last_acked_epoch.max(pkt.epoch);
                }
            }

            // 70..77: Mark a random stored message as read (including backward clock check!).
            70..=77 => {
                if !oracle_msgs.is_empty() {
                    let target_idx = rng.next_usize_bound(oracle_msgs.len());
                    if let Some((&id, oracle_entry)) = oracle_msgs.iter_mut().nth(target_idx) {
                        if now < oracle_entry.sent_at {
                            assert_eq!(
                                vault.mark_read(&id, now),
                                Err(CommsError::InvalidRetentionPolicy)
                            );
                        } else if oracle_entry.is_expired(now) {
                            assert_eq!(vault.mark_read(&id, now), Err(CommsError::MessageExpired));
                            oracle_msgs.remove(&id);
                        } else {
                            vault.mark_read(&id, now)?;
                            if oracle_entry.read_at.is_none() {
                                oracle_entry.read_at = Some(now);
                            }
                        }
                    }
                }
            }

            // 78..85: Append a new immutable ReputationEvidenceRecord to both compartments.
            78..=85 => {
                let mut ev_id_bytes = [0u8; 16];
                if let Some(lo) = ev_id_bytes.get_mut(0..8) {
                    lo.copy_from_slice(&ev_seq.to_be_bytes());
                }
                if let Some(hi) = ev_id_bytes.get_mut(8..16) {
                    hi.copy_from_slice(&rng.next_u64_raw().to_be_bytes());
                }
                ev_seq = ev_seq.wrapping_add(1);
                let payload_digest = rng.next_bytes_32();
                let opaque_len = 16 + rng.next_usize_bound(48);
                let opaque_payload = rng.fill_random_vec(opaque_len);
                let rec = ReputationEvidenceRecord {
                    evidence_id: EvidenceId(ev_id_bytes),
                    recorded_at: now,
                    domain_id: format!("cipherrep.fuzz.rep.{ev_seq}"),
                    payload_digest,
                    opaque_payload,
                };
                vault.record_evidence(rec.clone())?;
                standalone_evidence.append(rec.clone())?;
                // Duplicate evidence must always be rejected!
                assert_eq!(
                    vault.record_evidence(rec.clone()),
                    Err(CommsError::EvidenceImmutabilityViolation)
                );
                oracle_evidence.insert(rec.evidence_id, rec);
            }

            // 86..91: Clock uncertainty (forward advance OR occasional backward jump) + purge.
            86..=91 => {
                if rng.next_usize_bound(5) == 0 {
                    // Simulate backward wall-clock jump (NTP slew/reset).
                    now = now.saturating_sub(1 + (rng.next_u64_raw() % 30));
                } else {
                    now = now.saturating_add(1 + (rng.next_u64_raw() % 40));
                }
                let expected_expired: Vec<MessageId> = oracle_msgs
                    .iter()
                    .filter_map(|(id, m)| if m.is_expired(now) { Some(*id) } else { None })
                    .collect();
                let purge_report = vault.purge_expired(now);
                assert_eq!(purge_report.purged_messages, expected_expired.len());
                assert_eq!(
                    purge_report.untouched_evidence_records,
                    oracle_evidence.len()
                );
                for id in expected_expired {
                    oracle_msgs.remove(&id);
                    assert!(!vault.contains_message(&id));
                }
                assert_eq!(vault.message_count(), oracle_msgs.len());
            }

            // 92..99: Full snapshot export -> serialize -> simulated restart -> import -> rollback check!
            _ => {
                vault_gen = vault_gen.saturating_add(1);
                evidence_gen = evidence_gen.saturating_add(1);

                // Records already expired at export_now MUST be skipped before export (W4-AUD-011)!
                let expired_before_export: Vec<MessageId> = oracle_msgs
                    .iter()
                    .filter_map(|(id, m)| if m.is_expired(now) { Some(*id) } else { None })
                    .collect();
                let expected_exported_count = oracle_msgs.len() - expired_before_export.len();

                let v_snap = vault.export_snapshot(&backup_key, vault_gen, suite, now, &mut rng)?;
                assert_eq!(v_snap.record_count, expected_exported_count as u64);
                let e_snap = standalone_evidence.export_snapshot(
                    &backup_key,
                    evidence_gen,
                    suite,
                    &mut rng,
                )?;

                let v_bytes = v_snap.to_bytes()?;
                let e_bytes = e_snap.to_bytes()?;

                // Cross-compartment parsing must ALWAYS fail closed.
                assert_eq!(
                    EncryptedVaultSnapshot::from_bytes(&e_bytes),
                    Err(CommsError::SnapshotDomainMismatch)
                );
                assert_eq!(
                    EncryptedEvidenceSnapshot::from_bytes(&v_bytes),
                    Err(CommsError::SnapshotDomainMismatch)
                );

                // Advance clock during simulated downtime before restart!
                let restart_delta = rng.next_u64_raw() % 50;
                now = now.saturating_add(restart_delta);

                // Verify rollback rejection against the previous snapshot generation.
                if let Some(ref prev_v) = last_vault_snap {
                    assert_eq!(
                        VaultCompartment::import_snapshot(
                            prev_v,
                            &backup_key,
                            SecretKey::generate_boxed(&mut rng),
                            vault_gen,
                            now,
                            &mut rng
                        )
                        .err(),
                        Some(CommsError::SnapshotRollbackRejected)
                    );
                }
                if let Some(ref prev_e) = last_evidence_snap {
                    assert_eq!(
                        EvidenceLedger::import_snapshot(prev_e, &backup_key, evidence_gen, 0).err(),
                        Some(CommsError::SnapshotRollbackRejected)
                    );
                }

                let parsed_v = EncryptedVaultSnapshot::from_bytes(&v_bytes)?;
                let parsed_e = EncryptedEvidenceSnapshot::from_bytes(&e_bytes)?;

                // Import both compartments independently after simulated restart!
                let (mut restored_v_only, v_rep) = VaultCompartment::import_snapshot(
                    &parsed_v,
                    &backup_key,
                    SecretKey::generate_boxed(&mut rng),
                    vault_gen,
                    now,
                    &mut rng,
                )?;
                let (restored_e, e_rep) = EvidenceLedger::import_snapshot(
                    &parsed_e,
                    &backup_key,
                    evidence_gen,
                    oracle_evidence.len(),
                )?;

                for id in expired_before_export {
                    oracle_msgs.remove(&id);
                    assert!(!restored_v_only.contains_message(&id));
                }
                let expected_expired_on_restore: Vec<MessageId> = oracle_msgs
                    .iter()
                    .filter_map(|(id, m)| if m.is_expired(now) { Some(*id) } else { None })
                    .collect();
                assert_eq!(v_rep.generation, vault_gen);
                assert_eq!(v_rep.purged_on_restore, expected_expired_on_restore.len());
                for id in expected_expired_on_restore {
                    oracle_msgs.remove(&id);
                    assert!(!restored_v_only.contains_message(&id));
                }
                assert_eq!(v_rep.restored_count, oracle_msgs.len());
                assert_eq!(restored_v_only.message_count(), oracle_msgs.len());

                // Verify every surviving message decrypts identically after restart!
                for (id, expected) in &oracle_msgs {
                    assert_eq!(
                        restored_v_only.read_message(id, now)?.as_slice(),
                        expected.plaintext.as_slice()
                    );
                }

                assert_eq!(e_rep.generation, evidence_gen);
                assert_eq!(e_rep.restored_count, oracle_evidence.len());

                // Also test in-place transactional restore on live `vault` preserving `vault.evidence`!
                let live_rep =
                    vault.restore_messages_from_snapshot(&parsed_v, &backup_key, vault_gen, now)?;
                assert_eq!(live_rep, v_rep);
                standalone_evidence = restored_e;

                if early_purged_vault_snap.is_none() {
                    early_purged_vault_snap = Some(v_snap.clone());
                }
                last_vault_snap = Some(v_snap);
                last_evidence_snap = Some(e_snap);
            }
        }

        // CRITICAL CR-COM-001 INVARIANT CHECKED ON EVERY SINGLE STEP:
        // EvidenceLedger is strictly immutable and never loses or alters a single record!
        verify_evidence_invariant(&vault, &standalone_evidence, &oracle_evidence);
    }

    // Final cross-compartment proof: restoring an early/stale vault snapshot into `vault`
    // STILL leaves `vault.evidence_ledger()` 100% identical to `oracle_evidence`!
    if let Some(ref early_snap) = early_purged_vault_snap {
        let _ = vault.restore_messages_from_snapshot(early_snap, &backup_key, 0, now)?;
        verify_evidence_invariant(&vault, &standalone_evidence, &oracle_evidence);
    }

    Ok(())
}

#[test]
fn fuzz_interleaved_ratchet_queue_snapshot_restart_evidence_invariants() -> Result<(), CommsError> {
    // 1,000 randomized state-machine steps for XChaCha20-Poly1305 + 1,000 for AES-256-GCM = 2,000 steps.
    run_interleaved_state_machine(
        CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
        0xDEAD_BEEF_1111_2222,
        1_000,
    )?;
    run_interleaved_state_machine(
        CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
        0xCAFE_BABE_3333_4444,
        1_000,
    )?;
    Ok(())
}
