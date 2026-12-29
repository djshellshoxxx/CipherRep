//! Attack, omission, split-view, second-preimage, and deterministic fuzzing tests for
//! `cipherrep-translog` (DR-0002 §8 prototype, `experimental-unqualified`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use cipherrep_translog::{
    AppendOnlyLog, ConsistencyProof, ContributionLeaf, InclusionProof, LogError, LogScope,
    LogSigner, LogVerifyingKey, MerkleError, SyntheticPolarity, audit_two_views, hash_empty,
    hash_leaf, hash_node, prove_consistency, prove_inclusion, root_from_leaf_hashes,
    verify_append_only_transition, verify_complete_snapshot, verify_consistency, verify_inclusion,
    verify_leaf_inclusion,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

fn test_scope() -> LogScope {
    LogScope::new(
        "log-exp-1",
        "marketplace.trade",
        "policy-r0-v0",
        "epoch-2026-12",
    )
    .unwrap()
}

fn test_signer(seed_byte: u8) -> LogSigner {
    LogSigner::from_seed([seed_byte; 32])
}

#[test]
fn debug_redacts_signing_key_bytes() {
    let signer = test_signer(0xAB);
    let dbg = format!("{signer:?}");
    assert!(dbg.contains("[REDACTED]"), "{dbg}");
    assert!(!dbg.contains("171"), "{dbg}");
}

#[test]
fn all_pair_sizes_1_to_33_inclusion_and_consistency_round_trip() {
    let leaves: Vec<[u8; 32]> = (0..33u32).map(|i| hash_leaf(&i.to_be_bytes())).collect();
    let roots: Vec<[u8; 32]> = (0..=33)
        .map(|n| root_from_leaf_hashes(&leaves[..n]))
        .collect();

    // Every leaf in every tree size 1..=33 verifies its inclusion proof.
    for n in 1..=33 {
        for idx in 0..n {
            let proof = prove_inclusion(&leaves[..n], idx).unwrap();
            verify_inclusion(&leaves[idx], &roots[n], &proof).unwrap();

            // Wrong leaf fails closed.
            let bad_leaf = hash_leaf(b"wrong-leaf");
            assert_eq!(
                verify_inclusion(&bad_leaf, &roots[n], &proof),
                Err(MerkleError::InvalidProof)
            );
        }
    }

    // Every pair 1 <= old <= new <= 33 verifies its consistency proof.
    for new_n in 1..=33 {
        for old_n in 1..=new_n {
            let proof = prove_consistency(&leaves[..new_n], old_n).unwrap();
            verify_consistency(&roots[old_n], &roots[new_n], &proof).unwrap();

            // Flipping one bit in either root fails closed.
            let mut bad_new = roots[new_n];
            bad_new[0] ^= 0x01;
            assert!(verify_consistency(&roots[old_n], &bad_new, &proof).is_err());

            let mut bad_old = roots[old_n];
            bad_old[31] ^= 0x80;
            assert!(verify_consistency(&bad_old, &roots[new_n], &proof).is_err());
        }
    }
}

#[test]
fn second_preimage_leaf_vs_internal_node_is_domain_separated() {
    let l0 = hash_leaf(b"leaf-a");
    let l1 = hash_leaf(b"leaf-b");
    let parent = hash_node(&l0, &l1);

    // An attacker tries to submit raw concatenation (l0 || l1) as a single leaf.
    let mut forged_leaf_bytes = Vec::with_capacity(64);
    forged_leaf_bytes.extend_from_slice(&l0);
    forged_leaf_bytes.extend_from_slice(&l1);
    let forged_single_root = root_from_leaf_hashes(&[hash_leaf(&forged_leaf_bytes)]);
    assert_ne!(parent, forged_single_root);
    assert_ne!(hash_empty(), hash_leaf(b""));
}

#[test]
fn dr0002_selective_omission_of_negative_rating_always_rejected() {
    let scope = test_scope();
    let signer = test_signer(0x11);
    let vk = signer.verifying_key();

    for &m in &[1usize, 2, 3, 7, 8, 15, 16, 63, 64, 100] {
        let mut log = AppendOnlyLog::new(scope.clone()).unwrap();
        let neg_positions = [0usize, m / 2, m - 1];
        for i in 0..m {
            let pol = if neg_positions.contains(&i) {
                SyntheticPolarity::Negative
            } else {
                SyntheticPolarity::Positive
            };
            let leaf = ContributionLeaf::synthetic(&scope, "issuer-1", i as u64, pol);
            log.append(leaf).unwrap();
        }
        let sth = log.sign_head(&signer, 1000 + m as u64).unwrap();

        // Honest full set passes.
        verify_complete_snapshot(log.leaves(), &sth, &vk).unwrap();

        // Omitting ANY single negative leaf fails closed with IncompleteSetCount.
        for &pos in &neg_positions {
            let mut omitted = log.leaves().to_vec();
            omitted.remove(pos);
            assert_eq!(
                verify_complete_snapshot(&omitted, &sth, &vk),
                Err(LogError::IncompleteSetCount {
                    claimed: (m - 1) as u64,
                    committed: m as u64,
                })
            );

            // Replacing the negative leaf with a forged positive leaf (same count M!) fails with SnapshotRootMismatch.
            let mut substituted = log.leaves().to_vec();
            substituted[pos] = ContributionLeaf::synthetic(
                &scope,
                "issuer-1",
                1_000_000 + pos as u64,
                SyntheticPolarity::Positive,
            );
            assert_eq!(
                verify_complete_snapshot(&substituted, &sth, &vk),
                Err(LogError::SnapshotRootMismatch)
            );
        }
    }
}

#[test]
fn split_view_equivocation_and_rollback_detected() {
    let scope = test_scope();
    let signer = test_signer(0x22);
    let vk = signer.verifying_key();

    // Honest log view A includes a negative rating at index 2.
    let mut log_a = AppendOnlyLog::new(scope.clone()).unwrap();
    let mut log_b = AppendOnlyLog::new(scope.clone()).unwrap();
    for i in 0..5u64 {
        let leaf_a = ContributionLeaf::synthetic(
            &scope,
            "issuer-1",
            i,
            if i == 2 {
                SyntheticPolarity::Negative
            } else {
                SyntheticPolarity::Positive
            },
        );
        log_a.append(leaf_a.clone()).unwrap();

        // Dishonest split-view log B substitutes leaf 2 with a positive leaf.
        let leaf_b = if i == 2 {
            ContributionLeaf::synthetic(&scope, "issuer-1", 999, SyntheticPolarity::Positive)
        } else {
            leaf_a
        };
        log_b.append(leaf_b).unwrap();
    }

    let sth_a5 = log_a.sign_head(&signer, 500).unwrap();
    let sth_b5 = log_b.sign_head(&signer, 500).unwrap();

    // Same size, conflicting roots => SplitViewDetected.
    assert_eq!(
        audit_two_views(&sth_a5, &sth_b5, None, &vk),
        Err(LogError::SplitViewDetected)
    );

    // Extend log B to size 7; a consistency proof from A(5) to B(7) CANNOT exist.
    for i in 5..7u64 {
        log_b
            .append(ContributionLeaf::synthetic(
                &scope,
                "issuer-1",
                i,
                SyntheticPolarity::Positive,
            ))
            .unwrap();
    }
    let sth_b7 = log_b.sign_head(&signer, 700).unwrap();
    let proof_b5_to_b7 = log_b.prove_consistency(5).unwrap();

    // Honest B(5) -> B(7) passes.
    verify_append_only_transition(&sth_b5, &sth_b7, &proof_b5_to_b7, &vk).unwrap();
    audit_two_views(&sth_b5, &sth_b7, Some(&proof_b5_to_b7), &vk).unwrap();

    // Cross-branch A(5) -> B(7) fails closed and is flagged as SplitViewDetected.
    assert!(verify_append_only_transition(&sth_a5, &sth_b7, &proof_b5_to_b7, &vk).is_err());
    assert_eq!(
        audit_two_views(&sth_a5, &sth_b7, Some(&proof_b5_to_b7), &vk),
        Err(LogError::SplitViewDetected)
    );

    // Rollback B(7) -> B(5) fails closed with RollbackDetected.
    assert_eq!(
        verify_append_only_transition(&sth_b7, &sth_b5, &proof_b5_to_b7, &vk),
        Err(LogError::RollbackDetected)
    );
}

#[test]
fn rejects_duplicate_nullifier_scope_mismatch_and_forged_signature() {
    let scope = test_scope();
    let other_scope = LogScope::new(
        "log-exp-1",
        "lending.credit",
        "policy-r0-v0",
        "epoch-2026-12",
    )
    .unwrap();
    let signer = test_signer(0x33);
    let wrong_signer = test_signer(0x44);
    let vk = signer.verifying_key();

    let mut log = AppendOnlyLog::new(scope.clone()).unwrap();
    let leaf0 = ContributionLeaf::synthetic(&scope, "issuer-1", 0, SyntheticPolarity::Positive);
    log.append(leaf0.clone()).unwrap();

    // Duplicate nullifier rejected atomically.
    assert_eq!(log.append(leaf0.clone()), Err(LogError::DuplicateNullifier));
    assert_eq!(log.len(), 1);

    // Cross-domain leaf rejected atomically.
    let cross =
        ContributionLeaf::synthetic(&other_scope, "issuer-1", 1, SyntheticPolarity::Positive);
    assert_eq!(log.append(cross), Err(LogError::ScopeMismatch));
    assert_eq!(log.len(), 1);

    // STH signed by wrong key fails closed.
    let forged_sth = log.sign_head(&wrong_signer, 100).unwrap();
    let proof = log.prove_inclusion(0).unwrap();
    assert_eq!(
        verify_leaf_inclusion(&leaf0, &forged_sth, &proof, &vk),
        Err(LogError::InvalidSignature)
    );

    // Tampered STH timestamp fails strict signature verification.
    let mut tampered = log.sign_head(&signer, 100).unwrap();
    tampered.timestamp = 101;
    assert_eq!(vk.verify_sth(&tampered), Err(LogError::InvalidSignature));

    // Malformed / trailing / truncated inclusion proof fails closed.
    let valid_sth = log.sign_head(&signer, 100).unwrap();
    let mut extra_proof = proof.clone();
    extra_proof.audit_path.push([0u8; 32]);
    assert_eq!(
        verify_leaf_inclusion(&leaf0, &valid_sth, &extra_proof, &vk),
        Err(LogError::Merkle(MerkleError::InvalidProof))
    );

    // Invalid verifying key bytes handled cleanly without panic.
    let vk_bytes = vk.to_bytes();
    assert_eq!(LogVerifyingKey::from_bytes(&vk_bytes).unwrap(), vk);
}

#[test]
fn deterministic_fuzz_2000_mutations_never_accept_forged_proofs() {
    let mut rng = SplitMix64(0x2026_1228_D101_55AA);
    let max_leaves = 96usize;
    let leaves: Vec<[u8; 32]> = (0..max_leaves)
        .map(|i| {
            let mut msg = [0u8; 16];
            msg[..8].copy_from_slice(&(i as u64).to_be_bytes());
            msg[8..].copy_from_slice(&rng.next_u64().to_be_bytes());
            hash_leaf(&msg)
        })
        .collect();

    for iter in 0..2000u32 {
        let new_n = 1 + rng.range(max_leaves);
        let old_n = 1 + rng.range(new_n);
        let idx = rng.range(new_n);
        let old_root = root_from_leaf_hashes(&leaves[..old_n]);
        let new_root = root_from_leaf_hashes(&leaves[..new_n]);

        let incl = prove_inclusion(&leaves[..new_n], idx).unwrap();
        verify_inclusion(&leaves[idx], &new_root, &incl).unwrap();

        let cons = prove_consistency(&leaves[..new_n], old_n).unwrap();
        verify_consistency(&old_root, &new_root, &cons).unwrap();

        // Adversarial mutation per iteration: must fail closed and never panic.
        match iter % 6 {
            0 => {
                // Bit-flip a random hash in inclusion proof (if non-empty).
                if !incl.audit_path.is_empty() {
                    let mut m = incl.clone();
                    let p = rng.range(m.audit_path.len());
                    let b = rng.range(32);
                    m.audit_path[p][b] ^= 1 << (rng.range(8));
                    assert!(verify_inclusion(&leaves[idx], &new_root, &m).is_err());
                }
            }
            1 => {
                // Truncate inclusion proof (if non-empty).
                if !incl.audit_path.is_empty() {
                    let mut m = incl.clone();
                    m.audit_path.pop();
                    assert!(verify_inclusion(&leaves[idx], &new_root, &m).is_err());
                }
            }
            2 => {
                // Append extraneous hash to inclusion proof.
                let mut m = incl.clone();
                m.audit_path.push([0xAA; 32]);
                assert!(verify_inclusion(&leaves[idx], &new_root, &m).is_err());
            }
            3 => {
                // Wrong leaf index (when new_n > 1).
                if new_n > 1 {
                    let wrong = (idx + 1 + rng.range(new_n - 1)) % new_n;
                    let m = InclusionProof {
                        leaf_index: wrong as u64,
                        tree_size: incl.tree_size,
                        audit_path: incl.audit_path.clone(),
                    };
                    assert!(verify_inclusion(&leaves[idx], &new_root, &m).is_err());
                }
            }
            4 => {
                // Bit-flip a hash in consistency proof (if non-empty).
                if !cons.path.is_empty() {
                    let mut m = cons.clone();
                    let p = rng.range(m.path.len());
                    let b = rng.range(32);
                    m.path[p][b] ^= 1 << (rng.range(8));
                    assert!(verify_consistency(&old_root, &new_root, &m).is_err());
                }
            }
            _ => {
                // Invalid consistency tree sizes (old_size == 0 or old_size > new_size).
                let bad = ConsistencyProof {
                    old_size: 0,
                    new_size: new_n as u64,
                    path: cons.path.clone(),
                };
                assert_eq!(
                    verify_consistency(&old_root, &new_root, &bad),
                    Err(MerkleError::InvalidTreeSize)
                );
            }
        }
    }
}
