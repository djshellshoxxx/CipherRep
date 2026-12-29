//! Deterministic synthetic benchmark & DR-0002 §8 omission experiment runner for `cipherrep-translog`.
//!
//! Qualification status: `experimental-unqualified`. Measures inclusion/consistency proof sizes
//! and verification wall times on synthetic inputs only to inform owner review of gate `D1`.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::time::Instant;

use cipherrep_translog::{
    AppendOnlyLog, ContributionLeaf, LogScope, LogSigner, SyntheticPolarity,
    verify_append_only_transition, verify_complete_snapshot, verify_leaf_inclusion,
};

fn main() {
    let Ok(scope) = LogScope::new(
        "exp-translog-bench",
        "marketplace.trade",
        "policy-r0-v0",
        "epoch-2026-12",
    ) else {
        eprintln!("failed to construct benchmark scope");
        std::process::exit(1);
    };
    let signer = LogSigner::from_seed([0x42u8; 32]);
    let vk = signer.verifying_key();

    println!("# cipherrep-translog synthetic DR-0002 §8 measurements (experimental-unqualified)");
    println!(
        "| M | incl_bytes | incl_verify_us | cons_bytes | cons_verify_us | full_snap_verify_us | omitted_neg_rejected |"
    );
    println!("|---:|---:|---:|---:|---:|---:|---|");

    for &m in &[16usize, 128, 1024, 4096] {
        let Ok(mut log) = AppendOnlyLog::new(scope.clone()) else {
            std::process::exit(1);
        };
        let old_size = (m / 3).max(1);
        let mut old_sth = None;

        for i in 0..m {
            let pol = if i == m / 3 {
                SyntheticPolarity::Negative
            } else {
                SyntheticPolarity::Positive
            };
            let leaf = ContributionLeaf::synthetic(&scope, "issuer-alpha", i as u64, pol);
            if log.append(leaf).is_err() {
                std::process::exit(1);
            }
            if i + 1 == old_size {
                old_sth = log.sign_head(&signer, 1_000).ok();
            }
        }
        let (Some(old_sth), Ok(new_sth)) = (old_sth, log.sign_head(&signer, 2_000)) else {
            std::process::exit(1);
        };
        let target_idx = m / 3;
        let (Ok(incl), Ok(cons)) = (
            log.prove_inclusion(target_idx),
            log.prove_consistency(old_size),
        ) else {
            std::process::exit(1);
        };
        let Some(target_leaf) = log.leaves().get(target_idx) else {
            std::process::exit(1);
        };

        // Inclusion verification (average over 200 runs for stable microsecond readout).
        let iters = 200u32;
        let t0 = Instant::now();
        for _ in 0..iters {
            if verify_leaf_inclusion(target_leaf, &new_sth, &incl, &vk).is_err() {
                std::process::exit(1);
            }
        }
        let incl_us = t0.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(iters);

        // Consistency verification (average over 200 runs).
        let t1 = Instant::now();
        for _ in 0..iters {
            if verify_append_only_transition(&old_sth, &new_sth, &cons, &vk).is_err() {
                std::process::exit(1);
            }
        }
        let cons_us = t1.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(iters);

        // Complete snapshot verification (average over 20 runs).
        let snap_iters = 20u32;
        let t2 = Instant::now();
        for _ in 0..snap_iters {
            if verify_complete_snapshot(log.leaves(), &new_sth, &vk).is_err() {
                std::process::exit(1);
            }
        }
        let snap_us = t2.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(snap_iters);

        // DR-0002 §8 omission test: omit the single negative rating leaf and require rejection.
        let mut omitted: Vec<ContributionLeaf> = log.leaves().to_vec();
        omitted.remove(target_idx);
        let rejected = verify_complete_snapshot(&omitted, &new_sth, &vk).is_err();

        println!(
            "| {m} | {} | {incl_us:.1} | {} | {cons_us:.1} | {snap_us:.1} | {} |",
            incl.encoded_byte_len(),
            cons.encoded_byte_len(),
            if rejected { "PASS (rejected)" } else { "FAIL" }
        );
    }
}
