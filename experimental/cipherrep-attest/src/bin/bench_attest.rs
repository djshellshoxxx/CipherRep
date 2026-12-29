//! Deterministic synthetic benchmark & DR-0003 §8 linkage/revocation comparison runner for
//! `cipherrep-attest` (`experimental-unqualified`).
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::time::Instant;

use cipherrep_attest::{
    AuthorizationSpec, BitsPerStatus, ContextBoundPresentation, CredentialStatus, DirectionTag,
    HolderKeyPair, IssuerKeyRing, IssuerSigner, RatingAttestation, ReplayTracker,
    SignedAuthorization, SignedStatusList, StatusBitstring, VerifierContext,
    verify_presentation_bundle,
};

fn main() {
    let Ok(issuer) = IssuerSigner::from_seed("issuer-market-a", "key-2026-01", [0x11u8; 32]) else {
        std::process::exit(1);
    };
    let mut keyring = IssuerKeyRing::new();
    if keyring.insert(issuer.active_record(0, 100_000)).is_err() {
        std::process::exit(1);
    }
    let rater = HolderKeyPair::from_seeds([0x22u8; 32], [0x23u8; 32]);
    let holder = HolderKeyPair::from_seeds([0x33u8; 32], [0x34u8; 32]);

    let Ok(mut bits) = StatusBitstring::new(BitsPerStatus::OneBit, 65_536) else {
        std::process::exit(1);
    };
    let _ = bits.set(999, CredentialStatus::Revoked);
    let Ok(status_list) = SignedStatusList::sign(&issuer, "sl-2026-12", 1_000, 10_000, bits) else {
        std::process::exit(1);
    };

    let Ok(auth) = SignedAuthorization::issue(
        &issuer,
        AuthorizationSpec {
            domain_id: "marketplace.trade".to_owned(),
            policy_id: "policy-r0-v0".to_owned(),
            epoch_id: "epoch-2026-12".to_owned(),
            event_commitment: [0x55u8; 32],
            direction: DirectionTag::AtoB,
            rater_key: rater.public_key_bytes(),
            subject_key: holder.public_key_bytes(),
            one_use_nonce: [0x66u8; 32],
            issued_at: 1_000,
            expires_at: 20_000,
            status_list_id: "sl-2026-12".to_owned(),
            status_index: 42,
        },
    ) else {
        std::process::exit(1);
    };
    let Ok(att) = RatingAttestation::issue(&rater, &auth, 95, [0x77u8; 32], 1_100, 20_000) else {
        std::process::exit(1);
    };
    let Ok(pres) = ContextBoundPresentation::create(
        &holder,
        &att,
        "verifier-1",
        "chal-001",
        "marketplace-check",
        1_200,
        5_000,
    ) else {
        std::process::exit(1);
    };

    let iters = 200u32;
    let ctx = VerifierContext {
        domain_id: "marketplace.trade",
        policy_id: "policy-r0-v0",
        epoch_id: "epoch-2026-12",
        verifier_audience: "verifier-1",
        expected_challenge: "chal-001",
        now: 1_500,
        max_list_age: 3_600,
    };
    let t0 = Instant::now();
    for _ in 0..iters {
        let mut tracker = ReplayTracker::new();
        if verify_presentation_bundle(
            &auth,
            &att,
            &pres,
            &ctx,
            &keyring,
            &status_list,
            &mut tracker,
        )
        .is_err()
        {
            std::process::exit(1);
        }
    }
    let full_verify_us = t0.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(iters);

    println!("# cipherrep-attest synthetic size & latency measurements (experimental-unqualified)");
    println!("| Artifact | Encoded bytes | Notes |");
    println!("|---|---:|---|");
    println!(
        "| SignedAuthorization (Ed25519) | {} | Issuer-signed one-use authorization |",
        auth.encoded_byte_len()
    );
    println!(
        "| RatingAttestation (Ed25519) | {} | Rater-signed rating bound to auth digest |",
        att.encoded_byte_len()
    );
    println!(
        "| ContextBoundPresentation (Ed25519) | {} | Holder-signed verifier/challenge binding |",
        pres.encoded_byte_len()
    );
    println!(
        "| Full bundle verify (4x Ed25519 strict + status list) | - | {full_verify_us:.1} us/op |"
    );

    println!("\n## Compact bitstring status-list scaling (offline signed snapshot)");
    println!("| Capacity | 1-bit bytes | 2-bit bytes | Lookup (ns, 1-bit) |");
    println!("|---:|---:|---:|---:|");
    for &cap in &[1_024u32, 16_384, 65_536, 262_144] {
        let (Ok(b1), Ok(b2)) = (
            StatusBitstring::new(BitsPerStatus::OneBit, cap),
            StatusBitstring::new(BitsPerStatus::TwoBit, cap),
        ) else {
            std::process::exit(1);
        };
        let (Ok(s1), Ok(s2)) = (
            SignedStatusList::sign(&issuer, "sl-bench", 1_000, 10_000, b1),
            SignedStatusList::sign(&issuer, "sl-bench", 1_000, 10_000, b2),
        ) else {
            std::process::exit(1);
        };
        let lookup_iters = 10_000u32;
        let tl = Instant::now();
        let mut ok_count = 0u32;
        for i in 0..lookup_iters {
            if matches!(s1.bitstring.get(i % cap), Ok(CredentialStatus::Valid)) {
                ok_count = ok_count.wrapping_add(1);
            }
        }
        let lookup_ns = tl.elapsed().as_secs_f64() * 1_000_000_000.0 / f64::from(lookup_iters);
        println!(
            "| {cap} | {} | {} | {lookup_ns:.1} (checked={ok_count}) |",
            s1.encoded_byte_len(),
            s2.encoded_byte_len()
        );
    }

    // DR-0003 §8 two-verifier linkability observation
    let Ok(pres_v2) = ContextBoundPresentation::create(
        &holder,
        &att,
        "verifier-2",
        "chal-002",
        "marketplace-check",
        1_200,
        5_000,
    ) else {
        std::process::exit(1);
    };
    println!("\n## DR-0003 §8 cross-verifier linkage observation (V1 vs V2)");
    println!(
        "- scoped_pseudonym(V1) == scoped_pseudonym(V2): {} (domain/audience-isolated HKDF)",
        pres.scoped_pseudonym == pres_v2.scoped_pseudonym
    );
    println!(
        "- raw Ed25519 holder_key / issuer signature identical across V1 & V2: {} (LINKABLE -> confirms anonymous credentials / BBS+ or ZK needed under D3/D5)",
        pres.holder_key == pres_v2.holder_key
            && pres.attestation_digest == pres_v2.attestation_digest
    );
}
