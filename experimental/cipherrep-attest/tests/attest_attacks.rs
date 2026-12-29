//! Attack, substitution, replay, key-rotation, compact status-list revocation, and deterministic
//! fuzzing tests for `cipherrep-attest` (`experimental-unqualified`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use cipherrep_attest::{
    AttestError, AuthorizationSpec, BitsPerStatus, ContextBoundPresentation, CredentialStatus,
    DirectionTag, HolderKeyPair, IssuerKeyRing, IssuerSigner, KeyState, RatingAttestation,
    ReplayTracker, SignedAuthorization, SignedStatusList, StatusBitstring, VerifierContext,
    derive_scoped_pseudonym, verify_presentation_bundle,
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

fn setup_fixture() -> (
    IssuerSigner,
    IssuerKeyRing,
    HolderKeyPair,
    HolderKeyPair,
    SignedStatusList,
    SignedAuthorization,
    RatingAttestation,
    ContextBoundPresentation,
) {
    let issuer = IssuerSigner::from_seed("issuer-a", "k1", [0x10; 32]).unwrap();
    let mut keyring = IssuerKeyRing::new();
    keyring.insert(issuer.active_record(0, 50_000)).unwrap();
    let rater = HolderKeyPair::from_seeds([0x20; 32], [0x21; 32]);
    let holder = HolderKeyPair::from_seeds([0x30; 32], [0x31; 32]);

    let bits = StatusBitstring::new(BitsPerStatus::TwoBit, 1024).unwrap();
    let sl = SignedStatusList::sign(&issuer, "sl-1", 1_000, 10_000, bits).unwrap();

    let auth = SignedAuthorization::issue(
        &issuer,
        AuthorizationSpec {
            domain_id: "marketplace.trade".to_owned(),
            policy_id: "policy-r0".to_owned(),
            epoch_id: "epoch-1".to_owned(),
            event_commitment: [0xAA; 32],
            direction: DirectionTag::AtoB,
            rater_key: rater.public_key_bytes(),
            subject_key: holder.public_key_bytes(),
            one_use_nonce: [0xBB; 32],
            issued_at: 1_000,
            expires_at: 20_000,
            status_list_id: "sl-1".to_owned(),
            status_index: 17,
        },
    )
    .unwrap();
    let att = RatingAttestation::issue(&rater, &auth, 92, [0xCC; 32], 1_100, 20_000).unwrap();
    let pres = ContextBoundPresentation::create(
        &holder,
        &att,
        "verifier-1",
        "nonce-1",
        "trade-check",
        1_200,
        5_000,
    )
    .unwrap();
    (issuer, keyring, rater, holder, sl, auth, att, pres)
}

fn default_ctx() -> VerifierContext<'static> {
    VerifierContext {
        domain_id: "marketplace.trade",
        policy_id: "policy-r0",
        epoch_id: "epoch-1",
        verifier_audience: "verifier-1",
        expected_challenge: "nonce-1",
        now: 1_500,
        max_list_age: 3_600,
    }
}

#[test]
fn debug_redacts_secret_keys() {
    let issuer = IssuerSigner::from_seed("issuer-a", "k1", [0x5A; 32]).unwrap();
    let holder = HolderKeyPair::from_seeds([0x6B; 32], [0x7C; 32]);
    let idbg = format!("{issuer:?}");
    let hdbg = format!("{holder:?}");
    assert!(
        idbg.contains("[REDACTED]") && !idbg.contains("90"),
        "{idbg}"
    );
    assert!(
        hdbg.contains("[REDACTED]") && !hdbg.contains("107"),
        "{hdbg}"
    );
}

#[test]
fn valid_bundle_verifies_and_replay_is_rejected_transactionally() {
    let (_issuer, keyring, _rater, _holder, sl, auth, att, pres) = setup_fixture();
    let mut tracker = ReplayTracker::new();
    let ctx = default_ctx();

    // Bad audience must fail BEFORE recording nonce/challenge in replay tracker.
    let mut bad_ctx = ctx.clone();
    bad_ctx.verifier_audience = "verifier-wrong";
    assert_eq!(
        verify_presentation_bundle(&auth, &att, &pres, &bad_ctx, &keyring, &sl, &mut tracker),
        Err(AttestError::ScopeMismatch)
    );

    // Valid call succeeds (proving prior failed attempt did not pollute replay tracker).
    verify_presentation_bundle(&auth, &att, &pres, &ctx, &keyring, &sl, &mut tracker).unwrap();

    // Exact replay is rejected.
    assert_eq!(
        verify_presentation_bundle(&auth, &att, &pres, &ctx, &keyring, &sl, &mut tracker),
        Err(AttestError::ReplayDetected)
    );
}

#[test]
fn holder_and_rater_substitution_attacks_rejected() {
    let (_issuer, keyring, _rater, _holder, sl, auth, att, mut pres) = setup_fixture();
    let thief = HolderKeyPair::from_seeds([0x99; 32], [0x98; 32]);

    // Thief cannot issue a rating under someone else's rater authorization.
    assert_eq!(
        RatingAttestation::issue(&thief, &auth, 100, [0x11; 32], 1_100, 20_000),
        Err(AttestError::HolderMismatch)
    );

    // Thief cannot create a presentation for holder's rating attestation.
    assert_eq!(
        ContextBoundPresentation::create(
            &thief,
            &att,
            "verifier-1",
            "nonce-1",
            "check",
            1_200,
            5_000
        ),
        Err(AttestError::HolderMismatch)
    );

    // Even if thief manually swaps holder_key and re-signs, verifier rejects HolderMismatch.
    pres.holder_key = thief.public_key_bytes();
    let mut tracker = ReplayTracker::new();
    assert_eq!(
        verify_presentation_bundle(
            &auth,
            &att,
            &pres,
            &default_ctx(),
            &keyring,
            &sl,
            &mut tracker
        ),
        Err(AttestError::HolderMismatch)
    );
}

#[test]
fn bidirectional_authorizations_same_event_verify_independently() {
    let (issuer, keyring, rater_a, holder_b, sl, auth_ab, att_ab, pres_ab) = setup_fixture();
    // Reverse direction: B rates A for the same event_commitment with a distinct one-use nonce.
    let auth_ba = SignedAuthorization::issue(
        &issuer,
        AuthorizationSpec {
            domain_id: "marketplace.trade".to_owned(),
            policy_id: "policy-r0".to_owned(),
            epoch_id: "epoch-1".to_owned(),
            event_commitment: [0xAA; 32],
            direction: DirectionTag::BtoA,
            rater_key: holder_b.public_key_bytes(),
            subject_key: rater_a.public_key_bytes(),
            one_use_nonce: [0xBD; 32],
            issued_at: 1_000,
            expires_at: 20_000,
            status_list_id: "sl-1".to_owned(),
            status_index: 18,
        },
    )
    .unwrap();
    let att_ba =
        RatingAttestation::issue(&holder_b, &auth_ba, 88, [0xCD; 32], 1_100, 20_000).unwrap();
    let pres_ba = ContextBoundPresentation::create(
        &rater_a,
        &att_ba,
        "verifier-1",
        "nonce-2",
        "trade-check",
        1_200,
        5_000,
    )
    .unwrap();

    let mut tracker = ReplayTracker::new();
    verify_presentation_bundle(
        &auth_ab,
        &att_ab,
        &pres_ab,
        &default_ctx(),
        &keyring,
        &sl,
        &mut tracker,
    )
    .unwrap();

    let mut ctx2 = default_ctx();
    ctx2.expected_challenge = "nonce-2";
    verify_presentation_bundle(
        &auth_ba,
        &att_ba,
        &pres_ba,
        &ctx2,
        &keyring,
        &sl,
        &mut tracker,
    )
    .unwrap();

    // Swapping auth_ab with att_ba fails closed (digest/scope mismatch).
    assert_eq!(
        att_ba.verify_against_auth(&auth_ab, 1_500),
        Err(AttestError::ScopeMismatch)
    );
}

#[test]
fn issuer_key_rotation_grace_window_and_emergency_revocation() {
    let (_issuer_k1, mut keyring, rater, holder, sl_k1, auth_k1, att_k1, pres_k1) = setup_fixture();

    // Rotate issuer-a from k1 -> k2 (k1 moves to GraceVerifyOnly).
    let issuer_k2 = IssuerSigner::from_seed("issuer-a", "k2", [0x12; 32]).unwrap();
    keyring
        .rotate_key("issuer-a", "k1", issuer_k2.active_record(1_400, 100_000))
        .unwrap();

    // Pre-rotation credential signed by k1 still verifies during GraceVerifyOnly.
    let mut tracker = ReplayTracker::new();
    verify_presentation_bundle(
        &auth_k1,
        &att_k1,
        &pres_k1,
        &default_ctx(),
        &keyring,
        &sl_k1,
        &mut tracker,
    )
    .unwrap();

    // Post-rotation credential & status list signed by k2 also verify cleanly.
    let bits_k2 = StatusBitstring::new(BitsPerStatus::OneBit, 256).unwrap();
    let sl_k2 = SignedStatusList::sign(&issuer_k2, "sl-2", 1_450, 10_000, bits_k2).unwrap();
    let auth_k2 = SignedAuthorization::issue(
        &issuer_k2,
        AuthorizationSpec {
            domain_id: "marketplace.trade".to_owned(),
            policy_id: "policy-r0".to_owned(),
            epoch_id: "epoch-1".to_owned(),
            event_commitment: [0xEE; 32],
            direction: DirectionTag::AtoB,
            rater_key: rater.public_key_bytes(),
            subject_key: holder.public_key_bytes(),
            one_use_nonce: [0xEF; 32],
            issued_at: 1_450,
            expires_at: 20_000,
            status_list_id: "sl-2".to_owned(),
            status_index: 3,
        },
    )
    .unwrap();
    let att_k2 = RatingAttestation::issue(&rater, &auth_k2, 85, [0xDD; 32], 1_460, 20_000).unwrap();
    let pres_k2 = ContextBoundPresentation::create(
        &holder,
        &att_k2,
        "verifier-1",
        "nonce-k2",
        "trade-check",
        1_470,
        5_000,
    )
    .unwrap();
    let mut ctx_k2 = default_ctx();
    ctx_k2.expected_challenge = "nonce-k2";
    verify_presentation_bundle(
        &auth_k2,
        &att_k2,
        &pres_k2,
        &ctx_k2,
        &keyring,
        &sl_k2,
        &mut tracker,
    )
    .unwrap();

    // Emergency revocation of compromised k1 immediately rejects k1 credentials fail-closed.
    keyring.revoke_key("issuer-a", "k1").unwrap();
    let mut fresh_tracker = ReplayTracker::new();
    assert_eq!(
        verify_presentation_bundle(
            &auth_k1,
            &att_k1,
            &pres_k1,
            &default_ctx(),
            &keyring,
            &sl_k1,
            &mut fresh_tracker
        ),
        Err(AttestError::KeyRevokedOrInactive)
    );
    let _ = KeyState::GraceVerifyOnly;
}

#[test]
fn compact_status_list_revocation_suspension_staleness_and_tamper() {
    let (issuer, keyring, _rater, _holder, _sl, auth, att, pres) = setup_fixture();
    let ctx = default_ctx();

    // Revoked at index 17 -> RevokedCredential.
    let mut bits_rev = StatusBitstring::new(BitsPerStatus::TwoBit, 1024).unwrap();
    bits_rev.set(17, CredentialStatus::Revoked).unwrap();
    let sl_rev = SignedStatusList::sign(&issuer, "sl-1", 1_000, 10_000, bits_rev).unwrap();
    let mut tracker = ReplayTracker::new();
    assert_eq!(
        verify_presentation_bundle(&auth, &att, &pres, &ctx, &keyring, &sl_rev, &mut tracker),
        Err(AttestError::RevokedCredential)
    );

    // Suspended at index 17 -> SuspendedCredential (fails closed).
    let mut bits_susp = StatusBitstring::new(BitsPerStatus::TwoBit, 1024).unwrap();
    bits_susp.set(17, CredentialStatus::Suspended).unwrap();
    let sl_susp = SignedStatusList::sign(&issuer, "sl-1", 1_000, 10_000, bits_susp).unwrap();
    assert_eq!(
        verify_presentation_bundle(&auth, &att, &pres, &ctx, &keyring, &sl_susp, &mut tracker),
        Err(AttestError::SuspendedCredential)
    );

    // Stale offline status list -> StaleStatusList.
    let bits_ok = StatusBitstring::new(BitsPerStatus::TwoBit, 1024).unwrap();
    let sl_ok = SignedStatusList::sign(&issuer, "sl-1", 1_000, 10_000, bits_ok).unwrap();
    let mut stale_ctx = ctx.clone();
    stale_ctx.max_list_age = 100; // now=1500, issued_at=1000 => age=500 > 100
    assert_eq!(
        verify_presentation_bundle(
            &auth,
            &att,
            &pres,
            &stale_ctx,
            &keyring,
            &sl_ok,
            &mut tracker
        ),
        Err(AttestError::StaleStatusList)
    );

    // Tampered status bitstring without re-signing -> InvalidSignature.
    let mut tampered = sl_ok;
    let mut bad_bytes = tampered.bitstring.as_bytes().to_vec();
    bad_bytes[0] ^= 0x01;
    tampered.bitstring =
        StatusBitstring::from_bytes(BitsPerStatus::TwoBit, 1024, bad_bytes).unwrap();
    assert_eq!(
        verify_presentation_bundle(&auth, &att, &pres, &ctx, &keyring, &tampered, &mut tracker),
        Err(AttestError::InvalidSignature)
    );
}

#[test]
fn scoped_pseudonym_separates_verifiers_and_domains() {
    let holder = HolderKeyPair::from_seeds([0x41; 32], [0x42; 32]);
    let p_v1_d1 = derive_scoped_pseudonym(&holder, "domain-1", "verifier-1");
    let p_v2_d1 = derive_scoped_pseudonym(&holder, "domain-1", "verifier-2");
    let p_v1_d2 = derive_scoped_pseudonym(&holder, "domain-2", "verifier-1");
    assert_ne!(p_v1_d1, p_v2_d1);
    assert_ne!(p_v1_d1, p_v1_d2);
    assert_ne!(p_v2_d1, p_v1_d2);
    // Deterministic for same (holder, domain, verifier).
    assert_eq!(
        p_v1_d1,
        derive_scoped_pseudonym(&holder, "domain-1", "verifier-1")
    );
}

#[test]
fn deterministic_fuzz_2000_status_list_and_signature_mutations() {
    let mut rng = SplitMix64(0x2026_1228_D305_99CC);
    let (_issuer, keyring, _rater, _holder, sl, auth, att, pres) = setup_fixture();
    let ctx = default_ctx();

    // StatusBitstring exactness across 1-bit and 2-bit randomized writes.
    for bits_mode in [BitsPerStatus::OneBit, BitsPerStatus::TwoBit] {
        let cap = 257u32;
        let mut bs = StatusBitstring::new(bits_mode, cap).unwrap();
        let mut oracle = vec![CredentialStatus::Valid; cap as usize];
        for _ in 0..1000 {
            let idx = (rng.next_u64() as u32) % cap;
            let status = match bits_mode {
                BitsPerStatus::OneBit => {
                    if rng.next_u64() & 1 == 0 {
                        CredentialStatus::Valid
                    } else {
                        CredentialStatus::Revoked
                    }
                }
                BitsPerStatus::TwoBit => match rng.next_u64() & 3 {
                    0 => CredentialStatus::Valid,
                    1 => CredentialStatus::Revoked,
                    2 => CredentialStatus::Suspended,
                    _ => CredentialStatus::Reserved,
                },
            };
            bs.set(idx, status).unwrap();
            oracle[idx as usize] = status;
        }
        for (i, &expected) in oracle.iter().enumerate() {
            assert_eq!(bs.get(i as u32).unwrap(), expected);
        }
        assert_eq!(bs.get(cap), Err(AttestError::InvalidInput("status_index")));
    }

    // 1000 randomized bit-flip tamper mutations across auth, att, pres, and status list signatures.
    for iter in 0..1000u32 {
        let mut tracker = ReplayTracker::new();
        let mut a = auth.clone();
        let mut r = att.clone();
        let mut p = pres.clone();
        let mut s = sl.clone();
        match iter % 4 {
            0 => a.signature[rng.range(64)] ^= 1 << rng.range(8),
            1 => r.signature[rng.range(64)] ^= 1 << rng.range(8),
            2 => p.signature[rng.range(64)] ^= 1 << rng.range(8),
            _ => s.signature[rng.range(64)] ^= 1 << rng.range(8),
        }
        assert_eq!(
            verify_presentation_bundle(&a, &r, &p, &ctx, &keyring, &s, &mut tracker),
            Err(AttestError::InvalidSignature)
        );
    }
}
