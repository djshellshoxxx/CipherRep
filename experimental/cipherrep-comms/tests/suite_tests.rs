//! Tests for versioned communication suites and fail-closed negotiation (`suite.rs`).

use cipherrep_comms::CommsError;
use cipherrep_comms::suite::{
    CommSuite, PLAINTEXT_WIRE_ID, PROTOCOL_VERSION, SuitePolicy, hkdf_labels,
};

#[test]
fn suite_properties_and_roundtrip_ids() -> Result<(), CommsError> {
    let xchacha = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;
    let aes = CommSuite::Aes256GcmX25519HkdfSha256V0Exp;
    let psk = CommSuite::StaticPskXChaCha20Poly1305V0Exp;

    assert_eq!(CommSuite::default_forward_secret(), xchacha);
    assert!(xchacha.is_forward_secret());
    assert!(aes.is_forward_secret());
    assert!(!psk.is_forward_secret());

    assert_eq!(xchacha.nonce_len(), 24);
    assert_eq!(aes.nonce_len(), 12);
    assert_eq!(psk.nonce_len(), 24);
    assert_eq!(xchacha.tag_len(), 16);
    assert_eq!(aes.tag_len(), 16);
    assert_eq!(psk.tag_len(), 16);

    for suite in [xchacha, aes, psk] {
        assert_eq!(CommSuite::from_wire_id(suite.wire_id())?, suite);
        assert_eq!(CommSuite::from_id(suite.id())?, suite);
        assert_ne!(suite.wire_id(), PLAINTEXT_WIRE_ID);
    }
    assert_ne!(xchacha.wire_id(), aes.wire_id());
    assert_ne!(xchacha.wire_id(), psk.wire_id());
    assert_ne!(aes.wire_id(), psk.wire_id());
    Ok(())
}

#[test]
fn plaintext_fallback_ids_are_explicitly_rejected() {
    assert_eq!(
        CommSuite::from_wire_id(PLAINTEXT_WIRE_ID),
        Err(CommsError::PlaintextFallbackForbidden)
    );
    for raw in [
        "",
        "none",
        "plaintext",
        "null",
        "PLAINTEXT",
        "NONE",
        "NULL",
        "cipherrep.comms.none",
    ] {
        assert_eq!(
            CommSuite::from_id(raw),
            Err(CommsError::PlaintextFallbackForbidden)
        );
    }
    assert_eq!(
        CommSuite::from_wire_id(0x9999),
        Err(CommsError::UnsupportedSuite)
    );
    assert_eq!(
        CommSuite::from_id("cipherrep.comms.unknown.v99"),
        Err(CommsError::UnsupportedSuite)
    );
}

#[test]
fn negotiate_prefers_local_policy_order_and_rejects_bad_version() -> Result<(), CommsError> {
    let policy = SuitePolicy::default_forward_secret();
    let aes_id = CommSuite::Aes256GcmX25519HkdfSha256V0Exp.wire_id();
    let xchacha_id = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp.wire_id();

    // Even if peer lists AES first, local policy prefers XChaCha20-Poly1305.
    let chosen = policy.negotiate(PROTOCOL_VERSION, &[aes_id, xchacha_id], None)?;
    assert_eq!(chosen, CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp);

    // If peer only offers AES, AES is selected.
    let chosen_aes = policy.negotiate(PROTOCOL_VERSION, &[aes_id], None)?;
    assert_eq!(chosen_aes, CommSuite::Aes256GcmX25519HkdfSha256V0Exp);

    // Unknown version fails closed.
    assert_eq!(
        policy.negotiate(PROTOCOL_VERSION + 1, &[xchacha_id], None),
        Err(CommsError::UnsupportedProtocolVersion)
    );

    // Empty offer fails closed.
    assert_eq!(
        policy.negotiate(PROTOCOL_VERSION, &[], None),
        Err(CommsError::UnsupportedSuite)
    );
    Ok(())
}

#[test]
fn negotiate_rejects_plaintext_offer_even_with_valid_suites() {
    let policy = SuitePolicy::default_forward_secret();
    let xchacha_id = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp.wire_id();

    assert_eq!(
        policy.negotiate(PROTOCOL_VERSION, &[PLAINTEXT_WIRE_ID], None),
        Err(CommsError::PlaintextFallbackForbidden)
    );
    assert_eq!(
        policy.negotiate(PROTOCOL_VERSION, &[xchacha_id, PLAINTEXT_WIRE_ID], None),
        Err(CommsError::PlaintextFallbackForbidden)
    );
}

#[test]
fn negotiate_requires_explicit_opt_in_for_non_fs_and_forbids_downgrade() -> Result<(), CommsError> {
    let psk = CommSuite::StaticPskXChaCha20Poly1305V0Exp;
    let xchacha = CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp;

    // Default policy rejects non-FS offer.
    let default_policy = SuitePolicy::default_forward_secret();
    assert_eq!(
        default_policy.negotiate(PROTOCOL_VERSION, &[psk.wire_id()], None),
        Err(CommsError::NonForwardSecretNotPermitted)
    );

    // Even if someone manually puts static PSK into allowed_suites without flipping the boolean flag,
    // negotiate MUST STILL reject fail-closed!
    let misconfigured = SuitePolicy {
        allowed_suites: vec![psk],
        allow_non_forward_secret: false,
        protocol_version: PROTOCOL_VERSION,
    };
    assert_eq!(
        misconfigured.negotiate(PROTOCOL_VERSION, &[psk.wire_id()], None),
        Err(CommsError::NonForwardSecretNotPermitted)
    );

    // Explicit opt-in succeeds ONLY when there is no prior forward-secret suite.
    let opt_in_policy = SuitePolicy::with_non_forward_secret_opt_in(vec![xchacha, psk])?;
    assert_eq!(
        opt_in_policy.negotiate(PROTOCOL_VERSION, &[psk.wire_id()], None)?,
        psk
    );

    // Silent downgrade from FS to non-FS is ALWAYS rejected, even with opt-in!
    assert_eq!(
        opt_in_policy.negotiate(PROTOCOL_VERSION, &[psk.wire_id()], Some(xchacha)),
        Err(CommsError::DowngradeRejected)
    );

    // Re-negotiating between two FS suites is allowed.
    let aes = CommSuite::Aes256GcmX25519HkdfSha256V0Exp;
    let fs_policy = SuitePolicy::default_forward_secret();
    assert_eq!(
        fs_policy.negotiate(PROTOCOL_VERSION, &[aes.wire_id()], Some(xchacha))?,
        aes
    );
    Ok(())
}

#[test]
fn hkdf_labels_are_domain_separated_and_unique() {
    let labels: [&[u8]; 11] = [
        hkdf_labels::ROOT_INIT,
        hkdf_labels::DH_RATCHET,
        hkdf_labels::CHAIN_STEP,
        hkdf_labels::MESSAGE_KEY,
        hkdf_labels::MESSAGE_NONCE,
        hkdf_labels::STORAGE_WRAP,
        hkdf_labels::STORAGE_NONCE,
        hkdf_labels::STATIC_PSK_MESSAGE_KEY,
        hkdf_labels::STATIC_PSK_MESSAGE_NONCE,
        hkdf_labels::VAULT_SNAPSHOT,
        hkdf_labels::EVIDENCE_SNAPSHOT,
    ];
    for (i, a) in labels.iter().enumerate() {
        assert!(a.starts_with(b"cipherrep.exp.comms.v0."));
        for b in labels.iter().skip(i + 1) {
            assert_ne!(a, b);
        }
    }
}
