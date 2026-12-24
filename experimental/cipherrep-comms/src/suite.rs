//! Versioned communication suites, HKDF domain-separation labels, and fail-closed negotiation.
//!
//! All suites are experimental (`v0-exp`) and unqualified for production use pending
//! independent review and resolution of owner gate D3.

use crate::error::CommsError;

/// Experimental protocol version carried by every message and snapshot.
///
/// Version 1 replaced version 0 when the conversation and storage key derivations, the static PSK
/// message and the vault snapshot payload changed. Version 0 data of any kind, including evidence
/// snapshots, is rejected with [`CommsError::UnsupportedProtocolVersion`]; there is no migration.
pub const PROTOCOL_VERSION: u16 = 1;

/// Reserved wire identifier representing forbidden plaintext/null mode.
pub const PLAINTEXT_WIRE_ID: u16 = 0x0000;

/// Wire identifier for [`CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp`].
const WIRE_ID_XCHACHA20_FS_V0: u16 = 0x0001;
/// Wire identifier for [`CommSuite::Aes256GcmX25519HkdfSha256V0Exp`].
const WIRE_ID_AES256GCM_FS_V0: u16 = 0x0002;
/// Wire identifier for [`CommSuite::StaticPskXChaCha20Poly1305V0Exp`].
const WIRE_ID_STATIC_PSK_XCHACHA20_V0: u16 = 0x0003;

/// Domain-separated HKDF labels (`cipherrep.exp.comms.v0.*`).
///
/// A `.r2` suffix marks a derivation whose inputs changed in protocol version 1, so it can never
/// produce the same output as its version 0 predecessor.
pub mod hkdf_labels {
    /// Initial root key derivation from handshake shared secret.
    pub const ROOT_INIT: &[u8] = b"cipherrep.exp.comms.v0.root-init.r2";
    /// Diffie-Hellman ratchet root/chain key step.
    pub const DH_RATCHET: &[u8] = b"cipherrep.exp.comms.v0.dh-ratchet";
    /// Symmetric chain key advancement step.
    pub const CHAIN_STEP: &[u8] = b"cipherrep.exp.comms.v0.chain-step";
    /// Single-use message AEAD key derivation.
    pub const MESSAGE_KEY: &[u8] = b"cipherrep.exp.comms.v0.message-key";
    /// Single-use deterministic message AEAD nonce derivation.
    pub const MESSAGE_NONCE: &[u8] = b"cipherrep.exp.comms.v0.message-nonce";
    /// Purpose-specific vault storage per-message key derivation.
    pub const STORAGE_WRAP: &[u8] = b"cipherrep.exp.comms.v0.storage-wrap.r2";
    /// Purpose-specific vault storage deterministic nonce derivation.
    pub const STORAGE_NONCE: &[u8] = b"cipherrep.exp.comms.v0.storage-nonce.r2";
    /// Non-forward-secret static PSK per-message key derivation.
    pub const STATIC_PSK_MESSAGE_KEY: &[u8] = b"cipherrep.exp.comms.v0.static-psk-msg-key.r2";
    /// Non-forward-secret static PSK deterministic nonce derivation.
    pub const STATIC_PSK_MESSAGE_NONCE: &[u8] = b"cipherrep.exp.comms.v0.static-psk-msg-nonce.r2";
    /// Purpose-specific encrypted conversational vault backup snapshot key derivation.
    pub const VAULT_SNAPSHOT: &[u8] = b"cipherrep.exp.comms.v0.vault-snapshot";
    /// Purpose-specific encrypted immutable evidence ledger backup snapshot key derivation.
    pub const EVIDENCE_SNAPSHOT: &[u8] = b"cipherrep.exp.comms.v0.evidence-snapshot";
    /// Research-only OTP per-message HMAC-SHA256 key derivation.
    #[cfg(feature = "experimental-otp-research")]
    pub const OTP_MAC_KEY: &[u8] = b"cipherrep.exp.comms.v0.otp-mac-key";
}

/// Versioned experimental communication suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommSuite {
    /// Default forward-secret suite: XChaCha20-Poly1305 (192-bit nonce) + X25519 + HKDF-SHA256.
    XChaCha20Poly1305X25519HkdfSha256V0Exp,
    /// Alternative forward-secret suite: AES-256-GCM (96-bit nonce) + X25519 + HKDF-SHA256.
    Aes256GcmX25519HkdfSha256V0Exp,
    /// Non-forward-secret static PSK suite: XChaCha20-Poly1305 + HKDF-SHA256.
    ///
    /// Requires explicit policy opt-in (`allow_non_forward_secret: true`) and can never be
    /// negotiated as a downgrade from a forward-secret suite.
    StaticPskXChaCha20Poly1305V0Exp,
}

impl CommSuite {
    /// Returns the default forward-secret communication suite.
    #[must_use]
    pub const fn default_forward_secret() -> Self {
        Self::XChaCha20Poly1305X25519HkdfSha256V0Exp
    }

    /// Returns the stable 16-bit wire identifier for this suite.
    #[must_use]
    pub const fn wire_id(self) -> u16 {
        match self {
            Self::XChaCha20Poly1305X25519HkdfSha256V0Exp => WIRE_ID_XCHACHA20_FS_V0,
            Self::Aes256GcmX25519HkdfSha256V0Exp => WIRE_ID_AES256GCM_FS_V0,
            Self::StaticPskXChaCha20Poly1305V0Exp => WIRE_ID_STATIC_PSK_XCHACHA20_V0,
        }
    }

    /// Returns the canonical string identifier for this suite.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305X25519HkdfSha256V0Exp => {
                "cipherrep.comms.xchacha20poly1305-x25519-hkdf-sha256.v0-exp"
            }
            Self::Aes256GcmX25519HkdfSha256V0Exp => {
                "cipherrep.comms.aes256gcm-x25519-hkdf-sha256.v0-exp"
            }
            Self::StaticPskXChaCha20Poly1305V0Exp => {
                "cipherrep.comms.static-psk-xchacha20poly1305.v0-exp"
            }
        }
    }

    /// Parses a wire identifier fail-closed.
    ///
    /// Explicitly rejects `PLAINTEXT_WIRE_ID` (`0x0000`) with
    /// [`CommsError::PlaintextFallbackForbidden`] and any unknown identifier with
    /// [`CommsError::UnsupportedSuite`].
    pub fn from_wire_id(wire_id: u16) -> Result<Self, CommsError> {
        match wire_id {
            PLAINTEXT_WIRE_ID => Err(CommsError::PlaintextFallbackForbidden),
            WIRE_ID_XCHACHA20_FS_V0 => Ok(Self::XChaCha20Poly1305X25519HkdfSha256V0Exp),
            WIRE_ID_AES256GCM_FS_V0 => Ok(Self::Aes256GcmX25519HkdfSha256V0Exp),
            WIRE_ID_STATIC_PSK_XCHACHA20_V0 => Ok(Self::StaticPskXChaCha20Poly1305V0Exp),
            _ => Err(CommsError::UnsupportedSuite),
        }
    }

    /// Parses a canonical string identifier fail-closed.
    ///
    /// Rejects empty, `"none"`, `"plaintext"`, `"null"`, and `cipherrep.comms.none` tokens
    /// with [`CommsError::PlaintextFallbackForbidden`].
    pub fn from_id(id: &str) -> Result<Self, CommsError> {
        if id.is_empty()
            || id.eq_ignore_ascii_case("none")
            || id.eq_ignore_ascii_case("plaintext")
            || id.eq_ignore_ascii_case("null")
            || id.eq_ignore_ascii_case("cipherrep.comms.none")
        {
            return Err(CommsError::PlaintextFallbackForbidden);
        }
        match id {
            "cipherrep.comms.xchacha20poly1305-x25519-hkdf-sha256.v0-exp" => {
                Ok(Self::XChaCha20Poly1305X25519HkdfSha256V0Exp)
            }
            "cipherrep.comms.aes256gcm-x25519-hkdf-sha256.v0-exp" => {
                Ok(Self::Aes256GcmX25519HkdfSha256V0Exp)
            }
            "cipherrep.comms.static-psk-xchacha20poly1305.v0-exp" => {
                Ok(Self::StaticPskXChaCha20Poly1305V0Exp)
            }
            _ => Err(CommsError::UnsupportedSuite),
        }
    }

    /// Returns `true` if this suite provides forward secrecy via ephemeral/ratcheted DH.
    #[must_use]
    pub const fn is_forward_secret(self) -> bool {
        match self {
            Self::XChaCha20Poly1305X25519HkdfSha256V0Exp | Self::Aes256GcmX25519HkdfSha256V0Exp => {
                true
            }
            Self::StaticPskXChaCha20Poly1305V0Exp => false,
        }
    }

    /// Returns the AEAD nonce length in bytes for this suite.
    #[must_use]
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305X25519HkdfSha256V0Exp
            | Self::StaticPskXChaCha20Poly1305V0Exp => 24,
            Self::Aes256GcmX25519HkdfSha256V0Exp => 12,
        }
    }

    /// Returns the AEAD authentication tag length in bytes for this suite.
    #[must_use]
    pub const fn tag_len(self) -> usize {
        match self {
            Self::XChaCha20Poly1305X25519HkdfSha256V0Exp
            | Self::Aes256GcmX25519HkdfSha256V0Exp
            | Self::StaticPskXChaCha20Poly1305V0Exp => 16,
        }
    }
}

/// Policy governing fail-closed suite negotiation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuitePolicy {
    /// Ordered preference list of acceptable suites (most preferred first).
    pub allowed_suites: Vec<CommSuite>,
    /// Must be explicitly `true` to permit any suite with `is_forward_secret() == false`.
    pub allow_non_forward_secret: bool,
    /// Exact required experimental protocol version.
    pub protocol_version: u16,
}

impl SuitePolicy {
    /// Constructs the default forward-secret-only negotiation policy.
    #[must_use]
    pub fn default_forward_secret() -> Self {
        Self {
            allowed_suites: vec![
                CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
                CommSuite::Aes256GcmX25519HkdfSha256V0Exp,
            ],
            allow_non_forward_secret: false,
            protocol_version: PROTOCOL_VERSION,
        }
    }

    /// Constructs a policy with explicit opt-in for non-forward-secret suites.
    ///
    /// Fails closed if `allowed_suites` is empty.
    pub fn with_non_forward_secret_opt_in(
        allowed_suites: Vec<CommSuite>,
    ) -> Result<Self, CommsError> {
        if allowed_suites.is_empty() {
            return Err(CommsError::UnsupportedSuite);
        }
        Ok(Self {
            allowed_suites,
            allow_non_forward_secret: true,
            protocol_version: PROTOCOL_VERSION,
        })
    }

    /// Negotiates a communication suite fail-closed.
    ///
    /// Guarantees:
    /// - Exact protocol version match (no silent version fallback).
    /// - Any offer containing `PLAINTEXT_WIRE_ID` (`0x0000`) is rejected with
    ///   [`CommsError::PlaintextFallbackForbidden`].
    /// - Selection follows local policy preference order, preventing peer-forced weakening when
    ///   a mutually acceptable forward-secret suite exists.
    /// - Non-forward-secret suites require `self.allow_non_forward_secret == true` AND must never
    ///   replace a `prior_suite` that provided forward secrecy.
    pub fn negotiate(
        &self,
        protocol_version: u16,
        offered_wire_ids: &[u16],
        prior_suite: Option<CommSuite>,
    ) -> Result<CommSuite, CommsError> {
        if protocol_version != self.protocol_version {
            return Err(CommsError::UnsupportedProtocolVersion);
        }
        if offered_wire_ids.is_empty() || self.allowed_suites.is_empty() {
            return Err(CommsError::UnsupportedSuite);
        }

        let mut recognized_offered = Vec::with_capacity(offered_wire_ids.len());
        for &wire_id in offered_wire_ids {
            match CommSuite::from_wire_id(wire_id) {
                Ok(suite) => recognized_offered.push(suite),
                Err(CommsError::PlaintextFallbackForbidden) => {
                    return Err(CommsError::PlaintextFallbackForbidden);
                }
                Err(CommsError::UnsupportedSuite) => {
                    // Ignore unknown extension suite IDs if a known mutually supported suite exists;
                    // if none match, negotiation fails closed below.
                }
                Err(other) => return Err(other),
            }
        }

        // First pass: prefer any mutually supported forward-secret suite in local policy order.
        for &preferred in &self.allowed_suites {
            if preferred.is_forward_secret() && recognized_offered.contains(&preferred) {
                return Ok(preferred);
            }
        }

        // Second pass: if a non-forward-secret suite was offered, enforce downgrade & opt-in gates.
        let offered_non_fs = recognized_offered
            .iter()
            .copied()
            .find(|s| !s.is_forward_secret());
        if offered_non_fs.is_some() {
            if let Some(prev) = prior_suite
                && prev.is_forward_secret()
            {
                return Err(CommsError::DowngradeRejected);
            }
            if !self.allow_non_forward_secret {
                return Err(CommsError::NonForwardSecretNotPermitted);
            }
            for &preferred in &self.allowed_suites {
                if !preferred.is_forward_secret() && recognized_offered.contains(&preferred) {
                    return Ok(preferred);
                }
            }
        }

        Err(CommsError::UnsupportedSuite)
    }
}
