//! Fail-closed error taxonomy for `cipherrep-comms`.
//!
//! Error variants intentionally avoid carrying secret key bytes, plaintext
//! content, or fine-grained padding/authentication oracle details.

use core::fmt;

/// Unified fail-closed error type for experimental secure communications.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommsError {
    /// Protocol version is unsupported or mismatched.
    UnsupportedProtocolVersion,
    /// Communication suite identifier is unknown or not permitted by policy.
    UnsupportedSuite,
    /// Plaintext or null-encryption fallback was offered or requested and is strictly forbidden.
    PlaintextFallbackForbidden,
    /// Non-forward-secret suite requested without explicit policy opt-in.
    NonForwardSecretNotPermitted,
    /// Attempted downgrade from a forward-secret suite to a non-forward-secret suite.
    DowngradeRejected,
    /// Cryptographic key or Diffie-Hellman output is all-zero or low-order.
    WeakOrLowOrderKey,
    /// Key material length did not match the required size.
    InvalidKeyLength,
    /// Nonce length did not match the suite requirement.
    InvalidNonceLength,
    /// Padding block size is out of range or not a power of two.
    InvalidBlockSize,
    /// Plaintext or associated data exceeded the maximum permitted length.
    PlaintextTooLarge,
    /// Padded plaintext framing failed constant-time validation.
    InvalidPadding,
    /// AEAD or MAC authentication failed.
    AuthenticationFailed,
    /// Message header or envelope fields are inconsistent or malformed.
    InvalidHeader,
    /// Message epoch does not match expected session state.
    EpochMismatch,
    /// Duplicate or already-consumed message counter/epoch detected.
    ReplayDetected,
    /// Remote counter jumped beyond `MAX_SKIPPED_KEYS` (DoS protection).
    TooManySkippedMessages,
    /// The peer has started more static PSK sessions than one receive state can track.
    PeerSessionLimitReached,
    /// Message counter or epoch overflowed `u64::MAX`.
    CounterOverflow,
    /// HKDF key derivation failed.
    KeyDerivationFailed,
    /// Retention policy parameters or timestamps are invalid (for example, zero TTL, malformed
    /// bytes, or non-monotonic `now < sent_at`).
    InvalidRetentionPolicy,
    /// Requested conversational message does not exist in the vault.
    MessageNotFound,
    /// Requested conversational message has expired and been purged.
    MessageExpired,
    /// Attempted to overwrite or mutate an immutable reputation evidence record.
    EvidenceImmutabilityViolation,
    /// Backup snapshot generation counter is below the minimum accepted generation (rollback rejected).
    SnapshotRollbackRejected,
    /// Backup snapshot domain label does not match the target compartment.
    SnapshotDomainMismatch,
    /// Backup snapshot framing, record count, or authenticated payload is malformed or truncated.
    InvalidSnapshot,
    /// Compartment already holds as much as one backup snapshot can carry.
    CompartmentFull,
    /// Too many expiring ratchet envelopes are queued in a row. The peer may be unable to follow the
    /// session if all of them expire, so an envelope that does not expire while queued must come
    /// next.
    RatchetAnchorRequired,
    /// Ratchet messages were lost that the peer cannot skip, so the session has to be replaced.
    SessionResetRequired,
    /// Bounded offline ciphertext delivery queue reached its configured capacity limit.
    QueueFull,
    /// Duplicate message identifier rejected by the offline delivery queue.
    DuplicateMessageId,
    /// Pre-distributed one-time pad material is insufficient or exhausted.
    #[cfg(feature = "experimental-otp-research")]
    KeyExhausted,
}

impl fmt::Display for CommsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedProtocolVersion => f.write_str("unsupported protocol version"),
            Self::UnsupportedSuite => f.write_str("unsupported communication suite"),
            Self::PlaintextFallbackForbidden => f.write_str("plaintext fallback is forbidden"),
            Self::NonForwardSecretNotPermitted => {
                f.write_str("non-forward-secret suite requires explicit policy opt-in")
            }
            Self::DowngradeRejected => {
                f.write_str("downgrade from forward-secret suite is rejected")
            }
            Self::WeakOrLowOrderKey => f.write_str("weak, all-zero, or low-order key rejected"),
            Self::InvalidKeyLength => f.write_str("invalid key length"),
            Self::InvalidNonceLength => f.write_str("invalid nonce length"),
            Self::InvalidBlockSize => f.write_str("invalid padding block size"),
            Self::PlaintextTooLarge => f.write_str("plaintext or metadata exceeds maximum length"),
            Self::InvalidPadding => f.write_str("invalid padded plaintext framing"),
            Self::AuthenticationFailed => f.write_str("message authentication failed"),
            Self::InvalidHeader => f.write_str("invalid message header"),
            Self::EpochMismatch => f.write_str("session epoch mismatch"),
            Self::ReplayDetected => f.write_str("replayed or already-consumed message rejected"),
            Self::TooManySkippedMessages => {
                f.write_str("skipped message count exceeds bounded limit")
            }
            Self::PeerSessionLimitReached => f.write_str("static PSK peer session limit reached"),
            Self::CounterOverflow => f.write_str("message counter or epoch overflow"),
            Self::KeyDerivationFailed => f.write_str("key derivation failed"),
            Self::InvalidRetentionPolicy => f.write_str("invalid retention policy"),
            Self::MessageNotFound => f.write_str("conversational message not found"),
            Self::MessageExpired => f.write_str("conversational message expired and purged"),
            Self::EvidenceImmutabilityViolation => {
                f.write_str("reputation evidence record is immutable and cannot be overwritten")
            }
            Self::SnapshotRollbackRejected => {
                f.write_str("backup snapshot generation rollback rejected")
            }
            Self::SnapshotDomainMismatch => {
                f.write_str("backup snapshot compartment domain mismatch")
            }
            Self::InvalidSnapshot => f.write_str("malformed or truncated backup snapshot"),
            Self::CompartmentFull => {
                f.write_str("compartment is at the size limit of one backup snapshot")
            }
            Self::RatchetAnchorRequired => {
                f.write_str("queue needs a ratchet message that does not expire while queued")
            }
            Self::SessionResetRequired => {
                f.write_str("peer can no longer follow the ratchet session")
            }
            Self::QueueFull => f.write_str("offline delivery queue is full"),
            Self::DuplicateMessageId => {
                f.write_str("duplicate message identifier rejected by offline queue")
            }
            #[cfg(feature = "experimental-otp-research")]
            Self::KeyExhausted => f.write_str("one-time pad key material exhausted"),
        }
    }
}

impl std::error::Error for CommsError {}
