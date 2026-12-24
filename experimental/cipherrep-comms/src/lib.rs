//! Isolated experimental secure communications & expiring messaging crate (`CR-COM-001`).
//!
//! **Qualification status:** `experimental-unqualified`. Do NOT use in production.
//!
//! This standalone workspace is intentionally isolated from the root noncryptographic
//! CipherRep workspace pending independent cryptographic review and owner gate D3.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod aead;
pub mod error;
#[cfg(feature = "experimental-otp-research")]
pub mod otp;
pub mod queue;
pub mod ratchet;
pub mod retention;
pub mod snapshot;
pub mod suite;

pub use aead::{AadContext, IntoBoxedSecretKey, PlaintextBuf, SecretKey};
pub use error::CommsError;
#[cfg(feature = "experimental-otp-research")]
pub use otp::{OtpCiphertext, OtpPad};
pub use queue::{
    DEFAULT_MAX_QUEUE_BYTES, DEFAULT_MAX_QUEUE_LEN, MAX_EXPIRING_RATCHET_GAP, OfflineQueue,
    QueuedEnvelope, QueuedPayload,
};
pub use ratchet::{
    FsSession, MAX_SKIPPED_KEYS, MAX_STATIC_PSK_PEER_SESSIONS, RatchetHeader, RatchetKeyPair,
    RatchetMessage, StaticPskMessage, StaticPskReceiveState, StaticPskSession,
};
pub use retention::{
    EvidenceId, EvidenceLedger, MessageId, PurgeReport, ReputationEvidenceRecord, RetentionPolicy,
    VaultCompartment,
};
pub use snapshot::{
    EVIDENCE_SNAPSHOT_DOMAIN, EncryptedEvidenceSnapshot, EncryptedVaultSnapshot,
    EvidenceRestoreReport, MAX_SNAPSHOT_PAYLOAD_LEN, MAX_SNAPSHOT_RECORDS, VAULT_SNAPSHOT_DOMAIN,
    VaultRestoreReport,
};
pub use suite::{CommSuite, PROTOCOL_VERSION, SuitePolicy};
