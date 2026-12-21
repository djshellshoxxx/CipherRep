//! Ciphertext-only bounded offline delivery queue (`CR-COM-001` transport compartment).
//!
//! ## Compartment Isolation Invariant
//!
//! This module lives strictly inside the transport/queue compartment:
//! - It stores **only** encrypted [`RatchetMessage`] or [`StaticPskMessage`] wire envelopes
//!   alongside their authenticated [`RetentionPolicy`] and `sent_at` timestamp.
//! - It NEVER imports, holds, or accesses plaintext payloads, [`crate::SecretKey`], or AEAD
//!   decryption routines.
//! - Expired [`RetentionPolicy::AfterSend`] envelopes are pruned and their ciphertext buffers
//!   wiped *before* transmission (`CR-COM-001`), while unread [`RetentionPolicy::AfterRead`] and
//!   [`RetentionPolicy::NoExpiry`] envelopes remain deliverable until transmitted and read.

use core::fmt;
use std::collections::{BTreeSet, VecDeque};

use zeroize::Zeroize;

use crate::error::CommsError;
use crate::ratchet::{RatchetMessage, StaticPskMessage};
use crate::retention::{MessageId, RetentionPolicy};
use crate::suite::{CommSuite, PROTOCOL_VERSION};

/// Default bounded capacity for [`OfflineQueue`] (DoS protection).
pub const DEFAULT_MAX_QUEUE_LEN: usize = 1_024;

/// Ciphertext-only encrypted wire payload stored inside [`OfflineQueue`].
///
/// Strictly excludes plaintext payloads and cryptographic keys.
#[derive(Clone, PartialEq, Eq)]
pub enum QueuedPayload {
    /// Forward-secret ratcheted ciphertext envelope produced by [`crate::FsSession`].
    Ratchet(RatchetMessage),
    /// Explicitly opt-in static PSK ciphertext envelope produced by [`crate::StaticPskSession`].
    StaticPsk(StaticPskMessage),
}

impl QueuedPayload {
    /// Returns the protocol version declared in the envelope header.
    #[must_use]
    pub fn protocol_version(&self) -> u16 {
        match self {
            Self::Ratchet(msg) => msg.header.protocol_version,
            Self::StaticPsk(msg) => msg.protocol_version,
        }
    }

    /// Returns the communication suite declared in the envelope header.
    #[must_use]
    pub fn suite(&self) -> CommSuite {
        match self {
            Self::Ratchet(msg) => msg.header.suite,
            Self::StaticPsk(msg) => msg.suite,
        }
    }

    /// Returns the retention policy authenticated in the envelope's AEAD AAD.
    #[must_use]
    pub fn retention(&self) -> RetentionPolicy {
        match self {
            Self::Ratchet(msg) => msg.header.retention,
            Self::StaticPsk(msg) => msg.retention,
        }
    }

    /// Returns the encrypted ciphertext byte length (including authentication tag).
    #[must_use]
    pub fn ciphertext_len(&self) -> usize {
        match self {
            Self::Ratchet(msg) => msg.ciphertext.len(),
            Self::StaticPsk(msg) => msg.ciphertext.len(),
        }
    }

    fn validate_envelope_metadata(&self) -> Result<(), CommsError> {
        if self.protocol_version() != PROTOCOL_VERSION {
            return Err(CommsError::UnsupportedProtocolVersion);
        }
        let suite = self.suite();
        match self {
            Self::Ratchet(_) => {
                if !suite.is_forward_secret() {
                    return Err(CommsError::NonForwardSecretNotPermitted);
                }
            }
            Self::StaticPsk(_) => {
                if suite != CommSuite::StaticPskXChaCha20Poly1305V0Exp {
                    return Err(CommsError::UnsupportedSuite);
                }
            }
        }
        if self.ciphertext_len() < suite.tag_len() {
            return Err(CommsError::InvalidHeader);
        }
        self.retention().validate()?;
        Ok(())
    }

    /// Wipes the full allocated capacity of the encrypted ciphertext buffer when an expired or
    /// dropped queue entry is purged.
    fn wipe_ciphertext(&mut self) {
        let ct = match self {
            Self::Ratchet(msg) => &mut msg.ciphertext,
            Self::StaticPsk(msg) => &mut msg.ciphertext,
        };
        let cap = ct.capacity();
        if cap > ct.len() {
            ct.resize(cap, 0u8);
        }
        ct.zeroize();
    }
}

impl fmt::Debug for QueuedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ratchet(msg) => f
                .debug_struct("QueuedPayload::Ratchet")
                .field("suite", &msg.header.suite)
                .field("epoch", &msg.header.epoch)
                .field("counter", &msg.header.counter)
                .field("retention", &msg.header.retention)
                .field("ciphertext_len", &msg.ciphertext.len())
                .field("ciphertext", &"[REDACTED]")
                .finish(),
            Self::StaticPsk(msg) => f
                .debug_struct("QueuedPayload::StaticPsk")
                .field("suite", &msg.suite)
                .field("counter", &msg.counter)
                .field("retention", &msg.retention)
                .field("ciphertext_len", &msg.ciphertext.len())
                .field("ciphertext", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Single ciphertext-only envelope queued for offline peer delivery.
#[derive(Clone, PartialEq, Eq)]
pub struct QueuedEnvelope {
    /// Unique message identifier used for queue deduplication.
    pub id: MessageId,
    /// Encrypted transport payload (`RatchetMessage` or `StaticPskMessage`).
    pub payload: QueuedPayload,
    /// Retention policy (must match `payload.retention()`).
    pub retention: RetentionPolicy,
    /// Sending timestamp (Unix epoch seconds) used for pre-delivery `AfterSend` expiry checks.
    pub sent_at: u64,
}

impl QueuedEnvelope {
    /// Returns `true` if this unread queued envelope has expired at timestamp `now`.
    ///
    /// Uses widened `u128` expiry arithmetic (`AUD-014`):
    /// - [`RetentionPolicy::AfterSend`] expires when `u128::from(now) >= u128::from(sent_at) + u128::from(ttl_secs)`.
    /// - [`RetentionPolicy::AfterRead`] never expires while still queued (unread: `read_at == None`).
    /// - [`RetentionPolicy::NoExpiry`] never expires.
    #[must_use]
    pub fn is_expired_while_queued(&self, now: u64) -> bool {
        self.retention.is_expired(self.sent_at, None, now)
    }

    fn wipe_ciphertext(&mut self) {
        self.payload.wipe_ciphertext();
    }
}

impl fmt::Debug for QueuedEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueuedEnvelope")
            .field("id", &self.id)
            .field("payload", &self.payload)
            .field("retention", &self.retention)
            .field("sent_at", &self.sent_at)
            .finish()
    }
}

/// Bounded, deduplicated, ciphertext-only FIFO queue for offline peer delivery.
///
/// Guarantees:
/// - Never holds plaintext bytes or decryption keys.
/// - Rejects duplicate [`MessageId`]s with [`CommsError::DuplicateMessageId`].
/// - Enforces bounded `max_queue_len` DoS cap with [`CommsError::QueueFull`].
/// - Prunes expired [`RetentionPolicy::AfterSend`] envelopes prior to transmission via
///   [`OfflineQueue::prune_expired`] and automatically inside [`OfflineQueue::pop_next_deliverable`].
pub struct OfflineQueue {
    max_queue_len: usize,
    entries: VecDeque<QueuedEnvelope>,
    active_ids: BTreeSet<MessageId>,
}

impl OfflineQueue {
    /// Constructs a bounded ciphertext-only offline queue holding at most `max_queue_len`
    /// envelopes simultaneously.
    #[must_use]
    pub fn new(max_queue_len: usize) -> Self {
        Self {
            max_queue_len,
            entries: VecDeque::new(),
            active_ids: BTreeSet::new(),
        }
    }

    /// Enqueues a ciphertext-only [`QueuedEnvelope`] fail-closed.
    ///
    /// Validates envelope metadata, ensures `envelope.retention == envelope.payload.retention()`,
    /// rejects duplicate [`MessageId`]s with [`CommsError::DuplicateMessageId`], and enforces
    /// `max_queue_len` with [`CommsError::QueueFull`].
    pub fn enqueue(&mut self, envelope: QueuedEnvelope) -> Result<(), CommsError> {
        envelope.retention.validate()?;
        envelope.payload.validate_envelope_metadata()?;
        if envelope.retention != envelope.payload.retention() {
            return Err(CommsError::InvalidRetentionPolicy);
        }
        if self.active_ids.contains(&envelope.id) {
            return Err(CommsError::DuplicateMessageId);
        }
        if self.entries.len() >= self.max_queue_len {
            return Err(CommsError::QueueFull);
        }
        self.active_ids.insert(envelope.id);
        self.entries.push_back(envelope);
        Ok(())
    }

    /// Convenience wrapper enqueuing a forward-secret [`RatchetMessage`] using its authenticated
    /// header retention policy.
    pub fn enqueue_ratchet(
        &mut self,
        id: MessageId,
        message: RatchetMessage,
        sent_at: u64,
    ) -> Result<(), CommsError> {
        let retention = message.header.retention;
        self.enqueue(QueuedEnvelope {
            id,
            payload: QueuedPayload::Ratchet(message),
            retention,
            sent_at,
        })
    }

    /// Convenience wrapper enqueuing a static PSK [`StaticPskMessage`] using its authenticated
    /// retention policy.
    pub fn enqueue_static_psk(
        &mut self,
        id: MessageId,
        message: StaticPskMessage,
        sent_at: u64,
    ) -> Result<(), CommsError> {
        let retention = message.retention;
        self.enqueue(QueuedEnvelope {
            id,
            payload: QueuedPayload::StaticPsk(message),
            retention,
            sent_at,
        })
    }

    /// Drops and wipes queued [`RetentionPolicy::AfterSend`] envelopes whose TTL already expired
    /// at timestamp `now` before transmission, preserving FIFO order of surviving envelopes.
    ///
    /// Unread [`RetentionPolicy::AfterRead`] and [`RetentionPolicy::NoExpiry`] envelopes remain
    /// queued. Returns the number of pruned envelopes.
    pub fn prune_expired(&mut self, now: u64) -> usize {
        let initial_len = self.entries.len();
        let mut pruned = 0usize;
        for _ in 0..initial_len {
            if let Some(mut env) = self.entries.pop_front() {
                if env.is_expired_while_queued(now) {
                    self.active_ids.remove(&env.id);
                    env.wipe_ciphertext();
                    pruned += 1;
                } else {
                    self.entries.push_back(env);
                }
            }
        }
        pruned
    }

    /// Pops and returns the next non-expired envelope in FIFO order at timestamp `now`,
    /// automatically skipping and wiping any expired queued envelopes at the head of the queue.
    pub fn pop_next_deliverable(&mut self, now: u64) -> Option<QueuedEnvelope> {
        while let Some(mut env) = self.entries.pop_front() {
            self.active_ids.remove(&env.id);
            if env.is_expired_while_queued(now) {
                env.wipe_ciphertext();
                continue;
            }
            return Some(env);
        }
        None
    }

    /// Returns the number of envelopes currently buffered in the queue.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no envelopes are currently buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the configured maximum queue capacity.
    #[must_use]
    pub fn max_queue_len(&self) -> usize {
        self.max_queue_len
    }

    /// Returns `true` if an envelope with `id` is currently queued.
    #[must_use]
    pub fn contains(&self, id: &MessageId) -> bool {
        self.active_ids.contains(id)
    }
}

impl Default for OfflineQueue {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_QUEUE_LEN)
    }
}

impl Drop for OfflineQueue {
    fn drop(&mut self) {
        for env in &mut self.entries {
            env.wipe_ciphertext();
        }
        self.entries.clear();
        self.active_ids.clear();
    }
}

impl fmt::Debug for OfflineQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfflineQueue")
            .field("len", &self.entries.len())
            .field("max_queue_len", &self.max_queue_len)
            .field("envelopes", &"[REDACTED]")
            .finish()
    }
}
