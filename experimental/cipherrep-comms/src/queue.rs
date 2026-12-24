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
//!
//! ## Pruning and ratchet continuity
//!
//! A [`RatchetMessage`] uses up a position in the sending chain when it is encrypted, not when it
//! is delivered. A receiving [`crate::FsSession`] can skip at most [`MAX_SKIPPED_KEYS`] positions
//! and cannot skip a DH epoch from which it received nothing, so dropping expired envelopes can
//! leave the peer unable to decrypt anything the session sends later. The queue follows the
//! position of the peer from the message headers and handles this in two steps:
//!
//! - **Prevention:** after [`MAX_EXPIRING_RATCHET_GAP`] positions without an envelope that is sure
//!   to stay queued, another [`RetentionPolicy::AfterSend`] envelope is refused with
//!   [`CommsError::RatchetAnchorRequired`]. Queue an [`RetentionPolicy::AfterRead`] or
//!   [`RetentionPolicy::NoExpiry`] message next (it can be empty), then continue. Before an explicit
//!   [`crate::FsSession::ratchet_dh_step`], check [`OfflineQueue::peer_reaches_current_epoch`] with
//!   the current [`crate::FsSession::send_epoch`].
//! - **Signal:** once the peer cannot follow any more, [`OfflineQueue::session_reset_required`]
//!   returns `true` and further ratchet envelopes are refused with
//!   [`CommsError::SessionResetRequired`]. The ratchet has no message that repairs this. Establish a
//!   new session and call [`OfflineQueue::discard_ratchet_session`] before queueing its messages.
//!
//! The queue only sees what passes through it, so this relies on the following:
//!
//! - One queue carries the ratchet messages of one session in one direction, offered in sending
//!   order. A message that was refused can be offered again later and takes its place in that order.
//! - Envelopes returned by [`OfflineQueue::pop_next_deliverable`] reach the peer in the order they
//!   were popped, unless they are handed back. Envelopes the queue refuses do not reach it.
//! - Messages of the session that were never offered to the queue reached the peer, and were sent
//!   while the queue was empty.
//!
//! [`StaticPskMessage`] envelopes do not depend on each other and are not affected, except that the
//! peer rejects one that arrives after a later message of the same sending session.
//!
//! ## When a send fails
//!
//! Hand the envelope back with [`OfflineQueue::requeue_front`]. The queue counts an envelope as
//! arrived from the moment it is popped, and handing it back is what corrects that.
//!
//! - Hand it back before popping or queueing anything else. The queue is then in the same state as
//!   if the envelope had never been popped, and there is room for it. Otherwise the freed slot, bytes,
//!   or [`MessageId`] may be taken, and the anchor rule above has worked with a position the peer had
//!   not reached.
//! - After popping several envelopes, hand back all that failed, the last one first, before reading
//!   [`OfflineQueue::session_reset_required`] or queueing more. Until then the queue takes the others
//!   for delivered, which can look like a gap the peer cannot skip.
//! - If it is unknown whether the envelope arrived, hand it back as well. The peer rejects a second
//!   copy with [`CommsError::ReplayDetected`]. The queue then assumes the worse case, so it may
//!   require an anchor or a reset although the peer could follow.
//! - An envelope that is not handed back must have arrived. If the caller gives up on one, the peer
//!   may be unable to follow without a signal from the queue.

use core::cmp::Ordering;
use core::fmt;
use std::collections::{BTreeSet, VecDeque};

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::aead::{
    MAX_AAD_FIELD_LEN, MAX_PADDING_BLOCK_SIZE, MAX_PLAINTEXT_LEN, validate_block_size,
};
use crate::error::CommsError;
use crate::ratchet::{MAX_SKIPPED_KEYS, RatchetHeader, RatchetMessage, StaticPskMessage};
use crate::retention::{MessageId, RetentionPolicy};
use crate::suite::{CommSuite, PROTOCOL_VERSION};

/// Default bounded capacity for [`OfflineQueue`] (maximum queued envelopes; DoS protection).
pub const DEFAULT_MAX_QUEUE_LEN: usize = 1_024;
/// Default bounded aggregate byte budget for [`OfflineQueue`] (64 MiB; DoS protection).
pub const DEFAULT_MAX_QUEUE_BYTES: usize = 64 * 1024 * 1024;
/// Ratchet positions the queue lets depend on expiring envelopes before it requires one that does
/// not expire while queued.
///
/// Half of [`MAX_SKIPPED_KEYS`]: a refused message has already used up its position, so the rest is
/// left for the message that follows a refusal.
pub const MAX_EXPIRING_RATCHET_GAP: usize = MAX_SKIPPED_KEYS / 2;
/// Bounds for the number of popped ratchet envelopes a queue remembers so that they can be handed
/// back. Within these bounds it is the envelope capacity of the queue.
const REMEMBERED_POPS: (usize, usize) = (DEFAULT_MAX_QUEUE_LEN, 65_536);

/// Ciphertext-only encrypted wire payload stored inside [`OfflineQueue`].
///
/// Strictly excludes plaintext payloads and cryptographic keys. Intentionally omits `Clone`
/// and wipes full ciphertext buffer capacity automatically on [`Drop`] (`W4-AUD-010`).
#[derive(PartialEq, Eq)]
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

    /// Returns the sending timestamp authenticated in the envelope's AEAD AAD.
    #[must_use]
    pub fn sent_at(&self) -> u64 {
        match self {
            Self::Ratchet(msg) => msg.header.sent_at,
            Self::StaticPsk(msg) => msg.sent_at,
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

    fn ratchet_header(&self) -> Option<&RatchetHeader> {
        match self {
            Self::Ratchet(msg) => Some(&msg.header),
            Self::StaticPsk(_) => None,
        }
    }

    fn sender_id(&self) -> &[u8] {
        match self {
            Self::Ratchet(msg) => &msg.header.sender_id,
            Self::StaticPsk(msg) => &msg.sender_id,
        }
    }

    fn padding_block_size(&self) -> Option<u32> {
        match self {
            Self::Ratchet(msg) => msg.header.padding_block_size,
            Self::StaticPsk(msg) => msg.padding_block_size,
        }
    }

    /// Order in which one session sent both messages, or `None` if they are from different sessions.
    fn sending_order(&self, other: &Self) -> Option<Ordering> {
        match (self, other) {
            (Self::Ratchet(a), Self::Ratchet(b)) => Some(
                ChainPoint::of(&a.header)
                    .at
                    .cmp(&ChainPoint::of(&b.header).at),
            ),
            (Self::StaticPsk(a), Self::StaticPsk(b)) if a.session_salt == b.session_salt => {
                Some(a.counter.cmp(&b.counter))
            }
            _ => None,
        }
    }

    /// Bytes this payload counts against the queue budget: all of its variable-length fields.
    fn budget_len(&self) -> usize {
        self.ciphertext_len().saturating_add(self.sender_id().len())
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
        let ct_len = self.ciphertext_len();
        if ct_len < suite.tag_len() {
            return Err(CommsError::InvalidHeader);
        }
        let max_ct_len = MAX_PLAINTEXT_LEN
            .saturating_add(MAX_PADDING_BLOCK_SIZE)
            .saturating_add(suite.tag_len());
        if ct_len > max_ct_len {
            return Err(CommsError::PlaintextTooLarge);
        }
        // The peer refuses these as well, so such an envelope could never be delivered.
        if self.sender_id().len() > MAX_AAD_FIELD_LEN {
            return Err(CommsError::PlaintextTooLarge);
        }
        if let Some(bs) = self.padding_block_size() {
            validate_block_size(usize::try_from(bs).map_err(|_| CommsError::InvalidBlockSize)?)?;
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

impl Drop for QueuedPayload {
    fn drop(&mut self) {
        self.wipe_ciphertext();
    }
}

impl ZeroizeOnDrop for QueuedPayload {}

impl fmt::Debug for QueuedPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ratchet(msg) => f
                .debug_struct("QueuedPayload::Ratchet")
                .field("suite", &msg.header.suite)
                .field("epoch", &msg.header.epoch)
                .field("counter", &msg.header.counter)
                .field("retention", &msg.header.retention)
                .field("sent_at", &msg.header.sent_at)
                .field("ciphertext_len", &msg.ciphertext.len())
                .field("ciphertext", &"[REDACTED]")
                .finish(),
            Self::StaticPsk(msg) => f
                .debug_struct("QueuedPayload::StaticPsk")
                .field("suite", &msg.suite)
                .field("counter", &msg.counter)
                .field("retention", &msg.retention)
                .field("sent_at", &msg.sent_at)
                .field("ciphertext_len", &msg.ciphertext.len())
                .field("ciphertext", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Single ciphertext-only envelope queued for offline peer delivery.
///
/// Intentionally omits `Clone` and automatically wipes its ciphertext buffer on [`Drop`]
/// (including rejected and popped envelopes, `W4-AUD-010`).
#[derive(PartialEq, Eq)]
pub struct QueuedEnvelope {
    /// Unique message identifier used for queue deduplication.
    pub id: MessageId,
    /// Encrypted transport payload (`RatchetMessage` or `StaticPskMessage`).
    pub payload: QueuedPayload,
    /// Retention policy (must match `payload.retention()`).
    pub retention: RetentionPolicy,
    /// Sending timestamp (Unix epoch seconds, must match `payload.sent_at()`) used for
    /// pre-delivery `AfterSend` expiry checks.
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

impl Drop for QueuedEnvelope {
    fn drop(&mut self) {
        self.wipe_ciphertext();
    }
}

impl ZeroizeOnDrop for QueuedEnvelope {}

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

/// Position in a sending ratchet, ordered by epoch and then counter.
///
/// As the position of a receiver, it is the first message the receiver has not passed yet.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ChainPosition {
    epoch: u64,
    counter: u64,
}

impl ChainPosition {
    /// Position after `message` arrived. A receiver that cannot reach it rejects it and stays.
    fn after(self, message: ChainPoint) -> Self {
        if message.reachable_from(self) {
            self.max(message.successor().at)
        } else {
            self
        }
    }
}

/// Header fields that decide whether a receiver can reach a ratchet message.
#[derive(Clone, Copy)]
struct ChainPoint {
    at: ChainPosition,
    prev_chain_len: u64,
}

impl ChainPoint {
    fn of(header: &RatchetHeader) -> Self {
        Self {
            at: ChainPosition {
                epoch: header.epoch,
                counter: header.counter,
            },
            prev_chain_len: header.prev_chain_len,
        }
    }

    /// The next message in the same epoch.
    fn successor(self) -> Self {
        Self {
            at: ChainPosition {
                epoch: self.at.epoch,
                counter: self.at.counter.saturating_add(1),
            },
            prev_chain_len: self.prev_chain_len,
        }
    }

    /// Position of a receiver that has every message sent before this one.
    fn all_before(self) -> ChainPosition {
        if self.at.counter > 0 {
            return self.at;
        }
        ChainPosition {
            epoch: self.at.epoch.saturating_sub(1),
            counter: self.prev_chain_len,
        }
    }

    /// Number of positions a receiver at `from` skips to decrypt this message, following the rules
    /// of [`crate::FsSession::decrypt`]. `None` if it missed a whole DH epoch.
    fn skipped_from(self, from: ChainPosition) -> Option<u64> {
        if self.at <= from {
            return Some(0);
        }
        if self.at.epoch == from.epoch {
            return Some(self.at.counter - from.counter);
        }
        let previous_epoch_was_empty = self.prev_chain_len == 0 && self.at.epoch > 1;
        if self.at.epoch - 1 != from.epoch || previous_epoch_was_empty {
            return None;
        }
        let rest_of_previous = self.prev_chain_len.saturating_sub(from.counter);
        Some(rest_of_previous.saturating_add(self.at.counter))
    }

    fn reachable_from(self, from: ChainPosition) -> bool {
        self.skipped_from(from)
            .is_some_and(|skipped| skipped <= MAX_SKIPPED_KEYS as u64)
    }
}

/// What the queue knows about the ratchet session whose messages it carries.
struct RatchetTracker {
    /// Where the peer is without the envelopes in `popped`.
    settled: ChainPosition,
    /// Popped envelopes in delivery order, oldest first. They count as arrived unless handed back.
    popped: VecDeque<ChainPoint>,
    /// The furthest envelope that dropped out of `popped` because there were too many.
    forgotten: Option<ChainPosition>,
    /// Where the peer is once everything in `popped` has arrived.
    peer: ChainPosition,
    /// The message the sender produces next if it stays in its current epoch.
    next: ChainPoint,
    /// Set once the peer cannot follow the session any more. Only an envelope that is handed back
    /// can show that this was wrong.
    reset_required: bool,
}

impl RatchetTracker {
    fn starting_with(message: ChainPoint) -> Self {
        Self {
            settled: message.all_before(),
            popped: VecDeque::new(),
            forgotten: None,
            peer: message.all_before(),
            next: message,
            reset_required: false,
        }
    }

    /// Records that the sender produced `message`.
    fn observe(&mut self, message: ChainPoint) {
        if message.at < self.next.at {
            return;
        }
        // Anything between the last message seen here and this one was sent another way.
        let sent_before = message.all_before();
        if sent_before > self.next.at && !self.reset_required {
            self.settled = self.settled.max(sent_before);
            self.peer = self.peer.max(sent_before);
        }
        self.next = message.successor();
    }

    /// Records that `message` was popped, keeping the last `limit` of them.
    fn hand_out(&mut self, message: ChainPoint, limit: usize) {
        self.peer = self.peer.after(message);
        self.popped.push_back(message);
        if self.popped.len() > limit
            && let Some(oldest) = self.popped.pop_front()
        {
            self.settled = self.settled.after(oldest);
            self.forgotten = self.forgotten.max(Some(oldest.at));
        }
    }

    /// Records that a popped message did not arrive. Returns `false` if it is not known as popped.
    fn take_back(&mut self, at: ChainPosition) -> bool {
        let Some(index) = self.popped.iter().rposition(|popped| popped.at == at) else {
            return false;
        };
        self.popped.remove(index);
        self.locate_peer();
        true
    }

    /// Records that a message did not arrive that is not in `popped`. If it may have dropped out of
    /// there, how far the peer got is unknown, so this assumes the worst. A message after all the
    /// forgotten ones was refused before or is already taken back, which changes nothing.
    fn take_back_unknown(&mut self, at: ChainPosition) {
        if self.forgotten.is_none_or(|furthest| at > furthest) {
            return;
        }
        self.settled = ChainPosition {
            epoch: 0,
            counter: 0,
        };
        self.locate_peer();
    }

    fn locate_peer(&mut self) {
        self.peer = self
            .popped
            .iter()
            .fold(self.settled, |position, &message| position.after(message));
    }
}

/// Bounded, deduplicated, ciphertext-only FIFO queue for offline peer delivery.
///
/// Messages of one session leave in the order they were sent, also if one of them is handed back or
/// offered again later.
///
/// Guarantees:
/// - Never holds plaintext bytes or decryption keys.
/// - Rejects duplicate [`MessageId`]s with [`CommsError::DuplicateMessageId`].
/// - Enforces per-envelope ciphertext size caps ([`CommsError::PlaintextTooLarge`]),
///   bounded `max_queue_len`, and aggregate `max_total_bytes` DoS caps ([`CommsError::QueueFull`]).
/// - Prunes expired [`RetentionPolicy::AfterSend`] envelopes prior to transmission via
///   [`OfflineQueue::prune_expired`] and automatically inside [`OfflineQueue::pop_next_deliverable`].
/// - Reports when pruning has left the peer unable to follow a ratchet session; see the
///   [module documentation](self) for how to avoid that.
pub struct OfflineQueue {
    max_queue_len: usize,
    max_total_bytes: usize,
    current_total_bytes: usize,
    entries: VecDeque<QueuedEnvelope>,
    active_ids: BTreeSet<MessageId>,
    ratchet: Option<RatchetTracker>,
}

impl OfflineQueue {
    /// Constructs a bounded ciphertext-only offline queue holding at most `max_queue_len`
    /// envelopes simultaneously and at most [`DEFAULT_MAX_QUEUE_BYTES`] aggregate bytes.
    #[must_use]
    pub fn new(max_queue_len: usize) -> Self {
        Self::with_limits(max_queue_len, DEFAULT_MAX_QUEUE_BYTES)
    }

    /// Constructs a bounded ciphertext-only offline queue enforcing both an envelope-count cap
    /// (`max_queue_len`) and an aggregate byte cap (`max_total_bytes`) over ciphertexts and sender
    /// IDs, the variable-length parts of an envelope.
    #[must_use]
    pub fn with_limits(max_queue_len: usize, max_total_bytes: usize) -> Self {
        Self {
            max_queue_len,
            max_total_bytes,
            current_total_bytes: 0,
            entries: VecDeque::new(),
            active_ids: BTreeSet::new(),
            ratchet: None,
        }
    }

    /// Enqueues a ciphertext-only [`QueuedEnvelope`] fail-closed.
    ///
    /// Validates envelope metadata (including per-envelope size caps), ensures
    /// `envelope.retention == envelope.payload.retention()` and
    /// `envelope.sent_at == envelope.payload.sent_at()` (`W4-AUD-002`), rejects duplicate
    /// [`MessageId`]s with [`CommsError::DuplicateMessageId`], and enforces both
    /// `max_queue_len` and `max_total_bytes` with [`CommsError::QueueFull`]. Rejected
    /// envelopes are wiped automatically via [`QueuedEnvelope`]'s [`Drop`] implementation.
    ///
    /// Ratchet envelopes are also refused with [`CommsError::RatchetAnchorRequired`] or
    /// [`CommsError::SessionResetRequired`] as described in the [module documentation](self).
    ///
    /// Use [`OfflineQueue::requeue_front`] for a popped envelope that did not arrive. Queueing a
    /// popped ratchet message again here also counts as a report that it did not arrive.
    pub fn enqueue(&mut self, envelope: QueuedEnvelope) -> Result<(), CommsError> {
        envelope.retention.validate()?;
        envelope.payload.validate_envelope_metadata()?;
        let handed_back = match envelope.payload.ratchet_header() {
            Some(header) => self.track_ratchet_message(ChainPoint::of(header))?,
            None => false,
        };
        // A message that is offered again goes before the later ones of its session.
        let index = self
            .entries
            .iter()
            .position(|queued| {
                queued.payload.sending_order(&envelope.payload) == Some(Ordering::Greater)
            })
            .unwrap_or(self.entries.len());
        let result = self.insert(index, envelope, handed_back);
        if handed_back {
            self.check_ratchet_continuity();
        }
        result
    }

    /// Hands back an envelope returned by [`OfflineQueue::pop_next_deliverable`] that did not reach
    /// the peer, so that it is delivered again before everything sent after it.
    ///
    /// The envelope goes to the front of the queue, or directly behind earlier messages of the same
    /// session that were handed back as well. The limits of [`OfflineQueue::enqueue`] apply: the
    /// envelope is refused and wiped with [`CommsError::DuplicateMessageId`] if its ID is queued
    /// again, and with [`CommsError::QueueFull`] if its slot or bytes were used since the pop. Neither
    /// can happen if nothing was queued in between. An envelope that expired in the meantime is
    /// accepted and pruned like any other.
    ///
    /// Ratchet envelopes are never refused with [`CommsError::RatchetAnchorRequired`] or
    /// [`CommsError::SessionResetRequired`] here. [`OfflineQueue::session_reset_required`] is
    /// evaluated again, also if the envelope is refused. A ratchet envelope that cannot come from
    /// the session in this queue, for example after [`OfflineQueue::discard_ratchet_session`], is
    /// refused with [`CommsError::EpochMismatch`].
    ///
    /// The queue remembers as many popped ratchet envelopes as it can hold, but at least 1,024 and at
    /// most 65,536. If an older one is handed back, the queue cannot tell how far the peer got and may
    /// require a reset that was avoidable.
    pub fn requeue_front(&mut self, envelope: QueuedEnvelope) -> Result<(), CommsError> {
        envelope.retention.validate()?;
        envelope.payload.validate_envelope_metadata()?;
        if let Some(header) = envelope.payload.ratchet_header() {
            let at = ChainPoint::of(header).at;
            let tracker = self
                .ratchet
                .as_mut()
                .filter(|tracker| at < tracker.next.at)
                .ok_or(CommsError::EpochMismatch)?;
            if !tracker.take_back(at) {
                if self.active_ids.contains(&envelope.id) {
                    return Err(CommsError::DuplicateMessageId);
                }
                tracker.take_back_unknown(at);
            }
        }
        let index = self
            .entries
            .iter()
            .rposition(|queued| {
                matches!(
                    queued.payload.sending_order(&envelope.payload),
                    Some(Ordering::Less | Ordering::Equal)
                )
            })
            .map_or(0, |earlier| earlier + 1);
        let result = self.insert(index, envelope, true);
        self.check_ratchet_continuity();
        result
    }

    /// Checks the limits that apply to every envelope and queues it at `index`.
    fn insert(
        &mut self,
        index: usize,
        envelope: QueuedEnvelope,
        handed_back: bool,
    ) -> Result<(), CommsError> {
        if envelope.retention != envelope.payload.retention() {
            return Err(CommsError::InvalidRetentionPolicy);
        }
        if envelope.sent_at != envelope.payload.sent_at() {
            return Err(CommsError::InvalidHeader);
        }
        if self.active_ids.contains(&envelope.id) {
            return Err(CommsError::DuplicateMessageId);
        }
        if self.entries.len() >= self.max_queue_len {
            return Err(CommsError::QueueFull);
        }
        let next_total_bytes = self
            .current_total_bytes
            .checked_add(envelope.payload.budget_len())
            .ok_or(CommsError::QueueFull)?;
        if next_total_bytes > self.max_total_bytes {
            return Err(CommsError::QueueFull);
        }
        // A message with later ones behind it closes a gap, so it never needs an anchor.
        if !handed_back
            && index == self.entries.len()
            && let Some(header) = envelope.payload.ratchet_header()
            && matches!(envelope.retention, RetentionPolicy::AfterSend { .. })
            && self.needs_anchor_before(ChainPoint::of(header))
        {
            return Err(CommsError::RatchetAnchorRequired);
        }
        self.active_ids.insert(envelope.id);
        self.current_total_bytes = next_total_bytes;
        self.entries.insert(index, envelope);
        Ok(())
    }

    /// Records that the sender produced `message`, whether or not it ends up queued. Returns `true`
    /// if it was popped before, which means that it did not arrive.
    fn track_ratchet_message(&mut self, message: ChainPoint) -> Result<bool, CommsError> {
        let furthest_queued = self
            .queued_ratchet_points(|_| true)
            .map(|point| point.successor().at)
            .max();
        let tracker = self
            .ratchet
            .get_or_insert_with(|| RatchetTracker::starting_with(message));
        if tracker.take_back(message.at) {
            return Ok(true);
        }
        tracker.observe(message);
        let furthest = furthest_queued.map_or(tracker.peer, |queued| queued.max(tracker.peer));
        tracker.reset_required |= !message.reachable_from(furthest);
        if tracker.reset_required {
            return Err(CommsError::SessionResetRequired);
        }
        Ok(false)
    }

    /// Queued ratchet messages with a matching retention policy, in the order they are delivered.
    fn queued_ratchet_points(
        &self,
        matches: impl Fn(RetentionPolicy) -> bool,
    ) -> impl Iterator<Item = ChainPoint> {
        self.entries
            .iter()
            .filter(move |env| matches(env.retention))
            .filter_map(|env| env.payload.ratchet_header())
            .map(ChainPoint::of)
    }

    /// Queued ratchet messages that stay queued until they are delivered.
    fn lasting_ratchet_points(&self) -> impl Iterator<Item = ChainPoint> {
        self.queued_ratchet_points(|retention| {
            !matches!(retention, RetentionPolicy::AfterSend { .. })
        })
    }

    fn needs_anchor_before(&self, message: ChainPoint) -> bool {
        // A skipped epoch (`None`) cannot be repaired by an anchor, so refusing would not help.
        self.ratchet.as_ref().is_some_and(|tracker| {
            let last_anchor = self
                .lasting_ratchet_points()
                .map(|point| point.successor().at)
                .fold(tracker.peer, ChainPosition::max);
            message
                .skipped_from(last_anchor)
                .is_some_and(|skipped| skipped >= MAX_EXPIRING_RATCHET_GAP as u64)
        })
    }

    /// Re-evaluates the session after envelopes were dropped or handed back: the peer must still be
    /// able to go from its position through every queued message to the next one the sender produces.
    fn check_ratchet_continuity(&mut self) {
        let Some(tracker) = &self.ratchet else {
            return;
        };
        let mut position = tracker.peer;
        let mut reachable = true;
        for point in self.queued_ratchet_points(|_| true) {
            reachable &= point.reachable_from(position);
            position = position.max(point.successor().at);
        }
        reachable &= tracker.next.reachable_from(position);
        if let Some(tracker) = &mut self.ratchet {
            tracker.reset_required = !reachable;
        }
    }

    /// Returns `true` if the next [`RetentionPolicy::AfterSend`] ratchet message would be refused
    /// with [`CommsError::RatchetAnchorRequired`].
    ///
    /// Checking this before encrypting avoids losing the refused message.
    #[must_use]
    pub fn ratchet_anchor_required(&self) -> bool {
        self.ratchet
            .as_ref()
            .is_some_and(|tracker| self.needs_anchor_before(tracker.next))
    }

    /// Returns `true` if the peer receives at least one message of the session's current DH epoch even
    /// if every queued envelope that can expire does. Pass [`crate::FsSession::send_epoch`].
    ///
    /// If this is `false`, an explicit [`crate::FsSession::ratchet_dh_step`] can make the peer miss
    /// the current epoch, which it cannot recover from. Queue a message that does not expire while
    /// queued first.
    ///
    /// This is `false` if nothing was sent in `send_epoch` yet, as directly after a step or before the
    /// first message. It is also `false` if this queue saw no message of that epoch because all of
    /// them were sent another way.
    #[must_use]
    pub fn peer_reaches_current_epoch(&self, send_epoch: u64) -> bool {
        self.ratchet.as_ref().is_some_and(|tracker| {
            let position = self
                .lasting_ratchet_points()
                .fold(tracker.peer, ChainPosition::after);
            position.epoch == send_epoch
        })
    }

    /// Returns `true` if the peer can no longer decrypt new messages of this ratchet session,
    /// because too many messages or a whole DH epoch were lost.
    ///
    /// The state is final for the session: a new one has to be established. The only exception are
    /// popped envelopes that did not arrive: hand them back with [`OfflineQueue::requeue_front`]
    /// before relying on this. Envelopes that are already queued stay queued.
    #[must_use]
    pub fn session_reset_required(&self) -> bool {
        self.ratchet
            .as_ref()
            .is_some_and(|tracker| tracker.reset_required)
    }

    /// Drops and wipes all queued ratchet envelopes and forgets the session they belong to, so the
    /// queue can carry a new one. Returns the number of dropped envelopes.
    ///
    /// Static PSK envelopes stay queued. Do not hand back popped envelopes of the old session after
    /// this.
    pub fn discard_ratchet_session(&mut self) -> usize {
        self.ratchet = None;
        self.drop_envelopes(|env| env.payload.ratchet_header().is_some())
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
    ///
    /// Check [`OfflineQueue::session_reset_required`] afterwards if the queue carries ratchet
    /// messages.
    pub fn prune_expired(&mut self, now: u64) -> usize {
        let pruned = self.drop_envelopes(|env| env.is_expired_while_queued(now));
        if pruned > 0 {
            self.check_ratchet_continuity();
        }
        pruned
    }

    fn drop_envelopes(&mut self, should_drop: impl Fn(&QueuedEnvelope) -> bool) -> usize {
        let initial_len = self.entries.len();
        for _ in 0..initial_len {
            if let Some(mut env) = self.entries.pop_front() {
                if should_drop(&env) {
                    self.release(&env);
                    env.wipe_ciphertext();
                } else {
                    self.entries.push_back(env);
                }
            }
        }
        initial_len - self.entries.len()
    }

    /// Returns the budget and the ID of an envelope that leaves the queue.
    fn release(&mut self, env: &QueuedEnvelope) {
        self.current_total_bytes = self
            .current_total_bytes
            .saturating_sub(env.payload.budget_len());
        self.active_ids.remove(&env.id);
    }

    /// Pops and returns the next non-expired envelope in FIFO order at timestamp `now`,
    /// automatically skipping and wiping any expired queued envelopes at the head of the queue.
    ///
    /// From here on the envelope counts as arrived. If it does not reach the peer, hand it back with
    /// [`OfflineQueue::requeue_front`]; the [module documentation](self) describes this.
    ///
    /// Check [`OfflineQueue::session_reset_required`] afterwards if the queue carries ratchet
    /// messages.
    pub fn pop_next_deliverable(&mut self, now: u64) -> Option<QueuedEnvelope> {
        let mut dropped_expired = false;
        while let Some(mut env) = self
            .entries
            .pop_front_if(|env| env.is_expired_while_queued(now))
        {
            self.release(&env);
            env.wipe_ciphertext();
            dropped_expired = true;
        }
        if dropped_expired {
            self.check_ratchet_continuity();
        }
        let env = self.entries.pop_front()?;
        self.release(&env);
        if let (Some(tracker), Some(header)) = (&mut self.ratchet, env.payload.ratchet_header()) {
            let (least, most) = REMEMBERED_POPS;
            tracker.hand_out(
                ChainPoint::of(header),
                self.max_queue_len.clamp(least, most),
            );
        }
        Some(env)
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

    /// Returns the configured maximum queue capacity (envelope count).
    #[must_use]
    pub fn max_queue_len(&self) -> usize {
        self.max_queue_len
    }

    /// Returns the configured maximum aggregate byte budget.
    #[must_use]
    pub fn max_total_bytes(&self) -> usize {
        self.max_total_bytes
    }

    /// Returns the bytes currently counted against the budget: ciphertexts and sender IDs.
    #[must_use]
    pub fn current_total_bytes(&self) -> usize {
        self.current_total_bytes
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
        self.current_total_bytes = 0;
    }
}

impl fmt::Debug for OfflineQueue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfflineQueue")
            .field("len", &self.entries.len())
            .field("max_queue_len", &self.max_queue_len)
            .field("current_total_bytes", &self.current_total_bytes)
            .field("max_total_bytes", &self.max_total_bytes)
            .field("envelopes", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ratchet::RatchetHeader;
    use zeroize::ZeroizeOnDrop;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn queued_envelope_and_payload_implement_drop_wipe_and_zeroize_on_drop() {
        assert_zeroize_on_drop::<QueuedPayload>();
        assert_zeroize_on_drop::<QueuedEnvelope>();
        assert!(core::mem::needs_drop::<QueuedPayload>());
        assert!(core::mem::needs_drop::<QueuedEnvelope>());

        let mut ct = Vec::with_capacity(128);
        ct.extend_from_slice(&[0xABu8; 48]);
        let mut env = QueuedEnvelope {
            id: MessageId([0x44u8; 16]),
            payload: QueuedPayload::Ratchet(RatchetMessage {
                header: RatchetHeader {
                    protocol_version: PROTOCOL_VERSION,
                    suite: CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
                    sender_id: b"alice".to_vec(),
                    dh_public: [0x11u8; 32],
                    epoch: 1,
                    prev_chain_len: 0,
                    counter: 0,
                    retention: RetentionPolicy::NoExpiry,
                    sent_at: 1_000,
                    padding_block_size: None,
                },
                ciphertext: ct,
            }),
            retention: RetentionPolicy::NoExpiry,
            sent_at: 1_000,
        };
        assert_eq!(env.payload.ciphertext_len(), 48);
        env.wipe_ciphertext();
        assert_eq!(env.payload.ciphertext_len(), 0);
    }

    fn numbered(n: u64) -> QueuedEnvelope {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&n.to_be_bytes());
        QueuedEnvelope {
            id: MessageId(id),
            payload: QueuedPayload::Ratchet(RatchetMessage {
                header: RatchetHeader {
                    protocol_version: PROTOCOL_VERSION,
                    suite: CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp,
                    sender_id: b"alice".to_vec(),
                    dh_public: [0x11u8; 32],
                    epoch: 1,
                    prev_chain_len: 0,
                    counter: n,
                    retention: RetentionPolicy::NoExpiry,
                    sent_at: 1_000,
                    padding_block_size: None,
                },
                ciphertext: vec![0u8; 16],
            }),
            retention: RetentionPolicy::NoExpiry,
            sent_at: 1_000,
        }
    }

    #[test]
    fn popped_positions_are_remembered_up_to_a_limit() -> Result<(), CommsError> {
        let limit = DEFAULT_MAX_QUEUE_LEN as u64;
        let skippable = MAX_SKIPPED_KEYS as u64;
        for popped in [limit, limit + skippable, limit + skippable + 1] {
            let mut queue = OfflineQueue::new(1);
            for n in 0..popped {
                queue.enqueue(numbered(n))?;
                assert!(queue.pop_next_deliverable(1_000).is_some());
            }
            // Once the queue has forgotten the oldest one, it has to assume that all the ones it
            // forgot did not arrive. That matters if the peer cannot skip that many.
            queue.requeue_front(numbered(0))?;
            assert_eq!(queue.session_reset_required(), popped > limit + skippable);
        }
        Ok(())
    }

    #[test]
    fn retrying_a_refused_hand_back_does_not_cost_the_session() -> Result<(), CommsError> {
        let popped = DEFAULT_MAX_QUEUE_LEN as u64 + MAX_SKIPPED_KEYS as u64 + 1;
        let mut queue = OfflineQueue::new(1);
        for n in 0..popped {
            queue.enqueue(numbered(n))?;
            assert!(queue.pop_next_deliverable(1_000).is_some());
        }
        // The slot of the envelope that failed is taken again, so the first attempt is refused.
        queue.enqueue(numbered(popped))?;
        let failed = popped - 1;
        assert_eq!(
            queue.requeue_front(numbered(failed)),
            Err(CommsError::QueueFull)
        );
        assert!(queue.pop_next_deliverable(1_000).is_some());
        queue.requeue_front(numbered(failed))?;
        assert!(!queue.session_reset_required());
        // The queue still remembers this one, and the oldest ones are still unknown to it.
        assert!(queue.pop_next_deliverable(1_000).is_some());
        queue.requeue_front(numbered(0))?;
        assert!(queue.session_reset_required());
        Ok(())
    }
}
