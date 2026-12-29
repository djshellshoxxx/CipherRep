//! Synthetic contribution commitments, Ed25519 Signed Tree Heads (STH), append-only log,
//! and split-view / selective-omission auditing (`DR-0002` §8 prototype for gate `D1`).
//!
//! Qualification status: `experimental-unqualified`. NOT for production use.

use std::collections::BTreeSet;
use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::merkle::{
    ConsistencyProof, Hash32, InclusionProof, MerkleError, hash_eq, hash_leaf, prove_consistency,
    prove_inclusion, root_from_leaf_hashes, verify_consistency, verify_inclusion,
};

/// Domain prefix for Signed Tree Head (STH) Ed25519 signatures.
pub const DOMAIN_STH_SIG: &[u8] = b"cipherrep.exp.translog.v0.sth.v1\x00";
/// Domain prefix for synthetic contribution commitment digests.
pub const DOMAIN_LEAF_RECORD: &[u8] = b"cipherrep.exp.translog.v0.contribution.v1\x00";
/// Maximum identifier length accepted in synthetic log records (64 KiB).
pub const MAX_ID_LEN: usize = 65_536;

/// Errors returned by the experimental transparency log and auditor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogError {
    /// Identifier or record field is empty or exceeds bounds.
    InvalidInput(&'static str),
    /// Contribution scope `(domain_id, policy_id, epoch_id)` does not match the log or STH.
    ScopeMismatch,
    /// Duplicate one-use authorization nullifier detected in the log or claimed set.
    DuplicateNullifier,
    /// Ed25519 signature verification failed (strict check).
    InvalidSignature,
    /// Underlying Merkle inclusion or consistency proof failed.
    Merkle(MerkleError),
    /// Claimed complete snapshot count does not equal the signed tree head size.
    IncompleteSetCount {
        /// Number of leaves presented by the prover/holder.
        claimed: u64,
        /// Committed tree size authenticated by the signed tree head.
        committed: u64,
    },
    /// Claimed complete snapshot Merkle root does not match the signed tree head root.
    SnapshotRootMismatch,
    /// Two valid STHs for the same scope show conflicting roots or non-monotonic history.
    SplitViewDetected,
    /// Attempted transition moves backward (`new_size < old_size`).
    RollbackDetected,
}

impl From<MerkleError> for LogError {
    fn from(value: MerkleError) -> Self {
        Self::Merkle(value)
    }
}

/// Synthetic rating polarity tag used solely in DR-0002 §8 omission experiments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyntheticPolarity {
    /// Favorable rating commitment (e.g., high score).
    Positive = 1,
    /// Unfavorable/negative rating commitment (e.g., low or zero score).
    Negative = 2,
}

/// Scope binding every leaf and Signed Tree Head to a single `(log_id, domain, policy, epoch)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LogScope {
    /// Identifier of the transparency log instance.
    pub log_id: String,
    /// Reputation domain identifier.
    pub domain_id: String,
    /// Verification policy identifier.
    pub policy_id: String,
    /// Epoch identifier.
    pub epoch_id: String,
}

impl LogScope {
    /// Construct a validated scope (non-empty strings within [`MAX_ID_LEN`]).
    ///
    /// # Errors
    /// Returns [`LogError::InvalidInput`] if any identifier is empty or exceeds [`MAX_ID_LEN`].
    pub fn new(
        log_id: impl Into<String>,
        domain_id: impl Into<String>,
        policy_id: impl Into<String>,
        epoch_id: impl Into<String>,
    ) -> Result<Self, LogError> {
        let scope = Self {
            log_id: log_id.into(),
            domain_id: domain_id.into(),
            policy_id: policy_id.into(),
            epoch_id: epoch_id.into(),
        };
        scope.validate()?;
        Ok(scope)
    }

    /// Validate that all scope strings are non-empty and within [`MAX_ID_LEN`].
    ///
    /// # Errors
    /// Returns [`LogError::InvalidInput`] on empty or oversized identifiers.
    pub fn validate(&self) -> Result<(), LogError> {
        for (val, label) in [
            (&self.log_id, "log_id"),
            (&self.domain_id, "domain_id"),
            (&self.policy_id, "policy_id"),
            (&self.epoch_id, "epoch_id"),
        ] {
            if val.is_empty() || val.len() > MAX_ID_LEN {
                return Err(LogError::InvalidInput(label));
            }
        }
        Ok(())
    }
}

/// Synthetic contribution leaf committed into the transparency log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContributionLeaf {
    /// Domain identifier matching the log scope.
    pub domain_id: String,
    /// Policy identifier matching the log scope.
    pub policy_id: String,
    /// Epoch identifier matching the log scope.
    pub epoch_id: String,
    /// Trusted issuer identifier for this synthetic contribution.
    pub issuer_id: String,
    /// Unique one-use authorization nullifier digest.
    pub auth_nullifier_hash: Hash32,
    /// Synthetic commitment to the encrypted/hidden rating value.
    pub rating_commitment: Hash32,
    /// Synthetic polarity marker for DR-0002 §8 omission experiments.
    pub polarity: SyntheticPolarity,
}

impl ContributionLeaf {
    /// Produce unambiguous length-prefixed canonical bytes for Merkle leaf hashing.
    ///
    /// # Errors
    /// Returns [`LogError::InvalidInput`] if any string field is empty or exceeds [`MAX_ID_LEN`].
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, LogError> {
        for (val, label) in [
            (&self.domain_id, "domain_id"),
            (&self.policy_id, "policy_id"),
            (&self.epoch_id, "epoch_id"),
            (&self.issuer_id, "issuer_id"),
        ] {
            if val.is_empty() || val.len() > MAX_ID_LEN {
                return Err(LogError::InvalidInput(label));
            }
        }
        let mut buf = Vec::with_capacity(
            DOMAIN_LEAF_RECORD.len()
                + 16
                + self.domain_id.len()
                + self.policy_id.len()
                + self.epoch_id.len()
                + self.issuer_id.len()
                + 65,
        );
        buf.extend_from_slice(DOMAIN_LEAF_RECORD);
        push_len_prefixed(&mut buf, self.domain_id.as_bytes())?;
        push_len_prefixed(&mut buf, self.policy_id.as_bytes())?;
        push_len_prefixed(&mut buf, self.epoch_id.as_bytes())?;
        push_len_prefixed(&mut buf, self.issuer_id.as_bytes())?;
        buf.extend_from_slice(&self.auth_nullifier_hash);
        buf.extend_from_slice(&self.rating_commitment);
        buf.push(self.polarity as u8);
        Ok(buf)
    }

    /// Compute the domain-separated Merkle leaf hash for this contribution.
    ///
    /// # Errors
    /// Returns [`LogError::InvalidInput`] if canonical encoding fails.
    pub fn leaf_hash(&self) -> Result<Hash32, LogError> {
        Ok(hash_leaf(&self.canonical_bytes()?))
    }

    /// Helper to build a deterministic synthetic leaf for experiments and benchmarks.
    #[must_use]
    pub fn synthetic(
        scope: &LogScope,
        issuer_id: &str,
        seq: u64,
        polarity: SyntheticPolarity,
    ) -> Self {
        let mut nh = Sha256::new();
        nh.update(b"cipherrep.exp.translog.v0.synth-nullifier\x00");
        nh.update(seq.to_be_bytes());
        nh.update(scope.epoch_id.as_bytes());
        let auth_nullifier_hash: Hash32 = nh.finalize().into();

        let mut ch = Sha256::new();
        ch.update(b"cipherrep.exp.translog.v0.synth-commitment\x00");
        ch.update(seq.to_be_bytes());
        ch.update([polarity as u8]);
        let rating_commitment: Hash32 = ch.finalize().into();

        Self {
            domain_id: scope.domain_id.clone(),
            policy_id: scope.policy_id.clone(),
            epoch_id: scope.epoch_id.clone(),
            issuer_id: issuer_id.to_owned(),
            auth_nullifier_hash,
            rating_commitment,
            polarity,
        }
    }
}

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), LogError> {
    let len = u32::try_from(bytes.len()).map_err(|_| LogError::InvalidInput("length"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Ed25519 log signing key wrapper with automatic zeroization on drop and redacted `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct LogSigner {
    signing_key: SigningKey,
}

impl fmt::Debug for LogSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogSigner")
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl LogSigner {
    /// Generate a new Ed25519 signing key from an injected cryptographic RNG.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Self { signing_key }
    }

    /// Construct from an explicit 32-byte seed (consumed and zeroized).
    #[must_use]
    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Self { signing_key }
    }

    /// Return the corresponding public verifying key.
    #[must_use]
    pub fn verifying_key(&self) -> LogVerifyingKey {
        LogVerifyingKey {
            inner: self.signing_key.verifying_key(),
        }
    }

    /// Sign a tree head transcript for the given scope, tree size, timestamp, and root hash.
    ///
    /// # Errors
    /// Returns [`LogError::InvalidInput`] if `scope` fails validation.
    pub fn sign_tree_head(
        &self,
        scope: &LogScope,
        tree_size: u64,
        timestamp: u64,
        root_hash: Hash32,
    ) -> Result<SignedTreeHead, LogError> {
        scope.validate()?;
        let msg = sth_transcript(scope, tree_size, timestamp, &root_hash)?;
        let sig = self.signing_key.sign(&msg);
        Ok(SignedTreeHead {
            scope: scope.clone(),
            tree_size,
            timestamp,
            root_hash,
            signature: sig.to_bytes(),
        })
    }
}

/// Public Ed25519 verifying key using strict verification (`verify_strict`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogVerifyingKey {
    inner: VerifyingKey,
}

impl LogVerifyingKey {
    /// Parse a 32-byte compressed Ed25519 public key.
    ///
    /// # Errors
    /// Returns [`LogError::InvalidInput`] if the bytes do not encode a valid Ed25519 point.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, LogError> {
        let inner =
            VerifyingKey::from_bytes(bytes).map_err(|_| LogError::InvalidInput("verifying_key"))?;
        Ok(Self { inner })
    }

    /// Return the 32-byte compressed Ed25519 public key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.inner.to_bytes()
    }

    /// Verify a [`SignedTreeHead`] using strict Ed25519 checks (rejecting small-order/malleable signatures).
    ///
    /// # Errors
    /// Returns [`LogError::InvalidInput`] on malformed scope or [`LogError::InvalidSignature`]
    /// if signature verification fails.
    pub fn verify_sth(&self, sth: &SignedTreeHead) -> Result<(), LogError> {
        sth.scope.validate()?;
        let msg = sth_transcript(&sth.scope, sth.tree_size, sth.timestamp, &sth.root_hash)?;
        let sig = Signature::from_bytes(&sth.signature);
        self.inner
            .verify_strict(&msg, &sig)
            .map_err(|_| LogError::InvalidSignature)
    }
}

/// Signed commitment to an append-only transparency log state at a specific `tree_size`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTreeHead {
    /// Scope bound into the signature transcript.
    pub scope: LogScope,
    /// Number of committed leaves in the log.
    pub tree_size: u64,
    /// Caller-supplied monotonic stand-in timestamp (wire time encoding remains D4).
    pub timestamp: u64,
    /// Domain-separated Merkle root digest over `0..tree_size`.
    pub root_hash: Hash32,
    /// Raw 64-byte Ed25519 signature over the domain-separated STH transcript.
    pub signature: [u8; 64],
}

fn sth_transcript(
    scope: &LogScope,
    tree_size: u64,
    timestamp: u64,
    root_hash: &Hash32,
) -> Result<Vec<u8>, LogError> {
    let mut out = Vec::with_capacity(
        DOMAIN_STH_SIG.len()
            + 16
            + scope.log_id.len()
            + scope.domain_id.len()
            + scope.policy_id.len()
            + scope.epoch_id.len()
            + 48,
    );
    out.extend_from_slice(DOMAIN_STH_SIG);
    push_len_prefixed(&mut out, scope.log_id.as_bytes())?;
    push_len_prefixed(&mut out, scope.domain_id.as_bytes())?;
    push_len_prefixed(&mut out, scope.policy_id.as_bytes())?;
    push_len_prefixed(&mut out, scope.epoch_id.as_bytes())?;
    out.extend_from_slice(&tree_size.to_be_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(root_hash);
    Ok(out)
}

/// In-memory append-only transparency log holding synthetic contribution commitments.
#[derive(Debug)]
pub struct AppendOnlyLog {
    scope: LogScope,
    leaves: Vec<ContributionLeaf>,
    leaf_hashes: Vec<Hash32>,
    seen_nullifiers: BTreeSet<Hash32>,
}

impl AppendOnlyLog {
    /// Create a new empty transparency log for `scope`.
    ///
    /// # Errors
    /// Returns [`LogError::InvalidInput`] if `scope` fails validation.
    pub fn new(scope: LogScope) -> Result<Self, LogError> {
        scope.validate()?;
        Ok(Self {
            scope,
            leaves: Vec::new(),
            leaf_hashes: Vec::new(),
            seen_nullifiers: BTreeSet::new(),
        })
    }

    /// Return the log's scope.
    #[must_use]
    pub fn scope(&self) -> &LogScope {
        &self.scope
    }

    /// Current number of committed leaves.
    #[must_use]
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    /// Returns `true` if no leaves have been appended.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Current Merkle root hash.
    #[must_use]
    pub fn root_hash(&self) -> Hash32 {
        root_from_leaf_hashes(&self.leaf_hashes)
    }

    /// Read-only view of committed leaves.
    #[must_use]
    pub fn leaves(&self) -> &[ContributionLeaf] {
        &self.leaves
    }

    /// Append a synthetic contribution leaf after verifying scope match and nullifier uniqueness.
    /// Returns the assigned 0-based leaf index.
    ///
    /// # Errors
    /// Returns [`LogError::ScopeMismatch`], [`LogError::DuplicateNullifier`], or
    /// [`LogError::InvalidInput`] without mutating the log on failure.
    pub fn append(&mut self, leaf: ContributionLeaf) -> Result<usize, LogError> {
        if leaf.domain_id != self.scope.domain_id
            || leaf.policy_id != self.scope.policy_id
            || leaf.epoch_id != self.scope.epoch_id
        {
            return Err(LogError::ScopeMismatch);
        }
        let hash = leaf.leaf_hash()?;
        if self.seen_nullifiers.contains(&leaf.auth_nullifier_hash) {
            return Err(LogError::DuplicateNullifier);
        }
        let index = self.leaves.len();
        self.seen_nullifiers.insert(leaf.auth_nullifier_hash);
        self.leaves.push(leaf);
        self.leaf_hashes.push(hash);
        Ok(index)
    }

    /// Issue an Ed25519 Signed Tree Head over the current committed log prefix.
    ///
    /// # Errors
    /// Returns [`LogError`] on size conversion or signing errors.
    pub fn sign_head(
        &self,
        signer: &LogSigner,
        timestamp: u64,
    ) -> Result<SignedTreeHead, LogError> {
        let size = u64::try_from(self.leaves.len()).map_err(|_| MerkleError::InvalidTreeSize)?;
        signer.sign_tree_head(&self.scope, size, timestamp, self.root_hash())
    }

    /// Generate an inclusion proof for `leaf_index` against the current tree size.
    ///
    /// # Errors
    /// Returns [`LogError::Merkle`] if the log is empty or `leaf_index` is out of range.
    pub fn prove_inclusion(&self, leaf_index: usize) -> Result<InclusionProof, LogError> {
        Ok(prove_inclusion(&self.leaf_hashes, leaf_index)?)
    }

    /// Generate a consistency proof from `old_size` to the current tree size.
    ///
    /// # Errors
    /// Returns [`LogError::Merkle`] if `old_size == 0` or `old_size > self.len()`.
    pub fn prove_consistency(&self, old_size: usize) -> Result<ConsistencyProof, LogError> {
        Ok(prove_consistency(&self.leaf_hashes, old_size)?)
    }
}

/// Verify an inclusion proof for `leaf` against an authenticated [`SignedTreeHead`].
///
/// # Errors
/// Returns [`LogError`] if the STH signature, scope, tree size, or Merkle inclusion proof fails.
pub fn verify_leaf_inclusion(
    leaf: &ContributionLeaf,
    sth: &SignedTreeHead,
    proof: &InclusionProof,
    vk: &LogVerifyingKey,
) -> Result<(), LogError> {
    vk.verify_sth(sth)?;
    if leaf.domain_id != sth.scope.domain_id
        || leaf.policy_id != sth.scope.policy_id
        || leaf.epoch_id != sth.scope.epoch_id
    {
        return Err(LogError::ScopeMismatch);
    }
    if proof.tree_size != sth.tree_size {
        return Err(LogError::Merkle(MerkleError::InvalidTreeSize));
    }
    let lh = leaf.leaf_hash()?;
    verify_inclusion(&lh, &sth.root_hash, proof)?;
    Ok(())
}

/// Verify that `new_sth` is a strict append-only extension of `old_sth` under `vk`.
///
/// Detects rollback (`new_sth.tree_size < old_sth.tree_size`), same-size split views
/// (`old_sth.root_hash != new_sth.root_hash`), scope mismatches, and tampered histories.
///
/// # Errors
/// Returns [`LogError`] if either signature fails, scopes differ, rollback occurs,
/// split-view equivocation is detected, or the consistency proof is invalid.
pub fn verify_append_only_transition(
    old_sth: &SignedTreeHead,
    new_sth: &SignedTreeHead,
    proof: &ConsistencyProof,
    vk: &LogVerifyingKey,
) -> Result<(), LogError> {
    vk.verify_sth(old_sth)?;
    vk.verify_sth(new_sth)?;
    if old_sth.scope != new_sth.scope {
        return Err(LogError::ScopeMismatch);
    }
    if new_sth.tree_size < old_sth.tree_size {
        return Err(LogError::RollbackDetected);
    }
    if old_sth.tree_size == new_sth.tree_size && !hash_eq(&old_sth.root_hash, &new_sth.root_hash) {
        return Err(LogError::SplitViewDetected);
    }
    if proof.old_size != old_sth.tree_size || proof.new_size != new_sth.tree_size {
        return Err(LogError::Merkle(MerkleError::InvalidTreeSize));
    }
    verify_consistency(&old_sth.root_hash, &new_sth.root_hash, proof)?;
    Ok(())
}

/// Audit two independently witnessed STHs from the same log key for split-view equivocation.
///
/// Orders the pair by `tree_size` and requires a valid consistency proof linking the smaller
/// STH to the larger STH (or identical roots when sizes are equal).
///
/// # Errors
/// Returns [`LogError::SplitViewDetected`] when two validly signed STHs cannot be reconciled
/// into a single linear append-only history, or signature/scope errors if either STH is invalid.
pub fn audit_two_views(
    view_a: &SignedTreeHead,
    view_b: &SignedTreeHead,
    consistency_proof: Option<&ConsistencyProof>,
    vk: &LogVerifyingKey,
) -> Result<(), LogError> {
    vk.verify_sth(view_a)?;
    vk.verify_sth(view_b)?;
    if view_a.scope != view_b.scope {
        return Err(LogError::ScopeMismatch);
    }
    let (older, newer) = if view_a.tree_size <= view_b.tree_size {
        (view_a, view_b)
    } else {
        (view_b, view_a)
    };
    if older.tree_size == newer.tree_size {
        return if hash_eq(&older.root_hash, &newer.root_hash) {
            Ok(())
        } else {
            Err(LogError::SplitViewDetected)
        };
    }
    if older.tree_size == 0 {
        // Any non-empty tree extends the empty tree cleanly as long as empty root matches.
        return if hash_eq(&older.root_hash, &crate::merkle::hash_empty()) {
            Ok(())
        } else {
            Err(LogError::SplitViewDetected)
        };
    }
    let Some(proof) = consistency_proof else {
        return Err(LogError::SplitViewDetected);
    };
    verify_append_only_transition(older, newer, proof, vk).map_err(|_| LogError::SplitViewDetected)
}

/// Verify that a presented slice of contributions equals the COMPLETE committed set under `sth`.
///
/// Rejects selective omission of any contribution (including unfavorable/negative ratings),
/// duplicate nullifiers, cross-scope contributions, or altered entries.
///
/// **D1 boundary note:** This proves completeness *relative to the signed log state `sth`*.
/// Detecting an operator that omits an event *before* signing `sth` requires independent
/// witnesses/gossip or issuer-held inclusion receipts (`DR-0002` §5).
///
/// # Errors
/// Returns [`LogError`] on signature, scope, duplicate nullifier, count, or root mismatch.
pub fn verify_complete_snapshot(
    claimed_leaves: &[ContributionLeaf],
    sth: &SignedTreeHead,
    vk: &LogVerifyingKey,
) -> Result<(), LogError> {
    vk.verify_sth(sth)?;
    let claimed_count =
        u64::try_from(claimed_leaves.len()).map_err(|_| MerkleError::InvalidTreeSize)?;
    if claimed_count != sth.tree_size {
        return Err(LogError::IncompleteSetCount {
            claimed: claimed_count,
            committed: sth.tree_size,
        });
    }
    let mut seen_nullifiers = BTreeSet::new();
    let mut hashes = Vec::with_capacity(claimed_leaves.len());
    for leaf in claimed_leaves {
        if leaf.domain_id != sth.scope.domain_id
            || leaf.policy_id != sth.scope.policy_id
            || leaf.epoch_id != sth.scope.epoch_id
        {
            return Err(LogError::ScopeMismatch);
        }
        if !seen_nullifiers.insert(leaf.auth_nullifier_hash) {
            return Err(LogError::DuplicateNullifier);
        }
        hashes.push(leaf.leaf_hash()?);
    }
    let computed_root = root_from_leaf_hashes(&hashes);
    if hash_eq(&computed_root, &sth.root_hash) {
        Ok(())
    } else {
        Err(LogError::SnapshotRootMismatch)
    }
}
