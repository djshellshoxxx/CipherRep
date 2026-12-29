//! Isolated experimental append-only transparency log prototype (`DR-0002` §8, owner gate `D1`).
//!
//! **Qualification status:** `experimental-unqualified`. NOT for production use.
//! This crate evaluates RFC 6962-style Merkle transparency logs, Ed25519 Signed Tree Heads,
//! inclusion/consistency proofs, split-view detection, and selective-omission rejection on
//! synthetic data only. It does NOT decide owner gate `D1` or `D3`.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod log;
pub mod merkle;

pub use log::{
    AppendOnlyLog, ContributionLeaf, DOMAIN_LEAF_RECORD, DOMAIN_STH_SIG, LogError, LogScope,
    LogSigner, LogVerifyingKey, MAX_ID_LEN, SignedTreeHead, SyntheticPolarity, audit_two_views,
    verify_append_only_transition, verify_complete_snapshot, verify_leaf_inclusion,
};
pub use merkle::{
    ConsistencyProof, DOMAIN_EMPTY, DOMAIN_LEAF, DOMAIN_NODE, Hash32, InclusionProof, MerkleError,
    hash_empty, hash_eq, hash_leaf, hash_node, largest_power_of_two_less_than, prove_consistency,
    prove_inclusion, root_from_leaf_hashes, verify_consistency, verify_inclusion,
};
