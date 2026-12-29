//! Domain-separated RFC 6962-style binary Merkle tree with inclusion and consistency proofs.
//!
//! Qualification status: `experimental-unqualified` (DR-0002 §8 prototype for owner gate `D1`).
//! All hashes use SHA-256 with explicit protocol domain prefixes so empty trees, leaves, and
//! internal nodes occupy strictly disjoint hash domains (preventing second-preimage attacks).

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// 32-byte SHA-256 digest used for Merkle leaves, internal nodes, and tree roots.
pub type Hash32 = [u8; 32];

/// Domain prefix for an empty tree (`size == 0`).
pub const DOMAIN_EMPTY: &[u8] = b"cipherrep.exp.translog.v0.empty\x00";
/// Domain prefix for leaf hashes (RFC 6962 `0x00` leaf separation + protocol tag).
pub const DOMAIN_LEAF: &[u8] = b"cipherrep.exp.translog.v0.leaf\x00";
/// Domain prefix for internal node hashes (RFC 6962 `0x01` node separation + protocol tag).
pub const DOMAIN_NODE: &[u8] = b"cipherrep.exp.translog.v0.node\x01";

/// Errors from Merkle tree proof generation or verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MerkleError {
    /// Tree size is zero where a non-empty tree is required, or `old_size > new_size`.
    InvalidTreeSize,
    /// Leaf index is out of bounds for the specified tree size.
    LeafIndexOutOfRange,
    /// Inclusion or consistency proof had the wrong number of hashes or did not verify.
    InvalidProof,
    /// Consistency check failed because `old_size == new_size` but roots differed.
    RootMismatch,
}

/// Inclusion proof authenticating a single leaf at `leaf_index` in a tree of `tree_size`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionProof {
    /// Zero-based index of the leaf in the append-only log.
    pub leaf_index: u64,
    /// Total number of leaves in the tree when this proof was constructed.
    pub tree_size: u64,
    /// Audit path sibling hashes from bottom (leaf level) toward the root.
    pub audit_path: Vec<Hash32>,
}

impl InclusionProof {
    /// Encoded proof byte length (header fields + 32 bytes per sibling hash).
    #[must_use]
    pub fn encoded_byte_len(&self) -> usize {
        16usize.saturating_add(self.audit_path.len().saturating_mul(32))
    }
}

/// Consistency proof authenticating that tree `new_size` is a strict append-only extension
/// of tree `old_size` (`0 < old_size <= new_size`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsistencyProof {
    /// Earlier tree size (`>= 1`).
    pub old_size: u64,
    /// Later tree size (`>= old_size`).
    pub new_size: u64,
    /// RFC 6962 §2.1.2 consistency path hashes.
    pub path: Vec<Hash32>,
}

impl ConsistencyProof {
    /// Encoded proof byte length (header fields + 32 bytes per path hash).
    #[must_use]
    pub fn encoded_byte_len(&self) -> usize {
        16usize.saturating_add(self.path.len().saturating_mul(32))
    }
}

/// Constant-time comparison of two 32-byte digests.
#[must_use]
pub fn hash_eq(a: &Hash32, b: &Hash32) -> bool {
    bool::from(a.ct_eq(b))
}

/// Hash of the empty Merkle tree (`tree_size == 0`).
#[must_use]
pub fn hash_empty() -> Hash32 {
    let mut h = Sha256::new();
    h.update(DOMAIN_EMPTY);
    h.finalize().into()
}

/// Domain-separated hash of a leaf payload.
#[must_use]
pub fn hash_leaf(canonical_leaf_bytes: &[u8]) -> Hash32 {
    let mut h = Sha256::new();
    h.update(DOMAIN_LEAF);
    h.update(canonical_leaf_bytes);
    h.finalize().into()
}

/// Domain-separated hash of an internal binary Merkle node.
#[must_use]
pub fn hash_node(left: &Hash32, right: &Hash32) -> Hash32 {
    let mut h = Sha256::new();
    h.update(DOMAIN_NODE);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Largest power of two strictly less than `n` (requires `n >= 2`).
#[must_use]
pub const fn largest_power_of_two_less_than(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    let bits = usize::BITS - (n - 1).leading_zeros();
    1usize << (bits - 1)
}

/// Compute the RFC 6962 Merkle Tree Hash (MTH) over a slice of pre-hashed leaves.
#[must_use]
pub fn root_from_leaf_hashes(leaves: &[Hash32]) -> Hash32 {
    match leaves {
        [] => hash_empty(),
        [only] => *only,
        _ => {
            let k = largest_power_of_two_less_than(leaves.len());
            let (left, right) = leaves.split_at(k);
            let l_hash = root_from_leaf_hashes(left);
            let r_hash = root_from_leaf_hashes(right);
            hash_node(&l_hash, &r_hash)
        }
    }
}

/// Build an RFC 6962 inclusion proof (`PATH(m, D[n])`) for `leaf_index` in `leaves`.
///
/// # Errors
/// Returns [`MerkleError::InvalidTreeSize`] if `leaves` is empty, or
/// [`MerkleError::LeafIndexOutOfRange`] if `leaf_index >= leaves.len()`.
pub fn prove_inclusion(
    leaves: &[Hash32],
    leaf_index: usize,
) -> Result<InclusionProof, MerkleError> {
    if leaves.is_empty() {
        return Err(MerkleError::InvalidTreeSize);
    }
    if leaf_index >= leaves.len() {
        return Err(MerkleError::LeafIndexOutOfRange);
    }
    let mut audit_path = Vec::new();
    build_inclusion_path(leaves, leaf_index, &mut audit_path);
    Ok(InclusionProof {
        leaf_index: u64::try_from(leaf_index).map_err(|_| MerkleError::LeafIndexOutOfRange)?,
        tree_size: u64::try_from(leaves.len()).map_err(|_| MerkleError::InvalidTreeSize)?,
        audit_path,
    })
}

fn build_inclusion_path(leaves: &[Hash32], index: usize, out: &mut Vec<Hash32>) {
    if leaves.len() <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(leaves.len());
    let (left, right) = leaves.split_at(k);
    if index < k {
        build_inclusion_path(left, index, out);
        out.push(root_from_leaf_hashes(right));
    } else {
        build_inclusion_path(right, index - k, out);
        out.push(root_from_leaf_hashes(left));
    }
}

/// Verify an RFC 6962 inclusion proof against `expected_root` without holding the full tree.
///
/// # Errors
/// Returns [`MerkleError`] on invalid sizes, out-of-range index, wrong proof length, or
/// root digest mismatch.
pub fn verify_inclusion(
    leaf_hash: &Hash32,
    expected_root: &Hash32,
    proof: &InclusionProof,
) -> Result<(), MerkleError> {
    if proof.tree_size == 0 {
        return Err(MerkleError::InvalidTreeSize);
    }
    if proof.leaf_index >= proof.tree_size {
        return Err(MerkleError::LeafIndexOutOfRange);
    }

    let mut fn_idx = proof.leaf_index;
    let mut sn = proof.tree_size - 1;
    let mut r = *leaf_hash;

    for sibling in &proof.audit_path {
        if sn == 0 {
            return Err(MerkleError::InvalidProof);
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = hash_node(sibling, &r);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = hash_node(&r, sibling);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    if sn != 0 {
        return Err(MerkleError::InvalidProof);
    }
    if hash_eq(&r, expected_root) {
        Ok(())
    } else {
        Err(MerkleError::InvalidProof)
    }
}

/// Build an RFC 6962 §2.1.2 consistency proof (`PROOF(m, D[n])`) proving `leaves[..old_size]`
/// is a prefix of `leaves[..new_size]` (`1 <= old_size <= new_size == leaves.len()`).
///
/// # Errors
/// Returns [`MerkleError::InvalidTreeSize`] if `old_size == 0` or `old_size > leaves.len()`.
pub fn prove_consistency(
    leaves: &[Hash32],
    old_size: usize,
) -> Result<ConsistencyProof, MerkleError> {
    let new_size = leaves.len();
    if old_size == 0 || old_size > new_size {
        return Err(MerkleError::InvalidTreeSize);
    }
    let mut path = Vec::new();
    if old_size < new_size {
        subproof(old_size, leaves, true, &mut path);
    }
    Ok(ConsistencyProof {
        old_size: u64::try_from(old_size).map_err(|_| MerkleError::InvalidTreeSize)?,
        new_size: u64::try_from(new_size).map_err(|_| MerkleError::InvalidTreeSize)?,
        path,
    })
}

fn subproof(m: usize, leaves: &[Hash32], complete_subtree: bool, out: &mut Vec<Hash32>) {
    let n = leaves.len();
    if m == n {
        if !complete_subtree {
            out.push(root_from_leaf_hashes(leaves));
        }
        return;
    }
    let k = largest_power_of_two_less_than(n);
    let (left, right) = leaves.split_at(k);
    if m <= k {
        subproof(m, left, complete_subtree, out);
        out.push(root_from_leaf_hashes(right));
    } else {
        subproof(m - k, right, false, out);
        out.push(root_from_leaf_hashes(left));
    }
}

/// Verify an RFC 6962 §2.1.2 consistency proof between `old_root` and `new_root`.
///
/// # Errors
/// Returns [`MerkleError`] on invalid sizes, wrong proof length, or cryptographic mismatch.
pub fn verify_consistency(
    old_root: &Hash32,
    new_root: &Hash32,
    proof: &ConsistencyProof,
) -> Result<(), MerkleError> {
    let first = proof.old_size;
    let second = proof.new_size;
    if first == 0 || first > second {
        return Err(MerkleError::InvalidTreeSize);
    }
    if first == second {
        if !proof.path.is_empty() {
            return Err(MerkleError::InvalidProof);
        }
        return if hash_eq(old_root, new_root) {
            Ok(())
        } else {
            Err(MerkleError::RootMismatch)
        };
    }

    let mut path_iter = proof.path.iter();
    let mut fn_idx = first - 1;
    let mut sn = second - 1;

    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn >>= 1;
    }

    let mut fr: Hash32;
    let mut sr: Hash32;
    if first.is_power_of_two() {
        fr = *old_root;
        sr = *old_root;
    } else {
        let Some(&initial) = path_iter.next() else {
            return Err(MerkleError::InvalidProof);
        };
        fr = initial;
        sr = initial;
    }

    for &c in path_iter {
        if sn == 0 {
            return Err(MerkleError::InvalidProof);
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            fr = hash_node(&c, &fr);
            sr = hash_node(&c, &sr);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            sr = hash_node(&sr, &c);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    if sn != 0 {
        return Err(MerkleError::InvalidProof);
    }
    if hash_eq(&fr, old_root) && hash_eq(&sr, new_root) {
        Ok(())
    } else {
        Err(MerkleError::InvalidProof)
    }
}
