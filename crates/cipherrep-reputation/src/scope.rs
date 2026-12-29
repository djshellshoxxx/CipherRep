//! Pure integer and byte-exact claim-scope integrity evaluation for the `P13-claim-scope`
//! noncryptographic profile (PROVISIONAL).
//!
//! Layer `domain` (PROVISIONAL). Enforces the deterministic noncryptographic scope checks
//! described in `spec/claim-scope-integrity.md` (`ADR-0008` item 3, `spec/protocol.md` §4):
//!   1. Strict encoding bounds across the declared scope header and every contribution.
//!   2. Native CipherRep issuance provenance (`INVALID / INVALID_ELIGIBILITY`).
//!   3. Verbatim `(domain_id, policy_id, epoch_id)` and trusted issuer allow-list binding
//!      (`INVALID / POLICY_MISMATCH`).
//!   4. Unique one-use authorization reference/nullifier checking (`INVALID / DUPLICATE_AUTHORIZATION`).
//!   5. Declared contribution count and noncryptographic FNV-1a-64 metadata checksum matching
//!      (`INVALID / AGGREGATE_MISMATCH`).
//!
//! IMPORTANT NON-OVERCLAIM INVARIANTS:
//! - [`evaluate_claim_scope`] **never returns `Status::Valid`**: an all-pass evaluation returns
//!   `Status::Continue` (`reason: None`), indicating only local scope/metadata consistency.
//! - Complete-set cryptographic proof remains **blocked on owner gate `D1` / `OD-C9`**.
//! - [`compute_mock_set_digest`] is a strictly **noncryptographic** 64-bit FNV-1a checksum
//!   stand-in and MUST NOT be treated as a cryptographic commitment or collision-resistant hash.

use std::collections::BTreeSet;

use cipherrep_types::{Outcome, Reason, Status};

use crate::{MOCK_MAX_N, Provenance, check_native_provenance};

/// Noncryptographic 64-bit FNV-1a offset basis used by [`compute_mock_set_digest`].
pub const MOCK_FNV1A64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// Noncryptographic 64-bit FNV-1a prime used by [`compute_mock_set_digest`].
pub const MOCK_FNV1A64_PRIME: u64 = 0x0000_0100_0000_01b3;
/// Domain prefix fed into [`compute_mock_set_digest`] (`spec/claim-scope-integrity.md`).
pub const MOCK_SCOPE_DIGEST_PREFIX: &[u8] = b"cipherrep.mock.p13.v0\x00";

/// Declared claim-scope header and metadata expectations (`P13-claim-scope`, PROVISIONAL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimScopeDeclared<'a> {
    /// Declared reputation domain identifier (non-empty opaque UTF-8).
    pub domain_id: &'a str,
    /// Declared verification policy identifier (non-empty opaque UTF-8).
    pub policy_id: &'a str,
    /// Declared epoch identifier (non-empty opaque UTF-8).
    pub epoch_id: &'a str,
    /// Authoritative trusted issuer allow-list (non-empty strings; empty list fails `POLICY_MISMATCH`).
    pub accepted_issuers: &'a [&'a str],
    /// Declared contribution count in `0..=MOCK_MAX_N`.
    pub expected_count: i64,
    /// Declared 16-character lowercase hex mock metadata checksum (`^[0-9a-f]{16}$`).
    pub expected_digest: &'a str,
}

/// One contribution record inside a `P13-claim-scope` evaluated claim set (PROVISIONAL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimScopeContribution<'a> {
    /// Contribution domain identifier (compared verbatim against `declared.domain_id`).
    pub domain_id: &'a str,
    /// Contribution policy identifier (compared verbatim against `declared.policy_id`).
    pub policy_id: &'a str,
    /// Contribution epoch identifier (compared verbatim against `declared.epoch_id`).
    pub epoch_id: &'a str,
    /// Issuer identifier (must appear verbatim in `declared.accepted_issuers`).
    pub issuer_id: &'a str,
    /// One-use authorization reference/nullifier (must be unique verbatim across the set).
    pub auth_ref: &'a str,
    /// Issuance provenance; only [`Provenance::Native`] is eligible.
    pub provenance: Provenance,
    /// Lowercase hex stand-in contribution digest (`16..=64` chars).
    pub contribution_digest: &'a str,
}

/// Structured output of [`evaluate_claim_scope`] (PROVISIONAL).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimScopeEvaluation {
    /// Gate outcome (`Status::Continue` with `reason: None` on pass, or `Status::Invalid`).
    /// Never `Status::Valid`.
    pub outcome: Outcome,
    /// Number of evaluated contributions (`0` when encoding validation failed).
    pub contribution_count: u64,
    /// Computed 16-character lowercase hex noncryptographic FNV-1a-64 metadata digest
    /// (`None` when encoding validation failed).
    pub computed_digest: Option<String>,
}

impl ClaimScopeEvaluation {
    const fn encoding_error() -> Self {
        Self {
            outcome: Outcome::invalid(Reason::InvalidEncoding),
            contribution_count: 0,
            computed_digest: None,
        }
    }
}

/// Returns `true` iff `s` consists strictly of lowercase ASCII hex digits (`0-9a-f`) with
/// byte length in `min_len..=max_len`.
#[must_use]
pub fn is_lower_hex_bounded(s: &str, min_len: usize, max_len: usize) -> bool {
    let len = s.len();
    (min_len..=max_len).contains(&len) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[inline]
fn fnv1a_update(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(MOCK_FNV1A64_PRIME);
    }
    h
}

#[inline]
fn fnv1a_len_prefixed(h: u64, s: &str) -> Option<u64> {
    let len = u32::try_from(s.len()).ok()?;
    let h = fnv1a_update(h, &len.to_be_bytes());
    Some(fnv1a_update(h, s.as_bytes()))
}

fn format_hex_u64(v: u64) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for shift in (0..16).rev() {
        let nibble = ((v >> (shift * 4)) & 0x0f) as usize;
        if let Some(&ch) = HEX.get(nibble) {
            out.push(char::from(ch));
        }
    }
    out
}

/// Compute the deterministic **noncryptographic** 64-bit FNV-1a metadata checksum defined in
/// `spec/claim-scope-integrity.md` §3 as a 16-character lowercase hex string.
///
/// Returns `None` only if any field length exceeds `u32::MAX` or slice length exceeds `u64::MAX`.
#[must_use]
pub fn compute_mock_set_digest(contributions: &[ClaimScopeContribution<'_>]) -> Option<String> {
    let count = u64::try_from(contributions.len()).ok()?;
    let mut h = fnv1a_update(MOCK_FNV1A64_OFFSET_BASIS, MOCK_SCOPE_DIGEST_PREFIX);
    h = fnv1a_update(h, &count.to_be_bytes());
    for c in contributions {
        h = fnv1a_len_prefixed(h, c.domain_id)?;
        h = fnv1a_len_prefixed(h, c.policy_id)?;
        h = fnv1a_len_prefixed(h, c.epoch_id)?;
        h = fnv1a_len_prefixed(h, c.issuer_id)?;
        h = fnv1a_len_prefixed(h, c.auth_ref)?;
        h = fnv1a_len_prefixed(h, c.contribution_digest)?;
    }
    Some(format_hex_u64(h))
}

/// Evaluate the `P13-claim-scope` noncryptographic claim-scope integrity profile (PROVISIONAL).
///
/// Total function: never panics, uses no floats, performs no I/O, and never emits `Status::Valid`.
#[must_use]
pub fn evaluate_claim_scope(
    declared: &ClaimScopeDeclared<'_>,
    contributions: &[ClaimScopeContribution<'_>],
) -> ClaimScopeEvaluation {
    // 1. Strict encoding checks across declared header and EVERY contribution first.
    if declared.domain_id.is_empty()
        || declared.policy_id.is_empty()
        || declared.epoch_id.is_empty()
        || !is_lower_hex_bounded(declared.expected_digest, 16, 16)
    {
        return ClaimScopeEvaluation::encoding_error();
    }
    let Ok(expected_count) = u64::try_from(declared.expected_count) else {
        return ClaimScopeEvaluation::encoding_error();
    };
    if expected_count > MOCK_MAX_N {
        return ClaimScopeEvaluation::encoding_error();
    }
    for &issuer in declared.accepted_issuers {
        if issuer.is_empty() {
            return ClaimScopeEvaluation::encoding_error();
        }
    }
    let Ok(actual_count) = u64::try_from(contributions.len()) else {
        return ClaimScopeEvaluation::encoding_error();
    };
    if actual_count > MOCK_MAX_N {
        return ClaimScopeEvaluation::encoding_error();
    }
    for c in contributions {
        if c.domain_id.is_empty()
            || c.policy_id.is_empty()
            || c.epoch_id.is_empty()
            || c.issuer_id.is_empty()
            || c.auth_ref.is_empty()
            || !is_lower_hex_bounded(c.contribution_digest, 16, 64)
        {
            return ClaimScopeEvaluation::encoding_error();
        }
    }

    let Some(computed_digest) = compute_mock_set_digest(contributions) else {
        return ClaimScopeEvaluation::encoding_error();
    };

    // 2. Native provenance gate (spec/native-issuance-policy.md).
    if check_native_provenance(contributions.iter().map(|c| c.provenance))
        .reason
        .is_some()
    {
        return ClaimScopeEvaluation {
            outcome: Outcome::invalid(Reason::InvalidEligibility),
            contribution_count: actual_count,
            computed_digest: Some(computed_digest),
        };
    }

    // 3. Scope and trusted issuer allow-list binding (exact verbatim byte comparison).
    if declared.accepted_issuers.is_empty() {
        return ClaimScopeEvaluation {
            outcome: Outcome::invalid(Reason::PolicyMismatch),
            contribution_count: actual_count,
            computed_digest: Some(computed_digest),
        };
    }
    let accepted: BTreeSet<&str> = declared.accepted_issuers.iter().copied().collect();
    for c in contributions {
        if c.domain_id != declared.domain_id
            || c.policy_id != declared.policy_id
            || c.epoch_id != declared.epoch_id
            || !accepted.contains(c.issuer_id)
        {
            return ClaimScopeEvaluation {
                outcome: Outcome::invalid(Reason::PolicyMismatch),
                contribution_count: actual_count,
                computed_digest: Some(computed_digest),
            };
        }
    }

    // 4. One-use authorization uniqueness (exact verbatim comparison).
    let mut seen_auth = BTreeSet::new();
    for c in contributions {
        if !seen_auth.insert(c.auth_ref) {
            return ClaimScopeEvaluation {
                outcome: Outcome::invalid(Reason::DuplicateAuthorization),
                contribution_count: actual_count,
                computed_digest: Some(computed_digest),
            };
        }
    }

    // 5. Declared count and noncryptographic metadata digest consistency.
    if actual_count != expected_count || computed_digest != declared.expected_digest {
        return ClaimScopeEvaluation {
            outcome: Outcome::invalid(Reason::AggregateMismatch),
            contribution_count: actual_count,
            computed_digest: Some(computed_digest),
        };
    }

    // 6. All noncryptographic scope checks passed -> CONTINUE (never VALID).
    ClaimScopeEvaluation {
        outcome: Outcome::new(Status::Continue, None),
        contribution_count: actual_count,
        computed_digest: Some(computed_digest),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contrib<'a>(issuer: &'a str, auth: &'a str, digest: &'a str) -> ClaimScopeContribution<'a> {
        ClaimScopeContribution {
            domain_id: "marketplace.trade",
            policy_id: "policy-r0-v0",
            epoch_id: "epoch-2026-12",
            issuer_id: issuer,
            auth_ref: auth,
            provenance: Provenance::Native,
            contribution_digest: digest,
        }
    }

    #[test]
    fn valid_claim_scope_passes_with_continue_never_valid() {
        let items = [
            contrib("issuer-a", "auth-001", "0123456789abcdef"),
            contrib("issuer-b", "auth-002", "fedcba9876543210"),
        ];
        let digest = compute_mock_set_digest(&items).unwrap_or_default();
        let issuers = ["issuer-a", "issuer-b"];
        let declared = ClaimScopeDeclared {
            domain_id: "marketplace.trade",
            policy_id: "policy-r0-v0",
            epoch_id: "epoch-2026-12",
            accepted_issuers: &issuers,
            expected_count: 2,
            expected_digest: &digest,
        };
        let got = evaluate_claim_scope(&declared, &items);
        assert_eq!(got.outcome, Outcome::new(Status::Continue, None));
        assert_ne!(got.outcome.status, Status::Valid);
        assert_eq!(got.contribution_count, 2);
        assert_eq!(got.computed_digest.as_deref(), Some(digest.as_str()));
    }

    #[test]
    fn rejects_non_native_scope_mismatch_duplicate_auth_and_aggregate_mismatch() {
        let issuers = ["issuer-a"];
        let base_items = [
            contrib("issuer-a", "auth-001", "0123456789abcdef"),
            contrib("issuer-a", "auth-002", "fedcba9876543210"),
        ];
        let base_digest = compute_mock_set_digest(&base_items).unwrap_or_default();
        let declared = ClaimScopeDeclared {
            domain_id: "marketplace.trade",
            policy_id: "policy-r0-v0",
            epoch_id: "epoch-2026-12",
            accepted_issuers: &issuers,
            expected_count: 2,
            expected_digest: &base_digest,
        };

        // Non-native provenance -> INVALID_ELIGIBILITY (precedes policy & duplicate checks).
        let mut imported = base_items;
        imported[1].provenance = Provenance::Imported;
        imported[1].domain_id = "wrong-domain";
        imported[1].auth_ref = "auth-001";
        assert_eq!(
            evaluate_claim_scope(&declared, &imported).outcome,
            Outcome::invalid(Reason::InvalidEligibility)
        );

        // Policy/issuer/epoch/domain mismatch -> POLICY_MISMATCH (precedes duplicate auth).
        let mut bad_issuer = base_items;
        bad_issuer[1].issuer_id = "issuer-untrusted";
        bad_issuer[1].auth_ref = "auth-001";
        assert_eq!(
            evaluate_claim_scope(&declared, &bad_issuer).outcome,
            Outcome::invalid(Reason::PolicyMismatch)
        );

        // Duplicate auth_ref -> DUPLICATE_AUTHORIZATION (precedes count/digest mismatch).
        let mut dup_auth = base_items;
        dup_auth[1].auth_ref = "auth-001";
        let mut wrong_count_decl = declared;
        wrong_count_decl.expected_count = 99;
        assert_eq!(
            evaluate_claim_scope(&wrong_count_decl, &dup_auth).outcome,
            Outcome::invalid(Reason::DuplicateAuthorization)
        );

        // Count mismatch -> AGGREGATE_MISMATCH.
        assert_eq!(
            evaluate_claim_scope(&wrong_count_decl, &base_items).outcome,
            Outcome::invalid(Reason::AggregateMismatch)
        );

        // Digest mismatch -> AGGREGATE_MISMATCH.
        let mut wrong_digest_decl = declared;
        wrong_digest_decl.expected_digest = "0000000000000000";
        assert_eq!(
            evaluate_claim_scope(&wrong_digest_decl, &base_items).outcome,
            Outcome::invalid(Reason::AggregateMismatch)
        );
    }

    #[test]
    fn encoding_errors_precede_all_semantic_checks() {
        let issuers = ["issuer-a"];
        let mut bad = [
            contrib("issuer-a", "auth-001", "0123456789abcdef"),
            contrib("issuer-a", "auth-001", "UPPERCASEHEX1234"),
        ];
        bad[0].provenance = Provenance::Legacy;
        let declared = ClaimScopeDeclared {
            domain_id: "marketplace.trade",
            policy_id: "policy-r0-v0",
            epoch_id: "epoch-2026-12",
            accepted_issuers: &issuers,
            expected_count: 2,
            expected_digest: "0123456789abcdef",
        };
        let got = evaluate_claim_scope(&declared, &bad);
        assert_eq!(got.outcome, Outcome::invalid(Reason::InvalidEncoding));
        assert_eq!(got.computed_digest, None);
    }
}
