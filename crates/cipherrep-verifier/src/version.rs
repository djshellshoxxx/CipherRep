//! Version gate (P06). Provisional rules from spec/versioning-and-compatibility.md.

use crate::ident::Identifier;
use cipherrep_types::{Outcome, Reason, Status};

/// Verifier-side version configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalVersion<'a> {
    major: u64,
    known_critical: &'a [Identifier<'a>],
}

impl<'a> LocalVersion<'a> {
    /// Build a verifier configuration.
    #[must_use]
    pub fn new(major: u64, known_critical: &'a [Identifier<'a>]) -> Self {
        Self {
            major,
            known_critical,
        }
    }
}

/// Version header of an incoming message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageVersion<'a> {
    major: u64,
    minor: u64,
    critical: &'a [Identifier<'a>],
}

impl<'a> MessageVersion<'a> {
    /// Build a message version header.
    #[must_use]
    pub fn new(major: u64, minor: u64, critical: &'a [Identifier<'a>]) -> Self {
        Self {
            major,
            minor,
            critical,
        }
    }

    /// Minor version carried by the message.
    #[must_use]
    pub fn minor(&self) -> u64 {
        self.minor
    }
}

/// Gate check. Returns `CONTINUE` when the gate does not reject (never an authorization).
#[must_use]
pub fn check_version_gate(local: &LocalVersion<'_>, message: &MessageVersion<'_>) -> Outcome {
    if message.major != local.major {
        return Outcome::new(Status::Unsupported, Some(Reason::UnsupportedVersion));
    }
    // Critical fields are checked at every minor: a higher minor is compatible only
    // if all of its critical fields are known.
    let all_known = message
        .critical
        .iter()
        .all(|c| local.known_critical.iter().any(|k| k == c));
    if !all_known {
        return Outcome::new(Status::Unsupported, Some(Reason::UnsupportedCriticalField));
    }
    Outcome::new(Status::Continue, None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use cipherrep_types::{Reason, Status};

    fn ids<'a>(xs: &[&'a str]) -> Vec<Identifier<'a>> {
        xs.iter().filter_map(|s| Identifier::new(s)).collect()
    }

    #[test]
    fn exact_major_no_critical_continues() {
        let known = ids(&["policy-id", "audience"]);
        let local = LocalVersion::new(1, &known);
        let msg = MessageVersion::new(1, 0, &[]);
        let o = check_version_gate(&local, &msg);
        assert_eq!(o.status, Status::Continue);
        assert_eq!(o.reason, None);
    }

    #[test]
    fn higher_major_is_unsupported_version() {
        let known = ids(&["policy-id"]);
        let local = LocalVersion::new(1, &known);
        let msg = MessageVersion::new(2, 0, &[]);
        let o = check_version_gate(&local, &msg);
        assert_eq!(o.status, Status::Unsupported);
        assert_eq!(o.reason, Some(Reason::UnsupportedVersion));
    }

    #[test]
    fn lower_major_is_not_downgraded() {
        let known = ids(&["policy-id"]);
        let local = LocalVersion::new(1, &known);
        let msg = MessageVersion::new(0, 9, &[]);
        let o = check_version_gate(&local, &msg);
        assert_eq!(o.status, Status::Unsupported);
        assert_eq!(o.reason, Some(Reason::UnsupportedVersion));
    }

    #[test]
    fn version_checked_before_critical() {
        let known = ids(&["policy-id"]);
        let local = LocalVersion::new(1, &known);
        let crit = ids(&["future-ext"]);
        let msg = MessageVersion::new(3, 0, &crit);
        assert_eq!(
            check_version_gate(&local, &msg).reason,
            Some(Reason::UnsupportedVersion)
        );
    }

    #[test]
    fn unknown_critical_rejected_at_minor_zero() {
        let known = ids(&["policy-id"]);
        let local = LocalVersion::new(1, &known);
        let crit = ids(&["policy-id", "future-ext"]);
        let msg = MessageVersion::new(1, 0, &crit);
        let o = check_version_gate(&local, &msg);
        assert_eq!(o.status, Status::Unsupported);
        assert_eq!(o.reason, Some(Reason::UnsupportedCriticalField));
    }

    #[test]
    fn unknown_critical_rejected_at_higher_minor() {
        // Mutation target: a higher minor must not skip the critical-field check.
        let known = ids(&["policy-id"]);
        let local = LocalVersion::new(1, &known);
        let crit = ids(&["future-ext"]);
        for minor in [1_u64, 7, u64::MAX] {
            let msg = MessageVersion::new(1, minor, &crit);
            assert_eq!(
                check_version_gate(&local, &msg).reason,
                Some(Reason::UnsupportedCriticalField),
                "minor {minor}"
            );
        }
    }

    #[test]
    fn known_critical_at_higher_minor_continues() {
        let known = ids(&["policy-id", "audience"]);
        let local = LocalVersion::new(1, &known);
        let crit = ids(&["policy-id"]);
        let msg = MessageVersion::new(1, 7, &crit);
        assert_eq!(check_version_gate(&local, &msg).status, Status::Continue);
    }
}
