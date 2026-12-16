//! Policy binding (P02). Provisional check order: suite, domain, policy, audience.

use crate::ident::Identifier;
use cipherrep_types::{Outcome, Reason, Status};

/// Verifier-selected policy. Authoritative; presentation values must match it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifierPolicy<'a> {
    policy_id: Identifier<'a>,
    domain_id: Identifier<'a>,
    audience_id: Identifier<'a>,
    allowed_suites: &'a [Identifier<'a>],
}

impl<'a> VerifierPolicy<'a> {
    /// Build the verifier-side binding.
    #[must_use]
    pub fn new(
        policy_id: Identifier<'a>,
        domain_id: Identifier<'a>,
        audience_id: Identifier<'a>,
        allowed_suites: &'a [Identifier<'a>],
    ) -> Self {
        Self {
            policy_id,
            domain_id,
            audience_id,
            allowed_suites,
        }
    }
}

/// Binding fields carried by a presentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentedBinding<'a> {
    policy_id: Identifier<'a>,
    domain_id: Identifier<'a>,
    suite_id: Identifier<'a>,
    audience_id: Identifier<'a>,
}

impl<'a> PresentedBinding<'a> {
    /// Build the presentation-side binding.
    #[must_use]
    pub fn new(
        policy_id: Identifier<'a>,
        domain_id: Identifier<'a>,
        suite_id: Identifier<'a>,
        audience_id: Identifier<'a>,
    ) -> Self {
        Self {
            policy_id,
            domain_id,
            suite_id,
            audience_id,
        }
    }
}

/// Check a presentation's binding against the verifier-selected policy.
#[must_use]
pub fn check_policy_binding(
    verifier: &VerifierPolicy<'_>,
    presented: &PresentedBinding<'_>,
) -> Outcome {
    if !verifier.allowed_suites.contains(&presented.suite_id) {
        return Outcome::new(Status::Unsupported, Some(Reason::UnsupportedSuite));
    }
    if presented.domain_id != verifier.domain_id || presented.policy_id != verifier.policy_id {
        return Outcome::invalid(Reason::PolicyMismatch);
    }
    if presented.audience_id != verifier.audience_id {
        return Outcome::invalid(Reason::AudienceMismatch);
    }
    Outcome::new(Status::Continue, None)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use cipherrep_types::{Reason, Status};

    fn id(s: &str) -> Identifier<'_> {
        Identifier::new(s).unwrap()
    }

    fn check(suites: &[Identifier<'_>], pol: &str, dom: &str, suite: &str, aud: &str) -> Outcome {
        let v = VerifierPolicy::new(
            id("market-trade-v1"),
            id("marketplace.trade"),
            id("verifier-1"),
            suites,
        );
        let p = PresentedBinding::new(id(pol), id(dom), id(suite), id(aud));
        check_policy_binding(&v, &p)
    }

    #[test]
    fn exact_match_continues() {
        let suites = [id("suite-a")];
        let o = check(
            &suites,
            "market-trade-v1",
            "marketplace.trade",
            "suite-a",
            "verifier-1",
        );
        assert_eq!(o.status, Status::Continue);
        assert_eq!(o.reason, None);
    }

    #[test]
    fn suite_not_allowed_is_unsupported_suite() {
        let suites = [id("suite-a")];
        let o = check(
            &suites,
            "market-trade-v1",
            "marketplace.trade",
            "suite-b",
            "verifier-1",
        );
        assert_eq!(o.status, Status::Unsupported);
        assert_eq!(o.reason, Some(Reason::UnsupportedSuite));
    }

    #[test]
    fn empty_allowlist_is_unsupported_suite() {
        let o = check(
            &[],
            "market-trade-v1",
            "marketplace.trade",
            "suite-a",
            "verifier-1",
        );
        assert_eq!(o.reason, Some(Reason::UnsupportedSuite));
    }

    #[test]
    fn suite_checked_before_domain() {
        let suites = [id("suite-a")];
        let o = check(
            &suites,
            "market-trade-v1",
            "lending.loan",
            "suite-b",
            "verifier-1",
        );
        assert_eq!(o.reason, Some(Reason::UnsupportedSuite));
    }

    #[test]
    fn domain_checked_before_audience() {
        let suites = [id("suite-a")];
        let o = check(
            &suites,
            "market-trade-v1",
            "lending.loan",
            "suite-a",
            "verifier-2",
        );
        assert_eq!(o.status, Status::Invalid);
        assert_eq!(o.reason, Some(Reason::PolicyMismatch));
    }

    #[test]
    fn policy_checked_before_audience() {
        let suites = [id("suite-a")];
        let o = check(
            &suites,
            "market-trade-v2",
            "marketplace.trade",
            "suite-a",
            "verifier-2",
        );
        assert_eq!(o.reason, Some(Reason::PolicyMismatch));
    }

    #[test]
    fn audience_mismatch_alone() {
        let suites = [id("suite-a")];
        let o = check(
            &suites,
            "market-trade-v1",
            "marketplace.trade",
            "suite-a",
            "verifier-2",
        );
        assert_eq!(o.status, Status::Invalid);
        assert_eq!(o.reason, Some(Reason::AudienceMismatch));
    }

    #[test]
    fn ids_compare_exactly() {
        let suites = [id("suite-a")];
        for pol in ["Market-Trade-V1", "market-trade-v1 ", "cafe\u{301}"] {
            let o = check(&suites, pol, "marketplace.trade", "suite-a", "verifier-1");
            assert_eq!(o.reason, Some(Reason::PolicyMismatch), "{pol:?}");
        }
    }
}
