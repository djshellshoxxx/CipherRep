# Normative terminology and roles — draft

This document fixes language-independent concepts, not cryptographic choices.

- **Eligible event:** a completed event satisfying an issuer's published authorization policy.
- **Authorization:** an issuer assertion that exactly one rating opportunity exists for an eligible event and domain.
- **Rating:** bounded integer contribution in [0,100].
- **Credential:** authenticated statement binding a rating commitment to authorization and policy.
- **Contribution:** encrypted rating, commitment and eligibility evidence submitted for inclusion.
- **Canonical eligible set:** the complete, policy-defined set of valid contributions for a domain and snapshot epoch. The mechanism enforcing completeness remains undecided.
- **Snapshot:** authenticated commitment to a canonical eligible set, its epoch and policy.
- **Aggregate:** sum and count over the canonical eligible set, with verifiable binding to the snapshot.
- **Holder:** party seeking to prove a reputation claim.
- **Rater:** party producing an authorized rating.
- **Issuer:** party attesting event eligibility and/or credential authenticity.
- **Verifier:** party validating a presentation under its independently selected trust policy.
- **Presentation:** audience-bound proof and authenticated public inputs asserting a reputation predicate.
- **Suite:** pinned algorithms, parameters, encodings and verification semantics.
- **Policy:** versioned constraints on issuer trust, domain, threshold, count, snapshot freshness and revocation.

**Note on "policy" vs "trust-policy" (PROPOSED, not normative):** the **Policy** entry above is the protocol term for versioned constraints. CR-ENG-001 §3 uses **trust-policy** for the deterministic multidimensional scoring module. A crate named `cipherrep-policy` would collide with the protocol term. Naming is an OWNER DECISION REQUIRED; see [ADR-0010](../docs/adr/0010-rust-workspace-crate-layout.md) Decision 2. Until decided, use "policy" for the protocol term and "trust-policy" only when quoting CR-ENG-001.

The terms MUST NOT be conflated: encryption is not authenticity; a proof of a threshold is not a proof of completeness; pseudonymity is not Sybil resistance.
