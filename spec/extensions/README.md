# Sovereign reputation expansion

Owner-approved feature scope, 2026-12-14. All designs are initial drafts; approval of scope is not approval of a cryptographic suite or release.

- [01-sovereignty](01-sovereignty.md)
- [02-private-credentials](02-private-credentials.md)
- [03-trust-policies](03-trust-policies.md)
- [04-disputes](04-disputes.md)
- [05-infrastructure](05-infrastructure.md)
- [06-cryptography](06-cryptography.md)
- [07-economic-integration](07-economic-integration.md)
- [08-developer-ecosystem](08-developer-ecosystem.md)

## Architecture

```mermaid
flowchart TD
  A[Independent applications] --> B[Consent and local trust policies]
  B --> C[CipherRep credential and proof interfaces]
  C --> D[Authenticated rating sets]
  C --> E[Versioned cryptographic suites]
  D --> F[Replaceable storage and transport]
  E --> G[Independent verifier]
  H[Optional dispute providers] --> D
```

## Release gates

Reconcile extensions with protocol.md, threat-model.md, conformance.md and workflows.md before normative adoption. Resolve completeness, issuer trust, revocation, privacy leakage, key lifecycle and canonical encoding first. Publish independent vectors and audit results. License remains undecided. FHE research applies only to CipherRep, not GhostPay. No implementation or qualification is claimed.
