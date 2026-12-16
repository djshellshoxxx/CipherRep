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

## Extension classes and readiness

Reconciled against protocol.md, README release gates and the charter (PROPOSED classification; not normative). Class: core-required (principle already demanded by a core spec or the charter), optional, or deferred. Readiness: schema-ready, needs-decision, defer. No extension is schema-ready in full. OWNER DECISION REQUIRED items are listed in each extension's Open decisions.

PROPOSED: optional extensions MUST NOT be required for basic interoperability. The interoperability core is protocol.md §10. Rows marked CONFLICT or OWNER DECISION REQUIRED are not settled by this table.

| Extension | Class | Readiness | Blocking decisions |
| --- | --- | --- | --- |
| 01.1 Self-sovereign identity | core-required (principle); pairwise domains optional | needs-decision | key-ownership proof suite; domain and leakage model |
| 01.2 Portability and exit | core-required | needs-decision | canonical encoding; ExportManifest; integrity and encryption choice |
| 01.3 Recovery | core-required (encrypted backup); threshold optional | needs-decision | OWNER: threshold in scope; rollback detection |
| 01.4 Charter summary | core-required | needs-decision | single authoritative charter copy |
| 02.1 Selective disclosure | deferred | defer | set completeness; proof system; predicate policy IDs |
| 02.2 Unlinkable endorsements | deferred | defer | blind-issuance scheme; correlation model; completeness |
| 02.3 Offline verification | core-required | needs-decision | freshness bound and clock skew; case-to-status mapping |
| 03.1 Multidimensional reputation | optional | needs-decision | evidence schemas; domain registry; diversity owner |
| 03.2 Trust policies | core-required | needs-decision | rounding rule; bounds; distinct policy IDs |
| 03.3 Sybil and diversity | optional | defer | identity continuity; diversity formula |
| 03.4 Expiring reputation | core-required (expiry); decay and tiers optional | needs-decision | set completeness; epoch encoding; probe bound |
| 04.1 Arbitration and appeals | CONFLICT: optional (README) vs core-required (charter S07) | needs-decision | OWNER: dispute class; Disputed state; snapshot correction |
| 04.2 Reviewer reputation | deferred | defer | reviewer selection policy; independence; circularity |
| 05.1 Transport independence | core-required (principle); adapters optional | needs-decision | canonical encoding |
| 05.2 Synchronization | core-required | needs-decision | set completeness; sync protocol; rollback reference |
| 05.3 Optional blockchain | optional | defer | commitment-only scope; reorg policy |
| 06.1 Suite evaluation | deferred | defer | set completeness; no suite selected; audit gate |
| 06.2 Cryptographic agility | core-required (pinning); migration optional | needs-decision | SuiteStatus source; migration authentication |
| 07.1 Economic use cases | optional | defer | DomainPolicy; adverse reason codes |
| 07.2 Project interoperability | optional | needs-decision | OWNER: approval clause vs native-issuance-policy.md:13; project names |
| 08.1 Specification and governance | core-required (governance gate) | needs-decision | OWNER: licence; CRPS and CRIP definitions |
| 08.2 SDKs and tools | optional | defer | SDK scope; conformance per SDK |
| 08.3 Roadmap and gates | process and documentation only | n/a | OWNER: sequence vs README release gates |
