# Specification readiness matrix

| Area | Can specify now? | Current artifact | Remaining dependency |
|---|---|---|---|
| Roles and glossary | Yes | spec/terminology.md | Review terminology |
| Arithmetic R0 | Yes | spec/reputation-arithmetic-v0.md | Suite bounds for v1 |
| Domain and policy semantics | Yes | spec/identifiers-and-policy.md | Byte representation |
| Logical message contracts | Yes | spec/message-contracts.md | Canonical encoding |
| Verifier result taxonomy | Yes | spec/verifier-outcomes.md | Privacy-safe error details |
| Lifecycle rules | Partial | spec/lifecycle-contracts.md | Snapshot and presentation machines have no fixtures; snapshot governance (D1) |
| Conformance fixture format | Yes | spec/conformance-fixtures.md | Crypto vectors after suite selection |
| Complete eligible set | No | spec/aggregation-integrity.md | D1 |
| Encryption and ZK construction | No | spec/cryptographic-design.md | D2/D3 |
| Canonical wire bytes | No | spec/wire-format.md | D4 |
| Linkability and revocation policy | Partially | security/privacy-leakage-matrix.md | D5 |

A draft is not automatically normative. Promote individual sections after review and publish versioned fixtures.
