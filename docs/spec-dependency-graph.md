# Specification dependency graph

> **Status:** Informative. Edges were derived by a documentation reconciliation audit (R1, cipherrep @ 96145ed) and are **ASSESSED (unapproved)**. They describe reading and citation dependencies, not normative precedence.

Hub: `spec/protocol.md`. Sinks: decision gates D1 to D5 in [decision-register.md](decision-register.md).

```mermaid
flowchart TD
  T[terminology] --> P[protocol.md]
  ID[identifiers-and-policy] --> P
  ID --> VO[verifier-outcomes]
  AR[reputation-arithmetic-v0] --> P
  AR --> RD[relationship-diversity-confidence]
  LC[lifecycle-contracts] --> SM[protocol-state-machines]
  LC --> VO
  MC[message-contracts] --> WF[wire-format]
  P --> MC
  VO --> EC[error-codes]
  VO --> VER[versioning-and-compatibility]
  VER --> CS[cryptographic-suites]
  CS --> CD[cryptographic-design]
  CD --> AI[aggregation-integrity]
  AI --> D1{{D1 completeness}}
  NI[native-issuance-policy] --> MC
  NI --> ID2[identity-and-sybil-resistance]
  ID2 --> D2{{D2 trust}}
  RD --> ID2
  RD --> AI
  TM[threat-model] --> TR[trust-model]
  TR --> AI
  TR --> CD
  CF[conformance] --> CFX[conformance-fixtures]
  CFX --> AR
  CFX --> WF
  WF --> D4{{D4 wire}}
  CD --> D3{{D3 crypto}}
  LC --> D1
  ID --> D5{{D5 privacy}}
```

## Edge list

Each edge is `from -> to`, with the audit basis in parentheses.

1. terminology -> protocol.md (glossary; protocol.md roles)
2. identifiers-and-policy -> protocol.md §8 (policy and audience checks)
3. identifiers-and-policy -> verifier-outcomes (precedence list in verifier-outcomes.md)
4. reputation-arithmetic-v0 -> protocol.md §4 (protocol.md:39)
5. reputation-arithmetic-v0 -> relationship-diversity-confidence (threshold T)
6. lifecycle-contracts -> protocol-state-machines (states; authoritative-edges claim, C-6)
7. lifecycle-contracts -> verifier-outcomes (STALE and REVOKED)
8. message-contracts -> wire-format (encoding deferred)
9. protocol.md §5 -> message-contracts (duplicate field registry, C-1)
10. verifier-outcomes -> error-codes (duplicate reason-code taxonomy, C-2)
11. verifier-outcomes -> versioning-and-compatibility (UNSUPPORTED_VERSION)
12. versioning-and-compatibility -> cryptographic-suites (suite allow-list)
13. cryptographic-suites -> cryptographic-design (suite pins parameters)
14. cryptographic-design -> aggregation-integrity (complete-set proof)
15. aggregation-integrity -> D1 (decision-register.md)
16. native-issuance-policy -> message-contracts (authorization objects)
17. native-issuance-policy -> identity-and-sybil-resistance (issuer admission)
18. identity-and-sybil-resistance -> ADR-0005 -> D2 (ADR-0005 pending)
19. relationship-diversity-confidence -> ADR-0009 (accepted) -> identity (ADR-0009 requires ADR-0005, C-8)
20. relationship-diversity-confidence -> aggregation-integrity (complete set)
21. trust-model -> aggregation-integrity and cryptographic-design
22. threat-model -> trust-model
23. conformance -> conformance-fixtures (canonical-bytes member, C-12)
24. conformance-fixtures -> reputation-arithmetic-v0 (arithmetic fixtures)
25. workflows -> protocol.md (descriptive only)
26. cryptographic-design and cryptographic-suites -> D3; wire-format -> D4; lifecycle-contracts and trust-model -> D5

Cycle check (audit): no cycles in spec-level normative edges.

## Related

- [Specification status matrix](spec-status-matrix.md)
- [Owner decision register](owner-decisions.md)
- [Decision register](decision-register.md)
