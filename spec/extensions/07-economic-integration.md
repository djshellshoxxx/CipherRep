# Voluntary economic integration

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 07.1 Economic use cases

Class and readiness: optional. Readiness: defer.

### Design notes (informative; requirements are PROPOSED until reconciled)

Optional adapters for mutual credit, escrow, lending, guarantees, trade, cooperatives, freelancing, community currencies and donations. Reputation is not a transferable asset; decisions remain with relying parties.

### Workflow

```mermaid
flowchart TD
  N0["Request minimal qualification"]
  N1["verify"]
  N2["apply local policy"]
  N3["record consent"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Test refusal, unavailable proof, adverse decisions and separation from financial authorization.

PROPOSED measurable form (N not calibrated): 0 cross-domain reuse of an economic-domain credential in a non-economic verifier across N=20 cases; 100% of adverse decisions carry a reason code (verifier-outcomes.md).

### Open decisions

- Per-adapter DomainPolicy: new object, not defined (identifiers-and-policy.md domain separation).
- Adverse-decision reason codes: map to verifier-outcomes.md.
- Refusal and unavailable-proof behavior: undefined.


## 07.2 Project interoperability

Class and readiness: optional. Readiness: needs-decision (approval clause conflict).

### Design notes (informative; requirements are PROPOSED until reconciled)

Circula, ProofOfTrade, P2P-Offramp, GhostPay, QuietVote, GhostEnvelope and GhosTip remain independent. PROPOSAL-CONFLICTING, NOT NORMATIVE: the earlier draft clause "without approval" conflicts with native-issuance-policy.md:13, which bars external ratings from CipherRep aggregates and defines no approval path. Adapters must not import external ratings as native credentials; see the owner decision below.

### Workflow

```mermaid
flowchart TD
  N0["Receive external evidence"]
  N1["validate adapter"]
  N2["authorize native event if eligible"]
  N3["issue credential"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Test adapter failure, evidence replay and no mandatory cross-project dependency.

PROPOSED measurable form (N not calibrated): 100% of the N=10 external-evidence classes listed in native-issuance-policy.md rejected from aggregates; static manifest check shows 0 mandatory cross-project dependencies.

### Proposed state table (PROPOSAL, not normative)

```mermaid
stateDiagram-v2
  [*] --> Received
  Received --> Validated
  Validated --> Authorized
  Authorized --> Issued
  Received --> Rejected
  Validated --> Rejected
  Issued --> [*]
  Rejected --> [*]
```

### Open decisions

- OWNER DECISION REQUIRED: approval clause. native-issuance-policy.md:13 forbids counting external ratings toward aggregates and defines no approval path. Options: (A) remove the approval path; (B) add an approval path via a native-issuance-policy change. Recommendation (PROPOSED): A.
- OWNER DECISION REQUIRED: publication of sibling project names in this public spec file.
- Schema: EvidenceAdapterEnvelope is a new object, not defined; the Validated state must not be skipped (state table above is PROPOSAL).


