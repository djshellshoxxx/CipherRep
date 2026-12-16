# Voluntary dispute resolution

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 04.1 Private arbitration and appeals

Class and readiness: CONFLICT: optional (README.md dispute providers) vs core-required (charter S07). Readiness: needs-decision.

### Design notes (informative; requirements are PROPOSED until reconciled)

Support bilateral settlement, mutually selected arbitrators, independent panels and competing providers; encrypted evidence with explicit access, signed decisions and appeal status.

### Workflow

```mermaid
flowchart TD
  N0["Open dispute"]
  N1["consent to reviewer"]
  N2["review evidence"]
  N3["sign outcome"]
  N4["appeal or finalize"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
  N3 --> N4
```

### Acceptance criteria

Test unauthorized evidence access, reviewer conflicts, conflicting outcomes and snapshot updates.

PROPOSED measurable form (N not calibrated): 100% of unauthorized evidence reads rejected; 100% of conflicting signed outcomes for one dispute rejected with AGGREGATE_MISMATCH (verifier-outcomes.md).

### Proposed state table (PROPOSAL, not normative)

```mermaid
stateDiagram-v2
  [*] --> Opened
  Opened --> ConsentedReviewer
  ConsentedReviewer --> Reviewed
  Reviewed --> Signed
  Signed --> Appealed
  Signed --> Final
  Appealed --> Signed
  Final --> [*]
```

### Open decisions

- OWNER DECISION REQUIRED: class of dispute states. Options: (A) core-required signed dispute states, with dispute providers optional; (B) fully optional, and charter S07 is amended; (C) defer. Recommendation (PROPOSED): A.
- Disputed state is absent from protocol-state-machines.md; the Dispute state table above is PROPOSAL only.
- lifecycle-contracts.md: dispute policy undecided; disputed or corrected snapshots need a new snapshot.
- protocol.md §12: how negative ratings, disputes and revocations appear in snapshots (open).
- Evidence key management: undefined.
- Schema: DisputeRecord is a new object, not defined.


## 04.2 Reviewer reputation

Class and readiness: deferred. Readiness: defer.

### Design notes (informative; requirements are PROPOSED until reconciled)

Use scoped reviewer credentials and transparent selection policy; do not make CipherRep itself an arbitrator.

### Workflow

```mermaid
flowchart TD
  N0["Select reviewer policy"]
  N1["verify qualification"]
  N2["authorize review"]
  N0 --> N1
  N1 --> N2
```

### Acceptance criteria

Test independence assumptions and reviewer credential revocation.

PROPOSED measurable form (N not calibrated): 100% of revoked reviewer credentials rejected with REVOKED_CREDENTIAL (verifier-outcomes.md); N simulated panels exclude reviewers that share a counterparty.

### Open decisions

- OWNER DECISION REQUIRED: reviewer selection policy.
- Circularity: reviewer quality is reputation; needs the 03 policy and a complete reviewer set (completeness undecided).
- Independence criterion: undefined.
- Schema: ReviewerCredential is a new object, not defined.
- CipherRep is not an arbitrator (this section and charter Limits).


