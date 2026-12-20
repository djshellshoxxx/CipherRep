# Cryptographic research and suite governance

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 06.1 Suite evaluation

Class and readiness: deferred (research). Readiness: defer.

### Design notes (informative; requirements are PROPOSED until reconciled)

Compare ZK, blind signatures, BBS-style credentials, Pedersen commitments, Merkle trees, accumulators, threshold signatures, unlinkable-presentation credentials (not anonymity), MPC, additive HE, experimental FHE and post-quantum primitives. No suite selected.

### Workflow

```mermaid
flowchart TD
  N0["Define proof statement"]
  N1["compare assumptions"]
  N2["prototype"]
  N3["audit"]
  N4["approve suite"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
  N3 --> N4
```

### Acceptance criteria

Require authenticated set completeness, bounds, revocation, leakage analysis, independent vectors and audit.

PROPOSED measurable form (N not calibrated): suite selection gate: independent vectors and audit complete before any suite name appears in a normative profile; the commitment profile is not labelled homomorphic (protocol.md §7).

### Open decisions

- OWNER DECISION REQUIRED: no suite is selected. Any selection needs independent review and audit.
- Set completeness is an open decision (protocol.md §12; aggregation-integrity.md). The authenticated-set requirement above is not satisfiable until it is decided; no complete-set claim is made here.
- Homomorphic aggregation does not prove correctness (protocol.md §7); the commitment profile must not be labelled homomorphic.
- Experimental FHE and post-quantum candidates: research only.
- No custom cryptography; candidate list is not a recommendation.


## 06.2 Cryptographic agility

Class and readiness: core-required (suite pinning, protocol.md §5 and §11); migration detail optional. Readiness: needs-decision (suite-status state machine absent).

### Design notes (informative; requirements are PROPOSED until reconciled)

Pin versioned suites and parameters; authenticated migration, explicit downgrade rejection and compromise recovery.

### Workflow

```mermaid
flowchart TD
  N0["Detect suite retirement"]
  N1["verify migration"]
  N2["rotate"]
  N3["reject obsolete suite under policy"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Test downgrade, unsupported suite, key compromise and cross-version confusion.

PROPOSED measurable form (N not calibrated): 100% of downgrade attempts (suite_id lower than pinned) return UNSUPPORTED_SUITE (verifier-outcomes.md); 0 implicit fallbacks across N=10 negotiation tests.

### Proposed state table (PROPOSAL, not normative)

```mermaid
stateDiagram-v2
  [*] --> Active
  Active --> Deprecated
  Deprecated --> Rejected
  Rejected --> [*]
```

### Open decisions

- SuiteStatus source: where retirement data comes from (pinned local configuration, protocol.md; or a signed registry). OWNER DECISION REQUIRED.
- Authenticated migration mechanism: undefined.
- Compromise-recovery procedure: undefined.
- No implicit negotiation or downgrade (cryptographic-suites.md).
- Overlaps cryptographic-suites.md; choose one owner for suite-status rules.


