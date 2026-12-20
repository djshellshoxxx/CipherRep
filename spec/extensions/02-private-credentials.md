# Private credentials and verification

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 02.1 Selective disclosure and ZK

Class and readiness: deferred (beyond protocol.md §4 profile; proof backend open per protocol.md §7). Readiness: defer.

### Design notes (informative; requirements are PROPOSED until reconciled)

Prove threshold, minimum count, distinct counterparties, longevity and dispute criteria against authenticated policy-defined sets (set completeness is an open decision; see README.md); disclose only consented predicates.

### Workflow

```mermaid
flowchart TD
  N0["Request policy"]
  N1["show disclosure"]
  N2["prove"]
  N3["verify"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Reject omitted ratings, invalid witnesses, replay and changed audience; measure metadata leakage.

PROPOSED measurable form (N not calibrated): 100% of N fixtures with an omitted rating return INCOMPLETE_SNAPSHOT (verifier-outcomes.md); changed audience fails with AUDIENCE_MISMATCH and replay fails with REPLAYED_CHALLENGE (INVALID; verifier-outcomes.md); leakage measurement method TBD.

### Open decisions

- Set completeness is an open decision (protocol.md §12; aggregation-integrity.md). No complete-set claim is made here.
- OWNER DECISION REQUIRED: proof system. No backend selected (protocol.md §7).
- Predicates beyond protocol.md §4 (minimum count, distinct counterparties, longevity, dispute criteria) require distinct policy IDs (protocol.md §4); not yet stated.
- Distinct-counterparty predicate depends on identity continuity (relationship-diversity-confidence.md, open).
- Metadata-leakage measurement method is undefined.
- Schema: ReputationPresentation (protocol.md §5) plus predicate descriptors, not yet defined.


## 02.2 Unlinkable endorsements

Class and readiness: deferred (research; blind issuance is not core). Readiness: defer.

### Design notes (informative; requirements are PROPOSED until reconciled)

Use scoped eligibility credentials and one-use authorization; evaluate blind issuance and unlinkable presentations without bypassing rating completeness. Unlinkable is not anonymous: protocol.md §1 excludes anonymity against global traffic analysis, and deployment metadata can defeat unlinkability (protocol.md §9; workflows.md). Tor or I2P transport does not change this.

### Workflow

```mermaid
flowchart TD
  N0["Authorize endorsement"]
  N1["issue credential"]
  N2["commit"]
  N3["present"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Reject duplicate or unauthorized endorsements; assess issuer-holder correlation.

PROPOSED measurable form (N not calibrated): 100% of duplicate authorizations rejected with DUPLICATE_AUTHORIZATION (error-codes.md); issuer-holder correlation reported as adversary advantage over N trials (N and method TBD).

### Proposed state table (PROPOSAL, not normative)

```mermaid
stateDiagram-v2
  [*] --> Created
  Created --> Issued
  Issued --> Consumed
  Issued --> Expired
  Issued --> Revoked
  Consumed --> [*]
  Expired --> [*]
  Revoked --> [*]
```

### Open decisions

- Unlinkable presentation is not anonymity (see requirements note); deployment metadata can defeat it (protocol.md §9; workflows.md).
- OWNER DECISION REQUIRED: blind-issuance scheme, or defer. No scheme selected.
- Issuer-holder correlation adversary model (undefined).
- The workflow states authorize, issue, commit and present do not match lifecycle-contracts.md Authorization states (Created, issued, consumed, expired, revoked); the commit edge is undefined.
- Must not bypass rating completeness; depends on the 02.1 completeness decision.
- Schema: EligibilityAuthorization (protocol.md §5); one-use per direction per native-issuance-policy.md.


## 02.3 Offline verification

Class and readiness: core-required (semantics already in verifier-outcomes.md; charter S12). Readiness: needs-decision (freshness values).

### Design notes (informative; requirements are PROPOSED until reconciled)

Use pinned trust material, signed snapshots and explicit freshness policy; return stale, indeterminate or unsupported (verifier-outcomes.md status set) when required status is unavailable.

### Workflow

```mermaid
flowchart TD
  N0["Load local trust"]
  N1["validate freshness"]
  N2["verify"]
  N3["return result"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Test expired, revoked, unknown and unsupported credentials; never equate offline with current status.

PROPOSED measurable form (N not calibrated): table of N cases (expired, revoked, unknown, unsupported, stale, missing trust), each mapped to exactly one verifier-outcomes primary status; 0 mapped to VALID.

### Open decisions

- Freshness bound and clock-skew rule (verifier-outcomes.md open; identifiers-and-policy.md D4 and D5): NEEDS-DECISION.
- Case-to-status mapping table (to be written); the return set includes UNSUPPORTED as well as stale and indeterminate.
- Schema: partially ready; maps onto VerificationPolicy and ReputationPresentation (protocol.md §5).


