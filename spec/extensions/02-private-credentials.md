# Private credentials and verification

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 02.1 Selective disclosure and ZK

### Requirements and design notes

Prove threshold, minimum count, distinct counterparties, longevity and dispute criteria against authenticated complete policy-defined sets; disclose only consented predicates.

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

## 02.2 Anonymous endorsements

### Requirements and design notes

Use scoped eligibility credentials and one-use authorization; evaluate blind issuance and unlinkable presentations without bypassing rating completeness.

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

## 02.3 Offline verification

### Requirements and design notes

Use pinned trust material, signed snapshots and explicit freshness policy; return stale or indeterminate when required status is unavailable.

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

