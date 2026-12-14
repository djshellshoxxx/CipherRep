# Infrastructure and interoperability

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 05.1 Transport independence

### Requirements and design notes

Define canonical messages independent of local storage, direct P2P, federation, Tor, I2P and optional blockchain adapters; no mandatory token or service.

### Workflow

```mermaid
flowchart TD
  N0["Choose adapter"]
  N1["transfer canonical envelope"]
  N2["validate locally"]
  N0 --> N1
  N1 --> N2
```

### Acceptance criteria

Cross-adapter byte equivalence; assess metadata, availability and censorship limitations.

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

## 05.2 Synchronization

### Requirements and design notes

Authenticate snapshots and updates, detect rollback and conflicts; never silently choose a conflicting history.

### Workflow

```mermaid
flowchart TD
  N0["Receive update"]
  N1["verify ancestry"]
  N2["accept or flag conflict"]
  N0 --> N1
  N1 --> N2
```

### Acceptance criteria

Test partition, replay, stale state, malicious peer and recovery.

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

## 05.3 Optional blockchain

### Requirements and design notes

Evaluate commitments or verification only; no personal data or stable identifiers on public chains by default; disclose permanence, cost and correlation.

### Workflow

```mermaid
flowchart TD
  N0["Choose optional chain profile"]
  N1["review leakage"]
  N2["anchor commitment"]
  N3["verify"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Test reorg, unavailable chain and adapter isolation; no mandatory chain dependency.

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

