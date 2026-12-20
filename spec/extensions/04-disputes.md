# Voluntary dispute resolution

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 04.1 Private arbitration and appeals

### Requirements and design notes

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

## 04.2 Reviewer reputation

### Requirements and design notes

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

