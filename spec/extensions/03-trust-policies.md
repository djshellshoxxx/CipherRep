# Reputation and abuse resistance

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 03.1 Multidimensional reputation

### Requirements and design notes

Separate commercial, payment, participation, dispute, diversity, technical contribution and consistency dimensions; no universal score or political scoring.

### Workflow

```mermaid
flowchart TD
  N0["Select domain"]
  N1["select policy"]
  N2["evaluate eligible evidence"]
  N3["disclose predicate"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Test domain isolation and missing evidence; no implicit zero or global ranking.

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

## 03.2 Configurable trust policies

### Requirements and design notes

Version and hash policies; deterministic bounded integer arithmetic; explicit weights, decay, minimum sample and selection rules. Keep native CipherRep ratings only unless separately approved.

### Workflow

```mermaid
flowchart TD
  N0["Choose policy"]
  N1["validate bounds"]
  N2["evaluate"]
  N3["bind proof to policy"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Golden vectors for rounding, overflow, zero count, expiry and policy mismatch.

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

## 03.3 Sybil, collusion and diversity

### Requirements and design notes

Evaluate unique counterparty and event evidence, diminishing returns, web-of-trust and issuer eligibility; no claim of unique humans without assumptions.

### Workflow

```mermaid
flowchart TD
  N0["Validate eligibility"]
  N1["deduplicate"]
  N2["apply diversity policy"]
  N3["evaluate"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Simulate wash trading, collusion, sparse networks and false positives; publish trade-offs.

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

## 03.4 Expiring reputation and anti-coercion

### Requirements and design notes

Define time windows and decay without permitting selective omission; coarse claim tiers and consent to limit probing; no reputation purchasing.

### Workflow

```mermaid
flowchart TD
  N0["Select epoch"]
  N1["verify complete set"]
  N2["apply decay"]
  N3["present"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Test stale claims, repeated threshold requests and negative-rating omission.

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

