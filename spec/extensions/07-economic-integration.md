# Voluntary economic integration

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 07.1 Economic use cases

### Requirements and design notes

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

## 07.2 Project interoperability

### Requirements and design notes

Circula, ProofOfTrade, P2P-Offramp, GhostPay, QuietVote, GhostEnvelope and GhosTip remain independent; adapters must not import external ratings as native credentials without approval.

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

