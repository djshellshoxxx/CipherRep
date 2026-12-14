# Cryptographic research and suite governance

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 06.1 Suite evaluation

### Requirements and design notes

Compare ZK, blind signatures, BBS-style credentials, Pedersen commitments, Merkle trees, accumulators, threshold signatures, anonymous credentials, MPC, additive HE, experimental FHE and post-quantum primitives. No suite selected.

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

## 06.2 Cryptographic agility

### Requirements and design notes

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

