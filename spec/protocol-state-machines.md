# Protocol state machines

> **Status:** Planning draft; not a finalized normative specification or implemented feature.

## Purpose

Define credential, contribution, snapshot and presentation states and transitions.

## Proposed design

Distinguish revoked, expired, superseded, rejected and disputed; transitions must be auditable and monotonic where applicable.

## Conceptual diagram

[Lifecycle contracts](lifecycle-contracts.md) is the authoritative edge list; the diagrams below mirror it and the P05 conformance fixtures in `tests/fixtures/lifecycle/`. Edges are provisional until reviewed. Terminal states have no outgoing edge, and a repeated state is not an edge (idempotency policy undecided). The snapshot and presentation machines are specified in prose only and have no fixtures yet.

Authorization:

```mermaid
stateDiagram-v2
  [*] --> Created
  Created --> Issued
  Issued --> Consumed
  Issued --> Expired
  Issued --> Revoked
```

Contribution:

```mermaid
stateDiagram-v2
  [*] --> Submitted
  Submitted --> Validated
  Validated --> Included
  Validated --> Rejected
  Included --> Superseded
  Included --> Revoked
```

An earlier draft diagram combined these machines (`Authorized -> Issued`, `Issued -> Rejected`, `Authorized -> Expired`). Those edges are withdrawn: rejection applies to contributions after validation, and expiry applies to issued authorizations. Raise a decision if a pre-validation rejection edge is wanted.

## Decisions required

- Define the exact trust assumptions and verifier-visible inputs.
- Select canonical serialization, algorithms and parameters where applicable.
- Define failure cases, privacy leakage, and independent test vectors.
- Record the accepted design in an ADR before treating this as normative.

## Acceptance criteria

- Reviewable specification with explicit MUST/SHOULD requirements once finalized.
- Positive and negative cross-language conformance fixtures.
- Documented threat-model implications and versioning.

See [protocol draft](../spec/protocol.md) and [threat model](../spec/threat-model.md) where applicable.
