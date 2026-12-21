# Implementation roadmap

> **Status:** Planning draft. The [SDK inventory](../sdk/README.md) records the current noncryptographic implementation.

## Purpose

Define milestones, dependencies, acceptance criteria and release gates.

## Proposed design

Phase 0 architecture decisions; Phase 1 normative format and suites; Phase 2 reference Rust verifier; Phase 3 proving and aggregation; Phase 4 WASM/TS; Phase 5 independent conformance; Phase 6 external audit.

The Rust reference facade, native SDK bindings and Reference Studio exercise v0 mock behavior. The [Rust-backed WASM binding](../sdk/contracts/targets/wasm-typescript.md) runs the reference facade in the browser. The [implementation plan](../PLAN.md#decision-gates) tracks the gates for normative encoding, production verification and privacy claims.

## Conceptual diagram

```mermaid
flowchart TD
  A[Resolve trust and completeness] --> B[Select crypto suite]
  B --> C[Freeze canonical formats]
  C --> D[Build Rust reference]
  D --> E[SDKs and conformance]
  E --> F[Independent security audit]
```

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
