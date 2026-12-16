# Plan resequencing note (PROPOSED)

> **Status:** PROPOSED. Informative engineering note. It does not change [PLAN.md](../../PLAN.md), which is not edited by this document. Any change to the plan is an OWNER DECISION REQUIRED.

## Why this note exists

[CR-ENG-001](CR-ENG-001-modular-portability.md) §9 requires this order: module manifests and contract conventions first, then dependency and extraction checks, then protocol primitives and adapters in dependency order, and reference application integration last. PLAN.md milestone M2 (line 40) asks for a "Rust core with negative tests" as "Protocol alpha". As written, M2 would start Rust implementation before manifests and dependency checks exist. The two documents conflict on sequencing.

A second constraint: [CR-ENG-002](CR-ENG-002-module-contract.md) (Next implementation work) makes the first pilot `protocol-types` and `codec` only after their contracts are finalized. Canonical wire encoding is decision D4 in PLAN.md (line 33), which is undecided. The pilot is therefore blocked by D4.

## Ordering required by the engineering standards

1. Accept [ADR-0010](../adr/0010-rust-workspace-crate-layout.md) (crate set and layer map). Owner decision.
2. Define the manifest JSON Schema and fixtures (CR-ENG-002 Next work 1). Not yet defined.
3. Manifest validation and graph checks with cycle and forbidden-edge fixtures (CR-ENG-002 Next work 2). Not yet implemented.
4. External consumer harness (CR-ENG-002 Next work 3).
5. Target CI (CR-ENG-002 Next work 4).
6. Pilot `protocol-types` and `codec` (CR-ENG-002 Next work 5). Blocked by D4 (canonical wire encoding).
7. Protocol primitives and remaining crates, in dependency order.

Steps 1–5 need no cryptographic suite decision. They can run in parallel with the decision gates D1–D5 (PLAN.md lines 28–34) except where a step names a gate.

## Conflicts with PLAN.md

| Plan item | Conflict | Effect |
|---|---|---|
| M2 "Rust core with negative tests" (line 40) | Starts Rust before manifests and checks (CR-ENG-001 §9) | Would produce unqualified code |
| D4 canonical wire encoding (line 33) | Blocks the first pilot (CR-ENG-002 step 5) | Pilot cannot start while D4 is open |
| D3 crypto suite (line 32) | Gates identity, credentials, proofs crates (ADR-0010) | No such crates before D3 |

## Options for the owner

OWNER DECISION REQUIRED.

- **Option A:** keep M2 as written and accept that Rust core starts before the manifest and dependency checks. Not recommended: it contradicts CR-ENG-001 §9 and would not qualify any module (CR-ENG-001 §7 rule).
- **Option B:** redefine M2 as "normative serialization, credential and snapshot semantics, and fixtures" with no Rust core. Move "Rust core with negative tests" to a later milestone that starts after steps 1–5 above. Recommended.
- **Option C:** keep M2 scope and add steps 1–5 as M2 entry criteria. Delays M2 but keeps the milestone name.

Recommendation: Option B. It satisfies CR-ENG-001 §9 ordering and keeps the protocol work unblocked, since the M2 normative content does not depend on the manifest checker.

## What this note does not do

- It does not select a cryptographic suite or wire encoding.
- It does not change PLAN.md, the D-gates, or any milestone date.
- It does not authorize code. Creating any crate is gated on ADR-0010 acceptance.

See also [the MOD-01..14 gate status](cr-eng-001-gate-status.md).
