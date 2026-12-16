# Specification status matrix

> **Status:** Informative index. Classes below are **ASSESSED (unapproved)**: they were assigned by a documentation reconciliation audit (R1, cipherrep @ 96145ed) and have not been approved by the owner. Nothing in this matrix promotes any file to normative.

## Class definitions

| Class | Meaning |
|---|---|
| normative | Binding text that an implementation is measured against. |
| informative | Background, rationale, or description. Adds no requirements. |
| provisional | Candidate requirements that may change before promotion. |
| proposed | Design direction, not accepted. Requirement keywords here state proposals. |
| experimental | Exploratory; not for conformance or production use. |
| deferred | Known gap, intentionally not specified yet; cross-referenced to a decision gate. |

This matrix does not change how RFC 2119 keywords are read in any file. Where a file's keyword use differs from its class, the "RFC 2119 use" column says so and the discrepancy is listed for owner review.

## Spec files

| Spec file | Status label as written | Class (ASSESSED, unapproved) | RFC 2119 use | Audit note |
|---|---|---|---|---|
| spec/protocol.md | "Draft 0.1 (non-normative, pre-implementation)" | proposed (self-declared non-normative) | Inconsistent: self-label says non-normative; body uses MUST/MUST NOT as binding. See OD-C3. | Hub document. Registry conflict with message-contracts (C-1). |
| spec/message-contracts.md | "logical records, not frozen" (prose) | provisional | Consistent with provisional class | Conflicts with protocol.md §5 field registry (C-1). |
| spec/identifiers-and-policy.md | none; "Provisional ... (draft, unreviewed)" section | provisional | Used in provisional section | Top section unlabeled. Challenge-store lifetime undecided (C-4, C-5). |
| spec/lifecycle-contracts.md | none | provisional | Used; no status line | Missing status line. Authority for protocol-state-machines edges (C-6). |
| spec/verifier-outcomes.md | none; "Provisional additions ... (draft, unreviewed)" section | provisional | Used | Authoritative status and reason-code list (per C-2). |
| spec/versioning-and-compatibility.md | "Planning draft; not finalized normative" | proposed, with provisional section | MUST only in decisions boilerplate | Reject vs UNSUPPORTED ambiguity (C-11). |
| spec/protocol-state-machines.md | "Planning draft" | proposed; edges provisional | Consistent | Edges not stated in lifecycle-contracts (C-6, F-12). |
| spec/reputation-arithmetic-v0.md | "draft mathematical semantics; candidate for stable v1" | provisional (candidate normative) | No RFC 2119 keyword in verifier conditions (F-13, not applied) | Candidate for v1 arithmetic. Fixtures in tests/fixtures/arithmetic. |
| spec/reputation-mathematics.md | "Planning draft" | proposed; duplicate of arithmetic-v0 | Boilerplate only | Duplicate topic (C-13, F-8 not applied). |
| spec/terminology.md | none | provisional (definitions) | MUST NOT used | Authorization cardinality conflicts with native-issuance-policy (C-16, F-11). |
| spec/conformance.md | "This is a plan, not a certification" | provisional plan | MUST used | Canonical-bytes member conflicts with fixture contract (C-12, F-9 not applied). |
| spec/conformance-fixtures.md | none ("draft" in title) | provisional | SHOULD and MUST used | Logical fixture contract; crypto vectors after suite selection. |
| spec/native-issuance-policy.md | "Policy accepted; normative cryptographic encoding pending" | normative (policy) for eligibility; encoding deferred | MUST NOT used; eligibility list is unlabeled numbered list | Bidirectional authorizations (C-16). |
| spec/relationship-diversity-confidence.md | "Policy direction accepted; exact weighting ... undecided" | proposed (policy accepted, formula deferred) | MUST used in Requirements section | Requirements section normative by content only. Depends on ADR-0005 (C-8). |
| spec/threat-model.md | "Threat Model (Draft)" | informative | No keywords needed | Recovery and revocation gaps (M-1, M-2). |
| spec/workflows.md | none; "describe the intended protocol, not deployed functionality" | informative | No keywords | Threshold decryption workflow (C-10). |
| spec/aggregation-integrity.md | "Planning draft" | proposed | Consistent | Complete-set proof depends on D1. |
| spec/cryptographic-design.md | "Planning draft" | proposed | Consistent | No cryptographic choice made. Depends on D3. |
| spec/cryptographic-suites.md | "Planning draft" | proposed | Consistent | Suite lifecycle undefined (K-2). |
| spec/error-codes.md | "Planning draft" | proposed | Consistent | Reason-code list defers to verifier-outcomes.md (C-2, F-6 applied). |
| spec/identity-and-sybil-resistance.md | "Planning draft" | proposed | Consistent | Depends on ADR-0005 (pending). |
| spec/trust-model.md | "Planning draft" | proposed | Consistent | Depends on D2 and D5. |
| spec/wire-format.md | "Planning draft" | proposed | Consistent | Encoding deferred to D4. |

## ADRs and indexes

| Document | Status label as written | Class (ASSESSED, unapproved) | RFC 2119 use | Audit note |
|---|---|---|---|---|
| docs/adr/0001 to 0006 | "Proposed — decision pending" | proposed | No keywords | Decision pending. |
| docs/adr/0007-native-ratings-only.md | "Accepted product policy (2026-11-14)" | normative (product policy) | MUST, MUST NOT, MAY used | Accepted. |
| docs/adr/0008-product-policy-defaults.md | "Accepted policy direction; cryptographic details open" | normative (policy); proposed (crypto) | MUST, SHOULD, MAY used | Complete-set rule has no enforcement mechanism (C-9). |
| docs/adr/0009-relationship-diversity-weighting.md | "Accepted product direction; formula and crypto pending" | normative (policy); proposed (formula) | MUST used; SHALL used once (F-14, owner) | Depends on ADR-0005 (C-8). |
| docs/DECISIONS.md | "As of 2026-11-14" | informative index | Not applicable | ADR-0009 added to accepted index (F-4 applied). |
| docs/decision-register.md | Table D1 to D5, all "Open" | informative (gate index) | MUST used once | D6 recovery/dispute gate not present (see owner-decisions). |
| docs/spec-readiness.md | Readiness table | informative | Not applicable | Lifecycle row corrected to Partial (F-5 applied). |
| README.md | "specification draft, not a working cryptographic implementation" | informative | Not applicable | Stale "documentation only" sentence corrected (F-1 applied). |
