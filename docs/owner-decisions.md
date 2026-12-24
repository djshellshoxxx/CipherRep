# Owner decision register

> **Status:** Informative. Every entry below is an **OWNER DECISION REQUIRED** item. Recommendations are proposals only. No entry changes existing normative text, and no entry promotes any proposal to normative. The existing text of each affected file stays as written until the owner decides.

Entry format: id, question, options, recommendation (proposed), blocked artifacts.

## Contradictions and enforceability

### OD-C1: Canonical logical field registry

- **OWNER DECISION REQUIRED. Question:** Which field registry is canonical for EligibilityAuthorization, EncryptedContribution, AggregateSnapshot, ReputationPresentation, and VerificationPolicy? protocol.md §5 and message-contracts.md list different fields for the same objects (audit C-1).
- **Options:** (a) message-contracts.md is canonical and protocol.md §5 is updated; (b) protocol.md §5 is canonical and message-contracts.md is updated; (c) a new single registry file replaces both.
- **Recommendation (proposed):** (a). message-contracts.md is already the logical-records file. Keep the open-item note added in protocol.md until the choice is made.
- **Blocked artifacts:** schema files, conformance fixtures that use object field names, any JSON serialization.

### OD-C2: Reason-code and status registry

- **OWNER DECISION REQUIRED. Question:** Is verifier-outcomes.md the sole authority for statuses and reason codes, and what is the reason-to-status mapping? error-codes.md lists a different set (audit C-2, E-1).
- **Options:** (a) verifier-outcomes.md is the sole authority, error-codes.md defers to it, and a reason-to-status table is added; (b) error-codes.md is the authority; (c) keep both and document a mapping between them.
- **Recommendation (proposed):** (a). Current text of error-codes.md already defers to verifier-outcomes.md for status (F-6 applied). The reason-to-status table is still missing.
- **Blocked artifacts:** verifier error output, reason-code fixtures, TRUST_DATA_UNAVAILABLE and INCOMPLETE_SNAPSHOT mapping.

### OD-C3: Binding status of spec/protocol.md

- **OWNER DECISION REQUIRED. Question:** Does spec/protocol.md bind implementations now? Its header says non-normative while its body uses MUST and MUST NOT as binding requirements (audit C-3, F-7).
- **Options:** (a) keep the draft non-normative and reword the header and the RFC 2119 usage as proposed requirements, as in F-7; (b) promote protocol.md to normative now; (c) keep the current text unchanged.
- **Recommendation (proposed):** (a), per the F-7 wording. Promotion follows the gates in docs/spec-readiness.md.
- **Blocked artifacts:** any conformance claim that cites protocol.md as binding.

### OD-C4: Challenge-store lifetime and fail-closed rule

- **OWNER DECISION REQUIRED. Question:** What is the challenge-store lifetime, and what does a verifier do if an accepted challenge is evicted? Evicted entries let a replay pass as fresh (audit C-4, E-4).
- **Options:** (a) store entries until expiry, and reject a challenge with no record as INDETERMINATE; (b) reject all challenges older than the store window; (c) a fixed-size store with eviction and no replay guarantee, stated explicitly.
- **Recommendation (proposed):** (a) with fail-closed status, subject to D5 (leakage, freshness, revocation).
- **Blocked artifacts:** REPLAYED_CHALLENGE fixtures, presentation verification.

### OD-C5: Time model

- **OWNER DECISION REQUIRED. Question:** What time encoding, clock-skew tolerance, and boundary convention apply? Presentations use half-open [issued_at, expires_at) while snapshots use an inclusive max age (audit C-5, M-7).
- **Options:** (a) one convention for all time windows, stated in identifiers-and-policy.md; (b) keep mixed conventions with a stated reason; (c) defer clock skew to policy with a numeric default.
- **Recommendation (proposed):** (a), with clock-skew tolerance as a policy parameter and a stated default.
- **Blocked artifacts:** NOT_YET_VALID and EXPIRED_PRESENTATION fixtures, freshness tests.

### OD-C9: Complete-set enforcement

- **OWNER DECISION REQUIRED. Question:** ADR-0008 requires that every accepted claim include every eligible rating, but no verifier check exists and spec/protocol.md forbids describing a claim as complete until resolved (audit C-9). What is the enforcement mechanism?
- **Options:** (a) append-only issuer-controlled snapshot with a verifiable completeness proof (D1); (b) a trusted completeness attestation from a named party; (c) interim claim-labeling rule with no completeness guarantee.
- **Recommendation (proposed):** keep option (c) as the interim rule, which is the current text, and choose (a) or (b) at gate D1.
- **Blocked artifacts:** AGGREGATE_MISMATCH and INCOMPLETE_SNAPSHOT checks, aggregation-integrity.md.

### OD-C10: Threshold decryption and privacy claim

- **OWNER DECISION REQUIRED. Question:** If threshold decryption reveals an aggregate, who learns the exact score? spec/workflows.md lists threshold decryption, but the disclosure table does not list custodians as recipients (audit C-10).
- **Options:** (a) custodians are listed as recipients of the aggregate; (b) threshold decryption is removed in favor of proof-only disclosure; (c) threshold decryption is kept with an explicit custodian-leakage statement.
- **Recommendation (proposed):** (c), with the leakage statement added to the disclosure table before any privacy claim is made. Gate D2 and D5 apply.
- **Blocked artifacts:** privacy-leakage claims, custodian deployment model.

## Open forms in the decision register

### OD-F11: Authorization cardinality

- **OWNER DECISION REQUIRED. Question:** Does an authorization cover one rating opportunity per eligible event and domain, or one per direction? terminology.md says one; native-issuance-policy.md and ADR-0008 say two for bidirectional ratings (audit C-16, F-11).
- **Options:** (a) one authorization per direction, as in F-11 wording; (b) one authorization per event covering both directions; (c) keep terminology.md unchanged and note the conflict.
- **Recommendation (proposed):** (a), matching the bidirectional policy in ADR-0008.
- **Blocked artifacts:** authorization objects, duplicate-authorization checks (DUPLICATE_AUTHORIZATION), spec/terminology.md:6.

### OD-F12: Included contribution exit edges

- **OWNER DECISION REQUIRED. Question:** Are Included contributions allowed to move to Superseded or Revoked? protocol-state-machines.md draws these edges, but lifecycle-contracts.md does not state them (audit C-6, F-12).
- **Options:** (a) add the edges to lifecycle-contracts.md, as in F-12 wording; (b) remove the edges from protocol-state-machines.md; (c) add them to lifecycle-contracts.md and mark them provisional.
- **Recommendation (proposed):** (a). Lifecycle-contracts.md is named as the authoritative edge list.
- **Blocked artifacts:** lifecycle fixtures, snapshot and presentation state machines.

### OD-F14: Requirement keyword in ADR-0009

- **OWNER DECISION REQUIRED. Question:** Should ADR-0009 use MUST in place of SHALL? SHALL is RFC 2119-equivalent, but MUST is the repository convention (audit F-14).
- **Options:** (a) change SHALL to MUST, as in F-14 wording; (b) keep SHALL and add a note that it means MUST; (c) keep SHALL unchanged.
- **Recommendation (proposed):** (a), a convention-only change. Owner confirms intent.
- **Blocked artifacts:** none. This is a style item.

## Missing normative content

### OD-M1: Revocation data, freshness, and precedence

- **OWNER DECISION REQUIRED. Question:** What is the source of revocation state, how fresh must it be, and where does a REVOKED_CREDENTIAL check sit in the precedence list? protocol.md:57 names a revocation_policy field that is not defined (audit M-1).
- **Options:** (a) a signed revocation list with a freshness bound; (b) a revocation registry queried online; (c) no revocation, with a rule that credentials expire.
- **Recommendation (proposed):** (a), with a freshness bound set by policy, subject to gate D5.
- **Blocked artifacts:** REVOKED_CREDENTIAL fixtures, precedence list in verifier-outcomes.md, revocation_policy field.

### OD-M2: Recovery and dispute mechanics (candidate gate D6)

- **OWNER DECISION REQUIRED. Question:** How are recovery from compromised issuers or custodians and disputes handled? ADR-0008 requires recovery that does not need universal central custody, but no spec file defines mechanics. docs/DECISIONS.md lists this as undecided, but docs/decision-register.md has no matching gate (audit M-2).
- **Options:** (a) add gate D6 covering recovery and dispute, with a dedicated spec file; (b) fold recovery into D2 (trust model and custodian deployment); (c) fold dispute into D5 and recovery into D2.
- **Recommendation (proposed):** (a). Candidate gate D6 = recovery and dispute protocol. Status: proposed; not added to decision-register.md by this document.
- **Blocked artifacts:** key rotation, dispute handling, correction workflows.

### OD-M3: Threshold tiers

- **OWNER DECISION REQUIRED. Question:** What standardized threshold tiers apply? ADR-0008 and protocol.md refer to tiers, but no tier table exists (audit M-3).
- **Options:** (a) a fixed tier table in a new spec file; (b) tiers as deployment policy with no standard table; (c) defer tiers to the suite registry.
- **Recommendation (proposed):** (a), a fixed table, gated on D2.
- **Blocked artifacts:** threshold-based verifier policy, threat-model.md dependencies.

### OD-M4: Maximum N and S bounds

- **OWNER DECISION REQUIRED. Question:** What are the interim bounds on N and S? protocol.md requires bounded N and S, reputation-arithmetic-v0.md defers the maximum to a later suite, and PLAN.md uses a placeholder MAX_N (audit M-4).
- **Options:** (a) a fixed interim maximum in arithmetic-v0; (b) a bound per suite in cryptographic-suites.md; (c) reject all inputs above the fixture range until the bound is set.
- **Recommendation (proposed):** (c) for interim behavior, with a suite-pinned bound after D3.
- **Blocked artifacts:** arithmetic fixtures for overflow, MAX_N placeholder.

### OD-M5: Minimum count M = 0

- **OWNER DECISION REQUIRED. Question:** Is a policy with M = 0 rejected at load time or accepted? protocol.md allows M without a lower bound, but reputation-arithmetic-v0.md requires M >= 1 (audit M-5).
- **Options:** (a) reject M = 0 at policy load; (b) accept M = 0 with a documented meaning; (c) keep unspecified.
- **Recommendation (proposed):** (a), consistent with arithmetic-v0.
- **Blocked artifacts:** policy fixtures.

### OD-M6: Canonical selection rule

- **OWNER DECISION REQUIRED. Question:** What rule defines selection_rule_id and canonical ordering for the eligible set? It is referenced in protocol.md but undefined (audit M-6).
- **Options:** (a) a fixed ordering by commitment value; (b) an issuer-signed order; (c) defer to D1.
- **Recommendation (proposed):** (c), deferred to D1, with a placeholder identifier and no ordering claim.
- **Blocked artifacts:** AggregateSnapshot, aggregation-integrity.md.

### OD-T1: Time encoding and clock skew

- **OWNER DECISION REQUIRED. Question:** Which time encoding is canonical, and is clock skew modelled? Covered in OD-C5. Listed separately because wire-format fixtures depend on encoding (audit C-5, D4).
- **Options:** (a) integer Unix seconds with stated skew; (b) RFC 3339 strings; (c) defer to D4.
- **Recommendation (proposed):** (c), deferred to D4, with OD-C5 deciding the boundary convention.
- **Blocked artifacts:** wire-format.md, time-dependent fixtures.

## SDK behavior items

Raised by engineering work on the SDKs. The behavior described as current stays in place until a decision changes it.

### OD-S1: Lifecycle end state in the verification pipeline

- **OWNER DECISION REQUIRED. Question:** Does the pipeline judge the state in which a lifecycle trace ends? Today it checks only that every step is legal, so a trace that ends `revoked`, `rejected`, `superseded` or `expired` still passes the lifecycle gate with `CONTINUE`. native-issuance-policy.md lists expired authorizations and revoked contributions under its required rejection tests.
- **Options:** (a) reject ineligible end states with a status and reason fixed by this decision; (b) keep the current check and return the end state so that the caller decides; (c) defer until D5, OD-M1 and OD-C2 settle revocation data and reason codes.
- **Recommendation (proposed):** (a), after OD-C2 names the reason codes. Until then callers must read the end state from `lifecycle_replay`.
- **Blocked artifacts:** end-state cases in the P10 pipeline fixtures.

### OD-S2: Characters allowed in protocol identifiers

- **OWNER DECISION REQUIRED. Question:** May policy, domain, audience and suite identifiers contain U+0000? The Rust facade and WASM accept it. The C ABI refuses a policy that carries it, and Python and Go refuse it in their typed calls.
- **Options:** (a) forbid U+0000 in every identifier; (b) allow it and change the C ABI string types, which breaks the ABI; (c) define a full identifier character set together with D4.
- **Recommendation (proposed):** (a) now, with (c) when D4 is decided.
- **Blocked artifacts:** shared SDK vectors for identifier content.

### OD-S3: C ABI compatibility rule

- **OWNER DECISION REQUIRED. Question:** Is the provisional rule in `sdk/c/cipherrep.h` adopted? The ABI version changes only when an existing signature, struct layout, constant or ownership rule changes. Additions keep it, and existing structs never grow.
- **Options:** (a) adopt the rule as written; (b) also raise a minor number for every addition; (c) promise no ABI stability before a first release.
- **Recommendation (proposed):** (a).
- **Blocked artifacts:** any published C library or prebuilt binding.

### OD-S4: Result shapes of three original contract operations

- **OWNER DECISION REQUIRED. Question:** Does the SDK contract adopt the shapes that every binding implements for `evaluate_policy`, `negotiate_version` and `conformance_run`? The contract describes other types today. The same decision covers passing R0 arithmetic: `evaluate_policy` returns `VALID` with `mock: true`, and `conformance_run` returns `VALID` for a passing R0 fixture with no `mock` member. Every other passed gate returns `CONTINUE`.
- **Options:** (a) a major contract version that adopts the implemented shapes; (b) change the bindings to the contract shapes; (c) keep both and leave the divergence documented.
- **Recommendation (proposed):** (a), including whether both report `CONTINUE` for a passed mock evaluation.
- **Blocked artifacts:** contract 1.0, generated type definitions.

### OD-S5: Error detail through the C ABI

- **OWNER DECISION REQUIRED. Question:** May the C ABI hand its caller the message of a refused configuration or policy? The Rust facade and WASM show it, for example that `threshold` must be within 0 to 100. The C ABI returns only a code (`INVALID_INPUT`, `INVALID_ENCODING` or `UNSUPPORTED_VERSION`), so C, Python and Go callers do not learn which member is at fault. The contract limits C ABI error text to the code, category and status labels, and the public error detail policy is open under D5.
- **Options:** (a) add functions that also return the static message for `cr_init` and `cr_policy_load`, which never contains input values; (b) add a finer numeric code instead; (c) keep the labels only.
- **Recommendation (proposed):** (a), limited to those two calls, because they check local configuration and no presentation.
- **Blocked artifacts:** specific error text in the C, Python and Go SDKs.

## Gate and policy items (existing)

### OD-D1 to OD-D5: Existing decision gates

- **OWNER DECISION REQUIRED. Question:** Gates D1 to D5 in docs/decision-register.md are open. This register does not change their status.
- **Options:** as stated in docs/decision-register.md.
- **Recommendation (proposed):** none in this document.
- **Blocked artifacts:** as listed in docs/decision-register.md.

## Related

- [Specification status matrix](spec-status-matrix.md)
- [Specification dependency graph](spec-dependency-graph.md)
- [Decision register](decision-register.md)
