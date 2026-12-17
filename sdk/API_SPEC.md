# Language-neutral API contract

> **Status:** Planning draft; not a finalized normative specification or implemented feature.

## Purpose

Specify issue, encrypt, aggregate, prove and verify operations independently of language.

## Proposed design

Define deterministic errors, cancellation, resource limits, input validation, bytes vs objects, and strict verifier results. Cryptographic operations (`verify_presentation`, `validate_credential`) remain blocked pending owner decisions D3 and D4; see [contract.v0.json](contracts/contract.v0.json) and [SDK contract architecture](contracts/README.md) for the provisional v0 contract and per-target bindings.

## Conceptual diagram

```mermaid
flowchart TD
  A[Application] --> I[Issue or import credential]
  I --> G[Aggregate or fetch snapshot]
  G --> P[Generate proof]
  P --> V[Verify with local trust policy]
```

## Error vocabulary (PROVISIONAL — aligned with `contract.v0.json`)

> **Status:** PROVISIONAL. Category assignments follow CR-ENG-002 (draft) and remain unapproved pending owner review. Codes marked `proposed = true` are SDK contract proposals not yet adopted into [spec/verifier-outcomes.md](../spec/verifier-outcomes.md). Verifier outcomes (`VALID`, `INVALID`, `UNSUPPORTED`, `STALE`, `INDETERMINATE`) are returned as structured results rather than coerced to booleans; `CONTINUE` is a fixture/gate-only status and never authorizes a claim.

### CR-ENG-002 categories (PROVISIONAL)

- `INVALID_INPUT`
- `UNSUPPORTED`
- `STALE`
- `INDETERMINATE`
- `CONFLICT`
- `CAPABILITY_UNAVAILABLE`

### Contract error codes (22 codes)

| Code | CR-ENG-002 Category (PROVISIONAL) | Verifier Status | Mapping Status | Proposed | Source / Notes |
|---|---|---|---|---|---|
| `INVALID_ENCODING` | `INVALID_INPUT` | `INVALID` | `implied-by-status-definition` | `false` | `spec/verifier-outcomes.md` suggested reason codes |
| `INVALID_SIGNATURE` | `INVALID_INPUT` | `INVALID` | `implied-by-status-definition` | `false` | `spec/verifier-outcomes.md` suggested reason codes |
| `INVALID_PROOF` | `INVALID_INPUT` | `INVALID` | `implied-by-status-definition` | `false` | `spec/verifier-outcomes.md` suggested reason codes |
| `INVALID_ELIGIBILITY` | `INVALID_INPUT` | `INVALID` | `implied-by-status-definition` | `false` | `spec/verifier-outcomes.md` suggested reason codes |
| `DUPLICATE_AUTHORIZATION` | `CONFLICT` | `INVALID` | `implied-by-status-definition` | `false` | `spec/verifier-outcomes.md` suggested reason codes |
| `AGGREGATE_MISMATCH` | `INVALID_INPUT` | `INVALID` | `implied-by-status-definition` | `false` | `spec/verifier-outcomes.md` suggested reason codes |
| `INCOMPLETE_SNAPSHOT` | `INDETERMINATE` | `null` (undecided) | `undecided` | `false` | `spec/verifier-outcomes.md` suggested reason codes; status mapping not fixed |
| `POLICY_MISMATCH` | `INVALID_INPUT` | `INVALID` | `explicit-in-spec` | `false` | `spec/verifier-outcomes.md` provisional section |
| `AUDIENCE_MISMATCH` | `INVALID_INPUT` | `INVALID` | `explicit-in-spec` | `false` | `spec/verifier-outcomes.md` provisional section |
| `EXPIRED_PRESENTATION` | `STALE` | `STALE` | `explicit-in-spec` | `false` | `spec/verifier-outcomes.md` provisional section |
| `REVOKED_CREDENTIAL` | `INVALID_INPUT` | `null` (undecided) | `undecided` | `false` | `spec/verifier-outcomes.md` suggested reason codes; status mapping not fixed |
| `UNSUPPORTED_VERSION` | `UNSUPPORTED` | `UNSUPPORTED` | `implied-by-status-definition` | `false` | `spec/verifier-outcomes.md` suggested reason codes; `UNSUPPORTED` status definition |
| `UNSUPPORTED_SUITE` | `UNSUPPORTED` | `UNSUPPORTED` | `explicit-in-spec` | `false` | `spec/verifier-outcomes.md` provisional section |
| `UNSUPPORTED_CRITICAL_FIELD` | `UNSUPPORTED` | `UNSUPPORTED` | `explicit-in-spec` | `false` | `spec/verifier-outcomes.md` provisional section (fixture-exercised, unreviewed) |
| `STALE_SNAPSHOT` | `STALE` | `STALE` | `explicit-in-spec` | `false` | `spec/verifier-outcomes.md` provisional section |
| `TRUST_DATA_UNAVAILABLE` | `INDETERMINATE` | `INDETERMINATE` | `implied-by-status-definition` | `false` | `spec/verifier-outcomes.md` suggested reason codes; `INDETERMINATE` status definition |
| `INVALID_TRANSITION` | `INVALID_INPUT` | `INVALID` | `explicit-in-spec` | `false` | `spec/verifier-outcomes.md` provisional section |
| `NOT_YET_VALID` | `INVALID_INPUT` | `INVALID` | `explicit-in-spec` | `false` | `spec/verifier-outcomes.md` provisional section |
| `REPLAYED_CHALLENGE` | `CONFLICT` | `INVALID` | `explicit-in-spec` | `false` | `spec/verifier-outcomes.md` provisional section |
| `INVALID_INPUT` | `INVALID_INPUT` | `null` (sdk-only) | `sdk-only` | `true` | CR-ENG-002 interface contract proposal; not a verifier reason |
| `CAPABILITY_UNAVAILABLE` | `CAPABILITY_UNAVAILABLE` | `null` (sdk-only) | `sdk-only` | `true` | CR-ENG-002 interface contract proposal; returned fail-closed for D3/D4-blocked operations |
| `AUTHORIZATION_ALREADY_CONSUMED` | `CONFLICT` | `null` (undecided) | `undecided` | `true` | `spec/lifecycle-contracts.md` Authorization (MUST NOT consume twice); SDK proposal name |

## Decisions required

- Define the exact trust assumptions and verifier-visible inputs.
- Select canonical serialization, algorithms and parameters where applicable.
- Define failure cases, privacy leakage, and independent test vectors.
- Record the accepted design in an ADR before treating this as normative.

## Acceptance criteria

- Reviewable specification with explicit MUST/SHOULD requirements once finalized.
- Positive and negative cross-language conformance fixtures.
- Documented threat-model implications and versioning.

See [protocol draft](../spec/protocol.md), [verifier outcomes](../spec/verifier-outcomes.md), [SDK contract v0](contracts/contract.v0.json), and [threat model](../spec/threat-model.md) where applicable.
