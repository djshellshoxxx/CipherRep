# Language-neutral API contract

> **Status:** Planning draft; not a finalized normative specification or implemented feature.

## Purpose

Specify issue, encrypt, aggregate, prove and verify operations independently of language.

## Proposed design

Define deterministic errors, cancellation, resource limits, input validation, bytes vs objects, and strict verifier results. Cryptographic operations (`verify_presentation`, `validate_credential`) remain blocked pending owner decisions D3 and D4; see [contract.v0.json](contracts/contract.v0.json) and [SDK contract architecture](contracts/README.md) for the provisional v0 contract and per-target bindings.

## Error code table (PROPOSED)

Status: PROPOSED. Aligns the API error codes required by [CR-ENG-002](../docs/engineering/CR-ENG-002-module-contract.md) (Interface contract) with the verifier status and reason vocabulary in [verifier outcomes](../spec/verifier-outcomes.md). Those reason codes are provisional, and the verifier outcomes are draft. Nothing here is normative until the owner accepts it.

The draft error taxonomy in [spec/error-codes.md](../spec/error-codes.md) uses a different vocabulary (for example `INVALID_ENCODING`, `POLICY_MISMATCH`, `REVOKED`, `INDETERMINATE`, and no `CAPABILITY_UNAVAILABLE`). This table does not yet reconcile with it. Both documents are drafts; neither is normative.

OWNER DECISION REQUIRED: which error vocabulary is authoritative for the SDK (this table, or [spec/error-codes.md](../spec/error-codes.md)), or whether to retire one. Recommendation: adopt this table as the SDK surface and fold the spec/error-codes.md reason codes into its reason column, after the owner accepts it.

Two vocabularies are kept separate:

- **API error codes** are returned by an operation that cannot complete or was rejected before verification.
- **Verifier statuses** (VALID, INVALID, UNSUPPORTED, STALE, INDETERMINATE) are the single primary result of verification. Only VALID authorizes a positive claim.

| API error code | Meaning | Verifier status mapping (PROPOSED) | Example reason codes (verifier outcomes) |
|---|---|---|---|
| `INVALID_INPUT` | Malformed or out-of-bounds input is rejected before any verification step. | Not a verifier status. A verifier given malformed input reports INVALID with `INVALID_ENCODING`. | `INVALID_ENCODING` |
| `UNSUPPORTED` | A required version, suite, critical field or policy feature is unknown. | UNSUPPORTED | `UNSUPPORTED_VERSION`, `UNSUPPORTED_SUITE`, `UNSUPPORTED_CRITICAL_FIELD` |
| `STALE` | Proof or required trust or snapshot material is outside freshness bounds. | STALE | `EXPIRED_PRESENTATION`, `STALE_SNAPSHOT` |
| `INDETERMINATE` | Required trusted information is unavailable. It is not proven false. | INDETERMINATE | `TRUST_DATA_UNAVAILABLE` |
| `CONFLICT` | A state-changing operation conflicts with existing state (for example a duplicate or a concurrent update). | Not a verifier status. Verifier-side duplicates map to INVALID with `DUPLICATE_AUTHORIZATION`. | `DUPLICATE_AUTHORIZATION` |
| `CAPABILITY_UNAVAILABLE` | A declared capability (clock, entropy, key custody, storage, network) is not provided by the host. | OWNER DECISION REQUIRED: map to INDETERMINATE (recommended, because the evidence is unavailable, not false) or to UNSUPPORTED. | none yet |

Rules that apply to every row:

- Verification results MUST distinguish invalid from unavailable evidence. An error or status of UNSUPPORTED, STALE or INDETERMINATE MUST NOT be coerced to a true result.
- Error messages MUST NOT contain secrets or private witness information. Public error detail policy is a future decision.
- State-changing operations document atomicity, retry and recovery of unknown outcomes alongside their error codes.

OWNER DECISION REQUIRED: whether `INVALID_INPUT` is exposed separately from verifier INVALID, and the `CAPABILITY_UNAVAILABLE` mapping above.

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
