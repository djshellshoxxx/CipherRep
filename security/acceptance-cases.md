# Synthetic acceptance cases (PROPOSED, mock-only)

> **Status:** Planning draft; cases are **PROPOSED**. Every case is **synthetic and mock-only**: it runs against the non-cryptographic fixtures in `tests/fixtures/` (each fixture has `kind` ending in `-mock`). No case makes a cryptographic claim, selects a suite, or shows that an implementation is secure. A passing fixture shows only that the mock gate returns the stated outcome. AI-assisted drafting; not an independent audit.

## Related

- [Defensive security requirements](defensive-requirements.md) (threat classes T01 to T14)
- [Trust and compartmentalization matrix](trust-compartmentalization.md)
- [Review findings](review-findings.md)
- [Verifier outcomes](../spec/verifier-outcomes.md) (status and reason vocabulary, provisional mappings at lines 19 to 26)
- [Conformance fixtures](../spec/conformance-fixtures.md), [tests README](../tests/README.md)
- [Fixture schema](../tests/fixtures/schema/fixture-v0.1.schema.json)
- [Decision register](../docs/decision-register.md) (D1 to D5), [PLAN](../PLAN.md)

## Conventions

- **Expected outcome** uses `spec/verifier-outcomes.md` statuses. `CONTINUE` is fixture-only and means "this gate did not reject"; it is not an outcome and never authorizes a claim.
- **Coverage** is either an existing `fixture_id` (verified to exist under `tests/fixtures/`) or `GAP: needs fixture` with a blocking decision.
- Decision blockers: D1 completeness, D2 trust and deployment, D3 crypto suite, D4 canonical encoding, D5 privacy policy (`PLAN.md:30` to `:34`).
- Identifiers below are case IDs (`AC-nnn`), not fixture ids.

## Cases

| ID | Threat | Scenario (synthetic) | Preconditions | Expected outcome | Coverage |
|---|---|---|---|---|---|
| AC-001 | T08 | Presentation names a policy id that differs from verifier policy. | Verifier policy `market-trade-v1`; presentation `market-trade-v2`. | INVALID / POLICY_MISMATCH | `policy-id-mismatch` |
| AC-002 | T08 | Domain id differs from verifier domain. | Same domain-level setup, domain mismatch only. | INVALID / POLICY_MISMATCH | `policy-domain-mismatch` |
| AC-003 | T08 | Policy id differs only by letter case. | Exact-match rule applies. | INVALID / POLICY_MISMATCH | `policy-id-case-differs` |
| AC-004 | T08 | Policy id differs by Unicode normalization form only (NFD vs NFC). | Exact-match rule applies. | INVALID / POLICY_MISMATCH | `policy-id-unicode-nfd-vs-nfc` |
| AC-005 | T08 | Policy id has a trailing space. | Exact-match rule applies. | INVALID / POLICY_MISMATCH | `policy-id-trailing-space` |
| AC-006 | T08 | Exact policy, domain, suite and audience match (positive control). | All fields equal. | CONTINUE (gate passes) | `policy-exact-match` |
| AC-007 | T08 | Suite not on verifier allow-list. | Allow-list excludes presented suite. | UNSUPPORTED / UNSUPPORTED_SUITE | `policy-suite-not-allowed` |
| AC-008 | T08 | Verifier has an empty suite allow-list. | Allow-list empty. | UNSUPPORTED / UNSUPPORTED_SUITE | `policy-verifier-empty-allowlist` |
| AC-009 | T09 | Presentation audience differs from verifier audience. | Verifier audience `verifier-1`; presentation audience differs. | INVALID / AUDIENCE_MISMATCH | `policy-audience-mismatch` |
| AC-010 | T09 | Presentation has no audience field. | Audience field absent. | INVALID / INVALID_ENCODING | `policy-missing-audience` |
| AC-011 | T08 | Domain and audience both wrong; domain must be checked first. | Precedence rule. | INVALID / POLICY_MISMATCH | `policy-domain-checked-before-audience` |
| AC-012 | T08 | Suite unsupported and domain wrong; suite must be checked first. | Precedence rule. | UNSUPPORTED / UNSUPPORTED_SUITE | `policy-suite-checked-before-domain` |
| AC-013 | T13 | Policy id is not a string. | Type error in input. | INVALID / INVALID_ENCODING | `policy-id-not-string` |
| AC-014 | T13 | Policy id is empty. | Empty identifier. | INVALID / INVALID_ENCODING | `policy-empty-id` |
| AC-015 | T08 | Presented id unknown to verifier registry, supplied by user. | Verifier does not know the id. | INVALID / POLICY_MISMATCH | `policy-unknown-user-supplied-id` |
| AC-016 | T13 | Unknown critical field present. | Verifier does not understand the field. | UNSUPPORTED / UNSUPPORTED_CRITICAL_FIELD | `gate-unknown-critical-field` |
| AC-017 | T13 | Critical list is not a list. | Type error. | INVALID / INVALID_ENCODING | `gate-critical-not-list` |
| AC-018 | T13 | Critical list contains a non-string entry. | Type error inside list. | INVALID / INVALID_ENCODING | `gate-critical-non-string-entry` |
| AC-019 | T13 | Major version higher than supported. | No downgrade path. | UNSUPPORTED / UNSUPPORTED_VERSION | `gate-unknown-major-higher` |
| AC-020 | T13 | Major version lower than supported; verifier must not downgrade. | Presented major below supported. | UNSUPPORTED / UNSUPPORTED_VERSION | `gate-unknown-major-lower-no-downgrade` |
| AC-021 | T13 | Newer minor version with known critical fields. | Minor newer, critical fields understood. | CONTINUE (gate passes) | `gate-newer-minor-known-critical` |
| AC-022 | T13 | Minor version missing. | Field absent. | INVALID / INVALID_ENCODING | `gate-missing-minor` |
| AC-023 | T13 | Minor version negative. | Negative integer. | INVALID / INVALID_ENCODING | `gate-negative-minor` |
| AC-024 | T13 | Major version is boolean. | Type error. | INVALID / INVALID_ENCODING | `gate-major-boolean` |
| AC-025 | T02 / T05 | Rating above allowed range (high). | Rating value above maximum. | INVALID / INVALID_ENCODING | `arithmetic-rating-out-of-range-high` |
| AC-026 | T13 | Rating is a boolean, not an integer. | Type error. | INVALID / INVALID_ENCODING | `arithmetic-rating-boolean` |
| AC-027 | T13 | Rating is not an integer. | Non-integer value. | INVALID / INVALID_ENCODING | `arithmetic-rating-not-integer` |
| AC-028 | T13 | Rating is negative. | Out of range low. | INVALID / INVALID_ENCODING | `arithmetic-rating-negative` |
| AC-029 | T05 | Threshold exactly met (mock arithmetic only). | 20 ratings, threshold equality. | VALID (arithmetic-mock only; not a verifier VALID, see RF-01) | `arithmetic-threshold-equality` |
| AC-030 | T05 | Threshold one short of sum (mock arithmetic only). | 1799 of 20 at threshold 90. | INVALID / POLICY_MISMATCH | `arithmetic-spec-fail-1799-of-20` |
| AC-031 | T05 | Minimum count not met. | Count below minimum. | INVALID / POLICY_MISMATCH | `arithmetic-min-count-not-met` |
| AC-032 | T04 | Empty eligible set claims a threshold. | Zero contributions. | INVALID / POLICY_MISMATCH (reason disputed; RF-05) | `arithmetic-empty-set-fails` |
| AC-033 | T13 | Minimum count is zero. | Policy requires nonzero minimum (`spec/threat-model.md:7`). | INVALID / INVALID_ENCODING | `arithmetic-minimum-count-zero` |
| AC-034 | T05 | Threshold out of allowed range. | Threshold value out of range. | INVALID / INVALID_ENCODING | `arithmetic-threshold-out-of-range` |
| AC-035 | T02 / T03 | Same authorization consumed twice. | One authorization, two consume events. | INVALID / DUPLICATE_AUTHORIZATION | `life-auth-double-consume` |
| AC-036 | T02 | Authorization consumed before it was issued. | Ordering violation. | INVALID / INVALID_TRANSITION | `life-auth-consume-before-issue` |
| AC-037 | T07 | Authorization consumed after expiry. | Expiry precedes consume. | INVALID / INVALID_TRANSITION | `life-auth-consume-after-expiry` |
| AC-038 | T07 | Authorization consumed after revocation. | Revoked, then consumed. Expected reason per `spec/verifier-outcomes.md:11` would be REVOKED_CREDENTIAL; fixture expects INVALID_TRANSITION (RF-08). | INVALID / INVALID_TRANSITION (reason to be reconciled) | `life-auth-consume-after-revoke` |
| AC-039 | T02 | Authorization issued and consumed (positive lifecycle). | Normal sequence. | CONTINUE, final_state consumed | `life-auth-issue-consume` |
| AC-040 | T07 | Contribution revoked after inclusion. | Included then revoked. | CONTINUE, final_state revoked (state only) | `life-contrib-included-revoked` |
| AC-041 | T04 | Contribution included, then superseded by a correction. | Auditable replacement event (`spec/lifecycle-contracts.md:7`). | CONTINUE, final_state superseded | `life-contrib-included-superseded` |
| AC-042 | T04 | Contribution rejected at validation and then included without re-validation. | Skip-validation sequence. | INVALID / INVALID_TRANSITION | `life-contrib-skip-validation` |
| AC-043 | T07 | Rejected contribution is revived. | Revival sequence. | INVALID / INVALID_TRANSITION | `life-contrib-revive-rejected` |
| AC-044 | T13 | Lifecycle events not a list. | Type error. | INVALID / INVALID_ENCODING | `life-events-not-list` |
| AC-045 | T13 | Unknown lifecycle state name. | Unknown state. | INVALID / INVALID_ENCODING | `life-unknown-state` |
| AC-046 | T13 | Unknown lifecycle machine name. | Unknown machine. | INVALID / INVALID_ENCODING | `life-unknown-machine` |
| AC-047 | T06 | Snapshot older than the policy bound. | Snapshot age exceeds `max_snapshot_age`. | STALE / STALE_SNAPSHOT | `fresh-snapshot-too-old` |
| AC-048 | T06 | Snapshot exactly at the age boundary. | Boundary inclusive. | CONTINUE (gate passes) | `fresh-snapshot-age-boundary-ok` |
| AC-049 | T06 | Snapshot dated in the future. | Verifier time earlier than snapshot time. | INVALID / NOT_YET_VALID | `fresh-snapshot-in-future` |
| AC-050 | T06 | Presentation past its expiry. | Expiry before verifier time. | STALE / EXPIRED_PRESENTATION | `fresh-expired-checked-before-stale` |
| AC-051 | T06 | Presentation at expiry boundary. | Expiry boundary. | STALE / EXPIRED_PRESENTATION | `fresh-expiry-boundary-expired` |
| AC-052 | T06 | Presentation not yet valid. | Issued after verifier time. | INVALID / NOT_YET_VALID | `fresh-not-yet-valid` |
| AC-053 | T09 | Challenge already accepted by this verifier. | Challenge store contains the challenge. | INVALID / REPLAYED_CHALLENGE | `fresh-replayed-challenge` |
| AC-054 | T06 | Stale snapshot and replayed challenge together; freshness checked first. | Precedence rule. | STALE / STALE_SNAPSHOT | `fresh-stale-checked-before-replay` |
| AC-055 | T13 | Challenge is empty. | Empty value. | INVALID / INVALID_ENCODING | `fresh-empty-challenge` |
| AC-056 | T13 | Time value is not an integer. | Type error. | INVALID / INVALID_ENCODING | `fresh-time-not-integer` |
| AC-057 | T13 | Expiry before issue time. | Inconsistent window. | INVALID / INVALID_ENCODING | `fresh-expires-before-issued` |
| AC-058 | T06 | Presentation inside all bounds (positive control). | Within bounds. | CONTINUE (gate passes) | `fresh-within-bounds` |
| AC-059 | T01 | Authorization signed by a non-admitted issuer. | Issuer not in verifier's pinned policy. | INVALID / INVALID_SIGNATURE or new code (not defined) | GAP: needs fixture. Blocker: D2 (issuer admission) and D3 (signature suite). |
| AC-060 | T02 | Contribution with no authorization for a verified event. | Fabricated event reference. | INVALID / INVALID_ELIGIBILITY (suggested code) | GAP: needs fixture. Blocker: D1 (who authenticates eligible set) and D3. |
| AC-061 | T03 | Same authorization reused across two domains or epochs. | Scope boundary; nullifier should be scoped. | INVALID / DUPLICATE_AUTHORIZATION | GAP: needs fixture. Blocker: D5 (nullifier scope and unlinkability). |
| AC-062 | T04 | Verifier receives set that omits low ratings but includes valid ones. | Authenticated snapshot root present; set is a strict subset. | INVALID / INCOMPLETE_SNAPSHOT | GAP: needs fixture. Blocker: D1. Also required by `spec/native-issuance-policy.md:32`. |
| AC-063 | T05 | Aggregate does not match the ciphertext set it claims to sum. | Aggregate proof fails linkage. | INVALID / AGGREGATE_MISMATCH | GAP: needs fixture. Blocker: D3 (proof system) and D1. |
| AC-064 | T05 | Invalid zero-knowledge proof on otherwise valid claim. | Proof bytes altered. | INVALID / INVALID_PROOF (suggested) | GAP: needs fixture. Blocker: D3. |
| AC-065 | T07 | Presentation uses a revoked credential. | Revocation status source reports revoked. | INVALID / REVOKED_CREDENTIAL (suggested) | GAP: needs fixture. Blocker: D5 (revocation policy); reason naming RF-08. |
| AC-066 | T07 | Revocation status source unavailable. | Trust material absent. | INDETERMINATE / TRUST_DATA_UNAVAILABLE (suggested) | GAP: needs fixture. Blocker: D2 (trust material source). INDETERMINATE has no fixture (RF-06). |
| AC-067 | T12 | Verifier cannot determine issuer policy. | Policy material unavailable. | INDETERMINATE (never VALID) | GAP: needs fixture. Blocker: D2. |
| AC-068 | T09 | Challenge-store eviction: old challenge seen again after eviction. | Store lifetime shorter than presentation expiry. | Must not be VALID; proposed INDETERMINATE or STALE | GAP: needs fixture. Blocker: D5 (challenge-store lifetime, `spec/identifiers-and-policy.md:13`). |
| AC-069 | T06 | Clock skew between verifier and issuer near expiry boundary. | Skew tolerance defined. | Policy-defined; no fixed expected outcome yet | GAP: needs fixture. Blocker: D5 (clock-skew tolerance undecided, `spec/verifier-outcomes.md:26`). |
| AC-070 | T10 | Reason code must not reveal witness detail. | Verifier returns an error for a hidden witness mismatch. | Reason code from public set only | GAP: needs fixture. Blocker: D5 (public error-detail policy, `spec/verifier-outcomes.md:13`). |
| AC-071 | T10 | Repeated threshold queries from one verifier. | Multiple thresholds probed on one holder. | Policy-defined tier response; probing rate-limited | GAP: needs fixture. Blocker: D5 and D2 (threshold tiers, `spec/protocol.md:99`). |
| AC-072 | T11 | Dependency with unknown provenance enters a build. | Dependency lacks pin or SBOM entry. | Build or distribution step fails (PROPOSED) | GAP: needs fixture or CI check. Blocker: D3 and owner license decision. No runtime exists on main. |
| AC-073 | T12 | Verifier accepts a claim while completeness mechanism is unresolved. | Claim issued without authenticated complete set. | Must not be described as complete (`spec/protocol.md:44`); verifier VALID not permitted | GAP: needs fixture. Blocker: D1. Overlaps RF-01. |
| AC-074 | T13 | Unsupported status coerced to true by a consumer. | Consumer treats UNSUPPORTED as pass. | Consumer behavior must not authorize claim (`spec/verifier-outcomes.md:13`) | GAP: needs consumer-side fixture. Blocker: owner decision on consumer SDK scope (not covered by D1 to D5 in `PLAN.md:30-34`); RF-03 notes the missing error table. |
| AC-075 | T14 | Many distinct identities, each with a legitimately issued authorization, submit coordinated ratings for eligible events (Sybil ring). | Verifier sees only valid individual presentations; no identity linkage. | No Sybil-specific status defined; must not be described as detected or resisted (`spec/protocol.md:9`). | GAP: needs fixture or explicit out-of-scope statement. Blocker: D2 (issuer anti-abuse basis) and D5 (linkage policy). Mock-only if built. |

## Coverage summary

- Existing fixture coverage: AC-001 to AC-058 (58 cases) map to existing fixture ids. Each id above was checked against `tests/fixtures/` (see verification note below).
- GAP cases: AC-059 to AC-075 (17 cases). Gaps cluster on D1 (completeness), D2 (issuer admission, trust material), D3 (proof and signature) and D5 (revocation, clock skew, leakage, challenge lifetime).
- Reason codes with no fixture at all: INCOMPLETE_SNAPSHOT, INVALID_SIGNATURE, INVALID_PROOF, INVALID_ELIGIBILITY, REVOKED_CREDENTIAL, TRUST_DATA_UNAVAILABLE, INDETERMINATE status (schema-only), AGGREGATE_MISMATCH (schema enum only).

Verification note: fixture ids in this table are checked against `tests/fixtures/` by a manual one-off script run during review (not a committed check). `tools/validate_docs.py` verifies links and the Mermaid diagram keyword only; it does not verify fixture ids, expected outcomes or Mermaid syntax. Treat those as a test gap until a committed check exists. Cases AC-029 (VALID on arithmetic-only input), AC-032 (empty set reason) and AC-038 (revocation reason) carry open questions recorded as RF-01, RF-05 and RF-08 in `security/review-findings.md`.
