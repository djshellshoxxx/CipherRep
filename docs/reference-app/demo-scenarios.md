# Demo scenarios (PROPOSED)

> **MATURITY: PLAN-ONLY.** Every row is a PROPOSED demo scenario. Every input is **MOCK**: synthetic integers, opaque identifiers and integer-second times taken from `tests/fixtures/`. No real ratings, no personal data, no keys, no signatures, no proofs. A row that cites a fixture shows what the existing noncryptographic evaluators return for that fixture. It is not a cryptographic verification result.

## How to read this table

- **Expected** lists the verifier status and reason from the vocabulary in [spec/verifier-outcomes.md](../../spec/verifier-outcomes.md). Reasons marked PROVISIONAL are listed in that file's "Provisional additions" section and are not yet reviewed.
- **Fixture** cites the `fixture_id` of an existing file in [tests/fixtures](../../tests/fixtures). The id is also the file name without `.json`. Expected values were checked against each fixture's `expected` block.
- `CONTINUE` is a fixture-only gate status. It is not a verifier outcome and authorizes nothing. Lifecycle fixtures DS-015, DS-018 and DS-019 return `CONTINUE` plus a `final_state`. Lifecycle fixtures DS-016 and DS-017 return `INVALID` with a reason. Lifecycle results print under `lifecycle_gate`, never under `status` (see [architecture.md](architecture.md), section 5.1, rule 7).
- **GAP** means no existing fixture covers the scenario. The blocking decision is named. A GAP row must not be shown as passing. GAP reasons are taken from the suggested reason list in [spec/verifier-outcomes.md](../../spec/verifier-outcomes.md) (line 11), except where the row says otherwise.
- Arithmetic `VALID` in a fixture means only that the R0 threshold check passes. The app prints this as `arithmetic_gate: PASS` (PROPOSED field), never as `status`. A full verifier `VALID` also needs authenticated inputs and cryptographic checks, which are blocked by D3 and D4. See [architecture.md](architecture.md).

## Scenario table

| ID | Scenario | Mock inputs (synthetic) | Expected status / reason | Fixture | Notes |
|---|---|---|---|---|---|
| DS-001 | Threshold met (boundary) | 20 ratings all 90; T=90; M=20 (sum 1800, count 20) | App: `arithmetic_gate: PASS` (PROPOSED field); arithmetic only, no verifier `status` printed. (The fixture stores bare `VALID`; see Notes.) | `arithmetic-spec-pass-1800-of-20` | Fixture stores bare `VALID` as historical evidence. The app must not print `VALID` in `status` on the arithmetic-only path (architecture.md, rule 6). Not a proof. |
| DS-002 | Threshold not met (one point short) | 19 ratings of 90 and one of 89; T=90; M=20 (sum 1799) | INVALID / POLICY_MISMATCH | `arithmetic-spec-fail-1799-of-20` | Reason is PROVISIONAL: `POLICY_MISMATCH` is on the suggested list in `verifier-outcomes.md`; no spec line maps threshold failure to it. |
| DS-003 | Minimum count not met | one rating of 100; T=90; M=20 | INVALID / POLICY_MISMATCH | `arithmetic-min-count-not-met` | Same PROVISIONAL reason as DS-002. |
| DS-004 | Empty set | zero ratings; T=0; M=1 | INVALID / POLICY_MISMATCH | `arithmetic-empty-set-fails` | Follows from N >= M with M >= 1 (spec/reputation-arithmetic-v0.md:5,8). The reason is PROVISIONAL. |
| DS-005 | Stale snapshot | snapshot older than `max_snapshot_age` | STALE / STALE_SNAPSHOT | `fresh-snapshot-too-old` | Snapshot age check runs after presentation expiry. |
| DS-006 | Expired presentation | `now` equals `expires_at` (half-open window) | STALE / EXPIRED_PRESENTATION | `fresh-expiry-boundary-expired` | Validity window is `[issued_at, expires_at)`. |
| DS-007 | Replayed challenge | challenge id already in verifier's seen list | INVALID / REPLAYED_CHALLENGE | `fresh-replayed-challenge` | REPLAYED_CHALLENGE is PROVISIONAL. Challenge store lifetime is undecided. |
| DS-008 | Presentation dated in the future | `issued_at` after verifier `now` | INVALID / NOT_YET_VALID | `fresh-not-yet-valid` | NOT_YET_VALID is PROVISIONAL. Clock-skew tolerance is undecided. |
| DS-009 | Unsupported version, higher major | local major 1; message major 2 | UNSUPPORTED / UNSUPPORTED_VERSION | `gate-unknown-major-higher` | Exact-major matching is a PROVISIONAL reading. |
| DS-010 | Unsupported version, lower major (no downgrade) | local major 1; message major below local | UNSUPPORTED / UNSUPPORTED_VERSION | `gate-unknown-major-lower-no-downgrade` | Downgrade is rejected. |
| DS-011 | Unknown critical field | message `critical` lists a field the verifier does not know | UNSUPPORTED / UNSUPPORTED_CRITICAL_FIELD | `gate-unknown-critical-field` | UNSUPPORTED_CRITICAL_FIELD is PROVISIONAL. |
| DS-012 | Unsupported suite | presentation `suite_id` not in verifier allow-list | UNSUPPORTED / UNSUPPORTED_SUITE | `policy-suite-not-allowed` | Suite identifiers are mock strings. The suite is not chosen (D3). |
| DS-013 | Policy mismatch (policy id) | presentation `policy_id` differs from verifier-selected id | INVALID / POLICY_MISMATCH | `policy-id-mismatch` | Verifier-selected value is trusted, user-supplied value is not. |
| DS-014 | Audience mismatch | presentation `audience_id` differs from verifier's | INVALID / AUDIENCE_MISMATCH | `policy-audience-mismatch` | Identifiers are compared exactly. |
| DS-015 | Authorization issued then revoked | events `issued`, `revoked` on `authorization` machine | CONTINUE (fixture-only gate, not a verifier outcome; final_state `revoked`); verifier mapping GAP | `life-auth-issue-revoke` | The lifecycle gate accepts the edge. No verifier-level revocation status exists. See GAP-R. |
| DS-016 | Revoke after expiry is refused | events `issued`, `expired`, `revoked` | INVALID / INVALID_TRANSITION (printed under `lifecycle_gate`) | `life-auth-expire-then-revoke` | INVALID_TRANSITION is PROVISIONAL. Terminal states absorb events. |
| DS-017 | Authorization consumed twice | events `issued`, `consumed`, `consumed` | INVALID / DUPLICATE_AUTHORIZATION (printed under `lifecycle_gate`) | `life-auth-double-consume` | DUPLICATE_AUTHORIZATION is PROVISIONAL. |
| DS-018 | Authorization expires unused | events `issued`, `expired` | CONTINUE (fixture-only gate, not a verifier outcome; final_state `expired`); verifier mapping GAP | `life-auth-issue-expire` | Expired authorization is not the same as an expired presentation (DS-006). No mapping exists. |
| DS-019 | Included contribution later revoked | events `validated`, `included`, `revoked` on `contribution` machine | CONTINUE (fixture-only gate, not a verifier outcome; final_state `revoked`); verifier mapping GAP | `life-contrib-included-revoked` | Revocation policy is D5. Snapshot governance is undecided. |
| DS-020 | Rating out of range | two ratings, 101 and 90; T=50; M=1 | INVALID / INVALID_ENCODING | `arithmetic-rating-out-of-range-high` | Ratings are integers in [0, 100]. |
| DS-021 | Omitted rating (incomplete snapshot) | eligible set missing one rating (no mock input yet) | GAP: INCOMPLETE_SNAPSHOT (suggested reason, no status mapping in spec) | (none) | Blocked by D1 (complete eligible set). Mock cannot detect omission without a defined completeness rule. |
| DS-022 | Credential revoked | presentation referencing a revoked credential | GAP: REVOKED_CREDENTIAL (spec suggested list, verifier-outcomes.md:11) | (none) | Blocked by D5 (revocation policy). The revocation trust source is listed as an open owner question in [tests/README.md](../../tests/README.md). |
| DS-023 | Invalid signature or proof | tampered signature or proof bytes | GAP: INVALID_SIGNATURE / INVALID_PROOF (spec suggested list) | (none) | Blocked by D3 and D4. Mock output may not stand in for this check. |
| DS-024 | Aggregate does not match committed set | encrypted sum inconsistent with snapshot root | GAP: AGGREGATE_MISMATCH (spec suggested list) | (none) | Blocked by D1 and D3. |
| DS-025 | Trust data unavailable | verifier has no issuer key or snapshot | GAP: INDETERMINATE / TRUST_DATA_UNAVAILABLE (spec suggested list, verifier-outcomes.md:11) | (none) | Blocked by D2 (trust and custodian deployment). Must not be coerced to VALID or INVALID. |

## GAP register

| GAP | Scenario | Blocking decision | Why no fixture yet |
|---|---|---|---|
| GAP-R | DS-015, DS-018, DS-019, DS-022 | D5 (revocation and freshness policy) | No revocation status or revocation trust source is defined. Lifecycle fixtures stop at CONTINUE. |
| GAP-C | DS-023, DS-024 | D3 (suite), D4 (canonical bytes) | Mock output must not claim cryptographic checks. |
| GAP-D | DS-021 | D1 (complete eligible set) | Omission detection needs a defined completeness mechanism. |
| GAP-T | DS-025 | D2 (trust model) | Trust roots and custodian behavior are undecided. |

## Coverage check

| Required scenario class | Covered by |
|---|---|
| Threshold met | DS-001 |
| Threshold not met | DS-002, DS-003 |
| Empty set | DS-004 |
| Stale | DS-005, DS-006 |
| Replayed | DS-007 |
| Unsupported version | DS-009, DS-010 |
| Revoked or expired lifecycle path | DS-015, DS-018, DS-019 (CONTINUE plus `final_state`); DS-016, DS-017 (INVALID). Fixture level only; verifier mapping is GAP-R. |
| Policy binding (DS-012 `UNSUPPORTED_SUITE`, DS-013 `POLICY_MISMATCH`, DS-014 `AUDIENCE_MISMATCH`) | DS-012, DS-013, DS-014 |

Verification of this table is manual and one-off. It is not part of `tools/validate_docs.py`. Re-run after any fixture change.

Scope of the manual check: each `fixture_id` exists exactly once under `tests/fixtures/`, and its `expected.status` and `expected.reason` match the row. Lifecycle rows (`CONTINUE`) are compared on `expected.status` only. Their `final_state` is checked by reading the fixture by hand. The check does not compare inputs, so mock-input text is reviewed by hand too.
