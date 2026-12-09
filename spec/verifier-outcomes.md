# Verifier outcomes and fail-closed behavior — draft

A verifier returns exactly one primary status:

- **VALID:** cryptographic verification, trusted policy, authenticated snapshot, freshness and replay-context checks all pass.
- **INVALID:** a well-supported protocol instance violates a check.
- **UNSUPPORTED:** required version, suite, critical extension or policy feature is unknown.
- **STALE:** proof or required trust/snapshot material is outside accepted freshness bounds.
- **INDETERMINATE:** required trusted information is unavailable, not proven false.

Suggested reason codes: INVALID_ENCODING, INVALID_SIGNATURE, INVALID_PROOF, INVALID_ELIGIBILITY, DUPLICATE_AUTHORIZATION, AGGREGATE_MISMATCH, INCOMPLETE_SNAPSHOT, POLICY_MISMATCH, AUDIENCE_MISMATCH, EXPIRED_PRESENTATION, REVOKED_CREDENTIAL, UNSUPPORTED_VERSION, UNSUPPORTED_SUITE, STALE_SNAPSHOT, TRUST_DATA_UNAVAILABLE.

Only VALID authorizes a positive reputation claim. UNSUPPORTED, STALE and INDETERMINATE MUST NOT be coerced to true. Reason codes must not reveal private witness information; exact public error detail policy is a future decision.

## Provisional additions from P02/P05/P06 fixtures (draft, unreviewed)

These reason codes and mappings are exercised by `tests/fixtures/` and remain provisional until reviewed:

- `UNSUPPORTED_CRITICAL_FIELD` (outcome UNSUPPORTED): a critical field is not understood.
- `INVALID_TRANSITION` (INVALID): a lifecycle event is not an edge of the applicable state machine.
- `NOT_YET_VALID` (INVALID): a presentation or snapshot is dated after the verifier's current time.
- `REPLAYED_CHALLENGE` (INVALID): the challenge was already accepted by this verifier.
- `EXPIRED_PRESENTATION` and `STALE_SNAPSHOT` map to the STALE outcome; `AUDIENCE_MISMATCH` and `POLICY_MISMATCH` map to INVALID; `UNSUPPORTED_SUITE` maps to UNSUPPORTED.
- Provisional check precedence: encoding, version, critical fields, suite allow-list, domain, policy, audience, not-yet-valid, presentation expiry, snapshot age, replay.
- Fixture-only status `CONTINUE` means "this gate did not reject; later checks pending". It is not a verifier outcome and MUST NOT authorize a claim.
- Clock-skew tolerance is undecided and not modelled.
