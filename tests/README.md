# Interoperability test suite (planned)

Golden canonical-byte vectors, positive and negative verification fixtures, malformed input cases, cross-language consistency tests, and attack regression cases. See [conformance plan](../spec/conformance.md).

## Current contents (P08)

- `fixtures/schema/fixture-v0.1.schema.json` — draft fixture schema; `kind` marks arithmetic/mock fixtures, which are never cryptographic conformance.
- `fixtures/arithmetic/*.json` — R0 arithmetic boundary and malformed-input fixtures, derived from [R0 arithmetic](../spec/reputation-arithmetic-v0.md).
- Run `python3 tools/check_fixtures.py` (schema check + noncryptographic mock evaluator). Out-of-domain input uses `INVALID`/`INVALID_ENCODING` and failed thresholds use `INVALID`/`POLICY_MISMATCH`; these reason mappings are provisional until the error taxonomy is finalized.

### P06 version gate and second evaluator

- `fixtures/version-gate/*.json` — version/critical-field gate fixtures (profile `P06-version-gate`). `CONTINUE` means the gate did not reject and later checks are pending; it is **not** a verifier outcome and never authorizes a claim. The reason code `UNSUPPORTED_CRITICAL_FIELD` is provisional (not yet in `spec/verifier-outcomes.md`). The gate currently pins exact-major matching and checks version before critical fields; these are provisional readings of `spec/versioning-and-compatibility.md`, which is still a thin draft.
- `node tools/check_fixtures.mjs` is an independent second implementation. Agreement of the Python and Node evaluators on all fixtures is the first cross-language check (M3 requires real verifier adapters, not mocks).
- Fixture format rule: integers MUST NOT be written with fraction or exponent notation (`90.0`), because JSON parsers disagree on whether that is an integer; `tools/check_fixtures.py` rejects it.

### P05 lifecycle fixtures

- `fixtures/lifecycle/*.json` (profile `P05-lifecycle`, kind `lifecycle-mock`) replay a list of states through the `authorization` or `contribution` machine from [lifecycle contracts](../spec/lifecycle-contracts.md). `expected.final_state` is asserted on accepted sequences. `CONTINUE` is not a verifier outcome.
- Provisional readings: terminal states are `consumed`, `expired`, `revoked` (authorization) and `rejected`, `superseded`, `revoked` (contribution); `submitted` may not go directly to `rejected` and a repeated state is not an edge (idempotency policy undecided). Reason codes `INVALID_TRANSITION` (new) and `DUPLICATE_AUTHORIZATION` (existing). The snapshot and presentation machines are not yet covered. `spec/protocol-state-machines.md` (diagram) and `spec/lifecycle-contracts.md` differ on edges such as `Issued -> Rejected`; this must be reconciled in the spec.

### P02 policy-binding fixtures

- `fixtures/policy/*.json` (profile `P02-policy-binding`, kind `policy-binding-mock`) check that a presentation's `policy_id`, `domain_id`, `suite_id` and `audience_id` match the **verifier-selected** values from [identifiers and policy](../spec/identifiers-and-policy.md). Identifiers are opaque: compared exactly, with no case, whitespace or Unicode normalization. A user-supplied policy id is never trusted by itself.
- Provisional check order: encoding, suite allow-list, domain, policy, audience. New reason codes `UNSUPPORTED_SUITE` and `AUDIENCE_MISMATCH` already exist in `spec/verifier-outcomes.md`. Identifier byte lengths and wire form remain undecided (D4); fixtures use ASCII/Unicode strings only as stand-ins.
- The integer-notation lint now inspects parsed values (flags `90.0`, `9e1`), replacing an earlier regex that falsely matched `\u00e9`.

### P02 freshness and replay fixtures

- `fixtures/freshness/*.json` (profile `P02-freshness`, kind `freshness-mock`) cover presentation validity `[issued_at, expires_at)`, snapshot age (`now - snapshot_time <= max_snapshot_age` is accepted), future-dated material, and replayed challenges. Times are integer seconds as a stand-in; the real time encoding is undecided (D4).
- Provisional check order: encoding, not-yet-valid, presentation expiry, snapshot staleness, replay. Expired presentation and stale snapshot map to the `STALE` outcome (`EXPIRED_PRESENTATION`, `STALE_SNAPSHOT`); future-dated material and replay map to `INVALID` with new provisional reason codes `NOT_YET_VALID` and `REPLAYED_CHALLENGE`. Clock-skew tolerance is not modelled and must be decided.
- Caveat: both evaluators were written by the same author from the same reading of the spec, so agreement shows consistency, not correctness. Independent review of the provisional semantics is still needed.
