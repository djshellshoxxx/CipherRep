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
