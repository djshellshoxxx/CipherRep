# Interoperability test suite (planned)

Golden canonical-byte vectors, positive and negative verification fixtures, malformed input cases, cross-language consistency tests, and attack regression cases. See [conformance plan](../spec/conformance.md).

## Current contents (P08)

- `fixtures/schema/fixture-v0.1.schema.json` — draft fixture schema; `kind` marks arithmetic/mock fixtures, which are never cryptographic conformance.
- `fixtures/arithmetic/*.json` — R0 arithmetic boundary and malformed-input fixtures, derived from [R0 arithmetic](../spec/reputation-arithmetic-v0.md).
- Run `python3 tools/check_fixtures.py` (schema check + noncryptographic mock evaluator). Out-of-domain input uses `INVALID`/`INVALID_ENCODING` and failed thresholds use `INVALID`/`POLICY_MISMATCH`; these reason mappings are provisional until the error taxonomy is finalized.
