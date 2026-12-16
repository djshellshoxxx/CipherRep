# Language-neutral conformance fixture contract — draft

Each fixture SHOULD be represented in a deterministic machine-readable format with these logical members:

```json
{
  "fixture_version": "0.1",
  "fixture_id": "arithmetic-threshold-equality",
  "profile": "R0-arithmetic",
  "input": {"ratings": [90, 90], "threshold": 90, "minimum_count": 2},
  "expected": {"status": "VALID"},
  "notes": "Arithmetic-only fixture; not a cryptographic proof"
}
```

Required suites: arithmetic boundaries; malformed messages; unknown versions; unknown critical fields; invalid transitions; policy mismatches; replay and expiry; revoked credentials; incomplete sets; altered ciphertexts; proof binding; cross-language canonical bytes once D4 is decided.

Fixture files MUST clearly distinguish arithmetic/mock fixtures from cryptographic conformance. A reference verifier MUST NOT accept mock fixtures as actual proofs.

## Fixture inventory (mock/noncryptographic; counts from `tests/fixtures/`)

| profile | directory | fixtures before | added (fixture_version 0.2) | total |
|---|---|---|---|---|
| R0-arithmetic | `arithmetic/` | 14 | 7 | 21 |
| P06-version-gate | `version-gate/` | 15 | 6 | 21 |
| P05-lifecycle | `lifecycle/` | 18 | 6 | 24 |
| P02-policy-binding | `policy/` | 15 | 6 | 21 |
| P02-freshness | `freshness/` | 16 | 5 | 21 |
| **all** | | **78** | **30** | **108** |
