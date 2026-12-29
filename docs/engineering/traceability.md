# Machine-readable specification traceability

Part of the [Circuit Drift Labs](https://djshellshoxxx.github.io/circuitdriftlabs/) CipherRep portfolio ([All public projects](https://djshellshoxxx.github.io/circuitdriftlabs/#projects)).

> **Status:** **PROVISIONAL, noncryptographic draft v0.** Nothing in the traceability registries promotes any specification clause to normative or resolves any owner decision gate (`D1`–`D5`, `OD-*`, `B*`). Meta-schemas reject `stability: "normative"` until an accepted ADR explicitly changes them.

## Purpose

Track active specification clauses and accepted product-policy ADRs in machine-readable JSON registries under [`spec/schemas/registry/`](../../spec/schemas/registry/) so CI detects drift between:

1. **Specification clauses** (`spec/*.md`, `docs/adr/0007..0009-*.md`) — verified by file path and 1-based line range.
2. **Trust assumptions** (`TA-01`..`TA-10`) — explicit role boundaries, failure impacts, and residual risks.
3. **Executable conformance coverage** — profiles and fixture IDs under `tests/fixtures/`.
4. **Rust domain/verifier/SDK enforcement modules** — concrete file paths under `crates/`.
5. **Open owner decisions** — cross-checked against [`docs/decision-register.md`](../decision-register.md) (`D1`–`D5`), [`docs/owner-decisions.md`](../owner-decisions.md) (`OD-*`), and `spec/schemas/` (`B*`).

## Registry and meta-schema layout

| Artifact | Meta-schema | Role |
|---|---|---|
| [`spec/schemas/registry/requirements.v0.json`](../../spec/schemas/registry/requirements.v0.json) | [`requirements.schema.json`](../../spec/schemas/meta/requirements.schema.json) | Traced spec/ADR clauses, modality, enforcement status, blocking decisions, and trust-assumption links |
| [`spec/schemas/registry/trust-assumptions.v0.json`](../../spec/schemas/registry/trust-assumptions.v0.json) | [`trust-assumptions.schema.json`](../../spec/schemas/meta/trust-assumptions.schema.json) | Role-scoped trust assumptions (`TA-*`), failure impacts, and mitigation status |
| [`spec/schemas/registry/traceability.v0.json`](../../spec/schemas/registry/traceability.v0.json) | [`traceability.schema.json`](../../spec/schemas/meta/traceability.schema.json) | 1-to-1 bijection mapping every `REQ-*` ID to conformance profiles, fixtures, Rust modules, and blocking decisions |

## Verification commands

Both checks run in [`.github/workflows/docs-validation.yml`](../../.github/workflows/docs-validation.yml):

```sh
# Stdlib-only semantic & cross-reference checker (fail closed)
python3 -I tools/check_traceability.py

# Mutation regression unit tests (19 planted-violation checks)
python3 -I tools/test_check_traceability.py

# Draft 2020-12 JSON Schema meta-validation (pinned venv from tools/requirements.txt)
/path/to/venv/bin/python -I tools/validate_schemas.py
/path/to/venv/bin/python -I tools/validate_schemas.py --selftest
```

## Maintenance rules

1. Keep `stability` set to `"provisional"` or `"proposed"`. Never promote an entry to `"normative"` without an accepted owner ADR.
2. When adding a conformance profile (such as `P13-claim-scope`) or resolving a spec clause, update `requirements.v0.json` and `traceability.v0.json` in the same change and re-run `tools/check_traceability.py` and `tools/validate_schemas.py`.
3. Every `implemented_mock` requirement must cite at least one existing fixture ID and at least one existing Rust module under `crates/`. Every `blocked`, `out_of_scope_crypto`, or `partially_implemented_mock` requirement must cite at least one valid open decision ID matching its traceability link.

## Related documents

- [Repository map](../REPO_MAP.md)
- [Specification status matrix](../spec-status-matrix.md)
- [Owner decision register](../owner-decisions.md)
- [Machine-readable registries (`spec/schemas/README.md`)](../../spec/schemas/README.md)
