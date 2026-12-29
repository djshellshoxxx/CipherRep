# Machine-readable registries (spec/schemas)

Status: **PROVISIONAL, draft v0.** Nothing in this directory is normative. Every
fact here is derived from the draft specs in `spec/` and the mock fixtures in
`tests/fixtures/`; decisions that are not yet taken are marked `decision_pending`
with a `B<n>` (blocker, see the lane B record) or `D<n>` (gate, see `PLAN.md`) id.

## Layout

```
spec/schemas/
  README.md                                  this file
  meta/
    registry-outcomes.schema.json            meta-schema for registry/outcomes.v0.json
    state-machine.schema.json                meta-schema for registry/state-machines.v0.json
    requirements.schema.json                 meta-schema for registry/requirements.v0.json
    trust-assumptions.schema.json            meta-schema for registry/trust-assumptions.v0.json
    traceability.schema.json                 meta-schema for registry/traceability.v0.json
  registry/
    outcomes.v0.json                         verifier statuses, fixture-only CONTINUE, 20 candidate reason codes, name/category conflicts
    state-machines.v0.json                   authorization + contribution (simulated), snapshot + presentation (skeletons)
    requirements.v0.json                     active spec/ADR clause inventory, enforcement status, trust assumptions, blocking decisions
    trust-assumptions.v0.json                role-scoped trust assumptions (TA-*) and failure impacts
    traceability.v0.json                     1-to-1 bijection mapping requirements to profiles, fixtures, Rust modules, and open decisions
  profiles/
    <profile>.input.schema.json              one per mock profile (R0-arithmetic, P06-version-gate, P05-lifecycle,
                                             P02-policy-binding, P02-freshness): well-formed input shape, PROVISIONAL
  records/
    <record>.skeleton.schema.json           spec/message-contracts.md logical records: member names only,
                                             every member untyped with x-blocked (Authorization, EncryptedContribution,
                                             AggregateSnapshot, ReputationPresentation, credential = RatingCredential)
```

### Profile input schemas (fixture-level, not wire)

Each `profiles/*.input.schema.json` describes the WELL-FORMED shape of the `input` object
of that profile's fixtures. Fixtures with `expected.reason` `INVALID_ENCODING` are malformed
by definition, so the validator asserts they FAIL the schema and every other fixture PASSES it.
A schema that accepts a malformed fixture is "too loose" (finding); a schema that rejects a
well-formed fixture is "too strict" (finding). Fixture files are never edited to fit a schema.

Cross-property rules JSON Schema 2020-12 cannot express run as `SEMANTIC_RULES` in
`tools/validate_schemas.py` after schema validation. Currently: P02-freshness
`presentation.expires_at > presentation.issued_at` (`spec/identifiers-and-policy.md:11`,
half-open `[issued_at, expires_at)`). No INVALID_ENCODING fixture is left unchecked.

Time members (`now`, `issued_at`, `expires_at`, `snapshot_time`, `max_snapshot_age`) are integer
seconds as a FIXTURE-ONLY stand-in, not a normative time encoding (time encoding is D4/D5,
`spec/identifiers-and-policy.md:11`, blocker B5). Do not read the `integer` type as a wire choice.

Other known limits (not fixture-tested, so not checked): JSON Schema `integer` accepts `90.0`
(B26, canonical integers are D4); time minimum `0` is a stand-in (B5); `critical` is
fixture-only, no spec record defines it (B2); `machine` and `events` enums must equal the
provisional registry machines and event tokens (checked). `snapshot` is rejected as an
undecided machine.

### Record skeletons (names only, blocked)

`records/*.skeleton.schema.json` carry the member names of `spec/message-contracts.md:7-13`
(the validator parses that table and fails on any member drift). No member has a `type`, bound,
format, enum or pattern: the validator rejects any such key. Each member carries `x-blocked`
naming its decision (D1, D3, D4, B1, B2, B4-B8, or `UNASSIGNED` where the spec is silent, e.g.
`one_use_scope`). Crypto fields (commitments, ciphertexts, nullifiers, proofs, signatures,
evidence) are not typed here. The file `credential.skeleton.schema.json` covers the spec's
`RatingCredential`; the spec has no record named `Credential`.

Validation and cross-checking: `tools/validate_schemas.py` (see below).

Each registry and meta-schema declares `$schema` (Draft 2020-12) and an `$id` under
`https://circuitdriftlabs.invalid/cipherrep/schemas/v0/<path>` (check 2b). The fixture
schema uses the same host and `/cipherrep/` prefix but a different path
(`https://circuitdriftlabs.invalid/cipherrep/fixture-v0.1.schema.json`); it is not
migrated here.

## Stability classes

| class | meaning |
|---|---|
| `normative` | Rejected by both meta-schemas (`enum` is `provisional`, `proposed`). Nothing is normative until an ADR is accepted and the meta-schemas are changed in the same reviewed change. |
| `provisional` | Stated in a draft spec, or fixed by the executable fixtures, but unreviewed. Labelled PROVISIONAL. |
| `proposed` | Derived by analysis or only mentioned in a non-authoritative place (e.g. `error-codes.md` draft categories). Needs a decision before use. |

A status `undecided` on a state machine means a skeleton: states are named in
prose only, and `initial`, `events`, `edges`, `terminal` are `null`. The simulator
does not run undecided machines.

## What the registries say

- `outcomes.v0.json` `statuses`: VALID, INVALID, UNSUPPORTED, STALE, INDETERMINATE
  (from `spec/verifier-outcomes.md:3-9`). `CONTINUE` is in `fixture_only_statuses`,
  not in the outcome set: it is a gate result, not an outcome, and must not authorize a claim.
- `reasons`: 20 candidate codes. `status` is the outcome the spec states
  explicitly (or null). `proposed_status` is a fixture- or analysis-backed proposal
  and is never treated as the spec's mapping. `fixtures_using` is computed
  from `tests/fixtures`; the validator fails if it drifts.
- `aliases_conflicts`: name and meaning conflicts (e.g. `REVOKED` vs
  `REVOKED_CREDENTIAL`; `INDETERMINATE` as status vs reason category; overloaded
  `INVALID_ENCODING` / `POLICY_MISMATCH`; `INVALID_TRANSITION` vs `INVALID_ENCODING`
  for unknown events). These are recorded with `resolution` `UNRESOLVED` or
  `UNRESOLVED_PROPOSAL`. They are not resolved silently.
- `state-machines.v0.json`: `authorization` (created, issued, consumed, expired,
  revoked) and `contribution` (submitted, validated, included, rejected, superseded,
  revoked) are PROVISIONAL and mirror the mermaid diagrams in
  `spec/protocol-state-machines.md:17-38`. `repeat_policy` and `transition_failures`
  are PROVISIONAL (repeat semantics, B13). `snapshot` and `presentation` are skeletons.

## Validator: tools/validate_schemas.py

Setup (venv outside the repo; versions are pinned in `tools/requirements.txt`):

```
python3 -m venv /path/outside/repo/venv
/path/outside/repo/venv/bin/pip install -r tools/requirements.txt
/path/outside/repo/venv/bin/python -I tools/validate_schemas.py [--strict] [--root DIR]
/path/outside/repo/venv/bin/python -I tools/validate_schemas.py --selftest   # mutation regression cases
```

Checks: (0) the installed `jsonschema` equals the exact `jsonschema==` pin in
`tools/requirements.txt` (mismatch is a finding); (1) every `*.schema.json` is a valid
Draft 2020-12 schema; (2) the registries validate against their meta-schemas (a registry
that fails this is not semantically checked, so no traceback; findings only); (3) the spec's status set, suggested
codes and explicit outcome mappings match the registry. Proposals (`proposed_status`) live
only in the registry: the validator requires a failure status, never `VALID`, and does not
pin any proposal in code (the `TRUST_DATA_UNAVAILABLE` -> `INDETERMINATE` inference is
PROVISIONAL until B9c is decided); (4) every status/reason in
fixture expectations is in the registry, with a matching mapping where one is stated,
and `fixtures_using` is current; (5) a table-driven simulator replays every
`P05-lifecycle` fixture against `state-machines.v0.json`; (6) machine edges, states,
initial and terminal sets match the mermaid diagrams, and terminal states are exactly
the states with no outgoing edge. Exit status is 1 on any finding.

Uncovered profiles (`R0-arithmetic`, `P02-policy-binding`, `P02-freshness`,
`P06-version-gate`) are listed but do not fail, unless `--strict` is given.

The simulator is independent of `tools/check_fixtures.*` and does not read it.

## How to add an entry

1. Cite the spec line (`spec/...md:<line>`) or the fixture path for each fact.
2. Add a reason to `outcomes.v0.json`. Put a mapping in `status` only if the spec states one;
   otherwise set `status: null`, add a `proposed_status` and a `decision_pending` id.
3. Run the validator. It will report `fixtures_using` drift; update the list from
   the computed value, not by hand.
4. For a machine, add edges that appear in the mermaid diagram. A new edge that
   is not in the diagram fails the validator. Change the diagram in the same
   (reviewed) change if the spec itself is updated.
5. Keep `stability` at `provisional` or `proposed`. The meta-schemas reject `normative`;
   promotion needs an accepted ADR (see `docs/decision-register.md`) and a reviewed
   meta-schema change. Machines with `status: provisional` must carry `stability: provisional`.

## Blocked (cannot be written as final schemas yet)

- **D3 (crypto suite):** suite id format, suite registry, all commitment, ciphertext,
  nullifier, proof, signature and public-input field types (lane B items B7, B8).
- **D4 (canonical wire encoding):** identifier byte form and lengths (B4), time
  encoding (B5), canonical integers (B26), signature preimages.
- **D5 (privacy policy):** public count and issuer leakage, presentation unlinkability,
  and therefore the public error-detail policy (verifier-outcomes.md:13).
- **D1 (completeness)**, which decides `AGGREGATE_MISMATCH` and `INCOMPLETE_SNAPSHOT` semantics and the N bound (B6, B9b).
- **Spec decisions:** version representation and the `critical` extension member (B1, B2);
  no record defines field types or bounds (B3); snapshot and presentation edges and
  the presentation-to-outcome mapping (B15); SDK error model (B23, `sdk/API_SPEC.md:11`).

Typed record-level schemas are not written yet. Only the member-name skeletons under
`records/` exist; they become typed once B1-B7 (and D1, D3, D4) are decided.
