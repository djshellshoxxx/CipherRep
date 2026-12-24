# Reference app architecture (PROPOSED)

> **MATURITY: PLAN-ONLY.** This document proposes how a CLI and library reference application could sit on the existing Rust crates and SDK contract operations. This is the original plan text. Every component described here is PROPOSED. Every output of a mock component is labelled **MOCK**. No cryptography is selected or implemented here.

**Current state:** the noncryptographic web studio in [apps/refapp-web](../../apps/refapp-web/README.md) now exists and runs on the `cipherrep-wasm` binding, within the scope accepted in [ADR-0011](../adr/0011-rust-wasm-binding.md). The repository also holds the [cipherrep-refapp](../../crates/cipherrep-refapp) CLI crate and C, Python and Go bindings. Where the text below says no application or binding exists, it is historical.

## 1. Purpose and boundary

The reference app is a noncryptographic demonstration surface. It would:

1. Load a local policy and a fixture-shaped input summary.
2. Run the existing R0 arithmetic, version gate, policy-binding, freshness and lifecycle checks.
3. Print a status and reason from the [verifier outcome vocabulary](../../spec/verifier-outcomes.md), always labelled MOCK. Lifecycle gate results are not verifier outcomes. They print under a separate field (`lifecycle_gate`, PROPOSED) and never under `status` (see section 5.1, rule 7).

It would not create, sign, encrypt, prove or verify anything cryptographic. It is a demo of the **logic** of the protocol, not of its security.

## 2. Existing building blocks (verified on this branch)

| Building block | Exists today | Source | Role for the app |
|---|---|---|---|
| `cipherrep-types` | Yes | `crates/cipherrep-types` | Status and reason vocabulary (contract layer). |
| `cipherrep-reputation` | Yes | `crates/cipherrep-reputation` | Exact integer R0 threshold arithmetic. |
| `cipherrep-verifier` | Yes | `crates/cipherrep-verifier` | Version gate, policy binding, freshness and replay checks. `ChallengeStore` is injected. |
| `cipherrep-lifecycle` | Yes | `crates/cipherrep-lifecycle` | Authorization and contribution state machines as data tables. |
| `cipherrep-conformance` | Yes | `crates/cipherrep-conformance` | Independent evaluator over `tests/fixtures`. Tooling layer. |
| `tools/check_fixtures.py`, `tools/check_fixtures.mjs` | Yes | `tools/` | Python and Node fixture evaluators. |
| `tools/compare_evaluators.py` | Yes | `tools/` | Compares Python and Node (and optionally Rust) evaluator results. |
| `sdk/contracts/contract.v0.json` | Yes (CONTRACT-ONLY) | `sdk/contracts/` | Operation list used as the app's API naming. |
| Binding code for any SDK target | Historical: none when planned. Now C, Python, Go and WASM | [sdk](../../sdk/README.md), [ADR-0011](../adr/0011-rust-wasm-binding.md) | The web studio uses the WASM binding. The app must not invent a binding. |

The layer map is PROVISIONAL and is written in [crates/README.md](../../crates/README.md) and [crates/layers.json](../../crates/layers.json). The layer map cites [ADR-0010](../adr/0010-rust-workspace-crate-layout.md), which is **PROPOSED** and not accepted. This plan does not rely on ADR-0010 content. It relies only on the PROVISIONAL map.

## 3. Proposed layering

Proposed new crate: `cipherrep-refapp` (PROPOSED name), with a library target and a binary target. Proposed layer: **tooling**, which the existing map allows to depend on domain and contract crates only.

Consequences that follow from the existing rules:

- Domain crates must not depend on `cipherrep-refapp` (domain -> tooling is forbidden).
- The app must not add crates from `domain_external_deny` (`tokio`, `reqwest`, `rand`, `getrandom`, and others) to any domain crate. The CLI may use its own dependencies only if they are listed in [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md) and pass `tools/check_licenses.py`. Choosing a CLI parser is an owner-visible PROPOSED decision (see [README.md](README.md)).
- Domain crates stay free of I/O and clocks. The app supplies `now` and any challenge store.

```mermaid
flowchart TD
  CLI["refapp binary: CLI (PROPOSED)"] --> LIB["refapp library (PROPOSED)"]
  MOCK["MOCK issuer, aggregator and verifier drivers (PROPOSED)"] --> LIB
  LIB --> VER["cipherrep-verifier (domain, exists)"]
  LIB --> REP["cipherrep-reputation (domain, exists)"]
  LIB --> LC["cipherrep-lifecycle (domain, exists)"]
  LIB --> TYP["cipherrep-types (contract, exists)"]
  VER --> TYP
  REP --> TYP
  LC --> TYP
  CONF["cipherrep-conformance (tooling, exists)"] --> VER
  CONF --> REP
  CONF --> LC
  CONF --> TYP
  FIX[("tests/fixtures (exists)")] --> CONF
  FIX --> LIB
  SDK["sdk/contracts operations (CONTRACT-ONLY)"] -. names only .-> LIB
```

The dashed edge means the app may reuse operation names from the contract. It does not mean the app is an SDK binding.

The diagram was checked by inspection only. `tools/validate_docs.py` checks just that the first non-comment line of a Mermaid block starts with a known diagram keyword. It does not parse the rest of the block, so an unbalanced bracket passes the check.

## 4. SDK contract operations and their status

Operation names come from `sdk/contracts/contract.v0.json`. "Status" is the contract's own `status` field and the plan's reading of what exists on this branch.

| Operation | Contract status | Existing counterpart on this branch | Plan reading |
|---|---|---|---|
| `init` | unblocked | none explicit | Could be a constructor that takes explicit config and no global state. PROPOSED. |
| `negotiate_version` | unblocked | version gate in `cipherrep-verifier` | Exists for fixtures (profile `P06-version-gate`). Multi-major negotiation is undecided. |
| `load_policy` | unblocked | policy values are passed as arguments in fixtures | Parsing of a local policy document is PROPOSED. Not implemented. |
| `evaluate_policy` | unblocked | R0 arithmetic in `cipherrep-reputation` | Exists as a **mock, non-cryptographic** evaluation over an input summary. |
| `verify_presentation` | blocked: D3, D4 | policy, freshness and replay checks exist; no cryptographic check | Only the noncryptographic gates can run. A full VALID is not reachable. |
| `validate_credential` | blocked: D3, D4 | none | Signature, encoding and revocation checks are not designed. |
| `lifecycle_apply_event` | unblocked | `cipherrep-lifecycle` `transition` and `replay` | Exists. |
| `handle_release` | unblocked | historical: none when planned; `cipherrep-ffi` exists now | Relevant only to C ABI targets. Not needed for the CLI. |
| `conformance_run` | unblocked | `cipherrep-conformance` and `tools/compare_evaluators.py` | Exists as tooling. |

## 5. Mock components

Every mock is noncryptographic and every output it produces is labelled.

| Mock | Would do | Would NOT do |
|---|---|---|
| MOCK issuer | Emit synthetic authorization events and synthetic rating records as plain JSON with `"mock": true`. | Create keys, sign, or attest eligibility. |
| MOCK aggregator | Sum and count plain integers over synthetic ratings, then emit a snapshot summary. | Encrypt, commit, or bind a root. The "root" is a plain label. |
| MOCK verifier | Run the existing gates on a mock presentation and report a status and reason from the verifier vocabulary. Where a real check would be needed, it reports the gate as pending in a separate field (`gate_pending`, PROPOSED), not in `status`. | Verify a proof or signature, or print VALID for any cryptographic claim. |

### 5.1 Making mock output distinguishable (PROPOSED rules)

1. Every human-readable output starts with the line `MOCK OUTPUT: NOT A CIPHERREP PROOF. NO CRYPTOGRAPHY. SYNTHETIC DATA.`
2. Every machine-readable envelope carries `"mode": "MOCK"`, `"crypto": "none"`, `"suite_id": null`, `"fixture_id"` when the input is a fixture, and `"schema": "refapp-mock-v0"`.
3. A real-mode envelope, if ever added, must use a different `schema` value and must carry a non-null `suite_id`. A mock envelope must never be accepted by a real-mode verifier path. Real-mode output is blocked until D3 and D4 are resolved.
4. The mock types are a separate Rust type from any future real types, so the compiler rejects mixing them (PROPOSED).
5. The CLI exits nonzero if a `VALID` status, or an `arithmetic_gate: PASS` line, would be printed without the `MOCK` banner (PROPOSED).
6. On the arithmetic-only path, `status` is never `VALID`. A passing R0 check prints `arithmetic_gate: PASS` (PROPOSED field name). A failing check prints the verifier outcome the fixture expects in `status` (for example `INVALID` with `POLICY_MISMATCH`). Fixtures store bare `VALID` for the passing case (for example `arithmetic-spec-pass-1800-of-20`). The checker compares that value with `arithmetic_gate: PASS` and never prints it as `status`. `VALID` requires cryptographic verification, trusted policy, authenticated snapshot, freshness and replay checks ([verifier-outcomes.md](../../spec/verifier-outcomes.md), line 5 and line 13).
7. Lifecycle results never print under `status`. A lifecycle run prints as `lifecycle_gate: CONTINUE` with `final_state` beside it (DS-015, DS-018, DS-019). A lifecycle rejection prints as `lifecycle_gate: INVALID` with `reason` beside it (DS-016, DS-017). The field that carries a lifecycle `INVALID` is an owner decision, item LC in [README.md](README.md); `lifecycle_gate` is the PROPOSED default. A pending gate prints as `gate_pending`. None of these is a verifier outcome and none authorizes a claim (see [verifier-outcomes.md](../../spec/verifier-outcomes.md), Provisional additions).

## 6. Interfaces (PROPOSED sketch, not a stable API)

- CLI: `refapp check --policy <file> --input <file>` and `refapp run-fixture <fixture_id>`. Both print the MOCK banner. No network access. No file writes outside an explicit `--out` path.
- Library: functions that take explicit inputs, a `now` value and a challenge store. No globals.

These names are illustrative. They are not frozen and must not be treated as the SDK contract.

## 7. What exists today versus what needs decisions

| Capability | Today | Needs |
|---|---|---|
| R0 threshold arithmetic demo | Exists (library + fixtures) | Nothing beyond review of provisional reasons. |
| Policy binding, freshness and version demo | Exists (library + fixtures) | Review of PROVISIONAL reason codes. D4 for time and identifier encoding. |
| Lifecycle demo | Exists | Snapshot and presentation machines; idempotency (undecided). |
| Full VALID verification | Does not exist | D3 and D4. |
| Complete eligible set | Does not exist | D1. |
| Revocation handling | Does not exist | D5. |
| Trust roots and custodians | Does not exist | D2. |
| Real issuer or aggregator | Does not exist | D1, D2, D3, D4. |

## 8. Out of scope for this architecture

- Any cryptographic primitive, proof system, commitment, signature or encoding.
- Network transport, storage, accounts or identity.
- Any SDK binding, including Python, Go, WASM or C ABI.
- Any claim about rating truth, Sybil resistance or transaction satisfaction.

See [demo-scenarios.md](demo-scenarios.md) for scenarios and [roadmap.md](roadmap.md) for staged claims.
