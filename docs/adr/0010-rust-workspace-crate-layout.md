# ADR-0010: Rust workspace crate layout and layer map

**Status:** PROPOSED. Not accepted. Owner approval required before any crate is created, renamed or deleted. Until then, [crates/README.md](../../crates/README.md) remains the only crate naming reference, marked PROVISIONAL.

**Scope:** planning only. This ADR selects no cryptographic suite, proof system, wire encoding or license. It does not authorize code.

**Governing standards:** [CR-ENG-001](../engineering/CR-ENG-001-modular-portability.md) (module architecture, layering, gates) and [CR-ENG-002](../engineering/CR-ENG-002-module-contract.md) (manifest, dependency rules). Where this ADR and those documents disagree, the engineering standards govern until the owner decides otherwise.

## Context

No Rust code exists on the main branch. `crates/README.md` lists five planned names (`cipherrep-core`, `cipherrep-crypto`, `cipherrep-credentials`, `cipherrep-prover`, `cipherrep-verifier`). Those names do not match the layer and module model in CR-ENG-001 §2–§3. CR-ENG-001 §8 requires that every PR introducing application code identify affected modules, and §9 requires manifests and contract conventions before dependency checks, and dependency checks before protocol primitives.

## Proposed crate set

At most eight crates. This is not one crate per CR-ENG-001 module (CR-ENG-001 does not mandate 21 packages).

| Crate | Layer | CR-ENG-001 row | Notes |
|---|---|---|---|
| `cipherrep-types` | contract | protocol-types | Versioned logical messages. No UI or persistence. |
| `cipherrep-codec` | contract | codec | Strict parse and canonical encoding. No network. Wire bytes stay fixture-gated until PLAN.md D4 is decided. |
| `cipherrep-crypto-api` | contract | none (maps to CR-ENG-001 §2 "Approved cryptographic library interfaces") | Traits only: signing, AEAD, proof backend, RNG injection. No algorithm selection, no implementation. **Needs a CR-ENG-001 row; see Q2.** |
| `cipherrep-policy` | domain | trust-policy | Name collision; see Decision 2. |
| `cipherrep-reputation` | domain | aggregation, diversity | Suite-independent aggregation. Diversity stays a separate row unless cohesion evidence supports a merge (CR-ENG-001 §3: package splits require documented cohesion and extraction evidence). |
| `cipherrep-lifecycle` | domain | none | Lifecycle state machines (see `spec/lifecycle-contracts.md`). Closest rows are credentials and revocation. **Needs a CR-ENG-001 row; see Q2.** |
| `cipherrep-verifier` | domain | verifier | Consumes trust and clock by injection. Consumes proofs only through an approved suite adapter. |
| `cipherrep-conformance` | tooling | conformance | Depends only on public interfaces. Never a runtime dependency. |

Modules with no crate yet (identity, credentials, commitments, proofs, diversity, revocation, disputes, recovery, storage, transport, wallet, QR, SDK bindings, UI components, simulator) are deliberately unmapped. Identity, credentials and proofs carry the cryptographic suite decision (PLAN.md D3) and MUST NOT get a crate before the owner approves a suite.

## Layer map

Layer names are the enum in CR-ENG-002 (`contract`, `domain`, `adapter`, `composition`, `tooling`).

| Layer | Crates (proposed) | Assigned in CR-ENG-001 table? |
|---|---|---|
| contract | types, codec, crypto-api | types and codec yes; crypto-api no |
| domain | policy, reputation, lifecycle, verifier | yes, except lifecycle |
| adapter | (none yet: storage, transport, QR, UI) | not assigned for QR, UI |
| composition | (none yet: wallet use cases, SDK bindings) | not assigned |
| tooling | conformance | yes |

Ambiguous placements are listed under Owner decisions.

## Allowed edges

Edges are workspace-internal dependencies. A checker (not yet written) enforces these as fail-closed rules.

- contract → only the standard library and allowlisted foundational crates. Contract MUST NOT depend on domain, adapter, composition or tooling.
- domain → contract, and declared portable domain crates. Domain MUST NOT depend on adapter, composition or tooling. Domain MUST NOT reach concrete cryptographic libraries, network, storage or logging crates directly; it uses crypto-api traits and injected interfaces.
- adapter → contract, and domain only for ports it implements (each such edge needs a manifest exception). Adapter MUST NOT depend on composition or tooling.
- composition → any non-tooling layer. Nothing depends on composition.
- tooling → public interfaces only. Nothing runtime-facing depends on tooling; tooling is dev-dependency only.
- No cycles, including dev-dependency cycles.
- Test-only dependencies MUST NOT appear in any runtime closure.

The concrete cryptographic suite adapter reaches domain only through the crypto-api trait, and is wired in by composition. This is the rule that corrects the earlier `core → crypto suite adapter` edge in `docs/diagrams/development/dependency-boundaries.md`.

## Decisions

### Decision 1: Supersede the crates/README.md names

Proposed: replace `cipherrep-core`, `-crypto`, `-credentials`, `-prover` with the set above. `cipherrep-verifier` is the only shared name.

Until approved, `crates/README.md` keeps the old names and is marked PROVISIONAL.

### Decision 2: Resolve the "policy" name collision

`spec/terminology.md` defines **Policy** as versioned protocol constraints (issuer trust, domain, threshold, count, freshness, revocation). CR-ENG-001 §3 defines **trust-policy** as deterministic multidimensional scoring. A crate named `cipherrep-policy` would be read as the protocol constraints, not the scoring module.

OWNER DECISION REQUIRED.
- Option A: name the crate `cipherrep-trust-policy` to match CR-ENG-001 (recommended for traceability to the gate table).
- Option B: keep `cipherrep-policy` and rename the CR-ENG-001 row to `policy-scoring`. Requires a CR-ENG-001 amendment.
- Option C: split into `cipherrep-policy` (protocol constraints, contract layer) and `cipherrep-trust-policy` (scoring, domain layer). Requires evidence for the extra crate.

Recommendation: Option A, with the terminology note in `spec/terminology.md`.

### Decision 3: Layer assignment for ambiguous modules

OWNER DECISION REQUIRED. CR-ENG-001 §3 has no layer column.
- wallet: composition (use cases) or adapter (platform).
- SDK bindings: adapter or composition.
- UI components: adapter.
- QR: adapter (bounded encode and decode) or contract (payload types).

Recommendation: wallet and SDK bindings as composition; UI components and QR as adapter. The owner decides before any of these crates exist.

### Decision 4: Add rows for lifecycle and crypto-api

OWNER DECISION REQUIRED (Q2). Adding rows changes the CR-ENG-001 §3 boundary table, which requires owner approval and cohesion evidence (CR-ENG-001 §3). Recommendation: add both rows, because lifecycle and crypto-api are already needed by the protocol fixtures and the trait-based routing rule.

## Consequences

- Creating any crate waits for ADR acceptance and the owner's suite decision (PLAN.md D3).
- MOD-02 (dependency direction) cannot pass until a manifest-aware checker exists. See [the gate status](../engineering/cr-eng-001-gate-status.md).
- `docs/diagrams/development/dependency-boundaries.md` is updated to show the contract layer and trait routing. Its diagram is conceptual and not normative.

## Acceptance criteria for this ADR

- Owner decides Decisions 1–4 and changes Status to ACCEPTED, or rejects it.
- If accepted, `crates/README.md` is updated to match and the PROVISIONAL marking is removed.
- No crate is created from this ADR without the suite decision.
