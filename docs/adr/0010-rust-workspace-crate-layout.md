# ADR-0010: Rust workspace crate layout and layer map

**Status:** PROPOSED. Not accepted. Owner approval required before any crate is created, renamed or deleted. Until then, [crates/README.md](../../crates/README.md) remains the only crate naming reference, marked PROVISIONAL.

The owner accepted the narrow noncryptographic WASM binding/consumer exception
in [ADR-0011](0011-rust-wasm-binding.md). That decision does not accept this
global proposal or its remaining open choices.

**Scope:** planning only. This ADR selects no cryptographic suite, proof system, wire encoding or license. It does not authorize code.

**Governing standards:** [CR-ENG-001](../engineering/CR-ENG-001-modular-portability.md) (module architecture, layering, gates) and [CR-ENG-002](../engineering/CR-ENG-002-module-contract.md) (manifest, dependency rules). Where this ADR and those documents disagree, the engineering standards govern until the owner decides otherwise.

## Context

The original proposal preceded the Rust implementation. At main snapshot
`02f2b33d1be875db90c980c937c2b5b5ed492c0e`, a root `Cargo.toml` and `Cargo.lock`,
eight implemented crates, module manifests, external consumers and
`.github/workflows/rust-ci.yml` exist. The current provisional layout is recorded
in `crates/README.md` and `crates/layers.json`; the proposed table below is an
unaccepted future design, not an inventory of absent code. Earlier planned names
included `cipherrep-core`, `cipherrep-crypto`, `cipherrep-credentials` and
`cipherrep-prover`. CR-ENG-001 §8 still requires code PRs to identify affected
modules, and §9 requires manifests and dependency checks. Implemented modules
must receive applicable qualification checks now; this ADR's approval gates remain.

## Proposed crate set

The original unaccepted proposal listed at most eight crates below. This is not
the current workspace inventory and excludes the narrow ADR-0011 binding addition.
CR-ENG-001 does not mandate one package for each module row.

| Crate | Layer | CR-ENG-001 row | Notes |
|---|---|---|---|
| `cipherrep-types` | contract | protocol-types | Versioned logical messages. No UI or persistence. |
| `cipherrep-codec` | contract | codec | Strict parse and canonical encoding. No network. Wire bytes stay fixture-gated until PLAN.md D4 is decided. |
| `cipherrep-crypto-api` | contract | none (maps to CR-ENG-001 §2 "Approved cryptographic library interfaces") | Traits only: signing, AEAD, proof backend, RNG injection. No algorithm selection, no implementation. **Needs a CR-ENG-001 row; see Q2.** |
| `cipherrep-policy` | domain | trust-policy | Name collision; see Decision 2. |
| `cipherrep-reputation` | domain | aggregation, diversity | Suite-independent aggregation. Diversity stays a separate row unless cohesion evidence supports a merge (CR-ENG-001 §3: package splits require documented cohesion and extraction evidence). |
| `cipherrep-lifecycle` | domain | none | Lifecycle state machines (see `spec/lifecycle-contracts.md`). Closest rows are credentials and revocation. **Needs a CR-ENG-001 row; see Q2.** |
| `cipherrep-verifier` | domain | verifier | Consumes trust and clock by injection. Reaches proof backends only through a crypto-api trait, implemented by an approved suite adapter injected at composition. |
| `cipherrep-conformance` | tooling | conformance | Depends only on public interfaces. Never a runtime dependency. |

The original proposal left identity, credentials, commitments, proofs, diversity,
revocation, disputes, recovery, storage, transport, wallet, QR, SDK bindings, UI
components and simulator unmapped. The current noncryptographic facade, FFI and
reference app now exist, and ADR-0011 authorizes the bounded WASM binding only.
Identity, credentials and real proofs still carry the cryptographic suite decision
(PLAN.md D3) and MUST NOT get a real cryptographic implementation before approval.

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

### Proposed checker rules (PROPOSED, not implemented)

These rules are the intended fail-closed checks for MOD-02 and related gates in [the gate status](../engineering/cr-eng-001-gate-status.md). No checker exists on this branch. Rule IDs are stable for reference.

- **R1 (cycle):** the workspace graph over normal, build and development edges is acyclic. Any strongly connected component larger than one crate, or any self-loop, fails.
- **R2 (layer map):** every workspace crate has a `cipherrep.module.json` and a layer in `{contract, domain, adapter, composition, tooling}`. Unknown or missing values fail closed (CR-ENG-002).
- **R3 (contract edges):** contract crates depend only on the standard library and the allowlisted foundational crates. Any edge from contract to another workspace layer fails.
- **R4 (domain edges):** domain crates depend on contract crates and declared portable domain crates. Edges to adapter, composition or tooling fail. Edges to network, storage or logging crates fail (CR-ENG-001 §5 pure modules).
- **R5 (adapter edges):** adapter crates depend on contract crates, and on domain crates only for ports they implement, each with a manifest exception. Edges to composition or tooling fail.
- **R6 (composition and tooling):** nothing depends on composition. Tooling is depended on only through development edges.
- **R7 (tooling interfaces):** tooling uses only public interfaces (`publicInterfaces` in the manifest). Path dependencies into another crate's internal source, and `#[path]` escapes, fail (CR-ENG-001 §4 "no deep imports").
- **R8 (test-dependency leak):** no crate reached through a development edge may appear in any runtime (normal or build) closure (CR-ENG-002 "test-only dependencies cannot leak").
- **R9 (external sources):** every non-workspace dependency has a version constraint and a manifest entry with classification `runtime`, `build` or `test`. Path dependencies outside the package root and git dependencies not on an allowlist fail.
- **R10 (manifest and Cargo parity):** the manifest `dependencies` set equals the declared workspace dependencies. Undeclared dependencies fail.
- **R11 (license):** a manifest `license` of `UNDECIDED` passes internal builds and fails the packaging step (CR-ENG-002). This check belongs to the packaging gate, not to MOD-02.
- **R12 (capabilities):** a crate that depends on a capability-providing crate (randomness, clock, network, environment) declares that capability. Undeclared capabilities fail. Source-level token scans are supplementary warnings only, because `cargo metadata` cannot see `std` calls.
- **R13 (targets):** every target in the manifest `targets` list has evidence in the evidence record. Unsupported target claims fail (CR-ENG-001 §7 MOD-07).

Feature-set limitation: transitive dependencies can come from Cargo features. Checks run per feature set (for example `cargo tree -e normal --features ...`), not only default features.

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

OWNER DECISION REQUIRED (Q2). Adding rows changes the CR-ENG-001 §3 boundary table, which requires owner approval and cohesion evidence (CR-ENG-001 §3). Recommendation: add both rows, on the basis of the trait-based routing rule (crypto-api) and the lifecycle state machines in `spec/lifecycle-contracts.md` (lifecycle).

### Decision 5: ARCHITECTURE.md conceptual flow versus CR-ENG-001 component names

OWNER DECISION REQUIRED. [ARCHITECTURE.md](../../ARCHITECTURE.md) (lines 15-25) draws a conceptual flow (contribution validator, snapshot, encrypted aggregator, proof, verifier) whose component names do not match the CR-ENG-001 §3 rows. ARCHITECTURE.md itself says to record the accepted design in an ADR before treating it as normative.
- Option A: keep ARCHITECTURE.md as a planning sketch and map each of its component names to a CR-ENG-001 row in a later ADR (recommended).
- Option B: amend ARCHITECTURE.md to use CR-ENG-001 row names now.
- Option C: amend CR-ENG-001 §3 to add the ARCHITECTURE.md names. Requires owner approval and cohesion evidence (CR-ENG-001 §3).

No edit to ARCHITECTURE.md is made by this ADR.

## Consequences

- New global crate-layout changes remain gated on owner approval; ADR-0011 supplies
  a narrow exception for the noncryptographic WASM binding. D3 still gates real
  cryptographic implementation.
- A manifest-aware checker now exists at `tools/check_module_boundaries.py` and
  runs in Rust CI. Its implementation and passing output are evidence for its
  actual checks, not acceptance of every proposed rule in this ADR. See
  [the gate status](../engineering/cr-eng-001-gate-status.md).
- `docs/diagrams/development/dependency-boundaries.md` is updated to show the contract layer and trait routing. Its diagram is conceptual and not normative.

## Acceptance criteria for this ADR

- Owner decides Decisions 1–4 and changes Status to ACCEPTED, or rejects it.
- If accepted, `crates/README.md` is updated to match and the PROVISIONAL marking is removed.
- No crate is created from this ADR without the suite decision.
