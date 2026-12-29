# CipherRep documentation index

**All architecture and security designs are planning drafts until explicitly marked accepted.**

## Developer quick start

- [Repository map and component index](REPO_MAP.md)
- [Machine-readable repository inventory](engineering/repo-inventory.json)
- [Visual guide (Mermaid diagram index)](VISUAL_GUIDE.md)
- [SDK implementation and verification map](engineering/sdk-verification-map.md)
- [First program and policy inputs](../sdk/README.md#first-program)
- [External consumers](../examples/README.md)
- [Reference application plan](reference-app/README.md)

## Active protocol specifications and schemas

See [REPO_MAP.md](REPO_MAP.md#authoritative-vs-planning-stub-specification-map) and the [specification status matrix](spec-status-matrix.md) for active drafts versus early planning stubs.

- [Reputation arithmetic profile R0](../spec/reputation-arithmetic-v0.md)
- [Verifier outcomes and fail-closed behavior](../spec/verifier-outcomes.md)
- [Lifecycle contracts](../spec/lifecycle-contracts.md)
- [Identifiers and policy semantics](../spec/identifiers-and-policy.md)
- [Logical message contracts](../spec/message-contracts.md)
- [Protocol versioning and compatibility](../spec/versioning-and-compatibility.md)
- [Protocol state machines](../spec/protocol-state-machines.md)
- [Normative terminology and roles](../spec/terminology.md)
- [Conformance fixture contract](../spec/conformance-fixtures.md)
- [Native rating issuance and eligibility policy](../spec/native-issuance-policy.md)
- [Relationship diversity confidence](../spec/relationship-diversity-confidence.md)
- [Digital sovereignty charter (CR-002)](../spec/sovereignty-charter.md)
- [Machine-readable registries and schemas](../spec/schemas/README.md)
- [Protocol extensions index](../spec/extensions/README.md)
- [Language-neutral API contract](../sdk/API_SPEC.md)

## Architecture, planning drafts and security

- [System architecture](../ARCHITECTURE.md)
- [Cryptographic construction (planning draft)](../spec/cryptographic-design.md)
- [Trust and collusion model (planning draft)](../spec/trust-model.md)
- [Reputation arithmetic (early planning stub)](../spec/reputation-mathematics.md)
- [Identity and Sybil resistance (planning draft)](../spec/identity-and-sybil-resistance.md)
- [Aggregate completeness and integrity (planning draft)](../spec/aggregation-integrity.md)
- [Canonical wire format (planning draft)](../spec/wire-format.md)
- [Cryptographic suite registry (planning draft)](../spec/cryptographic-suites.md)
- [Error taxonomy (defers to verifier-outcomes)](../spec/error-codes.md)
- [Attack scenarios](../security/attack-scenarios.md)
- [Privacy leakage matrix](../security/privacy-leakage-matrix.md)
- [Key management](../security/key-management.md)
- [Security invariants](../security/security-invariants.md)
- [Security audit checklist](../security/audit-checklist.md)
- [Integration guide](integration-guide.md)
- [Deployment models](deployment-models.md)
- [Reference use cases](reference-use-cases.md)
- [Implementation roadmap](implementation-roadmap.md)

## Workflow and architecture diagrams

- [Visual guide (categorized diagram library)](VISUAL_GUIDE.md)
- [Credential lifecycle](diagrams/credential-lifecycle.md)
- [Encrypted aggregation sequence](diagrams/encrypted-aggregation.md)
- [Zero-knowledge proof lifecycle](diagrams/zero-knowledge-proof.md)
- [Reputation snapshot state machine](diagrams/reputation-state-machine.md)
- [Threat and attack tree](diagrams/threat-attack-tree.md)
- [Key lifecycle](diagrams/key-lifecycle.md)
- [Deployment topology](diagrams/deployment-topology.md)
- [Cryptographic architecture](diagrams/cryptographic-architecture.md)
- [Language-neutral architecture](diagrams/language-neutral-architecture.md)
- [Privacy boundaries](diagrams/privacy-boundaries.md)
- [Cross-platform reputation](diagrams/cross-platform-reputation.md)

## Specification status, governance and research

- [Accepted policy decisions](DECISIONS.md)
- [Decision register (D1–D5)](decision-register.md)
- [Specification readiness matrix](spec-readiness.md)
- [Specification status matrix](spec-status-matrix.md): per-file status, class and RFC 2119 use (assessed, unapproved)
- [Specification dependency graph](spec-dependency-graph.md): how spec files depend on each other and on decision gates
- [Owner decision register](owner-decisions.md): open owner decisions with options and recommendations
- [Engineering ownership manifest](engineering/ownership-manifest.md): active and retained external branch claims
- [CR-ENG-001: Modular and portable application engineering standard](engineering/CR-ENG-001-modular-portability.md) ([gate status](engineering/cr-eng-001-gate-status.md))
- [CR-ENG-002: Portable module contract and manifest](engineering/CR-ENG-002-module-contract.md)
- [CR-SEC-001: Compartmentalized security and operational resilience](engineering/CR-SEC-001-compartmentalization.md)
- [CR-COM-001: Secure communications and retention](engineering/CR-COM-001-secure-communications.md)
- [Crypto candidate decision records (PROPOSED research)](research/crypto/README.md)

## Architecture decision records

- [Language-neutral protocol and Rust reference](adr/0001-language-neutral-protocol.md)
- [Homomorphic encryption selection](adr/0002-homomorphic-encryption.md)
- [Zero-knowledge proof system selection](adr/0003-zero-knowledge-proof-system.md)
- [Complete eligible rating set and negative events](adr/0004-reputation-completeness.md)
- [Unlinkability and Sybil-resistance model](adr/0005-identity-and-sybil-resistance.md)
- [Aggregation decentralization and custody](adr/0006-aggregation-deployment.md)
- [Native ratings](adr/0007-native-ratings-only.md)
- [Product policy defaults](adr/0008-product-policy-defaults.md)
- [Relationship diversity](adr/0009-relationship-diversity-weighting.md)
- [Rust workspace layout](adr/0010-rust-workspace-crate-layout.md)
- [Accepted Rust/WASM binding scope](adr/0011-rust-wasm-binding.md)

## Existing foundation

- [Protocol](../spec/protocol.md)
- [Original workflows](../spec/workflows.md)
- [Threat model](../spec/threat-model.md)
- [Conformance](../spec/conformance.md)
