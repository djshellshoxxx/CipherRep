# CR-ENG-001 — Modular and Portable Application Engineering Standard

Status: owner-directed internal engineering requirement; initial specification, 2026-12-14. Applies to all new CipherRep application development, reference implementations, SDKs, tools, UI components, services and adapters. This is an implementation governance standard, not a change to the language-neutral protocol.

## 1. Mandatory architecture

Every application MUST be composed of independently reusable modules. Each module MUST be extractable, buildable, testable, versionable and consumable outside the original application and repository with only its declared dependencies. Complete portability means independence from the host application and its infrastructure, not that every native binary runs on every operating system. Platform-specific adapters MUST declare their supported targets and remain replaceable. No module may require the complete CipherRep application to function.

MUST NOT introduce circular dependencies, implicit globals, hidden network calls, hard-coded service endpoints, application-specific database access, undeclared environment variables, mandatory telemetry or dependencies on private application internals. Dependencies on other portable packages are permitted when explicit and justified. Avoid artificial fragmentation and unnecessary abstraction; use cohesive capability boundaries.

## 2. Layering and dependency direction

```mermaid
flowchart TD
  A[Reference app / CLI / wallet / third-party app] --> B[Composition and orchestration]
  B --> C[Public capability contracts]
  D[Portable domain modules] --> C
  E[Platform adapters] --> C
  D --> F[Protocol types and canonical encoding]
  E --> G[OS / browser / storage / network]
  D --> H[Approved cryptographic library interfaces]
```

Application composition selects implementations and injects capabilities. Core modules never import application shells or concrete platform adapters. Shared types remain minimal and stable. The protocol specification remains authoritative over implementation behavior.

## 3. Proposed capability boundaries

| Module | Responsibility | Explicit boundary |
|---|---|---|
| protocol-types | Versioned logical messages | No UI or persistence |
| codec | Canonical encoding and strict parsing | No network |
| identity | Key lifecycle and scoped identities | Inject secure key store and entropy |
| credentials | Issuance and validation | Inject signing and eligibility interfaces |
| commitments | Authenticated sets and snapshots | Inject persistence |
| aggregation | Policy-defined aggregate calculation | Suite-independent contract |
| proofs | Proof generation and verification | Approved suite adapters only |
| verifier | Policy, freshness and proof checks | Inject trust and clock |
| trust-policy | Deterministic multidimensional scoring | No UI or network |
| diversity | Counterparty diversity and decay | Explicit evidence assumptions |
| revocation | Credential status | Inject authenticated status source |
| disputes | Signed dispute lifecycle | No mandatory arbitration provider |
| recovery | Backup and recovery orchestration | Inject key custody and storage |
| storage | Persistence contracts | Separate filesystem, browser and database adapters |
| transport | Canonical envelope exchange | Separate P2P, Tor, I2P, federation and chain adapters |
| wallet | Credential management use cases | No specific UI framework |
| QR | Encode and decode bounded exchange payloads | No mandatory camera or DOM |
| SDK bindings | Language-specific public bindings | No duplicate protocol semantics |
| UI components | Presentation and consent controls | No direct cryptographic or persistence internals |
| simulator | Synthetic policy experiments | No production credentials |
| conformance | Shared vectors and independent harness | No application bootstrap |

These are proposed logical boundaries, not a mandate for 21 separate packages immediately. Package splits require documented cohesion and extraction evidence.

## 4. Module contract (mandatory)

Each module MUST include a README, public API specification, package/build manifest, declared dependencies and capabilities, version and compatibility policy, license/provenance metadata, threat assumptions, tests, minimal external-consumer example, and migration notes where applicable. Define input/output types, canonical encoding where relevant, ownership and lifecycle, concurrency, cancellation, resource bounds, error semantics and privacy leakage before implementation. Use stable machine-readable errors; never leak secrets in diagnostics. Security boundaries validate untrusted input and fail closed. Unknown or stale verification outcomes are not success.

Expose only intentional public interfaces; no deep imports. Additive compatible changes are preferred; incompatible changes require versioning and migration. Protocol versions and package versions are distinct. Avoid duplicated implementations of cryptographic semantics across SDKs.

## 5. Environment independence

Inject clock, randomness, secure key custody, persistence, network, logging, configuration and platform services where needed. Production randomness MUST use approved cryptographically secure sources; deterministic entropy is test-only and cannot be selected accidentally in production. No silent fallback from secure storage or proof verification. Declare capabilities at initialization and reject unsupported security-critical configurations.

Pure modules MUST work without network access at runtime. Network-dependent adapters MUST explicitly declare endpoints, permissions, data disclosure, timeouts and cancellation. Browser/WASM builds must not assume Node APIs; native builds must not assume DOM. Target qualification matrix: Linux, Windows, macOS, browser/WASM where applicable; mobile and Tor Browser where applicable. Unsupported targets must be documented, not silently claimed supported.

## 6. Extraction and packaging

A module must be consumable from a standalone package or source archive in a clean external project. No monorepo-only path aliases, root scripts, private workspace dependencies, or shared mutable configuration. Build and test instructions must work with declared toolchains and dependencies. Provide lockfiles or reproducible dependency resolution appropriate to the ecosystem, SBOM, artifact checksums and license compatibility review. Offline runtime does not imply offline dependency installation; document both separately.

```mermaid
flowchart TD
  A[Define capability and public contract] --> B[Implement with explicit dependencies]
  B --> C[Build and test in repository]
  C --> D[Package module and declared dependencies]
  D --> E[Install in clean external project]
  E --> F[Run contract and portability tests]
  F --> G{All required gates pass?}
  G -->|No| H[Fix boundary or dependency]
  H --> B
  G -->|Yes| I[Approve module for integration]
```

## 7. Required acceptance gates

| ID | Gate | Evidence |
|---|---|---|
| MOD-01 | Contract-first design | Reviewed API and module manifest |
| MOD-02 | Dependency direction | Automated graph check; no cycles or forbidden imports |
| MOD-03 | Independent build | Clean build without application root |
| MOD-04 | Independent tests | Unit and contract tests without full app |
| MOD-05 | External consumption | Install packaged artifact in fresh consumer |
| MOD-06 | Adapter substitution | Replace concrete adapter without core changes |
| MOD-07 | Runtime portability | Supported target matrix with native/browser evidence |
| MOD-08 | Privacy and security | No hidden I/O, secret logging or insecure fallback |
| MOD-09 | Compatibility | Golden vectors, API compatibility and migration tests |
| MOD-10 | Supply chain | Declared dependencies, SBOM and license review |
| MOD-11 | Robustness | Negative, fuzz, stress and resource-limit tests as applicable |
| MOD-12 | Integration | End-to-end composition tests; optional modules removable |
| MOD-13 | State integrity | Export/import, rollback, atomicity and recovery tests where applicable |
| MOD-14 | Release evidence | Independent review and documented target limitations |

No module is qualified until applicable gates pass with evidence. N/A requires written justification. Documentation alone is not a passing test.

## 8. Engineering governance

Every mission and PR introducing application code MUST identify affected modules, interfaces, dependencies, supported targets, tests and extraction evidence. Review module boundaries before coding; use isolated worktrees and avoid conflicting ownership. CI must eventually enforce dependency direction, independent builds, external-consumer smoke tests and applicable security checks. Until CI exists, record manual evidence and do not claim enforcement. Exceptions to portability requirements require explicit owner approval, rationale, scope, expiry and remediation plan. Existing protocol drafts remain unchanged. License selection remains an owner decision; do not publish packages under an invented license.

## 9. Rollout

First define module manifests and contract conventions; then build dependency and extraction checks; then implement protocol primitives and adapters in dependency order. Integrate into reference applications only after standalone qualification. Maintain a module inventory with proposed, implemented, independently tested and release-qualified states. No cryptographic suite is selected by this document.
