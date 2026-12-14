# CR-ENG-002 — Portable module contract and manifest

Status: internal design draft implementing CR-ENG-001; not a wire protocol or implemented CI gate.

## Required manifest

Every independently distributable module MUST provide a machine-readable manifest named cipherrep.module.json. Proposed manifest version 1:

```json
{
  "manifestVersion": 1,
  "id": "cipherrep.example",
  "version": "0.1.0",
  "layer": "domain",
  "publicInterfaces": ["./public-api"],
  "dependencies": [],
  "capabilities": [],
  "targets": ["linux", "windows", "macos", "browser-wasm"],
  "build": ["example-build"],
  "test": ["example-test"],
  "package": ["example-package"],
  "consumerExample": "examples/external",
  "license": "UNDECIDED",
  "protocolCompatibility": [],
  "dataClasses": [],
  "qualification": "proposed"
}
```

Illustrative only; commands and target claims are placeholders, not executable or verified. License UNDECIDED blocks distribution. Empty protocolCompatibility means no claimed protocol compatibility.

## Field rules

id is a unique stable namespaced identifier; version follows semantic versioning; layer is contract, domain, adapter, composition or tooling. Public interfaces are package-relative exported entry points. Dependencies declare package identity, version constraints, source and runtime/build/test classification. Capabilities enumerate required external effects (clock, entropy, key custody, storage, network, logging, platform). Targets declare tested or proposed support separately in evidence. Commands are argument arrays, not shell strings; CI must not execute untrusted manifest commands without review and isolation. Paths must stay within the package. Unknown manifest versions fail closed; reject duplicate keys, malformed fields and undeclared required capabilities. Define exact JSON Schema before implementation.

## Interface contract

Document typed inputs and outputs, preconditions, errors, ownership, lifecycle, cancellation, concurrency, resource limits, side effects, security assumptions and version compatibility. Use stable error codes including INVALID_INPUT, UNSUPPORTED, STALE, INDETERMINATE, CONFLICT and CAPABILITY_UNAVAILABLE where applicable. Verification results must distinguish invalid from unavailable evidence. No secrets in errors. State-changing operations specify atomicity, retry semantics and recovery of unknown outcomes. No application-specific types in domain interfaces.

## Dependency rules

Contract modules depend only on approved foundational packages. Domain modules depend on contracts and declared portable domain dependencies. Adapters implement contracts and may depend on platform libraries. Composition selects adapters and domain modules. Tooling consumes public interfaces. No cycles or domain-to-composition/adapter imports. Test-only dependencies cannot leak into runtime packages.

## Qualification workflow

```mermaid
flowchart TD
 A[Review contract and manifest] --> B[Validate dependency graph]
 B --> C[Build isolated package]
 C --> D[Install in clean external consumer]
 D --> E[Run contract and target tests]
 E --> F[Review privacy and supply chain]
 F --> G{All applicable MOD gates pass?}
 G -->|No| H[Record failure and remediate]
 H --> A
 G -->|Yes| I[Record qualified artifact and evidence]
```

## Evidence record

Record module ID, version, commit SHA, artifact digest, manifest version, toolchain, target, test command, result, log reference, reviewer, date and MOD-01 through MOD-14 outcomes. N/A requires justification. Evidence is invalidated by relevant code, dependency, target or contract changes. Never infer qualification from a successful monorepo build.

## Next implementation work

1. Finalize manifest JSON Schema and positive/negative fixtures.
2. Implement isolated manifest validation and dependency graph checks with cycle and forbidden-edge fixtures.
3. Build external-consumer harness using clean temporary directories and declared dependencies.
4. Add target-specific CI and evidence generation.
5. Pilot on protocol-types and codec only after their contracts are finalized.

No implementation, test pass, package release or CI enforcement is claimed.
