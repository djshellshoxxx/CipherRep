# Module dependency boundaries

> **Conceptual diagram — implementation-independent.** This is intended behavior, not a claim that cryptographic construction or deployment choices have been finalized. Layer names follow [CR-ENG-002](../../engineering/CR-ENG-002-module-contract.md) (`contract`, `domain`, `adapter`, `composition`, `tooling`). Crate grouping is PROPOSED in [ADR-0010](../../adr/0010-rust-workspace-crate-layout.md).

```mermaid
flowchart TD
 S["📜 Language-neutral spec"] --> C["🧩 Contract: types and codec"]
 C --> X["🔑 Contract: crypto-api traits"]
 C --> D["🛡️ Domain: policy, verifier, lifecycle"]
 X --> D
 D --> Z["🧪 Prover and verifier"]
 K["🔐 Crypto suite adapter (implements crypto-api)"] -.-> X
 Q["⚙️ Composition: wires adapters into domain"] --> D
 Q --> K
 Q --> A["🌐 SDK bindings"]
 A --> I["🏪 Application integrations"]
```

Routing rule: domain code reaches cryptography only through the contract-layer crypto-api traits. Concrete suite adapters implement those traits and are wired in by composition. Domain code never imports a concrete suite adapter. The dotted edge means "implements a trait", not a compile-time import from domain code. Composition is the only layer that depends on concrete adapters. The earlier `core → crypto suite adapter` edge is removed because it violated the no-domain-to-adapter rule.

## Visual legend

- 👤 Individual user, rater or holder
- 🏪 Marketplace or issuer
- 👥 Group or organization
- 🤝 Escrow or trading service
- 🔒 Encrypted or privacy-sensitive computation
- 🗂️ Authenticated data or snapshot
- 🛡️ Independent verifier or security check
- 📜 Specification or policy
- 🧪 Testing and conformance
- 👩‍💻 Developer
- ⚙️ Configuration or compatibility
- ✅ Accepted / ❌ Rejected / ❔ Indeterminate

Icons are **generic visual cues**, not claims of a specific UI, algorithm, trust model or deployed service. Emoji rendering varies by platform; labels remain readable without the pictograms.

## Open placements

The layer of wallet, SDK bindings, UI components and QR is not assigned in CR-ENG-001. The diagram places SDK bindings under composition as a provisional placement only. OWNER DECISION REQUIRED (ADR-0010, Decision 3).

See [protocol](../../../spec/protocol.md), [implementation plan](../../../PLAN.md), and [decision register](../../decision-register.md). For exact normative semantics, defer to the finalized versioned protocol and its conformance tests.
