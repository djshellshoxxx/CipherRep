# Module dependency boundaries

> **Conceptual architecture — PROVISIONAL 5-layer model.** This is intended behavior, not a claim that cryptographic construction or deployment choices have been finalized. Layer names follow [CR-ENG-002](../../engineering/CR-ENG-002-module-contract.md) (`contract`, `domain`, `adapter`, `composition`, `tooling`) and align with [ADR-0010](../../adr/0010-rust-workspace-crate-layout.md), [crates/README.md](../../../crates/README.md), and [crates/layers.json](../../../crates/layers.json).

```mermaid
flowchart TD
  CONTRACT["1. Contract layer: cipherrep-types, trait ports, outcome vocabulary (no deps)"]
  DOMAIN["2. Domain layer: cipherrep-reputation, cipherrep-verifier, cipherrep-lifecycle (pure, no I/O)"]
  ADAPTER["3. Adapter layer: cipherrep-sdk, crypto suite adapter [D3/D4 BLOCKED], storage adapters"]
  COMPOSITION["4. Composition layer: cipherrep-ffi, cipherrep-refapp, application wiring"]
  TOOLING["5. Tooling layer: cipherrep-conformance & schema/fixture validators"]

  DOMAIN -->|depends on| CONTRACT
  ADAPTER -.->|implements traits from| CONTRACT
  ADAPTER -->|depends on| DOMAIN
  COMPOSITION -->|wires| DOMAIN
  COMPOSITION -->|wires| ADAPTER
  COMPOSITION -->|depends on| CONTRACT
  TOOLING -->|evaluates| DOMAIN
  TOOLING -->|depends on| CONTRACT
```

## Layer rules (RF-13 alignment)

- **No `domain -> adapter` dependency:** Domain crates (`cipherrep-reputation`, `cipherrep-verifier`, `cipherrep-lifecycle`) MUST NOT depend directly on any cryptographic suite adapter, network crate, clock, or I/O adapter. Cryptographic and storage operations are routed through `contract` traits implemented by `adapter` and wired at `composition`. The earlier `core → crypto suite adapter` edge was removed because it violated this rule.
- **No `contract -> domain` or cycles:** `contract` (`cipherrep-types`) has zero workspace or runtime external dependencies.
- **No `domain -> tooling` or `domain -> composition`:** Tooling (`cipherrep-conformance`) depends on `domain` and `contract`, never the reverse.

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

The layer of wallet, SDK bindings, UI components and QR is not assigned in CR-ENG-001. Provisional placements (`cipherrep-sdk` as `adapter`, `cipherrep-ffi` and `cipherrep-refapp` as `composition`) remain `OWNER DECISION REQUIRED` per [ADR-0010](../../adr/0010-rust-workspace-crate-layout.md) Decision 3.

See [protocol](../../../spec/protocol.md), [implementation plan](../../../PLAN.md), [decision register](../../decision-register.md), [ADR-0010](../../adr/0010-rust-workspace-crate-layout.md), and [crates/README.md](../../../crates/README.md). For exact normative semantics, defer to the finalized versioned protocol and its conformance tests.
