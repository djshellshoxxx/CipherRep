# Conventional versus private reputation

> **Illustrative conceptual comparison — implementation-independent.** This diagram illustrates an intended privacy goal, not an implemented property or a claim that cryptographic construction, leakage policy (D5), or completeness (D1) have been finalized.

```mermaid
flowchart LR
 subgraph Conventional["Conventional (illustrative)"]
 A["👤 User"] --> B["📜 Public ratings and transaction history"]
 B --> C["🏪 Receiving platform"]
 end
 subgraph CipherRep["CipherRep (illustrative goal — D1/D3/D5 UNRESOLVED)"]
 D["👤 Holder"] --> E["🔒 Threshold proof"]
 I["🏪 Issuer trust and snapshot root (D1/D2 UNRESOLVED)"] --> E
 E --> F["🛡️ Receiving verifier"]
 L["⚠️ Caveat: public count, issuer, and completeness leakage unresolved (D1/D5)"] -. caveat .-> F
 end
```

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


See [protocol](../../../spec/protocol.md), [implementation plan](../../../PLAN.md), and [decision register](../../decision-register.md). For exact normative semantics, defer to the finalized versioned protocol and its conformance tests.
