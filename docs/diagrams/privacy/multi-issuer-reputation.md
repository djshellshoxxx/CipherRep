# Multi-issuer reputation

> **Conceptual diagram — implementation-independent.** This is intended behavior, not a claim that cryptographic construction or deployment choices have been finalized. Completeness across issuers (D1) and cryptographic proofs (D3/D4) remain UNRESOLVED.

```mermaid
flowchart TD
 A["🏪 Trusted issuer A"] --> C["🗂️ Eligible domain-specific contributions"]
 B["🏪 Trusted issuer B"] --> C
 K["❔ Completeness input and omission check (D1 UNRESOLVED)"] --> S["🔒 Authenticated aggregate snapshot"]
 C --> P["📜 Explicit composition policy"]
 P --> S
 S --> H["👤 Holder proof (D3/D4 UNRESOLVED)"]
 H --> V["🛡️ Verifier applies own issuer policy"]
```

> **RF-12 caveat:** Without a resolved canonical completeness mechanism (**D1 UNRESOLVED**), a holder or aggregator could omit unfavorable ratings from one or more issuers. Until D1 is resolved, multi-issuer aggregates MUST NOT be claimed as complete reputation.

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
