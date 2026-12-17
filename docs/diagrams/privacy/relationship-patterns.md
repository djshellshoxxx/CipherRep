# Relationship pattern comparison

> **Conceptual policy diagram — implementation-independent.** Qualitative policy goal only; not a finished formula or proof of non-collusion.

```mermaid
flowchart LR
 A["👤 One counterparty × 100"] --> D["⚠️ Concentrated"]
 B["👥 100 counterparties × 1"] --> E["⚖️ Broad but shallow"]
 C["👥 20 counterparties × 5"] --> F["📊 Broad repeat relationships"]
 D --> G["🛡️ Policy-defined confidence"]
 E --> G
 F --> G
 W["⚠️ Collusion caveat: repeat transactions can still be fabricated by colluding actors"] -. caveat .-> G
```

Qualitative policy goal only. Counterparty identities and transactions must be eligible and authentic; collusion and Sybil fabrication remain possible ([ADR-0009](../../adr/0009-relationship-diversity-weighting.md)).
