# Credential lifecycle

> Conceptual workflow only. Exact protocol semantics, security properties and deployment choices remain undecided.

> **Warning (legacy diagram):** `Authorized --> Issued` and `Included --> Expired` are legacy combined-diagram edges withdrawn in [protocol-state-machines.md](../../spec/protocol-state-machines.md); see [lifecycle-contracts.md](../../spec/lifecycle-contracts.md) for current authorization and contribution transitions.

```mermaid
stateDiagram-v2
  [*] --> Authorized
  Authorized --> Issued
  Issued --> Validated
  Validated --> Included
  Included --> Revoked
  Included --> Expired
  Included --> Superseded
```

See [protocol specification](../../spec/protocol.md), [architecture](../../ARCHITECTURE.md), and [trust model](../../spec/trust-model.md).
