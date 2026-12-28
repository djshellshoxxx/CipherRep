# Credential lifecycle

> Conceptual workflow only. Exact protocol semantics, security properties and deployment choices remain undecided.

> **Warning (legacy diagram):** `Authorized --> Issued` is explicitly withdrawn in [protocol-state-machines.md](../../spec/protocol-state-machines.md) (along with `Issued -> Rejected` and `Authorized -> Expired`), and `Issued --> Validated` / `Included --> Expired` do not exist in the current separated Authorization and Contribution machines ([lifecycle-contracts.md](../../spec/lifecycle-contracts.md), [protocol-state-machines.md](../../spec/protocol-state-machines.md)).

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
