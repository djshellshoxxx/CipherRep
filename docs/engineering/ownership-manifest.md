# Engineering ownership manifest

Who is editing what right now, so parallel engineering sessions do not collide. This is a coordination record, not a protocol or architecture document, and it decides nothing about owner gates D1 to D5.

**Rules**

- Treat every surface listed as **claimed** as occupied. Take it over only after a written handoff in the pull request that holds the claim.
- Lane branches named `lane/*` are local to the claiming session. They reach GitHub only through the integration branch.
- Final merges are serialized. Each merge is revalidated against the then-current `main`.
- A row is removed or marked **released** when its pull request merges or closes.

## Active claims on `main`

None currently active on `main` (all pull request 29 lanes merged and released).

## Retained external branch claims

| Branch | Head | Claimed scope | Coordination rule |
|---|---|---|---|
| `agy/core-protocol-r1` | `ba0cd62b` | P13 claim-scope, traceability, `experimental/cipherrep-attest`, `experimental/cipherrep-translog` | Reconcile with current `main` before editing these paths. |

## Archive

- Merged pull request 29 (Rounds 1–5) lane log: [docs/history/pr29-ownership-log.md](../history/pr29-ownership-log.md)
- Persistent branch and component inventory: [repo-inventory.json](repo-inventory.json)
