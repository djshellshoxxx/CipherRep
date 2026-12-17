# End-to-end verification pipeline and compartment separation

> **Conceptual & P10 noncryptographic baseline.** The noncryptographic gates (`P06`, `P02`, `P05`, `R0`) exist as mock/reference crates and fixtures today. The cryptographic gate boundary (`D3/D4`, `D1`, `D2/D5`) is **BLOCKED** until owner decisions are accepted. No real `VALID` reputation claim is reachable without passing the blocked cryptographic gate boundary.

```mermaid
flowchart TD
  subgraph Messaging["CR-COM-001 Secure Messaging Compartment (transport only)"]
    M1["🔒 Authenticated messaging session & delivery channel"]
    M2["🚫 No messaging session keys or peer chat metadata in transcripts"]
    M1 --> M2
  end

  subgraph P10["P10 Noncryptographic Gate Pipeline (implemented mock/reference)"]
    IN["📩 Canonical JSON / fixture input"] --> PARSE["1. Strict decode (reject duplicate keys -> INVALID_ENCODING)"]
    PARSE --> P06["2. P06 Version gate (cipherrep-verifier -> UNSUPPORTED_VERSION / UNSUPPORTED_CRITICAL_FIELD)"]
    P06 --> P02P["3. P02 Policy binding: suite -> domain -> policy -> audience (cipherrep-verifier)"]
    P02P --> P02F["4. P02 Freshness & replay: not-yet-valid -> expiry -> age -> replay (cipherrep-verifier)"]
    P02F --> P05["5. P05 Lifecycle gates: authorization & contribution (cipherrep-lifecycle -> lifecycle_gate)"]
    P05 --> R0["6. R0 Arithmetic gate: N >= M, N > 0, S >= T*N (cipherrep-reputation -> arithmetic_gate: PASS)"]
  end

  subgraph CryptoGate["Cryptographic D3/D4 Gate Boundary (BLOCKED: D1, D2, D3, D4, D5)"]
    D1["❔ D1 Completeness & authenticated snapshot inclusion (BLOCKED)"]
    D2["❔ D2/D5 Issuer trust root & revocation check (BLOCKED)"]
    D3["❔ D3/D4 Signature, commitment & ZK proof verification (BLOCKED)"]
    D1 --> D3
    D2 --> D3
  end

  R0 -->|"Noncryptographic gates passed; cannot emit real VALID alone"| D1
  D3 -->|"Only after D1-D5 resolved & verified"| OUT["✅ Verifier outcome: VALID (or fail-closed INVALID / UNSUPPORTED / STALE / INDETERMINATE)"]
  Messaging -.->|"CR-COM-001 strict boundary: transport payload only, never reputation evidence"| IN
```

## Compartment separation (CR-COM-001)

- **CR-COM-001 Secure Messaging Compartment:** Handles authenticated peer/session transport and message delivery. Session identifiers, ephemeral transport keys, and conversational metadata stay strictly inside the transport layer and MUST NOT be substituted for reputation credentials or embedded in verifier transcripts.
- **Reputation Evidence Compartment:** Processes deterministic policy/domain/audience bindings, lifecycle events, snapshot commitments, and (once D3/D4 are resolved) zero-knowledge proofs. Reputation nullifiers and proof transcripts MUST NOT be reused as messaging correlation identifiers.
- **Fail-closed P10 boundary:** Passing the P10 noncryptographic gates yields `arithmetic_gate: PASS` (and `lifecycle_gate: CONTINUE` for lifecycle paths), never a cryptographic `VALID` verdict (see [reference-app architecture](../../reference-app/architecture.md)).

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


See [implementation plan](../../../PLAN.md), [decision register](../../decision-register.md), [verifier outcomes](../../../spec/verifier-outcomes.md), and [reference-app architecture](../../reference-app/architecture.md).
