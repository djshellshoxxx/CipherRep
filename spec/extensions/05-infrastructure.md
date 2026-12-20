# Infrastructure and interoperability

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 05.1 Transport independence

Class and readiness: core-required (principle: protocol.md §1); adapters optional. Readiness: needs-decision (canonical encoding).

### Design notes (informative; requirements are PROPOSED until reconciled)

Define canonical messages independent of local storage, direct P2P, federation, Tor, I2P and optional blockchain adapters; no mandatory token or service. Tor and I2P are transport options only; they are not an anonymity or censorship-resistance guarantee (protocol.md §9; charter Limits).

### Workflow

```mermaid
flowchart TD
  N0["Choose adapter"]
  N1["transfer canonical envelope"]
  N2["validate locally"]
  N0 --> N1
  N1 --> N2
```

### Acceptance criteria

Cross-adapter byte equivalence; assess metadata, availability and censorship limitations.

PROPOSED measurable form (N not calibrated): cross-adapter byte-identical canonical envelope across N=20 vectors; 0 adapter-specific fields in canonical bytes.

### Open decisions

- Canonical encoding (protocol.md §6, wire-format.md): blocking.
- Adapter interface: undefined.
- Per-adapter metadata exposure and availability limits: to be declared per adapter.


## 05.2 Synchronization

Class and readiness: core-required (snapshot authentication, protocol.md §8 step 4). Readiness: needs-decision (completeness blocker).

### Design notes (informative; requirements are PROPOSED until reconciled)

Authenticate snapshots and updates, detect rollback and conflicts; never silently choose a conflicting history.

### Workflow

```mermaid
flowchart TD
  N0["Receive update"]
  N1["verify ancestry"]
  N2["accept or flag conflict"]
  N0 --> N1
  N1 --> N2
```

### Acceptance criteria

Test partition, replay, stale state, malicious peer and recovery.

PROPOSED measurable form (N not calibrated): 100% of forked-history inputs flagged as conflict and none accepted silently; 100% of rollbacks to an older snapshot rejected with STALE_SNAPSHOT (verifier-outcomes.md).

### Open decisions

- Set completeness: open blocker (protocol.md §12).
- Synchronization protocol: not specified.
- Rollback detection needs an authenticated monotonic reference; undefined.
- Conflict handling: flag and surface, never auto-select (lifecycle-contracts.md: corrections create an auditable replacement).
- Schema: AggregateSnapshot (protocol.md §5).


## 05.3 Optional blockchain

Class and readiness: optional. Readiness: defer.

### Design notes (informative; requirements are PROPOSED until reconciled)

Evaluate commitments or verification only; no personal data or stable identifiers on public chains by default; disclose permanence, cost and correlation.

### Workflow

```mermaid
flowchart TD
  N0["Choose optional chain profile"]
  N1["review leakage"]
  N2["anchor commitment"]
  N3["verify"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Test reorg, unavailable chain and adapter isolation; no mandatory chain dependency.

PROPOSED measurable form (N not calibrated): with the chain unavailable, 100% of verifications return TRUST_DATA_UNAVAILABLE or INDETERMINATE, never VALID by default (verifier-outcomes.md).

### Open decisions

- Scope: commitments or verification data only; no personal data or stable identifiers on public chains by default.
- Disclosure format for permanence, cost and correlation: undefined.
- OWNER DECISION REQUIRED: reorg-depth policy.


