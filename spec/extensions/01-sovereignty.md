# Digital sovereignty and identity

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 01.1 Self-sovereign identity and pseudonyms

Class and readiness: core-required (principle: charter S03, S11); pairwise-domain design optional. Readiness: needs-decision.

### Design notes (informative; requirements are PROPOSED until reconciled)

Holder-controlled keys; pairwise domain identities; no mandatory KYC or biometrics. Separate identities by default. Pairwise identities reduce cross-domain linkage only; they are not Sybil resistance (terminology.md).

### Workflow

```mermaid
flowchart TD
  N0["Create local keys"]
  N1["choose domain"]
  N2["consent to credential binding"]
  N0 --> N1
  N1 --> N2
```

### Acceptance criteria

Test cross-domain correlation and key ownership; no global identifier.

PROPOSED measurable form (N not calibrated): 0 global identifiers in presentation fields across N=2 domains (field list to be enumerated); cross-domain linkage succeeds only at the rate stated in the declared leakage model.

### Open decisions

- Key-ownership proof: mechanism and signature suite (NEEDS-DECISION; no suite selected, see 06.1 and 06.2).
- Pairwise domain identifier derivation and domain registry (identifiers-and-policy.md domain separation).
- Leakage model: which presentation fields count as linkable across domains.
- Schema: enumerate presentation fields against protocol.md §5 (ReputationPresentation); no new object defined here.
- Pseudonymity is not Sybil resistance (terminology.md); no text may present pairwise IDs as Sybil resistance.


## 01.2 Portability, exit and fork

Class and readiness: core-required (charter S01, S09). Readiness: needs-decision (canonical encoding).

### Design notes (informative; requirements are PROPOSED until reconciled)

Document encrypted export/import, open formats, independent implementations, self-hosting and voluntary exit. No forced upgrades or developer kill switch. Encryption scheme for export is an open decision (see below).

### Workflow

```mermaid
flowchart TD
  N0["Export"]
  N1["validate manifest"]
  N2["import"]
  N3["verify independently"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Round-trip across implementations; reject tampering; no promise to erase third-party records.

PROPOSED measurable form (N not calibrated): byte-identical export-import round trip in >=2 independent implementations; 100% of N corrupted exports rejected with INVALID_ENCODING or INVALID_SIGNATURE (verifier-outcomes.md).

### Proposed state table (PROPOSAL, not normative)

```mermaid
stateDiagram-v2
  [*] --> Exported
  Exported --> Validated
  Validated --> Imported
  Validated --> Rejected
  Imported --> [*]
  Rejected --> [*]
```

### Open decisions

- Canonical encoding of the export package (protocol.md §6, wire-format.md): blocking.
- Schema: ExportManifest is a new object, not defined in protocol.md §5; proposed only.
- OWNER DECISION REQUIRED: integrity protection (signature or MAC) and export encryption. Options: a specific suite from 06.1 after audit, or defer. No primitive is selected here; no custom cryptography.
- Version and compatibility check on import (versioning-and-compatibility.md).
- Charter S01 disclosure: text that third-party records are not erased on export must be shown to holders.


## 01.3 Recovery

Class and readiness: core-required for encrypted backup (charter S08); threshold recovery optional. Readiness: needs-decision.

### Design notes (informative; requirements are PROPOSED until reconciled)

Evaluate local encrypted backup and optional threshold recovery; rotate compromised keys with authenticated continuity and scoped revocation. Threshold recovery is not decided; see the owner decision below.

### Workflow

```mermaid
flowchart TD
  N0["Choose recovery policy"]
  N1["verify recovery authority"]
  N2["rotate"]
  N3["refresh status"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Test lost shares, rollback, compromised keys and unauthorized recovery.

PROPOSED measurable form (N not calibrated): clean-environment restore succeeds; 100% of N stale-state or below-threshold share sets fail closed.

### Proposed state table (PROPOSAL, not normative)

```mermaid
stateDiagram-v2
  [*] --> Request
  Request --> Authorized
  Request --> Rejected
  Authorized --> Rotated
  Rotated --> Reported
  Reported --> [*]
  Rejected --> [*]
```

### Open decisions

- OWNER DECISION REQUIRED: is threshold recovery in scope. Options: (a) encrypted local backup only; (b) backup plus threshold recovery with a stated custodian-collusion assumption; (c) defer threshold recovery. Recommendation (PROPOSED): (a) now, (c) until trust assumptions are reviewed.
- trust-model.md: a threshold key does not prevent colluding custodians from decrypting; any threshold text must carry this caveat.
- Recovery authority verification and rollback detection method (authenticated continuity).
- Scope of revocation after recovery.
- Schema: RecoveryPolicy and RecoveryAuthority are new objects, not defined; protocol.md §2 custodians and §7 custody apply.


## 01.4 Sovereignty charter

Class and readiness: core-required (charter). Readiness: needs-decision (dedupe).

### Design notes (informative; requirements are PROPOSED until reconciled)

Protect privacy, pseudonymity, exit, fork, self-hosting, trust choice, appeal, recovery, portability, disengagement, compartmentalization and independent verification.

### Workflow

```mermaid
flowchart TD
  N0["Review policy"]
  N1["accept voluntarily or decline"]
  N2["export on exit"]
  N0 --> N1
  N1 --> N2
```

### Acceptance criteria

Map each right to conformance tests; no mandatory telemetry or global blacklist.

PROPOSED measurable form (N not calibrated): each right S01 to S12 maps to its charter conformance-evidence line; 0 mandatory telemetry or global blacklist paths.

### Open decisions

- OWNER DECISION REQUIRED: one authoritative copy of rights S01 to S12. Options: spec/sovereignty-charter.md, or this section. Recommendation (PROPOSED): the charter file, with this section linking to it.
- Until decided, this section is a summary and does not add rights or conformance tests.


