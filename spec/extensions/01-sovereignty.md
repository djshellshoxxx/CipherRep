# Digital sovereignty and identity

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 01.1 Self-sovereign identity and pseudonyms

### Requirements and design notes

Holder-controlled keys; pairwise domain identities; no mandatory KYC or biometrics. Separate identities by default.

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

## 01.2 Portability, exit and fork

### Requirements and design notes

Document encrypted export/import, open formats, independent implementations, self-hosting and voluntary exit. No forced upgrades or developer kill switch.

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

## 01.3 Recovery

### Requirements and design notes

Evaluate local encrypted backup and optional threshold recovery; rotate compromised keys with authenticated continuity and scoped revocation.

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

## 01.4 Sovereignty charter

### Requirements and design notes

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

