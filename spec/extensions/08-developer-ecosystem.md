# Developer ecosystem and release qualification

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 08.1 Specification and governance

Class and readiness: core-required (governance gate). Readiness: needs-decision.

### Design notes (informative; requirements are PROPOSED until reconciled)

CRPS and proposed CRIP process; public versioning, transparent review, independent implementations and open licensing decision pending.

### Workflow

```mermaid
flowchart TD
  N0["Submit proposal"]
  N1["review compatibility and threats"]
  N2["publish decision"]
  N3["version spec"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

No normative release without approved suite, encoding and independent conformance.

PROPOSED measurable form (N not calibrated): no normative release without approved suite, encoding and independent conformance (conformance.md).

### Open decisions

- OWNER DECISION REQUIRED: licence (charter S02 requires review before fork-rights claims).
- CRPS and CRIP are not defined in this file; definitions needed.
- Public review process and rationale requirements: see charter Governance.


## 08.2 SDKs and tools

Class and readiness: optional. Readiness: defer.

### Design notes (informative; requirements are PROPOSED until reconciled)

Rust reference core, WASM, TypeScript/JS, Python, Go, C ABI, CLI, local wallet, QR exchange, offline verifier, policy simulator and integration templates.

### Workflow

```mermaid
flowchart TD
  N0["Implement core"]
  N1["expose stable interface"]
  N2["run vectors"]
  N3["publish qualified adapter"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Cross-language golden vectors, parser fuzzing, browser/Tor tests, stress tests and independent audits.

PROPOSED measurable form (N not calibrated): 100% of conformance vectors (conformance.md) pass per SDK; N fuzz iterations with 0 crashes; audit scope TBD.

### Open decisions

- SDK list is roadmap only; no commitment or qualification is implied.
- Conformance vectors per SDK: conformance.md.
- Fuzzing targets and audit scope: undefined.


## 08.3 Roadmap and safety gates

Class and readiness: process and documentation only. Readiness: n/a.

### Design notes (informative; requirements are PROPOSED until reconciled)

Sequence sovereignty, credentials, integrity, decentralized transport, integrations and advanced research (PROPOSED order; not reconciled with README.md release gates, which put completeness first). Keep research profiles non-production until qualified.

### Workflow

```mermaid
flowchart TD
  N0["Draft"]
  N1["review"]
  N2["prototype"]
  N3["test"]
  N4["audit"]
  N5["release decision"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
  N3 --> N4
  N4 --> N5
```

### Acceptance criteria

No security claim based on docs; track implementation and qualification separately.

PROPOSED measurable form (N not calibrated): no security claim based on docs; implementation and qualification tracked separately.

### Open decisions

- OWNER DECISION REQUIRED: order of the sequence. README.md release gates require completeness, issuer trust, revocation, privacy, key lifecycle and canonical encoding before normative adoption, so integrity is a blocker, not a later step. Reconcile.
- Keep research profiles non-production until qualified (kept as written).


