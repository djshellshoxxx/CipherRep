# Developer ecosystem and release qualification

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 08.1 Specification and governance

### Requirements and design notes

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

## 08.2 SDKs and tools

### Requirements and design notes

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

## 08.3 Roadmap and safety gates

### Requirements and design notes

Sequence sovereignty, credentials, integrity, decentralized transport, integrations and advanced research. Keep research profiles non-production until qualified.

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

### Open decisions

Finalize message schemas, trust assumptions, failure semantics and compatibility with the core specification before implementation. Record evidence and residual risks in the threat model.

