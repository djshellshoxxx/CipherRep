# CR-COM-001 — Secure communications and retention

Status: owner-directed design draft. Applies to private messaging and sensitive protocol exchanges; public verification artifacts have distinct retention requirements. Complements CR-ENG-001/002 and CR-SEC-001.

## Requirements
- End-to-end authenticated encryption for confidential communications; no plaintext fallback. Evaluate AES-256-GCM and XChaCha20-Poly1305 using reviewed libraries and correct nonce/key lifecycle.
- Optional message expiry, configurable by participants; distinguish expiry after send and after read. Authenticate retention policy and disclose recipient behavior limitations. Remove expired local records and eligible keys, including caches and queued copies; document backup, filesystem and device limitations. Never promise remote deletion or forensic erasure.
- Separate conversational messages from required signed reputation evidence, dispute records and recovery material. Expiry cannot silently invalidate evidence completeness or bypass agreed retention.
- Encrypt data at rest using purpose-specific keys, authenticated storage and explicit recovery policy. Evaluate padding to reduce length leakage and document remaining metadata.
- Deniable storage is an exploratory research objective, not a supported security claim. Assess established literature, threat models, coercion risks and forensic limitations before selecting any design. AES ciphertext resembling random data alone does not establish deniability. No bespoke concealment construction is approved.
- Support a forward-secret communication profile using reviewed authenticated key agreement and ratcheting protocols. Prefer forward secrecy by default where feasible; disclose any non-forward-secret profile and prevent silent downgrade. Distinguish forward secrecy from post-compromise security.
- Optional one-time-pad research profile for narrowly justified use cases: truly random secret material at least as long as plaintext, securely pre-distributed, never reused, independent authentication, explicit key lifecycle and fail-closed exhaustion. No claim of information-theoretic integrity or endpoint security. Do not implement before independent review of feasibility and lifecycle.
- No custom cryptographic primitives. All suites require versioning, threat analysis, independent review and conformance vectors.

## Compartment boundaries
Transport has no plaintext or raw custody keys; message processing receives only authorized data; storage, key custody and retention scheduler have separate scoped authority. Avoid sensitive logs and mandatory telemetry. Apply CR-SEC-001 platform isolation requirements.

```mermaid
flowchart TD
 A[Choose communication policy] --> B[Authenticate peer and negotiate approved suite]
 B --> C[Encrypt and authenticate message]
 C --> D[Transport encrypted envelope]
 D --> E[Validate and decrypt in authorized compartment]
 E --> F[Apply agreed retention policy]
 F --> G{Expired?}
 G -->|Yes| H[Remove eligible local records and keys]
 G -->|No| I[Retain encrypted record]
```

## Qualification
Test suite negotiation, downgrade rejection, replay, tampering, key rotation, expiry across restart, clock uncertainty, backup restoration, offline queues, key exhaustion, retention conflicts, metadata leakage and compartment isolation. Forward secrecy claims require explicit compromise assumptions and independent review. Research profiles remain disabled until approved. No implementation or security qualification is claimed.
