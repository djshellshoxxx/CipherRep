# CR-SEC-001 — Compartmentalized security and operational resilience

Status: owner-directed design requirement; draft pending review. Applies to every CipherRep application, irrespective of implementation language. Complements CR-ENG-001 and CR-ENG-002. No absolute containment guarantee is claimed.

## 1. Security objective

Assume any individual application component may be compromised, including through an unknown vulnerability. MUST minimize blast radius using enforceable isolation, least privilege, explicit information flows and independent authorization. Logical modules alone are not security boundaries. Document trusted computing base, shared dependencies and residual risks. Compromise of kernel, hypervisor, browser engine, hardware or trusted authorization path may defeat multiple compartments.

## 2. Proposed compartments

| Compartment | Allowed authority | Prohibited by default |
|---|---|---|
| UI | Display public data and request operations | Raw private keys, direct signing, unrestricted storage |
| Network | Transfer bounded canonical envelopes | Key custody, private credential database |
| Parser | Decode bounded untrusted inputs | Network, secrets, signing |
| Credential vault | Store encrypted records and release authorized minimum data | Arbitrary network and UI access |
| Key custody | Authorized cryptographic operations | Export raw keys, arbitrary signing requests |
| Proof worker | Minimum witness required for approved proof | Unrelated credentials, unrestricted network |
| Verifier | Public inputs and authenticated trust material | Holder secrets, state-changing authority |
| Policy engine | Evaluate explicit policy | Direct key custody or network |
| Recovery | Explicitly authorized recovery operations | Routine application access to recovery material |
| Audit | Minimal redacted security events | Raw credentials, keys, full transaction histories |
| Updates | Verify signed release metadata | Unilateral modification of trust roots or secret access |

These are logical security domains; deployment profiles define actual process and sandbox boundaries. Co-location requires documented risk analysis; it cannot be represented as independent isolation.

## 3. Architecture

```mermaid
flowchart TD
 U[Untrusted UI] --> B[Capability and authorization boundary]
 N[Network adapter] --> P[Isolated parser]
 P --> B
 B --> V[Credential vault]
 B --> W[Proof worker]
 B --> K[Key custody]
 B --> T[Policy and verifier]
 R[Offline recovery compartment] -. Explicit recovery ceremony .-> K
 B --> A[Redacted audit]
```

Arrows denote authorized requests, not unrestricted memory or filesystem access. Broker must be minimal, independently reviewed and treated as part of the trusted computing base. A compromised broker remains a residual risk.

## 4. Mandatory controls

SEC-01: deny by default; per-compartment capability allowlists for filesystem, network, IPC, secrets and execution.
SEC-02: separate address spaces or equivalent independently enforced isolation for mutually distrustful high-risk components; language memory safety is supplementary.
SEC-03: authenticated, bounded, versioned IPC; validate untrusted messages and reject unauthorized operations, replay and context mismatch.
SEC-04: separate keys by purpose and domain; use non-exportable custody where supported. Signing authority MUST bind exact operation, audience, policy and consent; non-exportability alone does not prevent misuse.
SEC-05: isolate untrusted parsing, transport and optional plugins from private witnesses and signing.
SEC-06: minimize witness exposure and lifetime; no secrets in logs, crash reports, telemetry or shared caches.
SEC-07: deny unnecessary network egress; explicitly disclose allowed destinations and metadata leakage.
SEC-08: authenticated updates, dependency provenance, rollback policy and separate release authorization. No mandatory remote kill switch.
SEC-09: bounded CPU, memory, message size and queues; isolate failures and enforce timeouts.
SEC-10: compartment-specific credential revocation, quarantine, restart and recovery; fail closed for security-critical dependencies.
SEC-11: independent trusted confirmation for high-impact operations where supported; compromised UI must not be sole authorization authority.
SEC-12: no shared privileged service account or ambient administrator authority; use dedicated identities where applicable.
SEC-13: explicit data-flow inventory and privacy-preserving audit; audit events must not create global tracking identifiers.
SEC-14: no silent fallback to weaker isolation. Expose profile limitations and reject operations requiring unavailable protections.

## 5. Deployment profiles

Native: separate OS processes and restricted identities, sandboxing, filesystem and network permissions; platform-specific enforcement must be tested. Linux, Windows and macOS mechanisms differ.

Browser: workers and WASM can separate execution but are not sufficient independent security boundaries against compromised same-origin application code. Evaluate separate origins, sandboxed frames, strict messaging and CSP; document browser and extension trust. High-assurance custody may require an independently trusted external signer or native companion. No claim of native-equivalent isolation.

Container/service: separate identities, namespaces, restricted capabilities and resource limits; no privileged containers or shared host sockets by default. Containers share a kernel. VM isolation may be appropriate for stronger profiles.

Offline: no network capability for recovery or custody where feasible; authenticated transfer and independent verification of imported data.

Define baseline and hardened profiles before implementation. All profiles must disclose their trusted computing base and unsupported protections.

## 6. Incident containment

```mermaid
flowchart TD
 A[Suspected component compromise] --> B[Quarantine affected capability]
 B --> C[Preserve minimal authorized evidence]
 C --> D[Assess affected secrets and trust roots]
 D --> E{Security-critical authority affected?}
 E -->|Yes| F[Stop dependent operations and rotate or revoke]
 E -->|No| G[Keep independently safe functions available]
 F --> H[Restore verified component and state]
 G --> H
 H --> I[Requalify before restoring authority]
```

Never continue a dependent operation when its security assumptions are no longer satisfied. Recovery must not silently accept stale or conflicting state.

## 7. Qualification gates

For every compartment publish assets, privileges, allowed flows, trusted dependencies, assumed compromise impact, containment mechanism and evidence. Use synthetic credentials and controlled fault injection. Required tests: unauthorized IPC rejection; forbidden filesystem/network access; secret isolation; malformed input rejection; crash and resource exhaustion containment; unauthorized signing refusal; revoked capability rejection; update integrity; recovery and rollback; privacy-safe logs; profile-specific boundary tests. Independently review shared dependencies and broker trust. Record actual impact versus permitted blast radius. A failing critical gate blocks release. No test suite proves immunity to all unknown vulnerabilities.

## 8. Protocol implications

Protocol messages must support role-scoped authorization, audience and purpose binding, explicit freshness and revocation, minimal disclosure, independently verifiable proofs and portable recovery. The wire protocol cannot enforce host process isolation; implementation conformance profiles must separately specify and verify deployment controls. Reconcile with core threat model and conformance specification before normative release.

## 9. Rollout

Create compartment inventory and data-flow diagrams; define capability contracts; select platform isolation profiles; build a minimal synthetic containment harness; integrate per-compartment tests into CI; require independent review before production use. No implementation or qualification is claimed by this document.
