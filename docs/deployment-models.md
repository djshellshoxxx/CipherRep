# Deployment models

> **Status:** Planning draft; not a finalized normative specification or implemented feature.

## Purpose

Compare single-operator, threshold-operated, federated and decentralized approaches.

## Proposed design

List key custody, availability, collusion, auditability, costs and privacy tradeoffs for each. Do not imply full decentralization without a design.

## Conceptual diagram

```mermaid
flowchart TD
  P[CipherRep protocol] --> L[Local application]
  P --> H[Hosted aggregation]
  P --> F[Federated issuers]
  P --> T[Threshold-operated custodians]
```

## CR-SEC-001 deployment profiles (PROPOSED)

Status: PROPOSED. The topologies above and the CR-SEC-001 profiles below are separate axes. A topology picks who operates what. A profile picks how the software is isolated on the host. [CR-SEC-001](engineering/CR-SEC-001-compartmentalization.md) §5 requires baseline and hardened profiles to be defined before implementation. Each profile MUST disclose its trusted computing base (TCB) and the protections it does not provide. No profile claims absolute containment.

| Profile | Typical topology | Isolation mechanism | TCB disclosure (what is trusted) | Not provided |
|---|---|---|---|---|
| Native | Local application | Separate OS processes, restricted identities, sandboxing, filesystem and network permissions | OS kernel, the platform sandbox mechanism (differs on Linux, Windows and macOS), and the local user session | Platform-specific enforcement must be tested per OS; no uniform guarantee |
| Browser | Local application in a browser (not in the mapping above) | Workers and WASM; separate origins, sandboxed frames, strict messaging, CSP | Browser engine, same-origin application code, extensions, and the browser's key storage | Not a sufficient boundary against compromised same-origin code. No native-equivalent isolation claim. High-assurance custody needs an external signer or native companion. |
| Container or service | Hosted aggregation, federated issuers | Separate identities, namespaces, restricted capabilities, resource limits; no privileged containers or shared host sockets by default | Host kernel (containers share it), container runtime, orchestrator, and the operator | Kernel-level isolation. VM isolation may be needed for stronger profiles. |
| Offline | Recovery and custody where feasible | No network capability; authenticated transfer and independent verification of imported data | Transfer medium, the device doing verification, and the person handling the medium | Online attacks on the transfer medium are only detected if the import is authenticated |

Mapping notes (PROPOSED): local application maps to Native; hosted aggregation maps to Container or service; threshold-operated custodians map to an external signer or Offline profile; federated issuers map to Container or service. The Browser profile is not in the original topology list and must be added if a browser deployment is planned.

OWNER DECISION REQUIRED: which baseline profile is defined first, and whether a hardened profile is required before the first hosted deployment (CR-SEC-001 §5 and §9). Recommendation: Native as baseline for the local application, and Container or service as the hosted baseline, both with TCB disclosure written before any implementation.

## Decisions required

- Define the exact trust assumptions and verifier-visible inputs.
- Select canonical serialization, algorithms and parameters where applicable.
- Define failure cases, privacy leakage, and independent test vectors.
- Record the accepted design in an ADR before treating this as normative.

## Acceptance criteria

- Reviewable specification with explicit MUST/SHOULD requirements once finalized.
- Positive and negative cross-language conformance fixtures.
- Documented threat-model implications and versioning.

See [protocol draft](../spec/protocol.md) and [threat model](../spec/threat-model.md) where applicable.
