# Trust and collusion model

> **Status:** Planning draft; not a finalized normative specification or implemented feature.

## Purpose

Specify issuer, aggregator, custodian, holder and verifier trust assumptions.

## Proposed design

Evaluate collusion scenarios and specify minimum honest parties; do not assume a threshold key prevents colluding custodians from decrypting.

## Conceptual diagram

```mermaid
flowchart LR
  I[Issuer trust] --> Q[Eligible rating set]
  A[Aggregator integrity] --> Q
  K[Key custodian threshold] --> D[Privacy assumption]
  Q --> V[Verifier confidence]
  D --> V
```

## Proposed role additions (PROPOSED)

Status: PROPOSED. Not normative. The existing roles above (issuer, aggregator, custodian, holder, verifier) are unchanged. Two roles that appear in deployment and engineering documents are not yet in this model. Protocol roles are defined in [protocol](protocol.md) §2.

| Role | Visible information | Compromise consequence | Recovery | Source and tie to CR-SEC-001 |
|---|---|---|---|---|
| Storage provider (adapter role, not a protocol role) | Encrypted records, record sizes, access timing and counts. Plaintext only if keys are co-located with records, which is prohibited. | Rollback or deletion of records causes stale state to be accepted. Integrity and rollback detection are required; confidentiality holds only if records are encrypted at rest with purpose-specific keys. | Authenticated restore with rollback detection. Export and import tests (CR-ENG-001 MOD-13). Retention deletion is local only; no remote deletion is promised. | [CR-ENG-001](../docs/engineering/CR-ENG-001-modular-portability.md) storage row. [CR-COM-001](../docs/engineering/CR-COM-001-secure-communications.md) requires separate scoped storage authority. CR-SEC-001 §2 has no storage compartment today; the storage compartment is a PROPOSED addition. |
| Application operator (deployment operator, hosted, federated or threshold) | Whatever its deployment profile exposes: network metadata, logs (which must be redacted), hosted aggregation inputs, and any co-located roles. | Co-locating aggregator, issuer and custodian is collusion across roles. The operator can deny service, and its availability is operator-dependent. No mandatory remote kill switch (CR-SEC-001 SEC-08). | Per deployment profile. Compartment restart and revocation, and signed-update rollback policy. A trust change for each co-located role must be documented. | [Deployment models](../docs/deployment-models.md) (CR-SEC-001 profiles). CR-SEC-001 controls on ambient authority (SEC-12), privacy-preserving audit and logs (SEC-13) and kill switch (SEC-08) apply. |

OWNER DECISION REQUIRED: whether storage provider and application operator become protocol roles in [protocol](protocol.md) §2, or remain implementation roles. Registry (protocol §2) is not yet in this table. Recommendation: add an explicit row before any deployment profile is accepted, and keep storage provider as an adapter role.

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
