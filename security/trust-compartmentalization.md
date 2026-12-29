# Trust and compartmentalization matrix (PROPOSED)

> **Status:** Planning draft; every rule below is **PROPOSED**. Role set is taken from `spec/protocol.md:13-19` (`spec/trust-model.md:7` asks for trust assumptions per role); `storage providers` and `application operators` are not protocol roles on main and are marked OPTIONAL / UNDECIDED. Software compartments follow [CR-SEC-001](../docs/engineering/CR-SEC-001-compartmentalization.md) (merged on `main`; closes `RF-18`). Logical compartments are not isolation boundaries. AI-assisted drafting; not an independent audit.

## Related

- [Defensive security requirements](defensive-requirements.md)
- [Synthetic acceptance cases](acceptance-cases.md)
- [Review findings](review-findings.md)
- [Protocol draft](../spec/protocol.md) (roles at lines 13-19; one actor may play several roles, line 21)
- [Trust model](../spec/trust-model.md), [threat model](../spec/threat-model.md)
- [Aggregation integrity](../spec/aggregation-integrity.md), [native issuance policy](../spec/native-issuance-policy.md)
- [Deployment models](../docs/deployment-models.md), [decision register](../docs/decision-register.md)
- [Privacy data-visibility diagram](../docs/diagrams/privacy/data-visibility.md); engineering standards [CR-SEC-001](../docs/engineering/CR-SEC-001-compartmentalization.md), [CR-ENG-001](../docs/engineering/CR-ENG-001-modular-portability.md), [CR-COM-001](../docs/engineering/CR-COM-001-secure-communications.md)

## 1. Role matrix

Column meanings: **Req trust** = trust the design cannot function without. **Opt trust** = trust that only applies if a deployment profile uses the role. **Visible** = information the role can observe, per the sources; *undecided* where the sources do not settle it. **Auth boundary** = what the role is authorized to do. **Lifecycle** = credential lifecycle duty. **Compromise** = consequence of compromise. **Recovery** = recovery duty. **Revocation** = revocation duty.

| Role | Req trust | Opt trust | Visible | Auth boundary | Lifecycle duty | Compromise consequence | Recovery duty | Revocation duty |
|---|---|---|---|---|---|---|---|---|
| Rater | Own key custody (SEC-04 in CR-SEC-001). Rating truthfulness is not established by the protocol (`spec/trust-model.md`). | None. | Own plaintext rating, own authorization. Other ratings: not visible by design (`spec/protocol.md` confidentiality goal). | Submit one rating per held authorization for a verified event. | Holds authorization until use or expiry. | Forged or duplicate contributions for own authorizations only; duplicates bounded by one-use nullifier (`spec/threat-model.md:20`, mechanism undecided). PROPOSED, under D2/D3: cannot mint slots without an issuer signature. | Re-obtain authorization from issuer; report compromise. | Report own compromised key to issuer for revocation of unused authorizations. |
| Eligibility issuer | Authenticity of its own signing key; event eligibility decisions (`spec/threat-model.md:19`). Not a truth oracle for rating content. | Admission by verifiers under their own issuer policy (T01; D2). | Event identifiers, eligibility decisions, issuance counts. Linkability to holder: *undecided* (D2 / D5). | Issue authorizations only for verified completed events, under its issuance policy (`spec/native-issuance-policy.md:8`). | Key rotation; publish status for revocation. | Fake authorizations for all its events; verifiers pinned to it accept them (`spec/threat-model.md:13`). Blast radius (inference from the adversary list at `spec/threat-model.md:13`, not a spec statement): all its issuance. | Rotate key; re-issue authorizations for valid unused events only. | Revoke authorizations and credentials; publish authenticated status source. |
| Holder | Own device and credential custody (SEC-04, SEC-06). PROPOSED, under the D5 leakage policy: holder does not need to trust the verifier to protect its own witness (not established). | Optional external signer for high-assurance custody (CR-SEC-001 browser profile). | Own credentials, witness (ratings, count), presentation secrets, chosen audience. | Build presentations for a verifier-selected policy, domain, suite and audience, from an authenticated snapshot. | Holds credentials and presentation secrets; minimizes witness lifetime (SEC-06). | Witness leak enables linkage and disclosure of individual ratings. Replay succeeds only where verifier lacks challenge or freshness checks (`spec/threat-model.md:8`). | Re-issuance from issuer; restore from recovery material only under explicit ceremony. | Discard presentation secrets on revocation; inform issuer of compromise. |
| Aggregator | Integrity and completeness of the eligible set (`spec/trust-model.md`; `spec/aggregation-integrity.md:11`). Completeness depends on D1 (unresolved). | Encrypted-aggregation role per ADR 0002 (proposed). | Ciphertexts, commitments, eligibility evidence, snapshot metadata, timing and network metadata. Plaintext: none only if encryption design holds (undecided). | Validate contributions and publish snapshots; must not add or remove contributions outside the committed rule (D1). | Maintain committed ledger; no key material for decryption. | Omitted low ratings or fabricated entries (`spec/threat-model.md:13`). PROPOSED, under the D3 signature scheme: cannot forge eligibility without issuer keys, but can omit. | Rebuild snapshot from authenticated inputs; publish corrections as auditable events (`spec/lifecycle-contracts.md:7`). | Mark superseded or revoked contributions as auditable events, never silent mutation. |
| Verifier | Pinned local trust roots, policy, clock (`spec/threat-model.md:29`; `CR-ENG-001` verifier row). Must not hold holder secrets (CR-SEC-001). | Trust registry as a source of policy material (`docs/diagrams/privacy/data-visibility.md`). | Public inputs, presentation, authenticated trust material, policy id. Threshold probing exposure (`spec/threat-model.md:26`). | Return one primary status; VALID only per `spec/verifier-outcomes.md:5`. No state-changing authority. | Maintains challenge store and trust-root pins; lifetime of challenge store undecided (D5). | Accepting invalid claims is the core failure. Compromise also yields probing capacity. | Restore pins from authenticated source; re-verify recent decisions after restore. | Apply authenticated revocation status; return INDETERMINATE when status is unavailable. |
| Key custodian (threshold) | Threshold honesty assumption, set per D2 (`spec/trust-model.md:11`; `:28` and `:34` ask for test vectors and fixtures, not threshold text). | None. | Decryption shares; plaintext where threshold decryption reveals it (undecided). | Authorized decryption operations only; no arbitrary signing requests (CR-SEC-001 key custody row). | Share generation, rotation and resharing (`security/key-management.md`, planning draft). | Collusion at threshold decrypts individual ratings (`spec/trust-model.md:11`). Single custodian: share exposure. | Share re-issuance under explicit ceremony. | Retire and rotate shares on compromise. |
| Registry (protocol role, not in requested list) | Authenticity of policy and suite identifiers (`spec/protocol.md:19`). | None. | Published policy and suite metadata. | Publish versioned policy material; no state-changing authority over holders. | Version and sign policy releases. | Verifiers following a compromised registry accept substituted policy (T08). | Restore from signed release history; no silent rollback. | Withdraw policy versions by signed notice. |
| Storage provider (OPTIONAL, adapter role, not a protocol role) | None for confidentiality if records are encrypted at rest with purpose-specific keys (CR-COM-001). Integrity and rollback trust required. | Hosting of encrypted records. | Encrypted records, record sizes, access timing, counts (metadata; CR-COM-001 requires documenting it). | Store and return encrypted records; no key custody. | Retain and delete per retention policy (undecided). | Rollback or deletion yields stale or missing state (MOD-13, SEC-10). Plaintext exposure only if keys co-located (prohibited by CR-COM-001). | Authenticated backup and restore; reject rollback. | Honor authenticated deletion requests. |
| Application operator (OPTIONAL, deployment role; UNDECIDED) | None by default. No ambient administrator authority (SEC-12). | Hosting, logging, network metadata. | Whatever the deployment profile exposes; logs must be redacted (SEC-13). | Only the dedicated identity granted for its deployment; no shared privileged account. | Operates deployment keys only if assigned; no custody of holder secrets. | Co-location with aggregator, issuer or custodian = collusion across roles (`spec/trust-model.md:11`). Denial of service. | Restore from deployment backup; requalify before restoring authority (CR-SEC-001 section 6). | Revoke its own deployment credentials on compromise. |

Gaps in this matrix: storage and operator roles need entries in `spec/trust-model.md` and `spec/protocol.md` section 2 before they can be normative (owner decision). Registry is not in the requested role list but exists in the protocol (`spec/protocol.md:19`).

## 2. Least-privilege and compartmentalization rules

Rules are PROPOSED and derive from CR-SEC-001 SEC-01 to SEC-14. None is a claim of containment.

- **R-C1 Blast radius.** Compromise of one role or compartment must not grant authority over an unrelated role. Example: holder compromise must not grant issuer signing or custodian share access.
- **R-C2 No hidden admin authority.** No role, operator or service account holds ambient administrator authority over another role's keys, policy or snapshots (SEC-12). Each privileged action names its identity and authorization.
- **R-C3 Co-location is declared.** If two roles share a process, host, account or operator, the deployment profile must record the combination and its collusion impact (`spec/protocol.md:21`). Co-location is not independent isolation.
- **R-C4 Key separation.** Signing, encryption, share and proof-parameter keys are separate per purpose and domain (SEC-04). Non-exportability alone does not prevent misuse; signing binds operation, audience, policy and consent.
- **R-C5 Verifier holds no secrets.** Verifier stores only public inputs and authenticated trust material; it has no holder secrets and no state-changing authority over issuers or aggregators.
- **R-C6 Aggregator holds no decryption authority.** Aggregator computes over ciphertexts and publishes committed snapshots; decryption requires the custodian threshold (D2).
- **R-C7 Fail closed.** When trust, status or snapshot material is unavailable, the affected component returns INDETERMINATE or STALE and does not authorize a claim (`spec/verifier-outcomes.md:9`, `:13`).
- **R-C8 Corrections are events.** No role silently mutates a committed contribution; supersession and revocation are auditable events (`spec/lifecycle-contracts.md:7`).
- **R-C9 Redacted audit.** Audit events are minimal and redacted; they must not create global tracking identifiers and must not contain witnesses or keys (CR-SEC-001 SEC-13).
- **R-C10 Recovery is explicit.** Recovery material is not in routine application access. Recovery is a ceremony with its own authorization and requalification step (CR-SEC-001 section 6).

## 3. Trust-boundary diagram

Arrows show authorized information flow, not unrestricted access. Dashed boundaries are logical; only deployment profiles can make them process or host boundaries.

```mermaid
flowchart LR
  subgraph HolderSide["Holder compartment (device)"]
    H["Holder: witness and presentation secrets"]
  end
  subgraph IssuerSide["Issuer compartment"]
    I["Eligibility issuer: signing key"]
  end
  subgraph RaterSide["Rater compartment"]
    R["Rater: own key and authorization"]
  end
  subgraph AggSide["Aggregation compartment (no decryption)"]
    A["Aggregator: committed ledger and ciphertexts"]
  end
  subgraph CustodySide["Key custody compartment (threshold)"]
    K["Key custodians: decryption shares"]
  end
  subgraph VerifierSide["Verifier compartment (public inputs only)"]
    V["Verifier: pinned trust roots and policy"]
  end
  I -->|"authorization"| R
  I -->|"issuer status and keys"| V
  R -->|"encrypted contribution"| A
  I -->|"eligibility evidence"| A
  A -->|"authenticated snapshot"| H
  H -->|"presentation: proof and public inputs"| V
  K -.->|"threshold decryption, authorized only"| A
  R -.->|"possible co-location: holds"| H
```

Diagram notes: the aggregator has no edge to a decryption key. The verifier has no edge to holder secrets or to custodian shares. The completeness edge from ledger to snapshot is unresolved (D1); the diagram shows the flow but cannot show that the snapshot is complete.

## 4. Compromise-to-consequence summary

| Compromised component | Immediate authority gained | Must NOT be possible | Required response |
|---|---|---|---|
| Rater device | Forge or duplicate contributions for own authorizations | Mint authorizations or touch other raters | Revoke unused authorizations; re-issue after review |
| Issuer signing key | Forge authorizations for all its events | Alter committed contributions | Rotate; revoke; verifiers update pins |
| Holder device | Witness and presentation secrets | Issuer or custodian authority | Discard secrets; re-issue; revoke presentations |
| Aggregator | Omit or fabricate entries within its committed rule | Forge issuer signatures or decrypt | Detect via authenticated snapshot (D1); rebuild from authenticated inputs |
| Verifier | Accept or reject presentations | Issue credentials or hold holder secrets | Restore pins; re-verify recent decisions |
| Custodian (below threshold) | Share exposure | Decrypt alone | Rotate shares; reshare |
| Custodians (at threshold) | Decrypt individual ratings | Undetectable if collusion is not audited | Rotate keys; audit; D2 response |
| Dependency or build | Arbitrary code in a compartment | Silent trust-root change | Signed release metadata; rollback policy; requalify (SEC-08) |

Residual risk: a compromised kernel, hypervisor, browser engine, hardware or trusted authorization path can defeat several compartments at once (CR-SEC-001 section 1). Containers share a kernel (CR-SEC-001 section 5). No compartment claim here is absolute.
