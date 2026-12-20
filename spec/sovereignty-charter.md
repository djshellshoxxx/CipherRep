# CR-002 — Digital Sovereignty Charter

Status: owner-approved scope; NON-NORMATIVE until reconciled with protocol.md. The S01 to S12 requirements and the MUST wording below are PROPOSED; they bind no implementation or release until the owner reconciles them. Applies to core protocol and reference applications. MUST denotes intended mandatory behavior, not current implementation.

## S01 — Exit

Requirement: Export holder-controlled credentials and required verification material without provider permission; disclose records retained by others.

Conformance evidence: Export with provider unavailable; import into independent consumer.

## S02 — Fork

Requirement: Publish protocol contracts and conformance vectors; resolve licensing before claiming legal fork rights.

Conformance evidence: Independent implementation passes vectors; license reviewed.

## S03 — Pseudonymity

Requirement: No mandatory legal identity or biometric fields in core protocol; external eligibility policies explicitly disclosed.

Conformance evidence: Issue and verify using scoped pseudonyms only.

## S04 — Privacy

Requirement: Require explicit purpose, audience and disclosure consent; no mandatory telemetry.

Conformance evidence: Decline excessive request; inspect network and logs for unintended disclosure.

## S05 — Self-hosting

Requirement: Provide replaceable infrastructure and local trust configuration.

Conformance evidence: Run without original developer services.

## S06 — Trust choice

Requirement: Verifier selects versioned policy and issuer roots; holder may refuse.

Conformance evidence: Two policies evaluate same evidence independently; mismatch fails closed.

## S07 — Appeal

Requirement: Support signed dispute and appeal states without mandatory central arbiter.

OWNER DECISION REQUIRED: whether dispute states are core-required (this right) or optional (README.md lists dispute providers as optional). See spec/extensions/04-disputes.md.

Conformance evidence: Verify appeal transitions and prevent unauthorized modification.

## S08 — Recovery

Requirement: Offer encrypted backup and optional distributed recovery with explicit trust assumptions.

Conformance evidence: Restore in clean environment; reject unauthorized recovery and rollback.

## S09 — Portability

Requirement: Document canonical export and import with version and integrity checks.

Conformance evidence: Independent implementation imports valid export and rejects corruption.

## S10 — Disengagement

Requirement: Stop optional synchronization and telemetry; explain limits on deletion of others' records.

Conformance evidence: Disable participation and confirm no unsolicited network traffic.

## S11 — Compartmentalization

Requirement: Use scoped identities and avoid global identifiers in presentations.

Conformance evidence: Test cross-domain linkage under declared leakage model.

## S12 — Independent verification

Requirement: Verify with local authenticated trust material; stale or missing status is not success.

Conformance evidence: Offline valid, stale, unsupported and revoked cases return distinct outcomes.

## Limits and conflict resolution

Sovereignty does not imply entitlement to another party's trust, deletion of signed third-party evidence, or acceptance of incomplete reputation. A holder may refuse a presentation but MUST NOT represent selectively omitted ratings as a complete policy-defined set. Communities may choose eligibility policies; no global blacklist or universal score is required. Disclose external identity requirements before participation. No claim of absolute anonymity or censorship resistance.

```mermaid
flowchart TD
 A[Receive policy request] --> B[Inspect purpose and disclosure]
 B --> C{Voluntary consent?}
 C -->|No| D[Decline without presentation]
 C -->|Yes| E["Validate policy and evidence (completeness is an open decision)"]
 E --> F{Supported and fresh?}
 F -->|No| G[Return explicit failure or indeterminate]
 F -->|Yes| H[Generate scoped proof]
 H --> I[Independent verification]
```

## Governance

Changes require public rationale, privacy and compatibility analysis, conformance updates and owner review. No silent weakening of rights. Track each right as specified, implemented, tested and independently qualified. No release claim based on this document alone.
