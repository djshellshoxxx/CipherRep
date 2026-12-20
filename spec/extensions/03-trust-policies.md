# Reputation and abuse resistance

Status: proposed extension design, not normative or implemented. Existing protocol draft 0.1 remains the baseline. All cryptographic selections and wire formats remain open.

## 03.1 Multidimensional reputation

Class and readiness: optional. Readiness: needs-decision.

### Design notes (informative; requirements are PROPOSED until reconciled)

Separate commercial, payment, participation, dispute, diversity, technical contribution and consistency dimensions; no universal score or political scoring.

### Workflow

```mermaid
flowchart TD
  N0["Select domain"]
  N1["select policy"]
  N2["evaluate eligible evidence"]
  N3["disclose predicate"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Test domain isolation and missing evidence; no implicit zero or global ranking.

PROPOSED measurable form (N not calibrated): 0 cross-domain sums in N=100 generated policy evaluations; a missing-evidence dimension returns INDETERMINATE, never 0 (verifier-outcomes.md).

### Open decisions

- Per-dimension evidence schemas: not defined.
- Domain registry (identifiers-and-policy.md domain separation).
- Owner of the diversity dimension: this section and 03.3 and relationship-diversity-confidence.md overlap. Choose one owner (PROPOSED: relationship-diversity-confidence.md).
- No universal score (sovereignty-charter.md Limits).


## 03.2 Configurable trust policies

Class and readiness: core-required (policy binding; protocol.md §4, §5, §8). Readiness: needs-decision (weights, decay, rounding).

### Design notes (informative; requirements are PROPOSED until reconciled)

Version and hash policies; deterministic bounded integer arithmetic; explicit weights, decay, minimum sample and selection rules. Keep native CipherRep ratings only unless separately approved.

### Workflow

```mermaid
flowchart TD
  N0["Choose policy"]
  N1["validate bounds"]
  N2["evaluate"]
  N3["bind proof to policy"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Golden vectors for rounding, overflow, zero count, expiry and policy mismatch.

PROPOSED measurable form (N not calibrated): 100% of policies with weights or decay but no distinct policy_id rejected with POLICY_MISMATCH (verifier-outcomes.md); N=0 gives not VALID (protocol.md §4). Rounding golden vectors wait on the rounding decision below.

### Open decisions

- OWNER DECISION REQUIRED: rounding rule (floor, ceil or other). Not defined in protocol.md; reputation-arithmetic-v0.md covers v0 only.
- Bounds and overflow limits: not defined.
- Each weight or decay rule requires its own policy_id (protocol.md §4); mismatch is POLICY_MISMATCH.
- Schema: VerificationPolicy (protocol.md §5); partially schema-ready.


## 03.3 Sybil, collusion and diversity

Class and readiness: optional. Readiness: defer (depends on identity continuity).

### Design notes (informative; requirements are PROPOSED until reconciled)

Evaluate unique counterparty and event evidence, diminishing returns, web-of-trust (no schema defined) and issuer eligibility; no claim of unique humans without assumptions.

### Workflow

```mermaid
flowchart TD
  N0["Validate eligibility"]
  N1["deduplicate"]
  N2["apply diversity policy"]
  N3["evaluate"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Simulate wash trading, collusion, sparse networks and false positives; publish trade-offs.

PROPOSED measurable form (N not calibrated): simulation with N ring and wash-trade fixtures; report false-positive and false-negative rates with the stated trade-off; 0 Sybil-resistance claims in output text (threat-model.md: Sybil not solved cryptographically).

### Open decisions

- OWNER DECISION REQUIRED: identity continuity model (identity-and-sybil-resistance.md is a planning draft).
- Diversity formula: policy direction accepted in relationship-diversity-confidence.md; formula undecided.
- Web-of-trust: no schema or semantics defined.
- Acceptable false-positive and false-negative targets: undefined.


## 03.4 Expiring reputation and anti-coercion

Class and readiness: core-required for expiry and freshness (protocol.md §8 step 4); decay and tiers optional. Readiness: needs-decision.

### Design notes (informative; requirements are PROPOSED until reconciled)

Define time windows and decay without permitting selective omission; coarse claim tiers and consent to limit probing; no reputation purchasing.

### Workflow

```mermaid
flowchart TD
  N0["Select epoch"]
  N1["verify set completeness (open decision)"]
  N2["apply decay"]
  N3["present"]
  N0 --> N1
  N1 --> N2
  N2 --> N3
```

### Acceptance criteria

Test stale claims, repeated threshold requests and negative-rating omission.

PROPOSED measurable form (N not calibrated): 100% of stale snapshots return STALE (verifier-outcomes.md); N repeated threshold requests above the probe limit are rate-limited or leak no more than the declared bound (bound undefined).

### Open decisions

- Set completeness: open blocker (protocol.md §12). No complete-set claim is made here.
- Epoch and time encoding (verifier-outcomes.md freshness; identifiers-and-policy.md max_snapshot_age).
- Decay requires a distinct policy_id (protocol.md §4).
- Claim-tier values: undefined; protocol.md §9 lists tier standardization as open.
- OWNER DECISION REQUIRED: probe limit or leakage bound for repeated threshold requests.


