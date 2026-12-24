# Privacy leakage matrix

> **Status:** Planning draft; not a finalized normative specification or implemented feature.

## Purpose

Track who learns exact score, count, issuer set, domain, epoch, metadata and correlation identifiers.

## Proposed design

For each role and operation mark public, hidden, conditional or unknown. Include network-level metadata and multi-query leakage.

## Matrix (draft)

This matrix collects what the current drafts say. It is AI-assisted drafting, not an external audit. It states no privacy guarantee. No cryptography is implemented, so no cell marked hidden is a property of the code.

### Marks

- **public**: under the cited draft, the role learns this.
- **hidden (draft goal)**: a draft says the role should not learn this. Nothing enforces it today.
- **conditional**: depends on the condition named in the cell.
- **unknown**: the drafts do not settle it. The cell names the open decision that would.

Open decisions: D1 to D5 are in the [decision register](../docs/decision-register.md). OD items are in the [owner decision register](../docs/owner-decisions.md).

Roles may be combined by one actor. A combined actor learns what each of its roles learns ([protocol section 2](../spec/protocol.md)). The network observer is a party outside the protocol that sees traffic ([threat model](../spec/threat-model.md), adversaries). No transport is specified, so most of its cells are unknown.

### Roles against operations

| Operation and information | Rater | Issuer | Aggregator | Holder | Verifier | Network observer | Key custodian |
|---|---|---|---|---|---|---|---|
| Authorize: event identifier and eligibility decision | public, own authorization [TC] | public [TC] | conditional: receives eligibility evidence, content undecided (D3) [TC] | unknown (D2, D5) | hidden (draft goal): transaction history [W7] | unknown (D5) | unknown (OD-C10, D2) |
| Submit and aggregate: individual rating values | conditional: own public; others hidden (draft goal) [TC] | unknown (D2) | conditional: hidden (draft goal) only if the encryption design holds (D3) [TC] | public: part of the holder witness [TC] | hidden (draft goal) [W7, P1] | unknown (D4, D5) | unknown (OD-C10, D2) |
| Aggregate: exact score or sum | unknown (D5) | unknown (D2, D5) | conditional: computed over ciphertexts (D3) [P7] | public: derivable from the witness [TC] | conditional: hidden (draft goal) unless policy reveals it (D5) [W7, P1] | unknown (D5) | unknown (OD-C10, D2) |
| Snapshot and present: exact rating count | conditional: a suite may expose it [A5] | conditional: sees its own issuance counts [TC]; total count per suite [A5] | conditional: snapshot holds an encrypted or public count [P5, A5] | public: part of the holder witness [TC] | conditional: hidden (draft goal) by default, a suite may expose it [A5] | unknown (D5) | unknown (OD-C10, D2) |
| Present: threshold met and minimum count met | unknown (D5) | unknown (D5) | unknown (D5) | public: builds the proof [W6] | public [W7] | unknown (D5) | unknown (OD-C10, D2) |
| Present: transaction history, counterparties, rating content | unknown (D5) | conditional: knows the events it authorized [TC]; other history unknown (D2) | unknown (D3) | unknown (D5) | hidden (draft goal) [W7] | unknown (D5) | unknown (OD-C10, D2) |
| Publish and present: domain and policy ID | unknown (D5) | conditional: its own issuance policy [NI]; verifier policy unknown (D5) | public: snapshot fields [P5] | public: chosen for the presentation [TC] | public [W7] | unknown (D4, D5) | unknown (OD-C10, D2) |
| Publish and present: snapshot epoch and suite | unknown (D5) | unknown (D5) | public: snapshot fields [P5] | public: snapshot inputs [W6] | public [W7] | unknown (D4, D5) | unknown (OD-C10, D2) |
| Present: issuer identity or issuer set | public: the issuer of its own authorization [W6] | public: own identity [P5] | unknown (D2) | public: field of its credentials [P5] | conditional: hidden (draft goal) by default, a trust policy may require it [A6] | unknown (D5) | unknown (OD-C10, D2) |
| Present: linking a holder across verifiers or to an event | unknown (D5) | unknown (D2, D5) | unknown (D5) | conditional: knows its own presentations [TC] | unknown (D5): unlinkability is a SHOULD goal only [P9, A7] | unknown (D5) | unknown (OD-C10, D2) |
| Revoke and check status: revocation state | unknown (D5, OD-M1) | public: publishes the status source [TC] | public: records revoked contributions [TC] | unknown (D5, OD-M1) | public: applies the status [TC] | unknown (D5, OD-M1) | unknown (OD-C10, D2) |
| Any operation: IP address, timing, message size | unknown (D5) | unknown (D5) | public: timing and network metadata [TC] | unknown (D5) | conditional: depends on deployment [W7] | public: a proof does not conceal it [W7] | unknown (OD-C10, D2) |
| Repeated threshold queries: what many answers reveal about the score | unknown (D5) | unknown (D5) | unknown (D5) | unknown (D5) | unknown (D5, OD-M3): probing is a named threat [TM] | unknown (D5) | unknown (OD-C10, D2) |

The completeness of the set behind any score or count is open (D1, OD-C9). Coarse tiers and audience binding are proposed against probing and are not settled ([threat model](../spec/threat-model.md), [ADR 0008](../docs/adr/0008-product-policy-defaults.md) item 8).

### Sources

| Tag | Source |
|---|---|
| TC | [Trust and compartmentalization](trust-compartmentalization.md), section 1, "Visible" and lifecycle columns (PROPOSED) |
| W6, W7 | [Workflows](../spec/workflows.md), sections 6 and 7 |
| P1, P5, P7, P9 | [Protocol draft](../spec/protocol.md), sections 1, 5, 7 and 9 |
| A5, A6, A7 | [ADR 0008](../docs/adr/0008-product-policy-defaults.md), items 5, 6 and 7 |
| NI | [Native issuance policy](../spec/native-issuance-policy.md) |
| TM | [Threat model](../spec/threat-model.md) |

See also the gaps listed in [reference app privacy and data handling](../docs/reference-app/privacy-and-data-handling.md), "Not protected yet".

### What today's code shows its caller

The code is noncryptographic. The caller supplies every input, so this table says what comes back, not what is hidden from another party. Checked against the Rust SDK ([lib.rs](../crates/cipherrep-sdk/src/lib.rs), [gates.rs](../crates/cipherrep-sdk/src/gates.rs)) and the reference CLI ([runner.rs](../crates/cipherrep-refapp/src/runner.rs), [envelope.rs](../crates/cipherrep-refapp/src/envelope.rs)) on 2026-12-24. The C, Python, Go, WASM/TypeScript and web Studio surfaces were not reviewed for this table.

| Call | Status and reason | Passed gates | Other returned values |
|---|---|---|---|
| SDK `negotiate_version`, `check_policy_binding`, `check_freshness`, `evaluate_pipeline` | CONTINUE, or a rejecting status with a reason code | names of the gates, only on CONTINUE | policy ID (none for the version gate), `mock: true` |
| SDK `evaluate_pipeline_with_provenance` (Rust only) | as `evaluate_pipeline`, and INVALID with `INVALID_ELIGIBILITY` for a non-native label | as `evaluate_pipeline`, plus `native_provenance` | as `evaluate_pipeline` |
| SDK `negotiate_version_claim` | accepted or not, with a reason code | none | none |
| SDK `evaluate_policy` | VALID with `mock: true`, or INVALID with a reason code (OD-S4) | `mock_r0_arithmetic`, only on VALID | policy ID |
| SDK `lifecycle_replay` | CONTINUE or INVALID with a reason code | none | final state, including `revoked` or `expired` on CONTINUE (OD-S1) |
| SDK `evaluate_retention` | CONTINUE or INVALID with a reason code | none | retention state on CONTINUE, `mock: true` |
| SDK `lifecycle_apply_event` | next state, or an error code | none | idempotent replay flag |
| SDK `conformance_run` | status and reason of the fixture | none | fixture ID, final state |
| SDK `evaluate_diversity` | CONTINUE or INVALID with a reason code | none | exact counts of counterparties, repeat counterparties, capped depth and total ratings; zero on encoding or eligibility rejection; `mock: true` |
| SDK `verify_presentation`, `validate_credential` | error `CAPABILITY_UNAVAILABLE`, blocked by D3 and D4 | none | none |
| CLI `check` and `pipeline`, to stdout or `--out` | `status` is null on a pass; `arithmetic_gate: PASS` or `pipeline_gate: CONTINUE`. On rejection, status and reason | `checks_passed` on a pass | policy, domain and audience IDs, exact rating count, threshold, minimum count; `check` also echoes the input label; `pipeline` also gives the lifecycle trace count and the fixture ID if present |
| CLI `run-fixture` | as above, with gate fields per profile | `checks_passed` for arithmetic and diversity passes | fixture ID, profile, final state, expectation match, counts and policy parameters |
| CLI `messaging-demo` | `lifecycle_gate` CONTINUE or INVALID with a reason | none | record class, policy, timestamps, requested action, SDK action, final state, whether evidence is preserved |

Other CLI commands are not listed. The CLI summaries leave out rating values, the sum, challenge IDs, the seen-challenge list and counterparty IDs. A reason code still tells the caller which check rejected the input, and the public error detail policy is open (D5).

## Conceptual diagram

```mermaid
flowchart LR
  R[Rater] -->|Encrypted rating| A[Aggregator]
  A -->|Authenticated snapshot| H[Holder]
  H -->|ZK proof| V[Verifier]
  I[Issuer registry] -->|Trust policy| V
```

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
