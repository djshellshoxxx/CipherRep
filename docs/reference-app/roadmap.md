# Reference app roadmap (PROPOSED)

> **MATURITY: PLAN-ONLY.** Stages R-A to R-F are PROPOSED. No stage is started. Each stage lists what it may claim, the decisions that block it, and the evidence needed before the claim is made. A stage that is not met does not unlock the next stage's claims.

## Mapping to existing milestones

The repository does not define maturity levels 1 to 8. [docs/spec-readiness.md](../spec-readiness.md) is a readiness matrix by area, not a numbered scale. This roadmap therefore uses the two existing sequences and does not invent a new scale:

- Milestones M0 to M5 in [PLAN.md](../../PLAN.md) (M0 planning baseline, M1 decision-ready prototypes, M2 protocol alpha, M3 interoperable beta, M4 security release candidate, M5 stable v1).
- Phases 0 to 6 in [docs/implementation-roadmap.md](../implementation-roadmap.md).

Owner decisions D1 to D5 are defined in [docs/decision-register.md](../decision-register.md) and gate PLAN.md M1 to M4.

## Stage summary

| Stage | Proposed name | Maps to | Blocked by | Allowed to claim |
|---|---|---|---|---|
| R-A | Plan baseline | PLAN.md M0; docs only (no phase of docs/implementation-roadmap.md is a docs phase) | none | "Plan documents exist. Nothing is implemented." |
| R-B | Noncryptographic demo app | PLAN.md M0 (arithmetic, lifecycle, conformance); no crypto | owner items A (layer map / ADR-0010 not accepted) and W (dependency policy); review of PROVISIONAL reasons recommended | "A MOCK demo runs the R0, policy, freshness, version and lifecycle gates on fixtures." |
| R-C | Decision gate | PLAN.md M1; Phase 0 and Phase 1 decisions | owner decisions D1 to D5 | "Decisions are recorded in ADRs." No product claim. |
| R-D | Protocol alpha verifier | PLAN.md M2; implementation Phase 2 | D3, D4, D1, D5 | "Alpha. Rejects the negative vectors. Not for production." |
| R-E | Interoperable beta | PLAN.md M3; implementation Phases 4 and 5 | R-D complete, D2 | "Two implementations agree on the published vectors." |
| R-F | Release candidate and stable | PLAN.md M4 and M5; implementation Phase 6 | R-E, external review, license | Only what the external review and the stable compatibility policy allow. Out of scope for this plan. |

## R-A: Plan baseline (PROPOSED)

- **Entry:** repository on the base commit. No code in `docs/reference-app/`.
- **Scope:** the five files in `docs/reference-app/`.
- **Allowed claim:** planning documentation only.
- **Exit evidence:**
  - `python3 -I tools/validate_docs.py` reports 0 findings.
  - Manual one-off check (not committed, not drift-gated; re-run after any fixture change): every fixture id in [demo-scenarios.md](demo-scenarios.md) exists in `tests/fixtures`, and its status and reason match the fixture's `expected` block. The scope note in demo-scenarios.md says what it does not compare.
  - Every hit of the overclaim grep in [README.md](README.md) is read in context and is negated or qualified. This check is manual. `validate_docs.py` does not run it.
  - Known gap, not drift-gated: fixture-citation and overclaim checks are manual. `validate_docs.py` does not detect a changed fixture id or status, or a new overclaim word. The owner accepts this gap or moves the check to a committed checker in a separate lane.

## R-B: Noncryptographic demo app (PROPOSED)

- **Entry:** R-A exit. Owner approves the crate name and layer (PROVISIONAL map) and the dependency policy. Owner item A must also be closed: `docs/adr/0010-rust-workspace-crate-layout.md` is cited by `crates/layers.json` and is PROPOSED, not accepted. The owner either accepts ADR-0010 or accepts the PROVISIONAL map in `crates/README.md` in writing.
- **Scope:** `cipherrep-refapp` CLI and library over existing crates. MOCK outputs only. No network, no persistence beyond explicit `--out`.
- **Allowed claim:** "A MOCK demo of the noncryptographic gates." Not "a demonstration of privacy", "of security" or "of a reputation proof".
- **Blocked by:** owner items A and W (see Entry). Review of PROVISIONAL reason codes is recommended but not a hard block for a MOCK demo.
- **Exit evidence:**
  - `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` pass (commands in [crates/README.md](../../crates/README.md)).
  - Demo scenarios DS-002 to DS-014 and DS-020 (in [demo-scenarios.md](demo-scenarios.md)) give the fixture's expected status and reason through the app. DS-001 gives `arithmetic_gate: PASS` and no `status` (architecture.md, rule 6).
  - Lifecycle scenarios DS-015, DS-018 and DS-019 give `lifecycle_gate: CONTINUE` plus the fixture's `final_state`. DS-016 and DS-017 give `lifecycle_gate: INVALID` with the fixture's reason. None is shown as a verifier outcome. Their verifier mapping stays GAP-R.
  - `python3 -I tools/compare_evaluators.py --skip-rust` agrees on the same fixtures.
  - Every output carries the MOCK banner (test checks the banner text on each output path).
  - No new dependency without a `THIRD-PARTY-NOTICES.md` entry.

## R-C: Decision gate (PROPOSED)

- **Entry:** R-B exit.
- **Scope:** owner decisions D1 to D5, the license, and the canonical wire encoding (D4). Each decision is recorded in an ADR, with a PROVISIONAL or accepted status. Nothing is promoted to normative by this stage alone.
- **Blocked by:** owner. This stage is a gate, not work the app can do alone.
- **Allowed claim:** "Decision recorded as ..." for each decision. No claim about the protocol's security or privacy.
- **Exit evidence:** an ADR per decision in `docs/adr/`, reviewed. PLAN.md M1 exit criterion ("Exit: D1–D5 resolved.") is met or explicitly deferred with a named owner.

## R-D: Protocol alpha verifier (PROPOSED)

- **Entry:** D3 (suite), D4 (canonical bytes and transcript), D1 (completeness) and D5 (freshness and revocation) decided.
- **Scope:** real `verify_presentation` and `validate_credential`. These are the two blocked contract operations.
- **Allowed claim:** "Alpha. Rejects the negative fixtures in tests/fixtures. Not production-ready. No privacy claim until D5 is accepted."
- **Blocked by:** D1, D3, D4, D5.
- **Exit evidence:**
  - Demo scenarios DS-021 to DS-024 move from GAP to a fixture-backed result.
  - An independent verifier (not the same author's reading) rejects every invalid fixture (PLAN.md M2 exit).
  - Test vectors are pinned to suite and canonical encoding (sdk/contracts README).
  - Lifecycle rows DS-015 to DS-019 keep their verifier mapping at GAP-R, or a PROPOSED mapping is recorded as an owner decision. They are not counted as passes here.

## R-E: Interoperable beta (PROPOSED)

- **Entry:** R-D exit. D2 (trust and custodian model) decided.
- **Scope:** second-language adapters (contract targets in `sdk/contracts/targets/`) and cross-language byte vectors.
- **Allowed claim:** "Two implementations agree on published vectors for the stated suite." Still no claim beyond the stated suite and deployment model.
- **Blocked by:** R-D, D2, D4 (byte vectors).
- **Exit evidence:**
  - `tools/compare_evaluators.py` or its successor reports agreement on all published vectors, with the Rust runner included.
  - Demo scenario DS-025 (GAP-T, trust data unavailable) moves from GAP to a fixture-backed result, once D2 is decided. It must not be coerced to VALID or INVALID.

## R-F: Release candidate and stable (PROPOSED, out of scope here)

Listed only to show the gate order. Requires external review (PLAN.md M4), resolved release-blocking findings, immutable suite identifiers and a compatibility policy (PLAN.md M5), and an owner-selected license. This plan makes no claim about these stages.

## Stage gating rules

1. A stage's claim is the minimum of its allowed claim and the evidence present. Missing evidence means the claim is not made.
2. PROVISIONAL reason codes and mappings in `spec/verifier-outcomes.md` stay PROVISIONAL until reviewed. A demo that relies on one says so in its output.
3. `CONTINUE` is never shown as a verifier outcome or in the `status` field. Lifecycle results, `CONTINUE` or `INVALID`, print under `lifecycle_gate`, and pending gates under `gate_pending` (see [architecture.md](architecture.md), section 5.1, rules 6 and 7).
4. A GAP scenario is shown as GAP, never as a pass.
