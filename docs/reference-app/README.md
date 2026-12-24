# CipherRep reference application: plan

> **MATURITY: PLAN-ONLY.** This directory contains planning documents. Nothing here is normative. Every item is **PROPOSED** unless it is quoted from an existing repository file.

## Current state

The plan text was written before any application code existed. Since then, the noncryptographic web studio in [apps/refapp-web](../../apps/refapp-web/README.md) has been added. It runs on the `cipherrep-wasm` binding over the SDK facade, within the narrow scope accepted in [ADR-0011](../adr/0011-rust-wasm-binding.md). The repository also holds the [cipherrep-refapp](../../crates/cipherrep-refapp) CLI crate and C, Python and Go bindings (see [sdk](../../sdk/README.md)). Statements in this directory that no application code or binding exists are historical. This note moves no roadmap stage and accepts no other proposal.

## Purpose

Plan a CLI and library reference application for CipherRep. The app would show, with noncryptographic MOCK data, how the existing Rust crates and SDK contract operations fit together: threshold arithmetic, policy binding, freshness, version gating and lifecycle checks. It would give reviewers and integrators a concrete surface to exercise the conformance fixtures.

## Non-goals

- **No production use.** The app and this plan are not for consequential trust, financial or identity decisions.
- **No anonymity, unlinkability or security claim.** Neither the plan nor any MOCK output supports such a claim. The protocol states unlinkability only as a draft goal: [spec/protocol.md](../../spec/protocol.md) section 9 says presentations SHOULD be unlinkable across verifier contexts. That is a goal, not an achieved property, and it is not decided (see [privacy and data handling](privacy-and-data-handling.md)).
- **No cryptography.** No primitive, proof system, commitment, signature, key or encoding is selected or implemented. Decisions D3 and D4 are open.
- **No real ratings or personal data.** All inputs are synthetic and labelled MOCK.
- **No invented reputation formula.** The only arithmetic is the R0 profile in [spec/reputation-arithmetic-v0.md](../../spec/reputation-arithmetic-v0.md).
- **No SDK binding (historical).** The plan itself implements no target in `sdk/contracts/targets/`. See "Current state" for the binding accepted later.
- **No promotion to normative.** Anything here that looks like a requirement is a proposal for review.

## Files in this directory

| File | Content |
|---|---|
| [README.md](README.md) | This file: purpose, non-goals, index, owner decisions. |
| [architecture.md](architecture.md) | Proposed layering over the existing crates and SDK operations; Mermaid diagram; what exists and what needs decisions; mock components and output labelling. |
| [demo-scenarios.md](demo-scenarios.md) | Demo scenarios DS-001 to DS-025 with mock inputs, expected status and reason, and the existing fixture ids. GAP rows name the blocking decision. |
| [roadmap.md](roadmap.md) | Gated stages R-A to R-F with entry and exit criteria, allowed claims, blocking decisions and required evidence. |
| [privacy-and-data-handling.md](privacy-and-data-handling.md) | Data per stage, retention, logging rules, and what is not protected yet. |

## Maturity context

The repository's own status labels apply: the protocol is a draft ([spec/protocol.md](../../spec/protocol.md)), the SDK contract is CONTRACT-ONLY ([sdk/contracts/README.md](../../sdk/contracts/README.md)), and the Rust crates are PROVISIONAL ([crates/README.md](../../crates/README.md)). This plan does not add a new maturity scale. Stages are mapped to PLAN.md milestones M0 to M5 and to [implementation roadmap](../implementation-roadmap.md) phases.

## Owner decisions this plan needs

The plan cannot move past the stage noted for each item without an owner decision. None of these is decided by this document.

| ID | Decision | Source | Blocks |
|---|---|---|---|
| D1 | Canonical eligible-set completeness: who authenticates the full rating set and how omission is detected | [docs/decision-register.md](../decision-register.md), PLAN.md | Scenario DS-021; R-D |
| D2 | Trust model and custodian deployment | decision register, PLAN.md | Scenario DS-025; R-E |
| D3 | Encryption, commitment and proof suite (and key lifecycle) | decision register, PLAN.md | Scenarios DS-023, DS-024; real `verify_presentation` and `validate_credential`; R-D |
| D4 | Canonical wire encoding, domain separation and transcript. Also time encoding and identifier byte lengths, which the fixtures leave open | decision register, PLAN.md, [tests/README.md](../../tests/README.md) | Byte vectors; R-D; R-E |
| D5 | Leakage, freshness and revocation policy (including revocation trust source) | decision register, PLAN.md | Scenarios DS-015, DS-018, DS-019, DS-022; any privacy claim |
| L | Software license. [README.md](../../README.md) states "License has not yet been selected." | README.md | Any public release; R-F |
| W | Dependency policy for the app's CLI (any parser or library). Requires a `THIRD-PARTY-NOTICES.md` entry and a license check | PROPOSED here; [THIRD-PARTY-NOTICES.md](../../THIRD-PARTY-NOTICES.md) | R-B |
| A | Layer for the app crate. The PROVISIONAL map cites [ADR-0010](../adr/0010-rust-workspace-crate-layout.md), which is PROPOSED and not accepted | [crates/layers.json](../../crates/layers.json) | R-B |
| M | Mock output banner wording and the rule that a real-mode envelope is a different schema | PROPOSED in [architecture.md](architecture.md) | R-B |
| LC | Field that carries a lifecycle `INVALID` result. PROPOSED default: `lifecycle_gate`, never `status` | PROPOSED in [architecture.md](architecture.md), section 5.1, rule 7 | R-B |
## How to check this plan

These are the repository checks that apply to this directory:

```text
python3 -I tools/validate_docs.py
grep -rniE "anonymous|unlinkab|unbreakable|guarantee|production-ready|secure|private|/home/user|/tmp/" docs/reference-app/
```

The second command is expected to return only negated or qualified uses (for example "no unlinkability claim"). Every hit must be read in context. The grep is manual. `validate_docs.py` does not run it and does not detect fixture-citation drift either.

The fixture-to-scenario check (each fixture id in [demo-scenarios.md](demo-scenarios.md) exists, and its expected status and reason match the fixture) is a manual one-off check. It is not committed to the repository and is not part of `validate_docs.py`.

## Related documents

- [Reference use cases](../reference-use-cases.md)
- [Deployment models](../deployment-models.md)
- [Integration guide](../integration-guide.md)
- [Verifier outcomes](../../spec/verifier-outcomes.md)
- [Threat model](../../spec/threat-model.md)
