# CipherRep

<!-- CDL identity -->
<p><a href="https://djshellshoxxx.github.io/circuitdriftlabs/"><img src="branding/cdl-mark.svg" alt="Circuit Drift Labs" width="48" height="48"></a></p>

[CDL home](https://djshellshoxxx.github.io/circuitdriftlabs/) · [All projects](https://djshellshoxxx.github.io/circuitdriftlabs/#projects) · [Branding guide](CDL-BRANDING.md)
<!-- /CDL identity -->

**A language-neutral protocol for portable, privacy-preserving reputation.**

CipherRep aims to let people prove claims such as **“my reputation is at least 90/100 based on at least 20 eligible ratings”** without publishing their individual ratings, transaction history, or exact score.

> **Status: draft protocol with a noncryptographic reference implementation.** The SDK and Reference Studio use synthetic data and produce MOCK output. Protocol cryptography and production guarantees remain gated by [D1–D5](PLAN.md#decision-gates).

## The idea in plain language

Imagine collecting sealed scorecards after doing business with people. Nobody looking at your scorecards can read them. A special calculator can add up the sealed scores, and you can show another shop a mathematical certificate that says *“my average is high enough”* without showing the scorecards. The shop can check that certificate independently. CipherRep defines the rules that would make such a system possible.

The hard part is also proving the scorecards were issued for real eligible transactions and were not copied, omitted, or invented. The design explicitly addresses those requirements.

## Who uses it?

- **Rater:** issues an authenticated rating after an eligible transaction.
- **Issuer/platform:** attests eligibility and rating policy, without necessarily learning future presentations.
- **Holder:** collects credentials and requests reputation proofs.
- **Aggregator:** computes authenticated encrypted aggregates under an explicitly defined trust model.
- **Verifier:** checks a claim locally against a trusted policy and freshness requirements.

## Workflow

```mermaid
flowchart TD
  A[Completed eligible transaction] --> B[Issuer authorizes one rating]
  B --> C[Rater submits signed rating credential]
  C --> D[Validate and commit credential]
  D --> E[Encrypt rating under aggregate key]
  E --> F[Compute encrypted sum and count]
  F --> G[Bind authenticated aggregate to snapshot]
  G --> H[Holder obtains a valid threshold proof]
  H --> I[Verifier checks proof, policy and freshness]
  I --> J{All checks pass?}
  J -->|Yes| K[Accept reputation claim]
  J -->|No| L[Reject claim]
```

See [workflow diagrams](spec/workflows.md) for individual roles and trust boundaries.

## Specification

- [Language-neutral protocol draft](spec/protocol.md)
- [Workflow diagrams](spec/workflows.md)
- [Threat model](spec/threat-model.md)
- [Interoperability and conformance](spec/conformance.md)

## Design principles

1. **No mandatory programming language, blockchain, central identity provider, or hosted service.**
2. **Independent verification:** verifiers can check proofs offline using public parameters and authenticated trust material.
3. **Cryptographic agility with explicit suite identifiers:** no silent algorithm substitutions.
4. **Minimal disclosure:** threshold and policy statements rather than exact rating histories.
5. **Authenticated input sets:** encrypted arithmetic alone is not evidence of honest ratings.
6. **Privacy by design:** no stable global identifier in routine presentations; use domain-separated context.
7. **Open interoperability:** canonical encodings, test vectors, and a conformance suite before a stable v1 release.

## Implementation roadmap

The repository includes a [Rust reference workspace](crates/README.md), [v0 SDKs](sdk/README.md), and a local [Reference Studio](apps/refapp-web/README.md). The Studio uses the Rust-backed WebAssembly binding described in [ADR-0011](docs/adr/0011-rust-wasm-binding.md). The [implementation roadmap](docs/implementation-roadmap.md) tracks the remaining protocol milestones.

## Development

Start with [AGENTS.md](AGENTS.md) and the [repository map](docs/REPO_MAP.md) for task routing, verification tiers, and owner gates. The reference workspace and Python and Node evaluators share the [noncryptographic fixtures](tests/README.md). Local setup and runtime checks are documented in the [SDK](sdk/README.md) and [Reference Studio](apps/refapp-web/README.md). Contributions should include threat-model impact, test vectors, and compatibility implications.

## License

First-party code is `UNLICENSED` pending the owner's license decision. SDK publication is disabled.
