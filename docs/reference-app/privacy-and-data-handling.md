# Privacy and data handling for the reference app (PLAN-ONLY, PROPOSED)

> **MATURITY: PLAN-ONLY.** This document lists the data the reference app would touch at each stage, proposed retention, and logging rules. It makes **no** privacy, anonymity, unlinkability or security claim. The protocol's privacy goals are not yet decided (owner decision D5 is open), so this app cannot protect data beyond what is listed under "Not protected yet".

## Data inventory by stage

| Stage | Data touched | Source | Sensitivity (PROPOSED label) | Persisted? |
|---|---|---|---|---|
| R-A | None at runtime. Documents only. | This repository | Public | Git history |
| R-B | Synthetic integer ratings in [0, 100]; opaque synthetic identifiers (`policy_id`, `domain_id`, `suite_id`, `audience_id`); integer-second times; synthetic lifecycle event labels. All MOCK. | `tests/fixtures/` and user-supplied MOCK JSON | Synthetic, not personal | Only if `--out` is given |
| R-C | None at runtime. Decision records. | Owner ADRs | Public once accepted | Git history |
| R-D | Real presentations, credentials, commitments and proofs. Real rating values are possible. | Holders, raters, issuers | Personal and sensitive | Undecided |
| R-E | Same as R-D, across implementations. Test vectors must stay synthetic. | Vectors plus live inputs | Synthetic vectors; live data sensitive | Undecided |
| R-F | Production data. | Deployments | Personal and sensitive | Undecided |

## Rules that apply now (PROPOSED)

1. **No real ratings in fixtures or demos.** Fixture ratings are synthetic. A demo must not contain a rating, identifier or transaction taken from a real person or a real marketplace.
2. **No personal data in fixtures, docs or logs.** Identifiers are opaque test strings such as `market-trade-v1` and `verifier-1`. Real names, email addresses, account numbers and device identifiers are not accepted.
3. **No secrets.** No keys, tokens, seeds or passwords in code, fixtures or output. The app holds no key material at R-B. A future real mode needs an owner-approved key policy (D3) first.
4. **No local filesystem paths in committed docs.** Use repository-relative paths.
5. **Logging (R-B, PROPOSED):**
   - Log only the fixture id (or a synthetic input label), the status and the reason.
   - Never log the full `ratings` array for an input larger than a fixture; log count and threshold only.
   - Never log witness-like values, challenge values or any future proof bytes.
   - The MOCK banner is written to every output channel.
   - No network logging, because R-B has no network access.
6. **Reason codes are fixed vocabulary.** The spec says they "must not reveal private witness information" ([spec/verifier-outcomes.md](../../spec/verifier-outcomes.md), line 13); that requirement is not yet verified by any test here. Input-property leakage through reason codes is not assessed (D5). For example, a fixed `STALE_SNAPSHOT` or `REPLAYED_CHALLENGE` discloses something about the input. Free-text detail is not added. The "public error detail policy" is undecided, so no detail beyond the code is shown.
7. **No retention of verifier state.** The `ChallengeStore` in R-B is an in-memory test double. It is not persisted. Replay state across runs is undecided.
8. **Fail closed on unknown input.** Unknown fields, unknown suites or unknown versions produce UNSUPPORTED or INVALID, never a silent accept. (Matches the existing gate behavior.)

## Retention (PROPOSED)

| Data | Retention in R-B | Retention in later stages |
|---|---|---|
| Fixture files | Kept in git, as today. | Same. |
| CLI `--out` files | Written only at explicit path. User deletes them. The app never writes a default location. | Undecided. |
| Logs | Stdout and stderr only. Not stored by the app. | Undecided. |
| In-memory challenge store | Lives for one process run. | Undecided (challenge-store lifetime is an open question in [tests/README.md](../../tests/README.md)). |

## Not protected yet

The following are **not** protected by the plan or the R-B app. Each is listed so that no reader assumes otherwise.

| Gap | Why it is open | Blocked by |
|---|---|---|
| Linkage of presentations to one holder | [spec/protocol.md](../../spec/protocol.md) section 9 (line 99) gives a draft SHOULD goal of unlinkability across verifier contexts. It is a goal, not an achieved property, and it is not decided. | D5 |
| Exact aggregate or count disclosure | The public count and leakage policy are not decided. | D5, D2 |
| Issuer or rater identity leakage | Issuer admission and collusion model are not decided. | D2 |
| Omitted ratings (completeness) | Complete eligible set is not defined. | D1 |
| Freshness and revocation leakage | Revocation list trust source and freshness leakage are not decided. | D5 |
| Timing side channels | Not analysed. | D3 |
| Rating truthfulness | Out of scope by protocol non-goal (spec/protocol.md section 1). | none |
| Sybil resistance | Out of scope by protocol non-goal. | none |

Because of these gaps, a demo's output must not be read as evidence that a holder's data is hidden, unlinked or safe from disclosure.

## Data that must never enter the repository (PROPOSED)

- Real ratings or transaction records.
- Real identifiers or personal information.
- Key material, seeds, or credential bundles.
- Output files from a real-mode run (none exist until D3 and D4 are decided).

## Review triggers

Re-review this document when any of the following happens: a decision D1 to D5 is recorded; a real-mode envelope is proposed; a new dependency is added to the app; or a logging path is added.
