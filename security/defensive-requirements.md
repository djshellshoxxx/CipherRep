# Defensive security requirements (PROPOSED)

> **Status:** Planning draft; every requirement below is **PROPOSED** unless a cited spec line already states it. Cited spec lines are themselves in draft (`spec/protocol.md:3` declares Draft 0.1, non-normative). Nothing here selects a cryptographic suite, sets a reputation formula, or promotes a proposal to normative text. AI-assisted drafting; not an independent audit.

## Related

- [Trust and compartmentalization matrix](trust-compartmentalization.md)
- [Synthetic acceptance cases](acceptance-cases.md)
- [Review findings](review-findings.md)
- [Threat model](../spec/threat-model.md), [trust model](../spec/trust-model.md), [aggregation integrity](../spec/aggregation-integrity.md)
- [Native issuance policy](../spec/native-issuance-policy.md), [identity and Sybil resistance](../spec/identity-and-sybil-resistance.md)
- [Verifier outcomes](../spec/verifier-outcomes.md), [decision register](../docs/decision-register.md), [PLAN](../PLAN.md)
- [Fixture tests README](../tests/README.md), [ADR 0004](../docs/adr/0004-reputation-completeness.md), [ADR 0005](../docs/adr/0005-identity-and-sybil-resistance.md)

## Scope and limits

- Covers 14 threat classes: T01 to T13, plus T14 (Sybil and collusive inflation) added in remediation. Priority order: authenticated eligibility, completeness, verification correctness.
- **Completeness (D1) is unresolved.** Until D1 closes, no requirement here may be read as proving that a reputation claim covers all eligible ratings (`spec/protocol.md:44`: "claims MUST NOT be described as complete reputation").
- No claim of anonymity, of resistance to all correlation, or of resistance to all attacks. Deployment metadata may defeat cryptographic unlinkability (`spec/threat-model.md:34`).
- Outcome names use `spec/verifier-outcomes.md`. Reason codes marked *suggested* appear in `spec/verifier-outcomes.md:11`; codes marked *provisional fixture* appear in `spec/verifier-outcomes.md:19-23`. Where no mapping exists, the row says so and proposes one as PROVISIONAL.
- Fixture ids are the `fixture_id` values under `tests/fixtures/` (all `kind` values end in `-mock`; none is a cryptographic test vector).

## Requirement table

Legend: **Req** = requirement keyword and status. **Outcome** = expected status/reason. **Fixtures** = existing fixture ids, or `GAP`.

### T01 Unauthorized credential issuance

| Field | Content |
|---|---|
| Asset at risk | Issuer signing key; eligibility authorizations; the issuer's admission to a domain. |
| Attacker capability assumed | Party without issuer authority mints or replays authorizations; or holder of a compromised issuer key. |
| Requirement | **MUST** (PROPOSED): a verifier accepts an authorization only if it chains to an issuer admitted under the verifier's own pinned issuer policy. Cites `spec/native-issuance-policy.md:8` (issuer "operating under a CipherRep-compatible issuance policy") and `spec/threat-model.md:29` (pinned trust roots). **SHOULD** (PROPOSED): issuer admission criteria are defined per D2. |
| Verifier outcome expected | INVALID / INVALID_SIGNATURE (suggested reason, `spec/verifier-outcomes.md:11`; outcome mapping not defined, PROPOSED INVALID). Issuer-not-admitted: new code needed. |
| Existing fixtures | None for signature or admission. `life-auth-consume-before-issue` covers only a lifecycle ordering case. |
| Residual risk | Compromised issuer is undetected until revocation or policy change. Blast radius (inference, not a spec statement): all authorizations of that issuer. `spec/threat-model.md:13` lists the compromised issuer only as an adversary. D2 open. |

### T02 Fabricated ratings

| Field | Content |
|---|---|
| Asset at risk | Integrity of each contribution; the link from contribution to a verified completed event. |
| Attacker capability assumed | Malicious rater or holder who creates contributions without an authorization for a real event. |
| Requirement | **MUST** (PROPOSED): a contribution is accepted only when bound to a one-use eligibility authorization for a verified event. Cites `spec/threat-model.md:19` and `spec/protocol.md:27` (step 3: validate eligibility before append). **MUST NOT** (cited, `spec/native-issuance-policy.md:13`): external ratings or imported scores count. |
| Verifier outcome expected | INVALID / INVALID_ELIGIBILITY (suggested, `spec/verifier-outcomes.md:11`). |
| Existing fixtures | `life-auth-consume-before-issue` (INVALID_TRANSITION, partial). No eligibility-proof fixture. **GAP**. |
| Residual risk | Rating truthfulness is not established by the protocol; it depends on issuer and marketplace policy (`spec/trust-model.md`, `spec/threat-model.md:34`). |

### T03 Duplicate contributions

| Field | Content |
|---|---|
| Asset at risk | One-use authorization slot per event and direction (`spec/native-issuance-policy.md:24`). |
| Attacker capability assumed | Rater or holder reuses one authorization, or re-uses it across an unauthorized scope. |
| Requirement | **MUST** (PROPOSED): one-use nullifier scoped to domain and epoch. Cites `spec/threat-model.md:20`. **PROPOSED** (cites draft line, non-normative; draft says MUST): `spec/protocol.md:99`: nullifiers scoped narrowly enough to prevent duplicates without becoming universal tracking identifiers. Scope definition depends on D5. |
| Verifier outcome expected | INVALID / DUPLICATE_AUTHORIZATION (`spec/verifier-outcomes.md:11`). |
| Existing fixtures | `life-auth-double-consume` (INVALID, DUPLICATE_AUTHORIZATION). Scope-boundary case: **GAP**. |
| Residual risk | Tension between duplicate prevention and cross-context unlinkability (`spec/protocol.md:99`). D5 open. |

### T04 Selective omission of ratings

| Field | Content |
|---|---|
| Asset at risk | Completeness of the eligible rating set; honest reflection of unfavorable ratings. |
| Attacker capability assumed | Holder or aggregator that omits low or negative eligible ratings from the set presented. |
| Requirement | **PROPOSED** (cites draft line, non-normative; draft says MUST): `spec/protocol.md:44`: v1 specifies whether a canonical issuer-controlled append-only snapshot or another verifiable completeness mechanism defines the full set; until then, claims MUST NOT be described as complete. **MUST** (PROPOSED): verifier rejects a set that does not match an authenticated snapshot root. Cites `spec/aggregation-integrity.md:11` (critical blocker). |
| Verifier outcome expected | INVALID / INCOMPLETE_SNAPSHOT (suggested, `spec/verifier-outcomes.md:11`). Schema reason enum has no INCOMPLETE_SNAPSHOT (`tests/fixtures/schema/fixture-v0.1.schema.json:21`). New code needed in schema. |
| Existing fixtures | None. **GAP**. Blocker: **D1** (`PLAN.md:30`), ADR 0004 proposed. |
| Residual risk | **High, open.** No candidate mechanism in the draft solves this alone; binding a snapshot with a Merkle tree or accumulator is a candidate mechanism, but whether it proves completeness is an open question under decision gate D1 (see `docs/adr/0004-reputation-completeness.md`; the ADR does not itself state this inference). |

### T05 Invalid aggregate claims

| Field | Content |
|---|---|
| Asset at risk | Correctness of threshold or aggregate claims; minimum-sample requirement (`spec/threat-model.md:7`). |
| Attacker capability assumed | Holder or aggregator fabricates an aggregate, or probes thresholds through repeated queries. |
| Requirement | **PROPOSED** (cites draft line, non-normative; draft says MUST): `spec/protocol.md:73`: homomorphic aggregation does not prove aggregate correctness; the suite must bind ciphertext set, aggregate and proof. **MUST** (PROPOSED): verifier returns VALID only after verifiable linkage of ciphertext set, aggregate and proof (`spec/threat-model.md:23`). **PROPOSED** (cites draft line, non-normative; draft says SHOULD): `spec/protocol.md:99`: standardized threshold tiers to reduce repeated-query extraction. |
| Verifier outcome expected | INVALID / AGGREGATE_MISMATCH (schema reason enum, `tests/fixtures/schema/fixture-v0.1.schema.json:21`). |
| Existing fixtures | `arithmetic-spec-pass-1800-of-20`, `arithmetic-spec-fail-1799-of-20` (arithmetic-only, mock; no ciphertext or proof). Aggregate-linkage negative: **GAP**. Blocker: **D3** (suite), **D1**. |
| Residual risk | Arithmetic fixtures check the sum only. They do not show that the summed set is the eligible set (see T04). Threshold tiers not defined (D5). |

### T06 Stale snapshots

| Field | Content |
|---|---|
| Asset at risk | Freshness of the claimed reputation state. |
| Attacker capability assumed | Holder presents an old snapshot that predates a negative event or revocation. |
| Requirement | **PROPOSED** (cites draft line, non-normative; draft says MUST): `spec/verifier-outcomes.md:8`: proof or trust material outside freshness bounds yields STALE, never VALID. **MUST** (PROPOSED): snapshot age bound is policy-specified. Cites `spec/threat-model.md:25`. |
| Verifier outcome expected | STALE / STALE_SNAPSHOT (`spec/verifier-outcomes.md:11`, provisional mapping `:23`). |
| Existing fixtures | `fresh-snapshot-too-old`, `fresh-stale-checked-before-replay`, `fresh-snapshot-age-boundary-ok` (CONTINUE, gate only). |
| Residual risk | Clock-skew tolerance undecided (`spec/verifier-outcomes.md:26`; D5). Boundary conventions differ between presentation and snapshot checks (see `spec/identifiers-and-policy.md:13`). |

### T07 Revoked credentials

| Field | Content |
|---|---|
| Asset at risk | Validity of a contribution or authorization after revocation or correction. |
| Attacker capability assumed | Holder or rater presents a credential or contribution that has been revoked or superseded. |
| Requirement | **PROPOSED** (cites draft line, non-normative; draft says MUST): `spec/native-issuance-policy.md:31`: reject a revoked contribution. **MUST** (PROPOSED): revocation status comes from an authenticated status source; verifier returns INDETERMINATE if the status source is unavailable (`spec/verifier-outcomes.md:9`). |
| Verifier outcome expected | INVALID / REVOKED_CREDENTIAL (suggested, `spec/verifier-outcomes.md:11`). `spec/error-codes.md:11` names this REVOKED instead; naming must be reconciled. |
| Existing fixtures | `life-auth-consume-after-revoke` (INVALID_TRANSITION, not REVOKED_CREDENTIAL; reason mismatch). `life-contrib-included-revoked` (CONTINUE, state only). REVOKED_CREDENTIAL fixture: **GAP**. Blocker: **D5** (revocation policy). |
| Residual risk | Revocation propagation latency; a verifier with an old status source may accept a revoked credential. |

### T08 Policy substitution

| Field | Content |
|---|---|
| Asset at risk | Binding between presentation and verifier-selected policy, domain and suite. |
| Attacker capability assumed | Holder substitutes a more favorable policy, domain or suite identifier. |
| Requirement | **PROPOSED** (cites draft line, non-normative; draft says MUST): `spec/identifiers-and-policy.md:9`: domains are separate; cross-domain composition requires an explicit versioned policy. **PROPOSED** (cites draft line, non-normative; draft says MUST): `spec/identifiers-and-policy.md:13`: identifiers compared exactly; no case folding, trimming or Unicode normalization. **MUST** (PROPOSED): verifier's policy and allow-list come from pinned trust roots (`spec/threat-model.md:29`). |
| Verifier outcome expected | INVALID / POLICY_MISMATCH; UNSUPPORTED / UNSUPPORTED_SUITE (`spec/verifier-outcomes.md:23`). |
| Existing fixtures | `policy-id-mismatch`, `policy-domain-mismatch`, `policy-id-case-differs`, `policy-id-trailing-space`, `policy-id-unicode-nfd-vs-nfc`, `policy-suite-not-allowed`, `policy-verifier-empty-allowlist`, `policy-unknown-user-supplied-id`, `policy-exact-match` (positive). |
| Residual risk | Verifier's own policy registry may be stale or unavailable (see T12). Cross-domain composition policy is undefined (see `docs/diagrams/privacy/multi-issuer-reputation.md`). |

### T09 Cross-context misuse

| Field | Content |
|---|---|
| Asset at risk | Presentation scope: audience, challenge and verifier context. |
| Attacker capability assumed | Presentation issued for verifier A is replayed or redirected to verifier B. |
| Requirement | **PROPOSED** (cites draft line, non-normative; draft says MUST): `spec/protocol.md:68`: fail closed on context mismatch. **PROPOSED** (cites draft line, non-normative; draft says MUST): `spec/protocol.md:89`: validate audience-bound challenge, expiry, domain and policy identifiers. **MUST** (PROPOSED): audience mismatch yields INVALID, never VALID. |
| Verifier outcome expected | INVALID / AUDIENCE_MISMATCH (`spec/verifier-outcomes.md:23`). |
| Existing fixtures | `policy-audience-mismatch`, `policy-missing-audience`, `policy-domain-checked-before-audience`. Challenge-store eviction replay: **GAP** (see RF-02 in review findings and AC-068). |
| Residual risk | Challenge-store lifetime undecided (`spec/identifiers-and-policy.md:13`; D4/D5). |

### T10 Unauthorized disclosure

| Field | Content |
|---|---|
| Asset at risk | Individual ratings, transaction links, witness material, exact score or count. |
| Attacker capability assumed | Malicious verifier probing thresholds; observer correlating network metadata; issuer or aggregator correlating issuance and presentation metadata (issuer-holder linkage; `security/trust-compartmentalization.md:23,25`); colluding custodians meeting threshold (`spec/trust-model.md:11`); error reason codes leaking witness detail. |
| Requirement | **PROPOSED** (cites draft line, non-normative; draft says MUST): `spec/verifier-outcomes.md:13`: reason codes must not reveal private witness information. **PROPOSED** (cites draft line, non-normative; draft says SHOULD): `spec/protocol.md:99`: presentations unlinkable across verifier contexts. **MUST** (PROPOSED): holder and key custody follow least-disclosure rules (see `security/trust-compartmentalization.md`). Anonymity and full unlinkability are **not** claimed. |
| Verifier outcome expected | No status; privacy property. Leakage fixture: **GAP**. |
| Existing fixtures | None for leakage. **GAP**. Blocker: **D5** (leakage policy), **D2** (custodian collusion, identity unlinkability). |
| Residual risk | **High.** Deployment metadata may defeat unlinkability (`spec/threat-model.md:34`). Repeated queries can extract score despite tiers. Collusion of custodians at threshold decrypts individual ratings (`spec/trust-model.md:11`). |

### T11 Compromised dependencies

| Field | Content |
|---|---|
| Asset at risk | Build artifacts, cryptographic libraries, parser libraries, test vectors. |
| Attacker capability assumed | Malicious or vulnerable third-party package; altered build input. |
| Requirement | **MUST** (PROPOSED): dependencies are declared, pinned and reviewed with SBOM and license review before distribution. **MUST** (PROPOSED): no cryptographic algorithm or library is selected by this document. Source of this requirement: [CR-ENG-001](../docs/engineering/CR-ENG-001-modular-portability.md) MOD-10. |
| Verifier outcome expected | Not a verifier outcome. New code needed (no runtime on main). |
| Existing fixtures | None. **GAP**. Blocker: **D3** (suite selection), owner license decision (`docs/` and CR-ENG-002 license UNDECIDED, per R3 record). |
| Residual risk | Unknown vulnerabilities; no test suite proves immunity. |

### T12 Incorrect trust assumptions

| Field | Content |
|---|---|
| Asset at risk | Verifier confidence; pinned trust roots; custodian threshold. |
| Attacker capability assumed | Issuer or operator collusion; misconfigured issuer policy; trust material unavailable to verifier. |
| Requirement | **PROPOSED** (cites draft line, non-normative; draft says MUST): `spec/verifier-outcomes.md:9`: required trusted information unavailable yields INDETERMINATE, not proven false. **PROPOSED** (cites draft line, non-normative; draft says MUST): `spec/verifier-outcomes.md:13`: INDETERMINATE MUST NOT be coerced to true. **PROPOSED** (cites draft line, non-normative; draft says MUST): `spec/protocol.md:9`: non-goals include trustless rating truthfulness; no requirement may imply otherwise. **MUST** (PROPOSED): custodian threshold parameters and honesty assumption are explicit and set per D2; they are never assumed by default. |
| Verifier outcome expected | INDETERMINATE / TRUST_DATA_UNAVAILABLE (suggested, `spec/verifier-outcomes.md:11`). |
| Existing fixtures | None exercise INDETERMINATE. `INDETERMINATE` appears only in the schema status enum (`tests/fixtures/schema/fixture-v0.1.schema.json:19`). **GAP**. Blocker: **D2**. |
| Residual risk | Collusion across roles; one actor may play several roles (`spec/protocol.md:21`). |

### T13 Invalid protocol inputs

| Field | Content |
|---|---|
| Asset at risk | Parser and verifier integrity; version and suite gates; ratings range. |
| Attacker capability assumed | Malformed encodings, unknown versions, unknown critical fields, out-of-range ratings, wrong types. |
| Requirement | **PROPOSED** (cites draft line, non-normative; draft says MUST): `spec/verifier-outcomes.md:7` and `:13`: unsupported is never coerced to true. **PROPOSED** (cites draft line, non-normative; draft says MUST): `spec/protocol.md:93`: never treat unsupported as valid. **MUST** (PROPOSED): unknown major version and unknown critical field fail closed; no downgrade. |
| Verifier outcome expected | INVALID / INVALID_ENCODING; UNSUPPORTED / UNSUPPORTED_VERSION; UNSUPPORTED / UNSUPPORTED_CRITICAL_FIELD. |
| Existing fixtures | Covered by `gate-unknown-major-higher`, `gate-unknown-major-lower-no-downgrade`, `gate-unknown-critical-field`, `gate-critical-not-list`, `gate-critical-non-string-entry`, `gate-missing-minor`, `gate-negative-minor`, `arithmetic-rating-out-of-range-high`, `arithmetic-rating-boolean`, `arithmetic-rating-not-integer`, `arithmetic-rating-negative`, `life-events-not-list`, `life-unknown-state`, `life-unknown-machine`, `policy-id-not-string`, `policy-empty-id`. |
| Residual risk | Canonical byte-level encoding undecided (D4; `PLAN.md:33`). Byte-level malformed inputs are not covered. Parser isolation is a deployment control (see `security/trust-compartmentalization.md`). |

### T14 Sybil and collusive inflation

Added in remediation (review finding 1-R-01). The original T01 to T13 list did not name Sybil rings; `spec/threat-model.md:13` lists "Sybil ring" as an attacker, and `spec/threat-model.md:30` states Sybil attacks are "not solved cryptographically".

| Field | Content |
|---|---|
| Asset at risk | Integrity of aggregate counts and scores; fairness of eligibility for other raters. |
| Attacker capability assumed | One actor controls many identities, each holding a legitimately issued authorization for an eligible event (`spec/threat-model.md:13`); or colluding raters coordinate ratings across many events. |
| Requirement | **PROPOSED, scoped out of protocol properties:** the protocol makes no Sybil-resistance claim (`spec/protocol.md:9` non-goal; `spec/threat-model.md:30` delegates to external issuer eligibility and anti-abuse controls). **MUST** (PROPOSED): every deployment profile documents its anti-abuse controls and states that verifiers cannot detect Sybil identities from presentations alone. **SHOULD** (PROPOSED): issuer admission (D2) records the anti-abuse basis for eligibility. No reputation weighting or detection formula is proposed here. |
| Verifier outcome expected | No status defined. A presentation from a Sybil identity can receive the same status as an honest one; "new code needed" if any Sybil signal is ever added. Do not map to INVALID without a defined rule. |
| Existing fixtures | None. **GAP** (see AC-075). |
| Residual risk | **High.** Collusion-inflation is not bounded by the protocol. Deployment-level controls are unspecified (D2). |
