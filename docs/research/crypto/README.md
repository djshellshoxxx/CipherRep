# Crypto candidate decision records (lane H)

Status: research drafts. Every decision record here is PROPOSED. None is accepted. No suite is selected. No ADR is accepted or changed. No code, benchmark, or measured number is claimed.

Source baseline: R6 recon (`/tmp/claude-0/s/531837180155/scratchpad/records/R6-LANE-H.md`, base commit 96145ed). Repo claims were re-read this session at: `docs/adr/0002-homomorphic-encryption.md:3,8`, `spec/protocol.md:84`, `spec/aggregation-integrity.md:11`.

Access date for all fetched sources: 2026-12-16.

## 1. Method

1. R6 load-bearing claims were extracted (claim register, section 3).
2. Each claim was re-checked with WebFetch against a primary source (IETF datatracker, RFC Editor, project LICENSE/README, docs.rs, crates.io API, vendor blog). Search snippets were not treated as evidence.
3. Status legend:
   - VERIFIED: the fetched page this session states the claim.
   - SNIPPET: only search-result text seen. Not fetched. Not used for decisions.
   - UNVERIFIED: not checked, failed to fetch, or from background knowledge. Must be checked before any ADR relies on it.
4. Where a fetched page contradicts R6, the fetched page wins and the change is listed in section 4.
5. Size and time columns stay UNVERIFIED. No benchmark was run. Decision records propose experiments (section 6 of each DR) and do not report results.

Fetch failures this session (listed as UNVERIFIED): `https://lib.rs/crates/bulletproofs/audit` returned HTTP 403. Pages that loaded but showed no maintenance date: `https://github.com/zcash/halo2` and `https://github.com/dalek-cryptography/bulletproofs`.

## 2. Claim register

Claim IDs match the R6 numbering in the task (1)-(8), plus the extra claims needed by DR-0001..0005.

| ID | Claim | Status | Source URL | Access date | Note |
|---|---|---|---|---|---|
| C1 | IETF BBS signatures draft is draft-irtf-cfrg-bbs-signatures, revision 16, last updated 2026-12-15, intended status Informational, IRTF state "Active RG Document" | VERIFIED | https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-signatures/ | 2026-12-16 | Not an RFC. A search snippet said rev 14; fetch is newer and wins. |
| C1a | BBS companion drafts (blind signatures rev 03, per-verifier linkability rev 03) | SNIPPET | https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-blind-signatures/ and https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-per-verifier-linkability/ | not fetched | Not used beyond "companion drafts exist". |
| C2 | tfhe-rs license is BSD-3-Clause-Clear | VERIFIED | https://github.com/zama-ai/tfhe-rs/blob/main/LICENSE | 2026-12-16 | LICENSE says "NO EXPRESS OR IMPLIED LICENSES TO ANY PARTY'S PATENT RIGHTS ARE GRANTED BY THIS LICENSE." |
| C2a | tfhe-rs commercial use needs Zama patent license | VERIFIED | https://github.com/zama-ai/tfhe-rs/blob/main/README.md | 2026-12-16 | README FAQ: "for any commercial use of Zama's open source code, companies must purchase Zama's commercial patent license." Also "Yes, all Zama's technologies are patented." |
| C2b | tfhe-rs threshold decryption support | UNVERIFIED | none | n/a | R6 said not confirmed. Not checked this session. |
| C3 | OpenFHE license is BSD-2-Clause | VERIFIED | https://github.com/openfheorg/openfhe-development/blob/main/LICENSE | 2026-12-16 | "Copyright (c) 2022, OpenFHE" |
| C3a | OpenFHE has threshold FHE for BGV, BFV, CKKS | VERIFIED | https://github.com/openfheorg/openfhe-development | 2026-12-16 | README lists "Threshold FHE for BGV, BFV, and CKKS" as a multiparty extension. Threshold decryption mechanics not described on that page. |
| C3b | OpenFHE Rust binding status | UNVERIFIED | none | n/a | Not checked. |
| C4 | arkworks ark-groth16 is version 0.6.0, MIT and Apache-2.0 at discretion | VERIFIED | https://docs.rs/crate/ark-groth16/latest | 2026-12-16 | Version list shows 0.6.0 dated 2026-04-26. |
| C4a | ark-groth16 has no audit; is an academic prototype | VERIFIED | https://docs.rs/crate/ark-groth16/latest | 2026-12-16 | Page warning: "This is an academic proof-of-concept prototype, and in particular has not received careful code review." and "This implementation is NOT ready for production use." |
| C4b | Mysten / Common Prefix audit excluded arkworks Groth16 | SNIPPET | none fetched | not fetched | R6 search-only. Do not rely on it. |
| C5 | halo2 (zcash/halo2) license is Apache-2.0 or MIT; no audit stated; no unmaintained notice; requires Rust 1.88 | VERIFIED | https://github.com/zcash/halo2 | 2026-12-16 | No release listed on the page. Last activity date NOT shown on the page. Maintenance: NOT established. |
| C5a | halo2_proofs crate version 0.3.x | UNVERIFIED | none | n/a | R6 SNIPPET only. |
| C5b | dalek bulletproofs: MIT; constraint-system API is "FOR EXPERIMENTS ONLY" and "SUBJECT TO CHANGE WITHOUT NOTICE"; no releases on the GitHub page | VERIFIED | https://github.com/dalek-cryptography/bulletproofs | 2026-12-16 | License text not shown on the page; the MIT label is from the page sidebar. |
| C5c | crates.io bulletproofs: max_version 5.0.0, updated 2024-06-04, MIT | VERIFIED | https://crates.io/api/v1/crates/bulletproofs | 2026-12-16 | Last crate release visible is 2024-06-04. Roughly 2.5 years before the access date. |
| C5d | Quarkslab audit of dalek libraries (2019): subtle, curve25519-dalek (Edwards, Ristretto, Scalar, u64/avx2 backends), bulletproofs MPC feature focus, x25519/ed25519 quick look | VERIFIED | https://blog.quarkslab.com/security-audit-of-dalek-libraries.html | 2026-12-16 | Posted 2019-08-26. Client Tari Labs. Audited code is dated. No explicit dalek versions stated. Bulletproofs range-proof and constraint-system API are not covered by the stated scope. |
| C5e | Tari bulletproofs-plus audit 2023 found merlin unmaintained | UNVERIFIED | none | n/a | R6 SNIPPET only. |
| C6 | IETF OAuth Token Status List: latest draft-ietf-oauth-status-list-22, last updated 2026-12-15, intended Standards Track (Proposed Standard), IESG state "RFC Ed Queue", RFC Editor "In Final Review" | VERIFIED | https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/ | 2026-12-16 | R6 said rev 21 and "submitted to IESG at rev 17" (SNIPPET). Both are stale. See corrections. |
| C7 | RFC 9576 "The Privacy Pass Architecture", June 2024 | VERIFIED | https://www.rfc-editor.org/rfc/rfc9576.html | 2026-12-16 | |
| C7a | RFC 9577 "The Privacy Pass HTTP Authentication Scheme" (PrivateToken), June 2024 | VERIFIED | https://www.rfc-editor.org/rfc/rfc9577.html | 2026-12-16 | |
| C7b | RFC 9578 "Privacy Pass Issuance Protocols", June 2024. Two variants: privately verifiable (OPRF, RFC 9497) and publicly verifiable (blind RSA, RFC 9474) | VERIFIED | https://www.rfc-editor.org/rfc/rfc9578.html | 2026-12-16 | Privacy Pass carries no attributes is an inference from the issuance scope, not stated in fetched text. Keep as inference. |
| C8 | Rust Paillier candidate: kzen-paillier, which is the ZenGo-X rust-paillier, max_version 0.4.3, updated 2022-12-26, MIT OR Apache-2.0, described as "Efficient pure-Rust library for the Paillier partially homomorphic encryption scheme" | VERIFIED | https://crates.io/api/v1/crates/kzen-paillier | 2026-12-16 | Description does not claim threshold. Last update about 4 years before access date. Stale. No threshold Paillier crate identified in this session. |
| C9 | ADR-0002 status Proposed; "Do not select algorithm until end-to-end aggregate integrity is demonstrated" | VERIFIED (repo) | docs/adr/0002-homomorphic-encryption.md:3,8 | 2026-12-16 | Re-read in the worktree. |
| C10 | protocol.md:84 forbids labeling commitment-only profiles homomorphic | VERIFIED (repo) | spec/protocol.md:84 | 2026-12-16 | Re-read in the worktree. |
| C11 | aggregation-integrity.md:11 "Critical blocker: decide who defines canonical full set" | VERIFIED (repo) | spec/aggregation-integrity.md:11 | 2026-12-16 | Re-read in the worktree. |
| C12 | FIPS 203/204/205 final Aug 2024; FIPS 206 draft; HQC selected Mar 2025 | SNIPPET | none fetched | not fetched | Not needed for decisions here. PQ stance is an owner question. |
| C13 | BBS is pairing-based (BLS12-381), per-presentation unlinkability | UNVERIFIED | none | n/a | Not read in the draft text this session. |
| C14 | Size and time of any candidate (proofs, prove/verify, WASM) | UNVERIFIED | none | n/a | No source. No benchmark run. |
| C15 | Zama threshold support for tfhe-rs | UNVERIFIED | none | n/a | Same as C2b. |

Unfetched URLs carried from R6 (all UNVERIFIED, none used for a decision):
- https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-blind-signatures/ (UNVERIFIED, not fetched)
- https://datatracker.ietf.org/doc/draft-irtf-cfrg-bbs-per-verifier-linkability/ (UNVERIFIED, not fetched)
- https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-21.txt (superseded by rev 22; not fetched)
- https://eprint.iacr.org/2025/549 (UNVERIFIED, not fetched)
- https://eprint.iacr.org/2026/1824.pdf (UNVERIFIED, not fetched)
- https://lib.rs/crates/bulletproofs/audit (UNVERIFIED, fetch returned HTTP 403)
- https://en.wikipedia.org/wiki/OpenFHE (UNVERIFIED, not fetched)
- https://csrc.nist.gov/csrc/media/presentations/2026/mpts2026-2b5/images-media/mpts2026-2b5-slides-pantheria-fhe-yuriy-chris-zeyu.pdf (UNVERIFIED, not fetched)
- https://research.ibm.com/blog/nist-pqc-standards (UNVERIFIED, not fetched)

## 3. Corrections to R6

| # | R6 said | Correct per fetch | Effect |
|---|---|---|---|
| K1 | OAuth status list "latest rev seen 21 (June 2026, SNIPPET)"; "submitted to IESG at rev 17" | rev 22, updated 2026-12-15, IESG state "RFC Ed Queue", RFC Editor "In Final Review" | Draft is further along than R6 says. Still a draft until RFC publication. |
| K2 | Privacy Pass RFCs 9576-9578 were SNIPPET; variant of 9578 "UNVERIFIED" | All three RFCs fetched. 9578 has OPRF (RFC 9497) privately verifiable and blind RSA (RFC 9474) publicly verifiable variants | Privacy Pass verifiability model is now known. Still no attributes. |
| K3 | tfhe-rs commercial patent license came from a docs.rs SNIPPET | Now VERIFIED on GitHub README FAQ and LICENSE | License gate stands. Source changed. |
| K4 | arkworks: "No standalone audit found"; metadata "inconsistent in one aggregator" | docs.rs VERIFIED: MIT and Apache-2.0 at discretion; page warns academic prototype, not reviewed, not production-ready | Stronger than R6. Treat ark-groth16 as unaudited research code. Aggregator inconsistency is moot. |
| K5 | "BSD-2-Clause (SNIPPET wiki/ITU)" for OpenFHE | BSD-2-Clause VERIFIED on LICENSE. Threshold BGV/BFV/CKKS VERIFIED on README | Upgraded. |
| K6 | "Quarkslab audit of dalek libraries, old (2019 nightly) (SNIPPET)" | VERIFIED: 2019-08-26 posting; scope subtle, curve25519-dalek, bulletproofs MPC focus | Confirms old audit. Scope excludes current range-proof API. Do not claim audited bulletproofs. |
| K7 | "Maintenance status NOT established" for halo2/dalek/arkworks | halo2 page: no release shown, no activity date shown. dalek: last crate release 2024-06-04. arkworks: 0.6.0 on 2026-04-26 | Maintenance is now partially established. Maintenance is still not measured (no commit history checked). |
| K8 | "Rust threshold Paillier ... Rust impl maturity NOT researched" | Only one Paillier crate checked (kzen-paillier): not threshold, last update 2022-12-26 | No mature threshold-Paillier Rust crate identified. M2 must budget build or fork, or pick another primitive. |
| K9 | "Halo2 license: UNVERIFIED" | VERIFIED Apache-2.0 or MIT (repo page) | Upgraded. |
| K10 | BBS revision conflict (search rev 14 vs fetch rev 16) | Fetch rev 16, updated 2026-12-15 | Resolved; fetch wins. |
| K11 | R6 section 6: "Context7 not used" | Context7 not used in this pass either; not needed for these page facts | Unchanged. |

No R6 claim was found to contradict the repo baseline (ADR-0002, protocol.md:84, aggregation-integrity.md:11).

## 4. Comparison tables

Cells are one of: a fetched fact (with claim ID), UNVERIFIED, or "not assessed". No cell claims anonymity, security, or production readiness.

### 4.1 Assumptions

| Candidate | Assumption basis | Status |
|---|---|---|
| BBS (IETF draft rev 16) | Pairing-based signatures and proofs | C13 UNVERIFIED |
| Privacy Pass (RFC 9578 variants) | OPRF (RFC 9497) or blind RSA (RFC 9474) | C7b VERIFIED |
| Threshold Paillier | Additive homomorphism, threshold key generation | Not assessed beyond R6 |
| OpenFHE threshold BGV/BFV/CKKS | Lattice-based threshold FHE | C3a VERIFIED (scheme list only) |
| tfhe-rs | Not assessed for threshold | C2b UNVERIFIED |
| ark-groth16 | Circuit-specific trusted setup (standard Groth16) | UNVERIFIED (general knowledge) |
| halo2 | IPA-based, no trusted setup (repo page does not state it) | UNVERIFIED |
| Bulletproofs | Discrete log, range proofs | UNVERIFIED |

### 4.2 Privacy

| Candidate | Privacy statement | Status |
|---|---|---|
| BBS | Per-presentation unlinkability | C13 UNVERIFIED |
| Privacy Pass | Unlinkable single-use tokens (RFC 9576 goal) | C7 VERIFIED (architecture scope) |
| Status List | Status fetch can reveal endpoint and token index | Motivation text not read this session. UNVERIFIED |
| Homomorphic aggregation | Sum visible only after decryption; leakage of public count is an owner decision (ADR-0008 #5) | R6/repo |

### 4.3 Input authenticity

| Candidate | Authenticity | Status |
|---|---|---|
| BBS | Issuer signature over attributes | UNVERIFIED mechanics (draft not read in full) |
| Privacy Pass | Issuer token, no attributes (inference) | C7b |
| ark-groth16 / halo2 | Proves statements; does not sign inputs | general |

### 4.4 Completeness (D1)

No candidate above solves aggregate completeness alone. Completeness is a separate obligation (D1, ADR-0004, aggregation-integrity.md:11). Homomorphic sums, commitments, Merkle or accumulator sets, and ZK proofs each bind a set but do not prove that the set equals every eligible rating. Owner must name the canonical set operator.

### 4.5 Duplicate resistance

Not assessed in depth (R6 section 3). Needs a nullifier scheme per domain and epoch. Owner question (ADR-0005).

### 4.6 Revocation

| Candidate | Fact | Status |
|---|---|---|
| IETF Token Status List | Draft rev 22, RFC Editor queue (C6) | VERIFIED status |
| BBS | No revocation built in; needs external mechanism | UNVERIFIED mechanics |
| Accumulators | Witness staleness (R6, ePrint 2026/832 SNIPPET) | SNIPPET |

### 4.7 Offline verification

Requires shipping status and snapshot material (ADR-0008 #11). Status List is online by design. Not further assessed.

### 4.8 Size and time

UNVERIFIED for every candidate (C14). Owner must not treat any number here as real. Experiments are proposed in each DR section 6.

### 4.9 Rust and WASM

| Candidate | Rust | WASM | Status |
|---|---|---|---|
| ark-groth16 0.6.0 | Yes (pure Rust crate) | UNVERIFIED | C4 |
| halo2 | Yes, requires Rust 1.88 | UNVERIFIED | C5 |
| bulletproofs (dalek) 5.0.0 | Yes | UNVERIFIED | C5c |
| tfhe-rs | Yes (Rust; WASM client API per R6 SNIPPET) | SNIPPET | C2 |
| OpenFHE | C++; Rust binding UNVERIFIED | UNVERIFIED | C3b |
| kzen-paillier 0.4.3 | Yes | UNVERIFIED | C8 |

### 4.10 License

| Candidate | License | Status |
|---|---|---|
| tfhe-rs | BSD-3-Clause-Clear; commercial use needs Zama patent license | C2, C2a VERIFIED. Commercial gate. |
| OpenFHE | BSD-2-Clause | C3 VERIFIED |
| ark-groth16 | MIT and Apache-2.0 at discretion | C4 VERIFIED |
| halo2 | Apache-2.0 or MIT | C5 VERIFIED |
| bulletproofs (dalek) | MIT (sidebar label; text not shown) | C5b VERIFIED label only |
| kzen-paillier | MIT OR Apache-2.0 | C8 VERIFIED |

### 4.11 Audit

| Candidate | Audit | Status |
|---|---|---|
| ark-groth16 | None; page says academic prototype, not reviewed | C4a VERIFIED |
| halo2 | None stated on repo | C5 VERIFIED (absence on page only) |
| dalek libraries | Quarkslab 2019; dated and partial | C5d VERIFIED |
| tfhe-rs | Not checked | UNVERIFIED |
| OpenFHE | Not checked | UNVERIFIED |
| kzen-paillier | Not checked | UNVERIFIED |

### 4.12 Maintenance

| Candidate | Last signal | Status |
|---|---|---|
| ark-groth16 | 0.6.0 released 2026-04-26 | C4 VERIFIED |
| bulletproofs | Crate last updated 2024-06-04 | C5c VERIFIED |
| kzen-paillier | Last updated 2022-12-26 | C8 VERIFIED |
| halo2 | Activity date not shown on page | C5 gap |
| tfhe-rs, OpenFHE | Not checked | UNVERIFIED |

## 5. Decision records

- DR-0000-TEMPLATE.md (template)
- DR-0001.md: aggregation primitive (maps R6 DR-R6-01, ADR-0002)
- DR-0002.md: completeness mechanism (maps R6 DR-R6-02, ADR-0004)
- DR-0003.md: presentation scheme and unlinkability (maps R6 DR-R6-03, ADR-0005)
- DR-0004.md: proof system (maps R6 DR-R6-04, ADR-0003)
- DR-0005.md: library admission rule (maps R6 DR-R6-05)

All are PROPOSED. Owner acceptance is required. None selects a suite.

## 6. Cross-cutting statements

- No candidate solves aggregate completeness alone. Completeness is D1, a separate obligation.
- Commitment-only profiles must not be labelled homomorphic (spec/protocol.md:84).
- Do not weaken integrity to gain privacy. Privacy changes must keep the D1 and soundness obligations.
- License gates are explicit: tfhe-rs commercial use requires a Zama patent license (C2a). This is a gate, not a footnote.
- Gate mismatch: ADR-0005 (unlinkability and nullifier privacy) overlaps D2 (identity unlinkability) and D5 (presentation unlinkability). Owner must assign it.
- Nothing here claims anonymity, security, or production readiness.
