# Crypto candidate decision records (lane H)

Status: research drafts. Every decision record here is PROPOSED. None is accepted. No suite is selected. No ADR is accepted or changed. No code, benchmark, or measured number is claimed.

Source baseline: R6 recon (the lane R6 recon notes (working notes, not committed to this repository), base commit 96145ed) for DR-0001..0005; primary-source fetches on 2026-12-17 for DR-0006..0008. Repo claims re-read in the worktree include `docs/adr/0002-homomorphic-encryption.md:3,8`, `docs/adr/0001-language-neutral-protocol.md:12`, `docs/adr/0007-native-ratings-only.md:1-10`, `docs/adr/0008-product-policy-defaults.md:10,23`, `spec/protocol.md:63-69,84`, `spec/aggregation-integrity.md:11`, `spec/wire-format.md:11`, `spec/identifiers-and-policy.md:3,13`, and `spec/versioning-and-compatibility.md:41`.

Access date for fetched sources: 2026-12-16 (C1–C15) and 2026-12-17 (C16–C31).

## 1. Method

1. R6 load-bearing claims were extracted (claim register, section 2).
2. Each claim was re-checked with WebFetch against a primary source (IETF datatracker, RFC Editor, project LICENSE/README, docs.rs, crates.io API, vendor blog). Search snippets were not treated as evidence.
3. Status legend:
   - VERIFIED: the fetched page this session states the claim.
   - SNIPPET: only search-result text seen. Not fetched. Not used for decisions.
   - UNVERIFIED: not checked, failed to fetch, or from background knowledge. Must be checked before any ADR relies on it.
4. Where a fetched page contradicts R6, the fetched page wins and the change is listed in section 3.
5. Size and time columns stay UNVERIFIED. No benchmark was run. Decision records propose experiments (section 8 of each DR) and do not report results.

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
| C16 | RFC 8949 (STD 94, Dec 2020) defines Deterministically Encoded CBOR (§4.2.1: shortest heads, definite-length, bytewise map-key order, no duplicate keys), major types (-2^64..2^64-1), and tags 0/1/2/3 | VERIFIED | https://www.rfc-editor.org/rfc/inline-errata/rfc8949.html | 2026-12-17 | Used in DR-0006. |
| C16a | `draft-ietf-cbor-cde-13` (expired Oct 2025 draft) profiles CBOR Common Deterministic Encoding (CDE) and notes decoders must check deterministic encoding (CDE-checking decoders) | VERIFIED | https://datatracker.ietf.org/doc/html/draft-ietf-cbor-cde-13 | 2026-12-17 | Expired Internet-Draft; normative rules pin RFC 8949 §4.2.1. |
| C17 | RFC 8785 (Informational, June 2020) defines JCS using ECMAScript number formatting, UTF-16 code-unit property sorting, I-JSON constraints, and immutable string subtypes | VERIFIED | https://www.hjp.at/doc/rfc/rfc8785.html | 2026-12-17 | Used in DR-0006. |
| C17a | RFC 7493 (Proposed Standard, March 2015) defines I-JSON: forbids duplicate names and lone surrogates; `[-(2^53)+1, (2^53)-1]` exact integer range; recommends string encoding for 64-bit ints, RFC 3339 timestamps, and base64url binary data | VERIFIED | https://greenbytes.de/tech/specs/rfc7493.html | 2026-12-17 | Used in DR-0006. |
| C18 | Protobuf documentation states "Proto Serialization Is Not Canonical" and "Deterministic is not Canonical" (unknown-field wire-type ambiguity and undefined field ordering) | VERIFIED | https://protobuf.dev/programming-guides/serialization-not-canonical/ | 2026-12-17 | Used in DR-0006. |
| C19 | Rust CBOR crates: `ciborium` 0.2.2 (`Apache-2.0`, liberal decoder per Robustness Principle); `minicbor` 2.3.1 (`BlueOak-1.0.0`, `no_std`, updated 2026-10-18); `serde_cbor` 0.11.2 (`MIT OR Apache-2.0`, archived Aug 2021) | VERIFIED | https://docs.rs/ciborium ; https://github.com/enarx/ciborium ; https://docs.rs/minicbor/latest/minicbor/bytes/index.html ; https://docs.rs/crate/serde_cbor/latest | 2026-12-17 | Exclude archived `serde_cbor`. `ciborium` requires strict CDE wrapper on decode. |
| C19a | Non-Rust deterministic CBOR / JCS libraries (Python, Go, TS/WASM) and EVM adapter integration | UNVERIFIED | none | n/a | Must be verified before M3 cross-language vectors. |
| C20 | Repo wire-format baseline (`spec/wire-format.md:11`, `spec/protocol.md:63-69`, `spec/identifiers-and-policy.md:3,13`, `spec/versioning-and-compatibility.md:41`, `docs/adr/0007-native-ratings-only.md:1-10`) | VERIFIED (repo) | spec/wire-format.md:11 ; spec/protocol.md:63-69 ; spec/identifiers-and-policy.md:3,13 ; spec/versioning-and-compatibility.md:41 | 2026-12-17 | Note `ADR-0007` is native ratings only; wire-format ADR needs an unused ADR number. |
| C21 | RFC 8439 (Informational, June 2018) specifies `AEAD_CHACHA20_POLY1305` (256-bit key, 96-bit nonce, 128-bit tag, ARX constant-time design; nonce reuse leaks plaintext XOR and Poly1305 key; no tag truncation) | VERIFIED | https://www.hjp.at/(en)/doc/rfc/rfc8439.html | 2026-12-17 | Used in DR-0007. |
| C21a | `draft-irtf-cfrg-xchacha-03` defines `AEAD_XChaCha20_Poly1305` (192-bit nonce via HChaCha20); Dead/Expired IRTF draft with no formal IETF standing | VERIFIED | https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/03/ | 2026-12-17 | Widely deployed (e.g., libsodium, RustCrypto) despite expired draft status. |
| C22 | NIST SP 800-38D (Final, Nov 2007; under revision in SP 800-38D Rev. 1) specifies GCM/GMAC block cipher modes | VERIFIED | https://csrc.nist.gov/pubs/sp/800/38/d/final ; https://csrc.nist.gov/news/2024/nist-to-revise-sp-80038d-gcm-and-gmac-modes | 2026-12-17 | Used in DR-0007. |
| C23 | Noise Protocol Framework Rev 34 (`official/unstable`, 2018-07-11): `XX`/`IK` patterns, 65535-byte max message, 64-bit counter nonce, `Rekey()`, handshake hash `h`, weak vs strong FS | VERIFIED | https://noiseprotocol.org/noise.html | 2026-12-17 | Used in DR-0007. |
| C24 | Signal Double Ratchet Rev 4 (2025-11-04): KDF chain FS + DH ratchet PCS, bounded `MKSKIPPED`, §8.1 storage deletion caveat, §8.11 harvest-now-decrypt-later note | VERIFIED | https://signal.org/docs/specifications/doubleratchet/ | 2026-12-17 | Used in DR-0007. |
| C25 | RFC 9420 (Proposed Standard, July 2023) specifies Messaging Layer Security (MLS) protocol for group key agreement | VERIFIED | https://www.rfc-editor.org/info/rfc9420/ | 2026-12-17 | Scope/status verified; internal TreeKEM mechanics not fetched in full. |
| C26 | RustCrypto / dalek crates: `chacha20poly1305` 0.11.0 (`Apache-2.0 OR MIT`, NCC Group audit), `aes-gcm` 0.11.1 (`Apache-2.0 OR MIT`, NCC Group audit), `x25519-dalek` 3.0.0 (`BSD-3-Clause`, 2026-07-06, legacy repo archived), `hkdf` 0.13.0 (`Apache-2.0 OR MIT`), `sha2` 0.11.3 (`Apache-2.0 OR MIT`), `zeroize` 1.9.2 (`Apache-2.0 OR MIT`, explicit register/stack/microarch caveats), `subtle` 2.6.1 (`BSD-3-Clause`, release-mode constant-time caveat) | VERIFIED | https://docs.rs/chacha20poly1305 ; https://docs.rs/aes-gcm ; https://docs.rs/crate/x25519-dalek/latest ; https://docs.rs/hkdf/ ; https://docs.rs/sha2 ; https://docs.rs/zeroize/latest/zeroize/ ; https://docs.rs/subtle | 2026-12-17 | NCC Group audit predates 0.11.x releases; diff/re-audit required under DR-0005. |
| C27 | RFC 4086 (BCP 106, June 2005) randomness requirements for security; warns pseudo-random processes yield pseudo-security for keys/OTP | VERIFIED | https://www.rfc-editor.org/info/rfc4086/ | 2026-12-17 | Used in DR-0008. |
| C28 | RFC 2104 (Informational, Feb 1997) defines HMAC keyed-hashing for message authentication | VERIFIED | https://www.rfc-editor.org/info/rfc2104/ | 2026-12-17 | Used in DR-0008 for OTP integrity boundary. |
| C29 | VeraCrypt Hidden Volume & Security Requirements: multi-snapshot sector diff leakage, OS temp/swap/log/activation leaks, journaling FS, explicit warning against SSD/flash wear-leveling | VERIFIED | https://veracrypt.io/en/Hidden%20Volume.html ; https://veracrypt.io/en/Security%20Requirements%20for%20Hidden%20Volumes.html | 2026-12-17 | Used in DR-0008. |
| C30 | Wei et al. (USENIX FAST '11) empirical finding that HDD individual-file sanitization fails on SSDs and built-in firmware commands are sometimes misimplemented | VERIFIED | https://www.usenix.org/events/fast11/tech/techAbstracts.html | 2026-12-17 | Used in DR-0008. |
| C31 | NIST SP 800-88 Rev. 2 (Sept 2025) flash/SSD media sanitization guidelines | SNIPPET | https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-88r2.pdf | not fetched | PDF not fetched in full. |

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
| K7 | "Maintenance status NOT established" for halo2/dalek/arkworks | halo2 page: no release shown, no activity date shown. dalek: last crate release 2024-06-04. arkworks: 0.6.0 on 2026-04-26 | Maintenance is partially established for dalek and arkworks only; halo2 maintenance remains unestablished. Maintenance is still not measured (no commit history checked). |
| K8 | "Rust threshold Paillier ... Rust impl maturity NOT researched" | Only one Paillier crate checked (kzen-paillier): not threshold, last update 2022-12-26 | No mature threshold-Paillier Rust crate identified. M2 must budget build or fork, or pick another primitive. |
| K9 | "Halo2 license: UNVERIFIED" | VERIFIED Apache-2.0 or MIT (repo page) | Upgraded. |
| K10 | BBS revision conflict (search rev 14 vs fetch rev 16) | Fetch rev 16, updated 2026-12-15 | Resolved; fetch wins. |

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

UNVERIFIED for every candidate (C14). Owner must not treat any number here as real. Experiments are proposed in each DR section 8.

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
- DR-0006.md: canonical wire encoding and domain separation (maps gate D4, `spec/wire-format.md`, `docs/adr/0001-language-neutral-protocol.md:12`)
- DR-0007.md: secure communications — AEAD, optional forward secrecy, and expiring messaging (maps CR-COM-001; isolated experimental pending audit)
- DR-0008.md: experimental profiles isolation boundary — One-Time Pad (OTP) and deniable storage (maps CR-COM-001; DISABLED / RESEARCH-ONLY / UNQUALIFIED)

All are PROPOSED. Owner acceptance is required. None selects a suite.

## 6. Cross-cutting statements

- No candidate solves aggregate completeness alone. Completeness is D1, a separate obligation.
- Commitment-only profiles must not be labelled homomorphic (spec/protocol.md:84).
- Do not weaken integrity to gain privacy. Privacy changes must keep the D1 and soundness obligations.
- License gates are explicit: tfhe-rs commercial use requires a Zama patent license (C2a). This is a gate, not a footnote.
- Gate mismatch: ADR-0005 (unlinkability and nullifier privacy) overlaps D2 (identity unlinkability) and D5 (presentation unlinkability). Owner must assign it.
- ADR numbering note: `docs/adr/0007-native-ratings-only.md` is already assigned to native-only ratings; wire-format acceptance (DR-0006 / Gate D4) requires assigning an unused ADR number.
- Compartment separation: CR-COM-001 messaging and local retention expiry (DR-0007) MUST remain strictly isolated from reputation credentials, snapshots, and evidence.
- Experimental isolation: OTP and deniable storage (DR-0008) remain DISABLED / RESEARCH-ONLY / UNQUALIFIED pending formal threat modeling, hardware/OS qualification, and external audit.
- Nothing here claims anonymity, security, or production readiness.
