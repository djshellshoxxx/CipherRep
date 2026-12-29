# Owner decision brief: batchable v0 items & M1 prototype measurements

Part of the [Circuit Drift Labs](https://djshellshoxxx.github.io/circuitdriftlabs/) CipherRep portfolio ([All public projects](https://djshellshoxxx.github.io/circuitdriftlabs/#projects)).

> **Status:** Informative decision brief (non-normative). **Zero owner gates are decided, closed, or weakened by this document.** All decision gates (`D1`–`D5`), license status (`UNLICENSED`, `publish = false`), `ADR-0010`, `B15`, and all `OD-*` entries in [`docs/owner-decisions.md`](../owner-decisions.md) remain **OPEN** until the repository owner records explicit decisions.

## 1. Purpose

This brief groups the 11 lowest-friction open items from the [Owner decision register](../owner-decisions.md) for fast batch review, paired with live empirical measurements from the three isolated `experimental-unqualified` M1 prototypes (`experimental/cipherrep-dcbor`, `experimental/cipherrep-translog`, and `experimental/cipherrep-attest`) that feed open gates `D1`–`D5`.

Nothing here edits normative specification text or selects a production cryptographic suite or wire format.

## 2. Lowest-friction `OD-*` items for batch owner review

Grouped into three low-risk approval waves so the owner can approve a wave with one decision or override individual items:

### Wave A — Editorial, convention & status-label hygiene (zero runtime impact)

| ID | Question | Current state | Proposed option | Unblocked artifacts |
|---|---|---|---|---|
| **OD-F14** | Replace `SHALL` with `MUST` in [ADR-0009](../adr/0009-relationship-diversity-weighting.md)? | Single `SHALL` in ADR-0009; repo uses `MUST` everywhere else. | **(a)** Replace `SHALL` with `MUST` (style-only). | Style consistency only. |
| **OD-C3** | Binding status of [`spec/protocol.md`](../../spec/protocol.md) while `D1`–`D5` remain open? | Header says non-normative; body uses `MUST`/`MUST NOT` as binding. | **(a)** Keep non-normative draft status and frame keywords as proposed requirements until promotion gates in [`docs/spec-readiness.md`](../spec-readiness.md) pass. | Prevents accidental normative overclaim in traceability and conformance docs. |
| **OD-F11** | Authorization cardinality: one per event or one per rating direction? | `spec/terminology.md:6` says one per event; `spec/native-issuance-policy.md` and `ADR-0008` require one per direction for bidirectional ratings. | **(a)** One authorization per rating direction (matches `ADR-0008` and `experimental/cipherrep-attest` bidirectional `AtoB`/`BtoA` tests). | Unblocks `spec/terminology.md` reconciliation and duplicate-authorization scoping. |
| **OD-F12** | May `included` contributions transition to `superseded` or `revoked`? | `spec/protocol-state-machines.md` draws these edges; `spec/lifecycle-contracts.md` omits them. | **(a)** Add both edges explicitly to `spec/lifecycle-contracts.md` (matches current provisional `state-machines.v0.json` and `cipherrep-lifecycle`). | Aligns `lifecycle-contracts.md` with diagrams, registry, and P05 fixtures. |

### Wave B — Core v0 specification authority & noncryptographic bounds

| ID | Question | Current state | Proposed option | Unblocked artifacts |
|---|---|---|---|---|
| **OD-C1** | Which file is the canonical logical field registry? | `spec/protocol.md` §5 and `spec/message-contracts.md` list divergent fields. | **(a)** Designate `spec/message-contracts.md` canonical and align `spec/protocol.md` §5 to reference it. | Unblocks typed record schemas under `spec/schemas/records/` once `D4` settles wire types. |
| **OD-C2** | Is `spec/verifier-outcomes.md` the sole status & reason-code authority? | `spec/error-codes.md` already defers to `spec/verifier-outcomes.md` for statuses, but a complete reason-to-status table (including `TRUST_DATA_UNAVAILABLE`, `INCOMPLETE_SNAPSHOT`, `AGGREGATE_MISMATCH`) is still missing. | **(a)** Make `spec/verifier-outcomes.md` sole authority and add the complete reason-to-status table. | Unblocks `OD-S1` pipeline end-state reason codes and closes provisional mapping gaps in `outcomes.v0.json`. |
| **OD-M5** | Reject or accept `minimum_count (M) = 0` at policy load? | `spec/protocol.md` states no lower bound; `spec/reputation-arithmetic-v0.md` and all 3 evaluators require `M >= 1` (`INVALID_ENCODING` for `M = 0`). | **(a)** Reject `M = 0` at policy load and document the rule in `spec/protocol.md`. | Removes contradiction between `protocol.md` and `reputation-arithmetic-v0.md` / SDK `load_policy`. |

### Wave C — SDK v0.2 / 1.0 contract & C ABI consistency

| ID | Question | Current state | Proposed option | Unblocked artifacts |
|---|---|---|---|---|
| **OD-S2** | Forbid `U+0000` in protocol identifiers (`policy_id`, `domain_id`, `audience_id`, `suite_id`)? | C ABI, Python, and Go reject `U+0000`; Rust facade and WASM currently accept it in raw structs (C ABI rejects at `cr_policy_load` per AUD-006). | **(a)** Forbid `U+0000` uniformly across all targets now; refine full charset under `D4`. | Enables uniform cross-SDK identifier parity vectors without breaking C string conventions. |
| **OD-S3** | Adopt the C ABI versioning rule in [`sdk/c/cipherrep.h`](../../sdk/c/cipherrep.h)? | Breaking changes bump ABI version; additive functions/structs preserve it and existing structs never grow. | **(a)** Adopt the rule as written. | Unblocks C ABI stability expectations before any future packaged release. |
| **OD-S4** | Align `sdk/contracts/contract.v0.json` result shapes with all 5 implemented bindings (`evaluate_policy`, `negotiate_version`, `conformance_run`) and passing R0 `VALID` vs `CONTINUE`? | All 5 bindings agree on implemented shapes; `evaluate_policy` emits `VALID` with `mock: true` (`authorizes_claim: false`) and `conformance_run` emits `VALID` on passing R0 fixtures while all other gates emit `CONTINUE`. | **(a)** Adopt implemented shapes in the next contract version and confirm whether mock R0 emits `CONTINUE` or stays `VALID` with `mock: true`. | Closes the documented divergence between `contract.v0.json` and generated SDK bindings. |
| **OD-S5** | Expose static (input-free) validation error strings for `cr_init` and `cr_policy_load` over the C ABI? | Rust and WASM return descriptive static validation messages; C/Python/Go return codes/labels only. | **(a)** Add static message accessors strictly for local config calls (`cr_init`, `cr_policy_load`), never for presentation verification (respecting `D5` error-detail leakage boundary). | Gives C, Python, and Go callers actionable local config errors without leaking sensitive presentation data. |

## 3. Empirical measurements from isolated M1 prototypes (`D1`–`D5`)

All three prototypes below are **`experimental-unqualified`**, live under `experimental/`, carry `UNLICENSED` / `publish = false`, and have **zero imports or dependencies from root crates, SDKs, or apps**.

### 3.1 Gate `D4` — Deterministic CBOR canonical wire encoding (`experimental/cipherrep-dcbor`, [DR-0006](../research/crypto/DR-0006.md) §8)

Measured locally (`rustc 1.100.1`, Python 3.12, Node 22, Go, `ciborium 0.2.2`) against [`experimental/cipherrep-dcbor/PROFILE.md`](../../experimental/cipherrep-dcbor/PROFILE.md):

- **4-language shared vector parity (Rust, Python, Node.js, Go):** **669 / 669** shared vectors across 7 files (`negative-dr0006`: 108, `rfc8949-appendix-a`: 81, `rfc8949-appendix-f1`: 94, `rfc8949-section-4.2`: 22, `synthetic-boundaries`: 120, `synthetic-records`: 208, `synthetic-small-limits`: 36) — **0 divergences, 0 crashes**.
- **Cross-language differential fuzzing (`seed=1`):** **20,000** generated cases (**155,569** requests per implementation across all 4 languages) — **0 divergences, 0 crashes**.
- **Synthetic logical record wire sizes (canonical dCBOR):**

| Logical record (`spec/message-contracts.md`) | Min size | Max size |
|---|---:|---:|
| `Authorization` | 299 B | 366 B |
| `EncryptedContribution` | 259 B | 335 B |
| `AggregateSnapshot` | 295 B | 394 B |
| `ReputationPresentation` | 325 B | 398 B |
| `RatingCredential` | 219 B | 287 B |
| `PresentationRequest` | 169 B | 219 B |
| `VerificationResult` | 136 B | 182 B |

- **`ciborium 0.2.2` oracle comparison (`114,177` decode inputs: `7,869` accepted, `106,308` rejected):**
  - `strict` CDE wrapper: **0 disagreements** (`failure_count: 0`).
  - `raw` unwrapped `ciborium`: over-accepted **37,941** malformed/non-canonical inputs (`TRAILING_BYTES`: 30,971; `TAG_FORBIDDEN`: 2,462; `SIMPLE_FORBIDDEN`: 1,437; `FLOAT_FORBIDDEN`: 1,069; `INPUT_TOO_LONG`: 934; `NON_SHORTEST`: 532; `STRING_TOO_LONG`: 323; `INDEFINITE_LENGTH`: 92; `KEY_TYPE_FORBIDDEN`: 79; `CONTAINER_TOO_LONG`: 18; `UNSORTED_KEYS`: 14; `DEPTH_EXCEEDED`: 5; `DUPLICATE_KEY`: 5).
  - `reencode` (`decode` + whole-input + byte-exact re-encode): **still over-accepted 3,559 inputs**, including `DUPLICATE_KEY` (4, e.g., `a201020103`), `UNSORTED_KEYS` (9), `TAG_FORBIDDEN` (1,629), `FLOAT_FORBIDDEN` (1,049), `INPUT_TOO_LONG` (559), `STRING_TOO_LONG` (230), `KEY_TYPE_FORBIDDEN` (61), `CONTAINER_TOO_LONG` (13), and `DEPTH_EXCEEDED` (5).
- **Decision takeaway for `D4`:** Deterministic CBOR (RFC 8949 §4.2.1) achieves 0-divergence parity across 4 languages with compact ~136–398 B records, **provided** the spec mandates a strict CDE-checking decoder (neither raw `ciborium` nor decode-plus-reencode prevents duplicate/unsorted map keys). Open caveats remain in [`experimental/cipherrep-dcbor/SECURITY_STATUS.md`](../../experimental/cipherrep-dcbor/SECURITY_STATUS.md).

### 3.2 Gate `D1` — Append-only Merkle transparency log (`experimental/cipherrep-translog`, [DR-0002](../research/crypto/DR-0002.md) §8)

Measured locally via `cargo run --release --bin bench_translog` in the sibling `experimental/cipherrep-translog` prototype (domain-separated RFC 6962 binary Merkle tree with SHA-256 + Ed25519 Signed Tree Heads):

| Tree size `M` | Inclusion proof size / verify | Consistency proof (`M/3 -> M`) size / verify | Full-snapshot verify | Negative-rating omission test |
|---:|---:|---:|---:|---|
| 16 | 144 B / 47.0 us | 176 B / 94.4 us | 53.5 us | Rejected (PASS) |
| 128 | 240 B / 47.2 us | 240 B / 94.2 us | 107.2 us | Rejected (PASS) |
| 1,024 | 336 B / 48.2 us | 368 B / 96.8 us | 585.3 us | Rejected (PASS) |
| 4,096 | 400 B / 47.3 us | 432 B / 96.7 us | 2,312.9 us | Rejected (PASS) |

- **Attack & robustness verification:** Exhaustive consistency proof verification across all tree-size pairs `1..=33`, second-preimage leaf/interior domain-separation tests (`0x00`/`0x01`), selective negative-rating omission rejection across every `M = 1..=100`, split-view equivocation & rollback detection, and 2,000-iteration deterministic fuzzing all passed (7/7 tests).
- **Decision takeaway for `D1`:** An append-only Merkle log makes selective omission of negative ratings cryptographically detectable with O(log M) proofs (~400 B, ~47–97 us at `M = 4,096`), **subject to `D2`/`D5` trust choices**: split-view equivocation requires witness/gossip co-signing or an external checkpoint, and public leaf logs leak count/timing metadata unless blinded or partitioned under `D5`.

### 3.3 Gates `D2` / `D3` / `D5` — Signed attestations, key rotation & bitstring revocation (`experimental/cipherrep-attest`, [DR-0001](../research/crypto/DR-0001.md) & [DR-0003](../research/crypto/DR-0003.md) §8)

Measured locally via `cargo run --release --bin bench_attest` in the sibling `experimental/cipherrep-attest` prototype (Ed25519 baseline + HKDF-SHA-256 scoped pseudonyms + `draft-ietf-oauth-status-list`-style compact bitstrings):

- **Artifact wire sizes & verification latency (release build):**
  - `SignedAuthorization`: **347 B**
  - `RatingAttestation`: **297 B**
  - `ContextBoundPresentation`: **258 B**
  - Full 4x Ed25519 strict verification (authorization + rating + presentation + status-list signature & lookup): **218.5 us/op**
- **Compact offline bitstring status list (`1-bit` revoked vs `2-bit` revoked/suspended):**

| Status-list capacity | 1-bit signed list size | 2-bit signed list size | Lookup latency |
|---:|---:|---:|---:|
| 1,024 entries | 259 B | 387 B | 1.2 ns |
| 16,384 entries | 2,179 B | 4,227 B | 1.2 ns |
| 65,536 entries | 8,323 B | 16,515 B | 1.2 ns |
| 262,144 entries | 32,899 B | 65,667 B | 1.3 ns |

- **Compiler-backed constant-time & zeroization audit (`rustc 1.100.1`, x86_64 `--release`):**
  - Emitted `.s` assembly: **0 `div`/`idiv` instructions** across `cipherrep_attest` (bitstring indexing uses bit-shift/mask only).
  - Emitted `.ll` LLVM IR: **64 preserved `store volatile` instructions** (16 `zeroize` references) on key/seed drop.
  - **Upstream caveat:** `hkdf 0.12.4`, `hmac 0.12.1`, and `sha2 0.10.9` do not zeroize internal hash state on drop; any production v1 suite under `D3` must evaluate this upstream hygiene boundary.
- **Attack & unlinkability verification (`DR-0003` §8):**
  - Transactional replay, holder/rater substitution, bidirectional `AtoB`/`BtoA` separation, issuer key rotation (`Active` -> `GraceVerifyOnly` -> `Revoked`), 1-bit/2-bit revocation/suspension/staleness/tamper rejection, and 2,000-iteration fuzzing all passed (8/8 tests).
  - **Unlinkability finding (`D3` / `D5`):** HKDF-derived scoped pseudonyms differ across distinct verifiers `V1` and `V2`, **but raw Ed25519 holder public keys and issuer signatures remain linkable across colluding verifiers**. This empirically confirms that Ed25519 alone is an explicit-linkability baseline only; unlinkable multi-verifier presentations under `D3`/`D5` require anonymous credentials (e.g., BBS+ selective disclosure or ZK proofs per [DR-0001](../research/crypto/DR-0001.md) / [DR-0003](../research/crypto/DR-0003.md)).

## 4. Items intentionally kept out of quick batching

The following high-impact decisions remain open for dedicated ADRs and are **not** bundled into Waves A–C:

- **Core decision gates:** `D1` (completeness mechanism), `D2` (custodian/issuer trust model), `D3` (cryptographic suite selection), `D4` (canonical wire encoding ADR), `D5` (privacy/leakage/freshness/revocation policy).
- **Governance & structural gates:** License choice (`UNLICENSED`), `ADR-0010` general crate/layer approval (only `ADR-0011` thin Rust/WASM binding is accepted), `B15` (`snapshot`/`presentation` lifecycle machines), and high-coupling `OD-*` items (`OD-C4`, `OD-C5`, `OD-C9`, `OD-C10`, `OD-M1`, `OD-M2`/`D6`, `OD-M3`, `OD-M4`, `OD-M6`, `OD-T1`, `OD-S1`).

## 5. Related documents

- [Owner decision register](../owner-decisions.md)
- [Decision register (D1–D5)](../decision-register.md)
- [Specification status matrix](../spec-status-matrix.md)
- [Specification readiness gates](../spec-readiness.md)
- [Repository map](../REPO_MAP.md)
