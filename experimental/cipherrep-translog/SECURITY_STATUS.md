# Security Status — `cipherrep-translog` (`DR-0002` Experiment)

> **Qualification Status:** `experimental-unqualified`
> **Production Readiness:** **NOT READY FOR PRODUCTION.** Owner gates `D1` (completeness), `D3`
> (cryptographic suite), `D4` (canonical wire format), and `D5` (privacy/leakage policy) remain **OPEN**.

## 1. Scope & Non-Claims

- **Independent external audit:** NONE.
- **Formal verification:** NONE.
- **Production suite selection:** NONE. Using `sha2` and `ed25519-dalek` in this isolated experiment does
  **not** select SHA-256 or Ed25519 for CipherRep v1 (gate `D3`).
- **Wire format selection:** NONE. Length-prefixed byte transcripts in `src/log.rs` are local to this
  experiment and do not decide `D4`.

## 2. What This Prototype Demonstrates vs. What Remains Unsolved (`D1` Boundary)

| Property | Demonstrated in `cipherrep-translog` | Explicit residual limit (`DR-0002` §5) |
|---|---|---|
| Post-commitment selective omission | Any omitted or substituted leaf relative to a signed tree head (`sth`) fails `verify_complete_snapshot` with `IncompleteSetCount` or `SnapshotRootMismatch`. | Does **not** prevent a colluding log operator from omitting an eligible event *before* appending and signing `sth`. |
| Append-only history / rollback | `verify_append_only_transition` rejects truncation (`RollbackDetected`) and modified prefixes via RFC 6962 consistency proofs. | Requires verifiers or witnesses to compare STHs across time. |
| Split-view equivocation | `audit_two_views` detects two validly signed STHs with conflicting roots or missing consistency proofs (`SplitViewDetected`). | Detecting split views in deployment requires independent witnesses or gossip protocols (not modeled here). |
| Set-size / count privacy | None — `sth.tree_size` exposes exact committed leaf count (`DR-0002` R-3, `ADR-0008` #5). | Hiding exact rating count while proving completeness requires separate ZK / privacy design under `D1`/`D5`. |

## 3. Cryptographic & Implementation Hygiene

- `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, `unwrap_used = "deny"`, `expect_used = "deny"`,
  `panic = "deny"`, `indexing_slicing = "deny"`, and `[profile.release] overflow-checks = true`.
- Strict Ed25519 verification (`VerifyingKey::verify_strict`) rejects malleable and small-order signatures.
- Constant-time 32-byte digest comparison (`subtle::ConstantTimeEq`) in Merkle verification (`hash_eq`).
- `LogSigner` derives `ZeroizeOnDrop` (delegating to `ed25519_dalek::SigningKey`'s `ZeroizeOnDrop` impl),
  wipes temporary 32-byte seeds immediately after construction, and redacts secret state in `Debug`.
- **Upstream caveat:** `sha2 0.10.9` internal compression buffers do not implement `Zeroize` on drop;
  tree leaves and roots in this transparency log prototype are public commitment digests rather than
  secret plaintexts, while signing keys are zeroized on drop via `ed25519-dalek`.

## 4. Promotion Gates

No component of `experimental/cipherrep-translog` may leave `experimental/` without:

1. Formal owner resolution of gates `D1`, `D3`, `D4`, and `D5` via accepted ADRs.
2. Independent cryptographic design review of witness/gossip and count-privacy tradeoffs.
3. Normative wire encoding, cross-language vectors, and external implementation audit.
