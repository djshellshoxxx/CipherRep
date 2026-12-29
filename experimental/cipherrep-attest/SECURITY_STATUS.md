# Security Status — `cipherrep-attest` (`DR-0001` / `DR-0003` Experiment)

> **Qualification Status:** `experimental-unqualified`
> **Production Readiness:** **NOT READY FOR PRODUCTION.** Owner gates `D2` (trust/deployment), `D3`
> (cryptographic suite), `D4` (canonical wire format), and `D5` (privacy/revocation policy) remain **OPEN**.

## 1. Independent Audit & Selection Status

- **External audit:** NONE.
- **Formal verification:** NONE.
- **Suite selection:** NONE. Using `ed25519-dalek` and `hkdf`/`sha2` in this isolated experiment does
  **not** select Ed25519 or HKDF-SHA256 for CipherRep v1 (gate `D3`).
- **Linkability warning (`DR-0003` §8):** Although `derive_scoped_pseudonym` derives distinct HKDF-SHA256
  pseudonyms per `(domain_id, verifier_audience)`, presenting raw Ed25519 `holder_key` values and
  issuer signatures across two verifiers `V1` and `V2` is **directly linkable**. Achieving unlinkable
  presentations under `ADR-0008` #7 requires anonymous credentials (e.g., BBS+ or ZK proofs) selected
  under `D3`/`D5`.

## 2. Constant-Time & Zeroization Hygiene

- `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, `unwrap_used = "deny"`, `expect_used = "deny"`,
  `panic = "deny"`, `indexing_slicing = "deny"`, and `[profile.release] overflow-checks = true`.
- Strict Ed25519 verification (`VerifyingKey::verify_strict`) rejects malleable and small-order signatures.
- Constant-time key and digest comparisons (`subtle::ConstantTimeEq`) in authorization/attestation/holder
  binding checks.
- Compact status-list indexing (`src/status_list.rs`) uses shift/mask arithmetic only (zero integer
  division or modulo instructions).
- `IssuerSigner` and `HolderKeyPair` derive `ZeroizeOnDrop`, wipe temporary 32-byte seeds immediately
  after construction, and redact secret fields (`[REDACTED]`) in `Debug`.
- **Compiler-backed static inspection (`rustc 1.100.1`, x86_64 `--release`):**
  - Emitted release assembly (`--emit=asm`): **0 `div`/`idiv` instructions** across `cipherrep_attest`.
  - Emitted release LLVM IR (`--emit=llvm-ir`): **64 preserved `store volatile` instructions**
    (16 `zeroize` references) confirming compiler dead-store elimination did not strip key wipes.
- **Explicit residual caveats:**
  - Static assembly/IR inspection is **not** a runtime timing, cache, power, or microarchitectural
    side-channel evaluation (`dudect` / hardware testing has not been performed).
  - Upstream RustCrypto `hkdf 0.12.4`, `hmac 0.12.1`, and `sha2 0.10.9` do **not** implement `Zeroize`
    on internal HKDF PRK / HMAC pad / SHA-256 compression buffers; full internal KDF state wiping
    awaits upstream RustCrypto `0.13+` or an alternative zeroizing KDF prior to any production use.
  - `ReplayTracker` is an in-memory experiment structure only; durable challenge-store lifetime and
    fail-closed eviction policy remain open under `OD-C4` and `D5`.

## 3. Promotion Gates

No component of `experimental/cipherrep-attest` may leave `experimental/` without:

1. Formal owner resolution of `D2`, `D3`, `D4`, `D5`, `OD-C4`, `OD-F11`, and `OD-M1`.
2. Anonymous-credential / ZK unlinkability construction and formal privacy leakage analysis (`DR-0003`).
3. Normative wire encoding, cross-language golden vectors, continuous fuzzing, and external audit.
