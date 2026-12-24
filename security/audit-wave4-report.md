# CipherRep Wave 4 Independent Security & Spec-to-Code Compliance Audit Report

**Status:** AI-assisted internal security review with automated, static, empirical, and compiler-backed checks. Not an external or independent audit.
**Audit Commit Range:** `23c8bbc..985d682` (103 files changed across Wave 4)
**Audit Target HEAD:** `985d682`
**Audit Branch:** `dev/wave4-audit`
**Date:** 2026-12-21
**Methodology:** Trail of Bits `zeroize-audit`, `constant-time-analysis`, `spec-to-code-compliance`, FFI/memory-safety review, and governance/CI security assessment.

> [!IMPORTANT]
> This report documents an internal automated, empirical, and compiler-assisted security audit of Wave 4 (`23c8bbc..985d682`) performed prior to external human cryptographic review. It is **not** an external third-party audit, does **not** certify production readiness, and does **not** override open blocking cryptographic decisions `D1`–`D5` or the experimental status of `experimental/cipherrep-comms/`.

---

## 1. Executive Summary

An independent, read-only audit of all Wave 4 deliverables (`crates/cipherrep-ffi`, `sdk/{c,python,go}`, `experimental/cipherrep-comms/src/{snapshot.rs,queue.rs,retention.rs}`, `P11-diversity-confidence` across `crates/cipherrep-{reputation,conformance,sdk}` and `tools/check_fixtures.{py,mjs}`, `crates/cipherrep-refapp`, `apps/refapp-web` `/api/fixtures` & Panel 7, `tools/{check_module_boundaries.py,check_isolated_modules.py,fuzz_differential.py}`, and `.github/workflows/rust-ci.yml`) identified **16 concrete findings**:

| Severity | Confirmed | Likely | Needs Review | Total |
| --- | ---: | ---: | ---: | ---: |
| **CRITICAL** | 0 | 0 | 0 | **0** |
| **HIGH** | 9 | 0 | 0 | **9** |
| **MEDIUM** | 5 | 0 | 0 | **5** |
| **LOW** | 2 | 0 | 0 | **2** |
| **Total** | **16** | **0** | **0** | **16** |

### Highest-Priority Findings Requiring Immediate Remediation

1. **W4-AUD-001 (HIGH — Key/Nonce Reuse Across Restarts):** `VaultCompartment::import_snapshot` resets `storage_counter = 0`, causing deterministic `(per_message_key, nonce)` reuse when restoring snapshots across restarts under the same device `storage_key`.
2. **W4-AUD-002 (HIGH — Unauthenticated Queue Timestamp):** `QueuedEnvelope.sent_at` governs `AfterSend` pre-delivery expiry in `OfflineQueue` but is absent from `RatchetHeader`, `StaticPskMessage`, and `AadContext`, enabling silent expiry bypass or premature message drop without breaking AEAD authentication.
3. **W4-AUD-003 (HIGH — Unwiped Stack Key Copies & HKDF State, IR/ASM Proven):** `--release` LLVM IR and x86_64 assembly confirm unwiped stack copies of derived backup keys, per-message vault keys, `VaultCompartment` `storage_key`, and `Hkdf<Sha256>` PRK state (`%_64` [112 B], `%hk` [80 B], `sret` `[33 x i8]` / `[57 x i8]`, `%_26.sroa.9`, `%_55` [152 B]) in `snapshot.rs` and `retention.rs`.
4. **W4-AUD-004 (HIGH — Rust FFI Undefined Behavior):** `checked_struct_mut` and `checked_out_ptr` construct `&mut T` directly over uninitialized C out-parameters containing `bool` fields (`mock`, `idempotent_replay`), and `checked_struct_ref` constructs `&CrRetentionInput` over foreign caller-supplied `has_read_at: bool`.
5. **W4-AUD-005 (HIGH — Quadratic Heap Allocation DoS in FFI):** `cr_evaluate_pipeline` allows `max_list` traces × `max_list` empty `CrStr` events while deducting `0` bytes from `max_input_bytes`, forcing ~2.4 GiB of `String` header allocations under default limits, compounded by pre-budget `Vec::with_capacity` calls.
6. **W4-AUD-006 (HIGH — `cipherrep-refapp` Bundle Verification Anti-Overclaim Bypasses):** `verify_mock_bundle_json` enforces no key allowlist or nested scan, accepting forged `"status": "VALID"` / `"mode": "REAL"` inside `summary`, `"diversity_gate": "VALID"`, omitted `operation`/`status`, empty `scenarios: []`, and recursively nested batches.
7. **W4-AUD-007 (HIGH — Web Studio Panel 7 `validateMockBundle` Bypasses, Empirically Proved):** `validateMockBundle` uses raw `JSON.parse` (accepting duplicate-key smuggling) and fails to inspect nested `scenarios`, dual `schema`+`envelope` items, non-array `results`, `results[].mode: "REAL"`, and forged `summary`/`*_gate` claims (6/6 bypasses verified in Node.js).
8. **W4-AUD-008 (HIGH — Web Studio Emits `status: "VALID"` / `"CONTINUE"` in `refapp-mock-v0`):** `sdk-bridge.mjs` spreads raw `sdk.conformanceRun`, `evaluatePipeline`, and `evaluateRetention` results directly into `buildMockEnvelope`, causing Panel 7 to render `"schema": "refapp-mock-v0", "status": "VALID"` (violating `architecture.md` §5.1 Rules 6–7 and failing Panel 7's own `validateMockBundle`).
9. **W4-AUD-009 (HIGH — Governance R7/R12 Boundary Scanner Bypasses, Empirically Proved):** `tools/check_module_boundaries.py` is bypassed by production-active `#[cfg(any(test, all()))]` / `#[cfg(any(test, unix))]`, raw identifiers (`std::r#fs`, `r#println!`, `#[r#path = ...]`, `r#include_str!`), hex/Unicode escapes (`\x2e\x2e`, `\u{2e}\u{2e}`), `use std as s;`, and unmonitored ambient `std` modules (`std::io::stdout`, `Path::exists`, `std::thread`).

### Verified Clean Areas (Summary)

- **Constant-Time Arithmetic & Comparisons (`experimental/cipherrep-comms`):** Zero `div`/`idiv`/floating-point division instructions in any `cipherrep_comms::*` function across `-C opt-level=0`, `-C opt-level=s`, and `--release`; all `bcmp`/`memcmp` calls operate exclusively on public domain labels, B-tree keys (`MessageId`, DH public keys), sender IDs, or non-secret evidence metadata.
- **No Optimized-Away Zeroization (`experimental/cipherrep-comms`):** All explicit zeroize routines (`SecretKey`, `PlaintextBuf`, `StoredMessage`, `DecryptedVaultRecord`, `VaultCompartment`, `OfflineQueue`, `XChaCha20Poly1305`, `Aes256Gcm`, `Poly1305`, `GHash`, `Polyval`) retain volatile stores and/or `asm sideeffect` compiler barriers at `--release`.
- **Snapshot Pre-Tag Wire Parsing (`experimental/cipherrep-comms/src/snapshot.rs`):** `parse_snapshot_wire` bounds-checks every length against the input slice before allocating; `decode_vault_records` and evidence record decoding execute strictly after AEAD authentication succeeds.
- **`P11-diversity-confidence` Cross-Evaluator Parity & Non-Overclaim:** All four evaluators (Python `tools/check_fixtures.py`, Node `tools/check_fixtures.mjs`, Rust `cipherrep-conformance`, and Rust `cipherrep-sdk`) agree across all 166 fixtures (including all 22 diversity fixtures), use safe map types immune to `__proto__` pollution, enforce strict `encoding > eligibility > policy_mismatch` precedence, use overflow-safe integer arithmetic, and never emit `VALID`.
- **Go/Python FFI Cleanup & Memory Lifecycle:** Go `allocCrStr`, `allocCrStrArray`, and `allocLifecycleTraces` properly roll back all partial allocations on error without leaking C heap memory; Python `free_buffer`/`consume_utf8_buffer` clear `CrBuffer.data` in place (Wave 2 `AUD-001` remains fixed) and `evaluate_pipeline` retains all `ctypes` backing arrays in `keepalive` past the FFI call.
- **Web Studio XSS Hygiene, Path Traversal, & CSP (`apps/refapp-web`):** Zero `innerHTML`/`outerHTML`/`insertAdjacentHTML`/`document.write`/`eval` sinks across `apps/refapp-web/`; `STRICT_CSP` and `META_CSP` remain intact; encoded path traversal (`..`, `%2e%2e`, `%2f`, `%5c`, double-encoding, NUL bytes) is rejected on `/api/fixture/*`.

---

## 2. Scope, Target Commits & Methodology

### 2.1 In-Scope Wave 4 Artifacts (`23c8bbc..985d682`)

| Track | Repository Paths | Authoritative Specs / Contracts |
| --- | --- | --- |
| 1. FFI, C ABI, Python & Go SDKs | `crates/cipherrep-ffi/src/lib.rs`, `sdk/c/cipherrep.h`, `sdk/python/cipherrep/{__init__.py,_ffi.py}`, `sdk/go/cipherrep/cipherrep.go`, `crates/cipherrep-sdk/src/{lib.rs,types.rs}` | `sdk/contracts/contract.v0.json`, `spec/verifier-outcomes.md` |
| 2. Experimental Comms Snapshots & Queues | `experimental/cipherrep-comms/src/{snapshot.rs,queue.rs,retention.rs,aead.rs,ratchet.rs,suite.rs,error.rs}` | `experimental/cipherrep-comms/SECURITY_STATUS.md`, `spec/lifecycle-contracts.md` |
| 3. `P11-diversity-confidence` Parity | `crates/cipherrep-reputation/src/diversity.rs`, `crates/cipherrep-conformance/src/{profiles.rs,json.rs}`, `crates/cipherrep-sdk/src/{lib.rs,conformance.rs,json.rs}`, `tools/check_fixtures.{py,mjs}`, `spec/schemas/profiles/P11-diversity-confidence.input.schema.json` | `spec/relationship-diversity-confidence.md`, `spec/native-issuance-policy.md`, `spec/schemas/registry/outcomes.v0.json` |
| 4. MOD-13 Atomic Writes & Bundle Verification | `crates/cipherrep-refapp/src/{storage.rs,envelope.rs,cli.rs,runner.rs,format.rs,json.rs}` | `docs/reference-app/architecture.md` §5.1, `docs/reference-app/privacy-and-data-handling.md` |
| 5. Web Studio `/api/fixtures` & Panel 7 | `apps/refapp-web/{server.mjs,index.html}`, `apps/refapp-web/src/{app.mjs,sdk-bridge.mjs,ui-components.mjs,panels/conformance.mjs}` | `docs/reference-app/architecture.md` §5.1, `CDL-BRANDING.md` |
| 6. Governance Tools & CI | `tools/{check_module_boundaries.py,check_isolated_modules.py,fuzz_differential.py}`, `.github/workflows/rust-ci.yml` | `docs/engineering/cr-eng-001-gate-status.md`, module boundary rules `R1`–`R13` |

### 2.2 Verification & Compiler Analysis Executed

- **Baseline validators executed (read-only):**
  - `python3 -I tools/check_fixtures.py` (`checked 166 fixture(s); 0 finding(s)`)
  - `node tools/check_fixtures.mjs` (`checked 166 fixture(s); 0 finding(s)`)
  - `python3 -I tools/selftest_evaluators.py` (`0 failure(s)`, 166 fixtures verified in both Python and Node)
  - `python3 -I tools/check_module_boundaries.py` (`PASS`)
  - `python3 -I tools/check_workflows.py` (`OK`)
  - `python3 -I tools/validate_docs.py` (`0 finding(s)`)
  - Note: `python3 -I tools/validate_schemas.py` reported `jsonschema not importable` in the audit VM environment (documented in Section 6).
- **Multi-optimization compiler analysis (`experimental/cipherrep-comms`):**
  - Compiled `experimental/cipherrep-comms` with `cargo rustc --release --all-features --locked --lib -- --emit=asm,llvm-ir -C codegen-units=1 -C overflow-checks=true` (plus `-C opt-level=0` and `-C opt-level=s` builds into an external scratch target directory so the worktree remained untouched).
  - Analyzed emitted x86_64 assembly and LLVM IR across all `cipherrep_comms::*` functions for division instructions, secret-dependent branches, non-constant-time `bcmp`/`memcmp` calls, volatile zeroization survival, `asm sideeffect` fences, stack `alloca` lifetimes, and `sret`/`memcpy` key copies.
- **Empirical read-only reproducers executed:**
  - Node.js probe invoking `validateMockBundle` in `apps/refapp-web/src/panels/conformance.mjs` confirming 6 distinct anti-overclaim bypasses.
  - Python probes invoking `tokenize_rust`, `mark_cfg_test_tokens`, `_scan_s1_file`, and `_scan_s2_file` in `tools/check_module_boundaries.py` confirming 5 distinct S1/S2 bypass classes.
  - Python probes invoking `_check_declared_dependencies` and `_build_isolated_manifest` in `tools/check_isolated_modules.py` confirming `[target.<cfg>.dependencies]` bypass and multiline `members = [...]` failure.

---

## 3. Prioritized Findings Summary

| ID | Severity | Confidence | Category | Location | Short Title |
| --- | --- | --- | --- | --- | --- |
| [W4-AUD-001](#w4-aud-001) | HIGH | confirmed | Cryptographic State / Nonce Reuse | `experimental/cipherrep-comms/src/snapshot.rs:732-760`; `retention.rs:296-322,663-742` | `VaultCompartment::import_snapshot` resets `storage_counter = 0`, reusing per-message keys and nonces |
| [W4-AUD-002](#w4-aud-002) | HIGH | confirmed | Cryptographic Protocol | `experimental/cipherrep-comms/src/queue.rs:140-161,210-295`; `ratchet.rs:122-141`; `aead.rs:233-265` | Unauthenticated `sent_at` in `OfflineQueue` enables `AfterSend` expiry bypass or premature drop |
| [W4-AUD-003](#w4-aud-003) | HIGH | confirmed | Zeroization (`SECRET_COPY`/`STACK_RETENTION`) | `experimental/cipherrep-comms/src/snapshot.rs:346-371,732-760,918-938`; `retention.rs:296-322,438-467,692-734` | Unwiped derived backup keys, per-message keys, and HKDF PRK state on stack frames (IR/ASM proven) |
| [W4-AUD-004](#w4-aud-004) | HIGH | confirmed | Memory Safety / FFI UB | `crates/cipherrep-ffi/src/lib.rs:242,369-403,579,1054,1223,1232,1323,1364,1400` | Undefined behavior forming `&mut T`/`&T` over uninitialized C out-params and foreign `bool` |
| [W4-AUD-005](#w4-aud-005) | HIGH | confirmed | Availability / FFI Memory DoS | `crates/cipherrep-ffi/src/lib.rs:428,493,500-532,596-608,1068-1145` | Quadratic heap allocation DoS in `cr_evaluate_pipeline` bypassing `max_input_bytes` via empty `CrStr` |
| [W4-AUD-006](#w4-aud-006) | HIGH | confirmed | Anti-Overclaim Bypass | `crates/cipherrep-refapp/src/envelope.rs:595-621,656-780` | `verify_mock_bundle_json` accepts nested forged `VALID`/`REAL`, forged `*_gate`, omitted fields, recursive batches |
| [W4-AUD-007](#w4-aud-007) | HIGH | confirmed | Anti-Overclaim Bypass | `apps/refapp-web/src/panels/conformance.mjs:38-176` | Panel 7 `validateMockBundle` accepts duplicate-key smuggling and 5 nested `VALID`/`REAL` bypasses |
| [W4-AUD-008](#w4-aud-008) | HIGH | confirmed | Anti-Overclaim Violation | `apps/refapp-web/src/sdk-bridge.mjs:202-211,237`; `panels/conformance.mjs:183-208,384-386` | `sdk-bridge.mjs` emits raw `status: "VALID"` / `"CONTINUE"` in `refapp-mock-v0` envelopes rendered in Panel 7 |
| [W4-AUD-009](#w4-aud-009) | HIGH | confirmed | Governance Scanner Bypass | `tools/check_module_boundaries.py:405-411,431-456,471-482,551-613,658-724` | R7 (`S1`) and R12 (`S2`) bypassed by `#[cfg(any(test, all()))]`, `r#` raw idents, `\x2e`/`\u{2e}`, `std` aliases, ambient modules |
| [W4-AUD-010](#w4-aud-010) | MEDIUM | confirmed | Availability / Zeroization | `experimental/cipherrep-comms/src/queue.rs:75-111,139-166,187-225` | Unbounded ciphertext size DoS in `OfflineQueue` and missing `Drop` wipe on rejected/popped envelopes |
| [W4-AUD-011](#w4-aud-011) | MEDIUM | confirmed | Retention Hygiene / Crypto API | `experimental/cipherrep-comms/src/snapshot.rs:612-759,865-875`; `retention.rs:601-638,667-742` | `export_snapshot` exports expired messages, `import_snapshot` re-seals expired records, and ignores caller `CommSuite` |
| [W4-AUD-012](#w4-aud-012) | MEDIUM | confirmed | Web Server Security / Availability | `apps/refapp-web/server.mjs:91-221` | Symlinked dir under `tests/fixtures/` bypasses `schema` exclusion; uncached sync I/O and single-file 500 DoS |
| [W4-AUD-013](#w4-aud-013) | MEDIUM | confirmed | Durability / Local DoS | `crates/cipherrep-refapp/src/storage.rs:54-113`; `cli.rs:298-313,355-360`; `runner.rs:147-149` | `write_atomic_file` omits parent-dir `sync_all`, uses 64-retry deterministic temp names, and CLI reads unbounded files |
| [W4-AUD-014](#w4-aud-014) | MEDIUM | confirmed | Governance Isolation Bypass | `tools/check_isolated_modules.py:121-149,202-212,258` | `check_isolated_modules.py` skips `[target.<cfg>.dependencies]`, breaks on multiline `members`, follows symlinks |
| [W4-AUD-015](#w4-aud-015) | LOW | confirmed | Cross-SDK Parity / Privacy | `sdk/go/cipherrep/cipherrep.go:678,1215-1242,1285-1308`; `crates/cipherrep-ffi/src/lib.rs:1153,1262-1274`; `crates/cipherrep-sdk/src/{lib.rs:884-919,1047-1139,types.rs:680-728}` | Retention `NO_EXPIRY` TTL divergence, `evaluate_pipeline` precedence/empty `seen`, missing non-Rust `evaluate_diversity`, unredacted `Debug` |
| [W4-AUD-016](#w4-aud-016) | LOW | confirmed | Testing Assurance / CI Hardening | `tools/fuzz_differential.py:617-635,714-717`; `.github/workflows/rust-ci.yml:140-235` | Differential fuzzer omits 4 non-`VALID` profiles & lexical JSON fuzzing; CI uses mutable tags, omits `-I`, sanitizers, `-race` |

---

## 4. Detailed Findings

### W4-AUD-001

- **Title:** `VaultCompartment::import_snapshot` Resets `storage_counter = 0`, Causing Deterministic Per-Message Key and Nonce Reuse Across Restarts
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Cryptographic State / Nonce Reuse
- **Locations:** `experimental/cipherrep-comms/src/snapshot.rs:732-760`, `experimental/cipherrep-comms/src/retention.rs:296-322`, `experimental/cipherrep-comms/src/retention.rs:438-468`, `experimental/cipherrep-comms/src/retention.rs:663-742`

**Evidence:**
`derive_storage_entry_key_and_nonce` (`experimental/cipherrep-comms/src/retention.rs:296-322`) deterministically derives both the 32-byte `per_message_key` and the 24-byte XChaCha20-Poly1305 `nonce` from `(storage_master_key, message_id, storage_counter)`.

In `VaultCompartment::import_snapshot` (`experimental/cipherrep-comms/src/snapshot.rs:732-760`):

```rust
let mut vault = Self::new(storage_key)?;
for input in &decoded {
    vault.store_restored_message(input)?;
}
```

`Self::new(storage_key)` always initializes `storage_counter = 0`, and `export_snapshot` does not serialize `storage_counter`. By contrast, `VaultCompartment::replace_messages_transactionally` (`retention.rs:663-742`) explicitly documents and preserves monotonic `storage_counter` (`let mut trial_counter = self.storage_counter; ... self.storage_counter = trial_counter;`) specifically to prevent per-message key/nonce reuse.

When a device restarts and calls `VaultCompartment::import_snapshot` using its persistent device `storage_key`:
1. Every restored message receives `storage_counter = 0, 1, 2, ...` starting from zero.
2. If a snapshot from a different generation (or modified metadata/padding, or re-inserted message with the same `MessageId` at the same counter position) is restored under the same `storage_key`, `(storage_master_key, id, counter)` collides and produces the **exact same `(per_message_key, 24-byte nonce)` pair** for XChaCha20-Poly1305 encryption of different plaintexts/AADs.

**Impact:** Key/nonce reuse in XChaCha20-Poly1305 breaks confidentiality (XOR of keystream-identical ciphertexts recovers `P1 ^ P2`) and destroys Poly1305 authenticity (allowing recovery of the one-time Poly1305 key `r` and forgery of arbitrary vault ciphertexts).

**Recommended Fix:**
1. Serialize `storage_counter: u64` inside the authenticated encrypted vault snapshot payload (and bind it to snapshot integrity) so `import_snapshot` initializes `vault.storage_counter` strictly above the exported counter, **and/or**
2. Pass `&mut impl CryptoRngCore` to `store_message`, `import_snapshot`, and `replace_messages_transactionally` to mix a fresh 24-byte random salt/nonce per stored record so per-message encryption never relies solely on an in-memory monotonic counter surviving restarts.

---

### W4-AUD-002

- **Title:** Unauthenticated `sent_at` in `OfflineQueue` Enables Silent `AfterSend` Expiry Bypass or Premature Message Drop Without Breaking AEAD
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Cryptographic Protocol
- **Locations:** `experimental/cipherrep-comms/src/queue.rs:140-161`, `experimental/cipherrep-comms/src/queue.rs:210-295`, `experimental/cipherrep-comms/src/ratchet.rs:122-141`, `experimental/cipherrep-comms/src/aead.rs:233-265`

**Evidence:**
`QueuedEnvelope` (`experimental/cipherrep-comms/src/queue.rs:140-149`) stores `pub sent_at: u64`, which directly governs whether an `AfterSend` envelope expires prior to delivery in `is_expired_while_queued` (`queue.rs:159-161`), `prune_expired` (`queue.rs:266-281`), and `pop_next_deliverable` (`queue.rs:285-295`).

However, inspecting `RatchetHeader` (`ratchet.rs:122-141`), `StaticPskMessage`, and `AadContext` (`aead.rs:233-265`) shows that `sent_at` is **neither present in the wire header nor authenticated in `AadContext::to_canonical_bytes()`**. `OfflineQueue::enqueue` (`queue.rs:210-225`) validates `envelope.retention == envelope.payload.retention()`, but has no authenticated `sent_at` inside `envelope.payload` to cross-check against `envelope.sent_at`.

**Impact:** A compromised relay, untrusted persistence layer, or MITM tampering with queued envelopes can:
1. Rewrite `QueuedEnvelope.sent_at = u64::MAX` to defeat `RetentionPolicy::AfterSend` expiry indefinitely while keeping AEAD authentication completely intact when the recipient eventually decrypts the message.
2. Rewrite `QueuedEnvelope.sent_at = 0` to cause `prune_expired` / `pop_next_deliverable` to silently discard and wipe non-expired messages before delivery.

**Recommended Fix:** Add `pub sent_at: u64` to `RatchetHeader`, `StaticPskMessage`, and `AadContext` (serializing it in `AadContext::to_canonical_bytes()` so AEAD verification fails on any timestamp tampering), and verify `envelope.sent_at == envelope.payload.sent_at()` inside `OfflineQueue::enqueue`.

---

### W4-AUD-003

- **Title:** Unwiped Derived Backup Keys, Per-Message Keys, and HKDF PRK State on Stack Frames in Snapshot and Vault Operations (`SECRET_COPY` / `STACK_RETENTION`)
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Zeroization (`SECRET_COPY` / `STACK_RETENTION`)
- **Locations:** `experimental/cipherrep-comms/src/snapshot.rs:346-371`, `experimental/cipherrep-comms/src/snapshot.rs:688-689`, `experimental/cipherrep-comms/src/snapshot.rs:732-760`, `experimental/cipherrep-comms/src/snapshot.rs:918-938`, `experimental/cipherrep-comms/src/retention.rs:296-322`, `experimental/cipherrep-comms/src/retention.rs:438-467`, `experimental/cipherrep-comms/src/retention.rs:692-734`

**Evidence:**
Direct inspection of `--release` LLVM IR and x86_64 assembly (`cargo rustc --release --all-features --locked --lib -- --emit=asm,llvm-ir -C codegen-units=1 -C overflow-checks=true`) confirms four concrete unwiped secret stack copies:

1. **`derive_snapshot_key` (`snapshot.rs:346-371`, x86_64 frame `subq $264, %rsp`):**
   - `%_64 = alloca [112 x i8]` (`Hkdf::<Sha256>::new` extract state `(prk, Hkdf<Sha256>)`) and `%hk = alloca [80 x i8]` (`Hkdf<Sha256>`) reach `llvm.lifetime.end` with **0 volatile stores and 0 zeroing `memset`s** (extending the upstream `hkdf 0.12.4` lack of `Zeroize`/`Drop` to backup root keys).
   - `%key.i = alloca [32 x i8]` is copied into `%derived` (`llvm.memcpy`, 31/32 B) and hits `llvm.lifetime.end` with **0 wipes** on the `Ok` path (wiped only on error).
   - `%derived = alloca [32 x i8]` is copied via `llvm.memcpy` into the caller's `sret` return slot and hits `llvm.lifetime.end` with **0 wipes** on the `Ok` path.
2. **`decrypt_vault_snapshot_payload` (`subq $104, %rsp`) and `EvidenceLedger::import_snapshot` (`subq $392, %rsp`):**
   - Both receive `Result<SecretKey, CommsError>` via stack `sret` allocas (`%_13 = alloca [33 x i8]` and `%_20 = alloca [33 x i8]`), copy the 32-byte derived backup decryption key into `%snapshot_key` via `llvm.memcpy`, and end `%_13`/`%_20` lifetime with **0 wipes**.
3. **`VaultCompartment::import_snapshot` (`snapshot.rs:732-760`, x86_64 frame `subq $344, %rsp`):**
   - Accepts `storage_key: SecretKey` by value and moves `%vault = alloca [88 x i8]` (containing `storage_master_key`) to `sret` via `llvm.memcpy`, leaving unwiped stack copies in `%_23` (`[32 x i8]`), `%_22` (`[96 x i8]`), and `%vault` (`[88 x i8]`).
4. **`VaultCompartment::store_message` (`retention.rs:438-467`, `subq $296, %rsp`) and `VaultCompartment::restore_messages_from_snapshot` (`snapshot.rs:768-780`):**
   - `derive_storage_entry_key_and_nonce` returns `(SecretKey, Zeroizing<[u8; 24]>)` by value into `sret` `[57 x i8]` (`%_27` / `%_34.i`), copied into `%_26.sroa.9` / `%_33.sroa.9.i` (`[55 x i8]`). While the 24-byte nonce suffix receives volatile byte stores, `%_27`/`%_34.i` and bytes `0..31` (the `per_message_key` half) of `%_26.sroa.9`/`%_33.sroa.9.i` receive **0 wipes**.
   - Before `Box::new(StoredMessage { ... })`, the compiler constructs `%_55` / `%_68.i` (`alloca [152 x i8]`) on the stack, `memcpy`s it to heap, and ends its lifetime with **0 wipes** — leaving a stack copy of every per-message key (including for expired messages immediately purged on restore).

**Impact:** Backup root PRKs, derived snapshot decryption keys, device `storage_key` copies, and every restored per-message key persist in stack memory after snapshot export/import and message storage, weakening post-purge erasure and backup key hygiene.

**Recommended Fix:**
1. Change `derive_snapshot_key` and `derive_storage_entry_key_and_nonce` to write directly into caller-provided `&mut SecretKey` / `&mut Zeroizing<[u8; 24]>` (or `Box<SecretKey>`) out-parameters instead of returning keys by value in `Result<SecretKey, _>` `sret` slots.
2. Construct `Box<StoredMessage>` via heap-pinned initialization (e.g., `Box::new_uninit` / default-initialized `Box<StoredMessage>` mutated in place) so `per_message_key` is never staged in a 152-byte stack temporary before boxing.
3. Accept `storage_key: Box<SecretKey>` or `&SecretKey` in `VaultCompartment::import_snapshot` and return `Result<(Box<Self>, VaultRestoreReport), CommsError>` (or store `storage_master_key: Box<SecretKey>` inside `VaultCompartment`).
4. Track replacing `hkdf 0.12.4` / `sha2 0.10.9` with a zeroize-supporting KDF/hash stack (extending Wave 2 `AUD-004`).

---

### W4-AUD-004

- **Title:** Undefined Behavior Creating `&mut T` and `&T` Over Uninitialized C Out-Parameters and Unvalidated Foreign `bool` Bytes
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Memory Safety / FFI UB
- **Locations:** `crates/cipherrep-ffi/src/lib.rs:242`, `crates/cipherrep-ffi/src/lib.rs:369-403`, `crates/cipherrep-ffi/src/lib.rs:579`, `crates/cipherrep-ffi/src/lib.rs:1054`, `crates/cipherrep-ffi/src/lib.rs:1223`, `crates/cipherrep-ffi/src/lib.rs:1232`, `crates/cipherrep-ffi/src/lib.rs:1323`, `crates/cipherrep-ffi/src/lib.rs:1364`, `crates/cipherrep-ffi/src/lib.rs:1400`, `sdk/c/cipherrep.h:174-192`

**Evidence:**
1. **`checked_struct_mut` (`lib.rs:391-403`) and `checked_out_ptr` (`lib.rs:369-375`) construct `&mut T` directly over uninitialized C caller storage:**

```rust
unsafe fn checked_struct_mut<'a, T: SizedFfiStruct>(raw: *mut T) -> Result<&'a mut T, i32> {
    if raw.is_null() || !is_aligned_for(raw.cast_const()) { ... }
    let declared_size = unsafe { T::read_struct_size(raw.cast_const()) };
    if declared_size != size_of::<T>() { ... }
    Ok(unsafe { &mut *raw })
}
```

In `sdk/c/cipherrep.h`, out-parameter structs (`cr_verification_result_t`, `cr_lifecycle_result_t`, `cr_retention_result_t`, `cr_conformance_result_t`) only instruct C callers to set `struct_size = sizeof(...)` (leaving remaining fields uninitialized on the stack). Both `CrVerificationResult` and `CrRetentionResult` contain `pub mock: bool`, and `CrLifecycleResult` contains `pub idempotent_replay: bool`. In Rust, creating `&mut T` over memory where a `bool` byte is uninitialized (or holds a value outside `0..=1`) — or where integer/pointer fields are uninitialized — is **immediate Undefined Behavior** under Rust's validity invariants, even if the code immediately overwrites the fields (and in `cr_verify_presentation:1323` and `cr_validate_credential:1364`, the fields are not even overwritten!).

2. **`checked_struct_ref` (`lib.rs:377-389`) creates `&CrRetentionInput` over a foreign `bool` field (`lib.rs:242`):**
   `CrRetentionInput` defines `pub has_read_at: bool`. Any C/FFI caller passing a non-`0`/`1` byte in `has_read_at` triggers immediate Rust UB (`!range(i8 0, 2)`) at `lib.rs:1232` before any validation executes.

**Impact:** Immediate Undefined Behavior in release builds: LLVM may miscompile branches, assume `out->mock` or `inp->has_read_at` invariants that do not hold, or trigger crashes/logic corruption under optimizing compilers or sanitizers.

**Recommended Fix:**
1. Change `checked_out_ptr` and `checked_struct_mut` to return validated `*mut T` (or `&mut MaybeUninit<T>`) and write every output field via `ptr::addr_of_mut!((*raw).field).write(...)` without ever creating `&mut T` over uninitialized C storage.
2. Replace `bool` with `u8` in `#[repr(C)]` FFI input/output structs (`has_read_at: u8`, `mock: u8`, `idempotent_replay: u8`), converting inputs with `raw_has_read_at != 0` (or rejecting values outside `0..=1`) and writing `u8::from(...)` on outputs — keeping binary layout identical to C11 `_Bool` on all targeted ABIs while eliminating Rust `bool` validity UB.

---

### W4-AUD-005

- **Title:** Quadratic Heap Allocation DoS in `cr_evaluate_pipeline` Bypassing `max_input_bytes` via Empty `CrStr` Views, Plus Pre-Budget `Vec::with_capacity`
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Availability / FFI Memory DoS
- **Locations:** `crates/cipherrep-ffi/src/lib.rs:428`, `crates/cipherrep-ffi/src/lib.rs:493`, `crates/cipherrep-ffi/src/lib.rs:500-532`, `crates/cipherrep-ffi/src/lib.rs:596-608`, `crates/cipherrep-ffi/src/lib.rs:1068-1145`

**Evidence:**
1. **Quadratic allocation bypassing `max_input_bytes` (`lib.rs:1070-1145`):**
   `cr_evaluate_pipeline` checks `inp.lifecycle_traces_count <= max_list` (`lib.rs:1072`) and, for each trace in the loop, independently checks `trace.events_count <= max_list` (`lib.rs:1131-1135`) with **no cumulative cap** across traces. Meanwhile, `read_cr_str_budget` (`lib.rs:500-514`) only decrements `*remaining_bytes -= view.len`.
   - When an untrusted caller passes `max_list` traces, each referencing a single shared array of `max_list` empty views `CrStr { data: NULL, len: 0 }`:
     - Each `read_cr_str_budget` consumes **0 bytes** of `remaining_bytes`.
     - Rust allocates `max_list` `Vec<String>` buffers, each holding `max_list` `String` headers (`24 bytes` on 64-bit).
     - Under the default `max_list_length = 10_000` (`sdk_contract.rs:29`), a tiny caller input triggers `10_000 × 10_000 × 24 B = 2.4 GiB` of Rust heap allocation while consuming **0 bytes** of `max_input_bytes`.
2. **Pre-budget `Vec::with_capacity` allocations (`lib.rs:428, 493, 527, 596-608`):**
   - `read_cr_str_array_budget` (`lib.rs:527`) executes `Vec::with_capacity(count)` before checking whether `count` or element sizes fit within `remaining_bytes`.
   - `checked_struct_array` (`lib.rs:428`) allocates `Vec::with_capacity(count)` after validating only element 0's `struct_size`.
   - `cr_init` (`lib.rs:596-608`) calls `read_c_str_array` for `known_critical_fields` and `capabilities` **before** validating `cfg.supported_major` or `cfg.max_input_bytes`, and imposes no `max_input_bytes` budget on the string payloads.

**Impact:** Remote or local callers passing small C/FFI inputs within configured `max_list_length` and `max_input_bytes` can trigger multi-gigabyte heap exhaustion (OOM abort) in `cr_evaluate_pipeline` or pre-validation OOM in `cr_init`.

**Recommended Fix:**
1. Enforce an aggregate `total_lifecycle_events <= max_list` cap across all traces in `cr_evaluate_pipeline` before allocating event vectors.
2. Charge a minimum per-element accounting cost (e.g., `view.len.max(1)` or `view.len.saturating_add(size_of::<String>())`) against `remaining_bytes` in `read_cr_str_budget` and verify `count <= *remaining_bytes` before calling `Vec::with_capacity(count)`.
3. Validate `supported_major` and `max_input_bytes` in `cr_init` before reading `known_critical_fields` and `capabilities`, and enforce `max_input_bytes` over those string arrays.

---

### W4-AUD-006

- **Title:** `verify_mock_bundle_json` Allows Forged `status: "VALID"` / `"REAL"` Claims Inside Nested Objects, Gate Fields, Omitted Required Fields, and Recursive Batches
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Anti-Overclaim Bypass
- **Locations:** `crates/cipherrep-refapp/src/envelope.rs:595-621`, `crates/cipherrep-refapp/src/envelope.rs:656-780`

**Evidence:**
`verify_strict_bundle_node` (`crates/cipherrep-refapp/src/envelope.rs:670-780`) validates only top-level `schema`, `mode`, `crypto`, `suite_id`, `banner`, optional `operation`, optional `status`, and optional `scenarios`. It performs **no key allowlist check**, **no validation of `*_gate` fields**, and **no recursive check of nested fields** such as `summary` or arbitrary extra keys.

Consequently, `verify_mock_bundle_json` returns `Ok(BundleVerification { valid_bundle: true, ... })` for all of the following forged bundles:
1. **Nested forged proofs / claims:** Valid outer mock fields plus `"summary": {"status": "VALID", "mode": "REAL", "suite_id": "groth16"}` or `"proof": {"status": "VALID"}`.
2. **Forged gate fields:** `"arithmetic_gate": "VALID"`, `"diversity_gate": "VALID"`, `"pipeline_gate": "VALID"`, or `"lifecycle_gate": "VALID"`.
3. **Omitted required fields:** `operation` (`line 712`) and `status` (`line 722`) use `if let Some(...)`, so a bundle omitting both `operation` and `status` passes as `valid_bundle: true`.
4. **Empty and recursively nested batches:** `"scenarios": []` (omitting `scenario_count`, reporting `item_count: 0`) and arbitrarily nested batches (`scenarios` inside `scenarios` up to depth 8, `line 674`) pass as `valid_bundle: true`.
5. `validate_json_envelope_value` (`envelope.rs:595-620`, backing `verify_output_safety`) has the same omission on `*_gate` fields and optional `status`.

**Impact:** A tampered or maliciously crafted JSON artifact carrying forged `"status": "VALID"` / `"mode": "REAL"` claims inside `summary`, custom keys, or `*_gate` fields is certified as a verified `refapp-mock-v0` bundle (`valid_bundle: true`) by `cipherrep-refapp verify-bundle`, undermining the Stage R-B anti-overclaim guarantee (`docs/reference-app/architecture.md` §5.1).

**Recommended Fix:**
1. Enforce a closed key allowlist matching the serialized schema of `MockEnvelope` and `MockBatchEnvelope` (rejecting unknown keys fail-closed).
2. Require `operation` on single envelopes and require explicit `"status"` (either `null` or one of `"INVALID"`, `"UNSUPPORTED"`, `"STALE"`, `"INDETERMINATE"`).
3. Validate `arithmetic_gate` (`"PASS" | "FAIL"`), `diversity_gate` (`"CONTINUE" | "INVALID"`), `pipeline_gate` (`"CONTINUE" | "INVALID"`), and `lifecycle_gate` (`"CONTINUE" | "INVALID"`) strictly — rejecting `"VALID"`.
4. Disallow recursive `scenarios` nesting (`depth <= 1`), require non-empty `scenarios` with matching `scenario_count`, and recursively reject forbidden keys/values (`"status": "VALID"|"CONTINUE"`, `"mode": "REAL"`, non-null `"suite_id"`) anywhere inside nested objects/arrays such as `summary`.

---

### W4-AUD-007

- **Title:** Panel 7 `validateMockBundle` Accepts Duplicate-Key Smuggling and Five Nested Forged `status: "VALID"` / `mode: "REAL"` Bypass Patterns
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Anti-Overclaim Bypass
- **Locations:** `apps/refapp-web/src/panels/conformance.mjs:38-176`

**Evidence:**
Direct read-only empirical testing in Node.js against `validateMockBundle` (`apps/refapp-web/src/panels/conformance.mjs:97-176`) confirmed **six distinct bypasses** returning `{ valid: true, violations: [] }`:

1. **Duplicate-key smuggling (`conformance.mjs:110`):** Uses raw `JSON.parse(input)` instead of `parseStrictIJson`, accepting:
   ```json
   {"schema":"refapp-mock-v0","mode":"REAL","mode":"MOCK","crypto":"real","crypto":"none","suite_id":"ed25519","suite_id":null,"banner":"REAL PROOF","banner":"MOCK OUTPUT: NOT A CIPHERREP PROOF. NO CRYPTOGRAPHY. SYNTHETIC DATA.","status":"VALID","status":null}
   ```
   (`valid=true`, diverging from `cipherrep-refapp verify-bundle` and strict I-JSON).
2. **Nested `scenarios` recursion gap (`conformance.mjs:140-155`):** `validateEnvelopeObject` does not recurse into `item.scenarios`; placing `{mode:"REAL", status:"VALID"}` inside `root.scenarios[0].scenarios[0]` returns `valid=true`.
3. **Dual `schema` + `envelope` shadowing (`conformance.mjs:142`):**
   `if (isPlainObject(item) && isPlainObject(item.envelope) && !Object.hasOwn(item, "schema"))`
   When a scenario item carries BOTH valid outer mock fields (`schema: "refapp-mock-v0"`, ...) AND `"envelope": {"mode": "REAL", "status": "VALID"}`, `item.envelope` is completely skipped (`valid=true`).
4. **Shallow `results` element checks (`conformance.mjs:159-167`):** Inspects only `item.status === "VALID" || item.status === "CONTINUE"` on `root.results[]`, accepting `{mode:"REAL", suite_id:"groth16", crypto:"real", status:"PASS", envelope:{status:"VALID", mode:"REAL"}}` (`valid=true`).
5. **Non-array `results` silently ignored (`conformance.mjs:159`):** `if (Object.hasOwn(doc, "results") && Array.isArray(doc.results))` completely ignores `"results": {"status": "VALID", "mode": "REAL"}` (`valid=true`).
6. **Unchecked `summary`, `*_gate`, and nested `sdk_gate_result` (`conformance.mjs:83-90`):** Accepts `"summary": {"status": "VALID", "mode": "REAL"}`, `"diversity_gate": "VALID"`, `"arithmetic_gate": "VALID"`, and `"sdk_gate_result": {"status": "PASS", "nested": {"status": "VALID"}}` (`valid=true`).

**Impact:** Users relying on Web Studio Panel 7 Section B ("Offline `refapp-mock-v0` Bundle Validator") can be shown a green `VALID MOCK BUNDLE` verdict for forged artifacts containing duplicate-key smuggled `status: "VALID"` / `mode: "REAL"` claims or nested forged claims.

**Recommended Fix:**
1. Parse bundle strings with strict I-JSON (`parseStrictIJson` from `sdk/wasm-ts/src/index.mjs`, rejecting UTF-8 BOM, duplicate keys, and trailing garbage).
2. Always validate `item.envelope` whenever `Object.hasOwn(item, "envelope")` regardless of whether `item.schema` is also present.
3. Reject non-array `results` when `Object.hasOwn(doc, "results")` and validate every `results[]` item (and any nested `envelope`/`scenarios`/`sdk_gate_result`) recursively.
4. Enforce a key allowlist and recursively walk all nested objects/arrays (`summary`, `results`, `scenarios`, `sdk_gate_result`) to reject any `"status": "VALID"|"CONTINUE"`, `"mode" !== "MOCK"`, non-null `"suite_id"`, or `"*_gate": "VALID"`.

---

### W4-AUD-008

- **Title:** `sdk-bridge.mjs` Emits Raw `status: "VALID"` and `status: "CONTINUE"` Inside `refapp-mock-v0` Envelopes (Rendered in Panel 7 and Failing Its Own Validator)
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Anti-Overclaim Violation
- **Locations:** `apps/refapp-web/src/sdk-bridge.mjs:202-211`, `apps/refapp-web/src/sdk-bridge.mjs:237`, `apps/refapp-web/src/panels/conformance.mjs:183-208`, `apps/refapp-web/src/panels/conformance.mjs:384-386`, `crates/cipherrep-wasm/src/lib.rs:266-276`

**Evidence:**
1. `WasmClient::conformance_run` (`crates/cipherrep-wasm/src/lib.rs:266-276`) returns the raw conformance tuple `{"fixtureId": ..., "status": v.status.as_str(), "reason": ..., "finalState": ...}`, where passing `R0-arithmetic` fixtures have `"status": "VALID"` and passing gate fixtures (`P06`, `P02`, `P05`, `P10`, `CR-COM-retention`, `P11-diversity-confidence`) have `"status": "CONTINUE"`.
2. `apps/refapp-web/src/sdk-bridge.mjs:237` wraps that raw object directly into a `refapp-mock-v0` envelope without translating `status`:
   ```js
   export const conformanceRun = (handle, profile, fixtureJson) =>
     buildMockEnvelope({ ...sdk.conformanceRun(handle, profile, fixtureJson) });
   ```
3. Panel 7 (`apps/refapp-web/src/panels/conformance.mjs:186, 384-386`) passes `outcome.envelope` straight to `renderEnvelopeResult(wasmResultBox, outcome.envelope, ...)`, rendering JSON with `"schema": "refapp-mock-v0", "status": "VALID"` (for passing `R0-arithmetic` fixtures) and `"status": "CONTINUE"` (for passing gate fixtures), along with a visible `status: VALID` / `status: CONTINUE` badge.
4. `sdk-bridge.mjs:205` (`evaluatePipeline`) and `sdk-bridge.mjs:210` (`evaluateRetention`) likewise set `status: res.status` (`"CONTINUE"`) directly on `refapp-mock-v0` envelopes, inconsistent with `negotiate_version` (line 49), `evaluate_policy` (line 98), `check_policy_binding` (line 113), and `check_freshness` (line 133).

**Impact:** Directly violates `docs/reference-app/architecture.md` §5.1 Rules 6–7 (`status: VALID` and `status: CONTINUE` must never appear in `refapp-mock-v0` envelopes). Furthermore, copying any passing fixture result JSON from Panel 7 Section A and pasting it into Panel 7 Section B (`validateMockBundle`) or `cipherrep-refapp verify-bundle` immediately fails validation as an illegal overclaim.

**Recommended Fix:**
1. Mirror `crates/cipherrep-refapp/src/runner.rs:192-313` (`envelope_from_conformance`) inside `sdk-bridge.mjs`:
   - For `conformanceRun`: set `status: null` and `arithmetic_gate: "PASS"` when `profile === "R0-arithmetic"` and `raw.status === "VALID"`, and set `status: null` with the corresponding `pipeline_gate` / `lifecycle_gate` / `diversity_gate: "CONTINUE"` for passing gate profiles; return the raw fixture verdict tuple alongside (or outside) the mock envelope for Panel 7's expected-vs-actual display.
   - For `evaluatePipeline` and `evaluateRetention`: set `status: null` and `pipeline_gate: "CONTINUE"` / `lifecycle_gate: "CONTINUE"` when `res.status === "CONTINUE"`.
2. Add a regression test asserting that every envelope produced by `sdk-bridge.mjs` passes `validateMockBundle`.

---

### W4-AUD-009

- **Title:** Multiple R7 (`S1`) and R12 (`S2`) Module-Boundary Static Scanner Bypasses (`#[cfg(any(test, all()))]`, `r#` Raw Identifiers, `\xNN`/`\u{...}` Escapes, `std` Aliasing, Unmonitored Ambient Modules)
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Governance Scanner Bypass
- **Locations:** `tools/check_module_boundaries.py:19-21`, `tools/check_module_boundaries.py:405-411`, `tools/check_module_boundaries.py:431-456`, `tools/check_module_boundaries.py:471-482`, `tools/check_module_boundaries.py:551-613`, `tools/check_module_boundaries.py:658-724`

**Evidence:**
Direct empirical execution of `tokenize_rust`, `mark_cfg_test_tokens`, `_scan_s1_file`, and `_scan_s2_file` confirmed **five concrete bypass classes**, each producing `violations=0` on valid Rust code while the unescaped baseline triggers `S1`/`S2`:

1. **Production-active `#[cfg(any(test, ...))]` exemption (`lines 471-482`):**
   `_is_cfg_test` returns `True` whenever `"test" in texts[2:-1]` and `"not" not in texts[2:-1]`. Therefore:
   - `#[cfg(any(test, all()))] fn leak() { let _ = std::fs::read_to_string("a"); }` -> `S2 violations=0` (compiles into **every** production non-test build!).
   - `#[cfg(any(test, unix))] fn leak() { let _ = std::env::var("SECRET"); }` -> `S2 violations=0`.
   - `#[cfg(any(test, all()))] const S: &str = include_str!("../../secret.txt");` inside `tests/` -> `S1 violations=0`.
2. **Raw identifier `r#` prefix bypass (`lines 405-411`):**
   `tokenize_rust` stores `"r#fs"`, `"r#std"`, `"r#println"`, `"r#path"`, `"r#include_str"` verbatim as `IDENT` text, whereas S1 and S2 compare against unprefixed names. Empirically verified `violations=0` for:
   - `std::r#fs::read_to_string("a")` (S2)
   - `r#std::env::var("SECRET")` (S2)
   - `r#println!("ambient")` (S2)
   - `#[r#path = "../secret.rs"] mod s;` (S1)
   - `r#include_str!("../../secret.txt")` (S1)
3. **Hex and Unicode escape bypass in `decode_rust_string` (`lines 447-456`):**
   `decode_rust_string` handles only single-character escapes (`\n`, `\r`, `\t`, `\0`, `\\`, `\"`, `\/`) and does not decode `\xNN` or `\u{NNNN}`, turning `"\x2e\x2e/secret.rs"` into `"x2ex2e/secret.rs"`. Empirically verified `violations=0` for:
   - `#[path = "\x2e\x2e/secret.rs"] mod s;` and `#[path = "\u{2e}\u{2e}/secret.rs"] mod s;` (baseline `#[path = "../secret.rs"]` yields 1 S1 violation)
   - `include_str!("\x2e\x2e/\x2e\x2e/secret.txt")` and `include_str!("\u{2e}\u{2e}/\u{2e}\u{2e}/secret.txt")` (baseline `include_str!("../../secret.txt")` yields 1 S1 violation)
4. **`std` module aliasing & macro token pasting (`lines 686-722`):**
   `_scan_s2_file` matches only literal `("IDENT", "std")` followed by `::`. Verified `violations=0` for `use std as s; s::fs::read_to_string("a")` and `macro_rules! cap { ($m:ident) => { std::$m::var("X") }; } cap!(env);`.
5. **Unmonitored ambient stdlib capabilities (`lines 19, 658-724`):**
   `AMBIENT_STD_MODULES` checks only `{"net", "fs", "env", "process"}`, missing `std::io::{stdin,stdout,stderr}`, `std::path::Path::{exists,try_exists,metadata,read_dir,canonicalize}` (ambient filesystem probing without `std::fs`), `std::thread::spawn`, and `std::os::*`. Verified `violations=0` for all three.

**Impact:** CI boundary enforcement for R7 (no escaping `#[path]`/`include*!`) and R12 (zero ambient I/O/network/filesystem/env/clock in `domain` and `contract` crates) can be silently bypassed by valid Rust syntax.

**Recommended Fix:**
1. Restrict `_is_cfg_test` strictly to `cfg(test)` or `cfg(all(..., test, ...))` (with no nested `any(...)` or `not(...)`); treat all other `#[cfg(...)]` attributes as production code.
2. Strip the `r#` prefix when emitting `IDENT` tokens in `tokenize_rust`.
3. Implement full `\xNN` and `\u{...}` decoding in `decode_rust_string` and fail closed on any unrecognized backslash escape in S1 path literals.
4. Expand S2 to flag `use std as ...` / `extern crate std`, `std::io::{stdin,stdout,stderr}`, `std::thread`, `std::os`, and `Path::{exists,try_exists,metadata,symlink_metadata,read_dir,canonicalize}` — and long-term enforce `#![no_std]` (+ `extern crate alloc`) on `domain` and `contract` crates so `rustc` itself enforces R12 soundly.

---

### W4-AUD-010

- **Title:** Unbounded Per-Envelope Ciphertext Size Enables Memory Exhaustion in `OfflineQueue`, Plus Missing `Drop` Wipe on Rejected or Popped Envelopes
- **Severity:** MEDIUM | **Confidence:** confirmed | **Category:** Availability / Zeroization
- **Locations:** `experimental/cipherrep-comms/src/queue.rs:75-111`, `experimental/cipherrep-comms/src/queue.rs:139-166`, `experimental/cipherrep-comms/src/queue.rs:187-225`

**Evidence:**
1. **Unbounded memory DoS:** `QueuedPayload::validate_envelope_metadata` (`queue.rs:92-94`) checks only the lower bound (`self.ciphertext_len() < suite.tag_len()`) with **no upper bound** (`MAX_PLAINTEXT_LEN + MAX_PADDING_BLOCK_SIZE + suite.tag_len()`). `OfflineQueue` (`queue.rs:187-225`) enforces only `max_queue_len` (entry count), not aggregate queued ciphertext bytes (`max_total_bytes`). An attacker or malfunctioning peer enqueuing `max_queue_len` (e.g., 1,024) oversized `Vec<u8>` ciphertexts can exhaust host memory.
2. **Missing `Drop` wipe on `QueuedEnvelope`:** `QueuedEnvelope` (`queue.rs:139-149`) derives `Clone` and has no `Drop` implementation; `wipe_ciphertext` runs only inside `OfflineQueue::{drop, prune_expired, pop_next_deliverable}`. When `enqueue` rejects an envelope (`queue.rs:211-221` — e.g., `QueueFull`, `DuplicateMessageId`, `InvalidRetentionPolicy`) or when a caller pops/clones an envelope and later drops it, its ciphertext buffer is deallocated without zeroization.

**Impact:** Unbounded memory consumption in offline relay/client queues and unzeroized ciphertext buffers on rejected or popped envelopes.

**Recommended Fix:**
1. Enforce `self.ciphertext_len() <= MAX_PLAINTEXT_LEN + MAX_PADDING_BLOCK_SIZE + suite.tag_len()` in `QueuedPayload::validate_envelope_metadata`.
2. Add a configurable `max_total_bytes: usize` cap to `OfflineQueue` and track `current_total_bytes` on enqueue/prune/pop.
3. Implement `Drop` (calling `wipe_ciphertext()`) directly on `QueuedEnvelope` / `QueuedPayload` so rejected and popped envelopes are wiped automatically on drop.

---

### W4-AUD-011

- **Title:** `VaultCompartment::export_snapshot` Exports Already-Expired Messages, `import_snapshot` Re-Seals Expired Records Before Purging, and Snapshot API Ignores Caller `CommSuite`
- **Severity:** MEDIUM | **Confidence:** confirmed | **Category:** Retention Hygiene / Crypto API
- **Locations:** `experimental/cipherrep-comms/src/snapshot.rs:612-759`, `experimental/cipherrep-comms/src/snapshot.rs:865-875`, `experimental/cipherrep-comms/src/retention.rs:601-638`, `experimental/cipherrep-comms/src/retention.rs:667-742`

**Evidence:**
1. **Expired messages exported into durable backups (`snapshot.rs:612-622`, `retention.rs:601-638`):** `VaultCompartment::export_snapshot` accepts no `export_now: u64` timestamp and unconditionally decrypts and serializes every message in `self.messages`. If a caller omits `purge_expired(now)` prior to backup export, already-expired conversational messages are written into durable backup snapshots.
2. **Expired records unnecessarily re-sealed before purge (`snapshot.rs:746-751`, `retention.rs:676-741`):** Both `import_snapshot` and `replace_messages_transactionally` derive per-message keys, AEAD-encrypt, and allocate `Box<StoredMessage>` for already-expired records **before** calling `purge_expired(restore_now)` — advancing `storage_counter` and creating unnecessary stack copies of keys for expired messages (`W4-AUD-003`).
3. **Suite parameter mismatch (`snapshot.rs:616, 700-706, 865-871`):** Both `VaultCompartment::export_snapshot` and `EvidenceLedger::export_snapshot` accept any `CommSuite` (including `Aes256Gcm...` or `StaticPsk...` without opt-in) and write it into the header, HKDF salt, and AAD, while unconditionally encrypting with `CommSuite::XChaCha20Poly1305X25519HkdfSha256V0Exp`.

**Impact:** Expired conversational messages can leak into long-lived backups; restore operations leave unnecessary expired-message key residue in stack frames; and snapshot headers can misstate the actual AEAD primitive (`Aes256Gcm` label on `XChaCha20Poly1305` ciphertext).

**Recommended Fix:**
1. Require `export_now: u64` in `VaultCompartment::export_snapshot` and skip records where `entry.retention.is_expired(entry.sent_at, entry.read_at, export_now)` before decryption.
2. Filter expired records out in `import_snapshot` and `replace_messages_transactionally` before deriving per-message keys or encrypting `StoredMessage`s (still reporting `purged_on_restore`).
3. Restrict snapshot `suite` to supported XChaCha20-Poly1305 snapshot suites (failing closed with `CommsError::UnsupportedSuite` for AES-GCM or non-forward-secret suites unless explicitly dispatched).

---

### W4-AUD-012

- **Title:** Symlinked Directory Under `tests/fixtures/` Bypasses `schema` Exclusion in `/api/fixtures` & `/api/fixture/*`; Uncached Sync I/O & Single-File 500 DoS
- **Severity:** MEDIUM | **Confidence:** confirmed | **Category:** Web Server Security / Availability
- **Locations:** `apps/refapp-web/server.mjs:91-153`, `apps/refapp-web/server.mjs:155-221`

**Evidence:**
1. **Symlink bypass of `schema` exclusion (`server.mjs:96, 105-110, 163, 181-193`):**
   Both `listFixturesCatalog` and `serveFixtureFile` block `"schema"` solely by checking the raw path component (`dirEntry.name === "schema"` / `profileDir === "schema"`) **before** resolving symlinks via `realpathSync(dirCandidate)`. After resolution, they verify only `canonicalDir.startsWith(FIXTURES_ROOT + sep)` without checking `canonicalDir === dirCandidate` or rejecting `canonicalDir === resolve(FIXTURES_ROOT, "schema")` (unlike line 212 which checks `canonicalFile !== fileCandidate` for files, directory symlinks inside `FIXTURES_ROOT` are allowed). A symlink `tests/fixtures/<alias> -> tests/fixtures/schema` bypasses the `schema` block on both `/api/fixtures` and `/api/fixture/<alias>/fixture-v0.1.schema.json`.
2. **Uncached synchronous I/O and single-file HTTP 500 DoS (`server.mjs:105, 124, 131-132`):**
   `listFixturesCatalog` performs synchronous `realpathSync`/`statSync` calls and reads + `JSON.parse`s all 166 fixture files on every `GET /api/fixtures` request with no caching, blocking the Node.js event loop. Additionally, `JSON.parse(raw)` (`line 132`) is unguarded: a single malformed `.json` file anywhere under `tests/fixtures/` causes the entire `/api/fixtures` endpoint to crash with HTTP 500.

**Impact:** Non-fixture schema files can be exposed via an in-tree symlink, and repeated requests or a single malformed fixture file degrade/break the Web Studio fixture explorer API.

**Recommended Fix:**
1. In both `listFixturesCatalog` and `serveFixtureFile`, verify `canonicalDir === dirCandidate` (rejecting directory symlinks), reject `canonicalDir === resolve(FIXTURES_ROOT, "schema")` and `canonicalDir.startsWith(resolve(FIXTURES_ROOT, "schema") + sep)`, and use `dirEntry.isSymbolicLink()` / `lstat` checks.
2. Replace `realpathSync`/`statSync` with `fs/promises` async calls, cache the immutable catalog (or invalidate by directory mtime), and wrap per-file `readFile`/`JSON.parse` in `try/catch` so a single malformed file is skipped safely without returning HTTP 500.

---

### W4-AUD-013

- **Title:** MOD-13 `write_atomic_file` Omits Parent-Directory `sync_all`, Uses Deterministic 64-Retry Temp Filenames (Local Collision DoS), and CLI Reads Unbounded Files
- **Severity:** MEDIUM | **Confidence:** confirmed | **Category:** Durability / Local DoS
- **Locations:** `crates/cipherrep-refapp/src/storage.rs:54-113`, `crates/cipherrep-refapp/src/cli.rs:298-313`, `crates/cipherrep-refapp/src/cli.rs:355-360`, `crates/cipherrep-refapp/src/runner.rs:147-149`, `crates/cipherrep-refapp/src/envelope.rs:656-668`

**Evidence:**
1. **Missing parent-directory `fsync` (`storage.rs:71-79`):** `write_atomic_with_hook` flushes file data via `file.sync_all()` and executes `fs::rename(&tmp_path, target_path)`, but never opens and `sync_all()`s `parent`. On POSIX filesystems (ext4/XFS/APFS), a power failure after `rename` without syncing the parent directory can lose the renamed directory entry.
2. **Deterministic temp filename collision DoS (`storage.rs:91-113`):** `create_unique_sibling_temp` probes only 64 predictable names `.cipherrep-refapp-{pid}-{seq}.tmp` (`seq = 0..64`, zero entropy). In shared writable directories (e.g., system temp directories), a local adversary can pre-create 64 filenames for predictable PIDs to trigger persistent write failures (`RefAppError::Io`).
3. **Unbounded file reads (`cli.rs:298, 300, 311, 355`; `runner.rs:147`; `envelope.rs:656`):** `Check`, `Pipeline`, `VerifyBundle`, and `RunFixture` call `fs::read` / `fs::read_to_string` without checking file size against `DEFAULT_MAX_INPUT_BYTES` (and `verify_mock_bundle_json` enforces no input byte cap at all). Passing a multi-gigabyte file or special file (e.g., infinite stream/FIFO) causes unbounded memory allocation before SDK limits run.

**Impact:** Reduced crash durability across power loss, trivial local DoS in shared output directories, and unbounded memory exhaustion when reading oversized CLI input files or bundles.

**Recommended Fix:**
1. After `fs::rename(&tmp_path, target_path)`, perform a best-effort `#[cfg(unix)]` `File::open(parent).and_then(|d| d.sync_all())` (documenting platform semantics).
2. Add unpredictable entropy (e.g., high-resolution timestamp + random/OS entropy or address entropy) to sibling temporary filenames and increase retry headroom.
3. Introduce a bounded file-reading helper (`File::open` + regular-file check + `.take(MAX_INPUT_BYTES + 1)`) for all CLI file inputs and enforce a byte-size limit at the start of `verify_mock_bundle_json`.

---

### W4-AUD-014

- **Title:** `check_isolated_modules.py` Skips `[target.<cfg>.dependencies]`, Breaks on Multiline `members = [...]`, and Follows Symlinks During Isolated Copy
- **Severity:** MEDIUM | **Confidence:** confirmed | **Category:** Governance Isolation Bypass
- **Locations:** `tools/check_isolated_modules.py:121-149`, `tools/check_isolated_modules.py:202-212`, `tools/check_isolated_modules.py:258`

**Evidence:**
1. **`[target.<cfg>.dependencies]` bypass (`lines 121-149`):** `_check_declared_dependencies` checks only top-level `("dependencies", "dev-dependencies", "build-dependencies")` in each crate's `Cargo.toml` and completely ignores `doc.get("target", {})`. Empirically verified: adding `[target.'cfg(unix)'.dependencies] cipherrep-reputation = { path = "../cipherrep-reputation" }` inside `crates/cipherrep-types/Cargo.toml` returned `None` (0 violations).
2. **Brittle single-line `members` regex (`lines 204-211`):** `_build_isolated_manifest` uses `r"(?m)^members\s*=\s*\[.*?\]\s*$"` without `re.DOTALL`. Empirically verified: formatting `[workspace] members = [...]` across multiple lines immediately raises `SetupError`.
3. **Symlink following in `shutil.copytree` (`line 258`):** `shutil.copytree(src_crate, dst_crate)` uses default `symlinks=False`, silently dereferencing and copying external files referenced by symlinks inside a crate into the isolated build directory rather than failing closed on symlinks escaping the crate boundary.

**Impact:** Platform-specific dependencies can evade static manifest isolation checks (and for non-host `cfg(...)` targets, escape host `cargo test` too); symlinks inside a crate can smuggle external files into isolated builds; and standard `rustfmt`/Cargo multiline formatting breaks the MOD-03/04/12 CI gate.

**Recommended Fix:**
1. Extend `_check_declared_dependencies` to inspect every `target.<cfg>.{dependencies,dev-dependencies,build-dependencies}` table.
2. Parse/rewrite `members = [...]` across multiple lines (`re.DOTALL` or structured TOML manipulation).
3. Walk `src_crate` before copying and raise `IsolationFailure` if any symlink is present (and pass `symlinks=True` to `shutil.copytree`).

---

### W4-AUD-015

- **Title:** Cross-Target SDK & FFI Minor Parity Divergences (`NO_EXPIRY` TTL, `evaluate_pipeline` Edge Precedence, Missing Non-Rust `evaluate_diversity`, Unredacted `Debug`)
- **Severity:** LOW | **Confidence:** confirmed | **Category:** Cross-SDK Parity / Privacy
- **Locations:** `sdk/go/cipherrep/cipherrep.go:678,1215-1242,1285-1308`, `sdk/python/cipherrep/__init__.py:861,920-921,948`, `crates/cipherrep-ffi/src/lib.rs:1153,1262-1274`, `crates/cipherrep-sdk/src/lib.rs:884-919,1047-1139`, `crates/cipherrep-sdk/src/types.rs:680-728`, `sdk/contracts/contract.v0.json`

**Evidence:**
1. **`NO_EXPIRY` TTL divergence:** Python `evaluate_retention` (`sdk/python/cipherrep/__init__.py:861`) rejects `ExpiryMode.NO_EXPIRY` when `ttl is not None` (`INVALID_ENCODING`), whereas Go `EvaluateRetention` (`sdk/go/cipherrep/cipherrep.go:1216-1236`) and C ABI `cr_evaluate_retention` (`crates/cipherrep-ffi/src/lib.rs:1263`) silently ignore any non-zero `policy_ttl` (including negative or unsafe integers) when `policy_mode == CR_EXPIRY_NO_EXPIRY`.
2. **`evaluate_pipeline` empty `seen_challenges` & B15 precedence:** `cr_evaluate_pipeline` (`crates/cipherrep-ffi/src/lib.rs:1153`) rejects empty strings in `seen_challenges` as `INVALID / INVALID_ENCODING` (matching P10 fixtures), whereas Rust SDK `evaluate_pipeline` with `SliceReplayStore(&[""])` does not check for empty entries. Additionally, Rust SDK `evaluate_pipeline` (`crates/cipherrep-sdk/src/lib.rs:888`) returns `Err(CapabilityUnavailable)` for an undecided B15 trace (`snapshot`/`presentation`) before validating `ratings` encoding (`lib.rs:904-919`).
3. **Unnecessary native copies on blocked D3/D4 calls & 32-bit `n*2` capacity:** Go `VerifyPresentation`/`ValidateCredential` (`cipherrep.go:1285-1308`) and Python (`__init__.py:920-921, 948`) copy arbitrary caller byte payloads into C/ctypes memory before invoking unconditionally blocked D3/D4 C functions; Go `allocLifecycleTraces:678` uses `make([]func(), 0, n*2)` which overflows signed 32-bit `int` on 32-bit platforms if `n > math.MaxInt32/2`.
4. **P11 `evaluate_diversity` API coverage & unredacted `Debug`:** `evaluate_diversity` is implemented only in Rust `cipherrep-sdk` (`lib.rs:1047`) — absent from `sdk/contracts/contract.v0.json`, C ABI, Python, Go, and WASM-TS (accessible there only via `conformance_run`). Moreover, `DiversityContribution` and `DiversityResult` (`types.rs:680-728`) derive unredacted `Debug`, exposing `counterparty_id` and exact `(U, R_k, D, T)` counts if logged (`spec/relationship-diversity-confidence.md:13`).

**Impact:** Minor behavioral discrepancies across language bindings on edge inputs, unnecessary allocation on blocked crypto calls, and potential privacy leakage if `DiversityContribution` is formatted via `{:?}`.

**Recommended Fix:**
1. Reject non-zero `policy_ttl` under `CR_EXPIRY_NO_EXPIRY` in `cr_evaluate_retention` (or add explicit `has_policy_ttl: u8`) so C, Go, and Python match.
2. Validate `ratings` encoding before B15 rejection in `evaluate_pipeline` and document/enforce non-empty replay store entries.
3. Short-circuit or bound payload copies on blocked D3/D4 calls in Python/Go, and guard `n*2` capacity in Go `allocLifecycleTraces`.
4. Implement custom redacted `fmt::Debug` for `DiversityContribution` (redacting `counterparty_id`) and document/align `evaluate_diversity` in `sdk/contracts/contract.v0.json` and non-Rust bindings if promoted beyond PROVISIONAL.

---

### W4-AUD-016

- **Title:** Differential Fuzzer Limits Non-Overclaim Assertion to 3 of 7 Non-`VALID` Profiles and Omits Lexical JSON Cases; CI Uses Mutable Action Tags and Omits Native Sanitizers / `-I`
- **Severity:** LOW | **Confidence:** confirmed | **Category:** Testing Assurance / CI Hardening
- **Locations:** `tools/fuzz_differential.py:617-635`, `tools/fuzz_differential.py:714-717`, `.github/workflows/rust-ci.yml:140-235`

**Evidence:**
1. **Incomplete non-overclaim coverage (`tools/fuzz_differential.py:714-717`):**
   `if profile in ("P10-pipeline", "CR-COM-retention", "P11-diversity-confidence"):` asserts `status != "VALID"` for only 3 of the 7 non-`R0-arithmetic` profiles, omitting `P06-version-gate`, `P02-policy-binding`, `P02-freshness`, and `P05-lifecycle` (which also must never emit `VALID`).
2. **Missing adversarial lexical JSON mutations (`tools/fuzz_differential.py:617-635`):** Because every generated corpus file is serialized via `json.dumps(doc)`, the differential fuzzer never exercises raw lexical I-JSON edge cases (`-0`, duplicate keys, lone surrogates, `1e0` exponent-integer notation) or prototype-sensitive keys (`__proto__`, `constructor`, `toString`) across Python, Node, and Rust.
3. **CI hardening gaps (`.github/workflows/rust-ci.yml:140-235`):**
   - Actions are pinned to mutable major tags (`actions/checkout@v4`, `actions/setup-python@v5`, `actions/setup-node@v4`, `actions/cache@v4`, `actions/upload-artifact@v4`, `actions/download-artifact@v4`) rather than immutable commit SHAs.
   - Line 200 invokes `python3 -m unittest` without `-I` (inconsistent with all other `python3 -I` CI invocations).
   - Line 196 compiles `sdk/c/test_c_abi.c` against `target/debug` without `-fsanitize=address,undefined` (which would surface FFI UB and leaks).
   - Line 206 runs `go test -count=1 -v ./...` without `-race` or `GODEBUG=cgocheck=2`.

**Impact:** Reduced regression detection for non-overclaim bugs, lexical I-JSON divergences, FFI undefined behavior, cgo pointer-rule bugs, and supply-chain tag mutation in CI.

**Recommended Fix:**
1. Update `tools/fuzz_differential.py:714` to check `if profile != "R0-arithmetic":` for `status != "VALID"`, and add explicit raw-string lexical I-JSON and `__proto__`/`constructor` fuzz cases.
2. In `.github/workflows/rust-ci.yml`, add `-I` to line 200, enable `GODEBUG=cgocheck=2` and `-race` in Go SDK tests, add an ASan/UBSan run of `test_c_abi.c` (plus a release-mode FFI test pass), and pin GitHub Actions to full 40-character commit SHAs.

---

## 5. Verified Clean Areas

The following Wave 4 properties and controls were explicitly audited and confirmed clean:

1. **Constant-Time Hygiene (`experimental/cipherrep-comms`):**
   - Inspected x86_64 assembly across `-C opt-level=0`, `-C opt-level=s`, and `--release`: **0** `div`, `idiv`, `divss`, `divsd`, `divps`, `divpd` instructions in any `cipherrep_comms::*` function.
   - Every `bcmp`/`memcmp` call in `snapshot.rs`, `queue.rs`, and `retention.rs` compares only public domain labels (`VAULT_SNAPSHOT_DOMAIN`, `EVIDENCE_SNAPSHOT_DOMAIN`), B-tree keys (`MessageId`, DH public keys), sender IDs, or non-secret evidence metadata — never secret keys, plaintexts, or MAC/AEAD tags.
2. **Zeroize Survival Under `--release` (`experimental/cipherrep-comms`):**
   - Verified zero instances of `OPTIMIZED_AWAY_ZEROIZE`: `SecretKey`, `PlaintextBuf`, `StoredMessage`, `DecryptedVaultRecord`, `VaultCompartment`, `OfflineQueue`, `XChaCha20Poly1305`, `Aes256Gcm`, `Poly1305`, `GHash`, and `Polyval` all retain volatile byte stores and/or `asm sideeffect` compiler barriers in `--release` LLVM IR and assembly.
3. **Snapshot Wire Parsing & AAD Completeness (`experimental/cipherrep-comms/src/snapshot.rs`):**
   - `parse_snapshot_wire` validates `total_len`, header magic/version, and exact slice length bounds before copying bytes — zero pre-tag untrusted-count `Vec::with_capacity` OOM vulnerabilities.
   - `build_snapshot_aad` binds domain label, protocol version, suite wire ID, generation, and `record_count` unambiguously (length-prefixed/fixed-width), and `import_snapshot` enforces cross-compartment domain separation (`SnapshotDomainMismatch`), generation rollback rejection (`SnapshotRollbackRejected`), and evidence ledger record-count monotonicity (`EvidenceImmutabilityViolation`).
4. **`P11-diversity-confidence` Cross-Evaluator Parity & Refapp Privacy Redaction:**
   - Python (`tools/check_fixtures.py`), Node (`tools/check_fixtures.mjs`), Rust conformance (`crates/cipherrep-conformance`), and Rust SDK (`crates/cipherrep-sdk`) agree 100% across all 166 checked-in fixtures (including all 22 `diversity` fixtures).
   - Node uses `new Map()`, Python uses `dict`, and Rust uses `BTreeMap<&str, u64>` — all immune to `__proto__`/`constructor`/`toString` prototype pollution.
   - All four evaluators enforce `encoding > native-provenance eligibility > threshold policy_mismatch` precedence, count unfavorable/zero ratings (`0..=100`), avoid integer overflow, and never emit `Status::Valid`.
   - `crates/cipherrep-refapp/src/runner.rs:407-425` redacts `counterparty_id` and omits exact `(U, R_k, D, T)` counts from `MockEnvelope.summary` (emitting only `contribution_count` and policy thresholds).
5. **Go & Python FFI Allocation/Keepalive Safety:**
   - Go `allocCrStr`, `allocCrStrArray`, and `allocLifecycleTraces` properly roll back all partial C allocations on error paths with zero leaks.
   - Python `free_buffer` and `consume_utf8_buffer` clear `CrBuffer.data` in place (Wave 2 `AUD-001` double-free remains fixed), and `evaluate_pipeline` keeps all `ctypes` backing buffers alive in `keepalive` until after `cr_evaluate_pipeline` returns.
   - `cr_evaluate_pipeline` and `cr_evaluate_retention` both include explicit defense-in-depth guards rejecting `VerifierStatus::Valid` (`CR_ERR_INTERNAL_PANIC`).
6. **Web Studio XSS Hygiene, Path Traversal, & Branding (`apps/refapp-web`):**
   - Zero `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, or `eval` sinks anywhere in `apps/refapp-web/`.
   - Encoded path traversal (`..`, `%2e%2e`, `%2f`, `%5c`, double-encoding, NUL bytes) is blocked before filesystem access in `server.mjs`.
   - `STRICT_CSP` and `META_CSP` remain restrictive (`default-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`), and CDL branding files remain intact.

---

## 6. Explicit Audit Limitations

1. **Static Compiler Analysis Only (No Hardware Timing Measurements):** Constant-time verification in Track 2 inspected x86_64 assembly and LLVM IR statically across `-C opt-level=0`, `-C opt-level=s`, and `--release`; no statistical timing tests (e.g., `dudect`) or microarchitectural cache/power side-channel measurements were executed.
2. **Compiler-Level Zeroization Boundaries:** Static LLVM IR/ASM analysis detects stack allocas, register spills in inspected functions, and dropped zeroization, but cannot guarantee elimination of secrets from OS swap, core dumps, allocator free-list metadata, or hardware SIMD/scalar registers across arbitrary caller frames.
3. **No Dynamic Sanitizer / Miri Execution on FFI:** Track 1 FFI findings (`W4-AUD-004`, `W4-AUD-005`) were established via source-level soundness audit against Rust's validity/aliasing model and C11 ABI rules; Miri, ASan/UBSan, and Valgrind were not run on the native C/Python/Go test harnesses during this read-only audit.
4. **JSON Schema Validator Environment Dependency:** `tools/validate_schemas.py` could not run in this audit VM because the optional `jsonschema` Python package is not installed; JSON Schema compliance for `P11-diversity-confidence.input.schema.json` was verified manually against all four evaluators and `spec/relationship-diversity-confidence.md`.
5. **Pre-External Internal Review:** This assessment does not replace an external human cryptographic audit, formal verification of future `D1`–`D5` circuit/signature implementations, or browser penetration testing against live deployment infrastructure.

---

## 7. Wave 4 Remediation & Requalification Addendum

All 16 findings from this report (`W4-AUD-001` through `W4-AUD-016` — 0 CRITICAL, 9 HIGH, 5 MEDIUM, 2 LOW) were remediated TDD-first across three isolated lanes (`dbd515b`, `9f0b21a`, `c1805c3`) and requalified on `dev/wave4-protocol-sdk-apps-qual`. The remediation of `W4-AUD-001` turned out to be incomplete and was completed afterwards; see its row.

| ID | Severity | Wave 4 Status | Remediation Summary & Verification Evidence |
| --- | --- | --- | --- |
| `W4-AUD-001` | HIGH | **PARTIAL IN WAVE 4; COMPLETED LATER** | Wave 4 persisted `storage_counter` inside authenticated vault snapshot payloads and restored it monotonically (`max(current, snapshot)`) in `experimental/cipherrep-comms/src/snapshot.rs`, verified by `import_snapshot_preserves_storage_counter_preventing_key_nonce_reuse_across_restarts` and `transactional_restore_preserves_monotonic_max_storage_counter`. A later internal review found that this did not cover messages stored after the export, repeated restores of one snapshot, or a new vault under the same `storage_key`, where the counter could still repeat. The follow-up change mixes a random 256-bit salt per `VaultCompartment` instance into the key and nonce derivation. Verified by `vaults_sharing_a_storage_key_never_share_message_keys_or_nonces`. |
| `W4-AUD-002` | HIGH | **RESOLVED** | Added `sent_at: u64` to `AadContext::to_canonical_bytes()`, `RatchetHeader`, and `StaticPskMessage`; bound explicitly on encrypt/decrypt; enforced `envelope.sent_at == payload.sent_at()` in `OfflineQueue::enqueue`; recomputed OpenSSL-verified KATs. Verified by `tampering_sent_at_fails_aead_and_preserves_session_state` and `offline_queue_rejects_mismatched_sent_at_and_blocks_expiry_bypass`. |
| `W4-AUD-003` | HIGH | **RESOLVED (UPSTREAM CAVEAT DOCUMENTED)** | Refactored `derive_snapshot_key_into` / `derive_storage_entry_key_and_nonce_into` to out-parameters (0 `Result<SecretKey, _>` `sret` copies), heap-pinned `VaultCompartment.storage_master_key` in `Box<SecretKey>`, and constructed `Box<StoredMessage>` in place before deriving secrets. Verified in `--release` LLVM IR; residual upstream RustCrypto `hkdf 0.12.4` / `sha2 0.10.9` 80-byte internal stack state documented in `experimental/cipherrep-comms/SECURITY_STATUS.md`. |
| `W4-AUD-004` | HIGH | **RESOLVED** | Eliminated `&mut T` / `&T` over uninitialized C caller out-structs and foreign `bool` bytes in `crates/cipherrep-ffi/src/lib.rs` (raw pointer `addr_of_mut!` field writes + `u8` ABI flags rejecting `> 1`). Verified with `0xAA`-poisoned C structs under `-fsanitize=address,undefined` and Rust unit tests. |
| `W4-AUD-005` | HIGH | **RESOLVED** | Enforced aggregate lifecycle event cap `<= max_list_length`, non-zero per-element byte budgets prior to `Vec::with_capacity`, per-element `struct_size` checks in `checked_struct_array`, and pre-scan scalar bounds in `cr_init`. Verified by `w4_aud_005_quadratic_empty_events_and_cr_init_budget_rejected`. |
| `W4-AUD-006` | HIGH | **RESOLVED** | Added closed key allowlists, required `operation` and explicit `status`, strict `*_gate` vocabularies, depth-1 batch limit, non-empty `scenarios`, and recursive nested anti-overclaim scans in `crates/cipherrep-refapp/src/envelope.rs`. Verified by `verify_mock_bundle_and_safety_guard_reject_all_w4_aud_006_bypasses`. |
| `W4-AUD-007` | HIGH | **RESOLVED** | Migrated Panel 7 `validateMockBundle` to `parseStrictIJson`, enforced mandatory `item.envelope` checks, rejected non-array/empty `results`/`scenarios`, enforced strict `*_gate` enums, and added recursive `scanNestedAntiOverclaim`. Verified by Node regression tests in `apps/refapp-web/tests/web-studio.test.mjs`. |
| `W4-AUD-008` | HIGH | **RESOLVED** | Translated passing verdicts in `apps/refapp-web/src/sdk-bridge.mjs` (`conformanceRun`, `evaluatePipeline`, `evaluateRetention`) to `status: null` + dedicated gate fields while keeping raw fixture comparison tuples non-enumerable. Verified all 166 fixtures, pipeline/retention calls, and 25 scenarios pass `validateMockBundle` with 0 violations. |
| `W4-AUD-009` | HIGH | **RESOLVED** | Restricted `_is_cfg_test` to `cfg(test)`/`cfg(all(..., test, ...))` only, normalized `r#` raw identifiers, decoded `\xNN`/`\u{...}` fail-closed in `decode_rust_string`, and expanded S2 capability rules in `tools/check_module_boundaries.py`. Verified by 39/39 boundary tests. |
| `W4-AUD-010` | MEDIUM | **RESOLVED** | Added per-envelope ciphertext cap and `max_total_bytes` (`DEFAULT_MAX_QUEUE_BYTES = 64 MiB`), removed `Clone`, and implemented `Drop` + `ZeroizeOnDrop` on `QueuedEnvelope`/`QueuedPayload` in `experimental/cipherrep-comms/src/queue.rs`. |
| `W4-AUD-011` | MEDIUM | **RESOLVED** | Required `export_now: u64` in `export_snapshot` (skipping expired entries before decryption), filtered expired decoded records before re-sealing on import/restore, and implemented dual-suite `XChaCha20-Poly1305` / `AES-256-GCM` snapshot dispatch failing closed on `StaticPsk`. |
| `W4-AUD-012` | MEDIUM | **RESOLVED** | Enforced `lstat` symlink rejection, `canonicalDir === dirCandidate`, and post-realpath `SCHEMA_DIR` exclusion in `apps/refapp-web/server.mjs`; migrated catalog listing to async mtime-cached I/O with per-file `try/catch`. |
| `W4-AUD-013` | MEDIUM | **RESOLVED** | Added Unix parent-dir `sync_all()`, SplitMix64 128-bit temp suffixes with 1024 retries, and bounded regular-file readers (`DEFAULT_MAX_INPUT_BYTES`) across `crates/cipherrep-refapp`. |
| `W4-AUD-014` | MEDIUM | **RESOLVED** | Inspected `[target.<cfg>.{dependencies,dev-dependencies,build-dependencies}]`, supported multiline `members = [...]`, and rejected symlinks before copying in `tools/check_isolated_modules.py` (10/10 tests). |
| `W4-AUD-015` | LOW | **RESOLVED** | Rejected non-zero `policy_ttl` under `NO_EXPIRY` across C/Python/Go, validated empty `seen_challenges` and `ratings` before `B15` in `evaluate_pipeline`, guarded Go `n*2` overflow, skipped pre-FFI copies on blocked D3/D4 ops, and redacted `counterparty_id` in `DiversityContribution::fmt`. |
| `W4-AUD-016` | LOW | **RESOLVED** | Extended `status != "VALID"` invariant to all 7 non-R0 profiles and added lexical I-JSON / `__proto__` fuzzing in `tools/fuzz_differential.py`; hardened `rust-ci.yml` `native-sdks` with `python3 -I`, `GOEXPERIMENT=cgocheck2 go test -race`, and ASan/UBSan C11 ABI checks (first-party `@v4`/`@v5` allowlist retained per `tools/check_workflows.py`). |

