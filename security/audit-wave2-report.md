# CipherRep Wave 2 Independent Security & Spec-to-Code Compliance Audit Report

**Status:** Independent automated/static/compiler-backed security audit (internal pre-external-review assessment)
**Audit Baseline Commit:** `f1ea627a46fb749e7a785bd2bdbdc3b213e56cb3`
**Audit Branch:** `dev/security-audit-wave2`
**Date:** 2026-12-17
**Methodology:** Trail of Bits `spec-to-code-compliance`, `constant-time-analysis`, `zeroize-audit`, `property-based-testing` review, and `audit-prep-assistant` readiness assessment.

> [!IMPORTANT]
> This report documents an internal automated and compiler-assisted security audit performed prior to external human cryptographic review. It is **not** an external third-party audit, does **not** certify production readiness, and does **not** override open blocking cryptographic decisions `D1`–`D5` or the experimental status of `experimental/cipherrep-comms/`.

---

## 1. Executive Summary

An independent, read-only audit of the CipherRep workspace (`crates/*`, `sdk/*`, `tools/check_fixtures.{py,mjs}`, `apps/refapp-web/`, and `experimental/cipherrep-comms/`) against all authoritative specifications (`spec/*.md`, `spec/schemas/**/*.json`, `sdk/contracts/contract.v0.json`, `sdk/contracts/targets/*.md`, `docs/reference-app/*.md`, and `CDL-BRANDING.md`) identified **20 concrete findings**:

| Severity | Confirmed | Likely | Needs Review | Total |
| --- | ---: | ---: | ---: | ---: |
| **CRITICAL** | 1 | 0 | 0 | **1** |
| **HIGH** | 9 | 0 | 0 | **9** |
| **MEDIUM** | 7 | 0 | 0 | **7** |
| **LOW** | 3 | 0 | 0 | **3** |
| **Total** | **20** | **0** | **0** | **20** |

### Highest-Priority Findings Requiring Immediate Wave 3 Remediation

1. **AUD-001 (CRITICAL — Python FFI Double-Free):** `lifecycle_apply_event` and `conformance_run` in `sdk/python/cipherrep/__init__.py` double-free `CrBuffer` heap allocations on any exception after `consume_utf8_buffer` executes.
2. **AUD-002 (HIGH — Ratchet Header Tampering):** `RatchetHeader.prev_chain_len` is excluded from `AadContext::to_canonical_bytes()`, enabling an active MITM to trigger silent message loss or skipped-key eviction DoS without breaking AEAD authentication.
3. **AUD-003 (HIGH — Unwiped `BTreeMap` Secret Copies):** `VaultCompartment::messages` and `FsSession::skipped_keys` store secret keys and nonces inline in B-tree heap nodes; `BTreeMap::remove` and node rebalancing (`bulk_steal_left/right`, `merge_tracking_child_edge`) leave unzeroized copies in heap nodes and stack allocas.
4. **AUD-004 (HIGH — Unwiped Transitive Crypto Primitives):** `experimental/cipherrep-comms/Cargo.toml` does not enable `zeroize` on `aes`, `ghash`, `polyval`, or `poly1305`, and `hkdf 0.12.4`/`hmac 0.12.1` lack `Zeroize`/`Drop` support, leaving AES-256 round keys (960 B), Poly1305 state (736 B), GHASH/POLYVAL `H`, and HKDF/HMAC states (>448 B) unzeroized on the stack.
5. **AUD-005 (HIGH — OTP Pad Leak on Error Path):** `OtpPad::new` drops `pad_material` without zeroizing when `mac_key.is_all_zero()` rejects construction.
6. **AUD-006 (HIGH — Embedded NUL Identifier Binding Bypass):** C ABI, Python, and Go bindings truncate opaque identifiers at `\x00`; empirically confirmed that `check_policy_binding` returns `CONTINUE` for `"market-trade-v1\x00spoofed"` against `"market-trade-v1"`.
7. **AUD-007 (HIGH — FFI Pointer Soundness & Pre-Limit Allocations):** `crates/cipherrep-ffi/src/lib.rs` creates Rust references before checking `struct_size`, omits alignment/`isize::MAX` guards on `slice::from_raw_parts`, allocates heap buffers before checking `max_input_bytes`/`max_list_length`, and never bounds `seen_challenges`.
8. **AUD-008 (HIGH — Non-Overclaim Bypass in Pipeline):** `check_noncrypto_pipeline` returns `Status::Valid` verbatim if any `lifecycle_gates` item carries `Status::Valid`, contradicting its non-overclaim invariant.
9. **AUD-009 (HIGH — `sdk/wasm-ts` Stack Overflow & Contract Divergence):** Pure JS reimplementation (zero WASM) throws uncaught `RangeError: Maximum call stack size exceeded` on deeply nested JSON within `maxInputBytes` and diverges from Rust on `-0` and UTF-16 length checks.
10. **AUD-010 (HIGH — Cross-Evaluator Spec Parity Bugs):** Four concrete divergences across `tools/check_fixtures.{py,mjs}`, Rust `cipherrep-conformance`/`cipherrep-sdk`, and JSON schemas (`exp < iat`, initial states accepted as events, optional vs required `message.critical`, lone surrogates/`-0`).

### Verified Clean Areas (Summary)

- **Core Arithmetic (`cipherrep-reputation`):** Exact cross-multiplication via `i128`, overflow-free across all `[0, 100]` inputs and `i64` bounds; matches `spec/reputation-arithmetic-v0.md`.
- **D3/D4 Crypto Fail-Closed Gates:** `verify_presentation` and `validate_credential` consistently fail closed with `BLOCKED_CRYPTO_UNDECIDED` (`blocked_by: ["D3", "D4"]`) across Rust, C ABI, Python, Go, and WASM-TS.
- **Constant-Time Verification (`experimental/cipherrep-comms`):** Zero `div`/`idiv` instructions in any `cipherrep_comms::*` function at `O1`/`O2`/`O3`/`Os`/`release`; `SecretKey::is_all_zero`, `SecretKey::ct_eq`, `PlaintextBuf::ct_eq`, `OtpPad::decrypt` MAC check, and `unpad_checked` padding-validation loop compile to branchless `subtle::black_box` logic.
- **No Optimized-Away Zeroize (`experimental/cipherrep-comms`):** All crate-owned `Zeroize` implementations (`SecretKey`, `PlaintextBuf`, `OtpPad`, `StoredMessage`, `SkippedKeyEntry`, `FsSession`) retain volatile stores / compiler barriers across `O0`, `O1`, `O2`, `O3`, `Os`, and `--release`.
- **Web App Branding & XSS Hygiene (`apps/refapp-web`):** Byte-identical CDL mark (`8b2dc2e2ae48bd667cf089bf8bd3155d8588dcdf`) and shared CSS, zero `innerHTML`/`eval` sinks, zero external runtime resource loads.

---

## 2. Scope, Target Commit & Methodology

### 2.1 In-Scope Artifacts

| Area | Repository Paths | Authoritative Specs / Contracts |
| --- | --- | --- |
| Core Rust workspace | `crates/cipherrep-{types,reputation,lifecycle,verifier,conformance,sdk,ffi}/` | `spec/*.md`, `spec/schemas/**/*.json`, `sdk/contracts/contract.v0.json` |
| Multi-language SDKs | `sdk/c/`, `sdk/python/cipherrep/`, `sdk/go/cipherrep/`, `sdk/wasm-ts/`, `sdk/evm/` | `sdk/contracts/contract.v0.json`, `sdk/contracts/targets/*.md` |
| Conformance evaluators | `tools/check_fixtures.py`, `tools/check_fixtures.mjs`, `crates/cipherrep-conformance/` | `spec/*.md`, `spec/schemas/profiles/*.json`, `spec/schemas/registry/*.json` |
| Reference web app | `apps/refapp-web/` | `docs/reference-app/architecture.md`, `docs/reference-app/privacy-and-data-handling.md`, `CDL-BRANDING.md` |
| Experimental comms | `experimental/cipherrep-comms/` | `experimental/cipherrep-comms/SECURITY_STATUS.md`, `spec/lifecycle-contracts.md` |

### 2.2 Verification & Compiler Analysis Executed

- **Static & conformance validators:** `tools/validate_docs.py`, `tools/validate_manifests.py`, `tools/validate_sdk_contracts.py`, `tools/check_module_boundaries.py`, `tools/check_licenses.py`, `tools/check_workflows.py`, `tools/check_fixtures.py`, `tools/check_fixtures.mjs`, `tools/compare_evaluators.py`, `tools/selftest_evaluators.py`, `tools/check_refapp_scenarios.py`, `tools/check_mermaid.py`.
- **Lint & test suites:** `cargo clippy --workspace --all-targets --locked` (0 warnings), `cargo test --workspace --locked` (111 tests passed), `cargo clippy --all-targets --all-features --locked` in `experimental/cipherrep-comms` (0 warnings), `cargo test --all-features --locked` in `experimental/cipherrep-comms` (36 tests passed), `node --test sdk/wasm-ts/test/sdk.test.mjs` (9 passed), `node --test apps/refapp-web/tests/web-studio.test.mjs` (6 passed), `sdk/c/test_c_abi.c` (pass, `-Wall -Wextra -Werror`), `sdk/python/cipherrep/test_sdk.py` (8 passed), `go vet ./...` & `go test ./...` in `sdk/go/cipherrep` (5 passed).
- **Multi-optimization compiler analysis (`experimental/cipherrep-comms`):** Emitted x86_64 assembly (`--emit=asm`) and LLVM IR (`--emit=llvm-ir`) at `-C opt-level=0`, `1`, `2`, `3`, `s`, and `--release` (with `--all-features --locked -C codegen-units=1 -C overflow-checks=true`), inspecting every secret-handling function for division instructions, secret-dependent branches, non-constant-time memory comparisons, volatile zeroization survival, stack allocas, and transitive drop glue.
- **Empirical reproducers:** Executed read-only probes verifying Python NUL-byte identifier truncation, Python lone-surrogate `UnicodeEncodeError`, `sdk/wasm-ts` deep-JSON `RangeError`, `sdk/wasm-ts` `-0` acceptance, and `apps/refapp-web/server.mjs` HTTP exposure of `/server.mjs` and `/tests/web-studio.test.mjs`.

---

## 3. Prioritized Findings Summary

| ID | Severity | Confidence | Category | Location | Short Title |
| --- | --- | --- | --- | --- | --- |
| [AUD-001](#aud-001) | CRITICAL | confirmed | Memory Safety / FFI | `sdk/python/cipherrep/__init__.py:531-537,605-620` | Heap double-free in Python SDK `consume_utf8_buffer` error path |
| [AUD-002](#aud-002) | HIGH | confirmed | Cryptographic Protocol | `experimental/cipherrep-comms/src/ratchet.rs:134,462-473,630-672` | Unauthenticated `prev_chain_len` enables silent message loss / skipped-key DoS |
| [AUD-003](#aud-003) | HIGH | confirmed | Zeroization (`SECRET_COPY`) | `experimental/cipherrep-comms/src/retention.rs:334,422-498`; `ratchet.rs:295,553-749` | Unwiped heap key copies in `BTreeMap` nodes on removal and rebalancing |
| [AUD-004](#aud-004) | HIGH | confirmed | Zeroization (`MISSING_SOURCE_ZEROIZE`) | `experimental/cipherrep-comms/Cargo.toml:25-30`; `aead.rs`; `ratchet.rs`; `otp.rs` | Transitive crypto primitives (`aes`, `ghash`, `polyval`, `poly1305`, `hkdf`, `hmac`) leave key state unwiped |
| [AUD-005](#aud-005) | HIGH | confirmed | Zeroization (`MISSING_ON_ERROR_PATH`) | `experimental/cipherrep-comms/src/otp.rs:61-67` | `OtpPad::new` drops `pad_material` unzeroized when `mac_key` is all-zero |
| [AUD-006](#aud-006) | HIGH | confirmed | Spec Compliance / Bypass | `crates/cipherrep-ffi/src/lib.rs:228-266,429-431`; `sdk/python/`; `sdk/go/` | Embedded NUL truncation bypasses opaque identifier binding across C ABI / Python / Go |
| [AUD-007](#aud-007) | HIGH | confirmed | Memory Safety / FFI | `crates/cipherrep-ffi/src/lib.rs:228-800`; `sdk/go/cipherrep/cipherrep.go:353-740` | Pre-`struct_size` deref UB, unchecked `from_raw_parts`, pre-limit allocs, unbounded `seen_challenges`, Go cgo checks |
| [AUD-008](#aud-008) | HIGH | confirmed | Spec Compliance / Non-Overclaim | `crates/cipherrep-verifier/src/pipeline.rs:80,98-105` | `check_noncrypto_pipeline` leaks `Status::Valid` from `lifecycle_gates` |
| [AUD-009](#aud-009) | HIGH | confirmed | Spec Compliance / Availability | `sdk/wasm-ts/src/index.mjs:119-231,169-174,642` | Pure JS reimplementation crashes with `RangeError` on deep JSON and diverges on `-0` / UTF-16 length |
| [AUD-010](#aud-010) | HIGH | confirmed | Spec Compliance / Parity | `tools/check_fixtures.{py,mjs}`; `cipherrep-conformance/src/profiles.rs:99`; `sdk/conformance.rs:202` | Cross-evaluator divergences (`exp < iat`, initial states as events, P06 `critical`, surrogates/`-0`) |
| [AUD-011](#aud-011) | MEDIUM | confirmed | Zeroization (`SECRET_COPY`/`STACK_RETENTION`) | `experimental/cipherrep-comms/src/aead.rs:49-65,402-465`; `ratchet.rs`; `retention.rs:307` | By-value `[u8; 32]` key copies and unzeroized stack nonces across large stack frames |
| [AUD-012](#aud-012) | MEDIUM | confirmed | Zeroization (`PARTIAL_WIPE`) | `experimental/cipherrep-comms/src/aead.rs:316`; `ratchet.rs:156,250,946` | `Zeroizing<Vec<u8>>` leaves spare heap capacity (`len..capacity`) unzeroized |
| [AUD-013](#aud-013) | MEDIUM | confirmed | Cryptographic Protocol | `experimental/cipherrep-comms/src/ratchet.rs:1012-1065` | Self-reflection attack in `StaticPskSession::decrypt` (`sender_id == local_id` accepted) |
| [AUD-014](#aud-014) | MEDIUM | confirmed | Spec Compliance / Arithmetic | `experimental/cipherrep-comms/src/retention.rs:60,138,140,416-433` | `saturating_add` premature expiry at `u64::MAX`, `ttl_secs == 0` divergence, unchecked `mark_read` time |
| [AUD-015](#aud-015) | MEDIUM | confirmed | Spec Compliance / SDK Contract | `crates/cipherrep-sdk/`; `sdk/python/`; `sdk/go/`; `sdk/wasm-ts/` | `contract.v0.json` divergences (`evaluate_policy`, undecided `B15` machines, unsafe-int errors, env var, missing ops) |
| [AUD-016](#aud-016) | MEDIUM | confirmed | Reference App / Security | `apps/refapp-web/src/sdk-bridge.mjs`; `panels/verifier.mjs:112-178`; `server.mjs:84-93` | Refapp bypasses `sdk/wasm-ts`, self-replays first valid presentation, trims IDs, serves `/server.mjs` and tests |
| [AUD-017](#aud-017) | MEDIUM | confirmed | Availability DoS | `crates/cipherrep-sdk/src/json.rs:134`; `crates/cipherrep-conformance/src/json.rs:125` | Quadratic O(N^2) duplicate-key scan in strict JSON parsers |
| [AUD-018](#aud-018) | LOW | confirmed | Testing Assurance | `cipherrep-lifecycle/tests/model.rs:269-296`; `cipherrep-verifier/tests/property.rs:104-123`; `fuzz_parser.rs` | Assertion-free property tests and unexercised failure combinations |
| [AUD-019](#aud-019) | LOW | confirmed | Privacy / Debug Hygiene | `crates/cipherrep-sdk/src/types.rs:202,276` | Unredacted `#[derive(Debug)]` on `PresentationInput` and `PolicyDocument` raw byte vectors |
| [AUD-020](#aud-020) | LOW | confirmed | Constant-Time / Local Side Channel | `experimental/cipherrep-comms/src/aead.rs:351-354` | Post-authentication `unpad_checked` allocates/copies exact `plaintext_len` bytes |

---

## 4. Detailed Findings

### AUD-001

- **Title:** Heap Double-Free on Error Path in Python SDK Buffer Consumption
- **Severity:** CRITICAL | **Confidence:** confirmed | **Category:** Memory Safety / FFI
- **Locations:** `sdk/python/cipherrep/__init__.py:531-537`, `sdk/python/cipherrep/__init__.py:605-620`, `sdk/python/cipherrep/_ffi.py:267-273`

**Evidence:**
In `sdk/python/cipherrep/_ffi.py:267-273`, `consume_utf8_buffer` takes `CrBuffer` by value and unconditionally frees `buf` in its `finally` block without clearing `buf.data`:

```python
def consume_utf8_buffer(lib: ctypes.CDLL, buf: CrBuffer) -> str:
    try:
        if not buf.data or buf.len == 0:
            return ""
        raw = ctypes.string_at(buf.data, buf.len)
        return raw.decode("utf-8")
    finally:
        lib.cr_free_buffer(buf)
```

In `sdk/python/cipherrep/__init__.py:531-537` (`lifecycle_apply_event`) and `:605-620` (`conformance_run`), the caller wraps `consume_utf8_buffer` in `try ... except Exception:` and calls `lib.cr_free_buffer(out.final_state)` / `lib.cr_free_buffer(out.fixture_id)` / `lib.cr_free_buffer(out.profile)` / `lib.cr_free_buffer(out.detail)` again inside `except`:

```python
    try:
        fixture_id = consume_utf8_buffer(lib, out.fixture_id)
        profile = consume_utf8_buffer(lib, out.profile)
        detail = consume_utf8_buffer(lib, out.detail)
        ...
    except Exception:
        lib.cr_free_buffer(out.fixture_id)
        lib.cr_free_buffer(out.profile)
        lib.cr_free_buffer(out.detail)
        raise
```

If any decoding call fails (e.g., `UnicodeDecodeError`, `KeyError` in `_decode_error_code`, or `MemoryError`) after even one `consume_utf8_buffer` has run, the `except` handler passes the exact same non-null `(data, len, cap)` back to Rust `cr_free_buffer`, which reconstructs `Vec::from_raw_parts` and frees the allocation a second time.

**Impact:** Deterministic heap double-free undefined behavior inside the native allocator (process crash or exploitable heap corruption).

**Recommended Fix:** Clear `buf.data = None; buf.len = 0; buf.cap = 0` inside `consume_utf8_buffer` (or pass `ctypes.byref(buf)` / mutate the struct field directly before calling `lib.cr_free_buffer`) and check `if buf.data:` before freeing in error handlers so every `CrBuffer` is freed at most once.

---

### AUD-002

- **Title:** Unauthenticated `prev_chain_len` in `RatchetHeader` Allows Silent Message Loss and Skipped-Key Eviction DoS
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Cryptographic Protocol
- **Locations:** `experimental/cipherrep-comms/src/ratchet.rs:134`, `experimental/cipherrep-comms/src/ratchet.rs:462-473`, `experimental/cipherrep-comms/src/ratchet.rs:525-536`, `experimental/cipherrep-comms/src/ratchet.rs:630-672`, `experimental/cipherrep-comms/src/aead.rs:212-265`

**Evidence:**
`RatchetHeader` carries `pub prev_chain_len: u64` (`ratchet.rs:134`), which tells the receiver how many message keys to derive and cache from the old `recv_chain` before stepping the DH ratchet (`ratchet.rs:630-672`). However, `AadContext` (`aead.rs:212-265`) only binds `protocol_version`, `suite_id`, `conversation_id`, `sender_id`, `message_counter`, `dh_public_key`, and `retention_policy_canonical`. Neither `encrypt` (`ratchet.rs:462-473`) nor `decrypt` (`ratchet.rs:525-536`) includes `prev_chain_len` in the AEAD associated data.

**Impact:** An active MITM observing a Path-C DH-ratchet packet can modify `header.prev_chain_len` in transit without breaking AEAD authentication:
1. Setting `prev_chain_len = self.recv_counter` prevents the receiver from saving skipped keys for legitimately delayed in-flight packets from the previous epoch, permanently destroying decryptability of those messages.
2. Setting `prev_chain_len = self.recv_counter + MAX_SKIPPED_KEYS` forces the receiver to derive and insert 128 bogus skipped keys into `self.skipped_keys`, evicting all legitimate pending skipped keys from earlier epochs.

**Recommended Fix:** Add `pub prev_chain_len: Option<u64>` (or `u64` for ratcheted messages) to `AadContext`, serialize it length/tag-prefixed in `AadContext::to_canonical_bytes()`, and pass `Some(header.prev_chain_len)` in both `FsSession::encrypt` and `FsSession::decrypt`.

---

### AUD-003

- **Title:** Unwiped Heap Key Copies in `BTreeMap` Nodes on Eviction, Removal, and Rebalancing
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Zeroization (`SECRET_COPY`)
- **Locations:** `experimental/cipherrep-comms/src/retention.rs:334,422-424,445-447,496-498`; `experimental/cipherrep-comms/src/ratchet.rs:295,553-555,747-749`

**Evidence:**
Both `VaultCompartment::messages: BTreeMap<MessageId, StoredMessage>` (`retention.rs:334`) and `FsSession::skipped_keys: BTreeMap<([u8; 32], u64), SkippedKeyEntry>` (`ratchet.rs:295`) store `SecretKey` (`[u8; 32]`) and `nonce` (`Zeroizing<[u8; 24]>` / `Zeroizing<Vec<u8>>`) **inline** inside B-tree node value arrays (`[MaybeUninit<V>; 11]`).

When entries are removed or evicted (`retention.rs:422-424, 445-447, 496-498`; `ratchet.rs:553-555, 747-749`), `BTreeMap::remove` performs a bitwise `ptr::read` into a stack temporary and shifts/deallocates node storage without zeroizing the vacated B-tree node slot; calling `removed.zeroize()` afterward wipes only the stack copy.

Confirmed directly in `--release` LLVM IR (`--emit=llvm-ir`):
- `BTreeMap<([u8; 32], u64), SkippedKeyEntry>::remove`: `vol_stores=0`, `vol_memsets=0`, `zcalls=0`.
- `BTreeMap<MessageId, StoredMessage>::remove`: `vol_stores=0`, `vol_memsets=0`, `zcalls=0`.
- `BalancingContext<..., SkippedKeyEntry>::bulk_steal_left`, `bulk_steal_right`, and `merge_tracking_child_edge`: `vol_stores=0`, `zcalls=0` — every B-tree rebalance copies inline `SkippedKeyEntry` structs via `memcpy`/`memmove` leaving unzeroized copies in source slots.
- `FsSession::insert_skipped_entries`: allocates 11 distinct 64-byte stack copies (`%entry`, `%replaced`, `%value2.i`, `%v.i.i.i*`, `%_9.i.i.i`, `%_15.i*`, `%_21.i.i.i`) while volatile stores wipe only SROA stack bytes of `%evicted` (`%evicted.sroa.15..108`), leaving heap B-tree slots and insertion temporaries unwiped.

**Impact:** Violates forward secrecy (skipped message keys persist in freed/reused heap memory after eviction or decryption) and retention-purge guarantees (per-message vault keys persist in B-tree heap nodes after `purge_expired`).

**Recommended Fix:** Store boxed values (`BTreeMap<MessageId, Box<StoredMessage>>` and `BTreeMap<([u8; 32], u64), Box<SkippedKeyEntry>>`) so `BTreeMap` moves only an 8-byte pointer during insertion, balancing, and removal, and `zeroize()` + `Drop` runs directly on the stable heap allocation before deallocation.

---

### AUD-004

- **Title:** Missing Transitive `zeroize` Features Leave AES-256 Round Keys, GHASH/POLYVAL, Poly1305, HKDF PRK, and HMAC States Unzeroized
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Zeroization (`MISSING_SOURCE_ZEROIZE`)
- **Locations:** `experimental/cipherrep-comms/Cargo.toml:25-30`, `experimental/cipherrep-comms/src/aead.rs:416,466`, `experimental/cipherrep-comms/src/ratchet.rs:184,201,231,931`, `experimental/cipherrep-comms/src/retention.rs:299`, `experimental/cipherrep-comms/src/otp.rs:105,110`

**Evidence:**
Inspecting the resolved Cargo feature graph (`cargo tree -e features`), upstream crate sources, and `--release` LLVM IR proves:
1. `aes-gcm = { version = "0.10.3", features = ["zeroize"] }` enables `zeroize` **only** inside `aes-gcm 0.10.3` (wiping the 16-byte temporary `ghash_key` in `AesGcm::from`). It does **not** enable the optional `"zeroize"` feature on `aes 0.8.4`, `ghash 0.5.1`, or `polyval 0.6.2`.
2. In `--release` LLVM IR for `aead_encrypt` / `aead_decrypt` and `<AesGcm<Aes256, U12> as From<Aes256>>::from`:
   - `%cipher2 = alloca [992 x i8]` (`Aes256` expanded round keys + `GHash`), `%encrypt.i.i = alloca [240 x i8]` (AES-256 key schedule), and `%h_polyval.i` (16-byte POLYVAL subkey `H`) receive **0 volatile stores / 0 zeroing `memset`s** before `llvm.lifetime.end` (`aes::autodetect::Aes256::drop` only loads the CPU-feature atomic and returns).
3. `chacha20poly1305 0.10.1` enables `chacha20/zeroize` (confirmed: 17 volatile stores wiping `XChaChaCore` `[u32; 16]` state), but does **not** enable `poly1305/zeroize`. In `aead_encrypt`/`aead_decrypt` release IR, `%_5.i1.i.i12 = alloca [736 x i8]` (Poly1305 authenticator state `(r, h, pad)`) receives **0 zeroing writes**.
4. `hkdf 0.12.4`, `hmac 0.12.1`, and `sha2 0.10.9` have **no `Zeroize` or `Drop` implementation at all**. In `OtpPad::compute_mac` release IR, `%der_key.i.i` (64 B), `%digest.i.i` (40 B), `%opad_digest.i.i` (40 B), `%mac` (152 B), and `%_78` (152 B, `Hkdf<Sha256>`) — >448 bytes of key-derived HKDF/HMAC state — receive **0 volatile stores** (only `%msg_mac_key` [32 B] is wiped). The same unwiped `Hkdf<Sha256>` PRK state persists on the stack after `kdf_root_init`, `kdf_dh_ratchet`, `kdf_chain_step`, `StaticPskSession::derive_msg_key_and_nonce`, and `derive_storage_entry_key_and_nonce`.

**Impact:** Expanded symmetric round keys, authenticator subkeys, and HKDF pseudorandom keys derived from root/chain/master/MAC secrets remain in stack memory after every cryptographic operation, weakening forward secrecy and post-compromise memory hygiene.

**Recommended Fix:**
1. Add explicit direct feature unification in `experimental/cipherrep-comms/Cargo.toml`:
   `aes = { version = "0.8.4", features = ["zeroize"] }`, `ghash = { version = "0.5.1", features = ["zeroize"] }`, `polyval = { version = "0.6.2", features = ["zeroize"] }`, and `poly1305 = { version = "0.8.0", features = ["zeroize"] }`.
2. For `hkdf`/`hmac` (which lack upstream `Zeroize` in `0.12.x`), either migrate to zeroize-supporting KDF/HMAC implementations or explicitly document and wrap stack-allocated PRK/HMAC state with zeroizing primitives once RustCrypto `0.13`/alternative crates are available.

---

### AUD-005

- **Title:** One-Time Pad Material Leaked Unzeroized on Error Path in `OtpPad::new`
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Zeroization (`MISSING_ON_ERROR_PATH`)
- **Locations:** `experimental/cipherrep-comms/src/otp.rs:61-67`

**Evidence:**
`OtpPad::new` accepts `pad_material: Vec<u8>` by value and checks `mac_key.is_all_zero()` on line 65 before moving `pad_material` into `Self`:

```rust
    pub fn new(pad_material: Vec<u8>, mac_key: SecretKey) -> Result<Self, CommsError> {
        if pad_material.is_empty() {
            return Err(CommsError::EmptyInput);
        }
        if mac_key.is_all_zero() {
            return Err(CommsError::AllZeroKey);
        }
```

Confirmed in `--release` LLVM IR (`<cipherrep_comms::otp::OtpPad>::new`): the 32 `store volatile i8 0` instructions wipe only `mac_key`; on the `AllZeroKey` branch, `pad_material` is passed directly to `__rust_dealloc` with zero wiping of the heap allocation.

**Impact:** If a caller supplies a valid pre-distributed one-time pad with an invalid all-zero MAC key, the entire OTP pad buffer is returned to the allocator unzeroized.

**Recommended Fix:** Accept `mut pad_material: PlaintextBuf` (or wrap `pad_material` in a zeroizing guard that wipes `0..capacity` on drop immediately upon entry to `OtpPad::new`) so all error returns wipe full heap capacity before deallocation.

---

### AUD-006

- **Title:** Embedded NUL Truncation Bypasses Opaque Identifier Binding Across C ABI, Python, and Go SDKs
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Spec Compliance / Security Bypass
- **Locations:** `crates/cipherrep-ffi/src/lib.rs:228-266,429-431`; `sdk/python/cipherrep/_ffi.py:279`; `sdk/python/cipherrep/__init__.py:476-479,507,525-527`; `sdk/go/cipherrep/cipherrep.go:368,555-561,608,640-644`

**Evidence:**
`spec/identifiers-and-policy.md` mandates exact byte-for-byte comparison of opaque identifiers (`policy_id`, `domain_id`, `audience_id`, `suite_id`, `challenge_id`). Across the C ABI, strings are marshaled as NUL-terminated `*const c_char` and decoded with `CStr::from_ptr`. Neither Python (`str.encode("utf-8")` into `ctypes.c_char_p`) nor Go (`C.CString(s)`) rejects embedded `\x00` bytes.

Empirically confirmed against compiled `libcipherrep_ffi.so` via Python SDK:
```text
check_policy_binding(
    PresentedBinding(
        "market-trade-v1\x00spoofed",
        "marketplace.trade\x00evil",
        "suite-a\x00evil",
        "verifier-1\x00evil",
    )
)
-> VerificationResult(status=VerifierStatus.CONTINUE, reason=None, mock=True)
```
And for `check_freshness`:
```text
check_freshness(FreshnessPresentation(1000, 2000, 1450, "c-old\x00distinct"), 1500, ["c-old"])
-> VerificationResult(status=VerifierStatus.INVALID, reason=ErrorCode.REPLAYED_CHALLENGE, mock=True)
```
Additionally, `cr_policy_id` (`crates/cipherrep-ffi/src/lib.rs:429-431`) copies raw UTF-8 bytes of a JSON-loaded `policy_id` (which may contain `\u0000`) into a NUL-terminated C buffer, truncating the ID for C `strlen` callers.

**Impact:** Mismatched policy, domain, audience, and suite identifiers containing embedded NUL bytes silently pass policy binding as `CONTINUE` in Python and Go SDKs (where Rust `cipherrep-sdk` rejects them), and distinct challenge IDs sharing a pre-NUL prefix falsely collide as replays.

**Recommended Fix:**
1. Reject embedded `\x00` bytes with `INVALID_ENCODING` in Python (`_ffi.py`) and Go (`cipherrep.go`) before marshaling any NUL-terminated string, and reject `\x00` inside `PolicyDocument::policy_id` if exposed over NUL-terminated C ABI; or
2. Prefer passing explicit `(const uint8_t *ptr, size_t len)` byte slices across the v0.1 C ABI for all opaque identifiers.

---

### AUD-007

- **Title:** FFI Pointer Soundness Defects, Pre-Limit Heap Allocations, Unbounded `seen_challenges`, and Go cgo Pointer/OOM Gaps
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Memory Safety / FFI
- **Locations:** `crates/cipherrep-ffi/src/lib.rs:228-266,302-314,378,470,510,542,604-611,652-655,712,758,800`; `crates/cipherrep-sdk/src/lib.rs:565-596`; `sdk/go/cipherrep/cipherrep.go:353,365,498,716,740`

**Evidence:**
1. **Reference creation before `struct_size` check (UB):** `cr_init` (`:302`), `cr_check_policy_binding` (`:542`), `cr_check_freshness` (`:604`), `cr_lifecycle_apply_event` (`:652`), `cr_verify_presentation` (`:712`), `cr_validate_credential` (`:758`), and `cr_conformance_run` (`:800`) execute `unsafe { &*ptr }` or `unsafe { &mut *ptr }` **before** reading and validating `struct_size`. If an ABI caller passes a smaller struct from an older header, forming `&T` immediately violates Rust's `dereferenceable(size_of::<T>())` validity invariant.
2. **Unchecked `slice::from_raw_parts` preconditions:** `read_c_str_array` (`:228-266`), `cr_policy_load` (`:372`), `cr_evaluate_policy` (`:510`), and `cr_conformance_run` (`:810`) call `slice::from_raw_parts(ptr, len)` without verifying pointer alignment (`(ptr as usize) % align_of::<T>() == 0`) or `len.checked_mul(size_of::<T>()).is_some_and(|n| n <= isize::MAX as usize)`.
3. **Pre-limit heap allocation DoS:** `cr_policy_load:378` (`bytes.to_vec()`), `cr_negotiate_version:470` (`read_c_str_array` -> `Vec::with_capacity(count)`), and `cr_check_freshness:608` (`read_c_str_array`) copy caller buffers onto the Rust heap **before** checking `client.max_input_bytes()` or `client.max_list_length()`.
4. **Missing `seen_challenges` list-length limit:** `cr_check_freshness:608`, `crates/cipherrep-sdk/src/lib.rs:565-596`, and `sdk/wasm-ts/src/index.mjs` never enforce `seen_challenges.len() <= max_list_length`, allowing unbounded O(N) scans and memory growth.
5. **Go cgo defensive gaps (`sdk/go/cipherrep/cipherrep.go`):**
   - `:365`: `C.malloc(...)` return value is not checked for `nil` before `unsafe.Slice`.
   - `:353`: `C.int(buf.len)` truncates `size_t` to signed 32-bit `C.int` without bounds checking.
   - `:498`: `&buf[0]` is taken unconditionally after `needed` query without guarding `needed == 0`.
   - `:716, 740`: `VerifyPresentation` and `ValidateCredential` return `nil` error if C ever returned `CR_OK` (instead of failing closed on unexpected `CR_OK`).

**Impact:** Malformed C ABI callers can trigger Rust UB, allocator OOM aborts, or memory exhaustion bypassing configured `ResourceLimits`.

**Recommended Fix:**
1. Read `struct_size` via `ptr::read_unaligned(addr_of!((*raw).struct_size))` (after checking `raw` is non-null and aligned for `usize`) before forming `&T`/`&mut T`.
2. Add a helper `checked_slice<'a, T>(ptr, len)` verifying non-null, alignment, and `len * size_of::<T>() <= isize::MAX`.
3. Enforce `max_input_bytes` and `max_list_length` (including `seen_challenges.len()`) **before** any heap copy/allocation in both `cipherrep-ffi` and `cipherrep-sdk`.
4. Add nil, overflow, zero-length, and fail-closed `rc == CR_OK` guards in `sdk/go/cipherrep/cipherrep.go`.

---

### AUD-008

- **Title:** Non-Overclaim Invariant Bypass in `check_noncrypto_pipeline` Leaks `Status::Valid` from `lifecycle_gates`
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Spec Compliance / Non-Overclaim
- **Locations:** `crates/cipherrep-verifier/src/pipeline.rs:80`, `crates/cipherrep-verifier/src/pipeline.rs:98-105`

**Evidence:**
`pipeline.rs:80` explicitly states:
> `check_noncrypto_pipeline` returns `Outcome::new(Status::Continue, None)` and **NEVER emits `Status::Valid`**.

While `arithmetic_gate` (lines 107–111) explicitly rejects `Status::Valid` and maps it to `Outcome::invalid(Reason::InvalidEncoding)`, the `lifecycle_gates` loop (lines 98–105) returns any non-`Continue` gate verbatim:

```rust
    for gate in lifecycle_gates {
        if gate.status != Status::Continue {
            return gate;
        }
        if gate.reason.is_some() {
            return Outcome::invalid(Reason::InvalidEncoding);
        }
    }
```

If any caller supplies a `lifecycle_gates` entry with `Outcome { status: Status::Valid, reason: None }`, `check_noncrypto_pipeline` returns `Status::Valid` directly.

**Impact:** Violates the non-overclaim invariant (`spec/verifier-outcomes.md`, `security/security-invariants.md`) that non-cryptographic verification stages must never emit `VALID`.

**Recommended Fix:** Reject `Status::Valid` inside the `lifecycle_gates` loop (matching `arithmetic_gate`):
```rust
    for gate in lifecycle_gates {
        match (gate.status, gate.reason) {
            (Status::Continue, None) => {}
            (Status::Valid, _) | (Status::Continue, Some(_)) => {
                return Outcome::invalid(Reason::InvalidEncoding);
            }
            _ => return gate,
        }
    }
```

---

### AUD-009

- **Title:** `sdk/wasm-ts` Violates Thin-WASM Contract, Crashes with Uncaught `RangeError` on Deep JSON Nesting, and Diverges on `-0` and UTF-16 Limits
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Spec Compliance / Availability DoS
- **Locations:** `sdk/wasm-ts/src/index.mjs:119-231,169-174,642`; `sdk/contracts/targets/wasm-typescript.md:3`

**Evidence:**
1. **Contract violation:** `sdk/contracts/targets/wasm-typescript.md:3` requires: *"This target is a thin binding over the Rust core compiled to WebAssembly. It must not reimplement protocol semantics or cryptography in JavaScript."* `sdk/wasm-ts/src/index.mjs` is a 1,182-line pure JavaScript reimplementation with zero WebAssembly loading.
2. **Unbounded recursion stack overflow (empirically confirmed):** `parseStrictInternal` (`index.mjs:119-231`) parses arrays/objects recursively with no nesting depth counter. Passing `'['.repeat(20000) + ']'.repeat(20000)` (40 KiB, well under `maxInputBytes = 1 MiB`) to `loadPolicy`:
   ```text
   JS deep nesting threw: RangeError code= undefined msg= Maximum call stack size exceeded
   ```
   Rust `serde_json` rejects nesting >128 cleanly with `INVALID_ENCODING`.
3. **`-0` cross-language divergence (empirically confirmed):** `parseStrictInternal` (`index.mjs:169-174`) treats JSON `-0` as an exact integer (`parseStrictIJson('{"threshold":-0}')` returns `{ threshold: -0 }` with `Object.is(-0) === true`), whereas Rust `serde_json` parses `-0` via `visit_f64(-0.0)` and rejects it as `INVALID_ENCODING`.
4. **UTF-16 vs UTF-8 byte-length mismatch & lone surrogates:** `lifecycleApplyEvent` (`index.mjs:642`) checks `currentState.length > client.limits.maxInputBytes` (UTF-16 code units, up to 3x smaller than UTF-8 byte length), and non-JSON string inputs omit `hasLoneSurrogate()` validation.

**Impact:** Untrusted 40 KiB JSON inputs crash Node/browser verifiers with an unhandled `RangeError`, and edge-case inputs (`-0`, multi-byte UTF-8, lone surrogates) yield different verification outcomes than Rust.

**Recommended Fix:** Either replace the JS reimplementation with a real `wasm32` build of `cipherrep-sdk`, or (as an interim Wave 3 hardening) add a `MAX_JSON_DEPTH = 128` guard throwing `CipherRepError("INVALID_ENCODING")`, reject `"-0"` in `parseStrictInternal`, measure UTF-8 byte length via `TextEncoder`, and reject lone surrogates on all string APIs.

---

### AUD-010

- **Title:** Cross-Evaluator Divergences Between `tools/check_fixtures.{py,mjs}`, Rust `cipherrep-conformance`/`cipherrep-sdk`, and JSON Schemas
- **Severity:** HIGH | **Confidence:** confirmed | **Category:** Spec Compliance / Cross-Evaluator Parity
- **Locations:** `tools/check_fixtures.py:102-112,130-138,173`; `tools/check_fixtures.mjs:103-109,122-129,154`; `crates/cipherrep-conformance/src/profiles.rs:99`; `crates/cipherrep-sdk/src/conformance.rs:202`; `sdk/wasm-ts/src/index.mjs:1112`; `spec/schemas/profiles/P06-version-gate.input.schema.json:40`

**Evidence:**
Although all 144 existing fixtures pass, auditing edge cases outside the current fixture set uncovered four cross-evaluator semantic divergences:
1. **`P02-freshness` empty window (`expires_at == issued_at`):** `tools/check_fixtures.py:173` and `tools/check_fixtures.mjs:154` check `exp < iat` instead of `exp <= iat`, returning `STALE / EXPIRED_PRESENTATION` when `expires_at == issued_at`, whereas `crates/cipherrep-verifier/src/freshness.rs:33` and `P10-pipeline` return `INVALID / INVALID_ENCODING`.
2. **`P05-lifecycle` initial states accepted as events:** `tools/check_fixtures.py:130-138` and `tools/check_fixtures.mjs:122-129` compute the valid-event set as `states` (including initial states `"created"` / `"submitted"`), returning `INVALID_TRANSITION` instead of `INVALID_ENCODING` when an initial state name is supplied as an event — diverging from `spec/schemas/registry/state-machines.v0.json` and `cipherrep-lifecycle`, and breaking P10 encoding-error precedence.
3. **`P06-version-gate` required `message.critical` & validation order:** `spec/schemas/profiles/P06-version-gate.input.schema.json:40` marks `message.critical` as **required**, and `tools/check_fixtures.{py,mjs}` reject missing `critical`. However, Rust `profiles.rs:99`, `cipherrep-sdk/src/conformance.rs:202`, and `sdk/wasm-ts/src/index.mjs:1112` pass `absent_is_empty = true`, silently accepting omitted `message.critical`. Conversely, `tools/check_fixtures.py:102-112` and `.mjs:103-109` fail to type-check `local.major`, check `major` before validating `local.known_critical`, and accept `""` inside `critical`, `known_critical`, and `seen_challenges`.
4. **Lone surrogates and `-0`:** `tools/check_fixtures.{py,mjs}` rely on stdlib `json.loads` / `JSON.parse`, accepting lone UTF-16 surrogates (`"\uD800"`) and JSON `-0` that Rust rejects with `INVALID_ENCODING`.

**Impact:** Independent evaluators produce conflicting security verdicts on malformed boundary inputs, undermining the differential-oracle guarantee of the conformance suite.

**Recommended Fix:** Align all four evaluators (`check_fixtures.py`, `check_fixtures.mjs`, `cipherrep-conformance`, `cipherrep-sdk`, `sdk/wasm-ts`): use `exp <= iat`; validate lifecycle events against the explicit event vocabulary (excluding initial-only states); pass `absent_is_empty = false` for `message.critical` per schema; type-check `local.major` and reject empty identifier strings before version comparison; reject lone surrogates and `-0` in Python/JS evaluators; and add regression conformance fixtures covering all four edge cases.

---

### AUD-011

- **Title:** By-Value `[u8; 32]` Secret Transfers and Unzeroized Stack Nonces/Spills Across `cipherrep-comms`
- **Severity:** MEDIUM | **Confidence:** confirmed | **Category:** Zeroization (`SECRET_COPY` / `STACK_RETENTION`)
- **Locations:** `experimental/cipherrep-comms/src/aead.rs:49-65,402-415,452-465`; `experimental/cipherrep-comms/src/ratchet.rs:100,188,214-215,259-260,270,952`; `experimental/cipherrep-comms/src/retention.rs:307`

**Evidence:**
`SecretKey::from_bytes(bytes: [u8; 32])` (`aead.rs:49-65`) takes a raw `[u8; 32]` by value; callers repeatedly dereference `Zeroizing<[u8; 32]>` or `SharedSecret` into stack temporaries (`*buf`, `*okm`, `*shared.as_bytes()`, `*key_buf`) before wrapping. Similarly, `aead_encrypt` (`aead.rs:402-415`) and `aead_decrypt` (`aead.rs:452-465`) copy HKDF-derived nonces into unzeroized stack arrays `nonce_arr: [u8; 24]` / `[u8; 12]`.

Confirmed in `--release` assembly and LLVM IR:
- `aead_decrypt` allocates a 3,648-byte stack frame and `aead_encrypt` a 2,656-byte frame with `%xnonce = alloca [24 x i8]` unzeroized.
- `VaultCompartment::store_message` allocates a 1,336-byte frame with 12 `[32 x i8]` / `[24 x i8]` allocas; `FsSession::decrypt` allocates an 824-byte frame with 12 `[32 x i8]` / `[24 x i8]` allocas.
- `RatchetKeyPair::diffie_hellman_checked` copies `*shared.as_bytes()` by value onto stack (`3 × [32 x i8]` allocas).

**Impact:** Copies of session keys, DH shared secrets, and nonces persist in stack frames after functions return.

**Recommended Fix:** Provide in-place construction `SecretKey::try_new_with<F, E>(f: F) -> Result<Self, E>` (or heap-pinned `Box<Zeroizing<[u8; 32]>>`) so HKDF/DH writes directly into the final zeroizing buffer without intermediate by-value `[u8; 32]` copies, and wrap `nonce_arr` in `Zeroizing<[u8; N]>`.

---

### AUD-012

- **Title:** `Zeroizing<Vec<u8>>` Only Zeroizes `0..len` Leaving Spare Heap Capacity Unwiped
- **Severity:** MEDIUM | **Confidence:** confirmed | **Category:** Zeroization (`PARTIAL_WIPE`)
- **Locations:** `experimental/cipherrep-comms/src/aead.rs:316`; `experimental/cipherrep-comms/src/ratchet.rs:156,250,946`

**Evidence:**
`zeroize::Zeroize` for `Vec<u8>` overwrites only `0..self.len()`, leaving spare capacity (`len..capacity`) untouched. While `PlaintextBuf::zeroize` (`aead.rs:116-123`) and `StoredMessage::zeroize` (`retention.rs:193-204`) correctly wipe `spare_capacity_mut()`, `pad_to_block` (`aead.rs:316`) and HKDF nonce buffers (`ratchet.rs:156, 250, 946`) use plain `Zeroizing<Vec<u8>>`. Any reallocation or truncation of `Zeroizing<Vec<u8>>` leaves trailing bytes unzeroized in freed heap memory.

**Impact:** Partial wipe of padded plaintext buffers or derived nonces if vector capacity exceeds length.

**Recommended Fix:** Use fixed-size `Zeroizing<[u8; 24]>` (or an enum `NonceBuf { XChaCha(Zeroizing<[u8; 24]>), AesGcm(Zeroizing<[u8; 12]>) }`) for nonces, and return `PlaintextBuf` (with exact pre-allocated capacity + spare-capacity wipe) from `pad_to_block`.

---

### AUD-013

- **Title:** Self-Reflection Attack in `StaticPskSession::decrypt`
- **Severity:** MEDIUM | **Confidence:** confirmed | **Category:** Cryptographic Protocol
- **Locations:** `experimental/cipherrep-comms/src/ratchet.rs:1012-1065`

**Evidence:**
`StaticPskSession::decrypt` (`ratchet.rs:1012-1065`) checks `message.suite`, `message.counter >= self.next_recv_counter`, and AEAD authentication, but never checks `message.sender_id != self.local_id`. Because `derive_msg_key_and_nonce` uses `(self.psk, conversation_id, counter, sender_id)` symmetrically without separating send/receive directions, a participant's own outgoing `StaticPskMessage` decrypts cleanly if reflected back to the same participant.

**Impact:** An active MITM can reflect a node's own outgoing `StaticPskMessage` back to it, causing the node to accept its own message as an authentic peer message and advance `self.next_recv_counter` (potentially skipping legitimate peer counters).

**Recommended Fix:** Reject `message.sender_id == self.local_id` with `CommsError::InvalidHeader` (or `CommsError::UnauthorizedSender`) at the start of `StaticPskSession::decrypt`.

---

### AUD-014

- **Title:** Timestamp Saturation Bug (`u64::MAX`) and Spec Divergence in `experimental/cipherrep-comms/src/retention.rs`
- **Severity:** MEDIUM | **Confidence:** confirmed | **Category:** Spec Compliance / Arithmetic
- **Locations:** `experimental/cipherrep-comms/src/retention.rs:60,138,140,416-433`

**Evidence:**
1. **Premature expiry at `u64::MAX`:** `RetentionPolicy::is_expired` computes:
   ```rust
   Self::AfterSend { ttl_secs } => now >= sent_at.saturating_add(ttl_secs),
   Self::AfterRead { ttl_secs } => read_at.is_some_and(|first_read| now >= first_read.saturating_add(ttl_secs)),
   ```
   When `sent_at == u64::MAX` (or `sent_at > u64::MAX - ttl_secs`) and `now == u64::MAX`, `saturating_add` clamps to `u64::MAX`, making `now >= u64::MAX` evaluate to `true` and immediately expiring a message that has not elapsed `ttl_secs`.
2. **Spec divergence with `cipherrep-lifecycle`:** `retention.rs:60` rejects `ttl_secs == 0`, whereas `crates/cipherrep-lifecycle/src/retention.rs` and `CR-COM-retention` fixtures accept `ttl_seconds == 0` (immediate expiry).
3. **Unchecked timestamp monotonicity:** `VaultCompartment::mark_read` (`retention.rs:416-433`) records `read_at = Some(now)` without verifying `now >= entry.sent_at`.

**Impact:** Boundary timestamp saturation causes premature vault purge, and comms retention semantics diverge from the normative `CR-COM-retention` lifecycle contract.

**Recommended Fix:** Compute expiry in `u128` (`u128::from(now) >= u128::from(base) + u128::from(ttl_secs)`), validate `now >= entry.sent_at` in `mark_read`, and reconcile `ttl_secs == 0` policy with `crates/cipherrep-lifecycle/src/retention.rs` (or explicitly document the experimental restriction in `SECURITY_STATUS.md`).

---

### AUD-015

- **Title:** `sdk/contracts/contract.v0.json` Contradictions Across Rust, Python, Go, and WASM-TS SDKs
- **Severity:** MEDIUM | **Confidence:** confirmed | **Category:** Spec Compliance / SDK Contract
- **Locations:** `sdk/contracts/contract.v0.json:41,113-142,383-410`; `crates/cipherrep-sdk/src/lib.rs:186,462,572`; `crates/cipherrep-sdk/src/lifecycle.rs:71-137`; `crates/cipherrep-sdk/src/conformance.rs:15-160`; `sdk/python/cipherrep/_ffi.py:131`; `sdk/python/cipherrep/__init__.py:439,457,498`; `sdk/go/cipherrep/cipherrep.go:452,524,604`; `sdk/wasm-ts/src/index.mjs:616-627`

**Evidence:**
Cross-checking `sdk/contracts/contract.v0.json` and `sdk/contracts/targets/*.md` against implementations revealed six contract gaps:
1. **`evaluate_policy` signature & `Status::Valid` emission:** `contract.v0.json:113-142, 383-410` specifies `PolicyInput { policyId, audience, features } -> EvaluationResult { outcome, reason }`. Implementations instead accept `ratings: &[i64]` and return `VerificationResult { status: VALID, mock: true, authorizes_claim: false }`, conflicting with both the contract schema and `docs/reference-app/architecture.md` rule 6 (no mock gate should return `VALID`).
2. **Undecided `B15` state machines hardcoded:** `spec/schemas/registry/state-machines.v0.json:159-214` marks `snapshot` and `presentation` as `"status": "undecided"` (`edges: null`, decision `B15`). Both `crates/cipherrep-sdk/src/lifecycle.rs:71-137` and `sdk/wasm-ts/src/index.mjs:616-627` hardcode transition tables for both machines and omit `disputed`/`corrected` states listed in `spec/lifecycle-contracts.md:10`.
3. **Cross-SDK unsafe-integer handling divergence:** For integers outside `[-2^53 + 1, 2^53 - 1]` in `evaluate_policy`, `check_freshness`, and `negotiate_version`, Python (`__init__.py:439,457,498`) and Go (`cipherrep.go:452,524,604`) raise/return `INVALID_INPUT`, whereas Rust (`cipherrep-sdk/src/lib.rs:186,462,572`) and WASM-TS return `VerificationResult(INVALID, INVALID_ENCODING)` (for `evaluate_policy`/`check_freshness`) and `Err(INVALID_ENCODING)` (for `negotiate_version`).
4. **Python target contract violations:** `sdk/python/cipherrep/_ffi.py:131` reads `os.environ.get("CIPHERREP_FFI_LIB")`, contradicting `sdk/contracts/targets/python.md:53` (*"No environment variables or module-level state are read"*) and `contract.v0.json:41`; additionally, passing a lone surrogate string (e.g., `"\ud800"`) raises uncaught `UnicodeEncodeError` (empirically confirmed) instead of `CipherRepError(INVALID_ENCODING)`.
5. **`conformance_run` gaps in `cipherrep-sdk`:** `crates/cipherrep-sdk/src/conformance.rs` does not validate that `kind` matches `profile`, substitutes `"unnamed-fixture"` when `fixture_id` is absent, and does not enforce `handle.max_list_length` on fixture lists.
6. **FFI parity gap:** `evaluate_pipeline` and `evaluate_retention` exist in Rust `cipherrep-sdk` and `sdk/wasm-ts`, but are absent from `crates/cipherrep-ffi`, `sdk/c/cipherrep.h`, Python, and Go SDKs.

**Impact:** Cross-language consumers cannot rely on uniform error codes, state-machine boundaries, or operation availability across targets.

**Recommended Fix:** Reconcile `contract.v0.json` and `targets/python.md` with the implemented API (or update SDKs to match the contract), gate undecided `B15` machines behind explicit `UNSUPPORTED` / `BLOCKED` errors until `B15` is resolved, unify unsafe-integer error mapping across all targets, wrap Python `.encode("utf-8")` to raise `InvalidInputError(INVALID_ENCODING)`, enforce `max_list_length` + `kind`/`fixture_id` validation in `conformance_run`, and expose `evaluate_pipeline`/`evaluate_retention` via C ABI / Python / Go.

---

### AUD-016

- **Title:** `apps/refapp-web` Bypasses `sdk/wasm-ts`, Self-Replays First Valid Presentation, Trims Opaque IDs, and Serves Internal Files Over HTTP
- **Severity:** MEDIUM | **Confidence:** confirmed | **Category:** Reference App / Security & Compliance
- **Locations:** `apps/refapp-web/src/sdk-bridge.mjs:343-368,534,607,796-797`; `apps/refapp-web/src/panels/verifier.mjs:112-178`; `apps/refapp-web/server.mjs:84-93`

**Evidence:**
1. **Self-replay bug in Verifier panel (`verifier.mjs:138-178`):** When `recordChallenge` is checked, `check_freshness(..., challengeStore, recordOnContinue: true)` records `challenge_id` on `CONTINUE`, and immediately afterward line 156 calls `verify_presentation` passing `seen_challenges: challengeStore.list()` — causing the **very first valid presentation** to fail as `INVALID / REPLAYED_CHALLENGE` instead of reaching the D3/D4 fail-closed gate.
2. **Opaque identifier trimming (`verifier.mjs:112-174`):** Calls `.trim()` on `policy_id`, `domain_id`, `audience_id`, `suite_id`, and `challenge_id`, violating `spec/identifiers-and-policy.md:13` (no whitespace stripping).
3. **Standalone reimplementation bugs (`sdk-bridge.mjs`):** Does not import `sdk/wasm-ts`; uses raw `JSON.parse` (accepting duplicate keys, BOM, unsafe integers, lone surrogates); silently inserts hardcoded default fields when policy JSON omits fields (`:343-368`); uses `exp < iat` (`:534`); accepts initial lifecycle states as events (`:607`); coerces invalid retention `sentAt`/`ttlSeconds` to `0` (`:796-797`) without checking `now >= sentAt` or overflow.
4. **HTTP server exposes internals & omits CSP hardening (`server.mjs:84-93`):** Empirically confirmed via local HTTP request:
   - `GET /server.mjs` -> `200 OK` (3,827 bytes)
   - `GET /tests/web-studio.test.mjs` -> `200 OK` (13,764 bytes)
   Despite comment line 84 stating internals should not be served. `server.mjs` also lacks `fs.realpathSync` symlink confinement checks and omits `frame-ancestors 'none'; object-src 'none'` from `STRICT_CSP`.

**Impact:** Reference app demonstrates broken verifier replay behavior, diverges from SDK strict I-JSON and retention rules, and serves server/test source files over HTTP.

**Recommended Fix:**
1. Record the challenge in `ChallengeStore` **after** `verify_presentation` (or pass the pre-record snapshot to `verify_presentation`), and remove `.trim()` on opaque identifiers.
2. Delegate `sdk-bridge.mjs` directly to `sdk/wasm-ts/src/index.mjs` (eliminating duplicated parser/verifier logic).
3. Block `/server.mjs`, `/tests/*`, and dotfiles in `server.mjs` with `404`, enforce `realpathSync` confinement within `APP_ROOT`, and add `frame-ancestors 'none'; object-src 'none'` to `STRICT_CSP`.

---

### AUD-017

- **Title:** Quadratic O(N^2) Duplicate-Key Check in Strict JSON Parsers
- **Severity:** MEDIUM | **Confidence:** confirmed | **Category:** Availability DoS
- **Locations:** `crates/cipherrep-sdk/src/json.rs:134`; `crates/cipherrep-conformance/src/json.rs:125`

**Evidence:**
Both `crates/cipherrep-sdk/src/json.rs:134` (`entries.iter().any(|(k, _)| *k == key)`) and `crates/cipherrep-conformance/src/json.rs:125` (`members.iter().any(|(k, _)| *k == key)`) scan a `Vec<(String, Value)>` linearly for every key inserted into a JSON object.

**Impact:** A 1 MiB JSON object containing ~100,000 unique short keys (legal within default `max_input_bytes = 1 MiB`) triggers ~5 × 10^9 string comparisons, causing severe CPU exhaustion per request.

**Recommended Fix:** Track seen keys per object in a `BTreeSet<String>` or `HashSet<String>` (or store members in a `BTreeMap<String, StrictValue>` where `insert().is_some()` detects duplicates in O(log N)).

---

### AUD-018

- **Title:** Assertion-Free Property Tests and Unexercised Failure Combinations
- **Severity:** LOW | **Confidence:** confirmed | **Category:** Testing Assurance
- **Locations:** `crates/cipherrep-lifecycle/tests/model.rs:269-296`; `crates/cipherrep-verifier/tests/property.rs:104-123`; `crates/cipherrep-conformance/tests/fuzz_parser.rs:414-433,591-599`

**Evidence:**
1. `crates/cipherrep-lifecycle/tests/model.rs:269-296` (`random_token_streams_never_panic_and_decode_fails_closed`): discards the result (`let _ = impl_run(...)`) with zero assertions verifying that random junk tokens fail closed with `UNKNOWN_EVENT`. Additionally, `MessagingRetention` has no model test in `tests/model.rs`.
2. `crates/cipherrep-verifier/tests/property.rs:104-123` (`freshness_is_total_on_i64_edges`): discards the result (`let _ = check_freshness(...)`) without asserting `o.status != Status::Valid` or well-formed `(status, reason)` pairs.
3. `crates/cipherrep-conformance/tests/fuzz_parser.rs:414-433`: checks `o.status != Status::Valid` only on `p10_pipeline` and `cr_com_retention`, omitting `p06_version_gate`, `p02_policy_binding`, `p02_freshness`, and `p05_lifecycle`. In `:591-599`, `stress_p10_pipeline_precedence_and_non_overclaim_across_4000_cases` generates `fresh_future`, `fresh_expired`, and `fresh_stale` via mutually exclusive `if / else if`, never testing simultaneous freshness precedence (`NOT_YET_VALID` vs `EXPIRED_PRESENTATION` vs `STALE_SNAPSHOT`).

**Impact:** Regressions in fail-closed decoding, `Status::Valid` non-overclaim, or multi-violation freshness precedence can pass property tests undetected.

**Recommended Fix:** Add explicit assertions on outcomes in `model.rs` and `property.rs`, assert `!= Status::Valid` across all non-arithmetic profiles in `fuzz_parser.rs`, generate independent boolean flags for simultaneous freshness faults, and add a `MessagingRetention` reference model test.

---

### AUD-019

- **Title:** Unredacted `#[derive(Debug)]` on `PresentationInput` and `PolicyDocument` Raw Byte Vectors
- **Severity:** LOW | **Confidence:** confirmed | **Category:** Privacy / Debug Hygiene
- **Locations:** `crates/cipherrep-sdk/src/types.rs:202,276`

**Evidence:**
`OpaqueBytes` (`crates/cipherrep-sdk/src/types.rs`) implements a custom redacted `Debug` formatter (`OpaqueBytes([REDACTED; N bytes])`). By contrast, `PresentationInput` (`:202`, containing `challenge: Vec<u8>`) and `PolicyDocument` (`:276`, containing raw `document: Vec<u8>`) use `#[derive(Debug)]`, printing raw byte arrays if formatted into logs or panic messages.

**Impact:** Potential leakage of raw presentation challenges or policy payloads into application logs when callers debug-format SDK input structs.

**Recommended Fix:** Implement manual `fmt::Debug` on `PresentationInput` (redacting `challenge` byte contents, printing length only) and `PolicyDocument` (printing `policy_id` and byte length rather than full raw `document`).

---

### AUD-020

- **Title:** Post-Authentication `unpad_checked` Allocates and Copies Exact `plaintext_len` Bytes
- **Severity:** LOW | **Confidence:** confirmed | **Category:** Constant-Time / Local Side Channel
- **Locations:** `experimental/cipherrep-comms/src/aead.rs:351-354`

**Evidence:**
Release x86_64 assembly (`--emit=asm`, `--release`) confirms that `unpad_checked`'s length checks and padding-byte zero scan are 100% branchless via `subtle::black_box` (no padding oracle). After the single final validity branch (and only after AEAD authentication succeeds in `open_padded`), lines 406–420 of the emitted assembly execute `cmpl $0, 4(%rsp); je .LBB94_20`, allocate exactly `plaintext_len` bytes via `__rust_alloc`, and call `memcpy` of length `plaintext_len`.

**Impact:** Not exploitable as a remote network padding oracle (AEAD tag verification precedes `unpad_checked`), but a co-located microarchitectural/allocator observer could infer exact unpadded plaintext length inside the 256-byte padding bucket.

**Recommended Fix:** Document this explicitly as a known local-allocator side-channel trade-off of returning `PlaintextBuf(Vec<u8>)`, or retain fixed-bucket `PlaintextBuf` storage with a separate length field for callers requiring local length-hiding.

---

## 5. Constant-Time Analysis Summary (`experimental/cipherrep-comms`)

Compiled `experimental/cipherrep-comms` (`--all-features --locked --lib -C codegen-units=1 -C overflow-checks=true`) across six optimization profiles (`O0`, `O1`, `O2`, `O3`, `Os`, `--release`) on x86_64 Linux.

### 5.1 Division (`div`/`idiv`) & Memory Comparison (`memcmp`/`bcmp`) Triage

| Instruction / Call | Profiles Observed | Function(s) | Operand Dataflow | Verdict |
| --- | --- | --- | --- | --- |
| `divq` (1 site) | `O0` only | `alloc::vec::into_iter::IntoIter::size_hint` | Pointer difference divided by compile-time `size_of::<T>()` constant | **FALSE POSITIVE** (public type size) |
| `divq` (3 sites) | `O1`, `Os` only | `cipher::stream::SeekNum`, `slice::ChunksExactMut` | Public cipher block size / public slice length | **FALSE POSITIVE** (public length/constant) |
| `div` / `idiv` in `cipherrep_comms::*` | `O1`, `O2`, `O3`, `Os`, `release` | None (0 sites) | N/A | **CLEAN** |
| `memcmp` / `bcmp` (7 sites) | `O2`, `O3`, `release` | `CommSuite::from_id`; `BTreeMap`/`BTreeSet` key comparison (`seen_remote_dh_keys`, `skipped_keys` map key) | Public suite identifier strings and public X25519 remote DH public keys (`[u8; 32]`) | **FALSE POSITIVE** (public inputs only) |

### 5.2 Branch & Comparison Inspection of Secret-Handling Functions (`--release` Assembly)

| Function | Secret Inputs | Observed Release Assembly | Verdict |
| --- | --- | --- | --- |
| `SecretKey::is_all_zero` | `self.0: [u8; 32]` | 0 branches; 32-byte `cmpb $0` + `sete` + `subtle::black_box` + `andb` fold | **VERIFIED CONSTANT-TIME** |
| `SecretKey::ct_eq` | `self.0`, `other.0` (`[u8; 32]`) | 0 branches; 32-byte `cmpb` + `sete` + `subtle::black_box` + `andb` fold | **VERIFIED CONSTANT-TIME** |
| `PlaintextBuf::ct_eq` | `self.0`, `other.0` (slices) | Public length check, then branchless per-byte `cmpb` + `sete` + `subtle::black_box` + `andb` loop | **VERIFIED CONSTANT-TIME** (for equal lengths) |
| `OtpPad::decrypt` MAC check | 32-byte HMAC tag | Full 32-byte unrolled `cmpb` + `sete` + `subtle::black_box` + `andb` before single final pass/fail branch | **VERIFIED CONSTANT-TIME** |
| `aead::unpad_checked` | Decrypted padded plaintext | Validation loop is 100% branchless (`subtle::black_box`); single post-AEAD verdict branch; post-auth `alloc`/`memcpy` uses exact `plaintext_len` | **VALIDATION CT**; see [AUD-020](#aud-020) |
| `RatchetKeyPair::diffie_hellman_checked` | X25519 scalar & shared secret | Delegates to `x25519-dalek` + constant-time `SecretKey::is_all_zero()` | **VERIFIED CONSTANT-TIME** (crate boundary; relies on `curve25519-dalek`) |

---

## 6. Zeroization Audit Inventory (`experimental/cipherrep-comms`)

### 6.1 Sensitive Object Inventory & Optimization Survival (`O0` vs `--release` LLVM IR)

| Sensitive Object / Type | Source Wipe Mechanism | `O0` -> `--release` LLVM IR Evidence | Status |
| --- | --- | --- | --- |
| `SecretKey` (`[u8; 32]`) | `Zeroize` + `ZeroizeOnDrop` | `32 × store volatile i8 0` in `SecretKey::zeroize` & `drop_glue::<Zeroizing<[u8; 32]>>` | Wipe survives; by-value copies flagged ([AUD-011](#aud-011)) |
| `PlaintextBuf` (`Vec<u8>`) | Custom `Zeroize` (0..len + `spare_capacity_mut`) + `Drop` | `9 × store volatile` (loop) + `2 × memset` in `PlaintextBuf::zeroize` and `Drop::drop` | **CLEAN** (survives `--release`) |
| `RatchetKeyPair` (`StaticSecret`) | `x25519-dalek/zeroize` + `wipe_in_place` | `32 × store volatile i8 0` in `wipe_in_place` | Wipe survives; DH output copy flagged ([AUD-011](#aud-011)) |
| `FsSession` (root/send/recv/next keys, skipped keys) | Custom `Zeroize` + `Drop` | `233 × store volatile` in `FsSession::zeroize` | Struct wipe survives; `BTreeMap` copies flagged ([AUD-003](#aud-003)) |
| `SkippedKeyEntry` (`msg_key`, `nonce`) | Custom `Zeroize` + `Drop` | `41 × store volatile` in `SkippedKeyEntry::zeroize`, `73` in `drop_glue` | Stack wipe survives; `BTreeMap` node copies unwiped ([AUD-003](#aud-003)); `Vec<u8>` spare cap ([AUD-012](#aud-012)) |
| `StoredMessage` (`per_message_key`, `nonce`, `ciphertext`) | Custom `Zeroize` + `Drop` | `65 × store volatile` in `StoredMessage::zeroize` & `drop_glue` | Stack wipe survives; `BTreeMap` node copies unwiped ([AUD-003](#aud-003)) |
| `OtpPad` (`pad_material`, `mac_key`) | Custom `Zeroize` (full capacity) + `Drop`; consumed slice `.zeroize()` | `41 × store volatile` in `OtpPad::zeroize`; `memset` + `#APP` compiler fence in `OtpPad::encrypt` | Runtime wipe survives; `OtpPad::new` error path leaks pad ([AUD-005](#aud-005)) |
| `pad_to_block` & HKDF nonces (`Zeroizing<Vec<u8>>`) | `Zeroizing<Vec<u8>>` | `9 × store volatile` (loop over `0..len` only) | Spare heap capacity unwiped ([AUD-012](#aud-012)) |
| `Aes256` / `GHash` / `Polyval` / `Poly1305` (transitive) | `zeroize` feature **not enabled** | `0` volatile stores on `%cipher2` (992 B), `%encrypt.i.i` (240 B), `%h_polyval.i`, `%_5.i1.i.i12` (736 B) | **MISSING** ([AUD-004](#aud-004)) |
| `Hkdf<Sha256>` / `Hmac<Sha256>` (transitive) | No upstream `Zeroize` / `Drop` in `0.12.x` | `0` volatile stores on `%der_key.i.i` (64 B), `%digest.i.i` (40 B), `%opad_digest.i.i` (40 B), `%mac` (152 B), `%_78` (152 B) | **MISSING** ([AUD-004](#aud-004)) |

---

## 7. Verified Clean Areas

- **Reputation Arithmetic (`crates/cipherrep-reputation`):** Exact cross-multiplication `sum_i128 * 1 >= threshold_i128 * count_i128` matches `spec/reputation-arithmetic-v0.md`; no floating-point operations; handles empty set, `minimum_count <= 0`, and out-of-range ratings fail-closed.
- **Core Verifier Policy, Version, and Freshness (`crates/cipherrep-verifier`):** `check_version_gate`, `check_policy_binding`, and `check_freshness` follow exact precedence rules, half-open window `[issued_at, expires_at)`, inclusive snapshot age `now - snapshot_time <= max_snapshot_age`, and overflow-safe `i128` time arithmetic.
- **D3/D4 Fail-Closed Cryptography Gates:** `verify_presentation` and `validate_credential` uniformly reject with `BLOCKED_CRYPTO_UNDECIDED` (`blocked_by: ["D3", "D4"]`) in Rust, C ABI, Python, Go, and WASM-TS.
- **Zero `unwrap()`/`expect()` Panics in Non-Test FFI/Verifier Paths:** No panic-across-FFI paths were observed in `crates/cipherrep-ffi/src/lib.rs` (all exported functions wrap logic in `catch_unwind` and map panics to `CR_ERR_INTERNAL`), though pointer soundness before `catch_unwind` requires remediation ([AUD-007](#aud-007)).
- **Web App Branding & XSS Hygiene (`apps/refapp-web`):** `branding/cdl-mark.svg` and `apps/refapp-web/branding/cdl-mark.svg` are byte-identical (`8b2dc2e2ae48bd667cf089bf8bd3155d8588dcdf`), `cdl-theme.css` matches root verbatim, CDL homepage + `#projects` links and three accessible themes are present, zero `innerHTML`/`outerHTML`/`document.write`/`eval` sinks exist, and zero external runtime network assets are referenced.
- **Repository Governance Validators:** All 12 stdlib repository validators (`validate_docs.py`, `validate_manifests.py`, `validate_sdk_contracts.py`, `check_module_boundaries.py`, `check_licenses.py`, `check_workflows.py`, `check_fixtures.py`, `check_fixtures.mjs`, `compare_evaluators.py`, `selftest_evaluators.py`, `check_refapp_scenarios.py`, `check_mermaid.py`) pass with 0 findings on commit `f1ea627a46fb749e7a785bd2bdbdc3b213e56cb3`.

---

## 8. Explicit Audit Limitations

1. **No external human cryptographic audit:** This assessment was conducted internally with automated static/compiler analysis and manual code review; it does not substitute for an independent external human cryptographic review.
2. **Host architecture & compiler scope:** Assembly and LLVM IR analysis of `experimental/cipherrep-comms` was performed on x86_64 Linux with the pinned local Rust toolchain (`rustc` / LLVM). ARM64 (`aarch64`), `wasm32`, Windows MSVC, and future LLVM versions may produce different register spills, vectorizations, or backend-specific timing behavior (note: `polyval 0.6.2`'s `aarch64` `pmull` backend explicitly has zeroize commented out upstream).
3. **Static timing inspection only:** Constant-time findings reflect static disassembly inspection, not statistical runtime timing benchmarks (e.g., `dudect`) or hardware power/EM side-channel measurements.
4. **JSON Schema validator dependency:** `tools/validate_schemas.py` could not run in this stdlib-only environment because third-party `jsonschema` is not installed; schema compliance was audited by manual inspection against `spec/schemas/**/*.json`.
5. **Undecided cryptographic primitives (`D1`–`D5`):** Zero-knowledge proof systems, credential signatures, anonymity sets, and on-chain verifier contracts (`sdk/evm/ICipherRepVerifier.sol` stub) remain undecided and are outside executable cryptographic audit scope.

---

## 9. Wave 3 Remediation & Requalification Addendum

All 20 findings from this report (`AUD-001` through `AUD-020`) were remediated across three isolated remediation lanes (`ea360aa`, `fc336df`, `7412395`) and requalified on the merged branch `dev/wave3-remediation` (`c7f1012`).

| ID | Severity | Wave 3 Status | Remediation Summary & Verification Evidence |
| --- | --- | --- | --- |
| `AUD-001` | CRITICAL | **RESOLVED** | Added ownership-clearing `free_buffer` in `sdk/python/cipherrep/_ffi.py` and guarded all error paths in `sdk/python/cipherrep/__init__.py`. Verified by `test_no_double_free_on_decode_error_aud_001` (Python SDK 11/11 pass). |
| `AUD-002` | HIGH | **RESOLVED** | Added canonical `prev_chain_len: Option<u64>` to `AadContext::to_canonical_bytes()` in `experimental/cipherrep-comms/src/aead.rs` and bound it in `FsSession::{encrypt,decrypt}`. Recomputed OpenSSL-verified KATs; verified by `tampering_prev_chain_len_on_dh_ratchet_fails_aead_and_preserves_state`. |
| `AUD-003` | HIGH | **RESOLVED** | Boxed `StoredMessage` and `SkippedKeyEntry` in `BTreeMap` values (`retention.rs`, `ratchet.rs`). Verified by heap-address pinning unit tests and `--release` LLVM IR confirming pointer-only `BTreeMap::remove`. |
| `AUD-004` | HIGH | **PARTIALLY RESOLVED (UPSTREAM CAVEAT DOCUMENTED)** | Unified `zeroize` feature on `aes 0.8.4`, `ghash 0.5.1`, `polyval 0.6.2`, and `poly1305 0.8.0` in `experimental/cipherrep-comms/Cargo.toml` (verified via `cargo tree` and 38 volatile stores in `--release` `AesGcm` drop glue + `poly1305::State::drop`). Wrapped all caller HKDF/HMAC inputs/outputs in `Zeroizing`. Residual upstream RustCrypto `0.12.x` `hkdf`/`hmac` internal stack state and `polyval` `aarch64` `pmull` caveat explicitly documented in `experimental/cipherrep-comms/SECURITY_STATUS.md`. |
| `AUD-005` | HIGH | **RESOLVED** | Wrapped `pad_material` in `PlaintextBuf` at entry of `OtpPad::new` before validation checks. Verified by `--release` LLVM IR and `otp_new_error_paths_with_spare_capacity_fail_closed`. |
| `AUD-006` | HIGH | **RESOLVED** | Rejected embedded `\0` and invalid UTF-8 / lone surrogates across C ABI (`cr_policy_load`/`cr_policy_id`), Python (`_encode_c_str`), and Go (`validateCString`). Verified by regression tests in C, Python, and Go. |
| `AUD-007` | HIGH | **RESOLVED** | Added `ptr::read_unaligned` `struct_size` checks before forming references, checked alignment & `isize::MAX` slice helper, pre-allocation `max_input_bytes`/`max_list_length` enforcement (including `seen_challenges` across Rust/FFI/Python/Go/WASM-TS), and Go `C.malloc` nil/overflow/zero-len/fail-closed guards. |
| `AUD-008` | HIGH | **RESOLVED** | Rejected `(Status::Valid, _)` and `(Status::Continue, Some(_))` inside `check_noncrypto_pipeline`'s `lifecycle_gates` loop (`crates/cipherrep-verifier/src/pipeline.rs`). Verified by `lifecycle_gate_valid_status_fails_closed_non_overclaim`. |
| `AUD-009` | HIGH | **RESOLVED** | Added `MAX_JSON_DEPTH = 128`, rejected `-0`, enforced UTF-8 byte lengths (`utf8ByteLengthStrict`), and rejected lone surrogates across all APIs in `sdk/wasm-ts/src/index.mjs`; clarified pure-JS vs planned native `wasm32` status in `sdk/wasm-ts/README.md`. Verified by 13/13 Node tests including `'['.repeat(20000)`. |
| `AUD-010` | HIGH | **RESOLVED** | Aligned Python, Node, Rust, and WASM-TS evaluators on `exp <= iat`, explicit P05 event vocabularies, required `message.critical`, `local.major` strict checks, empty critical strings, `-0`, and lone surrogates. Verified by 144/144 3-way agreement (`tools/compare_evaluators.py`) and 6 new parity regression cases in `tools/selftest_evaluators.py`. |
| `AUD-011` | MEDIUM | **RESOLVED** | Added in-place `SecretKey::try_new_with`/`new_with` and wrapped AEAD stack nonces in `Zeroizing<[u8; N]>`. Verified volatile zeroization in `--release` LLVM IR. |
| `AUD-012` | MEDIUM | **RESOLVED** | Changed `pad_to_block` to return full-capacity-wiping `PlaintextBuf` and replaced `Zeroizing<Vec<u8>>` nonces with fixed-size `NonceBytes` (`Zeroizing<[u8; N]>`). |
| `AUD-013` | MEDIUM | **RESOLVED** | Rejected `message.sender_id == self.local_id` in `StaticPskSession::decrypt`. Verified by `static_psk_session_rejects_self_reflection_and_preserves_recv_counter`. |
| `AUD-014` | MEDIUM | **RESOLVED** | Switched expiry calculation to widened `u128` arithmetic, rejected `now < sent_at` in `VaultCompartment::mark_read`, and documented `ttl_secs >= 1` vs lifecycle `ttl == 0` semantics. |
| `AUD-015` | MEDIUM | **RESOLVED** | Gated undecided `B15` machines (`snapshot`/`presentation`) with `CAPABILITY_UNAVAILABLE`, enforced `conformance_run` bounds & `kind`/`fixture_id` checks, unified unsafe-integer errors, caught Python `UnicodeEncodeError`, and documented opt-in `CIPHERREP_FFI_LIB` override. |
| `AUD-016` | MEDIUM | **RESOLVED** | Migrated `apps/refapp-web/src/sdk-bridge.mjs` directly to `sdk/wasm-ts/src/index.mjs`, fixed challenge self-replay ordering in `verifier.mjs`, removed `.trim()` on opaque identifiers, restricted `server.mjs` to an explicit browser-asset allowlist with `realpathSync` confinement (blocking `/server.mjs`, `/tests/*`, dotfiles), and added `object-src 'none'; frame-ancestors 'none';` to CSP. Verified by 11/11 automated web studio tests. |
| `AUD-017` | MEDIUM | **RESOLVED** | Replaced O(N^2) linear duplicate-key scans with `BTreeSet<String>` across `cipherrep-conformance`, `cipherrep-sdk`, and `cipherrep-refapp` JSON parsers; verified with 2,000-key stress tests. |
| `AUD-018` | LOW | **RESOLVED** | Replaced assertion-free `let _ = ...` property loops with explicit fail-closed and exact-precedence oracles plus `MessagingRetention` model tests. |
| `AUD-019` | LOW | **RESOLVED** | Implemented manual redacted `Debug` (`[REDACTED; N bytes]`) on `PresentationInput` and `PolicyDocument` (`crates/cipherrep-sdk/src/types.rs`), verified by unit test. |
| `AUD-020` | LOW | **DOCUMENTED** | Explicitly documented post-AEAD `unpad_checked` local heap allocator length trade-off (not a remote padding oracle) in `src/aead.rs` and `experimental/cipherrep-comms/SECURITY_STATUS.md`. |

### Requalification Run Summary (`c7f1012`)

- **Core Rust Workspace:** `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings` (0 warnings), `cargo test --workspace --locked` (**145/145 passed** across 8 crates).
- **Isolated Experimental Comms (`experimental/cipherrep-comms`):** `cargo fmt`, `cargo clippy --all-targets --all-features --locked -- -D warnings` (0 warnings), `cargo test --locked` (**40/40 passed**), `cargo test --all-features --locked` (**47/47 passed**), 0 `div`/`idiv` across 146 `--release` ASM functions.
- **Multi-Target SDKs:** C11 ABI (`gcc -std=c11 -Wall -Wextra -Werror`, PASS), Python SDK (**11/11**), Go SDK (`go vet` clean, **6/6**), WASM-TS SDK (**13/13**).
- **Reference App & External Consumers:** `apps/refapp-web` (**11/11**), `tools/check_external_consumers.py` (**4/4** clean-temp consumers: Rust, Python, Go, JS), `tools/test_check_external_consumers.py` (**12/12**).
- **Protocol Conformance & Governance:** 144/144 3-way fixture agreement (`[python, node, rust]`), 15 schemas + 35/35 schema selftests, 8 crate manifests + 13/13 manifest selftests + 15/15 tests, 22/22 SDK contract tests, 72 mermaid blocks + 16/16 tests, 25 refapp scenarios + 13/13 tests, 26/26 boundary tests, 21/21 license tests, 30/30 workflow tests, `tools/validate_docs.py` (0 findings).

