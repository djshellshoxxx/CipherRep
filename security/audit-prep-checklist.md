# CipherRep External Security Audit Preparation Package

**Status:** Pre-audit preparation dossier (Trail of Bits `audit-prep-assistant` framework)
**Frozen Audit Baseline Commit:** `f1ea627a46fb749e7a785bd2bdbdc3b213e56cb3`
**Audit Prep Branch:** `dev/security-audit-wave2`
**Date:** 2026-12-17
**Companion Report:** [audit-wave2-report.md](audit-wave2-report.md)

> [!NOTE]
> This checklist prepares the CipherRep repository for an external human security and cryptographic audit. Open Wave 2 internal audit findings (`AUD-001` through `AUD-020`) are tracked in [audit-wave2-report.md](audit-wave2-report.md) and should be remediated before freezing a release candidate for external assessors. That sentence and the tables in sections 4 and 7 describe the baseline; [section 8](#8-status-after-the-baseline-2026-12-24) has the later status.
>
> The Wave 2 and Wave 4 reports and the status records in this file are AI-assisted internal reviews. They are not an external audit.

---

## 1. Review Goals, Worst-Case Scenarios & Auditor Questions

### 1.1 Primary Review Goals

1. **Fail-Closed Verifier Soundness (`crates/cipherrep-*`, `sdk/*`):** Verify that malformed inputs, version mismatches, unknown critical fields, stale/replayed presentations, invalid lifecycle transitions, and undecided cryptographic operations (`D3`/`D4`) never fail open or emit `VALID`.
2. **Cross-Language Semantic Parity:** Verify that Rust, C ABI, Python, Go, WASM/TS, and differential conformance evaluators (`tools/check_fixtures.{py,mjs}`) agree on every boundary input (I-JSON duplicate keys, safe integers `±(2^53 - 1)`, lone surrogates, opaque byte identifiers, half-open windows).
3. **FFI Memory Safety (`crates/cipherrep-ffi`, `sdk/{c,python,go}`):** Verify absence of UB, use-after-free, double-free, buffer overread/overwrite, panic unwinding across FFI, and unbounded pre-validation heap allocations.
4. **Experimental Messaging Cryptography Hygiene (`experimental/cipherrep-comms`):** Assess forward secrecy, post-compromise security, AEAD AAD binding, constant-time execution, and zeroization of sensitive key/plaintext buffers across compiler optimization levels.
5. **Privacy & Evidence Separation (`CR-COM-001`):** Verify that expiring conversational messaging never purges `ReputationEvidence` records and that privacy boundaries hold in `apps/refapp-web/`.

### 1.2 Worst-Case Failure Scenarios

| Scenario | Impact | Relevant Trust Boundary |
| --- | --- | --- |
| Non-cryptographic stage or mock path emits `VALID` authorizing a real reputation claim | Complete forgery of reputation credentials without proof verification (`D3`/`D4` bypass) | `cipherrep-verifier::pipeline`, `cipherrep-sdk::evaluate_policy`, FFI/SDK wrappers |
| Opaque identifier truncation or normalization causes cross-policy / cross-domain / cross-audience acceptance | Presentation issued for Policy A / Audience A accepted under Policy B / Audience B | `cipherrep-ffi` C string marshaling, `sdk/python`, `sdk/go`, `apps/refapp-web` |
| Heap corruption (double-free, UAF, OOB read) in C/Python/Go FFI bindings | Remote code execution or verifier crash on untrusted policy/fixture inputs | `crates/cipherrep-ffi`, `sdk/python/cipherrep/_ffi.py`, `sdk/go/cipherrep` |
| Ratchet header tampering or self-reflection breaks forward secrecy / message integrity | Permanent message loss, skipped-key cache poisoning, or message injection | `experimental/cipherrep-comms/src/ratchet.rs` |
| Key or plaintext persistence in heap/stack memory after ratchet step, vault purge, or error return | Post-compromise recovery of historical messages or expired vault entries | `experimental/cipherrep-comms/src/{aead,ratchet,retention,otp}.rs` and transitive crates |
| Expiring message purge deletes `ReputationEvidence` | Destruction of auditable reputation evidence (`CR-COM-001` violation) | `crates/cipherrep-lifecycle/src/retention.rs`, `experimental/cipherrep-comms/src/retention.rs` |

### 1.3 Priority Questions for External Auditors

1. Once `AUD-001`–`AUD-010` are remediated, are there any remaining inputs where `cipherrep-conformance`, `cipherrep-sdk`, `cipherrep-ffi`, Python, Go, or WASM-TS diverge on `Status`/`Reason` or fail open?
2. Is the `AadContext` canonical serialization in `experimental/cipherrep-comms/src/aead.rs` (after binding `prev_chain_len` per `AUD-002`) unambiguous and immune to cross-field collision or transcript confusion across `FsSession`, `StaticPskSession`, and `VaultCompartment`?
3. Are there subtle X25519 / double-ratchet state-machine edge cases (e.g., simultaneous initial DH ratchet steps, out-of-order epoch interleaving, or skipped-key eviction ordering) in `experimental/cipherrep-comms/src/ratchet.rs`?
4. When `D1`–`D5` cryptographic primitives are eventually selected, do the current `cipherrep-verifier` pipeline boundaries and `sdk/contracts/contract.v0.json` error models preserve clean separation without requiring breaking ABI changes?

---

## 2. In-Scope & Out-of-Scope Code Inventory

Baseline commit: `f1ea627a46fb749e7a785bd2bdbdc3b213e56cb3`.

### 2.1 In-Scope Components (Source & Test Line Counts)

| Component / Path | Purpose | Maturity | Source LOC | Test LOC | Files |
| --- | --- | --- | ---: | ---: | ---: |
| `crates/cipherrep-types/` | Canonical `Status`, `Reason`, `Outcome` vocabulary | Non-crypto core (v0) | 185 | 0 | 1 |
| `crates/cipherrep-reputation/` | Exact integer `R0` threshold evaluation (`i128`) | Non-crypto core (v0) | 173 | 142 | 2 |
| `crates/cipherrep-lifecycle/` | State machines (`credential`, `revocation`, `challenge`) & `CR-COM-001` retention | Non-crypto core (v0) | 917 | 321 | 3 |
| `crates/cipherrep-verifier/` | Version gate, policy binding, freshness, non-crypto pipeline | Non-crypto core (v0) | 904 | 164 | 7 |
| `crates/cipherrep-conformance/` | Strict I-JSON parser & 144-fixture conformance runner | Non-crypto core (v0) | 1,047 | 1,066 | 7 |
| `crates/cipherrep-sdk/` | High-level Rust SDK implementing `contract.v0.json` | Non-crypto SDK (v0) | 3,093 | 705 | 7 |
| `crates/cipherrep-ffi/` | C ABI `cdylib`/`staticlib` wrapper over `cipherrep-sdk` | FFI layer (v0.0.1) | 943 | 0 | 1 |
| `sdk/c/` | C11 header (`cipherrep.h`) and C ABI smoke test | Target binding (v0) | 259 | 250 | 2 |
| `sdk/python/cipherrep/` | Python `ctypes` binding over `libcipherrep_ffi` | Target binding (v0) | 942 | 196 | 3 |
| `sdk/go/cipherrep/` | Go `cgo` binding over `libcipherrep_ffi` | Target binding (v0) | 779 | 306 | 2 |
| `sdk/wasm-ts/` | TypeScript/ESM SDK (baseline pure JS; now Rust-backed WASM via `crates/cipherrep-wasm/` under [ADR-0011](../docs/adr/0011-rust-wasm-binding.md), `AUD-009` resolved) | Target binding (v0) | 1,482 | 410 | 3 |
| `experimental/cipherrep-comms/` | Experimental AEAD, double ratchet, encrypted vault, OTP | **Experimental / Non-prod** | 3,218 | 1,562 | 14 |
| `apps/refapp-web/` | Local-only interactive reference studio & CSP server | Reference UI (non-prod) | 4,387 | 310 | 15 |
| `tools/` | Governance validators & differential fixture evaluators | CI / Verification | 5,158 | 1,675 | 22 |
| **Total (excl. `sdk/evm` stub)** | | | **23,487** | **7,107** | **91** |

### 2.2 Out-of-Scope / Blocked Components

| Component / Path | Reason Out of Audit Scope |
| --- | --- |
| `sdk/evm/ICipherRepVerifier.sol` (48 LOC) | Interface stub only; no executable EVM verifier exists until `D3`/`D4` and on-chain target decisions close |
| Production ZK proofs, blind/BBS+ signatures, anonymity pools | Blocked on open architectural decisions `D1`–`D5` (no implementation present) |
| External CI runners / GitHub deployment infrastructure | Outside local repository trust boundary (workflows validated structurally via `tools/check_workflows.py`) |

---

## 3. Architecture, Trust Boundaries & Actors

### 3.1 System Architecture & Trust Boundaries

```mermaid
flowchart TD
    subgraph Untrusted["Untrusted External Inputs"]
        U_JSON["Raw Policy / Fixture JSON"]
        U_PRES["Presented Claims / Headers / Challenges"]
        U_WIRE["Untrusted Network Ciphertext (Comms)"]
    end

    subgraph Bindings["Language Bindings & App Layer"]
        PY["sdk/python (ctypes)"]
        GO["sdk/go (cgo)"]
        C_APP["C11 Callers (sdk/c/cipherrep.h)"]
        WASM["sdk/wasm-ts (Rust/WASM via cipherrep-wasm, ADR-0011)"]
        WEB["apps/refapp-web (Local HTTP + Browser UI)"]
    end

    subgraph FFI_Boundary["FFI Memory-Safety Boundary"]
        FFI["crates/cipherrep-ffi (unsafe C ABI + catch_unwind)"]
    end

    subgraph Core["Safe Rust Non-Crypto Verification Core"]
        SDK["crates/cipherrep-sdk (ResourceLimits + Strict I-JSON)"]
        VER["crates/cipherrep-verifier (Version -> Policy -> Freshness -> Pipeline)"]
        LIF["crates/cipherrep-lifecycle (Machines + CR-COM-001 Retention)"]
        REP["crates/cipherrep-reputation (Exact i128 R0)"]
        CONF["crates/cipherrep-conformance (144 Baseline / 177 Current Fixtures)"]
    end

    subgraph Experimental["Experimental Comms Boundary (Isolated Crate)"]
        COMMS["experimental/cipherrep-comms (AEAD + X25519 Ratchet + Vault + OTP)"]
    end

    U_JSON --> PY
    U_JSON --> GO
    U_JSON --> C_APP
    U_JSON --> WASM
    U_PRES --> WEB
    PY --> FFI
    GO --> FFI
    C_APP --> FFI
    FFI --> SDK
    WASM --> SDK
    WEB --> WASM
    SDK --> VER
    SDK --> LIF
    SDK --> REP
    SDK --> CONF
    U_WIRE --> COMMS
```

### 3.2 Non-Crypto Verification Pipeline Precedence (`P10-pipeline`)

```mermaid
flowchart LR
    IN["Untrusted Presentation"] --> V["1. Version Gate (P06)"]
    V -- "CONTINUE" --> P["2. Policy Binding (P02)"]
    P -- "CONTINUE" --> F["3. Freshness & Replay (P02)"]
    F -- "CONTINUE" --> L["4. Lifecycle Gates (P05)"]
    L -- "CONTINUE" --> A["5. Arithmetic Gate (R0)"]
    A -- "CONTINUE" --> D34["6. Crypto Proof Gate (D3/D4 BLOCKED)"]
    V -- "Error" --> FAIL["Fail Closed (INVALID / UNSUPPORTED / STALE / REVOKED)"]
    P -- "Error" --> FAIL
    F -- "Error" --> FAIL
    L -- "Error" --> FAIL
    A -- "Error" --> FAIL
    D34 -- "Always" --> BLK["BLOCKED_CRYPTO_UNDECIDED (Never VALID)"]
```

### 3.3 Actors, Privileges & Trust Assumptions

| Actor | Capabilities / Privileges | Trust Level | Key Security Boundaries |
| --- | --- | --- | --- |
| **Verifier Operator** | Configures `ClientConfig` (`supported_major`, `ResourceLimits`), loads trusted policy documents, supplies authoritative `now` clock and `ChallengeStore` | Trusted for local configuration and clock | Must not treat `CONTINUE` or `mock: true` `VALID` as cryptographic authorization |
| **Presenter / Network Peer** | Supplies untrusted presentation JSON, version claims, opaque IDs, challenge responses, and wire ratchet ciphertexts | **Untrusted** | Cannot bypass version/policy/freshness/lifecycle gates, crash verifier (DoS/FFI UB), or tamper ratchet headers |
| **Active MITM Attacker** | Drops, reorders, replays, reflects, and mutates wire packets in `experimental/cipherrep-comms` | **Untrusted (Dolev-Yao)** | Must not forge ciphertexts, induce silent state corruption (`AUD-002`), or reflect messages (`AUD-013`) |
| **Post-Compromise Local Memory Attacker** | Obtains process memory snapshot after ratchet advance, message purge, or error exit | **Untrusted (post-compromise)** | Must not recover wiped historical keys, expired vault keys, or plaintext buffers (`AUD-003`, `AUD-004`, `AUD-005`, `AUD-011`, `AUD-012`) |
| **Reference App Local Browser User** | Interacts with `apps/refapp-web/` served on `127.0.0.1` | Local sandbox | Strict CSP, zero external asset loads, no server/test file leakage (`AUD-016`), zero DOM XSS sinks |

### 3.4 Open Decisions & Explicit Assumptions

- **Open Blocking Decisions (`D1`–`D5`, `B15`):** Cryptographic proof system, credential signature scheme, anonymity-set mechanics, and `snapshot`/`presentation` lifecycle edge tables (`B15`) remain undecided. All crypto-dependent operations must remain fail-closed (`BLOCKED_CRYPTO_UNDECIDED`).
- **Clock & Replay Store Assumption:** `cipherrep-verifier` assumes callers supply a monotonic/authoritative `now` timestamp and persistent `seen_challenges` store; the library itself is stateless.
- **Experimental Comms Status:** Per `experimental/cipherrep-comms/SECURITY_STATUS.md`, `cipherrep-comms` is experimental, excluded from the root Cargo workspace, and not production-ready.

---

## 4. Static Analysis, Dead-Code & Test Baseline Results

All commands below were executed cleanly against commit `f1ea627a46fb749e7a785bd2bdbdc3b213e56cb3`.

### 4.1 Static Analysis & Dead-Code Checks

| Tool / Check | Scope | Result | Notes |
| --- | --- | --- | --- |
| `cargo clippy --workspace --all-targets --locked` | All 7 root crates (incl. tests) | **PASS** (0 warnings) | Checks dead code, unused imports, clippy lints |
| `cargo clippy --all-targets --all-features --locked` | `experimental/cipherrep-comms` | **PASS** (0 warnings) | Clean under `--all-features` |
| `go vet ./...` | `sdk/go/cipherrep` | **PASS** (0 findings) | Run with cgo flags against `libcipherrep_ffi` |
| `cc -std=c11 -Wall -Wextra -Werror` | `sdk/c/test_c_abi.c` + `cipherrep.h` | **PASS** (0 warnings) | Clean strict C11 build |
| `python3 -I tools/validate_docs.py` | 122 `.md`, 198 `.json` (baseline) | **PASS** (0 findings) | Re-verified after adding Wave 2 reports |
| `python3 -I tools/validate_manifests.py` | 7 crates, 9 fixture dirs | **PASS** (0 findings) | |
| `python3 -I tools/validate_sdk_contracts.py` | 9 ops, 22 codes, 6 targets | **PASS** (0 findings) | |
| `python3 -I tools/check_module_boundaries.py` | Crate dependency boundaries | **PASS** (0 findings) | |
| `python3 -I tools/check_licenses.py` | License inventory | **PASS** (0 findings) | 15 allowed, 7 UNLICENSED owner-decision |
| `python3 -I tools/check_workflows.py` | GitHub Actions workflows | **PASS** (0 findings) | |
| `python3 -I tools/check_mermaid.py` | All Markdown Mermaid blocks | **PASS** (0 findings) | 70 baseline blocks + new prep diagrams |
| `python3 -I tools/check_refapp_scenarios.py` | 25 scenarios, 5 docs | **PASS** (0 findings) | |
| `python3 -I tools/validate_schemas.py` | JSON Schemas | **SKIPPED (env)** | Requires third-party `jsonschema` package (absent in stdlib-only VM) |

### 4.2 Automated Test & Differential Conformance Results

| Suite | Command | Passed | Failed | Notes / Known Gaps |
| --- | --- | ---: | ---: | --- |
| Rust workspace unit/integration/property tests | `cargo test --workspace --locked` | **111** | 0 | Includes `cipherrep-conformance` (27), `cipherrep-ffi` (2), `cipherrep-lifecycle` (15: 6 retention unit + 9 model), `cipherrep-reputation` (14), `cipherrep-sdk` (11), `cipherrep-types` (3), and `cipherrep-verifier` (39); see `AUD-018` for weak assertions |
| Experimental comms unit/KAT/stress tests | `cargo test --all-features --locked` (in `experimental/cipherrep-comms`) | **36** | 0 | Includes 6 unit, 4 AEAD, 6 KAT/OpenSSL-vector, 3 OTP, 8 ratchet, 3 retention, 6 suite tests |
| Conformance differential oracle | `python3 -I tools/compare_evaluators.py` | **144 / 144** | 0 | Python, Node, and Rust agree on all 144 fixtures; edge-case gaps outside current fixtures noted in `AUD-010` |
| Evaluator self-tests | `python3 -I tools/selftest_evaluators.py` | **PASS** | 0 | |
| C11 ABI test | `sdk/c/test_c_abi.c` | **PASS** | 0 | Single binary smoke test; lacks fuzz/negative-pointer tests (`AUD-007`) |
| Python SDK tests | `python3 -m unittest discover -s sdk/python/cipherrep` | **8** | 0 | Does not test embedded NULs (`AUD-006`), lone surrogates (`AUD-015`), or buffer-decode error paths (`AUD-001`) |
| Go SDK tests | `go test -v ./...` (in `sdk/go/cipherrep`) | **5** | 0 | Does not test embedded NULs (`AUD-006`) or `CR_OK` fail-closed guard (`AUD-007`) |
| WASM/TS SDK tests | `node --test sdk/wasm-ts/test/sdk.test.mjs` | **9** | 0 | Does not test deep JSON nesting (`AUD-009`) or `-0` parity (`AUD-009`) |
| Web reference app tests | `node --test apps/refapp-web/tests/web-studio.test.mjs` | **6** | 0 | Does not test `verifier.mjs` panel flow (`AUD-016`) or `/server.mjs` 404 blocking (`AUD-016`) |

---

## 5. Reproducible Build & Verification Instructions for External Auditors

All commands assume the repository root as working directory (Rust stable, Python 3.12+, Node 22+, Go 1.22+, and a C11 compiler):

```bash
# 1. Core Rust workspace lint, tests, and C ABI cdylib build
cargo clippy --workspace --all-targets --locked
cargo test --workspace --locked
cargo build --locked -p cipherrep-ffi

# 2. Experimental comms lint, tests, and release IR/ASM emission
(cd experimental/cipherrep-comms && cargo clippy --all-targets --all-features --locked)
(cd experimental/cipherrep-comms && cargo test --all-features --locked)
(cd experimental/cipherrep-comms && cargo rustc --release --all-features --locked --lib -- --emit=asm,llvm-ir -C codegen-units=1)

# 3. C11, Python, Go, WASM/TS, and Web reference app test suites
cc -std=c11 -Wall -Wextra -Werror -I sdk/c sdk/c/test_c_abi.c -L target/debug -Wl,-rpath,target/debug -lcipherrep_ffi -o target/test_c_abi
./target/test_c_abi
CIPHERREP_FFI_LIB="target/debug/libcipherrep_ffi.so" PYTHONPATH="sdk/python" python3 -m unittest discover -s sdk/python/cipherrep -p "test_*.py" -v
(cd sdk/go/cipherrep && CGO_CFLAGS="-I../../c" CGO_LDFLAGS="-L../../../target/debug -Wl,-rpath,../../../target/debug" go vet ./... && CGO_CFLAGS="-I../../c" CGO_LDFLAGS="-L../../../target/debug -Wl,-rpath,../../../target/debug" go test -v ./...)
node --test sdk/wasm-ts/test/sdk.test.mjs
node --test apps/refapp-web/tests/web-studio.test.mjs

# 4. Repository governance & differential conformance validators
python3 -I tools/validate_docs.py
python3 -I tools/validate_manifests.py
python3 -I tools/validate_sdk_contracts.py
python3 -I tools/check_module_boundaries.py
python3 -I tools/check_licenses.py
python3 -I tools/check_workflows.py
python3 -I tools/check_mermaid.py
python3 -I tools/check_refapp_scenarios.py
python3 -I tools/compare_evaluators.py
python3 -I tools/selftest_evaluators.py
```

---

## 6. Authoritative Documentation & Glossary Pointers

| Topic | Repository Path |
| --- | --- |
| Security invariants & existing checklist | [security-invariants.md](security-invariants.md), [audit-checklist.md](audit-checklist.md), [attack-scenarios.md](attack-scenarios.md), [key-management.md](key-management.md), [privacy-leakage-matrix.md](privacy-leakage-matrix.md) |
| Wave 2 internal security audit findings | [audit-wave2-report.md](audit-wave2-report.md) |
| Normative core specs | [reputation-arithmetic-v0.md](../spec/reputation-arithmetic-v0.md), [verifier-outcomes.md](../spec/verifier-outcomes.md), [versioning-and-compatibility.md](../spec/versioning-and-compatibility.md), [identifiers-and-policy.md](../spec/identifiers-and-policy.md), [lifecycle-contracts.md](../spec/lifecycle-contracts.md), [protocol-state-machines.md](../spec/protocol-state-machines.md) |
| Registries & profile schemas | [outcomes.v0.json](../spec/schemas/registry/outcomes.v0.json), [state-machines.v0.json](../spec/schemas/registry/state-machines.v0.json), `spec/schemas/profiles/*.json` |
| SDK contracts & target rules | [contract.v0.json](../sdk/contracts/contract.v0.json), [c-abi.md](../sdk/contracts/targets/c-abi.md), [rust.md](../sdk/contracts/targets/rust.md), [python.md](../sdk/contracts/targets/python.md), [go.md](../sdk/contracts/targets/go.md), [wasm-typescript.md](../sdk/contracts/targets/wasm-typescript.md) |
| Experimental comms status | [SECURITY_STATUS.md](../experimental/cipherrep-comms/SECURITY_STATUS.md) |
| Reference app architecture & privacy | [architecture.md](../docs/reference-app/architecture.md), [privacy-and-data-handling.md](../docs/reference-app/privacy-and-data-handling.md), [CDL-BRANDING.md](../CDL-BRANDING.md) |

---

## 7. External Audit Readiness Checklist Status

| Checklist Item | Status | Blocking Items / Notes |
| --- | --- | --- |
| Review goals, worst-case scenarios, and auditor questions documented | **COMPLETE** | Section 1 above |
| Audit baseline commit pinned and in-scope/out-of-scope LOC catalogued | **COMPLETE** | Commit `f1ea627a46fb749e7a785bd2bdbdc3b213e56cb3`, Section 2 |
| Architecture & trust-boundary flowcharts validated | **COMPLETE** | Section 3 (verified by `tools/check_mermaid.py`) |
| Static analysis (`clippy`, `go vet`, `-Wall -Wextra -Werror`) clean | **COMPLETE** | 0 warnings across Rust, C, Go (Section 4.1) |
| All existing test suites & differential conformance checks pass | **COMPLETE** | 111 Rust + 36 comms + 144 fixtures + C/Py/Go/JS/Web pass (Section 4.2) |
| `tools/validate_schemas.py` executed with `jsonschema` installed | **PENDING (env)** | Install `jsonschema` in CI/audit environment and run before external handoff |
| Wave 2 CRITICAL & HIGH findings (`AUD-001`–`AUD-010`) remediated | **OPEN (Wave 3)** | Must be fixed and regression-tested before engaging external auditors |
| Wave 2 MEDIUM & LOW findings (`AUD-011`–`AUD-020`) triaged / fixed | **OPEN (Wave 3)** | Address or record explicit accepted-risk rationale |
| Property & FFI negative test coverage expanded (`AUD-018`) | **OPEN (Wave 3)** | Add failing-input tests for double-free, NUL truncation, deep JSON, and simultaneous freshness violations |
| Formal cryptographic primitives selected (`D1`–`D5`, `B15`) | **OUT OF SCOPE (v0)** | Required before any production or cryptographic-verification audit |

---

## 8. Status after the baseline (2026-12-24)

Checked against commit `4a4942e`. The line counts and results above are for the baseline and are not updated. Details of the fixes are in the [Wave 2 report](audit-wave2-report.md), section 9. A later review found more issues and records their status in the [Wave 4 report](audit-wave4-report.md), section 7. This file does not re-verify the Wave 4 rows.

Runs on 2026-12-24, all passing:

| Command or suite | Result |
| --- | --- |
| `cargo test --locked --workspace` | 216 passed, 0 failed |
| `cargo test --locked --all-features` in `experimental/cipherrep-comms` | 101 passed, 0 failed |
| Python SDK tests | 44 passed |
| C11 ABI test with `-Wall -Wextra -Werror` | passed |
| `go test ./...` in `sdk/go/cipherrep` | passed |
| `sdk.test.mjs` and `parity.test.mjs` after `tools/build_wasm.py` | 26 passed, 0 failed |
| `web-studio.test.mjs` | 29 passed, 0 failed |
| `tools/compare_evaluators.py`, `tools/selftest_evaluators.py` | 177 of 177 agree; 0 failures |
| `tools/validate_schemas.py` and `--selftest`, with `jsonschema` | 0 findings; 37 cases, 0 failed |

Not run here: clippy, `go vet`, the browser test, sanitizers and release IR inspection.

### Wave 2 findings

| ID | Status | Evidence |
| --- | --- | --- |
| `AUD-001` | RESOLVED | [test_sdk.py](../sdk/python/cipherrep/test_sdk.py), `test_no_double_free_on_decode_error_aud_001`. |
| `AUD-002` | RESOLVED | [ratchet_tests.rs](../experimental/cipherrep-comms/tests/ratchet_tests.rs), `tampering_prev_chain_len_on_dh_ratchet_fails_aead_and_preserves_state`. |
| `AUD-003` | RESOLVED | Entries are boxed in [src/retention.rs](../experimental/cipherrep-comms/src/retention.rs) and [src/ratchet.rs](../experimental/cipherrep-comms/src/ratchet.rs); comms tests pass. Release IR not rechecked. |
| `AUD-004` | PARTIAL | `zeroize` features are set in [Cargo.toml](../experimental/cipherrep-comms/Cargo.toml). Upstream limits remain, listed in [SECURITY_STATUS.md](../experimental/cipherrep-comms/SECURITY_STATUS.md). |
| `AUD-005` | RESOLVED | [src/otp.rs](../experimental/cipherrep-comms/src/otp.rs) wraps the pad before any check; `otp_new_error_paths_with_spare_capacity_fail_closed`. |
| `AUD-006` | RESOLVED | Embedded NUL and invalid UTF-8 cases in [test_c_abi.c](../sdk/c/test_c_abi.c), [test_sdk.py](../sdk/python/cipherrep/test_sdk.py) and [cipherrep_test.go](../sdk/go/cipherrep/cipherrep_test.go). |
| `AUD-007` | RESOLVED | Size, alignment and limit checks in [lib.rs](../crates/cipherrep-ffi/src/lib.rs); cases in the C, Python and Go tests. Later FFI findings are W4-AUD-004 and W4-AUD-005. |
| `AUD-008` | RESOLVED | [pipeline.rs](../crates/cipherrep-verifier/src/pipeline.rs), `lifecycle_gate_valid_status_fails_closed_non_overclaim`. |
| `AUD-009` | RESOLVED | Depth, `-0`, UTF-8 length and surrogate cases in [sdk.test.mjs](../sdk/wasm-ts/test/sdk.test.mjs). The package now runs the Rust core through WASM. |
| `AUD-010` | RESOLVED | [compare_evaluators.py](../tools/compare_evaluators.py) agrees on 177 of 177 fixtures; [selftest_evaluators.py](../tools/selftest_evaluators.py) has the parity cases. |
| `AUD-011` | RESOLVED | `SecretKey::try_new_with` and zeroizing nonces in [src/aead.rs](../experimental/cipherrep-comms/src/aead.rs). Release IR not rechecked. |
| `AUD-012` | RESOLVED | `pad_to_block` returns `PlaintextBuf` ([src/aead.rs](../experimental/cipherrep-comms/src/aead.rs)); fixed-size `NonceBytes` ([src/ratchet.rs](../experimental/cipherrep-comms/src/ratchet.rs)). |
| `AUD-013` | RESOLVED | `static_psk_session_rejects_self_reflection_and_preserves_recv_counter` in [ratchet_tests.rs](../experimental/cipherrep-comms/tests/ratchet_tests.rs). |
| `AUD-014` | RESOLVED | Widened expiry arithmetic and the `now < sent_at` rejection in [src/retention.rs](../experimental/cipherrep-comms/src/retention.rs); comms tests pass. |
| `AUD-015` | RESOLVED | B15 machines return `CAPABILITY_UNAVAILABLE` ([lifecycle.rs](../crates/cipherrep-sdk/src/lifecycle.rs)); cases in [test_sdk.py](../sdk/python/cipherrep/test_sdk.py). |
| `AUD-016` | RESOLVED | `AUD-016` cases in [web-studio.test.mjs](../apps/refapp-web/tests/web-studio.test.mjs). |
| `AUD-017` | RESOLVED | Set-based duplicate check in the [SDK parser](../crates/cipherrep-sdk/src/json.rs), which the reference CLI shares, and in the [conformance parser](../crates/cipherrep-conformance/src/json.rs); 2,000-key test. |
| `AUD-018` | RESOLVED | Outcomes are asserted in [model.rs](../crates/cipherrep-lifecycle/tests/model.rs) (with a retention model), [property.rs](../crates/cipherrep-verifier/tests/property.rs) and [fuzz_parser.rs](../crates/cipherrep-conformance/tests/fuzz_parser.rs) (independent freshness faults). |
| `AUD-019` | RESOLVED | Redacted `Debug` in [types.rs](../crates/cipherrep-sdk/src/types.rs); `debug_formatting_redacts_raw_bytes_on_policy_document_and_presentation_input`. |
| `AUD-020` | DOCUMENTED, code trade-off kept | Described in [SECURITY_STATUS.md](../experimental/cipherrep-comms/SECURITY_STATUS.md). |

### Section 7 rows

| Checklist item | Status |
| --- | --- |
| `tools/validate_schemas.py` with `jsonschema` | DONE. Passed here; CI runs it ([docs validation](../.github/workflows/docs-validation.yml)). |
| CRITICAL and HIGH findings (`AUD-001` to `AUD-010`) | DONE except `AUD-004`, which is PARTIAL. |
| MEDIUM and LOW findings (`AUD-011` to `AUD-020`) | DONE. `AUD-020` is documented and not changed in code. |
| Negative test coverage (`AUD-018`) | DONE for double-free, NUL truncation, deep JSON and combined freshness faults. |
| Primitives (`D1` to `D5`, `B15`) | Unchanged. Open and out of scope. |

### Refresh on main (2026-12-28)

Checked against `main` (`c1b86828f3f6d2a131566e9733c9f040c62540aa`) and documented in [repo-inventory.json](../docs/engineering/repo-inventory.json) (not an external audit):

- **Expanded scope since baseline (`f1ea627a`):** 9 root Rust crates (adding `crates/cipherrep-refapp` and `crates/cipherrep-wasm` accepted under [ADR-0011](../docs/adr/0011-rust-wasm-binding.md)), `sdk/wasm-ts` backed by Rust/WASM (`AUD-009` resolved), 177 conformance fixtures across 8 profiles with 3-way evaluator parity, 141 shared typed-call SDK parity vectors ([vectors.json](../tests/sdk-parity/vectors.json)) across Rust/Python/Go/WASM-TS, and 2 isolated `experimental-unqualified` workspaces (`experimental/cipherrep-comms` and `experimental/cipherrep-dcbor`, checked in [experimental-ci.yml](../.github/workflows/experimental-ci.yml)).
- **Security documentation refresh:** [privacy-leakage-matrix.md](privacy-leakage-matrix.md) now covers caller-visible outputs, error detail (`OD-S5`), and local storage/egress boundaries across C, Python, Go, WASM/TS, and Reference Studio; `RF-18` is closed in [trust-compartmentalization.md](trust-compartmentalization.md) and [review-findings.md](review-findings.md).
- **Still open / required before external release audit:** Owner gates `D1`–`D5`, license selection (`UNLICENSED`), [ADR-0010](../docs/adr/0010-rust-workspace-crate-layout.md) general approval, `B15` (`snapshot`/`presentation` machines), upstream RustCrypto `hkdf`/`hmac`/`sha2` internal zeroization (`AUD-004`), multi-OS/release SBOM qualification ([cr-eng-001-gate-status.md](../docs/engineering/cr-eng-001-gate-status.md)), and independent human cryptographic review.
