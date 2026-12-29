# `cipherrep-refapp` — Reference Application CLI & Library

> **STATUS: MOCK / NONCRYPTOGRAPHIC (Stage R-B, PROVISIONAL).**
> This crate exercises noncryptographic CipherRep protocol gates strictly through `cipherrep-sdk` over synthetic inputs. It implements **no** cryptography, **no** signatures, **no** zero-knowledge proofs, **no** key material, and **no** network transport. It is **not production-ready** and makes **no** anonymity, unlinkability, or security claim.

Part of the Circuit Drift Labs CipherRep workspace ([CDL-BRANDING.md](../../CDL-BRANDING.md), [docs/reference-app/README.md](../../docs/reference-app/README.md)).

## Architecture & Dependency Boundary

- **Layer (PROVISIONAL):** `composition` ([crates/layers.json](../layers.json)).
- **Workspace dependency:** depends **only** on `cipherrep-sdk` (`adapter` layer). It has zero direct dependencies on `cipherrep-types`, `cipherrep-reputation`, `cipherrep-verifier`, `cipherrep-lifecycle`, or `cipherrep-conformance`.
- **External dependencies:** reuses only the already-locked `serde` and `serde_json` runtime crates with zero new external dependencies. CLI argument parsing uses the Rust standard library only.
- **No network, no telemetry, no default persistence:** files are written only when an explicit `--out <FILE>` flag is passed. Explicit `--out` writes are crash-safe and atomic: `cipherrep-refapp` validates that the parent directory exists and that the target, if it exists, is a regular file (directories, symlinks such as `/dev/stdout`, FIFOs and device nodes are refused), creates a unique sibling temporary file via `create_new(true)`, flushes data with `sync_all()`, closes the handle, and atomically renames into place—removing any temporary sibling file and leaving pre-existing targets intact on error. On Unix a replaced file keeps its read, write and execute permission bits; ownership is not carried over. Input files must also be regular files, checked before they are opened.
- **Privacy redaction:** raw `ratings` arrays, `counterparty_id` values, `challenge_id` values, and `seen_challenges` lists are never logged or emitted in outputs; summaries report counts and thresholds only.

## Mandatory Stage R-B Output Rules

All outputs enforce [docs/reference-app/architecture.md](../../docs/reference-app/architecture.md) section 5.1 (rules 1–7):

1. Every human-readable output starts on line 1 with:
   `MOCK OUTPUT: NOT A CIPHERREP PROOF. NO CRYPTOGRAPHY. SYNTHETIC DATA.`
2. Every machine-readable JSON output uses the dedicated `MockEnvelope` Rust type with `"schema": "refapp-mock-v0"`, `"mode": "MOCK"`, `"crypto": "none"`, `"suite_id": null`, and `"banner"`.
3. Passing R0 arithmetic checks emit `"arithmetic_gate": "PASS"` and `"status": null` (omitted in human output), never `"status": "VALID"`.
4. Lifecycle and retention checks emit `"lifecycle_gate": "CONTINUE"` (with `"final_state"`) or `"lifecycle_gate": "INVALID"` (with `"reason"`), never under `"status"`.
5. Pending cryptographic, completeness, revocation, or trust gates are reported under `"gate_pending"` and `"gap"` (`GAP-D`, `GAP-R`, `GAP-C`, `GAP-T`), never faked as passes.
6. A runtime safety guard verifies rendered output before printing and exits nonzero if any unsafe output would ever be emitted without the `MOCK` banner or with a `VALID` status.

## Commands

Run from the repository root with `cargo run -q -p cipherrep-refapp -- <command>`:

```text
cipherrep-refapp onboarding [--json] [--out FILE]
cipherrep-refapp run-scenario <DS-001..DS-025 | --all> [--fixtures-dir DIR] [--json] [--out FILE]
cipherrep-refapp run-fixture <fixture-id-or-path> [--fixtures-dir DIR] [--json] [--out FILE]
cipherrep-refapp check --policy <policy.json> --input <input.json> [--major N] [--json] [--out FILE]
cipherrep-refapp pipeline --input <pipeline.json> [--json] [--out FILE]
cipherrep-refapp diversity --input <diversity.json> [--json] [--out FILE]
cipherrep-refapp messaging-demo --class <conversational|evidence> --policy <no-expiry|after-send:N|after-read:N> --sent-at N [--read-at N] --now N --action <inspect|expire|purge> [--json] [--out FILE]
cipherrep-refapp pseudonym-preview --domain <domain_id> --audience <audience_id> [--json] [--out FILE]
cipherrep-refapp verify-bundle --input <bundle.json> [--json] [--out FILE]
cipherrep-refapp doctor [--json] [--out FILE]
cipherrep-refapp --help | --version
```

### State Integrity & Diagnostics (`verify-bundle`, `doctor`, Atomic `--out`)

- **`verify-bundle --input <FILE> [--json] [--out FILE]`**: Parses a previously exported `refapp-mock-v0` JSON bundle (single `MockEnvelope` or `MockBatchEnvelope`) using strict I-JSON parsing (rejecting non-UTF-8 bytes, UTF-8 BOM, duplicate keys, and trailing data) and fails closed on any anti-overclaim or envelope violation (`schema != "refapp-mock-v0"`, `mode != "MOCK"`, `crypto != "none"`, `suite_id != null`, missing/mismatched `banner`, or forged `status` of `"VALID"` or `"CONTINUE"`, verified recursively across batch `scenarios`). Note: bundle verification checks Stage R-B JSON envelope invariants only and is not cryptographic signature or proof verification.
- **`doctor [--json] [--out FILE]`**: Emits structured noncryptographic diagnostics (`mode: "MOCK"`, `crypto: "none"`, `sdk_contract_version: "0.2.0"`), explicit capability inventory (`network: false`, `ambient_clock: false`, `ambient_env: false`, `default_persistence: false`, `atomic_explicit_out: true`), open decision gates (`D1`–`D5`, `UNLICENSED`), and non-goals without reading environment variables or touching network/filesystem (except explicit `--out`).

### Examples

```text
cargo run -q -p cipherrep-refapp -- onboarding
cargo run -q -p cipherrep-refapp -- doctor --json
cargo run -q -p cipherrep-refapp -- run-scenario DS-001
cargo run -q -p cipherrep-refapp -- run-scenario --all --json --out bundle.json
cargo run -q -p cipherrep-refapp -- verify-bundle --input bundle.json --json
cargo run -q -p cipherrep-refapp -- run-fixture pipe-all-gates-pass-continue --json
cargo run -q -p cipherrep-refapp -- messaging-demo --class evidence --policy no-expiry --sent-at 1000 --now 5000 --action purge
cargo run -q -p cipherrep-refapp -- pseudonym-preview --domain marketplace.trade --audience verifier-1
```

For `messaging-demo`, `summary.evidence_preserved` is true only when the mock SDK
reports retained reputation evidence or refuses an evidence purge with
`POLICY_MISMATCH`. A false value means this invocation did not confirm preservation.
Conversational messages always report false because they do not evaluate evidence.

### Try your own policy, ratings, and diversity (`check`, `pipeline`, `diversity`)

Run these from the repository root. The data is synthetic.

```text
cargo run -q -p cipherrep-refapp -- check --policy crates/cipherrep-refapp/examples-data/policy.json --input crates/cipherrep-refapp/examples-data/ratings.json
cargo run -q -p cipherrep-refapp -- pipeline --input tests/fixtures/pipeline/pipe-all-gates-pass-continue.json
cargo run -q -p cipherrep-refapp -- diversity --input crates/cipherrep-refapp/examples-data/diversity.json
```

- `--policy`: see [policy.json](examples-data/policy.json). The members are described under "First program" in the [SDK README](../../sdk/README.md).
- `check --input`: a JSON object with `ratings`, an array of integers, and an optional `label`. See [ratings.json](examples-data/ratings.json).
- `pipeline --input`: the shape is in the PROVISIONAL [pipeline input schema](../../spec/schemas/profiles/P10-pipeline.input.schema.json). The command also accepts a `P10-pipeline` fixture, which holds that object under `input`.
- `diversity --input`: the shape is in the PROVISIONAL [diversity input schema](../../spec/schemas/profiles/P11-diversity-confidence.input.schema.json). See [diversity.json](examples-data/diversity.json). The command also accepts a `P11-diversity-confidence` fixture, which holds that object under `input`. Raw `counterparty_id` values and individual ratings are never emitted in outputs.

A passing result is `arithmetic_gate: PASS`, `pipeline_gate: CONTINUE`, or `diversity_gate: CONTINUE`. None verifies anything cryptographically.

## Open Owner Decisions & Non-Goals

Full cryptographic verification, completeness proofs, custodian trust roots, canonical wire encodings, and revocation/unlinkability claims remain blocked by open owner decisions **D1–D5** ([docs/decision-register.md](../../docs/decision-register.md)). Do not supply real user ratings, personal identifiers, or key material to this tool ([docs/reference-app/privacy-and-data-handling.md](../../docs/reference-app/privacy-and-data-handling.md)).
