//! Noncryptographic Stage R-B Reference Application CLI & Library for CipherRep.
//!
//! Layer: `composition` (PROVISIONAL; depends strictly on `cipherrep-sdk`).
//!
//! # Stage R-B Scope & Safety Invariants
//!
//! - **MOCK / NONCRYPTOGRAPHIC:** No cryptography, signatures, commitments, zero-knowledge proofs,
//!   or key material exist in this crate.
//! - **Strict SDK boundary:** Every protocol check delegates to `cipherrep-sdk`.
//! - **Anti-overclaim rules (`docs/reference-app/architecture.md` §5.1, rules 1–7):**
//!   - Every human-readable output begins with [`MOCK_BANNER`].
//!   - Every machine-readable output uses [`MockEnvelope`] (`schema: "refapp-mock-v0"`,
//!     `mode: "MOCK"`, `crypto: "none"`, `suite_id: null`).
//!   - Passing R0 arithmetic emits `arithmetic_gate: PASS` and `status: null` (never `status: VALID`).
//!   - Lifecycle and retention results emit under `lifecycle_gate` (never `status`).
//!   - Pending cryptographic/completeness/revocation/trust gates emit `gate_pending` and `gap`.
//! - **Privacy & data handling:** Zero network access, zero telemetry, zero default persistence
//!   (files are written only when explicit `--out` is passed), and raw `ratings` arrays and
//!   challenge strings are never logged.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod cli;
pub mod envelope;
pub mod format;
mod json;
pub mod onboarding;
pub mod runner;
pub mod scenarios;
pub mod storage;

pub use crate::envelope::{
    BundleVerification, MOCK_BANNER, MOCK_CRYPTO, MOCK_MODE, MOCK_SCHEMA, MockBatchEnvelope,
    MockEnvelope, MockVerifierStatus, NullSuite, RefAppError, provisional_notice_for,
    verify_mock_bundle_json, verify_output_safety,
};
pub use crate::format::{render_batch, render_envelope};
pub use crate::onboarding::{ONBOARDING_STEPS, OnboardingStep, run_onboarding};
pub use crate::runner::{
    DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_LIST_LENGTH, SDK_CONTRACT_VERSION, default_client_config,
    find_fixture_by_id, resolve_fixtures_dir, run_check_str, run_diversity_str, run_doctor,
    run_fixture_str, run_fixture_target, run_messaging_demo, run_pipeline_str,
    run_pseudonym_preview, run_verify_bundle_str,
};
pub use crate::scenarios::{
    SCENARIOS, ScenarioKind, ScenarioSpec, find_scenario, run_all_scenarios, run_scenario,
};
pub use crate::storage::{read_bounded_bytes, read_bounded_utf8, write_atomic_file};
