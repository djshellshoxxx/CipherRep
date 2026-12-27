//! Verifier domain: version gate, policy binding and freshness/replay checks.
//!
//! Domain layer (PROVISIONAL; owner approval pending). Noncryptographic: no
//! signature, proof or key material is handled here. Functions are pure: no I/O,
//! no clock, no global state. Time and challenge history are injected by the
//! caller. Inputs are already typed; decoding untyped (JSON-like) input is the
//! tooling layer's job and fails closed there with `INVALID_ENCODING`.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod freshness;
pub mod ident;
pub mod pipeline;
pub mod policy;
pub mod version;

pub use freshness::{ChallengeStore, Presentation, check_freshness, try_check_freshness};
pub use ident::{Identifier, Instant};
pub use pipeline::{
    VerifierGateInput, check_noncrypto_pipeline, check_verifier_pipeline,
    try_check_noncrypto_pipeline,
};
pub use policy::{PresentedBinding, VerifierPolicy, check_policy_binding};
pub use version::{LocalVersion, MessageVersion, check_version_gate};
