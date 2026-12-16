//! Independent Rust conformance runner for the CipherRep mock fixture profiles.
//!
//! Tooling layer (PROVISIONAL). Noncryptographic: checks arithmetic and mock
//! labels only; never a verifier API. Reads fixtures from disk; the domain
//! crates it calls perform no I/O.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod json;
pub mod profiles;
pub mod runner;
