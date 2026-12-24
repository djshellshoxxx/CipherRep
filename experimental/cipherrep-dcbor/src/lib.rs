//! Isolated deterministic CBOR encoding experiment (DR-0006 section 8).
//!
//! **Qualification status:** `experimental-unqualified`. Owner gate D4 is OPEN and this crate does
//! not decide it. The bytes, limits, error codes and notation are local to this directory and are
//! not a CipherRep wire format.
//!
//! `PROFILE.md` is the contract. Step numbers in the comments refer to its Decoding and Encoding
//! sections.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod decode;
pub mod encode;
pub mod error;
pub mod limits;
pub mod notation;
pub mod value;

pub use decode::{decode, decode_closed_map};
pub use encode::encode;
pub use error::{DecodeError, DecodeErrorKind, EncodeError, LimitsError, NotationError};
pub use limits::Limits;
pub use value::{Key, Value};
