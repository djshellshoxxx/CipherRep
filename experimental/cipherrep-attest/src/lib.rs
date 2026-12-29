//! Isolated experimental attestation, holder/context binding, issuer key rotation, and compact
//! bitstring status-list revocation prototype (`DR-0001`/`DR-0003` §8, gates `D2`/`D3`/`D5`).
//!
//! **Qualification status:** `experimental-unqualified`. NOT for production use.
//! Does NOT select a CipherRep v1 cryptographic suite, wire encoding, or privacy model.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod attest;
pub mod keys;
pub mod status_list;

pub use attest::{
    AuthorizationSpec, ContextBoundPresentation, DOMAIN_AUTH, DOMAIN_PRESENT, DOMAIN_PSEUDONYM,
    DOMAIN_RATING, DirectionTag, RatingAttestation, ReplayTracker, SignedAuthorization,
    VerifierContext, derive_scoped_pseudonym, verify_presentation_bundle,
};
pub use keys::{
    AttestError, HolderKeyPair, IssuerKeyRecord, IssuerKeyRing, IssuerSigner, KeyState,
    MAX_FIELD_LEN,
};
pub use status_list::{
    BitsPerStatus, CredentialStatus, DOMAIN_STATUS_LIST, SignedStatusList, StatusBitstring,
};
