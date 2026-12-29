//! Signed eligibility authorizations, rating attestations, holder/context binding,
//! scoped pseudonym derivation, and replay/substitution rejection (`DR-0001`/`DR-0003` §8).
//!
//! Qualification status: `experimental-unqualified`. NOT for production use.

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, VerifyingKey};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::keys::{AttestError, HolderKeyPair, IssuerKeyRing, IssuerSigner, push_len_prefixed};
use crate::status_list::SignedStatusList;

/// Domain prefix for signed eligibility authorizations.
pub const DOMAIN_AUTH: &[u8] = b"cipherrep.exp.attest.v0.auth.v1\x00";
/// Domain prefix for signed rating attestations.
pub const DOMAIN_RATING: &[u8] = b"cipherrep.exp.attest.v0.rating.v1\x00";
/// Domain prefix for holder/verifier context-bound presentations.
pub const DOMAIN_PRESENT: &[u8] = b"cipherrep.exp.attest.v0.present.v1\x00";
/// Domain prefix for HKDF-SHA256 per-verifier scoped pseudonyms.
pub const DOMAIN_PSEUDONYM: &[u8] = b"cipherrep.exp.attest.v0.pseudonym.v1\x00";

/// Direction tag for bidirectional rating authorizations (`ADR-0008` #2, `OD-F11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectionTag {
    /// Participant A rates Participant B.
    AtoB = 1,
    /// Participant B rates Participant A.
    BtoA = 2,
}

/// Issuer-signed one-use eligibility authorization bound to a specific rater/holder key and status entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAuthorization {
    /// Issuer identifier.
    pub issuer_id: String,
    /// Issuer key identifier used to sign this authorization.
    pub key_id: String,
    /// Reputation domain identifier.
    pub domain_id: String,
    /// Policy identifier.
    pub policy_id: String,
    /// Epoch identifier.
    pub epoch_id: String,
    /// Commitment to the underlying eligible transaction event.
    pub event_commitment: [u8; 32],
    /// Direction of rating opportunity (`AtoB` vs `BtoA`).
    pub direction: DirectionTag,
    /// Rater's public binding key authorized to produce the rating attestation.
    pub rater_key: [u8; 32],
    /// Subject/holder's public binding key receiving the rating.
    pub subject_key: [u8; 32],
    /// Unique one-use authorization nonce/nullifier seed.
    pub one_use_nonce: [u8; 32],
    /// Stand-in issuance timestamp (inclusive).
    pub issued_at: u64,
    /// Stand-in expiration timestamp (exclusive).
    pub expires_at: u64,
    /// Revocation status list identifier.
    pub status_list_id: String,
    /// Credential index inside `status_list_id`.
    pub status_index: u32,
    /// Raw 64-byte Ed25519 issuer signature.
    pub signature: [u8; 64],
}

/// Unsigned parameters for constructing a [`SignedAuthorization`].
#[derive(Debug, Clone)]
pub struct AuthorizationSpec {
    /// Domain identifier.
    pub domain_id: String,
    /// Policy identifier.
    pub policy_id: String,
    /// Epoch identifier.
    pub epoch_id: String,
    /// Event commitment digest.
    pub event_commitment: [u8; 32],
    /// Bidirectional tag (`AtoB` or `BtoA`).
    pub direction: DirectionTag,
    /// Authorized rater public key bytes.
    pub rater_key: [u8; 32],
    /// Subject/holder public key bytes.
    pub subject_key: [u8; 32],
    /// Unique one-use authorization nonce.
    pub one_use_nonce: [u8; 32],
    /// Issuance timestamp (inclusive).
    pub issued_at: u64,
    /// Expiration timestamp (exclusive).
    pub expires_at: u64,
    /// Offline status list ID.
    pub status_list_id: String,
    /// Entry index in the status list.
    pub status_index: u32,
}

impl SignedAuthorization {
    /// Sign a new eligibility authorization using `issuer`.
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] on empty strings or invalid validity window.
    pub fn issue(issuer: &IssuerSigner, spec: AuthorizationSpec) -> Result<Self, AttestError> {
        if spec.domain_id.is_empty()
            || spec.policy_id.is_empty()
            || spec.epoch_id.is_empty()
            || spec.status_list_id.is_empty()
            || spec.expires_at <= spec.issued_at
        {
            return Err(AttestError::InvalidInput("authorization_spec"));
        }
        let mut auth = Self {
            issuer_id: issuer.issuer_id().to_owned(),
            key_id: issuer.key_id().to_owned(),
            domain_id: spec.domain_id,
            policy_id: spec.policy_id,
            epoch_id: spec.epoch_id,
            event_commitment: spec.event_commitment,
            direction: spec.direction,
            rater_key: spec.rater_key,
            subject_key: spec.subject_key,
            one_use_nonce: spec.one_use_nonce,
            issued_at: spec.issued_at,
            expires_at: spec.expires_at,
            status_list_id: spec.status_list_id,
            status_index: spec.status_index,
            signature: [0u8; 64],
        };
        let transcript = auth.transcript()?;
        auth.signature = issuer.signing_key().sign(&transcript).to_bytes();
        Ok(auth)
    }

    /// Canonical signing transcript bytes.
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] if any field exceeds bounds.
    pub fn transcript(&self) -> Result<Vec<u8>, AttestError> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(DOMAIN_AUTH);
        push_len_prefixed(&mut out, self.issuer_id.as_bytes())?;
        push_len_prefixed(&mut out, self.key_id.as_bytes())?;
        push_len_prefixed(&mut out, self.domain_id.as_bytes())?;
        push_len_prefixed(&mut out, self.policy_id.as_bytes())?;
        push_len_prefixed(&mut out, self.epoch_id.as_bytes())?;
        out.extend_from_slice(&self.event_commitment);
        out.push(self.direction as u8);
        out.extend_from_slice(&self.rater_key);
        out.extend_from_slice(&self.subject_key);
        out.extend_from_slice(&self.one_use_nonce);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        push_len_prefixed(&mut out, self.status_list_id.as_bytes())?;
        out.extend_from_slice(&self.status_index.to_be_bytes());
        Ok(out)
    }

    /// SHA-256 digest over canonical transcript + signature (binds downstream rating attestations).
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] on malformed fields.
    pub fn digest(&self) -> Result<[u8; 32], AttestError> {
        let mut h = Sha256::new();
        h.update(b"cipherrep.exp.attest.v0.auth-digest\x00");
        h.update(self.transcript()?);
        h.update(self.signature);
        Ok(h.finalize().into())
    }

    /// Approximate serialized byte length (transcript + 64-byte signature).
    #[must_use]
    pub fn encoded_byte_len(&self) -> usize {
        self.transcript().map_or(0, |t| t.len() + 64)
    }

    /// Verify issuer key state, strict Ed25519 signature, validity window, and offline status list.
    ///
    /// # Errors
    /// Returns [`AttestError`] on any failed check.
    pub fn verify(
        &self,
        ctx: &VerifierContext<'_>,
        keyring: &IssuerKeyRing,
        status_list: &SignedStatusList,
    ) -> Result<(), AttestError> {
        if self.domain_id != ctx.domain_id
            || self.policy_id != ctx.policy_id
            || self.epoch_id != ctx.epoch_id
        {
            return Err(AttestError::ScopeMismatch);
        }
        if self.expires_at <= self.issued_at {
            return Err(AttestError::InvalidInput("auth_window"));
        }
        if ctx.now < self.issued_at {
            return Err(AttestError::NotYetValid);
        }
        if ctx.now >= self.expires_at {
            return Err(AttestError::Expired);
        }
        let vk = keyring.lookup_for_verification(&self.issuer_id, &self.key_id, self.issued_at)?;
        let transcript = self.transcript()?;
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&transcript, &sig)
            .map_err(|_| AttestError::InvalidSignature)?;

        status_list.verify_entry_active(
            &self.issuer_id,
            &self.status_list_id,
            self.status_index,
            ctx.now,
            ctx.max_list_age,
            keyring,
        )
    }
}

/// Rater-signed rating attestation bound to a [`SignedAuthorization`] and subject holder key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatingAttestation {
    /// Digest of the authorizing [`SignedAuthorization`].
    pub authorization_digest: [u8; 32],
    /// Domain identifier (must equal authorization's domain).
    pub domain_id: String,
    /// Policy identifier (must equal authorization's policy).
    pub policy_id: String,
    /// Epoch identifier (must equal authorization's epoch).
    pub epoch_id: String,
    /// Subject/holder public binding key (must equal authorization's `subject_key`).
    pub subject_key: [u8; 32],
    /// Rater public key (must equal authorization's `rater_key`).
    pub rater_key: [u8; 32],
    /// Synthetic integer rating in `0..=100`.
    pub rating: u8,
    /// Synthetic rating commitment `H("...commit" || rating || nonce)`.
    pub rating_commitment: [u8; 32],
    /// Issuance timestamp (inclusive).
    pub issued_at: u64,
    /// Expiration timestamp (exclusive).
    pub expires_at: u64,
    /// Raw 64-byte Ed25519 rater signature.
    pub signature: [u8; 64],
}

impl RatingAttestation {
    /// Issue a signed rating attestation from `rater` referencing `auth`.
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] if `rating > 100` or `expires_at <= issued_at`,
    /// or [`AttestError::HolderMismatch`] if `rater`'s key does not match `auth.rater_key`.
    pub fn issue(
        rater: &HolderKeyPair,
        auth: &SignedAuthorization,
        rating: u8,
        commitment_nonce: [u8; 32],
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self, AttestError> {
        if rating > 100 || expires_at <= issued_at {
            return Err(AttestError::InvalidInput("rating_attestation"));
        }
        if !bool::from(rater.public_key_bytes().ct_eq(&auth.rater_key)) {
            return Err(AttestError::HolderMismatch);
        }
        let mut ch = Sha256::new();
        ch.update(b"cipherrep.exp.attest.v0.rating-commit\x00");
        ch.update([rating]);
        ch.update(commitment_nonce);
        let rating_commitment: [u8; 32] = ch.finalize().into();

        let mut att = Self {
            authorization_digest: auth.digest()?,
            domain_id: auth.domain_id.clone(),
            policy_id: auth.policy_id.clone(),
            epoch_id: auth.epoch_id.clone(),
            subject_key: auth.subject_key,
            rater_key: rater.public_key_bytes(),
            rating,
            rating_commitment,
            issued_at,
            expires_at,
            signature: [0u8; 64],
        };
        let transcript = att.transcript()?;
        att.signature = rater.signing_key().sign(&transcript).to_bytes();
        Ok(att)
    }

    /// Canonical signing transcript bytes.
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] if any string field exceeds bounds.
    pub fn transcript(&self) -> Result<Vec<u8>, AttestError> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(DOMAIN_RATING);
        out.extend_from_slice(&self.authorization_digest);
        push_len_prefixed(&mut out, self.domain_id.as_bytes())?;
        push_len_prefixed(&mut out, self.policy_id.as_bytes())?;
        push_len_prefixed(&mut out, self.epoch_id.as_bytes())?;
        out.extend_from_slice(&self.subject_key);
        out.extend_from_slice(&self.rater_key);
        out.push(self.rating);
        out.extend_from_slice(&self.rating_commitment);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        Ok(out)
    }

    /// SHA-256 digest of this rating attestation.
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] on malformed fields.
    pub fn digest(&self) -> Result<[u8; 32], AttestError> {
        let mut h = Sha256::new();
        h.update(b"cipherrep.exp.attest.v0.rating-digest\x00");
        h.update(self.transcript()?);
        h.update(self.signature);
        Ok(h.finalize().into())
    }

    /// Approximate serialized byte length (transcript + 64-byte signature).
    #[must_use]
    pub fn encoded_byte_len(&self) -> usize {
        self.transcript().map_or(0, |t| t.len() + 64)
    }

    /// Verify linkage to `auth`, rating bounds, validity window, and strict rater signature.
    ///
    /// # Errors
    /// Returns [`AttestError`] on mismatch, expiry, or signature failure.
    pub fn verify_against_auth(
        &self,
        auth: &SignedAuthorization,
        now: u64,
    ) -> Result<(), AttestError> {
        if self.rating > 100 || self.expires_at <= self.issued_at {
            return Err(AttestError::InvalidInput("rating_attestation"));
        }
        if now < self.issued_at {
            return Err(AttestError::NotYetValid);
        }
        if now >= self.expires_at {
            return Err(AttestError::Expired);
        }
        let expected_digest = auth.digest()?;
        if !bool::from(self.authorization_digest.ct_eq(&expected_digest)) {
            return Err(AttestError::ScopeMismatch);
        }
        if self.domain_id != auth.domain_id
            || self.policy_id != auth.policy_id
            || self.epoch_id != auth.epoch_id
        {
            return Err(AttestError::ScopeMismatch);
        }
        if !bool::from(self.rater_key.ct_eq(&auth.rater_key))
            || !bool::from(self.subject_key.ct_eq(&auth.subject_key))
        {
            return Err(AttestError::HolderMismatch);
        }
        let rater_vk = VerifyingKey::from_bytes(&self.rater_key)
            .map_err(|_| AttestError::InvalidInput("rater_key"))?;
        let transcript = self.transcript()?;
        let sig = Signature::from_bytes(&self.signature);
        rater_vk
            .verify_strict(&transcript, &sig)
            .map_err(|_| AttestError::InvalidSignature)
    }
}

/// Holder-signed presentation binding verifier audience, challenge, expiry, scoped pseudonym,
/// and the presented `(SignedAuthorization, RatingAttestation)` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextBoundPresentation {
    /// Target verifier audience identifier.
    pub verifier_audience: String,
    /// Fresh verifier challenge (non-empty).
    pub verifier_challenge: String,
    /// Presentation purpose label.
    pub purpose: String,
    /// Holder's domain-and-verifier-scoped pseudonym derived via HKDF-SHA256.
    pub scoped_pseudonym: [u8; 32],
    /// Holder public key proving possession (NOTE: directly linkable across verifiers; see DR-0003 §8).
    pub holder_key: [u8; 32],
    /// Digest of the presented rating attestation.
    pub attestation_digest: [u8; 32],
    /// Issuance timestamp (inclusive).
    pub issued_at: u64,
    /// Expiration timestamp (exclusive).
    pub expires_at: u64,
    /// Raw 64-byte Ed25519 holder binding signature.
    pub signature: [u8; 64],
}

/// Derive a deterministic per-verifier, per-domain pseudonym using HKDF-SHA256.
///
/// NOTE (`DR-0003` §8): While two scoped pseudonyms for `V1` and `V2` are computationally
/// unlinkable to each other, revealing a static raw `holder_key` or raw issuer signature
/// alongside them STILL links `V1` and `V2`. Full unlinkability requires anonymous credentials
/// or ZK proofs (gates `D3`/`D5`).
#[must_use]
pub fn derive_scoped_pseudonym(
    holder: &HolderKeyPair,
    domain_id: &str,
    verifier_audience: &str,
) -> [u8; 32] {
    let mut info =
        Vec::with_capacity(DOMAIN_PSEUDONYM.len() + domain_id.len() + verifier_audience.len() + 8);
    info.extend_from_slice(DOMAIN_PSEUDONYM);
    let _ = push_len_prefixed(&mut info, domain_id.as_bytes());
    let _ = push_len_prefixed(&mut info, verifier_audience.as_bytes());

    let hk = Hkdf::<Sha256>::new(
        Some(b"cipherrep.exp.attest.v0.pseudonym-salt"),
        holder.pseudonym_secret(),
    );
    let mut okm = [0u8; 32];
    // 32 bytes is always <= 255 * 32 for HKDF-SHA256, so expand cannot fail.
    let _ = hk.expand(&info, &mut okm);
    okm
}

impl ContextBoundPresentation {
    /// Construct and sign a holder/context-bound presentation for `att`.
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] on empty context fields or bad window, or
    /// [`AttestError::HolderMismatch`] if `holder` is not `att.subject_key`.
    pub fn create(
        holder: &HolderKeyPair,
        att: &RatingAttestation,
        verifier_audience: impl Into<String>,
        verifier_challenge: impl Into<String>,
        purpose: impl Into<String>,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self, AttestError> {
        let verifier_audience = verifier_audience.into();
        let verifier_challenge = verifier_challenge.into();
        let purpose = purpose.into();
        if verifier_audience.is_empty()
            || verifier_challenge.is_empty()
            || purpose.is_empty()
            || expires_at <= issued_at
        {
            return Err(AttestError::InvalidInput("presentation_context"));
        }
        if !bool::from(holder.public_key_bytes().ct_eq(&att.subject_key)) {
            return Err(AttestError::HolderMismatch);
        }
        let scoped_pseudonym = derive_scoped_pseudonym(holder, &att.domain_id, &verifier_audience);
        let mut pres = Self {
            verifier_audience,
            verifier_challenge,
            purpose,
            scoped_pseudonym,
            holder_key: holder.public_key_bytes(),
            attestation_digest: att.digest()?,
            issued_at,
            expires_at,
            signature: [0u8; 64],
        };
        let transcript = pres.transcript()?;
        pres.signature = holder.signing_key().sign(&transcript).to_bytes();
        Ok(pres)
    }

    /// Canonical signing transcript bytes.
    ///
    /// # Errors
    /// Returns [`AttestError::InvalidInput`] if any string exceeds bounds.
    pub fn transcript(&self) -> Result<Vec<u8>, AttestError> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(DOMAIN_PRESENT);
        push_len_prefixed(&mut out, self.verifier_audience.as_bytes())?;
        push_len_prefixed(&mut out, self.verifier_challenge.as_bytes())?;
        push_len_prefixed(&mut out, self.purpose.as_bytes())?;
        out.extend_from_slice(&self.scoped_pseudonym);
        out.extend_from_slice(&self.holder_key);
        out.extend_from_slice(&self.attestation_digest);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        Ok(out)
    }

    /// Approximate serialized byte length (transcript + 64-byte signature).
    #[must_use]
    pub fn encoded_byte_len(&self) -> usize {
        self.transcript().map_or(0, |t| t.len() + 64)
    }
}

/// Replay tracker rejecting duplicate one-use authorization nonces and replayed verifier challenges.
#[derive(Debug, Default, Clone)]
pub struct ReplayTracker {
    seen_auth_nonces: BTreeSet<[u8; 32]>,
    seen_challenges: BTreeSet<(String, String)>,
}

impl ReplayTracker {
    /// Create an empty replay tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a one-use authorization nonce; returns [`AttestError::ReplayDetected`] if already seen.
    ///
    /// # Errors
    /// Returns [`AttestError::ReplayDetected`] on duplicate nonce.
    pub fn consume_auth_nonce(&mut self, nonce: [u8; 32]) -> Result<(), AttestError> {
        if !self.seen_auth_nonces.insert(nonce) {
            return Err(AttestError::ReplayDetected);
        }
        Ok(())
    }

    /// Record a `(verifier_audience, verifier_challenge)` pair; returns [`AttestError::ReplayDetected`]
    /// if already accepted.
    ///
    /// # Errors
    /// Returns [`AttestError::ReplayDetected`] on replayed challenge.
    pub fn consume_challenge(
        &mut self,
        verifier_audience: &str,
        verifier_challenge: &str,
    ) -> Result<(), AttestError> {
        if !self
            .seen_challenges
            .insert((verifier_audience.to_owned(), verifier_challenge.to_owned()))
        {
            return Err(AttestError::ReplayDetected);
        }
        Ok(())
    }
}

/// Expected verifier context for end-to-end attestation presentation verification.
#[derive(Debug, Clone)]
pub struct VerifierContext<'a> {
    /// Expected domain identifier.
    pub domain_id: &'a str,
    /// Expected policy identifier.
    pub policy_id: &'a str,
    /// Expected epoch identifier.
    pub epoch_id: &'a str,
    /// Verifier's own audience identifier.
    pub verifier_audience: &'a str,
    /// Expected verifier challenge.
    pub expected_challenge: &'a str,
    /// Stand-in current verification time.
    pub now: u64,
    /// Maximum acceptable offline status-list snapshot age.
    pub max_list_age: u64,
}

/// Verify an entire `(SignedAuthorization, RatingAttestation, ContextBoundPresentation)` bundle
/// against `ctx`, `keyring`, `status_list`, and `replay_tracker`.
///
/// Updates `replay_tracker` ONLY after all cryptographic, scope, freshness, and revocation checks succeed
/// (transactional: rejected inputs do not pollute replay state).
///
/// # Errors
/// Returns [`AttestError`] on any validation, signature, substitution, revocation, or replay failure.
pub fn verify_presentation_bundle(
    auth: &SignedAuthorization,
    att: &RatingAttestation,
    pres: &ContextBoundPresentation,
    ctx: &VerifierContext<'_>,
    keyring: &IssuerKeyRing,
    status_list: &SignedStatusList,
    replay_tracker: &mut ReplayTracker,
) -> Result<(), AttestError> {
    // 1. Authorization signature, issuer rotation/revocation state, scope, and bitstring status list.
    auth.verify(ctx, keyring, status_list)?;

    // 2. Rating attestation bound to authorization and rater key.
    att.verify_against_auth(auth, ctx.now)?;

    // 3. Presentation context, freshness, holder binding, and strict holder signature.
    if pres.verifier_audience != ctx.verifier_audience
        || pres.verifier_challenge != ctx.expected_challenge
    {
        return Err(AttestError::ScopeMismatch);
    }
    if pres.expires_at <= pres.issued_at {
        return Err(AttestError::InvalidInput("presentation_window"));
    }
    if ctx.now < pres.issued_at {
        return Err(AttestError::NotYetValid);
    }
    if ctx.now >= pres.expires_at {
        return Err(AttestError::Expired);
    }
    let att_digest = att.digest()?;
    if !bool::from(pres.attestation_digest.ct_eq(&att_digest)) {
        return Err(AttestError::ScopeMismatch);
    }
    if !bool::from(pres.holder_key.ct_eq(&att.subject_key)) {
        return Err(AttestError::HolderMismatch);
    }
    let holder_vk = VerifyingKey::from_bytes(&pres.holder_key)
        .map_err(|_| AttestError::InvalidInput("holder_key"))?;
    let pres_transcript = pres.transcript()?;
    let pres_sig = Signature::from_bytes(&pres.signature);
    holder_vk
        .verify_strict(&pres_transcript, &pres_sig)
        .map_err(|_| AttestError::InvalidSignature)?;

    // 4. Replay checks (atomic: check both before mutating either).
    let challenge_key = (
        pres.verifier_audience.clone(),
        pres.verifier_challenge.clone(),
    );
    if replay_tracker
        .seen_auth_nonces
        .contains(&auth.one_use_nonce)
        || replay_tracker.seen_challenges.contains(&challenge_key)
    {
        return Err(AttestError::ReplayDetected);
    }
    replay_tracker.seen_auth_nonces.insert(auth.one_use_nonce);
    replay_tracker.seen_challenges.insert(challenge_key);
    Ok(())
}
