//! Affine request, entropy, and prepared-attempt capabilities.
//!
//! Capabilities are one-shot values: preparation consumes both the reviewed
//! request and any supplied entropy. Request entropy is zeroizing and its root
//! is exposed only to the crate-internal signer.

use core::fmt;

use sha2::{Digest, Sha256};

use crate::canonical::TailView;
use crate::types::secret_bytes::SecretBytes;
use crate::types::sign_input::SignInput;
use crate::ur::ur_encode::UrTypeTag;

use super::identity::{
    AttemptId, IdentityError, RequestDigest, RequestIdentity, ReviewDigest, SessionIdentity,
};

impl ReviewDigest {
    /// Hash canonical review lines with unambiguous segment framing.
    ///
    /// The byte stream is `shlosilo/review/v2 || u64_le(len) || segment` for
    /// every segment, in display order. The empty iterator hashes only the
    /// domain and is the non-review-gated shell case.
    pub fn from_canonical_segments<'a>(segments: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"shlosilo/review/v2");
        for segment in segments {
            hasher.update((segment.len() as u64).to_le_bytes());
            hasher.update(segment);
        }
        Self(hasher.finalize().into())
    }
}

/// Entropy policy selected by forms preflight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntropyRequirement {
    /// The operation is deterministic and must not consume request entropy.
    None,
    /// The operation requires exactly one request-bound entropy capability.
    Once,
}

/// One-shot request entropy obtained at the platform trust boundary.
///
/// Construction does not prove freshness. The platform/source layer is
/// responsible for obtaining fresh bytes for each attempt. The owned root is
/// zeroized on drop as a best-effort secret-lifetime measure.
pub struct RequestEntropy {
    root: SecretBytes<32>,
    attempt_id: AttemptId,
}

impl RequestEntropy {
    /// Construct request entropy for an already-derived attempt identifier.
    ///
    /// This is the only production constructor. It binds the supplied root to
    /// `attempt_id` but does not establish that the root is fresh.
    pub fn from_platform(root: SecretBytes<32>, attempt_id: AttemptId) -> Self {
        Self { root, attempt_id }
    }

    /// Return the attempt identifier to which this entropy is bound.
    pub fn attempt_id(&self) -> AttemptId {
        self.attempt_id
    }

    /// Borrow the root for the crate-internal signer.
    pub(crate) fn root(&self) -> &[u8; 32] {
        self.root.expose()
    }
}

impl fmt::Debug for RequestEntropy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestEntropy")
            .field("attempt_id", &self.attempt_id)
            .finish_non_exhaustive()
    }
}

/// An immutable reviewed request bound to its canonical identity and attempt.
///
/// The request slice, identity payload, review digest, request digest, and
/// attempt identifier all describe the same review. The value is affine and
/// cannot be cloned or copied.
pub struct ReviewedRequest<'a> {
    request: &'a [u8],
    review_digest: ReviewDigest,
    request_digest: RequestDigest,
    identity: RequestIdentity<'a>,
    attempt_id: AttemptId,
    sign_input: SignInput<'a>,
    type_tag: UrTypeTag,
    tail: TailView,
}

impl<'a> ReviewedRequest<'a> {
    /// Review a request and derive its canonical digests and attempt identifier.
    ///
    /// `request` must byte-match `identity.payload`. The mismatch guard runs
    /// before identity validation or hashing so a capability can never carry
    /// request bytes different from those committed by its identity.
    pub fn review(
        request: &'a [u8],
        identity: RequestIdentity<'a>,
        sign_input: SignInput<'a>,
        tail: TailView,
        review_model: &[u8],
        session_id: SessionIdentity,
        attempt_nonce: u64,
    ) -> Result<Self, ReviewError> {
        if request != identity.payload {
            return Err(ReviewError::RequestPayloadMismatch);
        }
        Self::review_with_digest(
            request,
            identity,
            sign_input,
            tail,
            ReviewDigest::from_canonical_model(review_model),
            session_id,
            attempt_nonce,
        )
    }

    /// Review a request with a digest already computed from the displayed lines.
    ///
    /// Guards and derivation are identical to [`Self::review`]; only the review
    /// digest source differs. The payload-mismatch guard still runs before
    /// identity validation or hashing.
    pub fn review_with_digest(
        request: &'a [u8],
        identity: RequestIdentity<'a>,
        sign_input: SignInput<'a>,
        tail: TailView,
        review_digest: ReviewDigest,
        session_id: SessionIdentity,
        attempt_nonce: u64,
    ) -> Result<Self, ReviewError> {
        if request != identity.payload {
            return Err(ReviewError::RequestPayloadMismatch);
        }

        let request_digest = identity.request_digest()?;
        let type_tag = match core::str::from_utf8(identity.type_tag) {
            Ok(name) => UrTypeTag::from_name(name),
            Err(_) => return Err(ReviewError::UnknownTypeTag),
        };
        if matches!(type_tag, UrTypeTag::Unknown) {
            return Err(ReviewError::UnknownTypeTag);
        }
        let attempt_id = AttemptId::derive(request_digest, session_id, attempt_nonce);
        Ok(Self {
            request,
            review_digest,
            request_digest,
            identity,
            attempt_id,
            sign_input,
            type_tag,
            tail,
        })
    }

    /// Return the exact reviewed request bytes.
    pub fn request(&self) -> &'a [u8] {
        self.request
    }

    /// Return the digest of the canonical semantic review model.
    pub fn review_digest(&self) -> ReviewDigest {
        self.review_digest
    }

    /// Return the digest of the complete canonical request identity and payload.
    pub fn request_digest(&self) -> RequestDigest {
        self.request_digest
    }

    /// Return the identity used to derive the request digest.
    pub fn identity(&self) -> RequestIdentity<'a> {
        self.identity
    }

    #[cfg(test)]
    pub(crate) fn identity_mut(&mut self) -> &mut RequestIdentity<'a> {
        &mut self.identity
    }

    #[cfg(test)]
    pub(crate) fn request_digest_mut(&mut self) -> &mut RequestDigest {
        &mut self.request_digest
    }

    /// Return the one-shot attempt identifier bound to this review.
    pub fn attempt_id(&self) -> AttemptId {
        self.attempt_id
    }

    /// Return the parsed UR type tag bound to the raw identity bytes.
    pub(crate) fn type_tag(&self) -> UrTypeTag {
        self.type_tag
    }

    /// Return the canonical wire-tail view bound to this review.
    pub(crate) fn tail(&self) -> TailView {
        self.tail
    }

    /// Return the borrowed seed when this review uses a handle-backed session or direct seed input.
    #[cfg(test)]
    pub(crate) fn seed(&self) -> Option<&'a [u8; 64]> {
        match &self.sign_input {
            SignInput::Seed { seed } => Some(*seed),
            SignInput::Session(session) => Some(session.seed().expose()),
            SignInput::Mnemonic { .. } => None,
        }
    }

    /// Rebind the canonical type-tag storage while preserving the signing-input
    /// variant. Session reviews must keep the same live session; Mnemonic input
    /// cannot be duplicated through a borrowed rebind and is rejected.
    pub(crate) fn rebind_type_tag(
        &self,
        type_tag: &'a [u8],
        session_id: SessionIdentity,
        attempt_nonce: u64,
    ) -> Result<Self, ReviewError> {
        let sign_input = match &self.sign_input {
            SignInput::Seed { seed } => SignInput::Seed { seed },
            SignInput::Session(session) => SignInput::Session(session),
            SignInput::Mnemonic { .. } => {
                return Err(ReviewError::Identity(IdentityError::UnknownChainId(
                    self.identity.chain_id,
                )))
            }
        };
        let identity = RequestIdentity {
            type_tag,
            ..self.identity
        };
        let rebound = Self::review_with_digest(
            self.request,
            identity,
            sign_input,
            self.tail,
            self.review_digest,
            session_id,
            attempt_nonce,
        )
        .map_err(|_| {
            ReviewError::Identity(IdentityError::UnknownChainId(self.identity.chain_id))
        })?;
        if rebound.request_digest() != self.request_digest
            || rebound.attempt_id() != self.attempt_id
        {
            return Err(ReviewError::Identity(IdentityError::UnknownChainId(
                self.identity.chain_id,
            )));
        }
        Ok(rebound)
    }

    /// Consume the review and return its bound signing input.
    pub(crate) fn into_sign_input(self) -> SignInput<'a> {
        self.sign_input
    }
}

impl fmt::Debug for ReviewedRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReviewedRequest")
            .field("request_len", &self.request.len())
            .field("review_digest", &self.review_digest)
            .field("request_digest", &self.request_digest)
            .field("attempt_id", &self.attempt_id)
            .field("type_tag", &self.type_tag)
            .field("tail", &self.tail)
            .finish_non_exhaustive()
    }
}

/// A prepared one-shot attempt consumed by the signer.
///
/// The public variants preserve the frozen interface and can be constructed
/// directly. The production `sign_prepared` entry must therefore revalidate
/// request/entropy attempt binding instead of assuming [`Self::prepare`] ran.
#[derive(Debug)]
pub enum PreparedAttempt<'a> {
    /// Deterministic attempt carrying only its reviewed request.
    Deterministic(ReviewedRequest<'a>),
    /// Randomized attempt carrying review and same-attempt request entropy.
    Randomized {
        /// Reviewed request bound to this attempt.
        reviewed: ReviewedRequest<'a>,
        /// Request entropy bound to the same attempt identifier.
        entropy: RequestEntropy,
    },
}

impl<'a> PreparedAttempt<'a> {
    /// Consume a review and optional entropy according to the preflight policy.
    ///
    /// Deterministic preparation rejects supplied entropy. Randomized
    /// preparation requires entropy and rejects a different attempt identifier.
    pub fn prepare(
        reviewed: ReviewedRequest<'a>,
        requirement: EntropyRequirement,
        entropy: Option<RequestEntropy>,
    ) -> Result<Self, PrepareError> {
        match (requirement, entropy) {
            (EntropyRequirement::None, None) => Ok(Self::Deterministic(reviewed)),
            (EntropyRequirement::None, Some(_)) => Err(PrepareError::UnexpectedEntropy),
            (EntropyRequirement::Once, None) => Err(PrepareError::MissingEntropy),
            (EntropyRequirement::Once, Some(entropy)) => {
                let expected = reviewed.attempt_id;
                let actual = entropy.attempt_id;
                if expected != actual {
                    return Err(PrepareError::AttemptMismatch { expected, actual });
                }
                Ok(Self::Randomized { reviewed, entropy })
            }
        }
    }

    /// Borrow the reviewed request carried by this attempt.
    pub fn reviewed(&self) -> &ReviewedRequest<'a> {
        match self {
            Self::Deterministic(reviewed) | Self::Randomized { reviewed, .. } => reviewed,
        }
    }

    /// Borrow request entropy for a randomized attempt, if present.
    pub fn entropy(&self) -> Option<&RequestEntropy> {
        match self {
            Self::Deterministic(_) => None,
            Self::Randomized { entropy, .. } => Some(entropy),
        }
    }
}

/// Rejection reasons for constructing a reviewed request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewError {
    /// The canonical request identity was invalid.
    Identity(IdentityError),
    /// The request bytes differed from the identity payload.
    RequestPayloadMismatch,
    /// The identity type tag was not valid UTF-8 or was unknown to the UR registry.
    UnknownTypeTag,
}

impl From<IdentityError> for ReviewError {
    fn from(error: IdentityError) -> Self {
        Self::Identity(error)
    }
}

/// Rejection reasons for preparing an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrepareError {
    /// Randomized preparation was requested without entropy.
    MissingEntropy,
    /// Deterministic preparation was given entropy.
    UnexpectedEntropy,
    /// Request entropy belonged to a different attempt.
    AttemptMismatch {
        /// Attempt identifier derived from the reviewed request.
        expected: AttemptId,
        /// Attempt identifier carried by the supplied entropy.
        actual: AttemptId,
    },
}

#[cfg(test)]
mod tests {
    use super::RequestEntropy;
    use crate::rng::identity::AttemptId;
    use crate::types::SecretBytes;

    #[test]
    fn request_entropy_from_platform_consumes_secret_bytes_owner() {
        let root = [0x5a; 32];
        let attempt_id = AttemptId([0x24; 32]);
        let entropy = RequestEntropy::from_platform(SecretBytes::new(root), attempt_id);
        assert!(core::mem::needs_drop::<RequestEntropy>());
        assert_eq!(entropy.root(), &root);
        assert_eq!(entropy.attempt_id(), attempt_id);
    }
}
