//! Shared test/example helper for the public signing capability API.
//!
//! This module deliberately depends only on `shlosilo`'s public forms surface.
//! It can be included from root integration tests, carrier tests, examples, or
//! an external probe with:
//!
//! ```rust
//! #[path = ".../tests/common/capability_sign.rs"]
//! mod capability_sign;
//! ```
//!
//! It does not import `tests/common/mod.rs`, private forms modules, or a
//! zeroization crate. Secret temporaries are scrubbed with local volatile-write
//! guards on every return path.

use core::sync::atomic::{compiler_fence, Ordering};

use shlosilo::business::sign::{
    carve_sign_ws, review_and_classify, sign_prepared, SignInput, SignWs, SignWsLayout,
    SigningRequestContext, WalletKiRecord,
};
use shlosilo::canonical::TailView;
use shlosilo::error::{ShlosiloError, ShlosiloErrorKind};
use shlosilo::network::Network;
use shlosilo::rng::identity::{registry, ReviewDigest, SessionIdentity};
use shlosilo::rng::request::{EntropyRequirement, PrepareError, PreparedAttempt, RequestEntropy};
use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
use shlosilo::types::SecretBytes;
use shlosilo::ur::ur_encode::UrTypeTag;

/// Fixed non-secret session identity used by deterministic test/examples.
pub const DEFAULT_SESSION_ID: SessionIdentity = SessionIdentity([0x53; 32]);

/// Options that are not part of the legacy raw-sign argument list.
#[derive(Clone, Copy)]
pub struct SignOptions<'a> {
    /// Fallback network; request facts still select the effective network.
    pub network: Network,
    /// Canonical XMR wire-tail view.
    pub tail: TailView,
    /// Pairing-beat key-image retention supplied to the signer.
    pub ki_records: &'a [WalletKiRecord],
    /// Key-source discriminant committed into the request identity.
    pub key_source_id: u8,
    /// Stable session identity for attempt derivation.
    pub session_id: SessionIdentity,
    /// Monotonic attempt nonce within the session.
    pub attempt_nonce: u64,
    /// Digest of the canonical review model shown to the operator.
    pub review_digest: ReviewDigest,
    /// Explicit stable account commitment, or `None` to derive it from seed.
    pub account_id: Option<[u8; 32]>,
}

impl<'a> SignOptions<'a> {
    /// Request-appropriate mainnet fallback with all other task defaults.
    pub fn for_tag(tag: UrTypeTag) -> Self {
        let network = match tag {
            UrTypeTag::EthSignRequest | UrTypeTag::EthSignature => Network::EthereumMainnet,
            UrTypeTag::CryptoMoneroTx | UrTypeTag::XmrTxUnsigned | UrTypeTag::XmrTxSigned => {
                Network::MoneroMainnet
            }
            _ => Network::BitcoinMainnet,
        };
        Self {
            network,
            tail: TailView::CAKE,
            ki_records: &[],
            key_source_id: registry::KEY_SOURCE_SEED,
            session_id: DEFAULT_SESSION_ID,
            attempt_nonce: 0,
            review_digest: ReviewDigest::from_canonical_segments(core::iter::empty()),
            account_id: None,
        }
    }
}

impl Default for SignOptions<'static> {
    fn default() -> Self {
        Self::for_tag(UrTypeTag::CryptoPsbt)
    }
}

struct VolatileScrub<'a> {
    bytes: &'a mut [u8],
}

impl<'a> VolatileScrub<'a> {
    fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        self.bytes
    }
}

impl Drop for VolatileScrub<'_> {
    fn drop(&mut self) {
        for byte in self.bytes.iter_mut() {
            // SAFETY: `byte` is a live, aligned, exclusively borrowed mutable
            // reference for the duration of this volatile write.
            unsafe { core::ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

struct Scrub32([u8; 32]);

impl Scrub32 {
    fn from_slice(bytes: &[u8]) -> Result<Self, ShlosiloError> {
        if bytes.len() != 32 {
            return Err(ShlosiloError::new(
                ShlosiloErrorKind::EntropyInjectionInvalid,
            ));
        }
        let mut root = [0u8; 32];
        root.copy_from_slice(bytes);
        Ok(Self(root))
    }
}

impl Drop for Scrub32 {
    fn drop(&mut self) {
        for byte in self.0.iter_mut() {
            // SAFETY: `byte` points into this live stack value.
            unsafe { core::ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

fn prepare_with_workspace<'a>(
    input: SignInput<'a>,
    tag: UrTypeTag,
    payload: &'a [u8],
    entropy: &[u8],
    options: SignOptions<'_>,
    workspace: Option<&mut SignWs<'_>>,
) -> Result<PreparedAttempt<'a>, ShlosiloError> {
    let context = SigningRequestContext {
        type_tag: tag,
        type_tag_bytes: tag.type_name().as_bytes(),
        network: options.network,
        tail: options.tail,
        key_source_id: options.key_source_id,
        account_id: options.account_id,
    };

    let (reviewed, requirement) = {
        #[cfg(feature = "chain-btc")]
        {
            match workspace {
                Some(ws) => review_and_classify(
                    payload,
                    context,
                    input,
                    options.review_digest,
                    options.session_id,
                    options.attempt_nonce,
                    SIGN_OUTPUT_BUF_MAX_LEN,
                    Some(&mut *ws.psbt_arena),
                    Some(&mut *ws.psbt_recs),
                ),
                None => review_and_classify(
                    payload,
                    context,
                    input,
                    options.review_digest,
                    options.session_id,
                    options.attempt_nonce,
                    SIGN_OUTPUT_BUF_MAX_LEN,
                    None,
                    None,
                ),
            }
        }
        #[cfg(not(feature = "chain-btc"))]
        {
            let _ = workspace;
            review_and_classify(
                payload,
                context,
                input,
                options.review_digest,
                options.session_id,
                options.attempt_nonce,
                SIGN_OUTPUT_BUF_MAX_LEN,
                None,
                None,
            )
        }
    }?;

    let request_entropy = match requirement {
        EntropyRequirement::None => None,
        EntropyRequirement::Once => {
            let root = Scrub32::from_slice(entropy)?;
            Some(RequestEntropy::from_platform(
                SecretBytes::new(root.0),
                reviewed.attempt_id(),
            ))
        }
    };

    PreparedAttempt::prepare(reviewed, requirement, request_entropy).map_err(|error| match error {
        PrepareError::MissingEntropy
        | PrepareError::UnexpectedEntropy
        | PrepareError::AttemptMismatch { .. } => {
            ShlosiloError::new(ShlosiloErrorKind::InvariantViolation)
        }
    })
}

fn copy_output(temporary: &[u8], written: usize, out: &mut [u8]) -> Result<usize, ShlosiloError> {
    if written > temporary.len() || written > out.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    out[..written].copy_from_slice(&temporary[..written]);
    Ok(written)
}

/// Review, classify, prepare, and sign through the public capability path.
///
/// The caller owns `ws` and optional `scratch`. A maximum-capacity temporary
/// output is allocated, scrubbed on every exit, and copied into `out` only
/// after signing succeeds. The same `ws` is used for review classification and
/// `sign_prepared`; the BTC parity gate exercises that sequential reuse.
#[allow(clippy::too_many_arguments)]
pub fn sign_with_workspace<'a>(
    input: SignInput<'a>,
    tag: UrTypeTag,
    payload: &'a [u8],
    entropy: &[u8],
    options: SignOptions<'_>,
    ws: &mut SignWs<'_>,
    scratch: Option<&mut [u8]>,
    out: &mut [u8],
) -> Result<usize, ShlosiloError> {
    let mut temporary = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut temporary_guard = VolatileScrub::new(&mut temporary);
    let attempt = prepare_with_workspace(input, tag, payload, entropy, options, Some(ws))?;
    let mut scratch_guard = scratch.map(VolatileScrub::new);
    let scratch_ref = scratch_guard.as_mut().map(VolatileScrub::as_mut_slice);
    let written = sign_prepared(
        attempt,
        options.ki_records,
        Some(ws),
        scratch_ref,
        temporary_guard.as_mut_slice(),
    )?;
    copy_output(temporary_guard.as_mut_slice(), written, out)
}

/// Legacy-shaped convenience entry backed only by the public capability API.
///
/// Allocates a caller workspace plus the maximum-capacity temporary output,
/// scrubs both on every exit, and copies the signed artifact into `out`.
#[allow(clippy::too_many_arguments)]
pub fn sign<'a>(
    input: SignInput<'a>,
    tag: UrTypeTag,
    payload: &'a [u8],
    entropy: &[u8],
    out: &mut [u8],
) -> Result<usize, ShlosiloError> {
    sign_with_options(input, tag, payload, entropy, SignOptions::for_tag(tag), out)
}

/// Capability signing with explicit network/tail/retention/identity options.
#[allow(clippy::too_many_arguments)]
pub fn sign_with_options<'a>(
    input: SignInput<'a>,
    tag: UrTypeTag,
    payload: &'a [u8],
    entropy: &[u8],
    options: SignOptions<'_>,
    out: &mut [u8],
) -> Result<usize, ShlosiloError> {
    let mut backing = vec![0u8; SignWsLayout::compute().total];
    let mut backing_guard = VolatileScrub::new(&mut backing);
    let mut ws = carve_sign_ws(backing_guard.as_mut_slice())
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
    sign_with_workspace(input, tag, payload, entropy, options, &mut ws, None, out)
}

/// Review and classify without signing, returning the public one-shot attempt.
///
/// Deterministic requests ignore `entropy`. Randomized requests require
/// exactly 32 bytes and bind them to the reviewed attempt identifier through
/// `RequestEntropy::from_platform`.
pub fn review_and_prepare<'a>(
    input: SignInput<'a>,
    tag: UrTypeTag,
    payload: &'a [u8],
    entropy: &[u8],
    options: SignOptions<'_>,
) -> Result<PreparedAttempt<'a>, ShlosiloError> {
    prepare_with_workspace(input, tag, payload, entropy, options, None)
}
