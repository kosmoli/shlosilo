//! No-alloc production signing through the public forms capability API.

use core::sync::atomic::{AtomicU32, Ordering};

use shlosilo::business::restore_seed::restore_seed;
use shlosilo::business::sign::{
    SignInput, SignWs, SigningRequestContext, review_and_classify, sign_prepared,
};
use shlosilo::canonical::TailView;
use shlosilo::error::{ErrorContext, ShlosiloError, ShlosiloErrorKind};
use shlosilo::network::Network;
use shlosilo::rng::identity::{ReviewDigest, SessionIdentity, registry};
use shlosilo::rng::request::{EntropyRequirement, PrepareError, PreparedAttempt, RequestEntropy};
use shlosilo::types::SecretBytes;
use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
use shlosilo::ur::ur_encode::UrTypeTag;

/// Fixed non-secret product-session discriminant. Attempt freshness comes from
/// the atomic nonce below, never from signing entropy.
const SESSION_IDENTITY: SessionIdentity = SessionIdentity([0x53; 32]);
static ATTEMPT_NONCE: AtomicU32 = AtomicU32::new(1);

fn fresh_attempt_nonce() -> u64 {
    ATTEMPT_NONCE.fetch_add(1, Ordering::Relaxed) as u64
}

fn buffer_too_small() -> ShlosiloError {
    ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall)
}

fn map_prepare_error(error: PrepareError) -> ShlosiloError {
    match error {
        PrepareError::MissingEntropy => {
            ShlosiloError::new(ShlosiloErrorKind::EntropyInjectionInvalid)
        }
        PrepareError::UnexpectedEntropy | PrepareError::AttemptMismatch { .. } => {
            ShlosiloError::new(ShlosiloErrorKind::InvariantViolation)
        }
    }
}

/// Review and prepare a seed-backed request without touching entropy or output.
pub(crate) fn review_and_prepare<'a>(
    seed: &'a [u8; 64],
    tag: UrTypeTag,
    network: Network,
    payload: &'a [u8],
    entropy: Option<&[u8]>,
    ws: &mut SignWs<'_>,
) -> Result<PreparedAttempt<'a>, ShlosiloError> {
    match entropy {
        Some(entropy) if !matches!(entropy.len(), 32 | 64) => {
            return Err(ShlosiloError::with_context(
                ShlosiloErrorKind::EntropyInjectionInvalid,
                ErrorContext::ActualLength(entropy.len()),
            ));
        }
        _ => {}
    }

    let context = SigningRequestContext {
        type_tag: tag,
        type_tag_bytes: tag.type_name().as_bytes(),
        network,
        tail: TailView::CAKE,
        key_source_id: registry::KEY_SOURCE_SEED,
        account_id: None,
    };
    let review_digest = ReviewDigest::from_canonical_segments(core::iter::empty());
    #[cfg(feature = "chain-btc")]
    let (psbt_arena, psbt_recs) = (Some(&mut *ws.psbt_arena), Some(&mut *ws.psbt_recs));
    #[cfg(not(feature = "chain-btc"))]
    let (psbt_arena, psbt_recs) = (None, None);

    let (reviewed, requirement) = review_and_classify(
        payload,
        context,
        SignInput::Seed { seed },
        review_digest,
        SESSION_IDENTITY,
        fresh_attempt_nonce(),
        SIGN_OUTPUT_BUF_MAX_LEN,
        psbt_arena,
        psbt_recs,
    )?;

    match requirement {
        EntropyRequirement::None => {
            PreparedAttempt::prepare(reviewed, requirement, None).map_err(map_prepare_error)
        }
        EntropyRequirement::Once => {
            let supplied = entropy
                .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EntropyInjectionInvalid))?;
            let mut root = SecretBytes::<32>::zeroed();
            root.expose_mut().copy_from_slice(&supplied[..32]);
            let request_entropy =
                RequestEntropy::from_platform(*root.expose(), reviewed.attempt_id());
            PreparedAttempt::prepare(reviewed, requirement, Some(request_entropy))
                .map_err(map_prepare_error)
        }
    }
}

#[allow(clippy::too_many_arguments)] // internal seed-based capability path
fn sign_with_seed<'a>(
    seed: &'a [u8; 64],
    tag: UrTypeTag,
    network: Network,
    payload: &'a [u8],
    entropy: Option<&[u8]>,
    ws: &mut SignWs<'_>,
    scratch: Option<&mut [u8]>,
    out: &mut [u8],
) -> Result<usize, ShlosiloError> {
    let attempt = review_and_prepare(seed, tag, network, payload, entropy, ws)?;
    sign_prepared(attempt, &[], Some(ws), scratch, out)
}

/// Restore a mnemonic once, then review, prepare, and sign in one workspace.
#[allow(clippy::too_many_arguments)] // frozen carrier interface
pub(crate) fn sign_with_workspace<'a>(
    input: SignInput<'a>,
    tag: UrTypeTag,
    network: Network,
    payload: &'a [u8],
    entropy: Option<&[u8]>,
    ws: &mut SignWs<'_>,
    scratch: Option<&mut [u8]>,
    out: &mut [u8],
) -> Result<usize, ShlosiloError> {
    if out.len() < SIGN_OUTPUT_BUF_MAX_LEN {
        return Err(buffer_too_small());
    }
    match input {
        SignInput::Seed { seed } => {
            sign_with_seed(seed, tag, network, payload, entropy, ws, scratch, out)
        }
        SignInput::Mnemonic {
            mnemonic,
            passphrase,
        } => {
            let mut restored = SecretBytes::<64>::zeroed();
            restore_seed(&mnemonic, passphrase, restored.expose_mut())?;
            sign_with_seed(
                restored.expose(),
                tag,
                network,
                payload,
                entropy,
                ws,
                scratch,
                out,
            )
        }
    }
}

/// Copy a completed staging result only after both ranges are proven in bounds.
pub(crate) fn copy_output(
    temporary: &[u8],
    written: usize,
    out: &mut [u8],
) -> Result<usize, ShlosiloError> {
    let source = temporary.get(..written).ok_or_else(buffer_too_small)?;
    let destination = out.get_mut(..written).ok_or_else(buffer_too_small)?;
    destination.copy_from_slice(source);
    Ok(written)
}

/// Volatile-zero a live byte slice so the wipe cannot be optimized away.
pub(crate) fn volatile_wipe(buffer: &mut [u8]) {
    for byte in buffer {
        // SAFETY: `byte` is a live, aligned, exclusively borrowed `u8`.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
}

/// RAII volatile wipe for caller-owned raw carrier buffers.
pub(crate) struct VolatileScrub<'a> {
    buffer: &'a mut [u8],
}

impl<'a> VolatileScrub<'a> {
    pub(crate) fn new(buffer: &'a mut [u8]) -> Self {
        Self { buffer }
    }
}

impl AsRef<[u8]> for VolatileScrub<'_> {
    fn as_ref(&self) -> &[u8] {
        self.buffer
    }
}

impl AsMut<[u8]> for VolatileScrub<'_> {
    fn as_mut(&mut self) -> &mut [u8] {
        self.buffer
    }
}

impl Drop for VolatileScrub<'_> {
    fn drop(&mut self) {
        volatile_wipe(self.buffer);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use shlosilo::business::sign::{SignWs, SignWsLayout, carve_sign_ws};
    use shlosilo::error::{ErrorContext, ShlosiloErrorKind};
    use shlosilo::network::Network;
    use shlosilo::ur::ur_encode::UrTypeTag;
    use std::boxed::Box;

    fn workspace() -> SignWs<'static> {
        let backing: &'static mut [u8] =
            Box::leak(std::vec![0u8; SignWsLayout::compute().total].into_boxed_slice());
        carve_sign_ws(backing).expect("workspace carve")
    }

    #[test]
    fn invalid_entropy_lengths_precede_malformed_request() {
        let mut ws = workspace();
        for len in [16usize, 31, 33, 63, 65] {
            let entropy = std::vec![0x5a; len];
            let error = review_and_prepare(
                &[0x11; 64],
                UrTypeTag::CryptoPsbt,
                Network::BitcoinMainnet,
                &[0xff],
                Some(&entropy),
                &mut ws,
            )
            .expect_err("invalid entropy must fail before request parsing");
            assert_eq!(error.kind, ShlosiloErrorKind::EntropyInjectionInvalid);
            assert_eq!(error.context, ErrorContext::ActualLength(len));
        }
    }

    #[test]
    fn copy_output_rejects_without_partial_write() {
        let mut out = [0xaa; 2];
        let error = copy_output(&[1, 2, 3], 3, &mut out).expect_err("short destination");
        assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall);
        assert_eq!(out, [0xaa; 2]);

        let mut out = [0xaa; 4];
        let error = copy_output(&[1, 2, 3], 4, &mut out).expect_err("short source");
        assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall);
        assert_eq!(out, [0xaa; 4]);

        let mut out = [0xaa; 4];
        assert_eq!(copy_output(&[1, 2, 3], 3, &mut out), Ok(3));
        assert_eq!(out, [1, 2, 3, 0xaa]);
    }

    #[test]
    fn volatile_scrub_zeroes_still_live_buffer() {
        let mut buffer = [0xa5; 64];
        {
            let mut guard = VolatileScrub::new(&mut buffer);
            guard.as_mut()[0] = 0x5a;
        }
        assert!(buffer.iter().all(|byte| *byte == 0));
    }
}
