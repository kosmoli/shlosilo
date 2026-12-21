//! Direct-source harness for pico2's changed session/job modules.
//!
//! The package-level host test target is blocked by the repository's known
//! critical-section feature collision. This harness includes the real source
//! files and stubs only the carrier sign-pool boundary.

mod sign_pool {
    use core::sync::atomic::{AtomicBool, Ordering};

    pub static LAST_SIGN_INPUT_SESSION: AtomicBool = AtomicBool::new(false);

    pub fn sign_stretch(
        input: shlosilo::business::sign::SignInput<'_>,
        _tag: shlosilo::ur::ur_encode::UrTypeTag,
        _network: shlosilo::network::Network,
        _payload: &[u8],
        _entropy: Option<&[u8]>,
        _out: &mut [u8],
    ) -> Result<usize, shlosilo::error::ShlosiloError> {
        LAST_SIGN_INPUT_SESSION.store(
            matches!(input, shlosilo::business::sign::SignInput::Session(_)),
            Ordering::Release,
        );
        Err(shlosilo::error::ShlosiloError::new(
            shlosilo::error::ShlosiloErrorKind::BufferTooSmall,
        ))
    }
}

#[path = "../../../../../../flux/pico2/src/console_session.rs"]
mod console_session;

#[path = "../../../../../../flux/pico2/src/xmr_job.rs"]
mod xmr_job;
