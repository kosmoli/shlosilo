//! Hardware-independent XMR job lifecycle and cleanup contract.
//!
//! The console adapter supplies the real PSRAM/TRNG/signer operations. Tests
//! supply a scripted platform so every exit can be exercised without claiming
//! that hardware signing succeeded.

use shlosilo::business::sign::SignInput;
use shlosilo::encoding::sha256;
use shlosilo::error::ShlosiloError;
use shlosilo::network::Network;
use shlosilo::types::SecretBytes;
use shlosilo::types::key_session::KeySession;
use shlosilo::ur::ur_encode::UrTypeTag;

/// Two conditioned 32-byte TRNG outputs.
pub const XMR_ENTROPY_LEN: usize = 64;

/// Signed-blob storage capacity.
pub const XMR_OUT_CAP: usize = 8 * 1024;

/// Terminal outcome of one XMR job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmrJobExit {
    NoPending,
    NoSession,
    PayloadUnavailable,
    PsramUnavailable,
    TrngFailed,
    SignerFailed,
    Signed(usize),
}

/// Result of the signer call plus its measured duration.
pub struct SignOutcome {
    pub result: Result<usize, ShlosiloError>,
    pub elapsed_ms: u64,
}

/// Platform operations required by the XMR job state machine.
///
/// The production implementation lives in `console.rs`; the test
/// implementation is explicitly scripted and never touches hardware.
pub trait XmrJobPlatform {
    type Payload: AsRef<[u8]>;

    fn has_session(&self) -> bool;
    fn has_pending(&self) -> bool;
    fn take_pending(&mut self) -> Option<Self::Payload>;
    fn psram_ready(&self) -> bool;
    fn entropy_source(&self) -> &'static str;

    async fn yield_now(&mut self) {}
    async fn fill_entropy(&mut self, entropy: &mut SecretBytes<XMR_ENTROPY_LEN>) -> Option<usize>;
    fn before_sign(&self) {}
    async fn sign(&mut self, payload: &[u8], entropy: &[u8], out: &mut [u8]) -> SignOutcome;
    fn after_sign(&self) {}
    fn store_output(&mut self, out: &[u8]);

    /// Release console-owned job state. Called exactly once by the RAII guard.
    fn finish(&mut self);
}

/// Single owner for XMR job teardown.
///
/// Construct this as the first statement of the production `run_sign_xmr`
/// wrapper. It covers normal returns, `?`/early returns, future cancellation,
/// and unwinding; the job body has no manual teardown path.
pub struct SignJobGuard<P: XmrJobPlatform> {
    platform: P,
}

impl<P: XmrJobPlatform> SignJobGuard<P> {
    pub fn new(platform: P) -> Self {
        Self { platform }
    }

    pub fn platform_mut(&mut self) -> &mut P {
        &mut self.platform
    }
}

impl<P: XmrJobPlatform> Drop for SignJobGuard<P> {
    fn drop(&mut self) {
        self.platform.finish();
    }
}

/// Run one XMR job against `platform`.
///
/// `entropy_buf` is created before the first exit and is a `SecretBytes` owner,
/// so every return drops the same zeroizing holder. The caller owns the
/// `SignJobGuard` that clears `sign_pending` and releases the UR session.
pub async fn run_sign_xmr_job<P: XmrJobPlatform>(platform: &mut P) -> XmrJobExit {
    let mut entropy_buf = SecretBytes::zeroed();

    if !platform.has_pending() {
        log::info!("[err] xmr: no pending request");
        return XmrJobExit::NoPending;
    }
    if !platform.has_session() {
        log::info!("[err] xmr: no session");
        return XmrJobExit::NoSession;
    }
    let Some(payload_slot) = platform.take_pending() else {
        log::info!("[err] xmr: payload slot busy or PSRAM unavailable; request dropped");
        return XmrJobExit::PayloadUnavailable;
    };
    let payload = payload_slot.as_ref();

    if !platform.psram_ready() {
        log::info!("[err] xmr: psram heap not ready (run psramtest first); request dropped");
        return XmrJobExit::PsramUnavailable;
    }

    let source = platform.entropy_source();
    log::info!(
        "[xmr] request: enc_len={} (entropy: {source})",
        payload.len()
    );
    platform.yield_now().await;

    let Some(entropy_len) = platform.fill_entropy(&mut entropy_buf).await else {
        return XmrJobExit::TrngFailed;
    };
    let entropy = &entropy_buf.expose()[..entropy_len];
    log::info!(
        "[xmr] entropy ready ({entropy_len} B); signing... (executor stalls for the duration)"
    );
    platform.yield_now().await;

    platform.before_sign();
    let mut out = [0u8; XMR_OUT_CAP];
    let signed = platform.sign(payload, entropy, &mut out).await;

    let exit = match signed.result {
        Ok(n) => {
            platform.store_output(&out[..n]);
            match sha256::hash(&out[..n]) {
                Ok(digest) => {
                    let digest_hex = hex64(&digest);
                    let digest_hex = core::str::from_utf8(&digest_hex).unwrap_or("<hex>");
                    log::info!(
                        "[xmr] signed ok: {n} bytes in {} ms sha256={} (fetch: xmrout <off> 512; total {} hex chars)",
                        signed.elapsed_ms,
                        digest_hex,
                        n * 2
                    )
                }
                Err(e) => log::info!("[err] xmr sha256: {:?}", e.kind),
            }
            XmrJobExit::Signed(n)
        }
        Err(e) => {
            log::info!("[err] xmr sign: {:?}", e.kind);
            XmrJobExit::SignerFailed
        }
    };
    platform.after_sign();
    exit
}

/// Production XMR signing seam: the console adapter passes its cache-bearing
/// `KeySession` here, so the real job cannot silently downgrade to Mnemonic.
pub(crate) fn sign_with_session(
    session: &KeySession,
    payload: &[u8],
    entropy: &[u8],
    out: &mut [u8],
) -> Result<usize, ShlosiloError> {
    crate::sign_pool::sign_stretch(
        SignInput::Session(session),
        UrTypeTag::XmrTxUnsigned,
        Network::MoneroMainnet,
        payload,
        Some(entropy),
        out,
    )
}

/// Format a digest without allocating. Kept here so the job module has no
/// carrier-specific helper dependency.
fn hex64(bytes: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}
#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use shlosilo::error::ShlosiloErrorKind;
    use std::boxed::Box;
    use std::future::Future;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::string::String;
    use std::sync::Arc;
    use std::task::{Context, Poll, Wake, Waker};
    use std::vec;
    use std::vec::Vec;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TrngOutcome {
        Success,
        FailureAfterPartial,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum SignerOutcome {
        Success(usize),
        Failure,
    }

    struct Case {
        has_session: bool,
        pending_reported: bool,
        payload: Option<Vec<u8>>,
        psram_ready: bool,
        trng: TrngOutcome,
        signer: SignerOutcome,
        pending_yield: Option<usize>,
    }

    impl Case {
        fn ready() -> Self {
            Self {
                has_session: true,
                pending_reported: true,
                payload: Some(vec![0x11, 0x22, 0x33]),
                psram_ready: true,
                trng: TrngOutcome::Success,
                signer: SignerOutcome::Success(5),
                pending_yield: None,
            }
        }
    }

    struct HarnessState {
        sign_pending: bool,
        ur_session: bool,
        release_calls: usize,
        entropy_calls: usize,
        sign_calls: usize,
        entropy_len: usize,
        output: Vec<u8>,
        output_len: usize,
        events: core::cell::RefCell<Vec<&'static str>>,
    }

    impl HarnessState {
        fn new() -> Self {
            Self {
                sign_pending: true,
                ur_session: true,
                release_calls: 0,
                entropy_calls: 0,
                sign_calls: 0,
                entropy_len: 0,
                output: vec![0xc3; 4],
                output_len: 4,
                events: core::cell::RefCell::new(Vec::new()),
            }
        }

        fn assert_cleaned(&self) {
            assert!(
                !self.sign_pending,
                "sign_pending must be false on every exit"
            );
            assert!(
                !self.ur_session,
                "UR session must be released on every exit"
            );
            assert_eq!(
                self.release_calls, 1,
                "teardown must have exactly one owner"
            );
        }
    }

    struct SimPlatform<'a> {
        state: &'a mut HarnessState,
        case: Case,
        yield_calls: usize,
    }

    impl XmrJobPlatform for SimPlatform<'_> {
        type Payload = Vec<u8>;

        fn has_session(&self) -> bool {
            self.case.has_session
        }

        fn has_pending(&self) -> bool {
            self.case.pending_reported
        }

        fn take_pending(&mut self) -> Option<Self::Payload> {
            self.case.payload.take()
        }

        fn psram_ready(&self) -> bool {
            self.case.psram_ready
        }

        fn entropy_source(&self) -> &'static str {
            "scripted test source"
        }

        async fn yield_now(&mut self) {
            self.yield_calls += 1;
            if self.case.pending_yield == Some(self.yield_calls) {
                core::future::pending::<()>().await;
            }
        }

        async fn fill_entropy(
            &mut self,
            entropy: &mut SecretBytes<XMR_ENTROPY_LEN>,
        ) -> Option<usize> {
            self.state.entropy_calls += 1;
            match self.case.trng {
                TrngOutcome::Success => {
                    entropy.expose_mut().fill(0xa5);
                    Some(XMR_ENTROPY_LEN)
                }
                TrngOutcome::FailureAfterPartial => {
                    entropy.expose_mut()[..32].fill(0x5a);
                    None
                }
            }
        }

        fn before_sign(&self) {
            self.state.events.borrow_mut().push("before_sign");
        }

        async fn sign(&mut self, _payload: &[u8], entropy: &[u8], out: &mut [u8]) -> SignOutcome {
            self.state.events.borrow_mut().push("sign");
            self.state.sign_calls += 1;
            self.state.entropy_len = entropy.len();
            let result = match self.case.signer {
                SignerOutcome::Success(n) => {
                    out[..n].fill(0x6b);
                    Ok(n)
                }
                SignerOutcome::Failure => Err(ShlosiloError::new(
                    ShlosiloErrorKind::CryptoEd25519SignFailed,
                )),
            };
            SignOutcome {
                result,
                elapsed_ms: 0,
            }
        }

        fn store_output(&mut self, out: &[u8]) {
            self.state.events.borrow_mut().push("store_output");
            self.state.output.clear();
            self.state.output.extend_from_slice(out);
            self.state.output_len = out.len();
        }

        fn after_sign(&self) {
            self.state.events.borrow_mut().push("after_sign");
        }

        fn finish(&mut self) {
            self.state.release_calls += 1;
            self.state.sign_pending = false;
            self.state.ur_session = false;
        }
    }

    struct NoopWake;

    impl Wake for NoopWake {
        fn wake(self: Arc<Self>) {}
    }

    fn block_on<F: Future>(future: F) -> F::Output {
        let waker = Waker::from(Arc::new(NoopWake));
        let mut cx = Context::from_waker(&waker);
        let mut future = std::pin::pin!(future);
        for _ in 0..100_000 {
            if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
                return output;
            }
            std::thread::yield_now();
        }
        panic!("scripted XMR job did not settle");
    }

    fn run_case(state: &mut HarnessState, case: Case) -> XmrJobExit {
        block_on(async move {
            let mut guard = SignJobGuard::new(SimPlatform {
                state,
                case,
                yield_calls: 0,
            });
            run_sign_xmr_job(guard.platform_mut()).await
        })
    }

    #[test]
    fn production_session_seam_uses_cache_bearing_session() {
        if !shlosilo::limits::CHAIN_XMR {
            return;
        }
        let mut session = KeySession::from_entropy(&[0x31; 32], b"").expect("session");
        shlosilo::business::sign::prepare_session_signing_cache(&mut session)
            .expect("session cache");
        assert!(session.has_subaddress_cache());
        let mut out = [0u8; 64];
        let _ = sign_with_session(&session, &[0xff], &[0x77; 32], &mut out);
        assert!(
            crate::sign_pool::LAST_SIGN_INPUT_SESSION.load(core::sync::atomic::Ordering::Acquire)
        );
        assert!(
            crate::sign_pool::LAST_SIGN_INPUT_CACHE.load(core::sync::atomic::Ordering::Acquire)
        );
    }

    #[test]
    fn no_pending_exit_clears_state_without_entropy_or_signer() {
        let mut state = HarnessState::new();
        let exit = run_case(
            &mut state,
            Case {
                pending_reported: false,
                payload: None,
                ..Case::ready()
            },
        );
        assert_eq!(exit, XmrJobExit::NoPending);
        state.assert_cleaned();
        assert_eq!(state.entropy_calls, 0);
        assert_eq!(state.sign_calls, 0);
        assert_eq!(state.output_len, 4);
        assert_eq!(state.output, vec![0xc3; 4]);
    }

    #[test]
    fn payload_slot_unavailable_exit_clears_state_without_entropy_or_signer() {
        let mut state = HarnessState::new();
        let exit = run_case(
            &mut state,
            Case {
                payload: None,
                ..Case::ready()
            },
        );
        assert_eq!(exit, XmrJobExit::PayloadUnavailable);
        state.assert_cleaned();
        assert_eq!(state.entropy_calls, 0);
        assert_eq!(state.sign_calls, 0);
        assert_eq!(state.output_len, 4);
        assert_eq!(state.output, vec![0xc3; 4]);
    }

    #[test]
    fn no_session_exit_clears_state_without_entropy_or_signer() {
        let mut state = HarnessState::new();
        let exit = run_case(
            &mut state,
            Case {
                has_session: false,
                ..Case::ready()
            },
        );
        assert_eq!(exit, XmrJobExit::NoSession);
        state.assert_cleaned();
        assert_eq!(state.entropy_calls, 0);
        assert_eq!(state.sign_calls, 0);
        assert_eq!(state.output_len, 4);
        assert_eq!(state.output, vec![0xc3; 4]);
    }

    #[test]
    fn psram_unavailable_exit_clears_state_without_entropy_or_signer() {
        let mut state = HarnessState::new();
        let exit = run_case(
            &mut state,
            Case {
                psram_ready: false,
                ..Case::ready()
            },
        );
        assert_eq!(exit, XmrJobExit::PsramUnavailable);
        state.assert_cleaned();
        assert_eq!(state.entropy_calls, 0);
        assert_eq!(state.sign_calls, 0);
        assert_eq!(state.output_len, 4);
        assert_eq!(state.output, vec![0xc3; 4]);
    }

    #[test]
    fn trng_failure_exit_clears_state_and_never_calls_signer() {
        let mut state = HarnessState::new();
        let exit = run_case(
            &mut state,
            Case {
                trng: TrngOutcome::FailureAfterPartial,
                ..Case::ready()
            },
        );
        assert_eq!(exit, XmrJobExit::TrngFailed);
        state.assert_cleaned();
        assert_eq!(state.entropy_calls, 1);
        assert_eq!(state.sign_calls, 0);
        assert_eq!(state.output_len, 4);
        assert_eq!(state.output, vec![0xc3; 4]);
    }

    #[test]
    fn signer_failure_exit_clears_state_and_does_not_publish_output() {
        let mut state = HarnessState::new();
        let exit = run_case(
            &mut state,
            Case {
                signer: SignerOutcome::Failure,
                ..Case::ready()
            },
        );
        assert_eq!(exit, XmrJobExit::SignerFailed);
        state.assert_cleaned();
        assert_eq!(state.entropy_calls, 1);
        assert_eq!(state.sign_calls, 1);
        assert_eq!(state.entropy_len, XMR_ENTROPY_LEN);
        assert_eq!(state.output_len, 4);
        assert_eq!(state.output, vec![0xc3; 4]);
        assert_eq!(
            *state.events.borrow(),
            vec!["before_sign", "sign", "after_sign"]
        );
    }

    #[test]
    fn success_exit_clears_state_and_publishes_output() {
        let mut state = HarnessState::new();
        let exit = run_case(&mut state, Case::ready());
        assert_eq!(exit, XmrJobExit::Signed(5));
        state.assert_cleaned();
        assert_eq!(state.entropy_calls, 1);
        assert_eq!(state.sign_calls, 1);
        assert_eq!(state.entropy_len, XMR_ENTROPY_LEN);
        assert_eq!(state.output_len, 5);
        assert_eq!(state.output, vec![0x6b; 5]);
        assert_eq!(
            *state.events.borrow(),
            vec!["before_sign", "sign", "store_output", "after_sign"]
        );
    }

    #[test]
    fn cancellation_after_entropy_cleans_state_before_sign() {
        let mut state = HarnessState::new();
        let waker = Waker::from(Arc::new(NoopWake));
        let mut cx = Context::from_waker(&waker);
        let state_ref = &mut state;
        let mut future = Box::pin(async move {
            let mut guard = SignJobGuard::new(SimPlatform {
                state: state_ref,
                case: Case {
                    pending_yield: Some(2),
                    ..Case::ready()
                },
                yield_calls: 0,
            });
            run_sign_xmr_job(guard.platform_mut()).await
        });
        assert!(matches!(future.as_mut().poll(&mut cx), Poll::Pending));
        drop(future);
        state.assert_cleaned();
        assert_eq!(state.entropy_calls, 1);
        assert_eq!(state.sign_calls, 0);
        assert!(state.events.borrow().is_empty());
    }

    #[test]
    fn guard_cleans_up_during_unwind() {
        let mut state = HarnessState::new();
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _guard = SignJobGuard::new(SimPlatform {
                state: &mut state,
                case: Case::ready(),
                yield_calls: 0,
            });
            panic!("forced unwind");
        }));
        assert!(result.is_err());
        state.assert_cleaned();
    }

    #[test]
    fn entropy_holder_is_zeroizing_secret_bytes() {
        assert!(core::mem::needs_drop::<SecretBytes<XMR_ENTROPY_LEN>>());
        let mut entropy: SecretBytes<XMR_ENTROPY_LEN> = SecretBytes::zeroed();
        entropy.expose_mut().fill(0xa5);
        entropy.zeroize_in_place();
        assert!(entropy.expose().iter().all(|&b| b == 0));
    }

    #[test]
    fn production_job_uses_the_zeroizing_entropy_holder() {
        let source = include_str!("xmr_job.rs");
        assert_eq!(
            source
                .lines()
                .filter(|line| line.trim() == "let mut entropy_buf = SecretBytes::zeroed();")
                .count(),
            1,
            "the job must own one SecretBytes entropy holder"
        );
    }

    #[test]
    fn production_console_uses_zeroizing_entropy_storage() {
        let source = console_source();
        assert!(source.contains("xmr_seed: Option<(SecretBytes<XMR_ENTROPY_LEN>, usize)>"));
        assert!(source.contains("let mut seed = SecretBytes::zeroed();"));
        assert!(source.contains("entropy: &mut SecretBytes<XMR_ENTROPY_LEN>"));
        assert!(source.contains("let out = SecretBytes::<32>::take(&mut out);"));
        assert!(source.contains("struct TrngStopGuard<'a>"));
        assert!(source.contains("trng: &'a mut trng::Trng"));
        assert!(source.contains("self.trng.stop();"));
        assert!(source.contains("let stop_guard = TrngStopGuard { trng: &mut t };"));
        let compact: String = source.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(compact.contains("stop_guard.trng.conditioned32"));
        let fill_start = source
            .find("async fn fill_entropy_from_trng(")
            .expect("fill_entropy_from_trng exists");
        let fill_rest = &source[fill_start..];
        let fill_end = fill_rest
            .find("\n}\n")
            .expect("fill function closing brace")
            + 2;
        let fill_body = &fill_rest[..fill_end];
        assert!(!fill_body.contains("t.stop();"));
    }

    #[test]
    fn production_wrapper_creates_the_single_cleanup_guard_first() {
        let source = console_source();
        let start = source
            .find("async fn run_sign_xmr()")
            .expect("run_sign_xmr wrapper exists");
        let rest = &source[start..];
        let end = rest.find("\n}\n").expect("wrapper closing brace") + 2;
        let body = &rest[..end];
        let first_statement = body.lines().nth(1).unwrap_or_default().trim();
        assert_eq!(
            first_statement,
            "let mut cleanup = SignJobGuard::new(Pico2Platform::take_session());"
        );
        assert_eq!(
            body.matches("SignJobGuard::new(Pico2Platform::take_session())")
                .count(),
            1
        );
        assert!(!body.contains("sign_pending = false"));
        assert!(!body.contains("release_ur_session"));
    }

    #[test]
    fn production_console_rejects_session_replacement_during_sign() {
        let source = console_source();
        let start = source.find("fn cmd_entropy").expect("cmd_entropy exists");
        let body = &source[start..];
        let guard = body
            .find("if self.sign_pending")
            .expect("sign_pending guard");
        let guard_rest = &body[guard..];
        let guard_end = guard_rest
            .find("\n        }")
            .map(|offset| guard + offset)
            .expect("sign_pending guard end");
        let guard_body = &body[guard..guard_end];
        let guard_lines: Vec<_> = guard_body.lines().map(|line| line.trim()).collect();
        assert_eq!(
            guard_lines,
            [
                "if self.sign_pending {",
                "log::info!(\"[err] entropy: sign in progress\");",
                "return;",
            ]
        );
        assert!(guard_body.contains("return;"));
        assert!(guard_body.contains("[err] entropy: sign in progress"));
        let assign = body
            .find("self.session = Some(session)")
            .expect("session assignment");
        assert!(
            guard_end < assign,
            "session mutation must be guarded before assignment"
        );
    }

    #[test]
    fn production_signing_does_not_hold_the_console_critical_section() {
        let source = console_source();
        let platform = source
            .find("impl XmrJobPlatform for Pico2Platform")
            .expect("production platform");
        let body = &source[platform..];
        let sign_start = body.find("async fn sign(").expect("platform sign");
        let sign_rest = &body[sign_start..];
        let sign_end = sign_rest.find("\n    fn after_sign").expect("sign end");
        let sign_body = &sign_rest[..sign_end];
        assert!(
            !sign_body.contains("CONSOLE.lock"),
            "long signer must not hold the console lock"
        );
        assert!(!source.contains("CONSOLE.lock(|cell| cell.borrow_mut().feed(data))"));
    }

    #[test]
    fn production_console_redacts_secret_command_logs() {
        let source = console_source();
        let start = source.find("fn process(").expect("process exists");
        let rest = &source[start..];
        let end = rest.find("\n    }\n").expect("process end");
        let body = &rest[..end + 6];
        assert!(body.contains("let secret_command = matches!(cmd, b\"entropy\" | b\"xmrseed\");"));
        let condition = body
            .find("if secret_command {")
            .expect("redaction condition");
        let else_branch = body[condition..]
            .find("} else {")
            .map(|offset| condition + offset)
            .expect("normal echo else branch");
        let redacted = body
            .find("[redacted secret command]")
            .expect("redacted branch");
        let echo = body
            .find("log::info!(\"[rx] {}B {:?}\"")
            .expect("normal echo branch");
        assert!(condition < redacted && redacted < else_branch && else_branch < echo);
    }

    #[test]
    fn production_console_zeroizes_command_and_entropy_buffers() {
        let source = console_source();
        let body = |name: &str| {
            let start = source.find(name).expect("console function exists");
            let rest = &source[start..];
            let end = rest.find("\n    }\n").expect("console function end");
            &rest[..end + 6]
        };
        let feed = body("fn feed(");
        assert!(feed.contains("Zeroizing::new([0u8; LINE_CAP])"));
        assert!(feed.contains("// Discard the stale partial (see `last_byte_ms`).\n                self.line.wipe();\n                self.line_len = 0;"));
        assert!(feed.contains("if self.line_overflow {\n                        self.line.wipe();\n                        self.line_overflow = false;"));
        assert!(feed.contains("buf[..n].copy_from_slice(&self.line[..n]);\n                        self.line.wipe();\n                        self.line_len = 0;"));
        assert!(feed.contains(".append_byte(b, &mut self.line_len, &mut self.line_overflow)"));
        let session_source = console_session_source();
        assert!(session_source.contains("pub struct ConsoleLine([u8; CONSOLE_LINE_CAP]);"));
        assert!(session_source.contains("write_volatile(byte, 0)"));
        assert!(session_source.contains("pub const fn new() -> Self"));
        assert!(
            session_source
                .contains("*overflow = true;\n            *len = 0;\n            self.wipe();")
        );
        let entropy = body("fn cmd_entropy(");
        assert!(entropy.contains("Zeroizing::new([0u8; 32])"));
    }

    #[test]
    fn production_finish_wipes_workspace_outside_the_console_lock() {
        let source = console_source();
        let start = source.find("fn finish(&mut self)").expect("finish exists");
        let rest = &source[start..];
        let end = rest.find("\n    }\n").expect("finish end");
        let body = &rest[..end + 6];
        let lock_start = body.find("CONSOLE.lock").expect("short lock");
        let lock_end = body[lock_start..]
            .find(");")
            .map(|offset| lock_start + offset)
            .expect("lock end");
        let lock_body = &body[lock_start..lock_end];
        assert!(!lock_body.contains("release_ur_session"));
        assert!(!lock_body.contains("fill(0)"));
        let drop_decoder = body.find("drop(decoder)").expect("decoder drop");
        let wipe = body.find("ws.as_mut().fill(0)").expect("workspace wipe");
        assert!(lock_end < drop_decoder && drop_decoder < wipe);
    }

    fn console_session_source() -> String {
        let fallback = concat!(env!("CARGO_MANIFEST_DIR"), "/src/console.rs");
        let console = option_env!("PICO2_CONSOLE_SRC").unwrap_or(fallback);
        let path = std::path::Path::new(console).with_file_name("console_session.rs");
        std::fs::read_to_string(path).expect("read production console_session.rs")
    }

    fn console_source() -> String {
        let fallback = concat!(env!("CARGO_MANIFEST_DIR"), "/src/console.rs");
        let path = option_env!("PICO2_CONSOLE_SRC").unwrap_or(fallback);
        std::fs::read_to_string(path).expect("read production console.rs")
    }
}
