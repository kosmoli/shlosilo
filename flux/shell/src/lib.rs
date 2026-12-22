//! flux product shell — the sequence-and-presentation half every carrier shares.
//!
//! Design: `shlosilo-设计-flux外壳与载体分层-2026-11-26` (§3 layers, §4 seam, §6 slice,
//! §10 the gap register this crate is closing).
//!
//! Three layers, three owners:
//!
//! - **forms** (the `shlosilo` crate) owns *meaning and decision*: UR codecs, PSBT /
//!   EIP-712 parsing, the signing primitives, the review **policy** (fold gate, line
//!   content, `break_mask`, page count), the failure vocabulary, the type table.
//! - **this crate** owns *order and presentation*: take one request, ask forms for its
//!   review, hand the pages to the carrier, take an action, ask forms to sign, hand the
//!   artifact back.
//! - **a carrier** (`flux/*`) owns *its own I/O only*: frames, pixels, keys, files,
//!   entropy, clocks, updates. It also owns the **memory** one run needs — see below.
//!
//! # What this crate must never do
//!
//! These are the design's red lines (§3, §8), restated where the code can be read:
//!
//! 1. **No protocol knowledge.** Only `(type_name, payload)` goes into forms and
//!    `(out_type, out_bytes)` comes out. No UR text, no PSBT map, no EIP-712 tree is
//!    parsed or encoded here — the type-name mapping is forms' table
//!    (`UrTypeTag::from_name`, `ur::type_table`), which is the one documented exception.
//! 2. **No pagination geometry.** Page breaks come from `review::page_count` /
//!    `review::page_span` and honour the view's own `break_mask`; the shell never
//!    recomputes where a page may end (a second paginator is how the 2026-11-25 device
//!    defect — a page ending on a label, its value opening the next page — came back).
//! 3. **No security rule.** "Not reviewed, not signed" is not enforced here; the shell
//!    only *initiates* review. A rule that lives in a replaceable layer is a rule that
//!    disappears with it.
//! 4. **No C-ABI face.** Rust carriers link forms directly (design §4), so this crate
//!    defines no `extern "C"` entry, no header, no keep-table row.
//!
//! # Memory: lent in, never allocated (design §10 gap 5)
//!
//! The crate is `no_std` and allocation-free unless the `std` feature is on. One run
//! borrows seven spans from the caller ([`Workspaces`], sized by [`WorkspaceSizes`] /
//! [`workspace_bytes`]) instead of provisioning them: the request payload staging, the two
//! review pools, the EIP-712 tail, the sign workspace, the output buffer and the XMR
//! key-image retention pool. A carrier decides where those live (statics, a PSRAM arena,
//! `malloc` on the host). This is what makes the shell reachable from a bare-metal carrier;
//! `--no-default-features` on `thumbv7em-none-eabihf` is the evidence (see
//! `flux/shell/Cargo.toml`).
//!
//! # Scope of this slice
//!
//! One **session** per run: requests until the carrier runs out, one signature, one refusal.
//! That is what the XMR legs need — the pairing reply (`xmr-output` → `xmr-keyimage`) and the
//! signing leg are two requests in one power-on run, and the key-image records the first
//! derives are what the second fills its wallet-transfer-indexed array from (design
//! 2026-11-30 §2 I2). The state machine the design sketches (SCAN → REVIEW → SIGN → RESULT →
//! EXPORT/SETTINGS), status-slot ownership (sticky failures, collection progress, default
//! hint), the export list, persistent key-image storage and the `persist`/`now_ms`/`settings`
//! seams are deliberately absent — the slice report lists them as follow-ups instead of
//! guessing their shape here. Entropy is a carrier capability: the shell asks for fresh
//! bytes once per randomized leg and binds them to the reviewed attempt.
//!
//! # XMR wire view
//!
//! [`ShellConfig::wire_view`] selects the XMR signing tail for one run. [`WireView::Indexed`]
//! is the default and preserves wallet2's positional key-image shape; [`WireView::Keyed`]
//! selects Keystone's empty positional array plus all new-output and retained key images.
//! Keyed signing requires the shell's `profile-keystone` feature. A bound session must match
//! the selected view, checked before XMR parsing or review. BTC/ETH ignore the selector, and
//! pairing legs always remain Cake-shaped.

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod error;
pub mod flow;
pub mod qr_controls;
pub mod surface;
pub mod workspace;

pub use error::ShellError;
pub use flow::{
    run_once, run_once_single, run_once_single_with_history, ExchangeHistory, ShellConfig,
    ShellKeys, SingleOutcome, WireView, CALLDATA_CONFIRM_LABEL, CALLDATA_CONFIRM_TITLE,
    TYPE_NAME_MAX,
};
pub use surface::{Action, Carrier, OutPiece, Page, Request};
pub use workspace::{workspace_bytes, WorkspaceSizes, Workspaces};

#[cfg(feature = "std")]
pub use workspace::OwnedWorkspaces;
