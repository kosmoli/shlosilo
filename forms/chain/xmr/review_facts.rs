//! XMR unsigned-txset review facts — the numbers an operator must approve before an
//! `xmr-txunsigned` request is signed (design 2026-11-30 §9).
//!
//! # One parser, two faces
//!
//! An XMR review cannot be built from the payload the way a PSBT page can: the container
//! is `ChaCha20(CN(view_sk))`-encrypted, so nothing is readable until the wallet's view
//! key decrypts it. This module therefore calls **the signing path's own parser**,
//! [`decrypt_and_parse_unsigned_tx`] — zero-allocation, caller `scratch` plus typed pools
//! ([`UnsignedTxPools`]) — and projects the resulting model into a flat, displayable
//! [`XmrReviewFacts`].
//!
//! Writing a second "just scan the aggregate values" walker over the plaintext was the
//! obvious shortcut and is deliberately not taken: two plaintext parsers drift, and the
//! page must show exactly what the signer will read. If a fact cannot be derived from the
//! parsed model, the page does not show it (see [`XmrReviewFacts::fee`]).
//!
//! # Memory (measured, not assumed)
//!
//! [`pools_bytes`] answers the memory question the design asks: what the model pools cost.
//! **Measured on the host profile: 100,864 B, i.e. 23,040 B MORE than the shell's
//! `review_arena` (`limits::PSBT_ARENA_BYTES` = 77,824 B)** — and the decryption
//! additionally needs the algorithm-defined 2 MiB CryptoNight-V0 scratchpad
//! (`caps::SIGN_WS_CN_SCRATCH`), which is 27x the arena on its own. So the review cannot
//! be carved from the PSBT review arena, as §9 assumed. It is carved from the span that
//! already holds *exactly these pools* on the signing leg —
//! `SignWsLayout::compute().total` (2,921,767 B on this profile), which the session lends
//! here because review ends before signing starts. No capacity is shrunk, and there is no
//! second, smaller pool: [`ws_bytes`] reports the real requirement and
//! [`carve`] refuses a span that cannot hold it.
//!
//! # Secrets
//!
//! `view_sk` never leaves the caller: the ChaCha key is derived inside
//! [`facts_from_unsigned`] through the sign path's own CN helper, held in a `Zeroizing`
//! owner, and wiped before the facts are returned. The plaintext transient is wiped by
//! the parser itself on every return path; the CN scratchpad is wiped by the CN core.
//! Nothing key-shaped is a field of [`XmrReviewFacts`].

use crate::address::xmr::{encode_compressed, XmrAddressKind};
use crate::chain::xmr::unsigned_txset::{
    chacha_key_from_view_sk, decrypt_and_parse_unsigned_tx, integrated_payment_id8,
    recipient_groups, requested_payment_id, validate_and_sum_tx, validate_unsigned_txset,
    TxConstructionData, TxDestinationEntry, TxPaymentId, TxSourceEntry, UnsignedTxPools,
};
use crate::error::{ErrorContext, Result, ShlosiloError, ShlosiloErrorKind};
use crate::network::Network;
use crate::types::caps;

/// Destinations the page itemizes. A request with more recipient groups is refused before
/// rendering; no destination is hidden behind a summary count or fold row.
pub const XMR_REVIEW_DESTS_MAX: usize = crate::limits::XMR_REVIEW_DESTS_MAX;

/// Transactions the review facts can retain, aligned with the signing workspace.
pub const XMR_REVIEW_TXES_MAX: usize = caps::SIGN_WS_TXES;

// STANDARD-address row-cost bound: a 95 B address keeps `TO: <address>` on one semantic line,
// so each destination costs two rows. Unified's PID-plus-change worst case is six rows with no
// listed destination (no `TO:` row), or seven plus two rows per listed destination. Legacy's six
// fixed/detail rows fit the same zero-destination bound. Integrated addresses can be 106 B and
// wrap `TO:` onto two rows, making one destination cost three; this cap does not guarantee those
// combinations fit. The checked renderer maps that line-budget overflow to BufferTooSmall.
const _: () = assert!(
    crate::limits::REVIEW_LINES_MAX >= 8
        && (XMR_REVIEW_DESTS_MAX == 0
            || 7 + 2 * XMR_REVIEW_DESTS_MAX <= crate::limits::REVIEW_LINES_MAX)
);

/// Longest address text one destination keeps for display (the parser's own leaf cap,
/// `caps::DEST_ORIGINAL_MAX`) — the buffer region one destination owns.
pub const XMR_REVIEW_ADDR_BYTES: usize = caps::DEST_ORIGINAL_MAX;

/// One destination, as the page will show it.
///
/// `text_len` is how many bytes of the caller's address buffer belong to this
/// destination; the texts are laid out back to back in destination order, so the renderer
/// walks them with no offsets of its own. A populated fact always has verified address
/// text; zero is reserved for an unpopulated/default fact.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XmrDestFact {
    /// Piconero paid to this recipient after the claimed change is removed.
    pub amount: u64,
    /// Bytes this destination's address text occupies in the caller's address buffer.
    pub text_len: u16,
    /// The wallet flagged this destination as a subaddress (`tx_destination_entry.is_subaddress`).
    pub is_subaddress: bool,
}

/// Supported encrypted 8-byte payment-id payload exactly as reviewed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XmrPaymentIdFact {
    /// The supported encrypted 8-byte payment-id payload.
    pub bytes: [u8; 8],
}

/// One transaction's contribution to the review, in unsigned-txset ordinal order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct XmrTxReviewFacts {
    /// Inputs (sources) in this transaction.
    pub in_count: u16,
    /// Recipient groups in this transaction, after removing change.
    pub out_count: u16,
    /// Money paid to this transaction's recipients, with change excluded.
    pub send_total: u64,
    /// Money coming back to this wallet in this transaction.
    pub change: u64,
    /// This transaction's validated fee.
    pub fee: u64,
    /// Cumulative destination index of this transaction's first recipient.
    pub first_dest: u16,
}

/// Everything the XMR page may show, derived from the parsed unsigned-txset model.
///
/// Amounts are **piconero** (the wire unit) — the renderer converts once, so no rounding
/// happens anywhere in the derivation. Validated facts always carry `Some(fee)`;
/// `None` is reserved for an unpopulated/default value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XmrReviewFacts {
    /// Transactions in the container (summed: a txset may carry more than one).
    pub tx_count: u16,
    /// Per-transaction facts in ordinal order.
    pub txs: [XmrTxReviewFacts; XMR_REVIEW_TXES_MAX],
    /// Inputs (sources) across every transaction.
    pub in_count: u16,
    /// `Σ sources[i].amount`.
    pub in_total: u64,
    /// Recipient outputs across every transaction, after removing change.
    pub out_count: u16,
    /// Money paid to recipients, with change excluded.
    pub send_total: u64,
    /// `Σ change_dts.amount` — money coming back to this wallet.
    pub change: u64,
    /// `in_total − send_total − change`, or `None` when that does not add up.
    pub fee: Option<u64>,
    /// The one payment id shared by every transaction, if present.
    pub payment_id: Option<XmrPaymentIdFact>,
    /// Every recipient destination up to [`XMR_REVIEW_DESTS_MAX`], in wire order.
    pub dests: [XmrDestFact; XMR_REVIEW_DESTS_MAX],
    /// How many of [`XmrReviewFacts::dests`] are filled.
    pub dests_listed: u16,
}

impl Default for XmrReviewFacts {
    fn default() -> Self {
        XmrReviewFacts {
            tx_count: 0,
            txs: [XmrTxReviewFacts::default(); XMR_REVIEW_TXES_MAX],
            in_count: 0,
            in_total: 0,
            out_count: 0,
            send_total: 0,
            change: 0,
            fee: Some(0),
            payment_id: None,
            dests: [XmrDestFact::default(); XMR_REVIEW_DESTS_MAX],
            dests_listed: 0,
        }
    }
}

// ============ Workspace: what the review needs, and where it comes from ============

fn align_up(off: usize, align: usize) -> usize {
    (off + align - 1) & !(align - 1)
}

fn ws_next(off: &mut usize, align: usize, size: usize) -> usize {
    let start = align_up(*off, align);
    *off = start + size;
    start
}

/// Alignment the workspace **base** must have.
///
/// Same rule (and the same 16) as `SignWsLayout` / `PairingWsLayout`: offsets are computed
/// as if the buffer started here, so the carve aligns the base up and [`ws_bytes`] carries
/// the worst-case slack. Without it a safe caller passing `&mut raw[1..]` would hand out a
/// typed span at an odd address — the A2-03 defect the pairing carve already fixed.
const XMR_REVIEW_WS_BASE_ALIGN: usize = 16;

/// One computation behind both [`ws_bytes`] and [`carve`] (the probe and the carve must
/// never disagree — same discipline as `PairingWsLayout`).
struct ReviewWsLayout {
    cn_scratch: usize,
    plain: usize,
    txes: usize,
    sources: usize,
    splitted_dsts: usize,
    selected_transfers: usize,
    extra: usize,
    dests: usize,
    subaddr_indices: usize,
    /// The seven pool spans added up — the design's §9 "how many bytes do the pools need"
    /// number, reported by [`pools_bytes`].
    pools: usize,
    addr: usize,
    total: usize,
}

impl ReviewWsLayout {
    /// `payload_len` is the whole request container (magic + nonce + ciphertext +
    /// signature); the decrypted transient is always shorter, so it is a safe upper bound
    /// for the parser's scratch.
    fn compute(payload_len: usize) -> Self {
        let mut off = 0usize;
        // CryptoNight-V0 scratchpad first, u128-aligned: the CN core validates the slot
        // (same slot rule as `SignWsLayout`'s CN phase and the pairing workspace).
        let cn_scratch = ws_next(
            &mut off,
            core::mem::align_of::<u128>(),
            caps::SIGN_WS_CN_SCRATCH,
        );
        let plain = ws_next(&mut off, core::mem::align_of::<u8>(), payload_len);
        let txes = ws_next(
            &mut off,
            core::mem::align_of::<Option<TxConstructionData<'static>>>(),
            core::mem::size_of::<Option<TxConstructionData<'static>>>() * caps::SIGN_WS_TXES,
        );
        let sources = ws_next(
            &mut off,
            core::mem::align_of::<Option<TxSourceEntry>>(),
            core::mem::size_of::<Option<TxSourceEntry>>() * caps::SIGN_WS_SOURCES,
        );
        let splitted_dsts = ws_next(
            &mut off,
            core::mem::align_of::<TxDestinationEntry>(),
            core::mem::size_of::<TxDestinationEntry>() * caps::SIGN_WS_SPLITS,
        );
        let selected_transfers = ws_next(
            &mut off,
            core::mem::align_of::<usize>(),
            core::mem::size_of::<usize>() * caps::SIGN_WS_SEL,
        );
        let extra = ws_next(&mut off, core::mem::align_of::<u8>(), caps::SIGN_WS_EXTRA);
        let dests = ws_next(
            &mut off,
            core::mem::align_of::<TxDestinationEntry>(),
            core::mem::size_of::<TxDestinationEntry>() * caps::SIGN_WS_DESTS,
        );
        let subaddr_indices = ws_next(
            &mut off,
            core::mem::align_of::<u32>(),
            core::mem::size_of::<u32>() * caps::SIGN_WS_SUBIDX,
        );
        // The demand number, before any alignment padding: what the model itself costs.
        let pools = core::mem::size_of::<Option<TxConstructionData<'static>>>()
            * caps::SIGN_WS_TXES
            + core::mem::size_of::<Option<TxSourceEntry>>() * caps::SIGN_WS_SOURCES
            + core::mem::size_of::<TxDestinationEntry>() * caps::SIGN_WS_SPLITS
            + core::mem::size_of::<usize>() * caps::SIGN_WS_SEL
            + caps::SIGN_WS_EXTRA
            + core::mem::size_of::<TxDestinationEntry>() * caps::SIGN_WS_DESTS
            + core::mem::size_of::<u32>() * caps::SIGN_WS_SUBIDX;
        let addr = ws_next(
            &mut off,
            core::mem::align_of::<u8>(),
            XMR_REVIEW_ADDR_BYTES * XMR_REVIEW_DESTS_MAX,
        );
        // Trailing pad to the base alignment plus the worst-case base shift: the length
        // query has to be a SUFFICIENT number, or a caller that allocates exactly `total`
        // could fail to carve an unaligned buffer.
        let total = align_up(off, XMR_REVIEW_WS_BASE_ALIGN) + (XMR_REVIEW_WS_BASE_ALIGN - 1);
        debug_assert_eq!(cn_scratch, 0, "the CN scratchpad heads the workspace");
        ReviewWsLayout {
            cn_scratch,
            plain,
            txes,
            sources,
            splitted_dsts,
            selected_transfers,
            extra,
            dests,
            subaddr_indices,
            pools,
            addr,
            total,
        }
    }
}

/// Bytes the parsed-model pools alone need — the design's §9 memory question, answered
/// from `core::mem::size_of` and the caps constants (never a copied number).
///
/// Measured 100,864 B on the host profile against a 77,824 B `review_arena`: the review
/// pools do **not** fit the PSBT arena. See the module docs.
pub fn pools_bytes() -> usize {
    ReviewWsLayout::compute(0).pools
}

/// Bytes a review workspace needs for one `payload_len`-byte request container.
///
/// This is the number the carrier's span must cover: the CryptoNight scratchpad, the
/// decrypted transient, the model pools and the address text.
pub fn ws_bytes(payload_len: usize) -> usize {
    ReviewWsLayout::compute(payload_len).total
}

/// The carve: everything one review borrows, out of one caller span.
pub struct XmrReviewWs<'a> {
    /// `[CryptoNight-V0 scratchpad ‖ decrypted-container transient]` as ONE span, because
    /// [`facts_from_unsigned`] takes the single `scratch` argument the parser chain needs
    /// two views of. Secret-bearing while the parse runs; both halves are wiped before the
    /// call returns.
    pub scratch: &'a mut [u8],
    /// The parsed-model pools — the same [`UnsignedTxPools`] the signing leg hands its own
    /// parser.
    pub pools: UnsignedTxPools<'a>,
    /// Address text the facts point into ([`XMR_REVIEW_DESTS_MAX`] ×
    /// [`XMR_REVIEW_ADDR_BYTES`]).
    pub addr: &'a mut [u8],
}

/// Carve a review workspace out of caller bytes. `None` when the span is smaller than
/// [`ws_bytes`] — the carve never partially succeeds.
pub fn carve(buf: &mut [u8], payload_len: usize) -> Option<XmrReviewWs<'_>> {
    let l = ReviewWsLayout::compute(payload_len);
    if buf.len() < l.total {
        return None;
    }
    buf[..l.total].fill(0);
    // Align the base up before any offset is applied (see `XMR_REVIEW_WS_BASE_ALIGN`).
    let base: *mut u8 = {
        let raw = buf.as_mut_ptr() as usize;
        let aligned = align_up(raw, XMR_REVIEW_WS_BASE_ALIGN);
        debug_assert!(aligned + l.total - (XMR_REVIEW_WS_BASE_ALIGN - 1) <= raw + buf.len());
        aligned as *mut u8
    };
    // SAFETY: every offset comes from `ReviewWsLayout::compute` (the same computation
    // `ws_bytes` reports) and the spans are disjoint by construction and inside `buf`; the
    // element slices below are handed out only after each slot is explicitly initialised.
    unsafe fn at<'a, T>(base: *mut u8, off: usize, count: usize) -> &'a mut [T] {
        // SAFETY: caller (this carve) guarantees `off`/`count` come from the review
        // workspace layout and stay inside one base allocation.
        unsafe { core::slice::from_raw_parts_mut(base.add(off) as *mut T, count) }
    }
    let txes: &mut [Option<TxConstructionData>] = unsafe { at(base, l.txes, caps::SIGN_WS_TXES) };
    for slot in txes.iter_mut() {
        // SAFETY: the slot is inside the span just carved and uninitialised (the fill(0)
        // above is byte-level); `write` of `None` initialises it with no drop of garbage.
        unsafe { core::ptr::write(slot, None) };
    }
    let sources: &mut [Option<TxSourceEntry>] =
        unsafe { at(base, l.sources, caps::SIGN_WS_SOURCES) };
    for slot in sources.iter_mut() {
        // SAFETY: same as above — plain data with no `Drop` is not the case here, so the
        // slot must be initialised explicitly before any slice view is handed out.
        unsafe { core::ptr::write(slot, None) };
    }
    let splitted_dsts: &mut [TxDestinationEntry] =
        unsafe { at(base, l.splitted_dsts, caps::SIGN_WS_SPLITS) };
    for slot in splitted_dsts.iter_mut() {
        // SAFETY: as above; `TxDestinationEntry::default()` is the placeholder the parser's
        // own `SliceVec::new` would write anyway.
        unsafe { core::ptr::write(slot, TxDestinationEntry::default()) };
    }
    let selected_transfers: &mut [usize] =
        unsafe { at(base, l.selected_transfers, caps::SIGN_WS_SEL) };
    let extra: &mut [u8] = unsafe { at(base, l.extra, caps::SIGN_WS_EXTRA) };
    let dests: &mut [TxDestinationEntry] = unsafe { at(base, l.dests, caps::SIGN_WS_DESTS) };
    for slot in dests.iter_mut() {
        // SAFETY: as above.
        unsafe { core::ptr::write(slot, TxDestinationEntry::default()) };
    }
    let subaddr_indices: &mut [u32] = unsafe { at(base, l.subaddr_indices, caps::SIGN_WS_SUBIDX) };
    let addr: &mut [u8] = unsafe { at(base, l.addr, XMR_REVIEW_ADDR_BYTES * XMR_REVIEW_DESTS_MAX) };
    // `[CN scratchpad ‖ plaintext transient]` as ONE contiguous span, because
    // `facts_from_unsigned` takes the single `scratch` argument the parser chain needs two
    // views of. The CN half heads the workspace (offset 0, 16-aligned by construction), so the
    // span starts at the base and ends where the first pool begins.
    let scratch: &mut [u8] = unsafe { at(base, 0, l.plain + payload_len) };
    debug_assert_eq!(l.cn_scratch, 0, "the CN scratchpad heads the workspace");
    debug_assert!(
        l.plain + payload_len <= l.txes,
        "the scratch span must end before the first pool"
    );
    Some(XmrReviewWs {
        scratch,
        pools: UnsignedTxPools {
            txes,
            sources,
            splitted_dsts,
            selected_transfers,
            extra,
            dests,
            subaddr_indices,
        },
        addr,
    })
}

// ============ Facts from the parsed model ============

/// Derive the review facts from an encrypted unsigned-txset container.
///
/// `scratch` is `[CN scratchpad ‖ plaintext transient]` (see [`XmrReviewWs::scratch`]);
/// `pools` and `addr_buf` are the caller's model pools and address text region. Returns the
/// facts plus how many bytes of `addr_buf` were written — the renderer walks that prefix
/// destination by destination using [`XmrDestFact::text_len`].
///
/// Errors are the parser's own: a wrong view key, a tampered container or an unparseable
/// one all surface as `EncodingInvalidFormat` / `BufferTooSmall` here, which is what makes
/// "the page is never built from a request this device would refuse to sign" true.
pub fn facts_from_unsigned(
    view_sk: &[u8; 32],
    payload: &[u8],
    network: Network,
    scratch: &mut [u8],
    pools: UnsignedTxPools<'_>,
    addr_buf: &mut [u8],
) -> Result<(XmrReviewFacts, usize)> {
    let cn_len = caps::SIGN_WS_CN_SCRATCH;
    if scratch.len() < cn_len {
        return Err(ShlosiloError::with_context(
            ShlosiloErrorKind::BufferTooSmall,
            ErrorContext::RequiredLength(cn_len),
        ));
    }
    // `view_sk` is used twice by the parser chain (the Schnorr check inside the fused
    // decrypt and the ChaCha key here); the key itself lives only in this `Zeroizing`
    // owner and is wiped when this function returns.
    let (cn_scratch, plain) = scratch.split_at_mut(cn_len);
    let chacha_key = chacha_key_from_view_sk(view_sk, cn_scratch)?;
    // The signing path's parser, unmodified — the page is a projection of its model.
    let unsigned = decrypt_and_parse_unsigned_tx(payload, view_sk, &chacha_key, plain, pools)?;
    drop(chacha_key);
    // The review face runs the same semantic gate as signing, plus the
    // selected-network check, before any fact is copied to the screen.
    validate_unsigned_txset(&unsigned, network)?;

    let mut facts = XmrReviewFacts::default();
    let mut addr_used = 0usize;
    let mut review_payment_id: Option<XmrPaymentIdFact> = None;
    let mut first_tx = true;
    for tx in unsigned.txes.iter().flatten() {
        ensure_tx_review_capacity(facts.tx_count)?;
        let amounts = validate_and_sum_tx(tx)?;
        facts.tx_count = facts.tx_count.checked_add(1).ok_or_else(invalid)?;
        let source_count =
            u16::try_from(tx.sources.iter().flatten().count()).map_err(|_| invalid())?;
        facts.in_count = facts
            .in_count
            .checked_add(source_count)
            .ok_or_else(invalid)?;
        facts.in_total = facts
            .in_total
            .checked_add(amounts.input_total)
            .ok_or_else(invalid)?;
        let groups = recipient_groups(tx)?;
        let payment_id = requested_payment_id(tx)?;
        let current_payment_id = payment_id.map(payment_id_fact);
        if !first_tx && review_payment_id != current_payment_id {
            return Err(invalid());
        }
        review_payment_id = current_payment_id;
        first_tx = false;
        let group_count = u16::try_from(groups.len()).map_err(|_| invalid())?;
        let first_dest = facts.dests_listed;
        let next_out_count = facts
            .out_count
            .checked_add(group_count)
            .ok_or_else(invalid)?;
        if usize::from(next_out_count) > XMR_REVIEW_DESTS_MAX {
            return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
        }
        facts.out_count = next_out_count;
        facts.txs[usize::from(facts.tx_count) - 1] = XmrTxReviewFacts {
            in_count: source_count,
            out_count: group_count,
            send_total: amounts.send_total,
            change: amounts.change,
            fee: amounts.fee,
            first_dest,
        };
        for (dest, amount) in groups {
            if usize::from(facts.dests_listed) < XMR_REVIEW_DESTS_MAX {
                let text_len =
                    copy_address_text(dest, network, payment_id.as_ref(), addr_buf, addr_used)?;
                addr_used += usize::from(text_len);
                facts.dests[usize::from(facts.dests_listed)] = XmrDestFact {
                    amount,
                    text_len,
                    is_subaddress: dest.is_subaddress,
                };
                facts.dests_listed += 1;
            }
        }
        facts.send_total = facts
            .send_total
            .checked_add(amounts.send_total)
            .ok_or_else(invalid)?;
        facts.change = facts
            .change
            .checked_add(amounts.change)
            .ok_or_else(invalid)?;
    }
    // Honest fee: only when the three totals really add up. `checked_sub` failing is not a
    // number we may show as `0`.
    facts.payment_id = review_payment_id;
    facts.fee = facts
        .in_total
        .checked_sub(facts.send_total)
        .and_then(|rest| rest.checked_sub(facts.change));
    Ok((facts, addr_used))
}

fn invalid() -> ShlosiloError {
    ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)
}

/// Refuse a ninth transaction before the collector indexes its fixed per-tx array.
fn ensure_tx_review_capacity(tx_count: u16) -> Result<()> {
    if tx_count >= XMR_REVIEW_TXES_MAX as u16 {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    Ok(())
}

fn payment_id_fact(payment_id: TxPaymentId) -> XmrPaymentIdFact {
    match payment_id {
        TxPaymentId::Encrypted8(bytes) => XmrPaymentIdFact { bytes },
    }
}

/// Copy one already-validated destination's address text into `addr` at
/// `used`, returning its length. Non-empty wallet text was checked by
/// `validate_unsigned_txset`; empty text is derived from the signed output keys,
/// network and address-family flags exactly as wallet2's
/// `tx_destination_entry::address` does. Nothing is abbreviated.
fn copy_address_text(
    dest: &TxDestinationEntry,
    network: Network,
    payment_id: Option<&TxPaymentId>,
    addr: &mut [u8],
    used: usize,
) -> Result<u16> {
    if dest.original.is_empty() {
        let kind = match (dest.is_subaddress, dest.is_integrated) {
            (false, false) => XmrAddressKind::Standard,
            (false, true) => XmrAddressKind::Integrated,
            (true, false) => XmrAddressKind::Subaddress,
            (true, true) => return Err(invalid()),
        };
        let payment_id = match kind {
            XmrAddressKind::Integrated => Some(
                payment_id
                    .and_then(integrated_payment_id8)
                    .ok_or_else(invalid)?,
            ),
            XmrAddressKind::Standard | XmrAddressKind::Subaddress => None,
        };
        let address = encode_compressed(
            &dest.spend_public_key,
            &dest.view_public_key,
            network,
            kind,
            payment_id,
        )?;
        return copy_address_bytes(address.as_ref().as_bytes(), addr, used);
    }
    copy_address_bytes(&dest.original, addr, used)
}

fn copy_address_bytes(text: &[u8], addr: &mut [u8], used: usize) -> Result<u16> {
    if text.is_empty() || text.len() > XMR_REVIEW_ADDR_BYTES {
        return Err(invalid());
    }
    let end = used
        .checked_add(text.len())
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
    let slot = addr.get_mut(used..end).ok_or_else(|| {
        ShlosiloError::with_context(
            ShlosiloErrorKind::BufferTooSmall,
            ErrorContext::RequiredLength(end),
        )
    })?;
    slot.copy_from_slice(text);
    u16::try_from(text.len()).map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tx_capacity_guard_refuses_ninth_transaction() {
        assert!(ensure_tx_review_capacity((XMR_REVIEW_TXES_MAX - 1) as u16).is_ok());
        let error = ensure_tx_review_capacity(XMR_REVIEW_TXES_MAX as u16)
            .expect_err("the ninth transaction must exceed the fixed facts array");
        assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall);
    }

    fn integrated_dest() -> TxDestinationEntry {
        TxDestinationEntry {
            is_integrated: true,
            ..TxDestinationEntry::default()
        }
    }

    #[test]
    fn copy_address_text_rejects_none_for_integrated_address() {
        let mut addr = [0u8; XMR_REVIEW_ADDR_BYTES];
        let error = copy_address_text(
            &integrated_dest(),
            Network::MoneroMainnet,
            None,
            &mut addr,
            0,
        )
        .expect_err("an integrated address requires an encrypted 8-byte payment id");
        assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
    }

    #[test]
    fn copy_address_text_preserves_encrypted8_integrated_shape() {
        let payment_id = [0xa5u8; 8];
        let mut addr = [0u8; XMR_REVIEW_ADDR_BYTES];
        let len = copy_address_text(
            &integrated_dest(),
            Network::MoneroMainnet,
            Some(&TxPaymentId::Encrypted8(payment_id)),
            &mut addr,
            0,
        )
        .unwrap();
        assert!(!addr[..usize::from(len)].is_empty());
    }

    #[test]
    fn payment_id_facts_preserve_encrypted8_bytes() {
        let encrypted8 = payment_id_fact(TxPaymentId::Encrypted8([0x5a; 8]));
        assert_eq!(encrypted8.bytes, [0x5a; 8]);
    }
}
