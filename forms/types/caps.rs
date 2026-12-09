//! Collection capacity leaves for the zero-heap signing path (Z2.3, 2026-09-24,
//! decision "option 2": leaf collections carry fixed caps; aggregate lists are
//! caller-sized slices — their capacity is a per-appearance deployment parameter,
//! NOT a constant here).
//!
//! Hard = protocol constant (Monero consensus). Soft = v1 working value chosen
//! from measured fixtures + headroom; over-cap input raises an explicit error
//! (silent truncation forbidden) and the value is tunable after the UR-replay /
//! real-wallet validation sweep.

/// Protocol-hard: Monero fixed ring size (post-v13 CLSAG). Never tunable.
/// Z5.3 pool cut: BP+ prove multiexp scratch, in (Scalar, EdwardsPoint)
/// entries. Bound = `2 * padded_pow_of_2(MAX_COMMITMENTS * 64) + 2` = 2*1024+2
/// (the A-terms worst case; WIP L/R need less). Over-cap in the prove chain
/// is an explicit error before any proving starts.
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_BP_TERMS: usize = 2050;

/// Z5.3 D-cut: the Straus scratch byte pool (byte expression of the vendor's
/// `StrausScratch::storage_bytes(SIGN_WS_BP_CHUNK_MAX)`; a pin test asserts the
/// two agree — same source-of-truth discipline as the Z3.3b ws layout).
///
/// T-04 follow-up (2026-09-30): sized for the CHUNK capacity, not the terms
/// bound. The chunked multiexp feeds `SIGN_BP_CHUNK_TERMS` terms at a time (a
/// per-carrier profile value, default 36), so a terms-cap-sized pool was 57x
/// larger than the live working set (5.77MB -> ~99KB) and pushed the ws past
/// the 8MB PSRAM heap on forgebox ("sign ws: alloc fail (10575072 bytes)").
/// This cap is the ceiling: `build.rs` asserts the profile's
/// `sign_bp_chunk_terms` never exceeds it, and the scratch clamps again when a
/// chunk is recorded on it (a larger chunk would read past the region).
pub const SIGN_WS_BP_CHUNK_MAX: usize = crate::limits::SIGN_WS_BP_CHUNK_MAX;

/// BP+ multiexp chunk terms this carrier asks for. Recorded on the straus
/// scratch per call (`with_chunk_terms`), never registered process-wide, so a
/// call's result depends only on its arguments. Profile-sourced; the build
/// asserts it does not exceed `SIGN_WS_BP_CHUNK_MAX`.
pub const SIGN_BP_CHUNK_TERMS: usize = crate::limits::SIGN_BP_CHUNK_TERMS;

/// Bytes of caller-provided scratch a signing call may ask for: the straus
/// pool sized for this profile's chunk. `shlosilo_sign_scratch_len()` reports
/// this number; supplying a region of this size lets the carrier place the
/// temporary multiexp tables in its fastest memory. Without it the signer
/// carves the same capacity out of its own workspace (slower tier, identical
/// output). The tables region is reserved for the widest table type (vartime
/// NAF5: 16 x 160 B per term), so at the 12-term chunk (pico2) the figure is
/// 33,856 B although the CT path itself touches only 16,128 B of it.
///
/// **Why the formula is spelled out instead of calling the vendor (S9 batch B)**: this
/// constant is an ABI value the device carriers size a static buffer from
/// (`flux/pico2/src/sign_pool.rs`, `console.rs`) in EVERY combination, so it must not
/// vanish when `prim-ed25519` — the feature that owns `curve25519-dalek` — is off. The
/// arithmetic below is `StrausScratch::storage_bytes(terms)` (vendor/curve25519-dalek,
/// `scratch.rs`: `terms*16*WIDEST_POINT + terms*256 + 64`, `WIDEST_POINT = 160`), and the
/// gated assertion right after pins the two to the same number wherever that crate is
/// compiled in, so the copy cannot drift silently. A `cfg` on the constant itself was the
/// alternative and is worse: the same build flag would change an ABI value.
pub const SIGN_SCRATCH_BYTES: usize = {
    // The formula is `StrausScratch::storage_bytes` (vendor/curve25519-dalek, `scratch.rs`:
    // `terms*16*WIDEST_POINT + terms*256 + 64`, `WIDEST_POINT = 160`), kept here because
    // this constant must survive a build that does not link `curve25519-dalek` at all.
    // Kept INSIDE the initializer so cbindgen neither exports a `#define` here (it skipped
    // this constant before, when it was a vendor call) nor shifts the header layout.
    const fn straus_scratch_bytes(terms: usize) -> usize {
        terms * (16 * 160) + terms * 256 + 64
    }
    straus_scratch_bytes(SIGN_BP_CHUNK_TERMS)
};

#[cfg(feature = "prim-ed25519")]
const _: () = assert!(
    SIGN_SCRATCH_BYTES
        == curve25519_dalek::scratch::StrausScratch::storage_bytes(SIGN_BP_CHUNK_TERMS),
    "SIGN_SCRATCH_BYTES must equal the vendored StrausScratch::storage_bytes formula"
);
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_BP_STRAUS_BYTES: usize =
    SIGN_WS_BP_CHUNK_MAX * (16 * 160) + SIGN_WS_BP_CHUNK_MAX * 256 + 64;
/// CryptoNight-V0 key-derivation scratchpad (algorithm-defined 2MB).
/// T-04 follow-up (2026-09-30): the ws segment is OVERLAID on the
/// bp_straus+bp_wip region (phase time-share — the decrypt key derivation
/// completes before the prove phase; the CN core zeroes the region on every
/// exit path, restoring the carve's documented zero-fill state). The overlay
/// fit is enforced at compile time below and pinned by layout tests.
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_CN_SCRATCH: usize = 1 << 21;

/// T-04 follow-up: the overlay region shared by the CN scratchpad and the
/// straus+wip pair — the larger of the two demands. The wip carve is padded
/// to fill the region (`WipScratch::new` takes "at least" storage).
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_BP_OVERLAY_BYTES: usize =
    if SIGN_WS_CN_SCRATCH > SIGN_WS_BP_STRAUS_BYTES + SIGN_WS_BP_WIP_BYTES {
        SIGN_WS_CN_SCRATCH
    } else {
        SIGN_WS_BP_STRAUS_BYTES + SIGN_WS_BP_WIP_BYTES
    };

/// T-04 follow-up: the overlay must fit the region by construction.
#[cfg(feature = "chain-xmr")]
const _: () = assert!(
    SIGN_WS_CN_SCRATCH <= SIGN_WS_BP_OVERLAY_BYTES
        && SIGN_WS_BP_STRAUS_BYTES + SIGN_WS_BP_WIP_BYTES <= SIGN_WS_BP_OVERLAY_BYTES,
    "CN scratchpad overlay must fit the straus+wip region"
);

/// Z5.3 C-cut B: WIP round ping-pong scratch (a/b/g/h double buffers) —
/// byte expression of `WipScratch::storage_bytes(SIGN_WS_BP_TERMS)`.
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_BP_WIP_BYTES: usize = SIGN_WS_BP_TERMS * 960;

/// Z4-7d: PSBT map pool — record pool + payload arena. The map store's home is
/// caller memory (SignWs); `shlosilo_sign_ws_len` reports the capacity
/// (runtime query, never fixed into the ABI). Over-cap is an explicit Err.
pub const SIGN_WS_PSBT_ARENA: usize = crate::limits::PSBT_ARENA_BYTES;
pub const SIGN_WS_PSBT_RECS: usize = crate::limits::PSBT_RECS_MAX;
/// Z4-7e: BIP32_DERIVATION records per input map (measured: 1 in the fixture;
/// >cap is an explicit Err — single-sig rejects multisig records anyway).
pub const BT_BIP32_RECORDS_MAX: usize = 16;

/// Z5.2b: decompressed generator point element size (curve25519-dalek
/// `EdwardsPoint` repr: 4 x [u64; 5]). Pinned by a static assert in c_abi;
/// the C side sizes table buffers as points * this constant.
pub const SHLOSILO_GENPOINT_SIZE: usize = 160;

/// Z5.2b: per-set generator table storage (deploy constants; pinned ==
/// `generator_table_sizes` runtime query by tests/ffi_gencache_provide.rs —
/// same source-of-truth contract as the Z3.3b ws layout).
pub const SHLOSILO_GENCACHE_G_BYTES: u32 = 163_840;
pub const SHLOSILO_GENCACHE_H_BYTES: u32 = 163_840;
pub const SHLOSILO_GENCACHE_BLOB_BYTES: u32 = 262_144;

#[cfg(feature = "chain-xmr")]
pub const RING_MAX: usize = 16;

/// Soft: additional tx keys per source/output (real traffic 1-2).
#[cfg(feature = "chain-xmr")]
pub const EXTRA_KEYS_MAX: usize = 8;

/// Soft: `tx_extra` nonce payload bytes (payment IDs are 8/9B).
#[cfg(feature = "chain-xmr")]
pub const TX_EXTRA_NONCE_MAX: usize = 32;

/// Soft: `tx_extra` additional pubkeys (subaddress sends; one per output).
#[cfg(feature = "chain-xmr")]
pub const TX_EXTRA_PUBKEYS_MAX: usize = 16;

/// Soft: `original` address-string bytes (Monero base58 addresses: standard 95,
/// integrated 106 chars — real traffic never exceeds 106). Over-cap is an
/// explicit EncodingInvalidFormat Err (Z3.1 leaf: the container Vec is gone).
#[cfg(feature = "chain-xmr")]
pub const DEST_ORIGINAL_MAX: usize = 106;

/// Soft: the `origin` field of the ETH UR containers — `eth-sign-request` key 7
/// (inbound) and `eth-signature` key 3 (the echo) share one bound. Keeping it
/// here instead of in one of the two codecs means neither layer-E codec has to
/// import the other, and the echoed reply always fits
/// `ur::codec::eth_signature::ETH_SIGNATURE_CBOR_MAX_LEN` (163 B worst case:
/// a 72-byte `r ‖ s ‖ v` plus an origin at this cap).
/// Real origins are host names (`keystone`, `metamask`). Over-cap is an explicit
/// EncodingInvalidFormat Err on both sides — never a truncation.
pub const ETH_UR_ORIGIN_MAX_LEN: usize = 64;

// ── Z3.3b sign-workspace deployment caps (single source of truth: the shell,
// the SignWsLayout carve, and the shlosilo_sign_ws_len() query all size from
// these — contract 3 of the C-ABI workspace design). Capacity changes must
// update the layout pins and the per-profile budget report together.

/// Workspace: plaintext scratch for the full accepted inbound UR payload.
/// The decrypt buffer must hold the complete container before parsing; tying it
/// to `UR_PAYLOAD_MAX` keeps transport acceptance and decrypt capacity in sync.
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_PLAIN: usize = crate::limits::UR_PAYLOAD_MAX;
/// Workspace: unsigned-model tx slots.
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_TXES: usize = 8;
/// Workspace: source entries (flat, all txes).
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_SOURCES: usize = 32;
/// Workspace: the retained-leg staging (I13) — the FULL fp-matched retention
/// set for the keystone two-fill map. Mirrors `WalletKiRecord` capacity
/// (pairing-record pool, 64) — a larger retention batch refuses at the sign.
// WP4 (2026-11-02): raised 64 -> 128 alongside the pairing-record cap —
// the keystone-ecosystem scenario (a real wallet's outputs history) crosses
// 64 quickly; the sign workspace lives in PSRAM (ExtMalloc), so the extra
// slots cost heap, not SRAM.
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_RETAINED: usize = 128;
/// Workspace: splitted destinations (flat).
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_SPLITS: usize = 64;
/// Workspace: leg-3 transfer details (caller-owned, flat).
#[cfg(feature = "chain-xmr")]
pub(crate) const SIGN_WS_TRANSFERS: usize = 128;
/// Workspace: selected-transfers bytes (flat).
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_SEL: usize = 256;
/// Workspace: tx_extra scratch (historical 16 KiB deployment cap).
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_EXTRA: usize = 16384;
/// Workspace: model destinations (flat).
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_DESTS: usize = 64;
/// Workspace: subaddress indices (flat).
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_SUBIDX: usize = 256;
/// Workspace: PendingTx slots.
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_PTX: usize = 8;
/// Workspace: signed-tx wire bytes (TX_WIRE_SLOT_MAX per tx).
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_TX_BYTES: usize = 16 * 1024 * 8;
/// Workspace: key images (flat).
/// Raised 32 -> 128 (WP4): the Indexed positional array spans
/// max(selected_transfers)+1 over the wallet's transfer space.
// NOT chain-gated: this is a *number* the generic sign entry clamps its
// `ki_records` slice against (`ffi/c_abi.rs::shlosilo_sign_typed`) and the
// KI-store merge entry bounds its caller arrays with. The MEMORY it describes
// (the `ki` region, `SIGN_WS_KI * 32` B) is gated in `SignWsLayout`, which is
// where the budget lives — hiding the constant would only break shared code.
pub const SIGN_WS_KI: usize = 128;
/// Workspace: tx key image records (flat), sized for the worst-case distinct
/// keyed-map union: new-output splits + leg-3 transfers + fp-matched retention.
/// De-duplication can only reduce this bound; over-cap input refuses explicitly.
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_TKI: usize = SIGN_WS_SPLITS + SIGN_WS_TRANSFERS + SIGN_WS_RETAINED;
/// Workspace: selected-transfers record bytes (flat).
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_SEL_OUT: usize = 256;
/// Workspace: key-image string bytes (67 per source).
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_KSTR: usize = 67 * 32;
/// Workspace: UR decode — work-buffer slots (one per part; same domain bound).
pub const UR_WS_BUFFER_SLOTS: usize = crate::limits::UR_WS_BUFFER_SLOTS;
/// Workspace: UR decode — decoded-parts slots (FountainWs pool).
///
/// **Bounded by the part domain, not chosen freely.** `MAX_SEQUENCE_COUNT`
/// (encoding/fountain.rs) caps a message at 256 parts because the index lives in u8,
/// and the decoder needs one slot per part. Raising this without widening that domain
/// buys nothing and is expensive: each slot holds a full `Part` (inline
/// `data: [u8; 2048]`) - measured `ur_decode_ws_len()` = 2.7 MiB at 256 and 5.9 MiB at
/// 1024, against a forgebox PSRAM heap of 8.38 MB that already gives 2 MiB to the CN
/// scratch. Slot growth belongs with the u8 -> u16 domain change *and* a slimmer Part,
/// not with a bigger payload cap. Value comes from the platform profile
/// (`limits/<profile>.toml`).
pub const UR_WS_DECODED_SLOTS: usize = crate::limits::UR_WS_DECODED_SLOTS;
/// Workspace: UR decode — cascade queue slots (platform profile).
pub const UR_WS_QUEUE_SLOTS: usize = crate::limits::UR_WS_QUEUE_SLOTS;
/// Workspace: UR decode — received-sequence slots (the full fountain sequence space:
/// MAX_TOTAL_FRAMES). Platform profile.
pub const UR_WS_RECEIVED_SLOTS: usize = crate::limits::UR_WS_RECEIVED_SLOTS;

/// Workspace: records-face destinations (flat).
#[cfg(feature = "chain-xmr")]
pub const SIGN_WS_RECORD_DESTS: usize = 64;

/// ClsagProof serialized cap: pseudo_out (32) + s[RING_MAX] (32*16) + c1 (32) + D (32).
/// Layout per clsag.rs sign(): `pseudo_out(32) ‖ s[mixin+1] ‖ c1 ‖ D`.
#[cfg(feature = "chain-xmr")]
pub const CLSAG_PROOF_MAX: usize = 32 * (RING_MAX + 3);

// === QR transport limits (B-7) =============================================
//
// The two directions are not symmetrical, and treating them as one number is
// how a device ends up able to *collect* a payload it can never *assemble*:
//
// - Inbound (a wallet -> us) is bounded by our **reassembly slots**, not by a
//   memory budget: the fountain decoder completes at `decoded_count >=
//   sequence_count`, and `sequence_count = ceil(message / fragment)`. The
//   profile owns `UR_PAYLOAD_MAX`; `build.rs` keeps it under
//   `UR_WS_DECODED_SLOTS x 240 B` (61,440 B on the full profiles). Raising one
//   without the other produces a session that never completes (progress parks
//   at 99%) - frames are accepted one by one and the request can never be
//   signed. History: the slot count and payload cap were raised together after
//   a real 43-input PSBT (61,138 B, `tests/fixtures/psbt_43_inputs_signet.psbt`)
//   showed the old pair could not cover a 40-UTXO consolidation.
// - Outbound (us -> a wallet) is bounded by the signed-artifact budget. Signing
//   can append fields to a request that already fills the inbound cap, so the
//   encoder and sign FFI share `SIGN_OUTPUT_BUF_MAX_LEN`, derived in `build.rs`
//   as `UR_PAYLOAD_MAX + 16 KiB`. The wallet's decoder - not our inbound slot
//   count - is the limit; this larger budget never raises decoder acceptance.

/// Largest signed artifact we emit, and therefore the caller-buffer budget the
/// sign FFI accepts: the inbound `UR_PAYLOAD_MAX` plus 16 KiB of headroom for
/// the fields signing appends. `build.rs` derives `SIGN_OUTPUT_BYTES` from that
/// same inbound cap; this constant only projects it, never repeats arithmetic.
/// ABI-visible name (cbindgen exports it as `SIGN_OUTPUT_BUF_MAX_LEN`), because the
/// carrier sizes its outbound buffer from it. Keeping it `pub(crate)` made the C side
/// carry a second copy of the same arithmetic - the exact "one number, two homes"
/// failure the limits knobs exist to remove.
pub const SIGN_OUTPUT_BUF_MAX_LEN: usize = crate::limits::SIGN_OUTPUT_BYTES;

#[cfg(test)]
mod transport_limit_pins {
    //! Capacity numbers the C side must agree with. They are exported (`pub`) on
    //! purpose: the projection in `shlosilo.h` is the single source, and a literal
    //! copied into `product_task.c` would be the second one. `UR_PAYLOAD_MAX` comes
    //! from the generated limits header, `SIGN_OUT_MAX` from `SIGN_OUTPUT_BUF_MAX_LEN`;
    //! `tests/transport_limits.rs` pins both faces and the behaviour.

    #[test]
    fn outbound_cap_is_64k_plus_container_slack() {
        assert_eq!(
            super::SIGN_OUTPUT_BUF_MAX_LEN,
            crate::limits::SIGN_OUTPUT_BYTES
        );
    }
}
