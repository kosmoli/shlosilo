# Generic session-bound review API design

Date: 2026-12-09
Status: approved

## Problem

LuckyFox already reviews XMR before signing, but the keyed-review branch lives in
`flux/shell/src/flow.rs`: the shell derives Monero keys and calls
`review::build_xmr_request`. ForgeBox cannot reuse that branch because it is a C
carrier, so its XMR path still signs without a review page.

The review policy and page content already belong to forms. The missing boundary is a
session-bound forms entry that both the Rust shell and the C ABI can call without
duplicating chain-specific glue.

## Decision

Add a generic session-bound review API in forms. Keep the existing keyless
`business::review::build` and `shlosilo_review_ffi` unchanged for compatibility. The
shell and ForgeBox share the new forms implementation; carriers still own rendering,
input, and call order.

## Rust interface

```rust
pub enum ReviewKeys<'a> {
    None,
    Seed(&'a [u8; 64]),
    Session(&'a KeySession),
}

pub struct ReviewWorkspace<'a> {
    pub arena: &'a mut [u8],
    pub recs: PsbtRecs<'a>,
    pub typed_data: &'a mut [u8],
    pub sign_ws: &'a mut [u8],
}

pub fn build_request(
    keys: ReviewKeys<'_>,
    type_tag: UrTypeTag,
    payload: &[u8],
    network: Network,
    master_fingerprint: Option<[u8; 4]>,
    ws: ReviewWorkspace<'_>,
) -> Result<ReviewView>;
```

Dispatch rules:

- XMR unsigned types with `ReviewKeys::Session`: borrow the session's stored Monero view
  key and call `build_xmr_request` with `ws.sign_ws`.
- XMR unsigned types with `ReviewKeys::Seed`: derive the view key through forms' existing
  Monero derivation, keep it in a zeroizing owner, and call `build_xmr_request`.
- XMR unsigned types with `ReviewKeys::None`: preserve the existing keyless refusal
  (`ChainKindUnsupported`).
- BTC/ETH: call the existing `build` with `ws.arena`, `ws.recs`, and `ws.typed_data`.
- The result is the same `ReviewView`, break mask, and reviewed-digest input as today.

The shell removes its XMR-specific derivation branch and calls `build_request`. Its
existing profile validation remains before review; the review API itself is
dialect-independent because indexed/keyed changes the signed tail, not the page.

## C ABI projection

Add three exports:

```c
int shlosilo_ur_type_review_needs_key_ffi(const uint8_t *ptr, unsigned int len);

unsigned int shlosilo_review_session_ws_len(const uint8_t *type_ptr,
                                            unsigned int type_len);

int shlosilo_review_session_ffi(const struct KeySession *session,
                                const char *type_name,
                                const uint8_t *payload,
                                unsigned int payload_len,
                                unsigned int network,
                                const uint8_t *master_fingerprint,
                                uint8_t *ws,
                                unsigned int ws_len,
                                uint8_t *out_lines,
                                unsigned int out_lines_len,
                                unsigned int *out_used,
                                unsigned int *out_line_count,
                                unsigned int *out_flags,
                                unsigned int *out_in_out,
                                uint64_t *out_break_mask,
                                uint8_t *out_reviewed_digest);
```

`shlosilo_review_session_ws_len` returns the sign-workspace budget for XMR unsigned
types and the existing review-workspace budget for other types. The session FFI uses
one caller buffer, carves the same spans as the existing review FFI for BTC/ETH, and
uses the whole buffer as sign workspace for XMR.

The old `shlosilo_review_ffi` remains unchanged. The new exports require C-ABI minor
7 -> 8, cbindgen header regeneration, and FFI keep-table regeneration.

## ForgeBox integration

- `review_type_gated()` becomes `review_gated || review_needs_key`.
- When a live session exists, `review_gate()` calls `shlosilo_review_session_ffi`.
- When no session exists, keyless types keep using `shlosilo_review_ffi`; an XMR
  review without a session fails closed.
- The reviewed digest continues to flow into `shlosilo_sign_session_view_ffi`.
- Indexed/keyed selection remains the existing `g_wire_view` path; this change does
  not alter the signed tail.

## Tests and acceptance

1. Forms tests prove `build_request` is line-identical to `build` for BTC/ETH and to
   `build_xmr_request` for XMR, including wrong-seed refusal.
2. FFI tests prove workspace sizing, line packing, break mask, reviewed digest,
   null-session behavior, and under-capacity refusal.
3. Type-table FFI tests prove `review_needs_key` is true exactly for XMR unsigned
   types and false for keyless/unknown types.
4. LuckyFox shell tests prove the generic entry is used and existing page output is
   unchanged.
5. Header/keep-table gates pass after regeneration.
6. Real ForgeBox acceptance: XMR scan -> review pages -> confirm -> sign, with page
   lines matching LuckyFox `--dump-pages` for the same fixture.

## Scope exclusions

- No change to indexed/keyed wire policy.
- No new KeySource variant. #110 is already satisfied by the existing QR/SE
  `KeySource` implementations and C-ABI entries; `ShellKeys` gains no unused SE arm.
- No change to forms review pagination. ForgeBox extends only its physical row
  geometry (56-column hard wrap, 24 rows/page) so 104-character semantic lines
  such as XMR addresses are never truncated; semantic page boundaries still come
  from forms.
