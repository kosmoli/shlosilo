# CLSAG probe fixture

`clsag_01.bin` is the first Trezor CLSAG verification-only KAT from
`tests/support/clsag_kat.rs`, packed in this order:

- 11 ring rows × (`spend_pubkey || commitment`) = 704 bytes
- key image = 32 bytes
- pseudo output = 32 bytes
- message hash = 32 bytes
- proof record (`pseudo_out || s[0..11] || c1 || D`) = 448 bytes

Total: 1248 bytes. SHA-256:
`ca35d2d9aa8af582e4abdb55adb631d5ba5e3257c1e0159262452efb80e3a6ab`.

The fixture is consumed by `probe.rs` for link reachability and by
`tests/xmr_clsag_verify_noalloc.rs::probe_fixture_verifies` as a validity
check. It contains public proof material only.
