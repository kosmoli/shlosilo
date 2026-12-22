#![allow(dead_code)]

#[cfg(all(feature = "chain-eth", feature = "alloc-fallback"))]
pub mod eth_lab;

#[cfg(all(feature = "chain-eth", feature = "alloc-fallback"))]
#[allow(unused_imports)]
pub use eth_lab::{ETH_SIGN_REQUEST_URI, USDC};

pub mod rng_ffi;

#[cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]
pub mod xmr_lab;

/// Master fingerprint for the Sparrow signet fixtures.
pub const SPARROW_MFP: [u8; 4] = [0xf3u8, 0xb9, 0x96, 0x0b];

/// Foreign destination in the real Sparrow signet PSBT, established as an independent
/// Legacy baseline before Unified rendering.
pub const SPARROW_FOREIGN_ADDRESS: &str = "tb1qsqft0jlvgzskc06xazx7cmkngc2gtpuwlhmmyt";
