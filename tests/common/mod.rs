#![allow(dead_code)]

#[cfg(all(feature = "chain-eth", feature = "alloc-fallback"))]
pub mod eth_lab;

pub mod rng_ffi;

#[cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]
pub mod xmr_lab;

/// The eth-sign-request UR already verified in the smoke task (EIP-1559 transfer).
pub const ETH_SIGN_REQUEST_URI: &str = "ur:eth-sign-request/oxadtpdagdndcawmgtfrkigrpmndutdnbtkgfssbjnaohddmaowpadlalrfrnysgaelrktecmwaelfgmaymwcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcplfaxvdlartlalalaaxaaaaadylgymome";

/// USDC on mainnet — shared verifying-contract fixture.
pub const USDC: &str = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";

/// Master fingerprint for the Sparrow signet fixtures.
pub const SPARROW_MFP: [u8; 4] = [0xf3u8, 0xb9, 0x96, 0x0b];

/// Foreign destination in the real Sparrow signet PSBT, established as an independent
/// Legacy baseline before Unified rendering.
pub const SPARROW_FOREIGN_ADDRESS: &str = "tb1qsqft0jlvgzskc06xazx7cmkngc2gtpuwlhmmyt";
