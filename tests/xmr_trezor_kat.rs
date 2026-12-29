//! Monero C++ known-answer vectors for CLSAG and Bulletproofs+.
//!
//! Source: trezor-firmware `349bcae8571a2a92fd59d90b62ac912eb25049a5`:
//! - `core/tests/test_apps.monero.clsag.py::test_monero_generated_clsag_01`
//! - `core/tests/test_apps.monero.clsag.py::test_monero_generated_clsag_02`
//! - `core/tests/test_apps.monero.bulletproof.py::bproof_plus_2`
//! - `core/tests/test_apps.monero.bulletproof.py::bproof_plus_2_invalid`
//!
//! These are verification-only KATs. CLSAG and Bulletproofs+ proofs are public
//! wire artifacts; no randomized signing output is compared.

#![cfg(all(feature = "alloc-fallback", feature = "chain-xmr"))]

use monero_bulletproofs::Bulletproof;
use monero_ed25519::CompressedPoint;
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use shlosilo::chain::xmr::{clsag, rct_sig};

fn hex_bytes<const N: usize>(value: &str) -> [u8; N] {
    assert!(value.is_ascii(), "hex vector must be ASCII");
    let bytes = value.as_bytes();
    assert_eq!(bytes.len(), N * 2, "hex vector length");
    let mut out = [0u8; N];
    for (index, byte) in out.iter_mut().enumerate() {
        let pair = &bytes[index * 2..index * 2 + 2];
        let pair = core::str::from_utf8(pair).expect("ASCII hex pair");
        *byte = u8::from_str_radix(pair, 16).expect("hex vector digit");
    }
    out
}

fn point(value: &str) -> CompressedPoint {
    CompressedPoint::from(hex_bytes::<32>(value))
}

const CLSAG_01_MSG: &str = "0100000000000000000000000000000000000000000000000000000000000000";
const CLSAG_01_COUT: &str = "8e3afb92d8ae1264417489259e38f7205a62baea86ae9592cd91988b9cc48102";
const CLSAG_01_SI: &str = "a1c7f4a316ddd16374fe495d402be60566047ae5a1352554e98ebff118705303";
const CLSAG_01_SD: &str = "cd80b5c7f3f597de6e20bcef669a4ba9eb3eb89ead12ab1c24c92acd609afcb2";
const CLSAG_01_SC1: &str = "cf4f48ed60771d4e8d02e9e0af37281ceeb66573bd528ac256a7e17794a75602";
const CLSAG_01_SS: [&str; 11] = [
    "aaeffa564b5b0ff1e4ed72c9b595cd0241ac64eeb41b902a35688e369922d704",
    "1defc134a853252d734d19b29d8f2fabc85a8ae24ebcf8f050d4daf8a335e901",
    "cdf9ac576f0c7ceb7eb22c1a1254a801d0d2915e59870be8b1ab68cd1281120d",
    "d1973493d8224aaa9732878b9a88d448ea16185f94e5bafd82816277682fa108",
    "a130e076845e512687575942bf3694bcb44eb19eb1181af9a1fc2254949b7c0f",
    "26f5b6ea154d6bd4a969c742563d75f1bfcd5ded3af78669e45ba95e76c48605",
    "5b695d3be46b826fd11e043028dee2aa25cf36910e86537fcd1cd3f5cb49650e",
    "37e811ebb4a2b9c35556b4af911a03a93468f599956c034092c3ece9e1169208",
    "a361ceec9aacd65da6d3e686fbcd0c1aef26096321be7f01653157ee6096a201",
    "f9b762ef1df69bb12ca76a97dce11f7840b8ec63c3dc2683f7ae71cb79c49103",
    "ea010fa6a35f3bd3d7899a7a2a8df4d3ef9c9dfbbd56fe43ff5c7442821d3508",
];
const CLSAG_01_RING: [[&str; 2]; 11] = [
    [
        "241c0295b4c3a149e5ac7997963e125d0fc6cc8adad9349df3b01ff611936c87",
        "3a24a4c418ccb2ceb83672d01534a73ff1e9f548937d5ddd7f1971c9b398868c",
    ],
    [
        "ec432ccfbf730077cb2d8c59968e2796148a590eec7928ecf268d883ced0de5b",
        "2973d6e9c27538fd0f7c003e014311e9403dcb6e7d86b66df65176a579943bda",
    ],
    [
        "0cfeafc313a6a2e60110778d53d61fa1705e9049b8afba0f51c1127f6855c07f",
        "ffa4d4c77202907832294243a96886920017b67fbe5b3800bcc1457c4a4a1ff0",
    ],
    [
        "bd4eca22dc010a214524901b88bdda27e427217ff784c47520ee76743caba036",
        "e07135f8398459133c2969184e70610b9b995f73e44acf54b6eaed6227e68bbc",
    ],
    [
        "73c8d57d0128c99fc2ab0be8cee5fe5c1288b98e51822a6681846035fcc53fea",
        "2987499fde3f4353013206d89fe2d7c6ad3cd9a66c9a36d17749e39112513572",
    ],
    [
        "385c538901b79c6bd2ddea5191e808b1414c9dfdcaf424841d843dd788cb89ad",
        "ec5f987fe138c6cb1d47ff75d77852b7c0a94ba1f0b93d22c0463f75986605bd",
    ],
    [
        "fed06cb761745a6f087d1af13f84670ecbf1523d72b46e8bd0698d1cdfb398bc",
        "5d81df981fb885f947b9404cb63cb06fe4e001be281f2bdfb3c638d54ec6e49e",
    ],
    [
        "667d1edfb83a17bd81fcf7831362b6c9038f26340ee1fe56d41f62cb0b32e989",
        "e9ceba97867b43cd5420c94fa61cc5f11e440e261df74dfc8b1c07ec4b13aa3c",
    ],
    [
        "e1e76da5bd52fc065f9af40efde5f733f9673974d14c6af8d200d8576ac3a90d",
        "97358d6ddad38b2707fb864bfcaaab935851af66d50bcbac569d159d740bdf71",
    ],
    [
        "4fd5d0db88283c63905d5095a76b11a75337e43f403f8469175ba9c49741552e",
        "af0ab85872a6355d5c82c1f9a2a41488146e19b272887a1f7385cc26bef3f1d8",
    ],
    [
        "37e1a4c49a22340fa5ac2c22c1b7a891e7191cdc53911700a317c0d8b92bbf4e",
        "5c89d29dad77de7d76ece8bb81c7c8cd15008f63c5a14ab1c984b3833e7bbce3",
    ],
];

const CLSAG_02_MSG: &str = "0100000000000000000000000000000000000000000000000000000000000000";
const CLSAG_02_COUT: &str = "fdf2503d3217dbf73ababd16f5ab5a63d64c047db1d02b0888a50d2570f3a793";
const CLSAG_02_SI: &str = "917fdd3086c056503ffdb1840f03c78d48bfe6d9d60b4efb194bd9798d03acaa";
const CLSAG_02_SD: &str = "769d0ca9b272ac02c5efad7df6b5c00f2995c99ca80f4597136decba9a0dd36f";
const CLSAG_02_SC1: &str = "fe5c7eb39a32d2aea12e6d127d847b72ea810bfbf3d5bbe23c40e7abdd12900e";
const CLSAG_02_SS: [&str; 11] = [
    "da2940c66cc2405032d959325c8804e216f76b36e71b2ae6b76417ed9c10a80a",
    "ca763505c2e5ebacf72098f8cba89ea6826aa448501f03d439c7a838a88bba0e",
    "b2eadee4c121e85b0c2a09d56c665ba19ee8ebc451f1e9e96cf72c874f945104",
    "5a79523fdc0df9a54ab3937c878bd5a02e62bff77efc338728deb060ecda4509",
    "dfadddc51866cde5206269270f44ca2f6350ca0b1328a968773fcacf57031502",
    "a964f3549a10fc8bdb2f8217df0e9b08e90477be19a665b94b73ce417622450b",
    "48e805427109268b04bf378c869501dbebb79c0cbe664bf7eb0ca222376d1c0f",
    "33f36d9a699e92a66d4b9fdf6c1123ae99701b117fbe8f0af9faec51e45eb409",
    "25ef746a03aaf59701d1d47ea3b9e9f092662cebc9d44902ce18e81cc5035f01",
    "2ba3022d4f9b57da7429499715592073f1608cf270318840a5fd3890bbf5950a",
    "8149ec0d965c9881d6a4adedca7d3c9090359dbfae56dbab526be102722aab09",
];
const CLSAG_02_RING: [[&str; 2]; 11] = [
    [
        "081b048be784e1ff6f3b7ebe602690c27723b5d9952405bcdcbed31d16125067",
        "6090eccb73d2e1fc7bc7644a4fad04e5fe93d953a1258307c44d5b23cd636bf9",
    ],
    [
        "e2f0f100f1634d7c7dd5a09bc6dd7ee53506d73536aa743e8ea049528e4cb2aa",
        "632438f9aeda72eb9c6c434391cf9fa2f71788bea598a5d5729a5d502865932a",
    ],
    [
        "6744197cfde37ad1901d518f112c0f4d820c23122a016949e300eec2ab88916c",
        "1b251d5b32e22de29a4f99a0ed1de32754636175075e21b25d7283036eb85541",
    ],
    [
        "0e86bb7ee0b4728f2fedde7ac5019b54de7b2bb19b44d1864e6346dac6c171ab",
        "5a3c85e93890f802d4148140733dcdcd676353fce1bd774ce28034fc2ec00253",
    ],
    [
        "1847ce49d9552651395b2fa80637c131a31036f0bfc5abb63526701cd1a32320",
        "a9cb55bc24e6e1fb894c511f2edd4b7bda4c75a608657d952e85bab83ec98a52",
    ],
    [
        "5c5d0b678f5045b0304e3c48027bd7e9ccaee1dac4449ed1f34b204868ca5651",
        "badf83ccba38f2194f924a4f7fb7c2fd966b1e16c1fddeb3658033aa009febe0",
    ],
    [
        "81961aa4c241a91d498d8f3057b31373d9fc72b6e7d7f98bf497e3dfe705eeaa",
        "a0e632fbb801d6bce99ef97d7bb6acd945aff5cd7fab56c0e6fec6900a3babd7",
    ],
    [
        "cbd89f10ddf152bd9c756d145ef4cda1d56a31f1e1936759bee04b7a8a815c76",
        "8b835b8180f36e79ba79528e0d3401f439cc1c7f99e4bcfb3cb4aa2b60b1afc1",
    ],
    [
        "a7bc55e955a825730f5dcdc3f8126717d7647cbca8a6b90e08b77269aeed3533",
        "8da31e80698c9b5181b2e8d9773136083a34e3e72c92134d8201d9c368d89284",
    ],
    [
        "a7902cec90d3f2de25c8ddc87075159fd00f219a51a1e7dcac17c2b8a91887e9",
        "2b1e848b6649abefbd6b399504a169252358e7ff6bde8fa7a773b9cf0a167069",
    ],
    [
        "9fc3d5fb7de8cfc59982f7b20f3f5c145ad191088e7f59c10908dc5d55863bee",
        "b8de2bc9bb46d475007230a92af14afb6f9dd2804b5c31355a282b40ccdadc92",
    ],
];

const BP_VALID_V: [&str; 2] = [
    "e0dae61095ac728a15d4d9754f1f9f956c22d4fa2deee2c0ff1def031b083e02",
    "5b424ecb1f8ea02351d324296a34a0608ecc104610feaad06e6002f61992bfe1",
];
const BP_VALID_A: &str = "6ae6f16a6b01cf494fb2cf368573365293f76c624cfc11152d648479238e9319";
const BP_VALID_A1: &str = "33ad318a44df6f14a945e6d051911ab9a24841457d15d62bd1436fb3edc8a193";
const BP_VALID_B: &str = "5f56531cb8e78dbb3450f1d599a6d4c7f5e4c04ee3e7015643c19a528bcbb109";
const BP_VALID_R1: &str = "40ad8a9c6b3bdd95c7fb8605e50135050e64f1ce29d1c4b37b1271e658354500";
const BP_VALID_S1: &str = "aed959c770499134aaa7e099f566dac56ee12959d797b62a3d8d1037b790b806";
const BP_VALID_D1: &str = "395a1e8d3df8e90e716fdeaa493090782c8db922337d09a36b50c1f02cd8e100";
const BP_VALID_L: [&str; 7] = [
    "ed2d768bb9c8b5a9fa24c90b5831d3cceb3e78cef45eba90e52f89a2b3c859d2",
    "7f25cc8e211783e9c1b80dd13ee286943da0ec07bd33291536639432758f6927",
    "7bae3d31f4e2a6d78d74d2bcb6d0656e4222161423d635f7ce08805e96cec83e",
    "c87f949f70cf569c4baa332612305733fd19a2262490c55ec88c16a68d7b5e7d",
    "34d06caf0d02129ebcc8bf318da8f6a0ddfaf2c7cb85f4144726561cefc86dcd",
    "ab3effd3a2706591774e013c76f5b8ece9e58abf7efc0a11b479f9d2a89d0c55",
    "ebf8d34e6643533bf73b13d2dd56aeaf2113fb3017d39bc6db6a2f71bc1d53f1",
];
const BP_VALID_R: [&str; 7] = [
    "27e146e61e88944246dcd90ddb4284923c7fdc6fd6a187ed2efa3dcb8c380346",
    "fab99152d48d835b9a01cdbec46301db0f57ca091f6cbaa0b45c8498f18babe1",
    "8467f87acd7be026a27ed798cca6cc1526b0f805ac534a9c5162a9cd75460011",
    "f421fa4bda1dba042ca56c6bdce313dc8d18cee084d722af47447ce54b6ff8df",
    "8dd5dabc0ad67c83f42668e96bf5ee6741bcd8e661eda1e8ce6a23d84cf0b5b5",
    "fcf20a7775699b0456542930b2374b233fb3f8f79e1911428157631a20b3c3ad",
    "66e477bd93dabb184e2738829320bf8e60f6b4b476ca0fbc1013af28e8de34c1",
];

const BP_INVALID_V: [&str; 2] = [
    "e0dae61095ac728a15d4d9754f1f9f956c22d4fa2deee2c0ff1def031b083e02",
    "5b424ecb1f8ea02351d324296a34a0608ecc104610feaad06e6002f61992bfe1",
];
const BP_INVALID_A: &str = "6ae6f16a6b01cf494fb2cf368573365293f76c624cfc11152d648479238e9309";
const BP_INVALID_A1: &str = "33ad318a44df6f14a945e6d051911ab9a24841457d15d62bd1436fb3edc8a193";
const BP_INVALID_B: &str = "5f56531cb8e78dbb3450f1d599a6d4c7f5e4c04ee3e7015643c19a528bcbb109";
const BP_INVALID_R1: &str = "40ad8a9c6b3bdd95c7fb8605e50135050e64f1ce29d1c4b37b1271e658354500";
const BP_INVALID_S1: &str = "aed959c770499134aaa7e099f566dac56ee12959d797b62a3d8d1037b790b806";
const BP_INVALID_D1: &str = "395a1e8d3df8e90e716fdeaa493090782c8db922337d09a36b50c1f02cd8e100";
const BP_INVALID_L: [&str; 7] = [
    "ed2d768bb9c8b5a9fa24c90b5831d3cceb3e78cef45eba90e52f89a2b3c859d2",
    "7f25cc8e211783e9c1b80dd13ee286943da0ec07bd33291536639432758f6927",
    "7bae3d31f4e2a6d78d74d2bcb6d0656e4222161423d635f7ce08805e96cec83e",
    "c87f949f70cf569c4baa332612305733fd19a2262490c55ec88c16a68d7b5e7d",
    "34d06caf0d02129ebcc8bf318da8f6a0ddfaf2c7cb85f4144726561cefc86dcd",
    "ab3effd3a2706591774e013c76f5b8ece9e58abf7efc0a11b479f9d2a89d0c55",
    "ebf8d34e6643533bf73b13d2dd56aeaf2113fb3017d39bc6db6a2f71bc1d53f1",
];
const BP_INVALID_R: [&str; 7] = [
    "27e146e61e88944246dcd90ddb4284923c7fdc6fd6a187ed2efa3dcb8c380346",
    "fab99152d48d835b9a01cdbec46301db0f57ca091f6cbaa0b45c8498f18babe1",
    "8467f87acd7be026a27ed798cca6cc1526b0f805ac534a9c5162a9cd75460011",
    "f421fa4bda1dba042ca56c6bdce313dc8d18cee084d722af47447ce54b6ff8df",
    "8dd5dabc0ad67c83f42668e96bf5ee6741bcd8e661eda1e8ce6a23d84cf0b5b5",
    "fcf20a7775699b0456542930b2374b233fb3f8f79e1911428157631a20b3c3ad",
    "66e477bd93dabb184e2738829320bf8e60f6b4b476ca0fbc1013af28e8de34c1",
];

fn clsag_record(cout: &str, ss: &[&str], sc1: &str, s_d: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + ss.len() * 32 + 64);
    out.extend_from_slice(&hex_bytes::<32>(cout));
    for scalar in ss {
        out.extend_from_slice(&hex_bytes::<32>(scalar));
    }
    out.extend_from_slice(&hex_bytes::<32>(sc1));
    out.extend_from_slice(&hex_bytes::<32>(s_d));
    out
}

fn clsag_ring(ring: &[[&str; 2]]) -> Vec<(CompressedPoint, CompressedPoint)> {
    ring.iter()
        .map(|[dest, commitment]| (point(dest), point(commitment)))
        .collect()
}

fn verify_clsag(
    ring: &[[&str; 2]],
    msg: &str,
    cout: &str,
    s_i: &str,
    s_d: &str,
    sc1: &str,
    ss: &[&str],
) -> Result<(), shlosilo::error::ShlosiloError> {
    clsag::verify(
        &clsag_ring(ring),
        &hex_bytes::<32>(s_i),
        &hex_bytes::<32>(cout),
        &hex_bytes::<32>(msg),
        &clsag_record(cout, ss, sc1, s_d),
    )
}

#[test]
fn trezor_clsag_01_verifies() {
    assert!(verify_clsag(
        &CLSAG_01_RING,
        CLSAG_01_MSG,
        CLSAG_01_COUT,
        CLSAG_01_SI,
        CLSAG_01_SD,
        CLSAG_01_SC1,
        &CLSAG_01_SS,
    )
    .is_ok());
}

#[test]
fn trezor_clsag_02_verifies() {
    assert!(verify_clsag(
        &CLSAG_02_RING,
        CLSAG_02_MSG,
        CLSAG_02_COUT,
        CLSAG_02_SI,
        CLSAG_02_SD,
        CLSAG_02_SC1,
        &CLSAG_02_SS,
    )
    .is_ok());
}

#[test]
fn trezor_clsag_single_field_mutations_are_rejected() {
    let mut msg = hex_bytes::<32>(CLSAG_01_MSG);
    msg[0] ^= 1;
    let msg_hex = msg
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert!(
        verify_clsag(
            &CLSAG_01_RING,
            &msg_hex,
            CLSAG_01_COUT,
            CLSAG_01_SI,
            CLSAG_01_SD,
            CLSAG_01_SC1,
            &CLSAG_01_SS,
        )
        .is_err(),
        "message mutation accepted"
    );

    let mut changed_ss = CLSAG_01_SS;
    changed_ss[0] = CLSAG_01_SS[1];
    assert!(
        verify_clsag(
            &CLSAG_01_RING,
            CLSAG_01_MSG,
            CLSAG_01_COUT,
            CLSAG_01_SI,
            CLSAG_01_SD,
            CLSAG_01_SC1,
            &changed_ss,
        )
        .is_err(),
        "ss mutation accepted"
    );

    assert!(
        verify_clsag(
            &CLSAG_01_RING,
            CLSAG_01_MSG,
            CLSAG_01_COUT,
            CLSAG_01_SD,
            CLSAG_01_SD,
            CLSAG_01_SC1,
            &CLSAG_01_SS,
        )
        .is_err(),
        "key image mutation accepted"
    );

    assert!(
        verify_clsag(
            &CLSAG_01_RING,
            CLSAG_01_MSG,
            CLSAG_01_RING[0][1],
            CLSAG_01_SI,
            CLSAG_01_SD,
            CLSAG_01_SC1,
            &CLSAG_01_SS,
        )
        .is_err(),
        "pseudo-output mutation accepted"
    );

    assert!(
        verify_clsag(
            &CLSAG_01_RING,
            CLSAG_01_MSG,
            CLSAG_01_COUT,
            CLSAG_01_SI,
            CLSAG_01_SI,
            CLSAG_01_SC1,
            &CLSAG_01_SS,
        )
        .is_err(),
        "D mutation accepted"
    );

    assert!(
        verify_clsag(
            &CLSAG_01_RING,
            CLSAG_01_MSG,
            CLSAG_01_COUT,
            CLSAG_01_SI,
            CLSAG_01_SD,
            CLSAG_01_SS[0],
            &CLSAG_01_SS,
        )
        .is_err(),
        "c1 mutation accepted"
    );

    let mut changed_ring = CLSAG_01_RING;
    changed_ring[0][0] = CLSAG_01_RING[1][0];
    assert!(
        verify_clsag(
            &changed_ring,
            CLSAG_01_MSG,
            CLSAG_01_COUT,
            CLSAG_01_SI,
            CLSAG_01_SD,
            CLSAG_01_SC1,
            &CLSAG_01_SS,
        )
        .is_err(),
        "ring destination mutation accepted"
    );

    changed_ring = CLSAG_01_RING;
    changed_ring[0][1] = CLSAG_01_RING[1][1];
    assert!(
        verify_clsag(
            &changed_ring,
            CLSAG_01_MSG,
            CLSAG_01_COUT,
            CLSAG_01_SI,
            CLSAG_01_SD,
            CLSAG_01_SC1,
            &CLSAG_01_SS,
        )
        .is_err(),
        "ring commitment mutation accepted"
    );
}

fn bp_plus_bytes(fields: [&str; 6], l: &[&str], r: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        out.extend_from_slice(&hex_bytes::<32>(field));
    }
    out.push(u8::try_from(l.len()).expect("BP+ L length fits u8"));
    for field in l {
        out.extend_from_slice(&hex_bytes::<32>(field));
    }
    out.push(u8::try_from(r.len()).expect("BP+ R length fits u8"));
    for field in r {
        out.extend_from_slice(&hex_bytes::<32>(field));
    }
    out
}

// Trezor serializes proof V as commitment * INV_EIGHT. The Rust verifier takes
// real commitments and applies INV_EIGHT itself when constructing the transcript.
fn bp_commitments(values: &[&str]) -> Vec<CompressedPoint> {
    values
        .iter()
        .map(|value| {
            let point: curve25519_dalek::EdwardsPoint = point(value)
                .decompress()
                .expect("Trezor BP+ commitment decompress")
                .into();
            CompressedPoint::from(point.mul_by_cofactor().compress().to_bytes())
        })
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn bp_valid_wire() -> Vec<u8> {
    bp_plus_bytes(
        [
            BP_VALID_A,
            BP_VALID_A1,
            BP_VALID_B,
            BP_VALID_R1,
            BP_VALID_S1,
            BP_VALID_D1,
        ],
        &BP_VALID_L,
        &BP_VALID_R,
    )
}

fn read_bp_plus(bytes: &[u8]) -> Bulletproof {
    let mut cursor = bytes;
    let proof = Bulletproof::read_plus(&mut cursor).expect("Trezor BP+2 wire decode");
    assert!(cursor.is_empty(), "BP+2 wire has trailing bytes");
    proof
}

#[test]
fn trezor_bp_plus_2_wire_is_pinned() {
    let bytes = bp_valid_wire();
    assert_eq!(bytes.len(), 642);
    assert_eq!(
        sha256_hex(&bytes),
        "d5f01fdaecedaef3881a1c1a5d5fe19e89edd9c46019cc9f1dc4c9b059ed0294"
    );
}

#[test]
fn trezor_bp_plus_2_valid_verifies() {
    let proof = read_bp_plus(&bp_valid_wire());
    assert!(rct_sig::verify_bulletproofs_plus(
        &mut OsRng,
        &proof,
        &bp_commitments(&BP_VALID_V)
    ));
}

#[test]
fn trezor_bp_plus_2_invalid_is_rejected() {
    let bytes = bp_plus_bytes(
        [
            BP_INVALID_A,
            BP_INVALID_A1,
            BP_INVALID_B,
            BP_INVALID_R1,
            BP_INVALID_S1,
            BP_INVALID_D1,
        ],
        &BP_INVALID_L,
        &BP_INVALID_R,
    );
    let proof = read_bp_plus(&bytes);
    assert!(!rct_sig::verify_bulletproofs_plus(
        &mut OsRng,
        &proof,
        &bp_commitments(&BP_INVALID_V)
    ));
}

#[test]
fn trezor_bp_plus_2_field_mutations_are_rejected() {
    let valid = bp_valid_wire();

    for offset in [0, 32, 64, 193, 418] {
        let mut bytes = valid.clone();
        bytes[offset] ^= 1;
        let proof = read_bp_plus(&bytes);
        assert!(
            !rct_sig::verify_bulletproofs_plus(&mut OsRng, &proof, &bp_commitments(&BP_VALID_V)),
            "BP+2 point mutation accepted at offset {offset}"
        );
    }

    for (dst, src) in [(96, 128), (128, 160), (160, 96)] {
        let mut bytes = valid.clone();
        let replacement = bytes[src..src + 32].to_vec();
        bytes[dst..dst + 32].copy_from_slice(&replacement);
        let proof = read_bp_plus(&bytes);
        assert!(
            !rct_sig::verify_bulletproofs_plus(&mut OsRng, &proof, &bp_commitments(&BP_VALID_V)),
            "BP+2 scalar mutation accepted at offset {dst}"
        );
    }

    let mut commitments = bp_commitments(&BP_VALID_V);
    commitments[0] = commitments[1];
    let proof = read_bp_plus(&valid);
    assert!(!rct_sig::verify_bulletproofs_plus(
        &mut OsRng,
        &proof,
        &commitments
    ));
}
