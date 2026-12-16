//! Do real requests and our own maximum outputs fit their own directional cap?
//!
//! Inbound reachability is `(ur_payload_max + 9) / ur_inbound_fragment_max`.
//! Outbound reachability is `(sign_output_bytes + 9) / ur_encode_fragment_len`.
//! The two counts are deliberately not interchangeable.
#![cfg(feature = "alloc-fallback")]

use shlosilo::ur::ur_multipart::UrMultipartEncoder;

const REAL_PSBT: &[u8] = include_bytes!("fixtures/psbt_43_inputs_signet.psbt");

#[test]
fn a_real_request_at_peer_fragment_length_fits_the_inbound_ceiling() {
    // 65 B is the fragment length Cake/Sparrow emit (130-char bytewords).
    let enc = UrMultipartEncoder::<{ shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
        "crypto-psbt",
        REAL_PSBT,
        65,
    );
    match enc {
        Ok(e) => {
            let n = e.fragment_count();
            println!("payload {} B -> {n} fragments", REAL_PSBT.len());
            assert!(
                n <= shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX,
                "{n} fragments exceeds the inbound ceiling {} - the device cannot decode a real \
                 61 KB request regardless of the payload cap",
                shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX
            );
        }
        Err(e) => panic!(
            "encoder refused a {} B payload at 65 B fragments: {:?} (inbound ceiling {})",
            REAL_PSBT.len(),
            e.kind,
            shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX
        ),
    }
}

#[test]
fn inbound_payload_cap_is_reachable_at_the_inbound_fragment_width() {
    let needed =
        (shlosilo::limits::UR_PAYLOAD_MAX + 9).div_ceil(shlosilo::limits::UR_INBOUND_FRAGMENT_MAX);
    assert!(
        needed <= shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX,
        "{needed} inbound fragments exceed the inbound ceiling {}",
        shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX
    );
}

#[test]
fn outbound_signed_artifact_cap_is_reachable_at_the_outbound_fragment_width() {
    let needed = (shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN + 9)
        .div_ceil(shlosilo::limits::UR_ENCODE_FRAGMENT_LEN);
    println!(
        "outbound needs {needed} fragments for {} B at {} B/fragment",
        shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN,
        shlosilo::limits::UR_ENCODE_FRAGMENT_LEN
    );
    assert!(
        needed <= shlosilo::limits::UR_OUTBOUND_FRAGMENTS_MAX,
        "{needed} fragments to emit our maximum signed artifact exceed the outbound ceiling {}",
        shlosilo::limits::UR_OUTBOUND_FRAGMENTS_MAX
    );
}
