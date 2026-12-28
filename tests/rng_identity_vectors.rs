//! Independent fixed vectors for the RNG identity contract.
//!
//! Expected Keccak-256 values were generated with PyCryptodome, and the
//! SHA-256 value with Python hashlib. The generator and raw JSON are archived
//! outside the repository in the Task 1.1 acceptance directory.

use shlosilo::network::Network;
use shlosilo::rng::identity::{
    AttemptId, IdentityError, RequestDigest, RequestIdentity, ReviewDigest, SessionIdentity,
};

fn h(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex fixture must have whole bytes");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex fixture"))
        .collect()
}

fn array32(hex: &str) -> [u8; 32] {
    let bytes = h(hex);
    bytes.try_into().expect("32-byte fixture")
}

#[allow(clippy::too_many_arguments)]
fn check_request(
    chain_id: u8,
    network_id: u8,
    algorithm_id: u16,
    tail_view: u8,
    key_source_id: u8,
    account_id: Option<[u8; 32]>,
    derivation_path: &[u8],
    type_tag: &[u8],
    payload: &[u8],
    expected: &str,
) {
    let identity = RequestIdentity {
        chain_id,
        network_id,
        evm_chain_id: 0,
        algorithm_id,
        tail_view,
        key_source_id,
        account_id,
        derivation_path,
        type_tag,
        payload,
    };
    let actual = identity.request_digest().expect("valid request identity");
    assert_eq!(actual.0, array32(expected));
}

fn valid_identity() -> RequestIdentity<'static> {
    RequestIdentity {
        chain_id: 0,
        network_id: 0,
        evm_chain_id: 0,
        algorithm_id: 1,
        tail_view: 0,
        key_source_id: 0,
        account_id: Some([0x11; 32]),
        derivation_path: &[],
        type_tag: b"crypto-psbt",
        payload: b"\x00",
    }
}

#[test]
fn account_bound_request_digest_matches_python_keccak() {
    check_request(
        0,
        0,
        1,
        0,
        0,
        Some(array32(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )),
        &h("000000802c00000001000080"),
        &h("63727970746f2d70736274"),
        &h("0001027f80feff414243"),
        "e07770e0412b062c1841b08f9776dd25290e2113ecd4ceba4abdd230f2b45def",
    );
}

#[test]
fn accountless_request_digest_matches_python_keccak() {
    check_request(
        1,
        10,
        1,
        255,
        255,
        None,
        &h(""),
        &h("6574682d7369676e2d72657175657374"),
        &h("00ff8068656c6c6f"),
        "7c9a7c31ece43ca63bd8332f444e9145f5ce83197881abfa02a78c61f49fec16",
    );
}

#[test]
fn multi_component_path_and_boundary_registries_match_python_keccak() {
    check_request(
        9,
        92,
        4,
        1,
        3,
        Some(array32(
            "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
        )),
        &h("000000800100008002000080"),
        &h("78"),
        &h("deadbeef"),
        "233775327b556cea586cc5427d6fc1815bfa05e0b08d10e3936907ef7b3a916c",
    );
}

#[test]
fn empty_path_matches_python_keccak() {
    check_request(
        0,
        2,
        2,
        0,
        0,
        Some(array32(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        )),
        &h(""),
        &h(""),
        &h(""),
        "88d53d9d81392a4e53a8a0c34cdfb6c30867448ec375fdda7e692f261e0f1ea4",
    );
}

#[test]
fn na_registry_values_match_python_keccak() {
    check_request(
        0,
        0,
        1,
        255,
        255,
        None,
        &h(""),
        &h(""),
        &h(""),
        "cbad95c3733bf5dd9ac60e0df3b10ad22de30dccea4c753be65d595c54f38bc9",
    );
}

#[test]
fn non_utf8_type_tag_and_payload_are_byte_preserving() {
    check_request(
        1,
        11,
        1,
        1,
        255,
        None,
        &h(""),
        &h("ff0080"),
        &h("00ff8001"),
        "adb3af4b323c7076d5217e4c18f9e855ace0ef17ec29d5c3ace3b56fb588b56f",
    );
}

#[test]
fn clsag_session_key_source_matches_python_keccak() {
    check_request(
        9,
        90,
        3,
        1,
        1,
        Some(array32(
            "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
        )),
        &h("00000080"),
        &h("63727970746f2d6d6f6e65726f2d7478"),
        &h("0102030405"),
        "65f691b0eb2bb3dd0669a70b4dbe6b5a5ce2d34e01b785a8378e89bac3c1497f",
    );
}

#[test]
fn clsag_secure_element_key_source_matches_python_keccak() {
    check_request(
        9,
        90,
        3,
        1,
        2,
        Some(array32(
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
        )),
        &h("0000008001000000"),
        &h("63727970746f2d6d6f6e65726f2d7478"),
        &h("060708090a"),
        "ad4af7f6039e38ed851b51e5d5c4cc46ac3eea72cd4730cae0c3047f64286961",
    );
}

#[test]
fn accountless_non_empty_derivation_path_is_rejected() {
    let identity = RequestIdentity {
        account_id: None,
        key_source_id: 255,
        derivation_path: &[0u8; 4],
        ..valid_identity()
    };
    assert_eq!(
        identity.request_digest(),
        Err(IdentityError::AccountlessDerivationPathNotEmpty(4))
    );
}

#[test]
fn accountless_key_source_must_be_not_applicable() {
    for key_source_id in [0, 1, 2, 3] {
        let identity = RequestIdentity {
            account_id: None,
            key_source_id,
            ..valid_identity()
        };
        assert_eq!(
            identity.request_digest(),
            Err(IdentityError::AccountlessKeySourceNotApplicable(
                key_source_id
            ))
        );
    }
}

#[test]
fn explicit_zero_account_and_accountless_domains_do_not_collide() {
    let zero_account = RequestIdentity {
        account_id: Some([0; 32]),
        key_source_id: 255,
        ..valid_identity()
    };
    let accountless = RequestIdentity {
        account_id: None,
        key_source_id: 255,
        ..valid_identity()
    };
    assert_ne!(
        zero_account.request_digest().unwrap(),
        accountless.request_digest().unwrap()
    );
}

#[test]
fn attempt_id_matches_python_keccak() {
    let actual = AttemptId::derive(
        RequestDigest(array32(
            "e07770e0412b062c1841b08f9776dd25290e2113ecd4ceba4abdd230f2b45def",
        )),
        SessionIdentity(array32(
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        )),
        72623859790382856,
    );
    assert_eq!(
        actual.0,
        array32("db4912d243be266728a702dad8cad4444ae30f2fd1376ef57a37c6528a65a65e")
    );
}

#[test]
fn review_digest_matches_python_sha256() {
    let actual =
        ReviewDigest::from_canonical_model(&h("0063616e6f6e6963616c2d726576696577ff807632"));
    assert_eq!(
        actual.0,
        array32("decb44a233ef4400f7187436ad063faa6211aacbb91bad74649ac7f9d1a7a3dd")
    );
}

#[test]
fn unknown_chain_discriminant_is_rejected() {
    let identity = RequestIdentity {
        chain_id: 2,
        ..valid_identity()
    };
    assert_eq!(
        identity.request_digest(),
        Err(IdentityError::UnknownChainId(2))
    );
}

#[test]
fn unknown_network_discriminant_is_rejected() {
    let identity = RequestIdentity {
        network_id: 3,
        ..valid_identity()
    };
    assert_eq!(
        identity.request_digest(),
        Err(IdentityError::UnknownNetworkId(3))
    );
}

#[test]
fn unknown_and_future_algorithm_discriminants_are_rejected() {
    for algorithm_id in [0, 5, 0xffff] {
        let identity = RequestIdentity {
            algorithm_id,
            ..valid_identity()
        };
        assert_eq!(
            identity.request_digest(),
            Err(IdentityError::UnknownAlgorithmId(algorithm_id))
        );
    }
}

#[test]
fn unknown_tail_view_discriminant_is_rejected() {
    let identity = RequestIdentity {
        tail_view: 2,
        ..valid_identity()
    };
    assert_eq!(
        identity.request_digest(),
        Err(IdentityError::UnknownTailView(2))
    );
}

#[test]
fn unknown_key_source_discriminant_is_rejected() {
    let identity = RequestIdentity {
        key_source_id: 4,
        ..valid_identity()
    };
    assert_eq!(
        identity.request_digest(),
        Err(IdentityError::UnknownKeySourceId(4))
    );
}

#[test]
fn derivation_path_length_must_be_divisible_by_four() {
    for len in [1usize, 2, 3, 5, 65_535] {
        let path = vec![0u8; len];
        let identity = RequestIdentity {
            derivation_path: &path,
            ..valid_identity()
        };
        assert_eq!(
            identity.request_digest(),
            Err(IdentityError::InvalidDerivationPathLength(len))
        );
    }
}

#[test]
fn derivation_path_length_overflow_is_rejected() {
    let path = vec![0u8; 65_536];
    let identity = RequestIdentity {
        derivation_path: &path,
        ..valid_identity()
    };
    assert_eq!(
        identity.request_digest(),
        Err(IdentityError::DerivationPathLengthOverflow(65_536))
    );
}

#[test]
fn existing_network_discriminants_are_accepted_at_the_upper_boundary() {
    assert_eq!(Network::from_u8(141), Some(Network::SeraiTestnet));
    let identity = RequestIdentity {
        network_id: 141,
        ..valid_identity()
    };
    assert!(identity.request_digest().is_ok());
}

fn evm_identity(evm_chain_id: u64) -> RequestIdentity<'static> {
    RequestIdentity {
        chain_id: 1,
        network_id: Network::EthereumMainnet as u8,
        evm_chain_id,
        type_tag: b"eth-sign-request",
        ..valid_identity()
    }
}

#[test]
fn zero_evm_chain_id_preserves_the_v2_request_digest() {
    assert_eq!(
        evm_identity(0).request_digest().unwrap().0,
        array32("2e7d1ac49844f4d558edcd5a504d4cc6e28fa7da8b54df68e9e722fd2f9d517c")
    );
}

#[test]
fn evm_chain_id_137_matches_independent_pycryptodome_keccak() {
    // Independent PyCryptodome Keccak-256 over the unchanged v2 bytes followed by
    // b"shlosilo/request/v2/evm-chain-id" || 137u64.to_le_bytes().
    assert_eq!(
        evm_identity(137).request_digest().unwrap().0,
        array32("ddaf8f31a03a4c5fc01fa9fe37c8e5a4992afdaec5f3338542e6d8fa4045aa31")
    );
}

#[test]
fn evm_chain_id_changes_the_request_digest() {
    let chainless = evm_identity(0).request_digest().unwrap();
    let polygon = evm_identity(137).request_digest().unwrap();
    let next = evm_identity(138).request_digest().unwrap();
    assert_ne!(chainless, polygon);
    assert_ne!(polygon, next);
}

#[test]
fn nonzero_evm_chain_id_is_rejected_on_non_eth_chains() {
    for chain_id in [0, 9] {
        let identity = RequestIdentity {
            chain_id,
            evm_chain_id: 137,
            ..valid_identity()
        };
        assert_eq!(
            identity.request_digest(),
            Err(IdentityError::EvmChainIdOnNonEthChain(137))
        );
    }
}
