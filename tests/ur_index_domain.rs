//! Directional UR capacity pins: the fountain index domain is u16, while inbound
//! and outbound fragment counts are independent platform resources.
//!
//! The decoder and its compatibility query stay inbound-sized. The encoder's
//! sampler and scratch are const-generic over the outbound cap, so changing QR
//! output policy cannot resize the decoder workspace.
#![cfg(feature = "alloc-fallback")]

use shlosilo::encoding::fountain::{IdxKey, IdxSet};

const PROFILES: &[(&str, &str, usize, usize)] = &[
    ("host", include_str!("../limits/host.toml"), 1024, 1024),
    (
        "luckyfox",
        include_str!("../limits/luckyfox.toml"),
        1024,
        1024,
    ),
    (
        "forgebox",
        include_str!("../limits/forgebox.toml"),
        1024,
        1024,
    ),
    ("pico2", include_str!("../limits/pico2.toml"), 1024, 1024),
    (
        "stress-test",
        include_str!("../limits/stress-test.toml"),
        4096,
        4096,
    ),
    (
        "tiny-test",
        include_str!("../limits/tiny-test.toml"),
        32,
        287,
    ),
];

fn value(text: &str, key: &str) -> usize {
    let mut matches = text.lines().filter_map(|line| {
        let line = line.split('#').next().unwrap_or("").trim();
        let (name, raw) = line.split_once('=')?;
        (name.trim() == key).then(|| raw.trim().parse::<usize>().expect("integer limit"))
    });
    let parsed = matches.next().unwrap_or_else(|| panic!("{key} missing"));
    assert!(matches.next().is_none(), "{key} appears more than once");
    parsed
}

#[test]
fn every_profile_declares_exact_directional_caps_and_no_legacy_key() {
    for &(name, text, inbound, outbound) in PROFILES {
        assert_eq!(
            value(text, "ur_inbound_fragments_max"),
            inbound,
            "{name} inbound"
        );
        assert_eq!(
            value(text, "ur_outbound_fragments_max"),
            outbound,
            "{name} outbound"
        );
        assert!(
            !text.lines().any(|line| {
                line.split('#')
                    .next()
                    .unwrap_or("")
                    .trim_start()
                    .starts_with("ur_source_fragments_max")
            }),
            "{name} still declares the removed shared key"
        );
        if name == "tiny-test" {
            assert_eq!(value(text, "ur_ws_decoded_slots"), 32);
            assert_eq!(value(text, "ur_ws_buffer_slots"), 32);
            assert_eq!(value(text, "ur_ws_queue_slots"), 32);
            assert_eq!(value(text, "ur_ws_received_slots"), 32);
        }
    }
}

#[test]
fn the_selected_profile_matches_its_declared_directional_caps() {
    let selected = PROFILES
        .iter()
        .find(|(name, _, _, _)| *name == shlosilo::limits::PROFILE)
        .unwrap_or_else(|| panic!("unknown selected profile {}", shlosilo::limits::PROFILE));
    assert_eq!(shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX, selected.2);
    assert_eq!(shlosilo::limits::UR_OUTBOUND_FRAGMENTS_MAX, selected.3);
}

/// Every profile in the tree must fit the u16 domain the sampler was sized for.
#[test]
fn the_index_domain_is_wide_enough_for_the_configured_inbound_capacity() {
    let cap = shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX;
    assert!(cap > 0);
    assert!(
        cap <= u16::MAX as usize,
        "capacity {cap} does not fit the index type"
    );
    let mut set: IdxSet = heapless::Vec::new();
    for i in 0..cap as u16 {
        set.push(i)
            .expect("a full-degree set must fit the configured inbound capacity");
    }
    assert_eq!(set.len(), cap);
    let high = IdxKey::from_indexes(&[(cap - 1) as u16]);
    let other = IdxKey::from_indexes(&[0]);
    assert_ne!(high, other, "index {} collapsed onto index 0", cap - 1);
}

/// Compatibility query: despite its historical name, this reports inbound
/// decoder capacity. Outbound callers must use `UR_OUTBOUND_FRAGMENTS_MAX`.
#[test]
fn the_capacity_comes_from_the_inbound_profile_value() {
    assert_eq!(
        shlosilo::encoding::fountain::source_fragments_max(),
        shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX
    );
}
