//! BTC PSBT (Partially Signed Bitcoin Transaction, BIP-174) parsing, signing, serialization
//!
//! **Format overview**:
//! ```text
//! magic: 0x70 0x73 0x62 0x74 0xff  ("psbt" + 0xff)
//! <global-map>     0x00   separator
//! <input-map>*     0x00   separator (one pair per input)
//! <output-map>*    0x00   separator (one pair per output)
//! ```
//!
//! **key-value encoding**: `<keylen><key><valuelen><value>` (compact size varint)
//! - key = `<type-byte><data>` (type-byte 0x00 = separator, value-length is always 0)
//! - value = `<data>`
//!
//! **Key BIP-174 fields** (this implementation covers the minimal P2WPKH 1-input 1-output case):
//!
//! | Type | Field | Scope |
//! |---|---|---|
//! | 0x00 | PSBT_GLOBAL_UNSIGNED_TX | Global |
//! | 0x01 | PSBT_IN_NON_WITNESS_UTXO | Input (legacy) |
//! | 0x02 | PSBT_IN_WITNESS_UTXO | Input (segwit) |
//! | 0x03 | PSBT_IN_PARTIAL_SIG | Input (signature contributed by the signer) |
//! | 0x04 | PSBT_IN_SIGHASH_TYPE | Input (sighash flag) |
//! | 0x05 | PSBT_IN_REDEEM_SCRIPT | Input (P2SH redeemScript) |
//! | 0x06 | PSBT_IN_WITNESS_SCRIPT | Input (P2WSH witnessScript) |
//! | 0x07 | PSBT_IN_BIP32_DERIVATION | Input (HD keypath) |
//! | 0x08 | PSBT_IN_SCRIPTSIG | Input (final scriptSig) |
//! | 0x09 | PSBT_IN_SCRIPTWITNESS | Input (final witness) |
//! | 0x00 | PSBT_GLOBAL_UNSIGNED_TX | Global |
//!
//! **Algorithm**:
//! 1. Parse magic + global-map + each input/output map
//! 2. Locate the input to sign (by witness_utxo or non_witness_utxo)
//! 3. Call the v9.3 sign function (P2WPKH / P2PKH / P2SH-P2WPKH)
//! 4. Inject the signature into the input map: `0x03 || {pubkey} → {DER-sig + sighash-byte}`
//! 5. Serialize the final PSBT
//!
//! **Reference**: <https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki>

#[cfg(any(feature = "alloc-fallback", test))]
extern crate alloc;
// Consumers live behind alloc-fallback / cfg(test).
#[cfg(any(feature = "alloc-fallback", test))]
#[allow(unused_imports)]
use alloc::vec;
// Consumers live behind alloc-fallback / cfg(test).
#[cfg(any(feature = "alloc-fallback", test))]
#[allow(unused_imports)]
use alloc::vec::Vec;

#[cfg(any(feature = "alloc-fallback", test))]
#[cfg(test)]
use crate::chain::btc::p2wpkh::bt_vec;
use crate::chain::btc::p2wpkh::{
    OutPoint, Transaction, TxIn, TxOut, BT_TX_INPUTS_MAX, BT_TX_OUTPUTS_MAX,
};
use crate::curve_primitive::secp256k1 as secp;
use crate::derivation::path::DerivationPath;
use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};
use crate::types::push::{CountSink, Sink, SinkCursor};
use crate::types::SecretBytes;

/// PSBT magic bytes: "psbt" + 0xff
pub const PSBT_MAGIC: [u8; 5] = [0x70, 0x73, 0x62, 0x74, 0xff];

/// Maximum Bitcoin monetary value in satoshis (21 million BTC).
pub(crate) const MAX_MONEY_SATS: u64 = 2_100_000_000_000_000;
const _: () = assert!(MAX_MONEY_SATS == crate::chain::btc::summary::MAX_MONEY_SATS);

/// Global map types (BIP-174)
pub mod global_type {
    pub const UNSIGNED_TX: u8 = 0x00;
}

#[allow(dead_code)] // BIP-174 constant set = full contract documentation, not all used
pub(crate) mod input_type {
    //! BIP-174 standard input type numbers.
    //! P6.3 audit fix (2026-08-26): the original constants were all shifted by +1 (NON_WITNESS_UTXO=0x01 etc.),
    //! so they were totally misaligned when interoperating with external implementations like Sparrow/bitcoind — exposed by the real fixture test.psbt.

    pub(crate) const NON_WITNESS_UTXO: u8 = 0x00;
    pub(crate) const WITNESS_UTXO: u8 = 0x01;
    pub(crate) const PARTIAL_SIG: u8 = 0x02;
    pub(crate) const SIGHASH_TYPE: u8 = 0x03;
    pub(crate) const REDEEM_SCRIPT: u8 = 0x04;
    pub(crate) const WITNESS_SCRIPT: u8 = 0x05;
    pub(crate) const BIP32_DERIVATION: u8 = 0x06;
    /// Final scriptSig (for legacy P2PKH + P2SH inputs)
    pub(crate) const FINAL_SCRIPT_SIG: u8 = 0x07;
    /// Final script Witness (for segwit P2WPKH/P2WSH inputs)
    pub(crate) const FINAL_SCRIPTWITNESS: u8 = 0x08;

    // === BIP-371 Taproot PSBT fields ===
    /// 0x13: Taproot key-path signature (key = [0x13], value = 64-byte Schnorr sig)
    pub(crate) const TAP_KEY_SIG: u8 = 0x13;
    /// 0x14: Taproot script-path signature (key = [0x14 || 32-byte leaf_hash], value = 64-byte Schnorr sig || 1-byte sighash)
    pub(crate) const TAP_SCRIPT_SIG: u8 = 0x14;
    /// 0x15: Taproot leaf scripts (key = [0x15 || 32-byte leaf_hash], value = [script || 1-byte leaf_version])
    pub(crate) const TAP_LEAF_SCRIPTS: u8 = 0x15;
    /// 0x16: Taproot BIP-32 derivation (key = [0x16 || 32-byte x-only pubkey], value = bip32 path + fingerprint)
    pub(crate) const TAP_BIP32_DERIVATION: u8 = 0x16;
    /// 0x17: Taproot internal key (key = [], value = 32-byte x-only internal pubkey)
    pub(crate) const TAP_INTERNAL_KEY: u8 = 0x17;
    /// 0x18: Taproot merkle root (key = [], value = 32-byte merkle root; empty = keypath-only)
    pub(crate) const TAP_MERKLE_ROOT: u8 = 0x18;
}

/// Output map types (BIP-174 + BIP-371)
#[allow(dead_code)]
pub(crate) mod output_type {
    pub(crate) const REDEEM_SCRIPT: u8 = 0x00;
    pub(crate) const WITNESS_SCRIPT: u8 = 0x01;
    pub(crate) const BIP32_DERIVATION: u8 = 0x02;

    /// 0x07: Taproot BIP-32 derivation (key = `[0x07 || 32-byte x-only pubkey]`,
    /// value = `<num leaf hashes> <hashes…> <fingerprint> <path>`).
    ///
    /// This is the taproot twin of `BIP32_DERIVATION` (0x02) on the OUTPUT side.
    /// A wallet paying to a P2TR address of ours records the path here instead, so
    /// an ownership check that only looks at 0x02 reports our own change as a
    /// payment.
    ///
    /// The output-side field number is NOT the input-side one (0x16): Bitcoin Core
    /// `src/psbt.h` has `PSBT_OUT_TAP_BIP32_DERIVATION = 0x07` and
    /// `PSBT_IN_TAP_BIP32_DERIVATION = 0x16`. Reading 0x16 on an output map matches
    /// nothing at all, silently - which is how the first version of this fix shipped.
    pub(crate) const TAP_BIP32_DERIVATION: u8 = 0x07;

    // === BIP-371 Taproot output fields ===
    /// 0x05: Taproot internal key (key = [], value = 32-byte x-only internal pubkey)
    pub(crate) const TAP_INTERNAL_KEY: u8 = 0x05;
    /// 0x06: Taproot tree (key = [], value = taproot tree encoding)
    pub(crate) const TAP_TREE: u8 = 0x06;
}

/// Key-value pair in a PSBT map (read view).
///
/// Z4-7b: the map store is a flat pool (POD records + one byte arena, both
/// caller-provided — the SignWs carve in production). Entries are views minted
/// at read time; the Cow fields keep the historical `kv.key` / `kv.value`
/// call shapes working (parsed payloads Borrow, test literals Own).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyValue<'a> {
    pub key: crate::types::wire_bytes::WireBytes<'a>,
    pub value: crate::types::wire_bytes::WireBytes<'a>,
}

/// Z4-7b: one map record — payload offsets in the CONCATENATED address space
/// `[wire bytes][arena bytes]`: parse-time payloads point straight into the
/// wire (zero copies), sign-time additions land in the arena. `off < wire_len`
/// selects the space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvRec {
    pub key: (u32, u32),
    pub value: (u32, u32),
}

impl KvRec {
    pub const EMPTY: Self = Self {
        key: (0, 0),
        value: (0, 0),
    };
}

/// One map entry as plain slices (the pool's 'a — never a reborrow of a
/// temporary Cow).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvEntry<'a> {
    pub key: &'a [u8],
    pub value: &'a [u8],
}

/// Read view over one map: the pool backend (production) or a plain entry
/// slice (tests build ad-hoc maps without a pool).
#[derive(Clone, Copy)]
pub enum KvMap<'a> {
    Pool {
        wire: &'a [u8],
        arena: &'a [u8],
        recs: &'a [KvRec],
    },
    Slice(&'a [KeyValue<'a>]),
}

impl<'a> KvMap<'a> {
    /// Ad-hoc map from a plain entry slice (test surface).
    pub fn from_slice(entries: &'a [KeyValue<'a>]) -> Self {
        KvMap::Slice(entries)
    }

    fn pool_slice(wire: &'a [u8], arena: &'a [u8], r: (u32, u32)) -> &'a [u8] {
        let (off, len) = (r.0 as usize, r.1 as usize);
        if off < wire.len() {
            &wire[off..off + len]
        } else {
            let a = off - wire.len();
            &arena[a..a + len]
        }
    }

    pub fn len(&self) -> usize {
        match self {
            KvMap::Pool { recs, .. } => recs.len(),
            KvMap::Slice(e) => e.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = KvEntry<'a>> + '_ {
        let pool = match self {
            KvMap::Pool { wire, arena, recs } => Some((*wire, *arena, *recs)),
            KvMap::Slice(_) => None,
        };
        let slice = match self {
            KvMap::Slice(e) => Some(*e),
            KvMap::Pool { .. } => None,
        };
        pool.into_iter()
            .flat_map(move |(wire, arena, recs)| {
                recs.iter().map(move |r| KvEntry {
                    key: Self::pool_slice(wire, arena, r.key),
                    value: Self::pool_slice(wire, arena, r.value),
                })
            })
            .chain(slice.into_iter().flatten().map(|kv| KvEntry {
                key: crate::types::wire_bytes::wire_slice(&kv.key),
                value: crate::types::wire_bytes::wire_slice(&kv.value),
            }))
    }

    /// The value's bytes for `key` (one value per key — BIP-174).
    pub fn get(&self, key: &[u8]) -> Option<&'a [u8]> {
        self.iter().find(|e| e.key == key).map(|e| e.value)
    }
}

/// Z4-7b: the PSBT map pool — records + arena + the wire base. Logical map
/// order is `global, inputs…, outputs…`. Capacities are runtime queries
/// (`shlosilo_sign_ws_len`); over-cap is an explicit Err, never truncation.
/// PSBT map slots = 1 global + up to `BT_TX_INPUTS_MAX` input maps + up to
/// `BT_TX_OUTPUTS_MAX` output maps. build.rs derives it from those two ceilings, so
/// this is an alias, not a second copy: shrinking an input ceiling shrinks the map
/// array too. `pub(crate)` because the C projection of this number lives in the
/// generated limits header, and a second define in `shlosilo.h` would be a second home.
pub(crate) const PSBT_MAPS_MAX: usize = crate::limits::PSBT_MAPS_MAX;

pub struct MapPool<'a> {
    wire: &'a [u8],
    arena: &'a mut [u8],
    arena_used: usize,
    recs: &'a mut [KvRec],
    recs_len: usize,
    maps_started: usize,
    map_lens: [u16; PSBT_MAPS_MAX],
}

impl<'a> MapPool<'a> {
    pub fn new_in(wire: &'a [u8], arena: &'a mut [u8], recs: &'a mut [KvRec]) -> Self {
        Self {
            wire,
            arena,
            arena_used: 0,
            recs,
            recs_len: 0,
            maps_started: 0,
            map_lens: [0; PSBT_MAPS_MAX],
        }
    }

    /// Begin the next map in wire order; returns its index.
    fn start_map(&mut self) -> Result<usize> {
        if self.maps_started >= PSBT_MAPS_MAX {
            // Capacity, not format: the request is well-formed, it just has more
            // maps than this device models. It must reach the user as
            // "request too large" (BufferTooSmall), never as "request data not
            // recognized" - that wording sends the operator to the wallet for a
            // bug that lives in our limits (B-7, 2026-11-15).
            return Err(ShlosiloError::with_context(
                ShlosiloErrorKind::BufferTooSmall,
                crate::error::ErrorContext::RequiredLength(self.maps_started + 1),
            ));
        }
        let idx = self.maps_started;
        self.maps_started += 1;
        Ok(idx)
    }

    pub fn map_count(&self) -> usize {
        self.maps_started
    }

    pub fn map(&self, idx: usize) -> KvMap<'_> {
        let start: usize = self.map_lens[..idx].iter().map(|&l| l as usize).sum();
        let len = self.map_lens[idx] as usize;
        KvMap::Pool {
            wire: self.wire,
            arena: &self.arena[..self.arena_used],
            recs: &self.recs[start..start + len],
        }
    }

    /// Parse-time append (the caller performs the duplicate-key check).
    /// Payload bytes are NOT copied — the record points into the wire.
    fn push_wire(&mut self, idx: usize, key: &'a [u8], value: &'a [u8]) -> Result<()> {
        if self.recs_len >= self.recs.len() {
            return Err(ShlosiloError::with_context(
                ShlosiloErrorKind::BufferTooSmall,
                crate::error::ErrorContext::RequiredLength(self.recs_len + 1),
            ));
        }
        let base = self.wire.len() as u32;
        let k_off = (key.as_ptr() as usize - self.wire.as_ptr() as usize) as u32;
        let v_off = (value.as_ptr() as usize - self.wire.as_ptr() as usize) as u32;
        // Input defence (fuzz crash-f3efbe50): a zero-length slice at the
        // wire's end has off == base — the bounds are inclusive of the end
        // for empty payloads. Malformed input is rejected with Err; the
        // parse path must never panic.
        let k_end = k_off.saturating_add(key.len() as u32);
        let v_end = v_off.saturating_add(value.len() as u32);
        if k_off > base || v_off > base || k_end > base || v_end > base {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        self.recs[self.recs_len] = KvRec {
            key: (k_off, key.len() as u32),
            value: (v_off, value.len() as u32),
        };
        self.recs_len += 1;
        self.map_lens[idx] += 1;
        Ok(())
    }

    /// Sign-time replace-or-append: payload bytes land in the arena.
    fn set_kv(&mut self, idx: usize, key: &[u8], value: &[u8]) -> Result<()> {
        let cap = ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall);
        let base = self.wire.len() as u32;
        let start: usize = self.map_lens[..idx].iter().map(|&l| l as usize).sum();
        let len = self.map_lens[idx] as usize;
        // Both closures must REFUSE rather than index past the arena: `copy_from_slice`
        // on an out-of-range slice panics, and forms never aborts. The requirement is
        // carried so the caller learns the size instead of a bare "too small".
        // F-19 (external audit 2026-11-19): key and value are reserved and written as ONE step.
        // The old shape placed the key first (advancing `arena_used`) and only then found that
        // the value did not fit — the key bytes stayed consumed with no record pointing at
        // them, and a retry kept eating the pool. Nothing is committed unless both fit; the
        // requirement is still carried so the caller learns the size.
        let place_pair = |pool: &mut Self| -> Result<(u32, u32)> {
            let need = key.len().checked_add(value.len()).ok_or(cap)?;
            let end = pool.arena_used.checked_add(need).ok_or(cap)?;
            if end > pool.arena.len() {
                return Err(ShlosiloError::with_context(
                    ShlosiloErrorKind::BufferTooSmall,
                    crate::error::ErrorContext::RequiredLength(end + self.wire.len()),
                ));
            }
            let k_off = base + pool.arena_used as u32;
            let v_off = k_off + key.len() as u32;
            pool.arena[pool.arena_used..pool.arena_used + key.len()].copy_from_slice(key);
            pool.arena[pool.arena_used + key.len()..end].copy_from_slice(value);
            pool.arena_used = end;
            Ok((k_off, v_off))
        };
        // replace an existing key in place (the old payload tail is abandoned —
        // arena space is not reclaimed; capacity is a deployment parameter)
        for i in start..start + len {
            let k = KvMap::pool_slice(self.wire, &self.arena[..self.arena_used], self.recs[i].key);
            if k == key {
                let (k_off, v_off) = place_pair(self)?;
                self.recs[i] = KvRec {
                    key: (k_off, key.len() as u32),
                    value: (v_off, value.len() as u32),
                };
                return Ok(());
            }
        }
        // append at the map's end (later records shift right)
        if self.recs_len >= self.recs.len() {
            return Err(cap);
        }
        let (k_off, v_off) = place_pair(self)?;
        let at = start + len;
        self.recs.copy_within(at..self.recs_len, at + 1);
        self.recs[at] = KvRec {
            key: (k_off, key.len() as u32),
            value: (v_off, value.len() as u32),
        };
        self.recs_len += 1;
        self.map_lens[idx] += 1;
        Ok(())
    }

    /// Drop one entry of map `idx` by key (BIP-174 Finalizer cleanup).
    ///
    /// The arena bytes are not reclaimed (that is the pool's standing contract -
    /// capacity is a deployment parameter, and a shrunken record list is all the
    /// serializer reads). Removing an absent key is a no-op.
    fn remove_kv(&mut self, idx: usize, key: &[u8]) -> Result<()> {
        let start: usize = self.map_lens[..idx].iter().map(|&l| l as usize).sum();
        let len = self.map_lens[idx] as usize;
        for i in start..start + len {
            let k = KvMap::pool_slice(self.wire, &self.arena[..self.arena_used], self.recs[i].key);
            if k == key {
                for j in i..self.recs_len - 1 {
                    self.recs[j] = self.recs[j + 1];
                }
                self.recs_len -= 1;
                self.map_lens[idx] -= 1;
                return Ok(());
            }
        }
        Ok(())
    }
}

/// The parsed PSBT: the unsigned tx plus its map pool.
pub struct Psbt<'a> {
    /// unsigned tx (index matches the input/output maps)
    pub unsigned_tx: Transaction<'a>,
    pool: MapPool<'a>,
}

impl<'a> Psbt<'a> {
    /// Read view over map `idx` (0 = global, then inputs, then outputs).
    pub fn map(&self, idx: usize) -> KvMap<'_> {
        self.pool.map(idx)
    }

    /// The global map (map 0). F-14 (external audit 2026-11-19): the writer needs to walk it so
    /// that only UNSIGNED_TX is replaced and every other record survives the round trip.
    pub fn global_map(&self) -> KvMap<'_> {
        self.pool.map(0)
    }

    pub fn input_map(&self, i: usize) -> KvMap<'_> {
        self.pool.map(1 + i)
    }

    /// Bounds-checked read view (the old `psbt.inputs.get(i)` shape).
    pub fn input_map_checked(&self, i: usize) -> Option<KvMap<'_>> {
        (i < self.unsigned_tx.inputs.len()).then(|| self.input_map(i))
    }

    /// Bounds-checked read view (the old `psbt.outputs.get(i)` shape).
    pub fn output_map_checked(&self, i: usize) -> Option<KvMap<'_>> {
        (i < self.unsigned_tx.outputs.len()).then(|| self.output_map(i))
    }

    pub fn output_map(&self, i: usize) -> KvMap<'_> {
        self.pool.map(1 + self.unsigned_tx.inputs.len() + i)
    }

    /// Replace-or-append one entry of input map `i` (PSBT: one value per key).
    pub fn set_input_kv(&mut self, i: usize, key: &[u8], value: &[u8]) -> Result<()> {
        self.pool.set_kv(1 + i, key, value)
    }

    /// Drop one entry of input map `i` (the BIP-174 Finalizer cleanup step).
    pub fn remove_input_kv(&mut self, i: usize, key: &[u8]) -> Result<()> {
        self.pool.remove_kv(1 + i, key)
    }

    /// Replace-or-append one entry of output map `i`.
    pub fn set_output_kv(&mut self, i: usize, key: &[u8], value: &[u8]) -> Result<()> {
        let idx = 1 + self.unsigned_tx.inputs.len() + i;
        self.pool.set_kv(idx, key, value)
    }
}

/// Compact size varint encoding (Bitcoin protocol standard), into a sink.
/// Byte-identical to the legacy Vec form (the wire pins hold).
fn put_compact_size(sink: &mut impl Sink, n: u64) -> Result<()> {
    if n < 0xfd {
        sink.put_u8(n as u8)
    } else if n <= 0xffff {
        sink.put(&[0xfd])?;
        sink.put(&(n as u16).to_le_bytes())
    } else if n <= 0xffff_ffff {
        sink.put(&[0xfe])?;
        sink.put(&(n as u32).to_le_bytes())
    } else {
        sink.put(&[0xff])?;
        sink.put(&n.to_le_bytes())
    }
}

/// One map entry (keylen || key || valuelen || value).
fn write_kv<S: Sink>(sink: &mut S, key: &[u8], value: &[u8]) -> Result<()> {
    put_compact_size(sink, key.len() as u64)?;
    sink.put(key)?;
    put_compact_size(sink, value.len() as u64)?;
    sink.put(value)
}

/// Map entries + the 0x00 separator (keylen=0).
fn write_map_entries<S: Sink>(sink: &mut S, map: KvMap<'_>) -> Result<()> {
    for kv in map.iter() {
        write_kv(sink, kv.key, kv.value)?;
    }
    sink.put_u8(0x00)
}

/// P0-01 (2026-09-01 audit #4): PSBT parser resource budget.
///
/// The wire layer\'s CompactSize / element counts are all bounded by this limit — a malicious QR feeding
/// `0xff ‖ u64::MAX` must not trigger an addition-overflow panic (panic=abort on device = DoS)
/// or a `with_capacity(usize::MAX)` capacity-overflow abort.
/// The limit is the inbound UR transport cap, so a reassembled request fits both
/// the transport decoder and this parser. Signed output uses the separate
/// `types::caps::SIGN_OUTPUT_BUF_MAX_LEN` budget.
pub(crate) const PSBT_WIRE_MAX_LEN: u64 = crate::limits::UR_PAYLOAD_MAX as u64;

#[cfg(test)]
mod wire_budget_pin {
    use super::PSBT_WIRE_MAX_LEN;

    #[test]
    fn wire_budget_is_the_inbound_transport_cap() {
        assert_eq!(PSBT_WIRE_MAX_LEN, crate::limits::UR_PAYLOAD_MAX as u64);
    }
}

/// Compact size varint decoding (P0-01 hardened version)
///
/// - Length/count fields > `PSBT_WIRE_MAX_LEN` → error (overflow prevention + OOM preallocation prevention)
/// - Non-canonical encodings rejected (BIP-174/Bitcoin consensus convention: the value following a 0xfd/0xfe/0xff prefix
///   must be the minimal representation for that prefix, preventing parse ambiguity from multiple encodings of the same value)
///
/// Audit #6 re-review P2-01: the physical-feasibility check is extracted into a pure helper — tests can directly assert
/// "Err is returned before capacity is constructed", without relying on timing observation.
/// Minimum wire size per element + 4B locktime margin (inputs/outputs live at the tail of the same unsigned tx).
///
/// Audit #7 P2-01: narrowed to `pub(crate)` — `min_elem_bytes == 0` would panic with division by zero,
/// and a non-total boundary should not be exposed as a public Rust API (parser call sites always pass 41/9).
/// Zero-value semantics: any count > 0 is considered physically infeasible (saturating_sub followed by division by 0
/// panics under usize semantics; defended explicitly here).
pub(crate) fn count_physically_feasible(
    count: usize,
    remaining: usize,
    min_elem_bytes: usize,
) -> bool {
    if min_elem_bytes == 0 {
        return count == 0; // zero-element lower bound = undefined semantics, any non-zero count is infeasible
    }
    let wire_available = remaining.saturating_sub(4); // 4B reserved for locktime
    count <= wire_available / min_elem_bytes
}

fn decode_compact_size(bytes: &[u8], pos: &mut usize) -> Result<u64> {
    if *pos >= bytes.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let first = bytes[*pos];
    *pos += 1;
    match first {
        0xff => {
            if *pos + 8 > bytes.len() {
                return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
            }
            let n = u64::from_le_bytes(
                bytes[*pos..*pos + 8]
                    .try_into()
                    .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?,
            );
            *pos += 8;
            // Non-canonical: 8-byte encoding of the minimum value 0x1_0000_0000
            if n < 0x1_0000_0000 || n > PSBT_WIRE_MAX_LEN {
                return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
            }
            Ok(n)
        }
        0xfe => {
            if *pos + 4 > bytes.len() {
                return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
            }
            let n = u32::from_le_bytes(
                bytes[*pos..*pos + 4]
                    .try_into()
                    .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?,
            ) as u64;
            *pos += 4;
            // Non-canonical: 4-byte encoding of the minimum value 0x1_0000
            if n < 0x1_0000 || n > PSBT_WIRE_MAX_LEN {
                return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
            }
            Ok(n)
        }
        0xfd => {
            if *pos + 2 > bytes.len() {
                return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
            }
            let n = u16::from_le_bytes(
                bytes[*pos..*pos + 2]
                    .try_into()
                    .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?,
            ) as u64;
            *pos += 2;
            // Non-canonical: 2-byte encoding of the minimum value 0xfd
            if !(0xfd..=PSBT_WIRE_MAX_LEN).contains(&n) {
                return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
            }
            Ok(n)
        }
        n if n < 0xfd => Ok(n as u64),
        _ => Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)),
    }
}

/// P0-01: safely take `len` bytes from `bytes[*pos..]` — checked_add + a single bounds check,
/// replacing all bare `pos + len as usize > bytes.len()` checks (a malicious len = usize::MAX overflows and panics).
/// Advances `pos` on success.
fn take_bytes<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    if end > bytes.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let s = &bytes[*pos..end];
    *pos = end;
    Ok(s)
}

/// Write the unsigned tx (same as P2WPKH.legacy, without marker/flag).
fn write_unsigned_tx<S: Sink>(sink: &mut S, tx: &Transaction) -> Result<()> {
    sink.put(&tx.version.to_le_bytes())?;
    put_compact_size(sink, tx.inputs.len() as u64)?;
    for txin in &tx.inputs {
        sink.put(txin.prev_out.txid.as_slice())?;
        sink.put(&txin.prev_out.vout.to_le_bytes())?;
        put_compact_size(sink, txin.script_sig.len() as u64)?;
        sink.put(crate::types::wire_bytes::wire_slice(&txin.script_sig))?;
        sink.put(&txin.sequence.to_le_bytes())?;
    }
    put_compact_size(sink, tx.outputs.len() as u64)?;
    for txout in &tx.outputs {
        sink.put(&txout.value.to_le_bytes())?;
        put_compact_size(sink, txout.script_pubkey.len() as u64)?;
        sink.put(crate::types::wire_bytes::wire_slice(&txout.script_pubkey))?;
    }
    sink.put(&tx.lock_time.to_le_bytes())
}

/// One PSBT: magic || global map || input maps || output maps.
fn write_psbt<S: Sink>(sink: &mut S, psbt: &Psbt<'_>) -> Result<()> {
    sink.put(&PSBT_MAGIC)?;
    // Global map: the UNSIGNED_TX entry (value = the serialized unsigned tx) plus every other
    // record the parsed PSBT carried.
    //
    // F-14 (external audit 2026-11-19): this used to emit exactly one entry and terminate, so a
    // signed PSBT lost the wallet's global xpub, `version` (0xfb), proprietary and unknown
    // fields — the wallet then could not match the returned transaction to its own account.
    // Now every global entry is written in order with UNSIGNED_TX replaced in place.
    let global = psbt.global_map();
    let unsigned_tx_records = global
        .iter()
        .filter(|kv| kv.key == [global_type::UNSIGNED_TX])
        .count();
    // The global map is a bare sequence of key/value pairs ended by a 0x00 separator — it has
    // NO count prefix (the `put_compact_size(1)` in the old code was the first key's length).
    for kv in global.iter() {
        if kv.key == [global_type::UNSIGNED_TX] {
            put_compact_size(sink, 1)?; // key length (the key itself is the single type byte)
            sink.put(&[global_type::UNSIGNED_TX])?;
            let mut len = CountSink(0);
            write_unsigned_tx(&mut len, &psbt.unsigned_tx)?;
            put_compact_size(sink, len.0 as u64)?;
            write_unsigned_tx(sink, &psbt.unsigned_tx)?;
        } else {
            put_compact_size(sink, kv.key.len() as u64)?;
            sink.put(kv.key)?;
            put_compact_size(sink, kv.value.len() as u64)?;
            sink.put(kv.value)?;
        }
    }
    if unsigned_tx_records == 0 {
        put_compact_size(sink, 1)?;
        sink.put(&[global_type::UNSIGNED_TX])?;
        let mut len = CountSink(0);
        write_unsigned_tx(&mut len, &psbt.unsigned_tx)?;
        put_compact_size(sink, len.0 as u64)?;
        write_unsigned_tx(sink, &psbt.unsigned_tx)?;
    }
    sink.put_u8(0x00)?;
    let n_in = psbt.unsigned_tx.inputs.len();
    let n_out = psbt.unsigned_tx.outputs.len();
    for i in 0..n_in {
        write_map_entries(sink, psbt.input_map(i))?;
    }
    for i in 0..n_out {
        write_map_entries(sink, psbt.output_map(i))?;
    }
    Ok(())
}

/// Deserialize unsigned tx (per PSBT format, without marker/flag/witness)
///
/// P0-01 hardening: all length/count fields are validated against the `decode_compact_size` budget,
/// byte fields are taken via `take_bytes` checked_add; counts are clamped before `with_capacity`.
fn deserialize_unsigned_tx(bytes: &[u8]) -> Result<Transaction<'_>> {
    let mut pos = 0;

    // version (4 bytes LE)
    if pos + 4 > bytes.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let version = i32::from_le_bytes(
        bytes[pos..pos + 4]
            .try_into()
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?,
    );
    pos += 4;

    // inputs count (P0-01: count fields bounded by the PSBT_WIRE_MAX_LEN budget)
    let n_inputs = decode_compact_size(bytes, &mut pos)?;
    if n_inputs > PSBT_WIRE_MAX_LEN {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    // Audit #5 P0-01 + #6 re-review P2-01: physical feasibility before allocation (pure helper, unit-testable)
    // Each input wire is at least 41B (txid 32 + vout 4 + script_sig_len >= 1 + seq 4)
    if !count_physically_feasible(n_inputs as usize, bytes.len() - pos, 41) {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let mut inputs = heapless::Vec::new();
    for _ in 0..n_inputs {
        // txid (32 bytes)
        let txid_bytes = take_bytes(bytes, &mut pos, 32)?;
        let mut txid = [0u8; 32];
        txid.copy_from_slice(txid_bytes);

        // vout (4 bytes)
        let vout_bytes = take_bytes(bytes, &mut pos, 4)?;
        let vout = u32::from_le_bytes(
            vout_bytes
                .try_into()
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?,
        );

        // scriptSig len + bytes
        let script_sig_len = decode_compact_size(bytes, &mut pos)? as usize;
        // F-15 (external audit 2026-11-19): BIP-174 v0 requires every input of the global
        // UNSIGNED_TX to carry an EMPTY scriptSig — the signatures live in the per-input maps,
        // not here. Accepting a non-empty one means we would sign a "unsigned" transaction that
        // already has script data, i.e. not the规范 object we claim to be signing. The prev-tx
        // walker (non-witness UTXO) keeps accepting real scriptSigs; only this parser refuses.
        if script_sig_len != 0 {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        let script_sig =
            crate::types::wire_bytes::wire_from(take_bytes(bytes, &mut pos, script_sig_len)?);

        // sequence (4 bytes)
        let seq_bytes = take_bytes(bytes, &mut pos, 4)?;
        let sequence = u32::from_le_bytes(
            seq_bytes
                .try_into()
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?,
        );

        inputs
            .push(TxIn {
                prev_out: OutPoint { txid, vout },
                script_sig,
                sequence,
                witness: crate::types::wire_bytes::witness_empty(),
            })
            // The wire model holds BT_TX_INPUTS_MAX inputs: going past it is a
            // capacity failure, not a malformed request (B-7, 2026-11-15).
            // site 695
            .map_err(|_| {
                ShlosiloError::with_context(
                    ShlosiloErrorKind::BufferTooSmall,
                    crate::error::ErrorContext::ActualLength(inputs.len()),
                )
            })?;
    }

    // outputs count
    let n_outputs = decode_compact_size(bytes, &mut pos)?;
    if n_outputs > PSBT_WIRE_MAX_LEN {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    // Audit #5 P0-01 + #6 re-review P2-02: same inputs, 9B each (value 8 + spk_len >= 1),
    // the 4B locktime margin is reserved uniformly by the helper (re-review found outputs missing it)
    if !count_physically_feasible(n_outputs as usize, bytes.len() - pos, 9) {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let mut outputs = heapless::Vec::new();
    for _ in 0..n_outputs {
        // value (8 bytes)
        let value_bytes = take_bytes(bytes, &mut pos, 8)?;
        let value = u64::from_le_bytes(
            value_bytes
                .try_into()
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?,
        );

        // scriptPubKey len + bytes
        let script_pubkey_len = decode_compact_size(bytes, &mut pos)? as usize;
        let script_pubkey =
            crate::types::wire_bytes::wire_from(take_bytes(bytes, &mut pos, script_pubkey_len)?);

        outputs
            .push(TxOut {
                value,
                script_pubkey,
            })
            // site 728
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
    }

    // lock_time (4 bytes)
    let lock_bytes = take_bytes(bytes, &mut pos, 4)?;
    let lock_time = u32::from_le_bytes(
        lock_bytes
            .try_into()
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?,
    );

    // Audit #5 P0-02: exact-consumption — the unsigned tx must be consumed exactly,
    // embedded trailing data = hidden semantics (sighash preimage may diverge from the wire)
    if pos != bytes.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }

    Ok(Transaction {
        version,
        inputs,
        outputs,
        lock_time,
    })
}

/// Parse one encoded map (until separator 0x00) straight into the pool.
///
/// P0-01 hardening: key/value lengths are taken via `take_bytes` checked_add;
/// map entry count is implicitly bounded by bytes.len() (at least 2B per entry).
/// Audit #5 P0-02: **duplicate key rejection** — BIP-174 is one value per key;
/// duplicates are a parser differential vector (first-wins/last-wins).
///
/// Returns the wire slice of the UNSIGNED_TX value when present (map 0) —
/// the tx model borrows the WIRE, never the arena.
fn decode_map_into<'a>(
    pool: &mut MapPool<'a>,
    bytes: &'a [u8],
    pos: &mut usize,
) -> Result<Option<&'a [u8]>> {
    let idx = pool.start_map()?;
    let mut tx_value = None;
    loop {
        if *pos >= bytes.len() {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        // keylen
        let key_len = decode_compact_size(bytes, pos)? as usize;
        if key_len == 0 {
            // separator (0x00 key)
            return Ok(tx_value);
        }
        let key = take_bytes(bytes, pos, key_len)?;
        // valuelen
        let value_len = decode_compact_size(bytes, pos)? as usize;
        let value = take_bytes(bytes, pos, value_len)?;
        // Audit #5: stably reject duplicate keys
        if pool.map(idx).iter().any(|kv| kv.key == key) {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        if idx == 0 && key == &[global_type::UNSIGNED_TX][..] {
            tx_value = Some(value);
        }
        pool.push_wire(idx, key, value)?;
    }
}

/// Test/legacy convenience capacities for the leaking parse below.
#[cfg(any(feature = "alloc-fallback", test))]
const PSBT_TEST_ARENA: usize = crate::types::caps::SIGN_WS_PSBT_ARENA;
#[cfg(any(feature = "alloc-fallback", test))]
const PSBT_TEST_RECS: usize = crate::types::caps::SIGN_WS_PSBT_RECS;

/// Parse PSBT bytes into a caller-provided pool — production passes the
/// SignWs carve; tests pass local storage. Same API either way.
///
/// Audit #5 P0-02: exact-consumption — the whole PSBT must be consumed
/// exactly, trailing data = invalid input (may carry unparsed hidden
/// semantics).
pub fn parse_psbt_into<'a>(
    bytes: &'a [u8],
    arena: &'a mut [u8],
    recs: &'a mut [KvRec],
) -> Result<Psbt<'a>> {
    if bytes.len() < 5 {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    if bytes[..5] != PSBT_MAGIC {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    // F-13 (external audit 2026-11-19): the per-field caps bound one length/count field, not the
    // container. A PSBT with many small maps could therefore exceed the inbound
    // UR budget in total and still parse — and the writer sized its allocation
    // from the sum without a ceiling.
    // The whole wire is budgeted once, here, so every downstream field cap works inside a
    // bounded container.
    if bytes.len() as u64 > PSBT_WIRE_MAX_LEN {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let mut pos = 5;
    let mut pool = MapPool::new_in(bytes, arena, recs);

    // global map: carries the unsigned tx (borrowed from the wire)
    let tx_wire = decode_map_into(&mut pool, bytes, &mut pos)?
        .ok_or(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    let unsigned_tx = deserialize_unsigned_tx(tx_wire)?;

    // Capacity, not format (B-7, 2026-11-15): a request with more inputs/outputs
    // than this device models is perfectly well-formed. Refusing it here - before
    // the map walk, which would otherwise trip on the truncated remainder and
    // report EncodingInvalidFormat - is what lets the screen say "request too
    // large" instead of "request data not recognized".
    if unsigned_tx.inputs.len() > BT_TX_INPUTS_MAX || unsigned_tx.outputs.len() > BT_TX_OUTPUTS_MAX
    {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }

    // input maps / output maps
    for _ in 0..unsigned_tx.inputs.len() {
        decode_map_into(&mut pool, bytes, &mut pos)?;
    }
    for _ in 0..unsigned_tx.outputs.len() {
        decode_map_into(&mut pool, bytes, &mut pos)?;
    }

    // Audit #5 P0-02: exact-consumption
    if pos != bytes.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }

    Ok(Psbt { unsigned_tx, pool })
}

/// Test/legacy convenience: build a Psbt from owned map vectors over LEAKED
/// pool storage (the historical `Psbt { inputs: vec![...], outputs: ... }`
/// literal shape). Production parses via `parse_psbt_into` with caller
/// storage. Over-cap panics loudly (test surface only).
#[cfg(any(feature = "alloc-fallback", test))]
pub fn psbt_from_maps_leaky<'a>(
    unsigned_tx: Transaction<'a>,
    inputs: &[Vec<KeyValue<'a>>],
    outputs: &[Vec<KeyValue<'a>>],
) -> Psbt<'a> {
    let arena: &'static mut [u8] =
        alloc::boxed::Box::leak(alloc::vec![0u8; PSBT_TEST_ARENA].into_boxed_slice());
    let recs: &'static mut [KvRec] =
        alloc::boxed::Box::leak(alloc::vec![KvRec::EMPTY; PSBT_TEST_RECS].into_boxed_slice());
    let pool = MapPool::new_in(&[], arena, recs);
    let mut psbt = Psbt { unsigned_tx, pool };
    for (i, m) in inputs.iter().enumerate() {
        for kv in m {
            psbt.set_input_kv(i, kv.key.as_ref(), kv.value.as_ref())
                .expect("test psbt over pool capacity");
        }
    }
    for (i, m) in outputs.iter().enumerate() {
        for kv in m {
            psbt.set_output_kv(i, kv.key.as_ref(), kv.value.as_ref())
                .expect("test psbt over pool capacity");
        }
    }
    psbt
}

/// Parse with optional caller pool storage: `Some`/`Some` = the zero-heap
/// path (the SignWs carve). Without a pool: the `alloc-fallback` builds fall
/// back to the leaking test convenience; no-alloc builds REFUSE (no pool, no
/// parse — the production contract).
pub fn parse_psbt_any<'a>(
    bytes: &'a [u8],
    arena: Option<&'a mut [u8]>,
    recs: Option<&'a mut [KvRec]>,
) -> Result<Psbt<'a>> {
    match (arena, recs) {
        (Some(arena), Some(recs)) => parse_psbt_into(bytes, arena, recs),
        #[cfg(feature = "alloc-fallback")]
        _ => parse_psbt(bytes),
        #[cfg(not(feature = "alloc-fallback"))]
        _ => Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall)),
    }
}

/// Test convenience: a LEAKING parse — the pool storage is allocated and
/// never freed. Production MUST pass caller storage via `parse_psbt_into`
/// (the SignWs carve).
#[cfg(any(feature = "alloc-fallback", test))]
/// Alloc-face convenience: parse without a caller workspace.
///
/// F-12 (external audit 2026-11-19): this used to leak both pools **before** looking at the
/// bytes, so even a malformed PSBT cost a permanent leak in a long-running host process. The
/// pools are still leaked (a `Psbt<'_>` borrows its pool, so the owner has to outlive it and
/// this signature has nowhere to put one), but only after a **validation pass** has accepted
/// the input; rejected bytes leak nothing. Device paths must use [`parse_psbt_into`] with the
/// caller's workspace — this function is the host convenience, not the production face.
pub fn parse_psbt(bytes: &[u8]) -> Result<Psbt<'_>> {
    {
        // Validation pass over throwaway buffers: if this fails, nothing is leaked.
        let mut probe_arena = alloc::vec![0u8; PSBT_TEST_ARENA];
        let mut probe_recs = alloc::vec![KvRec::EMPTY; PSBT_TEST_RECS];
        parse_psbt_into(bytes, &mut probe_arena, &mut probe_recs)?;
    }
    let arena: &'static mut [u8] =
        alloc::boxed::Box::leak(alloc::vec![0u8; PSBT_TEST_ARENA].into_boxed_slice());
    let recs: &'static mut [KvRec] =
        alloc::boxed::Box::leak(alloc::vec![KvRec::EMPTY; PSBT_TEST_RECS].into_boxed_slice());
    parse_psbt_into(bytes, arena, recs)
}

/// Serialized length — the SAME writer body over an infallible counting
/// sink (no twin length formula to drift).
pub fn serialize_psbt_len(psbt: &Psbt<'_>) -> usize {
    let mut len = CountSink(0);
    write_psbt(&mut len, psbt).expect("counting sink is infallible");
    len.0
}

/// Serialize into a caller buffer; over-capacity is an EXPLICIT error carrying
/// the required length (same shape as the legacy Vec form produced).
pub fn serialize_psbt_into(psbt: &Psbt<'_>, out: &mut [u8]) -> Result<usize> {
    let need = serialize_psbt_len(psbt);
    if out.len() < need {
        return Err(ShlosiloError::with_context(
            ShlosiloErrorKind::BufferTooSmall,
            crate::error::ErrorContext::RequiredLength(need),
        ));
    }
    let mut sink = SinkCursor::new(out);
    write_psbt(&mut sink, psbt)?;
    Ok(sink.pos())
}

/// Test/staging convenience: one sized allocation, same bytes.
#[cfg(any(feature = "alloc-fallback", test))]
/// Alloc-face convenience: serialize into a `Vec`.
///
/// F-13 (external audit 2026-11-19): this sized the allocation from the summed length with no
/// ceiling. A parse can stay inside the inbound UR container budget and still grow past it
/// when signatures are added, so this allocating convenience remains bounded by
/// `PSBT_WIRE_MAX_LEN`; production device paths use [`serialize_psbt_into`] against the
/// caller's signed-artifact buffer (`types::caps::SIGN_OUTPUT_BUF_MAX_LEN`), which fails with
/// a required length instead of allocating.
pub fn serialize_psbt(psbt: &Psbt<'_>) -> Result<Vec<u8>> {
    let len = serialize_psbt_len(psbt);
    if len as u64 > PSBT_WIRE_MAX_LEN {
        return Err(ShlosiloError::with_context(
            ShlosiloErrorKind::BufferTooSmall,
            crate::error::ErrorContext::RequiredLength(len),
        ));
    }
    let mut out = vec![0u8; len];
    let n = serialize_psbt_into(psbt, &mut out)?;
    out.truncate(n);
    Ok(out)
}

/// PSBT signing input (per-input info)
///
/// P1-03: the private key uses `SecretBytes<32>` — no Clone or Debug, ZeroizeOnDrop, constant-time comparison.
pub struct PsbtSignInput<'a> {
    /// input index
    pub input_index: usize,
    /// The private key for this input (32 bytes)
    /// A2-08 (external audit 2026-11-19): borrowed — the signer only reads it.
    pub private_key: &'a SecretBytes<32>,
}

impl PsbtSignInput<'_> {
    /// Derive P2WPKH ownership material for this input from the private key and the map.
    ///
    /// F-4 (external audit 2026-11-19): `pubkey_hash` and `amount` used to be **caller
    /// declarations** that this entry never checked against the input map — so it would write a
    /// partial signature for an input with no UTXO at all, and the BIP-143 digest used an amount
    /// nobody had authenticated. Both come from the input's own UTXO now, and the scriptPubKey
    /// must lock to the key derived here.
    fn resolve_prevout(&self, psbt: &Psbt<'_>) -> Result<(u64, [u8; 20])> {
        use crate::curve_primitive::secp256k1::{base_mul, point_to_compressed, scalar_from_bytes};
        let sk = scalar_from_bytes(self.private_key.expose())?;
        let pk = point_to_compressed(&base_mul(&sk));
        let h = crate::encoding::sha256::hash(&pk)?;
        let mut pubkey_hash = [0u8; 20];
        pubkey_hash.copy_from_slice(&crate::encoding::ripemd160::hash(&h)?);

        let prev_out = psbt.unsigned_tx.inputs[self.input_index].prev_out.clone();
        let (amount, spk) = get_utxo_any(psbt.input_map(self.input_index), &prev_out)
            .ok_or(ShlosiloError::new(ShlosiloErrorKind::PrevoutMissing))?;
        let spk = crate::types::wire_bytes::wire_slice(&spk);
        // witness program: OP_0 PUSH20 <hash160>
        if spk.len() != 22 || spk[0] != 0x00 || spk[1] != 0x14 || spk[2..22] != pubkey_hash {
            return Err(ShlosiloError::new(ShlosiloErrorKind::PsbtOwnershipMismatch));
        }
        Ok((amount, pubkey_hash))
    }
}

/// Sign a PSBT P2WPKH input
///
/// Inject into the input map:
/// - 0x03 PARTIAL_SIG: key = `<type-byte 0x03><33-byte compressed pubkey>`, value = `<DER-sig + 0x01 sighash-byte>`
pub fn sign_psbt_p2wpkh(psbt: &mut Psbt<'_>, sign_input: &PsbtSignInput) -> Result<()> {
    require_sighash_all(psbt.input_map(sign_input.input_index))?;
    let input_idx = sign_input.input_index;
    if input_idx >= psbt.unsigned_tx.inputs.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }

    // F-4: amount and witness program come from the input's own UTXO, bound to the prevout.
    let (amount, pubkey_hash) = sign_input.resolve_prevout(psbt)?;

    // 2. Z4-3: sign against the unsigned tx READ-ONLY — no clone, no witness
    // staging, no signed-tx serialization (the old flow built all three and
    // threw them away).
    let p2wpkh_input = crate::chain::btc::p2wpkh::P2WPKHSignInput {
        input_index: sign_input.input_index,
        private_key: sign_input.private_key,
        amount,
        pubkey_hash,
    };
    let (sig_with_sighash, compressed_pk) =
        crate::chain::btc::p2wpkh::sign_p2wpkh_core(&psbt.unsigned_tx, &p2wpkh_input)?;

    // 3. PARTIAL_SIG key = `<0x03><compressed-pubkey>` (stack-built)
    let mut key = [0u8; 34];
    key[0] = input_type::PARTIAL_SIG;
    key[1..34].copy_from_slice(&compressed_pk);

    // value = `<DER-sig + 0x01>`
    psbt.set_input_kv(input_idx, &key, &sig_with_sighash)?;

    Ok(())
}

/// The BIP-174 §Finalizer step for the inputs this device just signed.
///
/// Two peer dialects read our signed PSBT differently:
///
/// - **Sparrow** (the `crypto-psbt` type) reads `PARTIAL_SIG` (0x02) /
///   `TAP_KEY_SIG` (0x13) and runs the extractor itself, so a partial PSBT is
///   exactly right.
/// - **Cake / Cupcake** (the legacy `psbt` type) hands the returned PSBT straight
///   to its Transaction Extractor, which reads `PSBT_IN_FINAL_SCRIPTWITNESS`
///   (0x08) unconditionally once the input has a witness UTXO:
///   `ledger-bitcoin/src/psbt/map_extension.dart` throws `Exception(Key(0x08))`
///   when that key is missing, which is the literal `Exception: 08` a real Cake
///   import showed on 2026-11-12.
///
/// So for that dialect the device must finish the job: same signatures, moved
/// into the final fields, plus the wrapper scriptSig for P2SH-P2WPKH. The
/// partial records stay in place: they are harmless, and they keep the raw
/// signatures visible to anything auditing the result.
///
/// Zero heap: both values are built in fixed stack buffers.
pub fn finalize_signed_inputs(psbt: &mut Psbt<'_>) -> Result<()> {
    /// What one input still needs, copied out so no map borrow survives the write.
    enum Plan {
        Done,
        Taproot {
            sig: [u8; crate::chain::btc::taproot::SIGNATURE_MAX],
            sig_len: usize,
        },
        Segwit {
            sig: [u8; 73],
            sig_len: usize,
            pk: [u8; 33],
            need_script_sig: bool,
        },
    }

    let inputs = psbt.unsigned_tx.inputs.len();
    for i in 0..inputs {
        // ---- read phase ----
        let plan = {
            let map = psbt.input_map(i);
            let has_witness = map.get(&[input_type::FINAL_SCRIPTWITNESS]).is_some();
            let has_script_sig = map.get(&[input_type::FINAL_SCRIPT_SIG]).is_some();
            let prev_out = psbt.unsigned_tx.inputs[i].prev_out.clone();
            match get_utxo_any(map, &prev_out) {
                None => Plan::Done,
                Some((_, spk)) => {
                    let spk = crate::types::wire_bytes::wire_slice(&spk);
                    // Taproot keypath: a one-item witness is the whole completion.
                    if spk.len() == 34 && spk[0] == 0x51 && spk[1] == 0x20 {
                        if has_witness {
                            Plan::Done
                        } else {
                            match map.get(&[input_type::TAP_KEY_SIG]) {
                                None => Plan::Done, // not signed by us
                                Some(sig) => {
                                    if sig.len() > crate::chain::btc::taproot::SIGNATURE_MAX {
                                        return Err(ShlosiloError::new(
                                            ShlosiloErrorKind::EncodingInvalidFormat,
                                        ));
                                    }
                                    let mut buf = [0u8; crate::chain::btc::taproot::SIGNATURE_MAX];
                                    buf[..sig.len()].copy_from_slice(sig);
                                    Plan::Taproot {
                                        sig: buf,
                                        sig_len: sig.len(),
                                    }
                                }
                            }
                        }
                    } else {
                        // P2SH-P2WPKH needs BOTH records; a witness alone is not
                        // "complete" there, and a scriptSig alone is not either
                        // (BIP-174: the extractor wants 0x07 and 0x08 where they
                        // apply). Completeness is per script type, not "any final
                        // field present" - the earlier shortcut would have skipped
                        // a P2SH input that carried only 0x07.
                        let is_p2sh =
                            spk.len() == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87;
                        let complete = if is_p2sh {
                            has_witness && has_script_sig
                        } else {
                            has_witness
                        };
                        if complete {
                            Plan::Done
                        } else {
                            let mut found = Plan::Done;
                            for kv in map.iter() {
                                if kv.key.first() != Some(&input_type::PARTIAL_SIG)
                                    || kv.key.len() != 34
                                {
                                    continue;
                                }
                                if kv.value.len() > 73 {
                                    return Err(ShlosiloError::new(
                                        ShlosiloErrorKind::EncodingInvalidFormat,
                                    ));
                                }
                                let mut sig = [0u8; 73];
                                sig[..kv.value.len()].copy_from_slice(kv.value);
                                let mut pk = [0u8; 33];
                                pk.copy_from_slice(&kv.key[1..34]);
                                found = Plan::Segwit {
                                    sig,
                                    sig_len: kv.value.len(),
                                    pk,
                                    need_script_sig: is_p2sh && !has_script_sig,
                                };
                                break;
                            }
                            found
                        }
                    }
                }
            }
        };

        // ---- write phase ----
        match plan {
            Plan::Done => {}
            Plan::Taproot { sig, sig_len } => {
                let mut witness = [0u8; 2 + crate::chain::btc::taproot::SIGNATURE_MAX];
                let wlen = {
                    let mut sink = SinkCursor::new(&mut witness);
                    put_compact_size(&mut sink, 1)?;
                    put_compact_size(&mut sink, sig_len as u64)?;
                    sink.put(&sig[..sig_len])?;
                    sink.pos()
                };
                psbt.set_input_kv(i, &[input_type::FINAL_SCRIPTWITNESS], &witness[..wlen])?;
                // BIP-371: the finalizer removes TAP_KEY_SIG once the witness is built.
                psbt.remove_input_kv(i, &[input_type::TAP_KEY_SIG])?;
            }
            Plan::Segwit {
                sig,
                sig_len,
                pk,
                need_script_sig,
            } => {
                let mut witness = [0u8; 2 + 1 + 73 + 1 + 33];
                let wlen = {
                    let mut sink = SinkCursor::new(&mut witness);
                    put_compact_size(&mut sink, 2)?;
                    put_compact_size(&mut sink, sig_len as u64)?;
                    sink.put(&sig[..sig_len])?;
                    put_compact_size(&mut sink, 33)?;
                    sink.put(&pk)?;
                    sink.pos()
                };
                psbt.set_input_kv(i, &[input_type::FINAL_SCRIPTWITNESS], &witness[..wlen])?;

                if need_script_sig {
                    let h = crate::encoding::sha256::hash(&pk)?;
                    let h160 = crate::encoding::ripemd160::hash(&h)?;
                    let redeem = crate::chain::btc::p2sh::p2wpkh_redeem_script(&h160);
                    let mut script_sig = [0u8; 1 + 22];
                    script_sig[0] = 0x16;
                    script_sig[1..].copy_from_slice(&redeem);
                    psbt.set_input_kv(i, &[input_type::FINAL_SCRIPT_SIG], &script_sig)?;
                }

                // BIP-174 Finalizer cleanup: the signature now lives in the
                // witness, and the scripts only existed to explain it. Keeping
                // them would leave a PSBT that contradicts its own final state
                // (and duplicates ~72 bytes in every QR frame). Derivation
                // metadata (0x06/0x16) is deliberately kept - it is not in
                // conflict with a finalized state and it is how an operator
                // traces an account path from the returned file (documented
                // deviation from BIP-174's broader "should clear").
                let mut partial_key = [0u8; 34];
                partial_key[0] = input_type::PARTIAL_SIG;
                partial_key[1..].copy_from_slice(&pk);
                psbt.remove_input_kv(i, &partial_key)?;
                psbt.remove_input_kv(i, &[input_type::REDEEM_SCRIPT])?;
                psbt.remove_input_kv(i, &[input_type::WITNESS_SCRIPT])?;
            }
        }
    }
    Ok(())
}

/// PSBT signing input (P2PKH-specific, no amount needed)
///
/// P1-03: the private key uses `SecretBytes<32>`.
pub struct PsbtP2PKHSignInput<'a> {
    pub input_index: usize,
    /// A2-08 (external audit 2026-11-19): borrowed — the signer only reads it.
    pub private_key: &'a SecretBytes<32>,
    pub pubkey_hash: [u8; 20],
}

/// PSBT signing input (P2SH-P2WPKH-specific, needs amount)
///
/// P1-03: the private key uses `SecretBytes<32>`.
pub struct PsbtP2SHP2WPKHSignInput<'a> {
    pub input_index: usize,
    /// A2-08 (external audit 2026-11-19): borrowed — the signer only reads it.
    pub private_key: &'a SecretBytes<32>,
    pub pubkey_hash: [u8; 20],
    pub amount: u64,
}

/// Sign a PSBT P2PKH (legacy) input on the device path.
///
/// Legacy inputs sign the pre-BIP-143 digest (see `chain/btc/p2pkh.rs`), so no
/// amount is needed — the spent value never enters the preimage.
///
/// Ownership: the spent scriptPubKey must be `76a914<hash>88ac` where `<hash>`
/// is this caller's pubkey hash. The key-to-record binding is established one
/// layer up (`sign_btc` re-derives every BIP32_DERIVATION record); refusing here
/// keeps a crafted PSBT from making us sign an output locked to another key.
///
/// Injects FINAL_SCRIPT_SIG (0x07) = `<push sig ‖ hash type><push pubkey>`.
/// A legacy input carries no witness, so 0x08 is deliberately left unset.
///
/// Zero heap: the sighash streams, the DER signature is a fixed 72-byte vector,
/// the scriptSig a stack array.
pub fn sign_psbt_p2pkh(psbt: &mut Psbt<'_>, sign_input: &PsbtP2PKHSignInput) -> Result<()> {
    require_sighash_all(psbt.input_map(sign_input.input_index))?;
    use crate::chain::btc::p2pkh as p2pkh_mod;

    let input_idx = sign_input.input_index;
    if input_idx >= psbt.unsigned_tx.inputs.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }

    // 1. Prevout binding: the spent script must lock to this very key.
    //
    // BTC-1 (external audit 2026-11-19), settled against a real fixture: Bitcoin Core's own
    // regtest 2-in-1-out legacy PSBT (tests/fixtures/core_regtest_p2pkh_2in1out.psbt) carries
    // `WITNESS_UTXO` only on its legacy inputs — the shape is real, so refusing it would
    // break the oracle rather than protect anything. What the signature actually needs is
    // `spk`, and that is verified against our own key hash below. The part that was NOT
    // safe is the AMOUNT: an unbound `WITNESS_UTXO` states it freely, and legacy sighash
    // does not commit to it, so the fee shown on the review page can be a lie. That is a
    // review-side duty (flag the fee as unverified) and is tracked separately — see the
    // audit ledger, BTC-1 follow-up.
    let prev_out = psbt.unsigned_tx.inputs[input_idx].prev_out.clone();
    let (_amount, spk) = get_utxo_any(psbt.input_map(input_idx), &prev_out)
        .ok_or(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    let spk = crate::types::wire_bytes::wire_slice(&spk);
    if !p2pkh_mod::is_p2pkh_spk(spk, &sign_input.pubkey_hash) {
        return Err(ShlosiloError::new(ShlosiloErrorKind::PsbtOwnershipMismatch));
    }

    sign_psbt_p2pkh_body(psbt, sign_input)
}

fn sign_psbt_p2pkh_body(psbt: &mut Psbt<'_>, sign_input: &PsbtP2PKHSignInput) -> Result<()> {
    use crate::chain::btc::p2pkh as p2pkh_mod;

    let input_idx = sign_input.input_index;

    // 2. Legacy sighash + ECDSA over the unsigned tx, read-only.
    let p2pkh_input = p2pkh_mod::P2PKHSignInput {
        input_index: input_idx,
        private_key: sign_input.private_key,
        pubkey_hash: sign_input.pubkey_hash,
    };
    let (sig_with_sighash, pubkey) = p2pkh_mod::sign_p2pkh_core(&psbt.unsigned_tx, &p2pkh_input)?;

    // 3. scriptSig = `<push sig><push pubkey>` into a stack buffer.
    let mut script_sig = [0u8; p2pkh_mod::P2PKH_SCRIPTSIG_MAX];
    let n = p2pkh_mod::write_p2pkh_script_sig(&sig_with_sighash, &pubkey, &mut script_sig)?;

    psbt.set_input_kv(input_idx, &[input_type::FINAL_SCRIPT_SIG], &script_sig[..n])?;

    Ok(())
}

/// Sign a PSBT P2SH-P2WPKH input on the device path.
///
/// Zero heap: the redeem script is a fixed 22-byte array, the signature goes
/// through `p2wpkh::sign_p2wpkh_core` (the same BIP-143 path the native-P2WPKH
/// input uses — for a wrapped input the scriptCode is exactly the P2WPKH
/// program), and both injected values are written from stack buffers.
///
/// Inject:
/// - FINAL_SCRIPT_SIG (0x07) = `0x16` ‖ redeem script (one push of 22 bytes)
/// - FINAL_SCRIPTWITNESS (0x08) = serialized `[sig ‖ hash_type, pubkey]`
///
/// Refusals (a wrapper must never sign a script it does not own):
/// - the prevout is not `OP_HASH160 <20> OP_EQUAL`;
/// - its hash is not hash160 of the redeem script of our key;
/// - `PSBT_IN_REDEEM_SCRIPT` (0x04) is present and disagrees with that script;
/// - the caller's amount disagrees with the PSBT's witness UTXO (the amount is
///   part of the BIP-143 preimage, so a mismatch means signing a different
///   transaction than the one reviewed).
pub fn sign_psbt_p2sh_p2wpkh(
    psbt: &mut Psbt<'_>,
    sign_input: &PsbtP2SHP2WPKHSignInput,
) -> Result<()> {
    require_sighash_all(psbt.input_map(sign_input.input_index))?;
    let input_idx = sign_input.input_index;
    if input_idx >= psbt.unsigned_tx.inputs.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }

    // 1. Prevout binding.
    let prev_out = psbt.unsigned_tx.inputs[input_idx].prev_out.clone();
    let (amount, spk) = get_utxo_any(psbt.input_map(input_idx), &prev_out)
        .ok_or(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    let spk = crate::types::wire_bytes::wire_slice(&spk);
    if amount != sign_input.amount {
        return Err(ShlosiloError::new(ShlosiloErrorKind::PsbtOwnershipMismatch));
    }

    let redeem = crate::chain::btc::p2sh::p2wpkh_redeem_script(&sign_input.pubkey_hash);
    let h = crate::encoding::sha256::hash(&redeem)?;
    let h160 = crate::encoding::ripemd160::hash(&h)?;
    if spk.len() != 23 || spk[0] != 0xa9 || spk[1] != 0x14 || spk[22] != 0x87 || spk[2..22] != h160
    {
        return Err(ShlosiloError::new(ShlosiloErrorKind::PsbtOwnershipMismatch));
    }

    // 2. A declared redeem script must be the one we derived.
    if let Some(declared) = psbt.input_map(input_idx).get(&[input_type::REDEEM_SCRIPT]) {
        if declared != redeem {
            return Err(ShlosiloError::new(ShlosiloErrorKind::PsbtOwnershipMismatch));
        }
    }

    // 3. Signature (BIP-143, scriptCode = the P2WPKH program inside the wrapper).
    let p2wpkh_input = crate::chain::btc::p2wpkh::P2WPKHSignInput {
        input_index: input_idx,
        private_key: sign_input.private_key,
        pubkey_hash: sign_input.pubkey_hash,
        amount,
    };
    let (sig_with_sighash, compressed_pk) =
        crate::chain::btc::p2wpkh::sign_p2wpkh_core(&psbt.unsigned_tx, &p2wpkh_input)?;

    // 4. Inject both finalization records.
    let mut script_sig = [0u8; 1 + 22];
    script_sig[0] = 0x16; // push 22 bytes
    script_sig[1..].copy_from_slice(&redeem);

    let mut witness_bytes = [0u8; 2 + 2 + 72 + 1 + 33];
    let wlen = {
        let mut sink = SinkCursor::new(&mut witness_bytes);
        put_compact_size(&mut sink, 2)?; // item count
        put_compact_size(&mut sink, sig_with_sighash.len() as u64)?;
        sink.put(&sig_with_sighash)?;
        put_compact_size(&mut sink, 33)?;
        sink.put(&compressed_pk)?;
        sink.pos()
    };

    psbt.set_input_kv(input_idx, &[input_type::FINAL_SCRIPT_SIG], &script_sig)?;
    psbt.set_input_kv(
        input_idx,
        &[input_type::FINAL_SCRIPTWITNESS],
        &witness_bytes[..wlen],
    )?;
    Ok(())
}

// === v9.9 P2TR PSBT helpers (BIP-371) ===

/// P2TR sign input (keypath-only)
#[derive(Clone, Debug)]
pub struct PsbtP2TRSignInput {
    pub input_index: usize,
    pub internal_key_x: [u8; 32],
    pub tweaked_schnorr_sig: [u8; 64],
}

/// P2TR sign input (scriptpath)
#[derive(Clone, Debug)]
pub struct PsbtP2TRScriptPathSignInput {
    pub input_index: usize,
    pub internal_key_x: [u8; 32],
    /// x-only public key of the key that produced `schnorr_sig` (the tapleaf's signing key).
    ///
    /// F-17 (external audit 2026-11-19): BIP-371 defines the signature record's key as
    /// `0x14 || xonly_pubkey || leaf_hash`, precisely so two different leaf signers under the
    /// same leaf do not collide. The entry used to build `0x14 || leaf_hash` (33 bytes), which
    /// cannot distinguish them — the second signature overwrote the first.
    pub signing_pubkey_x: [u8; 32],
    pub leaf_hash: [u8; 32],
    pub schnorr_sig: [u8; 64],
    pub sighash_type: u8,
}

/// Sign PSBT P2TR input (BIP-371 keypath-only).
/// Caller provides pre-computed tweaked Schnorr signature.
/// Injects PSBT_IN_TAP_KEY_SIG (0x13) into input map.
pub fn sign_psbt_p2tr_keypath(psbt: &mut Psbt<'_>, sign_input: &PsbtP2TRSignInput) -> Result<()> {
    let input_idx = sign_input.input_index;
    if input_idx >= psbt.unsigned_tx.inputs.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }

    // Verify scriptPubKey of the matching UTXO is a P2TR (OP_1 <0x20> <32-byte-x>).
    // WITNESS_UTXO value = CTxOut: amount(8 LE) || varint(spk_len) || scriptPubKey
    // Audit #5 open-01: utxo retrieval with prev_out binding (txid verification on the NON_WITNESS_UTXO path)
    let prev_out = psbt.unsigned_tx.inputs[input_idx].prev_out.clone();
    let (_amount, spk) = get_utxo_any(psbt.input_map(input_idx), &prev_out)
        .ok_or(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    if decode_p2tr_script_pubkey(crate::types::wire_bytes::wire_slice(&spk)).is_err() {
        // 0x51 = OP_1 (witness v1), 0x20 = push 32 bytes
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }

    // Inject TAP_KEY_SIG (0x13) — key = [0x13], value = 64-byte sig
    let key = [input_type::TAP_KEY_SIG];

    // Remove any pre-existing entry
    psbt.set_input_kv(input_idx, &key, &sign_input.tweaked_schnorr_sig[..])?;
    Ok(())
}

// Shared production path. The signer is injected so tests can prove the
// verify-before-inject guard rejects a corrupted signature.
fn sign_psbt_p2tr_keypath_with_key_impl<F>(
    psbt: &mut Psbt<'_>,
    input_index: usize,
    internal_sk: &crate::types::secret_bytes::SecretBytes<32>,
    request_entropy: &[u8],
    request_digest: &[u8; 32],
    sign: F,
) -> Result<()>
where
    F: FnOnce(
        &crate::chain::btc::taproot::P2TRKeypathSignInput<'_>,
        &[u8; 32],
        &[u8; 32],
        u8,
        &mut [u8; crate::chain::btc::taproot::SIGNATURE_MAX],
    ) -> Result<usize>,
{
    use crate::chain::btc::taproot;
    use crate::curve_primitive::secp256k1::{
        base_mul, point_to_compressed, scalar_from_bytes, Secp256k1Point,
    };

    if input_index >= psbt.unsigned_tx.inputs.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }

    // 1. Prevout binding: the spent script must be P2TR.
    let prev_out = psbt.unsigned_tx.inputs[input_index].prev_out.clone();
    let (amount, spk) = get_utxo_any(psbt.input_map(input_index), &prev_out)
        .ok_or(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    let spk = crate::types::wire_bytes::wire_slice(&spk);
    let program = decode_p2tr_script_pubkey(spk)?;

    // 2. Our internal key → BIP-86/341 output key must equal the witness program.
    let sk = scalar_from_bytes(internal_sk.expose())?;
    let internal_pub: Secp256k1Point = base_mul(&sk);
    let internal_compressed = point_to_compressed(&internal_pub);
    let mut internal_x = [0u8; 32];
    internal_x.copy_from_slice(&internal_compressed[1..]);

    let map = psbt.input_map(input_index);
    let merkle_root = get_tap_merkle_root(map)?;
    let expected = match merkle_root {
        Some(root) => taproot::compute_output_key_scriptpath(&internal_x, &root)?,
        None => taproot::compute_output_key(&internal_x)?,
    };
    let expected_compressed = point_to_compressed(&expected);
    if expected_compressed[1..] != program[..] {
        // the PSBT points at a taproot output that is not ours
        return Err(ShlosiloError::new(ShlosiloErrorKind::PsbtOwnershipMismatch));
    }

    // 3. A declared internal key must be ours.
    if let Some(declared) = get_tap_internal_key(map)? {
        if declared != internal_x {
            return Err(ShlosiloError::new(ShlosiloErrorKind::PsbtOwnershipMismatch));
        }
    }

    // 4. Sighash type (BIP-371: absent = SIGHASH_DEFAULT).
    let hash_type = taproot_sighash_type(map)?;

    // 5. Assemble the BIP-341 view (all inputs' spent outputs are in the digest).
    let sighash = taproot_sighash_for(psbt, input_index, hash_type)?;
    let _ = amount;

    // 6. Sign, verify, and inject TAP_KEY_SIG.
    let aux_rand = crate::signature::schnorr_secp256k1::derive_taproot_aux(
        request_entropy,
        request_digest,
        input_index as u32,
        &sighash,
    )?;
    let mut sig = [0u8; taproot::SIGNATURE_MAX];
    let sig_len = sign(
        &taproot::P2TRKeypathSignInput {
            internal_sk,
            merkle_root,
        },
        &sighash,
        &aux_rand,
        hash_type,
        &mut sig,
    )?;

    // k256's signer self-check is debug-only. Verify in every build before
    // mutating the PSBT so a faulty signature can never be injected.
    // BIP-341 wire shape: 64 bytes for DEFAULT, 65 with the hash_type suffix.
    let valid_shape = match sig_len {
        64 => hash_type == taproot::SIGHASH_DEFAULT,
        65 => hash_type != taproot::SIGHASH_DEFAULT && sig[64] == hash_type,
        _ => false,
    };
    if !valid_shape {
        return Err(ShlosiloError::new(
            ShlosiloErrorKind::CryptoSecp256k1SignFailed,
        ));
    }
    use k256::schnorr::signature::hazmat::PrehashVerifier;
    let signature = k256::schnorr::Signature::try_from(&sig[..64])
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::CryptoSecp256k1SignFailed))?;
    let verifying_key = k256::schnorr::VerifyingKey::from_bytes((&program).into())
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::CryptoSecp256k1SignFailed))?;
    verifying_key
        .verify_prehash(&sighash, &signature)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::CryptoSecp256k1SignFailed))?;

    let key = [input_type::TAP_KEY_SIG];
    psbt.set_input_kv(input_index, &key, &sig[..sig_len])?;
    Ok(())
}

/// Sign a P2TR keypath input on the device path: ownership checks, BIP-341
/// sighash assembly, Schnorr signature, verification, and `PSBT_IN_TAP_KEY_SIG`
/// (0x13) injection.
///
/// Zero heap: the sighash view borrows the PSBT wire bytes, the sub-digests
/// stream into SHA-256, and both signature and verification use stack buffers.
///
/// Refusals (all explicit — never a signature over a script we do not own):
/// - the prevout is not `OP_1 <32>` (P2TR);
/// - the prevout's witness program is not the BIP-86/BIP-341 output key of the
///   caller's key (this is the check the reference firmware does not make: its
///   taproot internal key is never compared with the prevout);
/// - `PSBT_IN_TAP_INTERNAL_KEY` (0x17) disagrees with that key;
/// - any input lacks a witness UTXO (its spent value/script feed the sighash);
/// - the sighash type is not one BIP-341 allows;
/// - the scriptPubKeys are too long for the one-byte length prefix in SigMsg;
/// - the produced signature does not verify against the bound output key.
pub fn sign_psbt_p2tr_keypath_with_key(
    psbt: &mut Psbt<'_>,
    input_index: usize,
    internal_sk: &crate::types::secret_bytes::SecretBytes<32>,
    request_entropy: &[u8],
    request_digest: &[u8; 32],
) -> Result<()> {
    sign_psbt_p2tr_keypath_with_key_impl(
        psbt,
        input_index,
        internal_sk,
        request_entropy,
        request_digest,
        crate::chain::btc::taproot::sign_p2tr_keypath_into,
    )
}

/// The input's `PSBT_IN_SIGHASH_TYPE` (0x03), read with ONE rule for every consumer.
///
/// BTC-2 (external audit 2026-11-19): the signer looked the entry up by its full key
/// (`[0x03]`) while the review page matched on the key's FIRST byte and then took the
/// value's first byte. A request carrying the malformed key `[0x03, 0x00]` therefore made
/// the two sides read different numbers — the operator approved one commitment while the
/// device signed another. Key shape, value length and value range are validated here, so
/// there is exactly one answer to "what sighash does this input declare".
///
/// `Ok(None)` = the entry is absent. `Err` = the entry exists but is not a valid
/// sighash declaration (wrong key shape, wrong value length, or a value BIP-341 does not
/// allow); callers must not fall back to a default in that case.
pub fn input_sighash_type(input_map: KvMap<'_>) -> Result<Option<u8>> {
    let value = match input_map.get(&[input_type::SIGHASH_TYPE]) {
        Some(v) => v,
        None => {
            // A map entry whose key STARTS with the type byte but carries extra keydata
            // (`0x03 || …`) is a malformed declaration, not an absent one: readers that
            // match on the first byte (the review page used to) would see a value while an
            // exact-key reader sees nothing and falls back to SIGHASH_DEFAULT. Refuse it
            // so both sides are looking at the same, validated answer.
            let malformed = input_map
                .iter()
                .any(|kv| kv.key.first() == Some(&input_type::SIGHASH_TYPE));
            return if malformed {
                Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))
            } else {
                Ok(None)
            };
        }
    };
    if value.len() != 4 {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let raw = u32::from_le_bytes(match <[u8; 4]>::try_from(value) {
        Ok(v) => v,
        Err(_) => return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)),
    });
    if raw > 0xff {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let hash_type = raw as u8;
    match hash_type {
        0x00 | 0x01 | 0x02 | 0x03 | 0x81 | 0x82 | 0x83 => Ok(Some(hash_type)),
        _ => Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)),
    }
}

/// F-5 (external audit 2026-11-19): the three ECDSA PSBT entries implement **SIGHASH_ALL only**
/// (`SIGHASH_ALL` is passed to the digest, and the record's trailer is 0x01). They used to sign
/// ALL without looking at the request's declared `SIGHASH_TYPE`, so a PSBT asking for
/// NONE / SINGLE / ANYONECANPAY got an ALL signature while the review page showed the declared
/// mode — the operator approved one commitment and the device produced another.
///
/// Absent means ALL (BIP-174). Anything else is refused instead of silently changed.
fn require_sighash_all(map: KvMap<'_>) -> Result<()> {
    match input_sighash_type(map)? {
        None | Some(1) => Ok(()),
        Some(_) => Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)),
    }
}

/// Taproot signing view: absent means SIGHASH_DEFAULT.
fn taproot_sighash_type(input_map: KvMap<'_>) -> Result<u8> {
    Ok(input_sighash_type(input_map)?.unwrap_or(0x00))
}

/// Build the BIP-341 keypath sighash view straight from the PSBT.
///
/// Every input must carry a witness UTXO: its value and scriptPubKey enter the
/// digest, so a missing one is a refusal rather than a guessed zero.
fn taproot_sighash_for(psbt: &Psbt<'_>, input_index: usize, hash_type: u8) -> Result<[u8; 32]> {
    use crate::chain::btc::p2wpkh::{BT_TX_INPUTS_MAX, BT_TX_OUTPUTS_MAX};
    use crate::chain::btc::taproot::{bip341_keypath_sighash, SpentOutput, TaprootSighashInput};
    use crate::types::wire_bytes::{wire_slice, WireBytes};

    let n_in = psbt.unsigned_tx.inputs.len();
    if n_in > BT_TX_INPUTS_MAX {
        // Same rule as start_map(): an oversized request is a capacity failure.
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }

    // The borrowed UTXO bytes must outlive every view built from them, so they
    // live in one place for the whole assembly.
    let mut utxos: heapless::Vec<(u64, WireBytes<'_>), BT_TX_INPUTS_MAX> = heapless::Vec::new();
    for i in 0..n_in {
        let prev_out = psbt.unsigned_tx.inputs[i].prev_out.clone();
        let utxo = get_utxo_any(psbt.input_map(i), &prev_out)
            .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        utxos
            .push(utxo)
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    }

    let mut prevouts: heapless::Vec<([u8; 32], u32), BT_TX_INPUTS_MAX> = heapless::Vec::new();
    let mut sequences: heapless::Vec<u32, BT_TX_INPUTS_MAX> = heapless::Vec::new();
    for txin in &psbt.unsigned_tx.inputs {
        prevouts
            .push((txin.prev_out.txid, txin.prev_out.vout))
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        sequences
            .push(txin.sequence)
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    }

    let mut spent: heapless::Vec<SpentOutput<'_>, BT_TX_INPUTS_MAX> = heapless::Vec::new();
    for (value, spk) in &utxos {
        spent
            .push(SpentOutput {
                value: *value,
                script_pubkey: wire_slice(spk),
            })
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    }

    let mut outs: heapless::Vec<SpentOutput<'_>, BT_TX_OUTPUTS_MAX> = heapless::Vec::new();
    for out in &psbt.unsigned_tx.outputs {
        outs.push(SpentOutput {
            value: out.value,
            script_pubkey: wire_slice(&out.script_pubkey),
        })
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    }

    bip341_keypath_sighash(&TaprootSighashInput {
        tx_version: psbt.unsigned_tx.version as u32,
        locktime: psbt.unsigned_tx.lock_time,
        prevouts: &prevouts,
        sequences: &sequences,
        spent_outputs: &spent,
        tx_outputs: &outs,
        input_index,
        hash_type,
        annex_present: false,
        tapleaf_hash: None,
    })
}

/// A BIP-32 derivation record whose master fingerprint is all zeros.
///
/// Wallets that hold no seed of their own cannot know our master fingerprint, so
/// they stamp the record with `00000000` instead of a value they do not have.
/// Cake Wallet's view-only airgap path does exactly this when it builds a PSBT
/// after importing a bare `bitcoin:?xpub=` URI
/// (`cw_bitcoin/lib/bitcoin_wallet.dart:599`,
/// `masterFingerprint: Uint8List.fromList([0, 0, 0, 0])`), and the PSBT it shows
/// is then refused by a strict fingerprint match even though the derivation
/// record names our own public key at our own path.
///
/// Ownership is proven by re-deriving the public key from the seed at the stated
/// path and comparing it to the record's key; the fingerprint is a hint. A
/// zeroed hint means "unspecified", not "someone else".
pub fn fingerprint_is_unspecified(fp: [u8; 4]) -> bool {
    fp == [0u8; 4]
}

/// The public-key encoding named by an output derivation record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputDerivationKeyKind {
    /// BIP-174 `PSBT_OUT_BIP32_DERIVATION`: `0x02 || compressed pubkey`.
    Compressed([u8; 33]),
    /// BIP-371 `PSBT_OUT_TAP_BIP32_DERIVATION`: `0x07 || x-only pubkey`.
    XOnly([u8; 32]),
}

/// One canonical output derivation record.
///
/// The path is fixed-depth and the key encoding is explicit, so callers cannot
/// accidentally treat a bare type byte or an x-only Taproot key as a compressed
/// BIP-32 key. Taproot leaf hashes and script trees are retained as unsupported
/// ownership-proof forms: keypath-only review cannot validate a merkle-dependent
/// output. Tree shape is validated, but a foreign or absent record remains
/// unrelated rather than being rejected because of that metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputDerivationRecord {
    pub fingerprint: [u8; 4],
    pub path: DerivationPath,
    pub key: OutputDerivationKeyKind,
    taproot_leaf_hashes: u32,
    taproot_script_tree: TaprootTreeState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TaprootTreeState {
    Absent,
    Valid,
    Malformed,
}

impl OutputDerivationRecord {
    /// Whether this Taproot record names leaf hashes and therefore needs a
    /// script-tree/merkle proof that output ownership review does not perform.
    pub const fn has_taproot_leaf_hashes(&self) -> bool {
        self.taproot_leaf_hashes != 0
    }

    /// Whether the output map carries a Taproot script tree.
    pub const fn has_taproot_script_tree(&self) -> bool {
        !matches!(self.taproot_script_tree, TaprootTreeState::Absent)
    }

    /// Whether the carried Taproot script tree has a valid BIP-371 tuple shape.
    pub const fn has_valid_taproot_script_tree(&self) -> bool {
        matches!(self.taproot_script_tree, TaprootTreeState::Valid)
    }
}

fn invalid_output_derivation() -> ShlosiloError {
    ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)
}

fn parse_output_derivation_path(bytes: &[u8]) -> Option<DerivationPath> {
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    DerivationPath::from_flat(
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| u32::from_le_bytes(*chunk)),
    )
    .ok()
}

fn parse_output_derivation_record(key: &[u8], value: &[u8]) -> Option<OutputDerivationRecord> {
    match key.first() {
        Some(&0x02) => {
            if key.len() != 34 {
                return None;
            }
            let mut compressed = [0u8; 33];
            compressed.copy_from_slice(&key[1..34]);
            secp::point_from_compressed(&compressed).ok()?;
            if value.len() < 4 {
                return None;
            }
            let mut fingerprint = [0u8; 4];
            fingerprint.copy_from_slice(&value[..4]);
            let path = parse_output_derivation_path(&value[4..])?;
            Some(OutputDerivationRecord {
                fingerprint,
                path,
                key: OutputDerivationKeyKind::Compressed(compressed),
                taproot_leaf_hashes: 0,
                taproot_script_tree: TaprootTreeState::Absent,
            })
        }
        Some(&0x07) => {
            if key.len() != 33 {
                return None;
            }
            let mut x_only = [0u8; 32];
            x_only.copy_from_slice(&key[1..33]);
            let mut compressed = [0u8; 33];
            compressed[0] = 0x02;
            compressed[1..].copy_from_slice(&x_only);
            secp::point_from_compressed(&compressed).ok()?;

            let mut pos = 0usize;
            let hashes = decode_compact_size(value, &mut pos).ok()?;
            let leaf_hashes = u32::try_from(hashes).ok()?;
            let hash_bytes = usize::try_from(hashes).ok()?.checked_mul(32)?;
            take_bytes(value, &mut pos, hash_bytes).ok()?;
            let fingerprint_bytes = take_bytes(value, &mut pos, 4).ok()?;
            let mut fingerprint = [0u8; 4];
            fingerprint.copy_from_slice(fingerprint_bytes);
            let path = parse_output_derivation_path(value.get(pos..)?)?;
            Some(OutputDerivationRecord {
                fingerprint,
                path,
                key: OutputDerivationKeyKind::XOnly(x_only),
                taproot_leaf_hashes: leaf_hashes,
                taproot_script_tree: TaprootTreeState::Absent,
            })
        }
        _ => None,
    }
}

fn get_output_tap_internal_key(output_map: KvMap<'_>) -> Result<Option<[u8; 32]>> {
    let mut chosen = None;
    for kv in output_map.iter() {
        if kv.key.first() != Some(&output_type::TAP_INTERNAL_KEY) {
            continue;
        }
        if kv.key.len() != 1 || kv.value.len() != 32 || chosen.is_some() {
            return Err(invalid_output_derivation());
        }
        let mut x = [0u8; 32];
        x.copy_from_slice(kv.value);
        chosen = Some(x);
    }
    Ok(chosen)
}

/// Validate the BIP-371 output Taproot tuple shape without reconstructing the
/// tree: one or more `{depth, leaf_version, script_len, script}` tuples in DFS
/// order. The fixed depth-slot table follows the deepest pending node and proves
/// that the depths describe one full binary tree. Ownership review still
/// refuses every tree because it does not prove the merkle-dependent output key
/// here.
fn validate_taproot_script_tree(value: &[u8]) -> Option<()> {
    const MAX_DEPTH: usize = 128;

    let mut slots = [0usize; MAX_DEPTH];
    slots[0] = 1;
    let mut pos = 0usize;
    let mut leaves = 0usize;
    while pos < value.len() {
        let depth = usize::from(*value.get(pos)?);
        pos += 1;
        if depth >= slots.len() {
            return None;
        }
        let _leaf_version = *value.get(pos)?;
        pos += 1;
        let script_len = decode_compact_size(value, &mut pos).ok()?;
        let script_len = usize::try_from(script_len).ok()?;
        take_bytes(value, &mut pos, script_len).ok()?;

        // A leaf may only consume the deepest pending slot. If it is deeper,
        // expand internal nodes along the way until that depth is reached.
        let mut pending = (0..slots.len())
            .rev()
            .find(|&candidate| slots[candidate] > 0)?;
        if pending > depth {
            return None;
        }
        while pending < depth {
            slots[pending] -= 1;
            slots[pending + 1] = slots[pending + 1].checked_add(2)?;
            pending += 1;
        }

        // Every leaf consumes one slot at its own depth.
        let slot = slots.get_mut(depth)?;
        if *slot == 0 {
            return None;
        }
        *slot -= 1;
        leaves += 1;
    }
    (leaves > 0 && slots.iter().all(|&pending| pending == 0)).then_some(())
}

fn get_output_tap_script_tree(output_map: KvMap<'_>) -> TaprootTreeState {
    let mut state = TaprootTreeState::Absent;
    for kv in output_map.iter() {
        if kv.key.first() != Some(&output_type::TAP_TREE) {
            continue;
        }
        let valid = kv.key.len() == 1 && validate_taproot_script_tree(kv.value).is_some();
        state = match state {
            TaprootTreeState::Absent if valid => TaprootTreeState::Valid,
            _ => TaprootTreeState::Malformed,
        };
    }
    state
}

/// Read the single canonical derivation record that can prove ownership of an
/// output script.
///
/// Normal records must be exactly `0x02 || 33-byte compressed pubkey`; Taproot
/// records must be exactly `0x07 || 32-byte x-only pubkey`. Every record present
/// must parse, and more than one record is ambiguous for the single-key script
/// forms supported by review. A declared Taproot internal key deliberately
/// selects the keypath record, matching the input-side selection rule. Taproot
/// tree shape is recorded on the result; callers decide whether an unsupported
/// tree matters after applying the fingerprint hint, so foreign or absent
/// records are not rejected because of unrelated tree metadata.
pub fn get_output_derivation(output_map: KvMap<'_>) -> Result<Option<OutputDerivationRecord>> {
    let mut chosen: Option<OutputDerivationRecord> = None;
    for kv in output_map.iter() {
        if !matches!(kv.key.first(), Some(&0x02) | Some(&0x07)) {
            continue;
        }
        let parsed = parse_output_derivation_record(kv.key, kv.value)
            .ok_or_else(invalid_output_derivation)?;
        if chosen.is_some() {
            return Err(invalid_output_derivation());
        }
        chosen = Some(parsed);
    }
    let Some(mut record) = chosen else {
        return Ok(None);
    };

    let declared_internal = get_output_tap_internal_key(output_map)?;
    match (record.key, declared_internal) {
        (OutputDerivationKeyKind::XOnly(x), Some(internal)) if x != internal => {
            return Err(invalid_output_derivation());
        }
        (OutputDerivationKeyKind::Compressed(_), Some(_)) => {
            return Err(invalid_output_derivation());
        }
        _ => {}
    }
    record.taproot_script_tree = get_output_tap_script_tree(output_map);
    Ok(Some(record))
}

/// Read the taproot derivation (0x16) from an OUTPUT map.
///
/// Same record layout as the input side (the field number is shared), exposed
/// under an output-map name so call sites do not read as if they were looking at
/// an input.
pub fn get_output_tap_bip32_derivation(
    output_map: KvMap<'_>,
) -> Result<Option<([u8; 4], TapDerivationPath)>> {
    // Same field number on both faces (BIP-371 reuses 0x16), but named per side so
    // a reader can tell which map it belongs to.
    scan_tap_derivation(output_map, output_type::TAP_BIP32_DERIVATION)
}

/// Read `PSBT_IN_TAP_BIP32_DERIVATION` (0x16) from an input map:
/// value = `<compact_size num_hashes> <32-byte leaf hashes…> <fingerprint (4)> <path (u32 LE each)>`.
///
/// Returns the master fingerprint and the path as a caller-visible element list.
/// The tap-flavoured record is NOT the plain `0x06` one: it starts with the leaf
/// hash count, so parsing it with the plain reader would read the count byte as
/// part of the fingerprint.
pub fn get_tap_bip32_derivation(
    input_map: KvMap<'_>,
) -> Result<Option<([u8; 4], TapDerivationPath)>> {
    scan_tap_derivation(input_map, input_type::TAP_BIP32_DERIVATION)
}

/// Shared scanner for the taproot derivation record (`field` = 0x16 on both faces).
/// Parse one `0x16` record: `value = <compact_size n> <n×32 leaf hashes> <fp(4)> <path u32 LE…>`,
/// `key = type || x-only pubkey`.
fn parse_tap_derivation_record(key: &[u8], value: &[u8]) -> Option<([u8; 4], TapDerivationPath)> {
    let mut pos = 0usize;
    let hashes = decode_compact_size(value, &mut pos).ok()? as usize;
    // skip the leaf hashes: they only matter for scriptpath spends
    pos = pos.checked_add(hashes.checked_mul(32)?)?;
    let rest = take_bytes(value, &mut pos, 4).ok()?;
    let mut fp = [0u8; 4];
    fp.copy_from_slice(rest);
    let body = value.get(pos..)?;
    if body.len() % 4 != 0 {
        return None;
    }
    let depth = body.len() / 4;
    if depth > crate::derivation::path::MAX_DEPTH {
        return None;
    }
    let mut path = TapDerivationPath {
        depth: depth as u8,
        elements: [0u32; crate::derivation::path::MAX_DEPTH],
        key_x: [0u8; 32],
    };
    for (i, chunk) in body.as_chunks::<4>().0.iter().enumerate() {
        path.elements[i] = u32::from_le_bytes(*chunk);
    }
    // the record's key payload is the x-only public key the path belongs to
    path.key_x.copy_from_slice(&key[1..33]);
    Some((fp, path))
}

/// Scan every `0x16` record in the map and pick the keypath one.
///
/// F-6 (external audit 2026-11-19): this used to take the **first** shape-matching record, so a
/// valid first record hid every later one, and a malformed first record made the whole lookup
/// report "absent" — the signer then read a declaration it never validated. BIP-371 legitimately
/// puts several records here (the keypath key *and* every script leaf key), so the fix is a
/// selection, not a blanket rejection:
///
/// - every record must parse; one malformed record refuses the lookup (`Err`);
/// - if the map declares `TAP_INTERNAL_KEY`, the record whose x-only key equals it is the
///   keypath record;
/// - with no such declaration the lookup only answers when there is exactly one record
///   (otherwise "which one did you mean" has no answer we could defend).
fn scan_tap_derivation(map: KvMap<'_>, field: u8) -> Result<Option<([u8; 4], TapDerivationPath)>> {
    let declared_internal = get_tap_internal_key(map)?;
    let mut chosen: Option<([u8; 4], TapDerivationPath)> = None;
    let mut count = 0usize;
    for kv in map
        .iter()
        .filter(|kv| kv.key.len() == 33 && kv.key[0] == field)
    {
        count += 1;
        let parsed = parse_tap_derivation_record(kv.key, kv.value)
            .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        if let Some(internal) = declared_internal {
            if parsed.1.key_x == internal {
                if chosen.is_some() {
                    // two records claim the declared internal key
                    return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
                }
                chosen = Some(parsed);
            }
        } else if chosen.is_none() {
            chosen = Some(parsed);
        }
    }
    if count == 0 {
        return Ok(None);
    }
    if declared_internal.is_none() && count > 1 {
        // Ambiguous without a declared internal key: refuse instead of picking by map order.
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    if declared_internal.is_some() && chosen.is_none() {
        // Records exist but none belongs to the declared internal key.
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    Ok(chosen)
}

/// A taproot derivation record: master fingerprint + path + the x-only key it names.
#[derive(Clone, Copy, Debug)]
pub struct TapDerivationPath {
    pub depth: u8,
    pub elements: [u32; crate::derivation::path::MAX_DEPTH],
    /// x-only public key carried in the record's key bytes
    pub key_x: [u8; 32],
}

/// Sign PSBT P2TR input (BIP-371 scriptpath).
/// Caller provides Schnorr signature for a specific leaf.
/// Injects PSBT_IN_TAP_SCRIPT_SIG (0x14) with key = [0x14 || leaf_hash (32 bytes)].
pub fn sign_psbt_p2tr_scriptpath(
    psbt: &mut Psbt,
    sign_input: &PsbtP2TRScriptPathSignInput,
) -> Result<()> {
    let input_idx = sign_input.input_index;
    if input_idx >= psbt.unsigned_tx.inputs.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }

    // Verify scriptPubKey is P2TR. WITNESS_UTXO value = CTxOut format.
    // Audit #5 open-01: utxo retrieval with prev_out binding (txid verification on the NON_WITNESS_UTXO path)
    let prev_out = psbt.unsigned_tx.inputs[input_idx].prev_out.clone();
    let (_amount, spk) = get_utxo_any(psbt.input_map(input_idx), &prev_out)
        .ok_or(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    if decode_p2tr_script_pubkey(crate::types::wire_bytes::wire_slice(&spk)).is_err() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }

    // Inject TAP_SCRIPT_SIG (0x14), BIP-371 shape:
    //   key   = 0x14 || xonly_pubkey (32) || leaf_hash (32)   → 65 bytes
    //   value = sig (64) for SIGHASH_DEFAULT, sig || hash_type (65) otherwise
    //
    // F-17 (external audit 2026-11-19): the key used to be `0x14 || leaf_hash` (33 bytes), which
    // is not a BIP-371 key at all and made two leaf signers under one leaf indistinguishable;
    // the value was always 65 bytes, i.e. SIGHASH_DEFAULT carried a bogus zero suffix.
    let mut key = [0u8; 65];
    key[0] = input_type::TAP_SCRIPT_SIG;
    key[1..33].copy_from_slice(&sign_input.signing_pubkey_x);
    key[33..65].copy_from_slice(&sign_input.leaf_hash);

    let with_type = sign_input.sighash_type != 0x00;
    let mut value = [0u8; 65];
    value[..64].copy_from_slice(&sign_input.schnorr_sig);
    if with_type {
        value[64] = sign_input.sighash_type;
    }
    let value_len = if with_type { 65 } else { 64 };
    psbt.set_input_kv(input_idx, &key, &value[..value_len])?;
    Ok(())
}

/// Decode P2TR scriptPubKey: returns x-only output key (32 bytes)
pub fn decode_p2tr_script_pubkey(script_pubkey: &[u8]) -> Result<[u8; 32]> {
    if script_pubkey.len() != 34 || script_pubkey[0] != 0x51 || script_pubkey[1] != 0x20 {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let mut x = [0u8; 32];
    x.copy_from_slice(&script_pubkey[2..]);
    Ok(x)
}

/// Parse a BIP-174 WITNESS_UTXO value: CTxOut format
/// `<amount (8B LE)> <compact_size spk_len> <scriptPubKey>`
///
/// **Note**: v9.9 once implemented this wrongly as direct concatenation of `amount || spk` (missing the varint length prefix);
/// a real keystone PSBT caught this bug.
///
/// P0-01 hardening (2026-09-01 audit #4): `spk_len` is validated against the budget via
/// decode_compact_size + taken via take_bytes checked_add — the original bare
/// `pos + spk_len` addition overflows and panics on `amount || 0xff || u64::MAX`
/// input (on device = malicious QR DoS).
pub fn decode_witness_utxo<'a>(
    value: &'a [u8],
) -> Result<(u64, crate::types::wire_bytes::WireBytes<'a>)> {
    if value.len() < 8 {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let amount = u64::from_le_bytes(
        value[..8]
            .try_into()
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?,
    );
    let mut pos = 8;
    let spk_len = decode_compact_size(value, &mut pos)? as usize;
    let spk = take_bytes(value, &mut pos, spk_len)?;
    // Audit #5 P0-02: exact-consumption — the CTxOut value must be consumed exactly,
    // trailing bytes = non-canonical encoding (tests previously wrongly defined it as "should be accepted")
    if pos != value.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    Ok((amount, crate::types::wire_bytes::wire_from(spk)))
}

/// Audit #5 open-01: parse the full transaction of NON_WITNESS_UTXO per BIP-174 semantics:
/// (1) deserialize the full tx (legacy format, no witness — PSBT stores the non-witness serialization)
/// (2) compute txid = dsha256(serialized) (3) compare with OutPoint.txid
/// (4) take CTxOut indexed by vout. Any step failing → None (refuse to sign that input).
/// Spent output of a `NON_WITNESS_UTXO` (0x00) full transaction, zero-heap.
///
/// BIP-174 puts the **whole previous transaction in network serialization** in
/// this field — and a real wallet's funding transaction is usually a segwit
/// spend, so the serialization carries the marker/flag and a witness stack. Two
/// consequences the old implementation got wrong:
///
/// - it parsed with the PSBT unsigned-tx reader (legacy only), so any segwit
///   funding transaction was rejected — which is why only 0x01 inputs ever
///   worked, and why legacy P2PKH inputs (which have no witness and therefore
///   no 0x01 UTXO from a compliant wallet) could not be signed at all;
/// - it built and re-serialized a whole `Transaction` to recompute the txid,
///   which is an alloc-face operation (the device face returned `None`).
///
/// This walker streams the non-witness parts into SHA-256 (that is exactly the
/// txid preimage: version, inputs, outputs, locktime — witness excluded) while
/// recording the `vout`-th output's spans, and validates the txid against the
/// input's prevout. No allocation, no temporary transaction.
fn non_witness_utxo_out<'a>(full_tx: &'a [u8], prev_out: &OutPoint) -> Option<(u64, &'a [u8])> {
    use sha2::Digest as _;

    if full_tx.len() < 10 {
        return None;
    }
    let mut pos = 0usize;
    let mut hasher = sha2::Sha256::new();

    // version
    let version = take_bytes(full_tx, &mut pos, 4).ok()?;
    hasher.update(version);

    // optional segwit marker/flag (0x00 0x01) — not part of the txid
    let segwit = full_tx.get(4) == Some(&0x00) && full_tx.get(5) == Some(&0x01);
    if segwit {
        pos = 6;
    }

    // inputs — the compact-size count is part of the txid preimage too
    let count_start = pos;
    let n_in = decode_compact_size(full_tx, &mut pos).ok()?;
    hasher.update(&full_tx[count_start..pos]);
    if !count_physically_feasible(n_in as usize, full_tx.len().saturating_sub(pos), 41) {
        return None;
    }
    for _ in 0..n_in {
        let start = pos;
        take_bytes(full_tx, &mut pos, 36).ok()?; // outpoint
        let script_len = decode_compact_size(full_tx, &mut pos).ok()? as usize;
        take_bytes(full_tx, &mut pos, script_len).ok()?;
        take_bytes(full_tx, &mut pos, 4).ok()?; // sequence
        hasher.update(&full_tx[start..pos]);
    }

    // outputs — record the requested one (count is part of the preimage)
    let count_start = pos;
    let n_out = decode_compact_size(full_tx, &mut pos).ok()?;
    hasher.update(&full_tx[count_start..pos]);
    if prev_out.vout as u64 >= n_out {
        return None;
    }
    let mut hit: Option<(u64, &[u8])> = None;
    for i in 0..n_out {
        let start = pos;
        let value_bytes = take_bytes(full_tx, &mut pos, 8).ok()?;
        let script_len = decode_compact_size(full_tx, &mut pos).ok()? as usize;
        let script = take_bytes(full_tx, &mut pos, script_len).ok()?;
        hasher.update(&full_tx[start..pos]);
        if i == prev_out.vout as u64 {
            let mut v = [0u8; 8];
            v.copy_from_slice(value_bytes);
            hit = Some((u64::from_le_bytes(v), script));
        }
    }

    // Witness section: BIP-144 serializes every input's witness stack here —
    // AFTER all outputs and before the locktime — and none of it is part of the
    // txid preimage. (Getting this order wrong makes the walker read an output
    // value as a witness item count and bail out.)
    if segwit {
        for _ in 0..n_in {
            let items = decode_compact_size(full_tx, &mut pos).ok()?;
            if items > full_tx.len() as u64 {
                return None;
            }
            for _ in 0..items {
                let len = decode_compact_size(full_tx, &mut pos).ok()? as usize;
                take_bytes(full_tx, &mut pos, len).ok()?;
            }
        }
    }

    // locktime
    let locktime = take_bytes(full_tx, &mut pos, 4).ok()?;
    hasher.update(locktime);

    if pos != full_tx.len() {
        return None; // trailing bytes: not this transaction's serialization
    }

    // txid binding — a full tx claiming a UTXO that is not its own is refused
    let once = hasher.finalize();
    let txid: [u8; 32] = sha2::Sha256::digest(once).into();
    if txid != prev_out.txid {
        return None;
    }

    hit
}

/// The spent output for a **legacy** input: `PSBT_IN_NON_WITNESS_UTXO` only, bound to this
/// input's `prev_out` (txid + vout).
///
/// BTC-1 (external audit 2026-11-19): legacy signing went through `get_utxo_any`, which
/// prefers `WITNESS_UTXO` — a bare `CTxOut` with nothing tying it to the outpoint it claims
/// to be. BIP-174 requires a legacy input to carry the full previous transaction, and only
/// that form lets us check the amount really belongs to the spent outpoint; with the loose
/// getter a request could state any amount and the fee the operator approves would come
/// from an unverified number. Absent or non-binding `NON_WITNESS_UTXO` answers `None`.
pub fn get_utxo_non_witness<'a>(
    input_map: KvMap<'a>,
    prev_out: &OutPoint,
) -> Option<(u64, crate::types::wire_bytes::WireBytes<'a>)> {
    let full_tx = input_map.get(&[input_type::NON_WITNESS_UTXO])?;
    let (value, script) = non_witness_utxo_out(full_tx, prev_out)?;
    Some((value, crate::types::wire_bytes::wire_from(script)))
}

/// Get the spent output (value, spk) from an input map's WITNESS_UTXO field
pub fn get_witness_utxo<'a>(
    input_map: KvMap<'a>,
) -> Option<(u64, crate::types::wire_bytes::WireBytes<'a>)> {
    let value = input_map.get(&[input_type::WITNESS_UTXO])?;
    decode_witness_utxo(value).ok()
}

/// The provenance and consistency of the spent-output evidence for one input.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UtxoEvidence {
    /// A full NON_WITNESS_UTXO was parsed and bound to the input's outpoint.
    VerifiedNonWitness,
    /// Only a decodable WITNESS_UTXO declaration is available.
    DeclaredWitness,
    /// Both fields are present but malformed or disagree on amount/script.
    Conflict,
    /// No usable UTXO evidence is available.
    Missing,
}

/// Resolve the spent output and classify the evidence behind it.
///
/// When both UTXO fields are present, both are parsed and the full transaction
/// is bound to `prev_out`; the amount and script must then match exactly. A
/// malformed or disagreeing pair is a conflict, never a reason to prefer the
/// witness declaration. The resolver is allocation-free and is shared by
/// review and signing so the two boundaries cannot drift.
pub(crate) fn resolve_utxo<'a>(
    input_map: KvMap<'a>,
    prev_out: &OutPoint,
) -> (
    UtxoEvidence,
    Option<(u64, crate::types::wire_bytes::WireBytes<'a>)>,
) {
    let full_tx = input_map.get(&[input_type::NON_WITNESS_UTXO]);
    let witness_utxo = input_map.get(&[input_type::WITNESS_UTXO]);
    match (full_tx, witness_utxo) {
        (Some(full_tx), Some(witness_utxo)) => {
            let (Some((full_amount, full_script)), Ok((witness_amount, witness_script))) = (
                non_witness_utxo_out(full_tx, prev_out),
                decode_witness_utxo(witness_utxo),
            ) else {
                return (UtxoEvidence::Conflict, None);
            };
            if full_amount == witness_amount
                && full_script == crate::types::wire_bytes::wire_slice(&witness_script)
            {
                (
                    UtxoEvidence::VerifiedNonWitness,
                    Some((
                        full_amount,
                        crate::types::wire_bytes::wire_from(full_script),
                    )),
                )
            } else {
                (UtxoEvidence::Conflict, None)
            }
        }
        (Some(full_tx), None) => match non_witness_utxo_out(full_tx, prev_out) {
            Some((amount, script)) => (
                UtxoEvidence::VerifiedNonWitness,
                Some((amount, crate::types::wire_bytes::wire_from(script))),
            ),
            None => (UtxoEvidence::Missing, None),
        },
        (None, Some(witness_utxo)) => match decode_witness_utxo(witness_utxo) {
            Ok((amount, script)) => (UtxoEvidence::DeclaredWitness, Some((amount, script))),
            Err(_) => (UtxoEvidence::Missing, None),
        },
        (None, None) => (UtxoEvidence::Missing, None),
    }
}

/// Classify the spent-output evidence for one input without allocating.
pub fn utxo_evidence(input_map: KvMap<'_>, prev_out: &OutPoint) -> UtxoEvidence {
    resolve_utxo(input_map, prev_out).0
}

/// Where the signer got an input's amount from, and whether anything ties that amount to the
/// outpoint it is supposed to describe.
///
/// BTC-1 follow-up (external audit 2026-11-19): `WITNESS_UTXO` is, by BIP-174 construction, the
/// coordinator's *claim* - the device has no previous transaction to hash against, so the amount is
/// unverifiable. `NON_WITNESS_UTXO` carries the full previous transaction and is checked against
/// `prev_out` (txid + vout), so that amount is verified. Conflating the two let the review page
/// print a fee that looked authoritative while its input side was only declared.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AmountBinding {
    /// The amount was checked against the outpoint it belongs to (NON_WITNESS_UTXO path).
    Verified,
    /// The amount is the coordinator's declaration; nothing binds it to the outpoint.
    Declared,
}

/// [`get_utxo_any`] plus where the amount came from.
pub fn get_utxo_any_bound<'a>(
    input_map: KvMap<'a>,
    prev_out: &OutPoint,
) -> Option<(u64, crate::types::wire_bytes::WireBytes<'a>, AmountBinding)> {
    let (evidence, utxo) = resolve_utxo(input_map, prev_out);
    let binding = match evidence {
        UtxoEvidence::VerifiedNonWitness => AmountBinding::Verified,
        UtxoEvidence::DeclaredWitness => AmountBinding::Declared,
        UtxoEvidence::Conflict | UtxoEvidence::Missing => return None,
    };
    utxo.map(|(amount, script)| (amount, script, binding))
}

pub fn get_utxo_any<'a>(
    input_map: KvMap<'a>,
    prev_out: &OutPoint,
) -> Option<(u64, crate::types::wire_bytes::WireBytes<'a>)> {
    get_utxo_any_bound(input_map, prev_out).map(|(value, script, _binding)| (value, script))
}

/// Get TAP_INTERNAL_KEY from input map (BIP-371 0x17)
/// F-16 (external audit 2026-11-19): `Ok(None)` means the record is genuinely absent;
/// `Err` means it is present but malformed. Collapsing both into `None` let a malformed
/// declaration read as "no declaration", and the signer then skipped its consistency check
/// against it.
pub fn get_tap_internal_key(input_map: KvMap<'_>) -> Result<Option<[u8; 32]>> {
    let Some(kv) = input_map
        .iter()
        .find(|kv| kv.key == [input_type::TAP_INTERNAL_KEY])
    else {
        return Ok(None);
    };
    if kv.value.len() != 32 {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let mut x = [0u8; 32];
    x.copy_from_slice(kv.value);
    Ok(Some(x))
}

/// Set TAP_INTERNAL_KEY in input map
#[cfg(any(feature = "alloc-fallback", test))]
pub fn set_tap_internal_key(
    input_map: &mut Vec<KeyValue<'_>>,
    internal_key_x: &[u8; 32],
) -> Result<()> {
    let key = vec![input_type::TAP_INTERNAL_KEY];
    input_map.retain(|kv| kv.key != key);
    input_map.push(KeyValue {
        key: key.into(),
        value: internal_key_x.to_vec().into(),
    });
    Ok(())
}

/// Get TAP_MERKLE_ROOT from input map (BIP-371 0x18)
/// F-16 (external audit 2026-11-19): `Ok(None)` means the record is genuinely absent;
/// `Err` means it is present but malformed. Collapsing both into `None` let a malformed
/// declaration read as "no declaration", and the signer then skipped its consistency check
/// against it.
pub fn get_tap_merkle_root(input_map: KvMap<'_>) -> Result<Option<[u8; 32]>> {
    let Some(kv) = input_map
        .iter()
        .find(|kv| kv.key == [input_type::TAP_MERKLE_ROOT])
    else {
        return Ok(None);
    };
    if kv.value.len() != 32 {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let mut x = [0u8; 32];
    x.copy_from_slice(kv.value);
    Ok(Some(x))
}

/// Check if input is P2TR (has P2TR witness UTXO and TAP_INTERNAL_KEY set)
/// WITNESS_UTXO value = CTxOut: amount(8 LE) || varint(spk_len) || scriptPubKey
#[cfg(any(feature = "alloc-fallback", test))]
pub fn is_p2tr_input(input_map: KvMap<'_>) -> bool {
    // A malformed TAP_INTERNAL_KEY declaration is not "an internal key we know" (F-16): the
    // predicate answers false, while the signing path above refuses with an error.
    if !matches!(get_tap_internal_key(input_map), Ok(Some(_))) {
        return false;
    }
    get_witness_utxo(input_map)
        .map(|(_amount, spk)| {
            decode_p2tr_script_pubkey(crate::types::wire_bytes::wire_slice(&spk)).is_ok()
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {

    fn taproot_tree_with_depths(depths: &[u8]) -> alloc::vec::Vec<u8> {
        let mut value = alloc::vec::Vec::new();
        for &depth in depths {
            value.extend_from_slice(&[depth, 0xc0, 0x01, 0x51]);
        }
        value
    }

    #[test]
    fn taproot_script_tree_accepts_complete_dfs_depth_sequences() {
        for depths in [&[0u8][..], &[1, 1], &[1, 2, 2], &[2, 2, 1]] {
            assert!(
                super::validate_taproot_script_tree(&taproot_tree_with_depths(depths)).is_some(),
                "complete DFS depth sequence must be valid: {depths:?}"
            );
        }
    }

    #[test]
    fn taproot_script_tree_rejects_impossible_dfs_depth_sequences() {
        for depths in [&[0u8, 1, 1, 1][..], &[1, 2], &[2, 2, 2, 2, 2, 1], &[1, 0]] {
            assert!(
                super::validate_taproot_script_tree(&taproot_tree_with_depths(depths)).is_none(),
                "impossible DFS depth sequence must be refused: {depths:?}"
            );
        }
        assert!(
            super::validate_taproot_script_tree(&taproot_tree_with_depths(&[128])).is_none(),
            "depth at the fixed-slot bound must be refused"
        );
    }

    #[test]
    fn duplicate_output_tap_internal_key_is_refused() {
        use crate::types::wire_bytes::WireBytes;

        let key = WireBytes::from(&[output_type::TAP_INTERNAL_KEY][..]);
        let value = WireBytes::from(&[0x11u8; 32][..]);
        let records = [
            KeyValue {
                key: key.clone(),
                value: value.clone(),
            },
            KeyValue { key, value },
        ];
        let error = super::get_output_tap_internal_key(KvMap::from_slice(&records))
            .expect_err("duplicate TAP_INTERNAL_KEY declarations must be ambiguous");
        assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
    }

    /// F-6 (external audit 2026-11-19): the taproot derivation lookup used to take the first
    /// shape-matching record. BIP-371 legitimately carries several (keypath key + every leaf
    /// key), so with two records the answer must be chosen deliberately — by the declared
    /// internal key — and an ambiguous or malformed map must refuse instead of guessing.
    #[test]
    fn tap_derivation_selection_is_deliberate() {
        use crate::chain::btc::psbt::{get_tap_bip32_derivation, set_tap_internal_key};

        // value = compact_size(0 leaf hashes) || fp(4) || path(2 × u32 LE)
        let record_value = |fp: [u8; 4], chain: u32| {
            let mut v = alloc::vec![0u8]; // zero leaf hashes
            v.extend_from_slice(&fp);
            v.extend_from_slice(&0x8000_0056u32.to_le_bytes()); // 86'
            v.extend_from_slice(&chain.to_le_bytes());
            v
        };
        let rec = |key_x: u8, value: Vec<u8>| KeyValue {
            key: {
                let mut k = alloc::vec![input_type::TAP_BIP32_DERIVATION];
                k.extend_from_slice(&[key_x; 32]);
                k.into()
            },
            value: value.into(),
        };

        // Two records, no declared internal key → ambiguous, refused.
        let two = alloc::vec![
            rec(0x11, record_value([1, 2, 3, 4], 0)),
            rec(0x22, record_value([1, 2, 3, 4], 1)),
        ];
        assert!(
            get_tap_bip32_derivation(KvMap::from_slice(&two)).is_err(),
            "two records without a declared internal key must not be resolved by map order"
        );

        // Declare which one is the keypath key → selected deliberately.
        let mut with_decl = two.clone();
        set_tap_internal_key(&mut with_decl, &[0x22; 32]).unwrap();
        let (fp, chosen) = get_tap_bip32_derivation(KvMap::from_slice(&with_decl))
            .unwrap()
            .expect("declared record");
        assert_eq!(fp, [1, 2, 3, 4]);
        assert_eq!(chosen.key_x, [0x22; 32], "the declared key wins");
        assert_eq!(chosen.elements[1] & 0x7fff_ffff, 1, "its own path");

        // A malformed record next to a good one refuses the whole lookup.
        let mut bad_value = alloc::vec![0u8];
        bad_value.extend_from_slice(&[1, 2, 3, 4]);
        bad_value.push(0xff); // path not a whole number of u32s
        let with_bad = alloc::vec![
            rec(0x33, record_value([9, 9, 9, 9], 0)),
            rec(0x44, bad_value),
        ];
        assert!(
            get_tap_bip32_derivation(KvMap::from_slice(&with_bad)).is_err(),
            "one malformed record must refuse the lookup"
        );
    }

    /// F-13 (external audit 2026-11-19): the per-field caps bound one length field, not the
    /// container. The whole wire is budgeted at the parse entry, so an oversized PSBT is
    /// refused before any map is walked.
    #[test]
    fn container_over_budget_is_refused() {
        let mut bytes = alloc::vec![0u8; (PSBT_WIRE_MAX_LEN as usize) + 1];
        bytes[..5].copy_from_slice(&PSBT_MAGIC);
        let err = match parse_psbt(&bytes) {
            Ok(_) => panic!("oversized container must be refused"),
            Err(e) => e,
        };
        assert_eq!(err.kind, ShlosiloErrorKind::EncodingInvalidFormat);

        // Control: the budget itself is not off by one (magic present, map empty → parses the
        // global map as missing and fails on that, not on the budget).
        let mut at_limit = alloc::vec![0u8; PSBT_WIRE_MAX_LEN as usize];
        at_limit[..5].copy_from_slice(&PSBT_MAGIC);
        assert!(parse_psbt(&at_limit).is_err(), "no global map at all");
    }

    /// F-15 (external audit 2026-11-19): a BIP-174 unsigned transaction carries EMPTY
    /// scriptSigs; signatures live in the per-input maps. This parser used to accept a
    /// non-empty one.
    #[test]
    fn unsigned_tx_with_non_empty_script_sig_is_refused() {
        // version(4) ‖ input_count(1) ‖ txid(32) ‖ vout(4) ‖ script_len(1)=1 ‖ 0x51 ‖ seq(4)
        //          ‖ output_count(1)=0 ‖ locktime(4)
        let mut tx = alloc::vec::Vec::new();
        tx.extend_from_slice(&2i32.to_le_bytes());
        tx.push(1);
        tx.extend_from_slice(&[0x11; 32]);
        tx.extend_from_slice(&0u32.to_le_bytes());
        tx.push(1); // scriptSig length = 1
        tx.push(0x51);
        tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        tx.push(0); // no outputs
        tx.extend_from_slice(&0u32.to_le_bytes());
        assert!(
            deserialize_unsigned_tx(&tx).is_err(),
            "non-empty scriptSig must be refused"
        );

        // Same shape with an empty scriptSig parses.
        let mut ok = tx.clone();
        ok.remove(5 + 32 + 4); // drop the 0x51 byte
        ok[5 + 32 + 4] = 0; // script length 0
        assert!(deserialize_unsigned_tx(&ok).is_ok());
    }

    /// F-5 (external audit 2026-11-19): the ECDSA entries only implement SIGHASH_ALL. A PSBT
    /// that declares another mode must be refused, not silently signed as ALL — the review page
    /// shows the declared mode, so an ALL signature would commit to something the operator was
    /// never shown.
    #[test]
    fn ecdsa_entries_refuse_a_declared_sighash_other_than_all() {
        let mut private_key = [0u8; 32];
        private_key[31] = 1;
        let sk = crate::curve_primitive::secp256k1::scalar_from_bytes(&private_key).unwrap();
        let pk = crate::curve_primitive::secp256k1::point_to_compressed(
            &crate::curve_primitive::secp256k1::base_mul(&sk),
        );
        let h = crate::encoding::sha256::hash(&pk).unwrap();
        let mut pk_hash = [0u8; 20];
        pk_hash.copy_from_slice(&crate::encoding::ripemd160::hash(&h).unwrap());
        let spk = crate::chain::btc::p2pkh::p2pkh_script_code(&pk_hash);
        let (prev_out, prev_tx) = legacy_prevout(100_000, &spk, 90_000);

        let build = |sighash: Option<u8>| {
            let mut map = alloc::vec![KeyValue {
                key: alloc::vec![input_type::NON_WITNESS_UTXO].into(),
                value: prev_tx.clone().into(),
            }];
            if let Some(t) = sighash {
                map.push(KeyValue {
                    key: alloc::vec![input_type::SIGHASH_TYPE].into(),
                    // BIP-174: the value is a 4-byte little-endian unsigned integer.
                    value: u32::from(t).to_le_bytes().to_vec().into(),
                });
            }
            psbt_from_maps_leaky(
                Transaction {
                    version: 1,
                    inputs: bt_vec![TxIn {
                        prev_out: prev_out.clone(),
                        script_sig: vec![].into(),
                        sequence: 0xffffffff,
                        witness: vec![],
                    }],
                    outputs: bt_vec![TxOut {
                        value: 90_000,
                        script_pubkey: spk.to_vec().into(),
                    }],
                    lock_time: 0,
                },
                &[map],
                &[Vec::new()],
            )
        };

        for declared in [0x02u8, 0x03, 0x81, 0x82, 0x83, 0x00] {
            let mut psbt = build(Some(declared));
            let mut key_bytes = private_key;
            let err = sign_psbt_p2pkh(
                &mut psbt,
                &PsbtP2PKHSignInput {
                    input_index: 0,
                    private_key: &SecretBytes::take(&mut key_bytes),
                    pubkey_hash: pk_hash,
                },
            )
            .unwrap_err();
            assert_eq!(
                err.kind,
                ShlosiloErrorKind::EncodingInvalidFormat,
                "declared sighash 0x{declared:02x} must be refused, not signed as ALL"
            );
        }

        // Control: ALL (0x01) and absent both sign.
        for declared in [Some(1u8), None] {
            let mut psbt = build(declared);
            let mut key_bytes = private_key;
            sign_psbt_p2pkh(
                &mut psbt,
                &PsbtP2PKHSignInput {
                    input_index: 0,
                    private_key: &SecretBytes::take(&mut key_bytes),
                    pubkey_hash: pk_hash,
                },
            )
            .expect("ALL (or absent) must sign");
        }
    }

    /// F-14 (external audit 2026-11-19): the writer emitted exactly one global entry
    /// (UNSIGNED_TX) and terminated, so a signed PSBT silently lost every other global record.
    ///
    /// The real Sparrow regtest fixture proves the impact: its global map carries UNSIGNED_TX
    /// **and** the wallet's global xpub (BIP-174 key type 0x01). Before the fix the xpub was
    /// dropped on the way out, so the wallet could not match the returned transaction to its
    /// account. This compares the parsed global map against the map re-parsed from our output.
    #[test]
    fn global_map_entries_survive_the_round_trip() {
        const FIXTURE: &[u8] = include_bytes!("../../../tests/fixtures/sparrow_signet_12k.psbt");

        let mut arena = alloc::vec![0u8; PSBT_TEST_ARENA];
        let mut recs = alloc::vec![KvRec::EMPTY; PSBT_TEST_RECS];
        let parsed = parse_psbt_into(FIXTURE, &mut arena, &mut recs).expect("parse fixture");
        let before: alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)> = parsed
            .global_map()
            .iter()
            .map(|kv| (kv.key.to_vec(), kv.value.to_vec()))
            .collect();
        assert_eq!(
            before.len(),
            2,
            "fixture must carry UNSIGNED_TX + global xpub"
        );
        assert_eq!(before[1].0[0], 0x01, "second global record is the xpub");

        let out = serialize_psbt(&parsed).expect("fits");
        let mut arena2 = alloc::vec![0u8; PSBT_TEST_ARENA];
        let mut recs2 = alloc::vec![KvRec::EMPTY; PSBT_TEST_RECS];
        let reparsed = parse_psbt_into(&out, &mut arena2, &mut recs2).expect("reparse");
        let after: alloc::vec::Vec<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)> = reparsed
            .global_map()
            .iter()
            .map(|kv| (kv.key.to_vec(), kv.value.to_vec()))
            .collect();
        assert_eq!(
            after, before,
            "every global record must survive serialization (UNSIGNED_TX replaced in place)"
        );
    }

    /// F-19 (external audit 2026-11-19): `set_kv` reserves key+value as one step, so a value
    /// that does not fit must not consume the key's arena space. The old shape advanced the
    /// cursor after the key and returned Err on the value — every retry leaked more arena.
    #[test]
    fn set_kv_is_atomic_when_the_value_does_not_fit() {
        let wire: [u8; 0] = [];
        let mut arena = [0u8; 64];
        let mut recs = [KvRec::EMPTY; 4];
        let mut pool = MapPool::new_in(&wire, &mut arena, &mut recs);
        assert_eq!(pool.start_map().expect("map"), 0);

        // First write fits: key 4 + value 8 = 12 bytes.
        pool.set_kv(0, b"aaaa", &[0x11; 8])
            .expect("small pair fits");
        let used_after_first = pool.arena_used;

        // Second write: key 4 fits, value 60 does not (only 52 bytes of arena left).
        let err = pool.set_kv(0, b"bbbb", &[0x22; 60]).unwrap_err();
        assert_eq!(err.kind, ShlosiloErrorKind::BufferTooSmall);
        assert_eq!(
            pool.arena_used, used_after_first,
            "a refused pair must not consume arena space"
        );

        // ... and the pool is still usable for a pair that does fit.
        pool.set_kv(0, b"cccc", &[0x33; 8]).expect("still usable");
    }
    /// BTC-2 (external audit 2026-11-19): exactly ONE answer to "what sighash does this
    /// input declare". The signer looked the entry up by its full key (`[0x03]`), the
    /// review page matched the key's FIRST byte and took the value's first byte — so a
    /// request carrying the malformed key `[0x03, 0x00]` showed the operator one
    /// commitment while the device signed another.
    #[test]
    fn sighash_accessor_requires_the_exact_key_and_value_shape() {
        use crate::chain::btc::psbt::{input_sighash_type, KeyValue, KvMap};

        use crate::types::wire_bytes::WireBytes;
        let val: WireBytes<'_> = WireBytes::from(&[0x02u8, 0x00, 0x00, 0x00][..]);
        let key_exact: WireBytes<'_> = WireBytes::from(&[0x03u8][..]);
        let key_padded: WireBytes<'_> = WireBytes::from(&[0x03u8, 0x00][..]);
        let val_short: WireBytes<'_> = WireBytes::from(&[0x02u8][..]);
        let val_wide: WireBytes<'_> = WireBytes::from(&[0x02u8, 0x00, 0x00, 0x01][..]);
        // exact key shape -> the declared value
        let exact = [KeyValue {
            key: key_exact.clone(),
            value: val.clone(),
        }];
        assert_eq!(
            input_sighash_type(KvMap::from_slice(&exact)).ok().flatten(),
            Some(0x02),
            "the whole key must be the single type byte"
        );

        // malformed key: extra key data must NOT be read as a sighash
        let padded = [KeyValue {
            key: key_padded,
            value: val.clone(),
        }];
        assert!(
            input_sighash_type(KvMap::from_slice(&padded)).is_err(),
            "a key with extra data is not a valid declaration"
        );

        // wrong value length and out-of-range value are errors, never defaults
        let short = [KeyValue {
            key: key_exact.clone(),
            value: val_short,
        }];
        assert!(input_sighash_type(KvMap::from_slice(&short)).is_err());
        let wide = [KeyValue {
            key: key_exact,
            value: val_wide,
        }];
        assert!(input_sighash_type(KvMap::from_slice(&wide)).is_err());

        // absent stays absent
        let empty: [KeyValue; 0] = [];
        assert_eq!(
            input_sighash_type(KvMap::from_slice(&empty)).ok().flatten(),
            None
        );
    }

    use super::psbt_from_maps_leaky;
    use super::*;

    /// Shared keystone Taproot fixture key (m/86'/1'/0'/0/2). The PSBT bytes live in
    /// `tests/fixtures/keystone_p2tr_keypath_288b.psbt`; keeping the key here lets the
    /// normal and fault-injection tests exercise the same real domain element.
    const KEYSTONE_TAPROOT_INTERNAL_SK_HEX: &str =
        "1fb777f1a6fb9b76724551f8bc8ad91b77f33b8c456d65d746035391d724922a";

    fn keystone_taproot_psbt() -> Psbt<'static> {
        parse_psbt(include_bytes!(
            "../../../tests/fixtures/keystone_p2tr_keypath_288b.psbt"
        ))
        .expect("parse keystone P2TR fixture")
    }

    fn keystone_taproot_internal_sk() -> SecretBytes<32> {
        SecretBytes::new(hex_decode_32arr(KEYSTONE_TAPROOT_INTERNAL_SK_HEX))
    }

    // Alloc surface: consumers behind alloc-fallback / cfg(test).
    #[cfg(any(feature = "alloc-fallback", test))]
    use alloc::string::String;
    extern crate std;
    use std::eprintln;

    fn hex_decode(s: &str) -> Vec<u8> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        let mut out = Vec::with_capacity(s.len() / 2);
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let hi = hex_nibble(bytes[i]).unwrap();
            let lo = hex_nibble(bytes[i + 1]).unwrap();
            out.push((hi << 4) | lo);
            i += 2;
        }
        out
    }

    fn hex_nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    fn hex_encode(b: &[u8]) -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for byte in b {
            s.push_str(&alloc::format!("{:02x}", byte));
        }
        s
    }

    /// magic bytes correct
    #[test]
    fn magic_bytes() {
        assert_eq!(PSBT_MAGIC, [0x70, 0x73, 0x62, 0x74, 0xff]);
    }

    /// compact size round-trip
    #[test]
    fn compact_size_round_trip() {
        let mut out = Vec::new();
        put_compact_size(&mut out, 10).unwrap();
        assert_eq!(out, vec![10]);

        out.clear();
        put_compact_size(&mut out, 0xfd).unwrap();
        assert_eq!(out, vec![0xfd, 0xfd, 0x00]);

        out.clear();
        put_compact_size(&mut out, 0xffff).unwrap();
        assert_eq!(out, vec![0xfd, 0xff, 0xff]);

        out.clear();
        put_compact_size(&mut out, 0x10000).unwrap();
        assert_eq!(&out[..5], &[0xfe, 0x00, 0x00, 0x01, 0x00]);
    }

    /// Full PSBT construction (P2WPKH 1-input 1-output) round-trip
    #[test]
    fn psbt_construction_round_trip() {
        // Simplified P2WPKH test:
        // - 1 input, txid = 0xab...cd, vout = 0
        // - 1 output, value = 100_000, scriptPubKey = P2WPKH program
        let mut txid = [0u8; 32];
        txid[0] = 0xab;
        txid[31] = 0xcd;

        let txin = TxIn {
            prev_out: OutPoint { txid, vout: 0 },
            script_sig: vec![].into(),
            sequence: 0xffffffff,
            witness: vec![],
        };

        // P2WPKH scriptPubKey = `0x00 0x14 {20-byte pubkey-hash}`
        let mut pk_hash = [0u8; 20];
        pk_hash[0] = 0x42;
        let mut script_pubkey = Vec::with_capacity(22);
        script_pubkey.push(0x00);
        script_pubkey.push(0x14);
        script_pubkey.extend_from_slice(&pk_hash);

        let txout = TxOut {
            value: 100_000,
            script_pubkey: script_pubkey.into(),
        };

        let unsigned_tx = Transaction {
            version: 2,
            inputs: bt_vec![txin],
            outputs: bt_vec![txout],
            lock_time: 0,
        };

        let psbt = psbt_from_maps_leaky(unsigned_tx.clone(), &[Vec::new()], &[Vec::new()]);

        let bytes = serialize_psbt(&psbt).expect("fits");

        // Verify magic
        assert_eq!(&bytes[..5], &PSBT_MAGIC);

        // Parse back
        let parsed = parse_psbt(&bytes).unwrap();
        assert_eq!(parsed.unsigned_tx.version, unsigned_tx.version);
        assert_eq!(parsed.unsigned_tx.inputs.len(), 1);
        assert_eq!(parsed.unsigned_tx.outputs.len(), 1);
        assert_eq!(parsed.unsigned_tx.inputs[0].prev_out.txid, txid);
        assert_eq!(parsed.unsigned_tx.outputs[0].value, 100_000);
    }

    /// Parse error: magic
    #[test]
    fn psbt_invalid_magic() {
        let bytes = vec![0x00, 0x01, 0x02, 0x03, 0x04];
        assert!(parse_psbt(&bytes).is_err());
    }

    /// Full parse + serialize flow (including input/output map entries)
    #[test]
    fn psbt_full_round_trip() {
        let mut txid = [0u8; 32];
        txid[0] = 0x11;
        let txin = TxIn {
            prev_out: OutPoint { txid, vout: 1 },
            script_sig: vec![].into(),
            sequence: 0xffffffee,
            witness: vec![],
        };
        let mut pk_hash = [0u8; 20];
        pk_hash[0] = 0xab;
        let mut script_pubkey = Vec::with_capacity(22);
        script_pubkey.push(0x00);
        script_pubkey.push(0x14);
        script_pubkey.extend_from_slice(&pk_hash);

        let txout = TxOut {
            value: 50_000,
            script_pubkey: script_pubkey.into(),
        };

        let unsigned_tx = Transaction {
            version: 2,
            inputs: bt_vec![txin],
            outputs: bt_vec![txout],
            lock_time: 12345,
        };

        // Add witness_utxo to the input map
        let witness_utxo = TxOut {
            value: 200_000,
            script_pubkey: {
                let mut s = Vec::with_capacity(22);
                s.push(0x00);
                s.push(0x14);
                s.extend_from_slice(&pk_hash);
                s.into()
            },
        };
        let mut witness_utxo_bytes = Vec::new();
        witness_utxo_bytes.extend_from_slice(&witness_utxo.value.to_le_bytes());
        put_compact_size(
            &mut witness_utxo_bytes,
            witness_utxo.script_pubkey.len() as u64,
        )
        .unwrap();
        witness_utxo_bytes.extend_from_slice(&witness_utxo.script_pubkey);

        let psbt = psbt_from_maps_leaky(
            unsigned_tx.clone(),
            &[vec![KeyValue {
                key: vec![input_type::WITNESS_UTXO].into(),
                value: witness_utxo_bytes.into(),
            }]],
            &[Vec::new()],
        );

        let bytes = serialize_psbt(&psbt).expect("fits");
        let parsed = parse_psbt(&bytes).unwrap();

        // Verify the input map is preserved
        assert_eq!(parsed.unsigned_tx.inputs.len(), 1);
        assert!(parsed
            .input_map(0)
            .iter()
            .any(|kv| kv.key == vec![input_type::WITNESS_UTXO]));
    }

    /// F-4 (external audit 2026-11-19): the entry must not write a partial signature for an
    /// input whose UTXO nobody supplied — the amount in the BIP-143 digest would be a value the
    /// caller invented. The old entry signed happily in this situation.
    #[test]
    fn p2wpkh_entry_refuses_an_input_without_utxo() {
        let mut private_key = [0u8; 32];
        private_key[31] = 1;
        let owner = SecretBytes::new(private_key);

        let txin = TxIn {
            prev_out: OutPoint {
                txid: [0x33; 32],
                vout: 0,
            },
            script_sig: vec![].into(),
            sequence: 0xffffffff,
            witness: vec![],
        };
        let mut psbt = psbt_from_maps_leaky(
            Transaction {
                version: 2,
                inputs: bt_vec![txin],
                outputs: bt_vec![TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x00, 0x14].into(),
                }],
                lock_time: 0,
            },
            &[Vec::new()], // no WITNESS_UTXO / NON_WITNESS_UTXO at all
            &[Vec::new()],
        );
        let err = sign_psbt_p2wpkh(
            &mut psbt,
            &PsbtSignInput {
                input_index: 0,
                private_key: &owner,
            },
        )
        .unwrap_err();
        assert_eq!(
            err.kind,
            ShlosiloErrorKind::PrevoutMissing,
            "signing without a bound UTXO must be refused"
        );
    }

    /// hash160 of the compressed pubkey for a given private key — the witness program the
    /// input's UTXO must lock to.
    fn p2wpkh_spk_for(private_key: &[u8; 32]) -> Vec<u8> {
        let sk = crate::curve_primitive::secp256k1::scalar_from_bytes(private_key).unwrap();
        let pk = crate::curve_primitive::secp256k1::point_to_compressed(
            &crate::curve_primitive::secp256k1::base_mul(&sk),
        );
        let h = crate::encoding::sha256::hash(&pk).unwrap();
        let h160 = crate::encoding::ripemd160::hash(&h).unwrap();
        let mut spk = Vec::with_capacity(22);
        spk.push(0x00);
        spk.push(0x14);
        spk.extend_from_slice(&h160);
        spk
    }

    /// Sign a P2WPKH PSBT input.
    ///
    /// F-4 (external audit 2026-11-19): this test used to sign with an **empty input map** and a
    /// made-up witness program — it was proving that the entry signs without a UTXO, which is
    /// exactly the defect. The fixture now carries the input's own UTXO and the entry derives
    /// amount and program from it.
    #[test]
    fn psbt_sign_p2wpkh() {
        let mut private_key_bytes =
            hex_decode("0101010101010101010101010101010101010101010101010101010101010101");
        let mut pk_bytes = [0u8; 32];
        pk_bytes.copy_from_slice(&private_key_bytes);
        let spk = p2wpkh_spk_for(&pk_bytes);
        let private_key = SecretBytes::take(&mut pk_bytes);
        private_key_bytes.fill(0);

        let mut txid = [0u8; 32];
        txid[0] = 0xab;
        let txin = TxIn {
            prev_out: OutPoint { txid, vout: 0 },
            script_sig: vec![].into(),
            sequence: 0xffffffff,
            witness: vec![],
        };
        let txout = TxOut {
            value: 100_000,
            script_pubkey: spk.clone().into(),
        };
        // WITNESS_UTXO value = amount(8 LE) ‖ compact_size(spk_len) ‖ scriptPubKey
        let mut utxo_bytes = Vec::new();
        utxo_bytes.extend_from_slice(&200_000u64.to_le_bytes());
        utxo_bytes.push(spk.len() as u8);

        utxo_bytes.extend_from_slice(&spk);

        let mut psbt = psbt_from_maps_leaky(
            Transaction {
                version: 2,
                inputs: bt_vec![txin],
                outputs: bt_vec![txout],
                lock_time: 0,
            },
            &[vec![KeyValue {
                key: vec![input_type::WITNESS_UTXO].into(),
                value: utxo_bytes.into(),
            }]],
            &[Vec::new()],
        );

        let sign_input = PsbtSignInput {
            input_index: 0,
            private_key: &private_key,
        };

        sign_psbt_p2wpkh(&mut psbt, &sign_input).unwrap();

        // Verify PARTIAL_SIG is injected into the input map
        assert_eq!(psbt.unsigned_tx.inputs.len(), 1);
        let partial_sig = psbt
            .input_map(0)
            .iter()
            .find(|kv| kv.key.starts_with(&[input_type::PARTIAL_SIG]));
        assert!(partial_sig.is_some(), "PARTIAL_SIG must be injected");
        let partial_sig = partial_sig.unwrap();
        // key = 0x03 || compressed_pubkey
        assert_eq!(partial_sig.key[0], input_type::PARTIAL_SIG);
        assert_eq!(partial_sig.key.len(), 1 + 33);
        // The value must end with sighash byte 0x01
        assert_eq!(partial_sig.value[partial_sig.value.len() - 1], 0x01);

        eprintln!(
            "PARTIAL_SIG key: {} value: {}",
            hex_encode(partial_sig.key),
            hex_encode(partial_sig.value)
        );
    }

    /// Out-of-bounds input index
    #[test]
    fn psbt_sign_out_of_bounds() {
        let psbt = psbt_from_maps_leaky(
            Transaction {
                version: 1,
                inputs: bt_vec![],
                outputs: bt_vec![],
                lock_time: 0,
            },
            &[],
            &[],
        );
        let mut psbt = psbt;
        let sign_input = PsbtSignInput {
            input_index: 0,
            private_key: &SecretBytes::new([0; 32]),
        };
        assert!(sign_psbt_p2wpkh(&mut psbt, &sign_input).is_err());
    }

    /// Build a previous transaction whose txid really is the outpoint we spend.
    ///
    /// BTC-1: a legacy input's `NON_WITNESS_UTXO` is checked against the input's prevout
    /// (txid + vout), so a hand-written fixture with an invented txid cannot pass. This
    /// helper serializes the previous transaction and derives the txid from those very
    /// bytes, which is what `non_witness_utxo_out` recomputes.
    fn legacy_prevout(value: u64, spk: &[u8], output_value: u64) -> (OutPoint, Vec<u8>) {
        let prev = Transaction {
            version: 1,
            inputs: bt_vec![TxIn {
                prev_out: OutPoint {
                    txid: [0x77; 32],
                    vout: 1,
                },
                script_sig: vec![].into(),
                sequence: 0xffffffff,
                witness: vec![],
            }],
            outputs: bt_vec![TxOut {
                value,
                script_pubkey: spk.to_vec().into(),
            }],
            lock_time: 0,
        };
        let txid = prev.txid().expect("txid");
        let raw = prev.serialize_no_witness();
        let _ = output_value;
        (OutPoint { txid, vout: 0 }, raw)
    }

    /// BTC-1 (external audit 2026-11-19): a `NON_WITNESS_UTXO` that is present must BIND to
    /// the input's prevout. A full transaction claiming a different txid is not evidence
    /// about the outpoint we spend, so it must not be used — no blind trust in the field.
    ///
    /// (A legacy input carrying only `WITNESS_UTXO` is accepted: Bitcoin Core's own regtest
    /// 2-in-1-out legacy PSBT has that shape, and the signature only needs the scriptPubKey,
    /// which is checked against our key hash. The unverified-amount consequence is a review
    /// duty, tracked as the BTC-1 follow-up.)
    #[test]
    fn psbt_sign_p2pkh_refuses_non_binding_prev_tx() {
        let mut private_key = [0u8; 32];
        private_key[31] = 1;
        let sk = crate::curve_primitive::secp256k1::scalar_from_bytes(&private_key).unwrap();
        let pk = crate::curve_primitive::secp256k1::point_to_compressed(
            &crate::curve_primitive::secp256k1::base_mul(&sk),
        );
        let h = crate::encoding::sha256::hash(&pk).unwrap();
        let mut pk_hash = [0u8; 20];
        pk_hash.copy_from_slice(&crate::encoding::ripemd160::hash(&h).unwrap());
        let spk = crate::chain::btc::p2pkh::p2pkh_script_code(&pk_hash);

        // A perfectly valid previous transaction — for a DIFFERENT outpoint. Its txid does
        // not equal the prevout the input claims to spend, so it is not evidence about that
        // outpoint and must not be used as the spent output.
        let (_other_prev_out, prev_tx) = legacy_prevout(100_000, &spk, 90_000);

        let mut psbt = psbt_from_maps_leaky(
            Transaction {
                version: 1,
                inputs: bt_vec![TxIn {
                    prev_out: OutPoint {
                        txid: [0x33; 32],
                        vout: 0
                    },
                    script_sig: vec![].into(),
                    sequence: 0xffffffff,
                    witness: vec![],
                }],
                outputs: bt_vec![TxOut {
                    value: 90_000,
                    script_pubkey: spk.to_vec().into(),
                }],
                lock_time: 0,
            },
            &[vec![KeyValue {
                key: vec![input_type::NON_WITNESS_UTXO].into(),
                value: prev_tx.into(),
            }]],
            &[Vec::new()],
        );

        let taken_key = SecretBytes::take(&mut private_key);
        let sign_input = PsbtP2PKHSignInput {
            input_index: 0,
            private_key: &taken_key,
            pubkey_hash: pk_hash,
        };
        let err = sign_psbt_p2pkh(&mut psbt, &sign_input).unwrap_err();
        assert_eq!(
            err.kind,
            ShlosiloErrorKind::EncodingInvalidFormat,
            "a NON_WITNESS_UTXO whose txid does not match the prevout must not be used"
        );
    }

    /// Sign a PSBT P2PKH input → FINAL_SCRIPT_SIG
    #[test]
    fn psbt_sign_p2pkh() {
        // The spent script must lock to the signing key: derive the pubkey from
        // the test private key, hash it, and hand the signer that very prevout.
        let private_key_bytes =
            hex_decode("0101010101010101010101010101010101010101010101010101010101010101");
        let mut private_key = [0u8; 32];
        private_key.copy_from_slice(&private_key_bytes);
        let sk = crate::curve_primitive::secp256k1::scalar_from_bytes(&private_key).unwrap();
        let pk = crate::curve_primitive::secp256k1::point_to_compressed(
            &crate::curve_primitive::secp256k1::base_mul(&sk),
        );
        let h = crate::encoding::sha256::hash(&pk).unwrap();
        let mut pk_hash = [0u8; 20];
        pk_hash.copy_from_slice(&crate::encoding::ripemd160::hash(&h).unwrap());

        let spk = crate::chain::btc::p2pkh::p2pkh_script_code(&pk_hash);
        let (prev_out, prev_tx) = legacy_prevout(100_000, &spk, 90_000);
        let txin = TxIn {
            prev_out,
            script_sig: vec![].into(),
            sequence: 0xffffffff,
            witness: vec![],
        };
        let txout = TxOut {
            value: 90_000,
            script_pubkey: spk.to_vec().into(),
        };

        let mut psbt = psbt_from_maps_leaky(
            Transaction {
                version: 1,
                inputs: bt_vec![txin],
                outputs: bt_vec![txout],
                lock_time: 0,
            },
            &[vec![KeyValue {
                key: vec![input_type::NON_WITNESS_UTXO].into(),
                value: prev_tx.into(),
            }]],
            &[Vec::new()],
        );

        let private_key = SecretBytes::take(&mut private_key);
        let sign_input = PsbtP2PKHSignInput {
            input_index: 0,
            private_key: &private_key,
            pubkey_hash: pk_hash,
        };

        sign_psbt_p2pkh(&mut psbt, &sign_input).unwrap();

        // FINAL_SCRIPT_SIG (0x07) must be injected, FINAL_SCRIPTWITNESS (0x08) not.
        let final_scriptsig = psbt
            .input_map(0)
            .iter()
            .find(|kv| kv.key == vec![input_type::FINAL_SCRIPT_SIG]);
        let final_scriptsig = final_scriptsig.expect("FINAL_SCRIPT_SIG must be injected");
        assert!(
            psbt.input_map(0)
                .iter()
                .all(|kv| kv.key != vec![input_type::FINAL_SCRIPTWITNESS]),
            "a legacy input must not carry FINAL_SCRIPTWITNESS"
        );
        // `<push sig><push 33-byte pubkey>`: the sig push length is the first byte.
        let sig_len = final_scriptsig.value[0] as usize;
        assert!((70..=72).contains(&sig_len), "DER+hash-type push length");
        assert_eq!(final_scriptsig.value[sig_len + 1], 33);
        let pk_bytes = &final_scriptsig.value[sig_len + 2..];
        assert_eq!(pk_bytes, &pk[..], "scriptSig must carry our pubkey");
        // SIGHASH_ALL trailer.
        assert_eq!(final_scriptsig.value[sig_len], 0x01);

        eprintln!(
            "FINAL_SCRIPT_SIG ({} bytes): {}",
            final_scriptsig.value.len(),
            hex_encode(final_scriptsig.value)
        );
    }

    /// NON_WITNESS_UTXO (0x00) walker, pinned on a real Bitcoin Core funding
    /// transaction: a segwit-serialized tx (marker/flag + witness section after
    /// the outputs) whose txid must bind to the input's prevout.
    #[test]
    fn non_witness_utxo_walker_binds_txid() {
        let fix = include_bytes!("../../../tests/fixtures/core_regtest_p2pkh_1in1out.psbt");
        let psbt = parse_psbt(fix).expect("fixture parses");
        let prev_out = psbt.unsigned_tx.inputs[0].prev_out.clone();
        let full_tx = psbt
            .input_map(0)
            .get(&[input_type::NON_WITNESS_UTXO])
            .expect("fixture carries a full previous transaction");

        let (value, spk) = non_witness_utxo_out(full_tx, &prev_out).expect("walker must bind");
        assert_eq!(value, 50_000_000);
        assert_eq!(
            hex_encode(spk),
            "76a9144d3b1adf961c035e65301aa54c2782ce90d76acd88ac"
        );

        // Same bytes, wrong prevout txid → refused (no blind trust in the field).
        let mut wrong = prev_out.clone();
        wrong.txid[0] ^= 0xff;
        assert!(non_witness_utxo_out(full_tx, &wrong).is_none());

        // vout out of range → refused.
        let mut bad_vout = prev_out.clone();
        bad_vout.vout = 99;
        assert!(non_witness_utxo_out(full_tx, &bad_vout).is_none());
    }

    /// A prevout that does not lock to the caller's key is refused, and nothing
    /// is written (fail-closed, no partial output).
    #[test]
    fn psbt_sign_p2pkh_refuses_foreign_prevout() {
        let mut private_key = [0u8; 32];
        private_key[31] = 1;
        let foreign = crate::chain::btc::p2pkh::p2pkh_script_code(&[0x11; 20]);

        // The binding itself is honest (txid really is this prevout's), so what refuses
        // the input is the OWNERSHIP check: the spent script locks to a foreign key hash.
        let (prev_out, prev_tx) = legacy_prevout(100_000, &foreign, 90_000);

        let mut psbt = psbt_from_maps_leaky(
            Transaction {
                version: 1,
                inputs: bt_vec![TxIn {
                    prev_out,
                    script_sig: vec![].into(),
                    sequence: 0xffffffff,
                    witness: vec![],
                }],
                outputs: bt_vec![TxOut {
                    value: 90_000,
                    script_pubkey: foreign.to_vec().into(),
                }],
                lock_time: 0,
            },
            &[vec![KeyValue {
                key: vec![input_type::NON_WITNESS_UTXO].into(),
                value: prev_tx.into(),
            }]],
            &[Vec::new()],
        );

        let taken_key = SecretBytes::take(&mut private_key);
        let sign_input = PsbtP2PKHSignInput {
            input_index: 0,
            private_key: &taken_key,
            pubkey_hash: [0x22; 20],
        };
        let err = sign_psbt_p2pkh(&mut psbt, &sign_input).unwrap_err();
        assert_eq!(err.kind, ShlosiloErrorKind::PsbtOwnershipMismatch);
        assert!(
            psbt.input_map(0)
                .iter()
                .all(|kv| kv.key != vec![input_type::FINAL_SCRIPT_SIG]),
            "a refused input must not carry a scriptSig"
        );
    }

    /// P2PKH PSBT out-of-bounds
    #[test]
    fn psbt_sign_p2pkh_out_of_bounds() {
        let psbt = psbt_from_maps_leaky(
            Transaction {
                version: 1,
                inputs: bt_vec![],
                outputs: bt_vec![],
                lock_time: 0,
            },
            &[],
            &[],
        );
        let mut psbt = psbt;
        let sign_input = PsbtP2PKHSignInput {
            input_index: 0,
            private_key: &SecretBytes::new([0; 32]),
            pubkey_hash: [0; 20],
        };
        assert!(sign_psbt_p2pkh(&mut psbt, &sign_input).is_err());
    }

    /// Sign a PSBT P2SH-P2WPKH input → FINAL_SCRIPT_SIG + FINAL_SCRIPTWITNESS.
    ///
    /// The prevout is derived from the signing key, as the device contract
    /// requires: the wrapper either hashes to the P2SH program of our redeem
    /// script or it is refused. (The earlier fixture used an unrelated P2SH
    /// program and carried no witness UTXO — that test pinned the old
    /// blind-signing behaviour.)
    #[test]
    fn psbt_sign_p2sh_p2wpkh() {
        let mut txid = [0u8; 32];
        txid[0] = 0xab;

        let private_key_bytes =
            hex_decode("0101010101010101010101010101010101010101010101010101010101010101");
        let mut private_key = [0u8; 32];
        private_key.copy_from_slice(&private_key_bytes);

        // our key -> pubkey hash -> redeem script -> P2SH program
        let sk = crate::curve_primitive::secp256k1::scalar_from_bytes(&private_key).unwrap();
        let pk = crate::curve_primitive::secp256k1::point_to_compressed(
            &crate::curve_primitive::secp256k1::base_mul(&sk),
        );
        let sha = crate::encoding::sha256::hash(&pk).unwrap();
        let pk_hash = crate::encoding::ripemd160::hash(&sha).unwrap();
        let redeem = crate::chain::btc::p2sh::p2wpkh_redeem_script(&pk_hash);
        let rsha = crate::encoding::sha256::hash(&redeem).unwrap();
        let redeem_hash = crate::encoding::ripemd160::hash(&rsha).unwrap();
        let mut script_pubkey = Vec::with_capacity(23);
        script_pubkey.push(0xa9);
        script_pubkey.push(0x14);
        script_pubkey.extend_from_slice(&redeem_hash);
        script_pubkey.push(0x87);

        // witness UTXO = amount || varint(23) || scriptPubKey
        let amount = 300_000u64;
        let mut witness_utxo_bytes = Vec::new();
        witness_utxo_bytes.extend_from_slice(&amount.to_le_bytes());
        witness_utxo_bytes.push(23);
        witness_utxo_bytes.extend_from_slice(&script_pubkey);

        let txin = TxIn {
            prev_out: OutPoint { txid, vout: 0 },
            script_sig: vec![].into(),
            sequence: 0xffffffff,
            witness: vec![],
        };
        let txout = TxOut {
            value: 200_000,
            script_pubkey: script_pubkey.clone().into(),
        };

        let mut psbt = psbt_from_maps_leaky(
            Transaction {
                version: 2,
                inputs: bt_vec![txin],
                outputs: bt_vec![txout],
                lock_time: 0,
            },
            &[vec![KeyValue {
                key: vec![input_type::WITNESS_UTXO].into(),
                value: witness_utxo_bytes.into(),
            }]],
            &[Vec::new()],
        );

        let private_key = SecretBytes::take(&mut private_key);
        let sign_input = PsbtP2SHP2WPKHSignInput {
            input_index: 0,
            private_key: &private_key,
            pubkey_hash: pk_hash,
            amount,
        };

        sign_psbt_p2sh_p2wpkh(&mut psbt, &sign_input).unwrap();

        // FINAL_SCRIPT_SIG = 0x16 || redeem script
        let final_scriptsig = psbt
            .input_map(0)
            .iter()
            .find(|kv| kv.key == [input_type::FINAL_SCRIPT_SIG])
            .expect("FINAL_SCRIPT_SIG must be injected");
        assert_eq!(final_scriptsig.value.len(), 23);
        assert_eq!(final_scriptsig.value[0], 0x16);
        assert_eq!(&final_scriptsig.value[1..], &redeem[..]);

        // FINAL_SCRIPTWITNESS = [sig || SIGHASH_ALL, pubkey]
        let final_witness = psbt
            .input_map(0)
            .iter()
            .find(|kv| kv.key == [input_type::FINAL_SCRIPTWITNESS])
            .expect("FINAL_SCRIPTWITNESS must be injected");
        assert_eq!(final_witness.value[0], 2, "two witness items");
        let sig_len = final_witness.value[1] as usize;
        let sig = &final_witness.value[2..2 + sig_len];
        assert_eq!(*sig.last().unwrap(), 0x01, "SIGHASH_ALL suffix");
        let pk_len = final_witness.value[2 + sig_len] as usize;
        assert_eq!(pk_len, 33);
        assert_eq!(
            &final_witness.value[3 + sig_len..3 + sig_len + 33],
            &pk[..],
            "the witness must carry our compressed pubkey"
        );
    }

    /// A P2SH prevout that is not hash160 of our redeem script must be refused.
    #[test]
    fn psbt_sign_p2sh_p2wpkh_foreign_prevout_refused() {
        let mut txid = [0u8; 32];
        txid[0] = 0xab;
        let mut script_pubkey = Vec::with_capacity(23);
        script_pubkey.push(0xa9);
        script_pubkey.push(0x14);
        script_pubkey.extend_from_slice(&[0x33; 20]); // unrelated program
        script_pubkey.push(0x87);

        let amount = 300_000u64;
        let mut witness_utxo_bytes = Vec::new();
        witness_utxo_bytes.extend_from_slice(&amount.to_le_bytes());
        witness_utxo_bytes.push(23);
        witness_utxo_bytes.extend_from_slice(&script_pubkey);

        let txin = TxIn {
            prev_out: OutPoint { txid, vout: 0 },
            script_sig: vec![].into(),
            sequence: 0xffffffff,
            witness: vec![],
        };
        let txout = TxOut {
            value: 200_000,
            script_pubkey: script_pubkey.clone().into(),
        };
        let mut psbt = psbt_from_maps_leaky(
            Transaction {
                version: 2,
                inputs: bt_vec![txin],
                outputs: bt_vec![txout],
                lock_time: 0,
            },
            &[vec![KeyValue {
                key: vec![input_type::WITNESS_UTXO].into(),
                value: witness_utxo_bytes.into(),
            }]],
            &[Vec::new()],
        );
        let sign_input = PsbtP2SHP2WPKHSignInput {
            input_index: 0,
            private_key: &SecretBytes::new([0x01; 32]),
            pubkey_hash: [0x42; 20],
            amount,
        };
        assert!(sign_psbt_p2sh_p2wpkh(&mut psbt, &sign_input).is_err());
    }

    /// P2SH-P2WPKH PSBT out-of-bounds
    #[test]
    fn psbt_sign_p2sh_p2wpkh_out_of_bounds() {
        let psbt = psbt_from_maps_leaky(
            Transaction {
                version: 1,
                inputs: bt_vec![],
                outputs: bt_vec![],
                lock_time: 0,
            },
            &[],
            &[],
        );
        let mut psbt = psbt;
        let sign_input = PsbtP2SHP2WPKHSignInput {
            input_index: 0,
            private_key: &SecretBytes::new([0; 32]),
            pubkey_hash: [0; 20],
            amount: 0,
        };
        assert!(sign_psbt_p2sh_p2wpkh(&mut psbt, &sign_input).is_err());
    }

    // === v9.9 P2TR PSBT tests ===

    /// Helper: build a P2TR PSBT input (with witness UTXO containing P2TR scriptPubKey)
    fn make_p2tr_input(output_key_x: &[u8; 32]) -> Vec<KeyValue<'_>> {
        let mut input = Vec::new();
        // 1. WITNESS_UTXO: value = CTxOut = amount(8) || varint(spk_len=34=0x22) || spk
        // P2TR scriptPubKey = OP_1 PUSH 32 <x-only-pubkey>
        let mut utxo = Vec::new();
        utxo.extend_from_slice(&100_000u64.to_le_bytes()); // amount
        utxo.push(0x22); // varint: spk len = 34
        utxo.push(0x51); // OP_1
        utxo.push(0x20); // push 32
        utxo.extend_from_slice(output_key_x);
        input.push(KeyValue {
            key: vec![input_type::WITNESS_UTXO].into(),
            value: utxo.into(),
        });
        // 2. TAP_INTERNAL_KEY
        set_tap_internal_key(&mut input, output_key_x).unwrap();
        input
    }

    /// P2TR keypath-only: inject TAP_KEY_SIG (0x13)
    #[test]
    fn psbt_p2tr_keypath_sign() {
        let output_key_x = [0x99u8; 32];
        let input = make_p2tr_input(&output_key_x);

        let mut psbt = psbt_from_maps_leaky(
            Transaction {
                version: 2,
                inputs: bt_vec![crate::chain::btc::p2wpkh::TxIn {
                    prev_out: crate::chain::btc::p2wpkh::OutPoint {
                        txid: [1u8; 32],
                        vout: 0,
                    },
                    script_sig: vec![].into(),
                    sequence: 0xffffffff,
                    witness: vec![],
                }],
                outputs: bt_vec![],
                lock_time: 0,
            },
            &[input],
            &[vec![]],
        );

        let schnorr_sig = [0xabu8; 64];
        let sign_input = PsbtP2TRSignInput {
            input_index: 0,
            internal_key_x: output_key_x,
            tweaked_schnorr_sig: schnorr_sig,
        };

        sign_psbt_p2tr_keypath(&mut psbt, &sign_input).unwrap();

        // Verify TAP_KEY_SIG injected
        let injected = psbt
            .input_map(0)
            .iter()
            .find(|kv| kv.key == vec![input_type::TAP_KEY_SIG])
            .expect("TAP_KEY_SIG not injected");
        assert_eq!(injected.value, schnorr_sig.to_vec());
        assert_eq!(injected.key, vec![0x13u8]);
    }

    /// P2TR scriptpath: inject TAP_SCRIPT_SIG (0x14) with leaf_hash
    #[test]
    fn psbt_p2tr_scriptpath_sign() {
        let output_key_x = [0x88u8; 32];
        let leaf_hash = [0x77u8; 32];
        let input = make_p2tr_input(&output_key_x);

        let mut psbt = psbt_from_maps_leaky(
            Transaction {
                version: 2,
                inputs: bt_vec![crate::chain::btc::p2wpkh::TxIn {
                    prev_out: crate::chain::btc::p2wpkh::OutPoint {
                        txid: [2u8; 32],
                        vout: 0,
                    },
                    script_sig: vec![].into(),
                    sequence: 0xffffffff,
                    witness: vec![],
                }],
                outputs: bt_vec![],
                lock_time: 0,
            },
            &[input],
            &[vec![]],
        );

        let schnorr_sig = [0xccu8; 64];
        let sign_input = PsbtP2TRScriptPathSignInput {
            input_index: 0,
            internal_key_x: output_key_x,
            signing_pubkey_x: output_key_x,
            leaf_hash,
            schnorr_sig,
            sighash_type: 0x00, // SIGHASH_DEFAULT
        };

        sign_psbt_p2tr_scriptpath(&mut psbt, &sign_input).unwrap();

        // F-17 (external audit 2026-11-19): the record follows BIP-371 —
        //   key   = 0x14 || xonly_pubkey (32) || leaf_hash (32)   = 65 bytes
        //   value = sig (64) for SIGHASH_DEFAULT (no type byte at all)
        // The old shape was `0x14 || leaf_hash` (33 bytes) with a constant 65-byte value.
        let expected_key_len = 1 + 32 + 32;
        let injected = psbt
            .input_map(0)
            .iter()
            .find(|kv| kv.key.len() == expected_key_len && kv.key[0] == input_type::TAP_SCRIPT_SIG)
            .expect("TAP_SCRIPT_SIG not injected");
        assert_eq!(injected.key[1..33], output_key_x, "leaf signer x-only key");
        assert_eq!(injected.key[33..], leaf_hash, "leaf hash");
        assert_eq!(
            injected.value.len(),
            64,
            "SIGHASH_DEFAULT carries no trailing type byte"
        );
        assert_eq!(&injected.value[0..64], &schnorr_sig);
    }

    /// P2TR keypath sign should reject non-P2TR input
    #[test]
    fn psbt_p2tr_keypath_rejects_non_p2tr() {
        // Build P2WPKH input (not P2TR)
        let mut input = Vec::new();
        let mut utxo = Vec::new();
        utxo.extend_from_slice(&100_000u64.to_le_bytes());
        utxo.push(0x00); // OP_0
        utxo.push(0x14); // push 20
        utxo.extend_from_slice(&[0x99u8; 20]);
        input.push(KeyValue {
            key: vec![input_type::WITNESS_UTXO].into(),
            value: utxo.into(),
        });

        let mut psbt = psbt_from_maps_leaky(
            Transaction {
                version: 2,
                inputs: bt_vec![crate::chain::btc::p2wpkh::TxIn {
                    prev_out: crate::chain::btc::p2wpkh::OutPoint {
                        txid: [3u8; 32],
                        vout: 0,
                    },
                    script_sig: vec![].into(),
                    sequence: 0xffffffff,
                    witness: vec![],
                }],
                outputs: bt_vec![],
                lock_time: 0,
            },
            &[input],
            &[vec![]],
        );

        let sign_input = PsbtP2TRSignInput {
            input_index: 0,
            internal_key_x: [0x42u8; 32],
            tweaked_schnorr_sig: [0u8; 64],
        };

        let result = sign_psbt_p2tr_keypath(&mut psbt, &sign_input);
        assert!(result.is_err(), "should reject non-P2TR input");
    }

    /// decode_p2tr_script_pubkey round-trip
    #[test]
    fn decode_p2tr_script_pubkey_test() {
        let output_key_x = [0x77u8; 32];
        let mut script_pubkey = Vec::new();
        script_pubkey.push(0x51);
        script_pubkey.push(0x20);
        script_pubkey.extend_from_slice(&output_key_x);

        let decoded = decode_p2tr_script_pubkey(&script_pubkey).unwrap();
        assert_eq!(decoded, output_key_x);

        // Invalid: too short
        assert!(decode_p2tr_script_pubkey(&[0x51, 0x20]).is_err());
        // Invalid: wrong opcode
        assert!(decode_p2tr_script_pubkey(&[0x50, 0x20]).is_err());
    }

    /// is_p2tr_input detection
    #[test]
    fn is_p2tr_input_test() {
        let output_key_x = [0x55u8; 32];
        let p2tr_input = make_p2tr_input(&output_key_x);
        assert!(is_p2tr_input(KvMap::from_slice(&p2tr_input)));

        // Without TAP_INTERNAL_KEY → not P2TR
        let without_tap_key = vec![p2tr_input[0].clone()];
        assert!(!is_p2tr_input(KvMap::from_slice(&without_tap_key)));
    }

    /// TAP_INTERNAL_KEY set/get round-trip
    #[test]
    fn tap_internal_key_round_trip() {
        let mut input = Vec::new();
        let internal_key = [0xabu8; 32];
        set_tap_internal_key(&mut input, &internal_key).unwrap();
        let retrieved = get_tap_internal_key(KvMap::from_slice(&input)).unwrap();
        assert_eq!(retrieved, Some(internal_key));
    }

    /// PSBT_IN_TAP_MERKLE_ROOT encoding
    #[test]
    fn psbt_tap_merkle_root_field() {
        let mut input = vec![KeyValue {
            key: vec![input_type::TAP_MERKLE_ROOT].into(),
            value: [0xaau8; 32].to_vec().into(),
        }];
        // No merkle root → keypath-only
        assert!(get_tap_merkle_root(KvMap::from_slice(&input))
            .unwrap()
            .is_some());
        assert_eq!(
            get_tap_merkle_root(KvMap::from_slice(&input)).unwrap(),
            Some([0xaau8; 32])
        );

        // Empty input → no merkle root
        input.clear();
        assert!(get_tap_merkle_root(KvMap::from_slice(&input))
            .unwrap()
            .is_none());
    }

    /// v9.13d end-to-end: keystone PSBT → parse → shlosilo sighash+sign → inject TAP_KEY_SIG → serialize
    ///
    /// Full closed loop:
    /// 1. Parse the real PSBT from the keystone test_taproot_sign
    /// 2. Build the BIP-341 sighash input from unsigned_tx + WITNESS_UTXO → the sighash must equal the oracle value
    /// 3. sign_p2tr_keypath(internal_sk) → Schnorr signature
    /// 4. sign_psbt_p2tr_keypath injects PSBT_IN_TAP_KEY_SIG (0x13)
    /// 5. Serialize back to PSBT → parse again → verify fields exist and the signature verifies
    #[test]
    fn psbt_taproot_end_to_end_keystone_fixture() {
        use crate::chain::btc::taproot::{
            bip341_keypath_sighash, sign_p2tr_keypath, P2TRKeypathSignInput, SpentOutput,
            TaprootSighashInput, SIGHASH_DEFAULT,
        };

        // keystone wrapped_psbt.rs test_taproot_sign fixture (full PSBT hex)
        let psbt_hex = "70736274ff01005e02000000013aee4d6b51da574900e56d173041115bd1e1d01d4697a845784cf716a10c98060000000000ffffffff0100190000000000002251202258f2d4637b2ca3fd27614868b33dee1a242b42582d5474f51730005fa99ce8000000000001012bbc1900000000000022512022f3956cc27a6a9b0e0003a0afc113b04f31b95d5cad222a65476e8440371bd10103040000000001134092864dc9e56b6260ecbd54ec16b94bb597a2e6be7cca0de89d75e17921e0e1528cba32dd04217175c237e1835b5db1c8b384401718514f9443dce933c6ba9c872116b68df382cad577d8304d5a8e640c3cb42d77c10016ab754caa4d6e68b6cb296d190073c5da0a5600008001000080000000800000000002000000011720b68df382cad577d8304d5a8e640c3cb42d77c10016ab754caa4d6e68b6cb296d011820c913dc9a8009a074e7bbc493b9d8b7e741ba137f725f99d44fbce99300b2bb0a0000";
        let psbt_bytes = hex_decode(psbt_hex);
        let mut psbt = parse_psbt(&psbt_bytes).expect("parse keystone PSBT");
        assert_eq!(psbt.unsigned_tx.inputs.len(), 1);
        assert_eq!(psbt.unsigned_tx.inputs[0].sequence, 0xffffffff);

        // 1. Extract Taproot metadata from the input map
        let internal_key_x = get_tap_internal_key(psbt.input_map(0)).unwrap().unwrap();
        let merkle_root = get_tap_merkle_root(psbt.input_map(0)).unwrap();
        assert_eq!(
            &hex_encode(&internal_key_x),
            "b68df382cad577d8304d5a8e640c3cb42d77c10016ab754caa4d6e68b6cb296d"
        );
        assert_eq!(
            merkle_root.map(|r| hex_encode(&r)).as_deref(),
            Some("c913dc9a8009a074e7bbc493b9d8b7e741ba137f725f99d44fbce99300b2bb0a")
        );
        // After the input_type constant fix (BIP-174 alignment): the fixture\'s UTXO in 0x01 = WITNESS_UTXO (standard),
        // and is_p2tr_input correctly recognizes this P2TR input
        assert!(
            is_p2tr_input(psbt.input_map(0)),
            "standard WITNESS_UTXO(0x01) with P2TR spk must be detected as taproot input"
        );

        // 2. Spent output (value + spk): the fixture places the TxOut in field 0x01 (CTxOut format);
        //    the standard WITNESS_UTXO (0x02) is also CTxOut format, so decode_witness_utxo handles both
        let utxo_kv = psbt
            .input_map(0)
            .iter()
            .find(|kv| {
                kv.key[0] == input_type::NON_WITNESS_UTXO || kv.key[0] == input_type::WITNESS_UTXO
            })
            .unwrap();
        let (value, spent_spk) = decode_witness_utxo(utxo_kv.value).unwrap();
        // own it before the later &mut psbt (the Cow would hold the borrow)
        let spent_spk = spent_spk.into_owned();
        assert_eq!(value, 0x19bc);
        assert_eq!(&spent_spk[..2], &[0x51, 0x20]);

        // 3. Build the sighash input and compute — must equal the oracle value
        let prevouts = [(
            psbt.unsigned_tx.inputs[0].prev_out.txid,
            psbt.unsigned_tx.inputs[0].prev_out.vout,
        )];
        let sequences = [psbt.unsigned_tx.inputs[0].sequence];
        let spent_outputs = [SpentOutput {
            value,
            script_pubkey: &spent_spk,
        }];
        let tx_outputs: alloc::vec::Vec<SpentOutput<'_>> = psbt
            .unsigned_tx
            .outputs
            .iter()
            .map(|o| SpentOutput {
                value: o.value,
                script_pubkey: crate::types::wire_bytes::wire_slice(&o.script_pubkey),
            })
            .collect();
        let sighash_input = TaprootSighashInput {
            tx_version: psbt.unsigned_tx.version as u32,
            locktime: psbt.unsigned_tx.lock_time,
            prevouts: &prevouts,
            sequences: &sequences,
            spent_outputs: &spent_outputs,
            tx_outputs: &tx_outputs,
            input_index: 0,
            hash_type: SIGHASH_DEFAULT,
            annex_present: false,
            tapleaf_hash: None,
        };
        let sighash = bip341_keypath_sighash(&sighash_input).unwrap();
        assert_eq!(
            &hex_encode(&sighash),
            "90ecc5ee16cde022e26535908bbfdada42bd19b2f7dd1d6db8699946523d4ec3",
            "sighash from parsed PSBT must equal oracle"
        );

        // 4. Sign (internal sk from m/86\'/1\'/0\'/0/2, same seed as the fixture)
        let internal_sk = hex_decode_32arr(KEYSTONE_TAPROOT_INTERNAL_SK_HEX);
        let aux_rand = [0u8; 32];
        let sk_owner = crate::types::SecretBytes::new(internal_sk);
        let witness_sig = sign_p2tr_keypath(
            &P2TRKeypathSignInput {
                internal_sk: &sk_owner,
                merkle_root,
            },
            &sighash,
            &aux_rand,
            SIGHASH_DEFAULT,
        )
        .unwrap();
        let mut sig64 = [0u8; 64];
        sig64.copy_from_slice(&witness_sig);

        // 5. Inject PSBT_IN_TAP_KEY_SIG and serialize
        sign_psbt_p2tr_keypath(
            &mut psbt,
            &PsbtP2TRSignInput {
                input_index: 0,
                internal_key_x,
                tweaked_schnorr_sig: sig64,
            },
        )
        .unwrap();
        let serialized = serialize_psbt(&psbt).expect("fits");
        assert_eq!(&serialized[..5], &PSBT_MAGIC);

        // 6. Parse again → fields exist, signature verifiable
        let reparsed = parse_psbt(&serialized).unwrap();
        let injected = reparsed
            .input_map(0)
            .iter()
            .find(|kv| kv.key == vec![input_type::TAP_KEY_SIG])
            .expect("TAP_KEY_SIG must be present after injection");
        assert_eq!(injected.value.len(), 64);

        // The signature verifies against the output key + sighash (k256 schnorr)
        let output_key_x = decode_p2tr_script_pubkey(&spent_spk).unwrap();
        let vk = k256::schnorr::VerifyingKey::from_bytes((&output_key_x).into()).unwrap();
        let k_sig = k256::schnorr::Signature::try_from(injected.value).unwrap();
        use k256::schnorr::signature::hazmat::PrehashVerifier;
        assert!(
            vk.verify_prehash(&sighash, &k_sig).is_ok(),
            "injected PSBT signature must verify against output key + sighash"
        );
    }

    #[test]
    fn psbt_taproot_keypath_with_key_injects_a_valid_signature() {
        use crate::types::wire_bytes::wire_slice;

        let mut psbt = keystone_taproot_psbt();
        let internal_sk = keystone_taproot_internal_sk();

        sign_psbt_p2tr_keypath_with_key(&mut psbt, 0, &internal_sk, &[0u8; 32], &[0u8; 32])
            .expect("valid keypath signature");

        let injected = psbt
            .input_map(0)
            .iter()
            .find(|kv| kv.key == [input_type::TAP_KEY_SIG])
            .expect("TAP_KEY_SIG injected");
        assert_eq!(injected.value.len(), 64);

        let prev_out = psbt.unsigned_tx.inputs[0].prev_out.clone();
        let (_, spk) = get_utxo_any(psbt.input_map(0), &prev_out).unwrap();
        let output_key_x = decode_p2tr_script_pubkey(wire_slice(&spk)).unwrap();
        let sighash =
            taproot_sighash_for(&psbt, 0, crate::chain::btc::taproot::SIGHASH_DEFAULT).unwrap();
        let vk = k256::schnorr::VerifyingKey::from_bytes((&output_key_x).into()).unwrap();
        let sig = k256::schnorr::Signature::try_from(injected.value).unwrap();
        use k256::schnorr::signature::hazmat::PrehashVerifier;
        assert!(vk.verify_prehash(&sighash, &sig).is_ok());
    }

    #[test]
    fn psbt_taproot_rejects_missing_entropy_without_zero_aux_fallback() {
        let mut psbt = keystone_taproot_psbt();
        let internal_sk = keystone_taproot_internal_sk();
        let error = sign_psbt_p2tr_keypath_with_key(&mut psbt, 0, &internal_sk, &[], &[0u8; 32])
            .unwrap_err();
        assert_eq!(error.kind, ShlosiloErrorKind::EntropyInjectionInvalid);
        assert!(psbt
            .input_map(0)
            .iter()
            .all(|kv| kv.key != [input_type::TAP_KEY_SIG]));
    }

    #[test]
    fn psbt_taproot_aux_is_bound_to_the_reviewed_request() {
        let internal_sk = keystone_taproot_internal_sk();
        let mut first_aux = [0u8; 32];
        let mut first_psbt = keystone_taproot_psbt();
        sign_psbt_p2tr_keypath_with_key_impl(
            &mut first_psbt,
            0,
            &internal_sk,
            &[0x42; 32],
            &[0x11; 32],
            |input, sighash, aux_rand, hash_type, out| {
                first_aux.copy_from_slice(aux_rand);
                crate::chain::btc::taproot::sign_p2tr_keypath_into(
                    input, sighash, aux_rand, hash_type, out,
                )
            },
        )
        .unwrap();

        let mut second_aux = [0u8; 32];
        let mut second_psbt = keystone_taproot_psbt();
        sign_psbt_p2tr_keypath_with_key_impl(
            &mut second_psbt,
            0,
            &internal_sk,
            &[0x42; 32],
            &[0x22; 32],
            |input, sighash, aux_rand, hash_type, out| {
                second_aux.copy_from_slice(aux_rand);
                crate::chain::btc::taproot::sign_p2tr_keypath_into(
                    input, sighash, aux_rand, hash_type, out,
                )
            },
        )
        .unwrap();
        assert_ne!(first_aux, second_aux);
    }

    #[test]
    fn psbt_taproot_rejects_corrupted_signature_before_injection() {
        let mut psbt = keystone_taproot_psbt();
        let internal_sk = keystone_taproot_internal_sk();

        let err = sign_psbt_p2tr_keypath_with_key_impl(
            &mut psbt,
            0,
            &internal_sk,
            &[0u8; 32],
            &[0u8; 32],
            |input, sighash, aux_rand, hash_type, out| {
                let len = crate::chain::btc::taproot::sign_p2tr_keypath_into(
                    input, sighash, aux_rand, hash_type, out,
                )?;
                out[0] ^= 1;
                Ok(len)
            },
        )
        .unwrap_err();

        assert_eq!(err.kind, ShlosiloErrorKind::CryptoSecp256k1SignFailed);
        assert!(
            psbt.input_map(0)
                .iter()
                .all(|kv| kv.key != [input_type::TAP_KEY_SIG]),
            "a corrupted signature must not be injected"
        );
    }

    #[test]
    fn psbt_taproot_rejects_corrupted_non_default_signature_before_injection() {
        let mut psbt = keystone_taproot_psbt();
        psbt.set_input_kv(0, &[input_type::SIGHASH_TYPE], &1u32.to_le_bytes())
            .expect("set SIGHASH_ALL");
        let internal_sk = keystone_taproot_internal_sk();

        let err = sign_psbt_p2tr_keypath_with_key_impl(
            &mut psbt,
            0,
            &internal_sk,
            &[0u8; 32],
            &[0u8; 32],
            |input, sighash, aux_rand, hash_type, out| {
                let len = crate::chain::btc::taproot::sign_p2tr_keypath_into(
                    input, sighash, aux_rand, hash_type, out,
                )?;
                assert_eq!(len, 65);
                assert_eq!(out[64], 0x01);
                out[0] ^= 1;
                Ok(len)
            },
        )
        .unwrap_err();

        assert_eq!(err.kind, ShlosiloErrorKind::CryptoSecp256k1SignFailed);
        assert!(
            psbt.input_map(0)
                .iter()
                .all(|kv| kv.key != [input_type::TAP_KEY_SIG]),
            "a corrupted non-default signature must not be injected"
        );
    }

    #[test]
    fn psbt_taproot_rejects_mismatched_sighash_suffix_before_injection() {
        let mut psbt = keystone_taproot_psbt();
        psbt.set_input_kv(0, &[input_type::SIGHASH_TYPE], &1u32.to_le_bytes())
            .expect("set SIGHASH_ALL");
        let internal_sk = keystone_taproot_internal_sk();

        let err = sign_psbt_p2tr_keypath_with_key_impl(
            &mut psbt,
            0,
            &internal_sk,
            &[0u8; 32],
            &[0u8; 32],
            |input, sighash, aux_rand, hash_type, out| {
                let len = crate::chain::btc::taproot::sign_p2tr_keypath_into(
                    input, sighash, aux_rand, hash_type, out,
                )?;
                assert_eq!(len, 65);
                out[64] = 0x02;
                Ok(len)
            },
        )
        .unwrap_err();

        assert_eq!(err.kind, ShlosiloErrorKind::CryptoSecp256k1SignFailed);
        assert!(
            psbt.input_map(0)
                .iter()
                .all(|kv| kv.key != [input_type::TAP_KEY_SIG]),
            "a mismatched sighash suffix must not be injected"
        );
    }

    fn hex_decode_32arr(s: &str) -> [u8; 32] {
        let v = hex_decode(s.strip_prefix("0x").unwrap_or(s));
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }
    /// Audit #7 P2-01: unit-test the helper directly (moved in from integration tests — invisible to the integration side once pub(crate))
    /// Boundaries: 44/45 (41B), 12/13 (9B), zero-element lower-bound defense, saturation, legitimate magnitudes
    #[test]
    fn helper_count_physically_feasible_boundaries() {
        // 60000 inputs need 2,460,000B wire; the remaining 1000B is rejected
        assert!(!count_physically_feasible(60_000, 1000, 41));
        // locktime margin boundary: 41*1+4=45 fits 1; 44 does not
        assert!(!count_physically_feasible(1, 44, 41));
        assert!(count_physically_feasible(1, 45, 41));
        // 9B/output also reserves locktime (re-review P2-02: outputs previously missed it)
        assert!(!count_physically_feasible(1, 12, 9));
        assert!(count_physically_feasible(1, 13, 9));
        // when remaining < 4, saturate to 0; any count > 0 is rejected
        assert!(!count_physically_feasible(1, 3, 41));
        // legitimate transaction magnitudes are not falsely rejected
        assert!(count_physically_feasible(100, 100 * 41 + 100, 41));
        // Audit #7 P2-01: the zero-element lower bound no longer panics (public API totality lesson)
        assert!(!count_physically_feasible(1, 100, 0));
        assert!(count_physically_feasible(0, 100, 0));
    }
}
