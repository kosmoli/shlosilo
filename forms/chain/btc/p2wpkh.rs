//! BTC P2WPKH full transaction signing (Phase 5 v6 real implementation)
//!
//! Implements:
//! - Base data structures: OutPoint / TxIn / TxOut / Transaction / Witness
//! - BIP-143 segwit sighash algorithm (including hash_prevouts / hash_sequence / hash_outputs)
//! - sign_p2wpkh business function (sighash → ECDSA sign_prehash + verify → DER + sighash byte → witness assembly)
//! - BIP-144 segwit transaction serialization (marker + flag + witness + locktime)
//!
//! ## Algorithm summary
//!
//! **BIP-143 segwit sighash** (P2WPKH):
//! ```text
//! dSHA256(
//!   nVersion ||           // 4-byte LE
//!   hashPrevouts ||       // 32 bytes
//!   hashSequence ||       // 32 bytes
//!   outpoint ||           // 32 + 4 bytes
//!   scriptCode ||         // varint len + script bytes (P2PKH format)
//!   amount ||             // 8-byte LE
//!   nSequence ||          // 4-byte LE
//!   hashOutputs ||        // 32 bytes
//!   nLockTime ||          // 4-byte LE
//!   nHashType             // 4-byte LE
//! )
//! ```text
//!
//! **P2WPKH scriptCode**:
//! ```text
//! 0x1976a914{20-byte-pubkey-hash}88ac
//! ```text
//!
//! **P2WPKH witness** (2 items):
//! ```text
//! [signature-with-sighash-byte, compressed-pubkey]
//! ```text
//!
//! ## Test vectors
//!
//! BIP-143 Native P2WPKH official test vector (sighash + signature + full signed tx verified)

#[cfg(any(feature = "alloc-fallback", test))]
extern crate alloc;
use crate::curve_primitive::secp256k1::{
    base_mul, point_to_compressed, scalar_from_bytes, Secp256k1Point, Secp256k1Scalar,
};
#[cfg(test)]
use crate::encoding::sha256;
use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};
use crate::signature::ecdsa_secp256k1::{self as ecdsa};
use crate::types::SecretBytes;
// Consumers live behind alloc-fallback / cfg(test).
#[cfg(any(feature = "alloc-fallback", test))]
#[allow(unused_imports)]
#[cfg(any(feature = "alloc-fallback", test))]
use alloc::vec;
// Consumers live behind alloc-fallback / cfg(test).
#[cfg(any(feature = "alloc-fallback", test))]
#[allow(unused_imports)]
#[cfg(any(feature = "alloc-fallback", test))]
use alloc::vec::Vec;

// --- Data structures ------------------------------------------------

/// 32-byte txid
pub type Txid = [u8; 32];

/// Outpoint (txid + vout)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutPoint {
    pub txid: Txid,
    pub vout: u32,
}

/// Z4-7a: fixed backplane caps (the XMR H-cut precedent) — the logical
/// lengths drive serialization; over-cap is an explicit Err, never truncation.
/// Measured maxima: the sparrow 12k fixture runs 1 input / 2 outputs.
/// Raised 16 -> 64 (2026-11-15, B-7): a real Sparrow consolidation spent 43 inputs;
/// 16 refused it with an encoding error that blamed the wallet. Now a platform knob
/// (`limits/<profile>.toml`), because this cap sizes a `heapless::Vec` on the stack.
pub const BT_TX_INPUTS_MAX: usize = crate::limits::BT_TX_INPUTS_MAX;
pub const BT_TX_OUTPUTS_MAX: usize = crate::limits::BT_TX_OUTPUTS_MAX;

/// Z4-7a: `vec![a, b]`-shaped construction for the capped model vectors —
/// push + unwrap, so over-cap fails loudly instead of truncating (a bare
/// `collect()` into a capped Vec silently drops).
#[macro_export]
macro_rules! bt_vec {
    ($($x:expr),* $(,)?) => {{
        #[allow(unused_mut)]
        let mut v = heapless::Vec::new();
        $(
            v.push($x).expect("bt_vec over capacity");
        )*
        v
    }};
}
// Re-export for sibling model constructors; consumers live in tests /
// gated surfaces, so the macro import is unused on the no-alloc face —
// the macro itself is allocation-free (fixed backplane).
#[allow(unused_imports)]
pub(crate) use bt_vec;

/// TxIn (with witness)
///
/// Z4-5: scriptSig borrows the wire bytes (sign-time witness items own).
#[derive(Clone, Debug)]
pub struct TxIn<'a> {
    pub prev_out: OutPoint,
    pub script_sig: crate::types::wire_bytes::WireBytes<'a>,
    pub sequence: u32,
    /// witness items (sign-time additions own) — cfg-double-defined:
    /// Vec-shaped on the alloc face (legacy constructors keep `vec![..]`),
    /// borrowed on the no-alloc face (always empty there). The production
    /// core writes witness through the caller's buffer.
    #[cfg(any(feature = "alloc-fallback", test))]
    pub witness: Vec<Vec<u8>>,
    #[cfg(not(any(feature = "alloc-fallback", test)))]
    pub witness: &'a [&'a [u8]],
}

impl<'a> TxIn<'a> {
    /// The empty backplane slot (no allocation).
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn empty() -> Self {
        Self {
            prev_out: OutPoint {
                txid: [0u8; 32],
                vout: 0,
            },
            script_sig: (&[]).into(),
            sequence: 0,
            witness: crate::types::wire_bytes::witness_empty(),
        }
    }

    /// Serialization (BIP-144 legacy format: outpoint + scriptSig + sequence)
    /// Includes the scriptSig length varint
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn serialize_legacy(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + 4 + 1 + self.script_sig.len() + 4);
        out.extend_from_slice(&self.prev_out.txid);
        out.extend_from_slice(&self.prev_out.vout.to_le_bytes());
        encode_varint(&mut out, self.script_sig.len() as u64);
        out.extend_from_slice(&self.script_sig);
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out
    }
}

/// TxOut
///
/// Z4-5: scriptPubKey borrows the wire bytes.
#[derive(Clone, Debug)]
pub struct TxOut<'a> {
    pub value: u64,
    pub script_pubkey: crate::types::wire_bytes::WireBytes<'a>,
}

impl<'a> TxOut<'a> {
    /// The empty backplane slot (no allocation).
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn empty() -> Self {
        Self {
            value: 0,
            script_pubkey: (&[]).into(),
        }
    }
}

impl TxOut<'_> {
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 1 + self.script_pubkey.len());
        out.extend_from_slice(&self.value.to_le_bytes());
        encode_varint(&mut out, self.script_pubkey.len() as u64);
        out.extend_from_slice(&self.script_pubkey);
        out
    }
}

/// Transaction (legacy + segwit format)
///
/// Z4-7a: the input/output vectors are fixed backplanes (heapless, deref to
/// slices) — construction via `vec![]`, over-cap loud.
#[derive(Clone, Debug)]
pub struct Transaction<'a> {
    pub version: i32,
    pub inputs: heapless::Vec<TxIn<'a>, BT_TX_INPUTS_MAX>,
    pub outputs: heapless::Vec<TxOut<'a>, BT_TX_OUTPUTS_MAX>,
    pub lock_time: u32,
}

impl Transaction<'_> {
    /// Legacy full-transaction serialization (no marker/flag, no witness).
    ///
    /// BTC-1 (external audit 2026-11-19): a PSBT legacy input must carry the previous
    /// transaction itself (`PSBT_IN_NON_WITNESS_UTXO`), and that byte string is also the
    /// txid preimage — the only form in which the spent amount and script can be tied to
    /// the outpoint being spent. The crate could serialize a transaction *with* witness
    /// (`serialize_segwit`) but not without, so callers could not build or check that field.
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn serialize_no_witness(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        encode_varint(&mut out, self.inputs.len() as u64);
        for txin in &self.inputs {
            txin.serialize_into(&mut out);
            out.extend_from_slice(&txin.script_sig);
            out.extend_from_slice(&txin.sequence.to_le_bytes());
        }
        encode_varint(&mut out, self.outputs.len() as u64);
        for txout in &self.outputs {
            txout.serialize_into(&mut out);
        }
        out.extend_from_slice(&self.lock_time.to_le_bytes());
        out
    }

    /// The transaction id: double-SHA256 of [`Self::serialize_no_witness`], in the byte
    /// order this crate compares against `OutPoint::txid` (no display-order reversal).
    ///
    /// `None` only if the SHA-256 helper refuses (it cannot for any input); `forms` must not
    /// panic, so the caller decides — the no-panic gate budgets every `expect(` in the crate.
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn txid(&self) -> Option<[u8; 32]> {
        crate::encoding::sha256::hash_twice(&self.serialize_no_witness()).ok()
    }

    /// BIP-144 segwit serialization (marker=0x00, flag=0x01)
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn serialize_segwit(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        out.push(0x00); // marker
        out.push(0x01); // flag

        // inputs
        encode_varint(&mut out, self.inputs.len() as u64);
        for txin in &self.inputs {
            txin.serialize_into(&mut out);
            out.extend_from_slice(&txin.script_sig);
            out.extend_from_slice(&txin.sequence.to_le_bytes());
        }

        // outputs
        encode_varint(&mut out, self.outputs.len() as u64);
        for txout in &self.outputs {
            txout.serialize_into(&mut out);
        }

        // witness
        for txin in &self.inputs {
            encode_varint(&mut out, txin.witness.len() as u64);
            for item in &txin.witness {
                encode_varint(&mut out, item.len() as u64);
                out.extend_from_slice(item);
            }
        }

        out.extend_from_slice(&self.lock_time.to_le_bytes());
        out
    }
}

// impl block helpers (avoids clashing with Transaction method signatures)
impl TxIn<'_> {
    #[cfg(any(feature = "alloc-fallback", test))]
    fn serialize_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.prev_out.txid);
        out.extend_from_slice(&self.prev_out.vout.to_le_bytes());
        encode_varint(out, self.script_sig.len() as u64);
    }
}

impl TxOut<'_> {
    #[cfg(any(feature = "alloc-fallback", test))]
    fn serialize_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.value.to_le_bytes());
        encode_varint(out, self.script_pubkey.len() as u64);
        out.extend_from_slice(&self.script_pubkey);
    }
}

/// BTC varint encoding (used for script_pubkey length etc.)
#[cfg(any(feature = "alloc-fallback", test))]
pub fn encode_varint(out: &mut Vec<u8>, n: u64) {
    let mut buf = [0u8; 9];
    let len = encode_varint_buf(&mut buf, n);
    out.extend_from_slice(&buf[..len]);
}

/// Z4-3: BTC varint into a stack buffer; returns the encoded length.
fn encode_varint_buf(buf: &mut [u8; 9], n: u64) -> usize {
    if n < 0xfd {
        buf[0] = n as u8;
        1
    } else if n <= 0xffff {
        buf[0] = 0xfd;
        buf[1..3].copy_from_slice(&(n as u16).to_le_bytes());
        3
    } else if n <= 0xffff_ffff {
        buf[0] = 0xfe;
        buf[1..5].copy_from_slice(&(n as u32).to_le_bytes());
        5
    } else {
        buf[0] = 0xff;
        buf[1..9].copy_from_slice(&n.to_le_bytes());
        9
    }
}

/// double SHA-256 (used by BIP-143 hashPrevouts / hashSequence / hashOutputs alike)
#[cfg(test)]
fn dsha256(data: &[u8]) -> Result<[u8; 32]> {
    let h1 = sha256::hash(data)?;
    sha256::hash(&h1)
}

// --- BIP-143 sighash algorithm -------------------------------------

/// SIGHASH type
pub(crate) const SIGHASH_ALL: u32 = 1;

/// BIP-143 segwit sighash for P2WPKH input
///
/// **Inputs**:
/// - `tx`: the full transaction
/// - `input_index`: position in tx.inputs of the input being signed
/// - `script_code`: P2WPKH scriptCode = 0x1976a914{20-byte-pubkey-hash}88ac
/// - `amount`: this input's value (satoshis)
/// - `hash_type`: SIGHASH_ALL = 1
///
/// **Returns**: 32-byte sighash
pub fn segwit_sighash_p2wpkh(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    amount: u64,
    hash_type: u32,
) -> Result<[u8; 32]> {
    if input_index >= tx.inputs.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }

    // Z4-3: the BIP-143 digest tree is STREAMED — sha2 updates over the tx
    // fields, no serialized-segment staging Vecs. Byte-identical: the outer
    // double hash covers exactly the same concatenated bytes.
    use sha2::Digest as _;

    // hashPrevouts: dSHA256(all prevouts serialized) — SIGHASH_ALL,
    // without ANYONECANPAY
    let hash_prevouts = {
        let mut inner = sha2::Sha256::new();
        for txin in &tx.inputs {
            inner.update(txin.prev_out.txid);
            inner.update(txin.prev_out.vout.to_le_bytes());
        }
        dsha256_streamed(inner)
    };

    // hashSequence: dSHA256(all sequences) — SIGHASH_ALL, without SINGLE/NONE
    let hash_sequence = {
        let mut inner = sha2::Sha256::new();
        for txin in &tx.inputs {
            inner.update(txin.sequence.to_le_bytes());
        }
        dsha256_streamed(inner)
    };

    // hashOutputs: dSHA256(all outputs serialized) — SIGHASH_ALL
    let hash_outputs = {
        let mut inner = sha2::Sha256::new();
        for txout in &tx.outputs {
            inner.update(txout.value.to_le_bytes());
            let mut varint = [0u8; 9];
            let len = encode_varint_buf(&mut varint, txout.script_pubkey.len() as u64);
            inner.update(&varint[..len]);
            inner.update(crate::types::wire_bytes::wire_slice(&txout.script_pubkey));
        }
        dsha256_streamed(inner)
    };

    // Preimage (BIP-143)
    let mut preimage = sha2::Sha256::new();
    preimage.update(tx.version.to_le_bytes());
    preimage.update(hash_prevouts);
    preimage.update(hash_sequence);
    preimage.update(tx.inputs[input_index].prev_out.txid);
    preimage.update(tx.inputs[input_index].prev_out.vout.to_le_bytes());
    let mut varint = [0u8; 9];
    let len = encode_varint_buf(&mut varint, script_code.len() as u64);
    preimage.update(&varint[..len]);
    preimage.update(script_code);
    preimage.update(amount.to_le_bytes());
    preimage.update(tx.inputs[input_index].sequence.to_le_bytes());
    preimage.update(hash_outputs);
    preimage.update(tx.lock_time.to_le_bytes());
    preimage.update(hash_type.to_le_bytes());
    Ok(dsha256_streamed(preimage))
}

/// Double-SHA256 of a streamed inner hash: SHA256(SHA256(x)).
fn dsha256_streamed(inner: sha2::Sha256) -> [u8; 32] {
    use sha2::Digest as _;
    let first = inner.finalize();
    sha2::Sha256::digest(first).into()
}

// --- P2WPKH signing business ---------------------------------------

/// P2WPKH signing input (per-input info)
///
/// P1-03: private keys use `SecretBytes<32>` — no Clone, no Debug, ZeroizeOnDrop, constant-time comparison.
pub struct P2WPKHSignInput<'k> {
    /// Index of the input being signed
    pub input_index: usize,
    /// This input's private key (32 bytes) — borrowed, forwarded with zero copies
    pub private_key: &'k SecretBytes<32>,
    /// This input's value (satoshis)
    pub amount: u64,
    /// pubkey hash (20 bytes) = witness program
    pub pubkey_hash: [u8; 20],
}

/// P2WPKH signing output
#[derive(Clone, Debug)]
#[cfg(any(feature = "alloc-fallback", test))]
pub struct P2WPKHSignedTx {
    /// Full signed transaction bytes
    pub tx_bytes: Vec<u8>,
    /// signature DER + sighash byte (per-input)
    pub signatures: Vec<Vec<u8>>,
}

/// Sign a P2WPKH transaction
///
/// 1. Compute the BIP-143 sighash
/// 2. ECDSA sign_prehash
/// 3. DER encoding + append the sighash byte (0x01)
/// 4. Assemble into input.witness: [signature_with_sighash, compressed_pubkey]
/// 5. Serialize the full transaction (BIP-144 segwit format)
#[cfg(any(feature = "alloc-fallback", test))]
pub fn sign_p2wpkh(
    tx: &mut Transaction,
    sign_input: &P2WPKHSignInput<'_>,
) -> Result<P2WPKHSignedTx> {
    let (sig_with_sighash, compressed) = sign_p2wpkh_core(tx, sign_input)?;
    // witness: [signature_with_sighash, compressed_pubkey] + the legacy
    // signed-tx view (test/convenience surface; production calls the core).
    let input_idx = sign_input.input_index;
    if input_idx >= tx.inputs.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let sig_bytes: Vec<u8> = sig_with_sighash.iter().copied().collect();
    tx.inputs[input_idx].witness.clear();
    tx.inputs[input_idx].witness.push(sig_bytes.clone());
    tx.inputs[input_idx].witness.push(compressed.to_vec());
    let tx_bytes = tx.serialize_segwit();

    Ok(P2WPKHSignedTx {
        tx_bytes,
        signatures: vec![sig_bytes],
    })
}

/// Z4-3: the signing core — sighash -> ECDSA sign_prehash + verify -> DER + sighash byte ->
/// compressed pubkey. READ-ONLY over the transaction (no clone, no witness
/// staging, no serialization); the production PSBT path consumes the pair
/// directly.
pub fn sign_p2wpkh_core(
    tx: &Transaction,
    sign_input: &P2WPKHSignInput<'_>,
) -> Result<(heapless::Vec<u8, 72>, [u8; 33])> {
    // 1. scriptCode = `76a914{20-byte-pubkey-hash}88ac` (raw P2PKH, **without**
    // the length prefix) — fixed 25 bytes, stack.
    let mut script_code = [0u8; 25];
    script_code[0] = 0x76; // OP_DUP
    script_code[1] = 0xa9; // OP_HASH160
    script_code[2] = 0x14; // push 20 bytes
    script_code[3..23].copy_from_slice(&sign_input.pubkey_hash);
    script_code[23] = 0x88; // OP_EQUALVERIFY
    script_code[24] = 0xac; // OP_CHECKSIG

    // 2. BIP-143 sighash
    let sighash = segwit_sighash_p2wpkh(
        tx,
        sign_input.input_index,
        &script_code,
        sign_input.amount,
        SIGHASH_ALL,
    )?;

    // 3. ECDSA sign_prehash + verify
    let sk = scalar_from_bytes(sign_input.private_key.expose())?;
    let pk_point = base_mul(&sk);
    sign_p2wpkh_core_with_key(&sk, &pk_point, &sighash)
}

fn sign_p2wpkh_core_with_key(
    sk: &Secp256k1Scalar,
    pk_point: &Secp256k1Point,
    sighash: &[u8; 32],
) -> Result<(heapless::Vec<u8, 72>, [u8; 33])> {
    let sig = ecdsa::sign_and_verify(sk, pk_point, sighash)?;

    // 4. DER + sighash byte (DER at most 72B + sighash 1B; overflow errors explicitly)
    let mut sig_with_sighash = ecdsa::to_der(&sig)?;
    sig_with_sighash
        .push(SIGHASH_ALL as u8)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;

    // 5. compressed pubkey
    let compressed = point_to_compressed(pk_point);

    Ok((sig_with_sighash, compressed))
}

// --- Helpers: hex decode -------------------------------------------

#[cfg(test)]
/// hex string → bytes
fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

#[cfg(test)]
fn hex_nibble(c: u8) -> Result<u8> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)),
    }
}

// --- Unit tests ----------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::curve_primitive::secp256k1::point_to_compressed;

    /// BIP-143 Native P2WPKH official test vector
    /// Source: https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki
    #[test]
    fn bip143_native_p2wpkh_test_vector() {
        // Unsigned transaction (hex)
        let unsigned_tx_hex = "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000";
        let _unsigned_tx_bytes = hex_decode(unsigned_tx_hex).unwrap();

        // Input 0: P2PK (regular), 6.25 BTC
        // Input 1: P2WPKH (to be signed), 6 BTC
        let _input0_txid =
            hex_decode("fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f").unwrap();
        let _input1_txid =
            hex_decode("ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a").unwrap();

        // Build the Transaction
        // Input 0
        let input0 = TxIn {
            prev_out: OutPoint {
                txid: {
                    let mut t = [0u8; 32];
                    t.copy_from_slice(
                        &hex_decode(
                            "fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f",
                        )
                        .unwrap(),
                    );
                    t
                },
                vout: 0,
            },
            script_sig: Vec::new().into(),
            sequence: 0xffffffee,
            witness: crate::types::wire_bytes::witness_empty(),
        };

        // Input 1 (P2WPKH)
        let input1 = TxIn {
            prev_out: OutPoint {
                txid: {
                    let mut t = [0u8; 32];
                    t.copy_from_slice(
                        &hex_decode(
                            "ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a",
                        )
                        .unwrap(),
                    );
                    t
                },
                vout: 1,
            },
            script_sig: Vec::new().into(),
            sequence: 0xffffffff,
            witness: crate::types::wire_bytes::witness_empty(),
        };

        // Outputs
        let output0 = TxOut {
            value: 0x0000000006b22c20, // = 0x06b22c20 = 112400416 sat
            script_pubkey: hex_decode("76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac")
                .unwrap()
                .into(),
        };
        let output1 = TxOut {
            value: 0x000000000d519390, // = 0x0d519390 = 223580816 sat
            script_pubkey: hex_decode("76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac")
                .unwrap()
                .into(),
        };

        let tx = Transaction {
            version: 1,
            inputs: bt_vec![input0, input1],
            outputs: bt_vec![output0, output1],
            lock_time: 0x11,
        };

        // P2WPKH witness program / scriptCode (raw 25 bytes, no length prefix)
        let pubkey_hash = {
            let mut p = [0u8; 20];
            p.copy_from_slice(&hex_decode("1d0f172a0ecb48aee1be1f2687d2963ae33f71a1").unwrap());
            p
        };
        let mut script_code = Vec::with_capacity(25);
        script_code.push(0x76);
        script_code.push(0xa9);
        script_code.push(0x14);
        script_code.extend_from_slice(&pubkey_hash);
        script_code.push(0x88);
        script_code.push(0xac);

        // BIP-143 sighash
        let sighash = segwit_sighash_p2wpkh(
            &tx,
            1, // input_index = 1 (P2WPKH input)
            &script_code,
            600_000_000, // 6 BTC
            SIGHASH_ALL,
        )
        .unwrap();

        // Expected sighash
        let expected_sighash =
            hex_decode("c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670").unwrap();
        assert_eq!(
            &sighash[..],
            &expected_sighash[..],
            "BIP-143 Native P2WPKH sighash mismatch"
        );

        // Sign
        let mut key_buf = {
            let mut k = [0u8; 32];
            k.copy_from_slice(
                &hex_decode("619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9")
                    .unwrap(),
            );
            k
        };
        let private_key = SecretBytes::take(&mut key_buf);
        let sk = scalar_from_bytes(private_key.expose()).unwrap();
        let sig = ecdsa::sign(&sk, &sighash).unwrap();

        // Expected signature
        let expected_sig = hex_decode("304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee")
            .unwrap();

        // Convert the shlosilo signature to DER for comparison
        let sig_der = ecdsa::to_der(&sig).unwrap();
        assert_eq!(&sig_der[..], &expected_sig[..], "ECDSA signature mismatch");

        // pubkey verification
        let pk = base_mul(&sk);
        let expected_pubkey =
            hex_decode("025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357")
                .unwrap();
        let pk_bytes = point_to_compressed(&pk);
        assert_eq!(&pk_bytes[..], &expected_pubkey[..], "pubkey mismatch");
    }

    /// Full sign_p2wpkh business function (using the BIP-143 test vector)
    #[test]
    fn sign_p2wpkh_full_pipeline() {
        // Build input 1 (P2WPKH)
        let input1 = TxIn {
            prev_out: OutPoint {
                txid: {
                    let mut t = [0u8; 32];
                    t.copy_from_slice(
                        &hex_decode(
                            "ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a",
                        )
                        .unwrap(),
                    );
                    t
                },
                vout: 1,
            },
            script_sig: Vec::new().into(),
            sequence: 0xffffffff,
            witness: crate::types::wire_bytes::witness_empty(),
        };

        // Input 0 (P2PK, not signed by us, but needed for hashPrevouts/sequence)
        let input0 = TxIn {
            prev_out: OutPoint {
                txid: {
                    let mut t = [0u8; 32];
                    t.copy_from_slice(
                        &hex_decode(
                            "fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f",
                        )
                        .unwrap(),
                    );
                    t
                },
                vout: 0,
            },
            script_sig: Vec::new().into(),
            sequence: 0xffffffee,
            witness: crate::types::wire_bytes::witness_empty(),
        };

        let output0 = TxOut {
            value: 0x0000000006b22c20,
            script_pubkey: hex_decode("76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac")
                .unwrap()
                .into(),
        };
        let output1 = TxOut {
            value: 0x000000000d519390,
            script_pubkey: hex_decode("76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac")
                .unwrap()
                .into(),
        };

        let mut tx = Transaction {
            version: 1,
            inputs: bt_vec![input0, input1],
            outputs: bt_vec![output0, output1],
            lock_time: 0x11,
        };

        let mut key_buf = {
            let mut k = [0u8; 32];
            k.copy_from_slice(
                &hex_decode("619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9")
                    .unwrap(),
            );
            k
        };
        let private_key = SecretBytes::take(&mut key_buf);

        let pubkey_hash = {
            let mut p = [0u8; 20];
            p.copy_from_slice(&hex_decode("1d0f172a0ecb48aee1be1f2687d2963ae33f71a1").unwrap());
            p
        };

        let sign_input = P2WPKHSignInput {
            input_index: 1,
            private_key: &private_key,
            amount: 600_000_000,
            pubkey_hash,
        };

        let signed = sign_p2wpkh(&mut tx, &sign_input).unwrap();

        // Verify witness assembly: each item is [varint_len][bytes]
        // Input 1 witness: [sig+01, pubkey] (2 items)
        assert_eq!(tx.inputs[1].witness.len(), 2);

        // Verify the signature ends with sighash byte 0x01
        let sig_witness = &tx.inputs[1].witness[0];
        assert_eq!(
            sig_witness[sig_witness.len() - 1],
            0x01,
            "sighash byte should be 0x01"
        );

        // Verify the pubkey
        let pk_witness = &tx.inputs[1].witness[1];
        let expected_pubkey =
            hex_decode("025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357")
                .unwrap();
        assert_eq!(&pk_witness[..], &expected_pubkey[..]);

        // Verify the serialization contains marker (0x00) + flag (0x01)
        assert_eq!(signed.tx_bytes[4], 0x00, "segwit marker");
        assert_eq!(signed.tx_bytes[5], 0x01, "segwit flag");
    }

    /// hash_prevouts standalone test (BIP-143 official value)
    #[test]
    fn hash_prevouts_bip143() {
        // input 0 outpoint + input 1 outpoint
        let mut buf = Vec::new();
        buf.extend_from_slice(
            &hex_decode("fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f")
                .unwrap(),
        );
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(
            &hex_decode("ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a")
                .unwrap(),
        );
        buf.extend_from_slice(&1u32.to_le_bytes());
        let h = dsha256(&buf).unwrap();
        let expected =
            hex_decode("96b827c8483d4e9b96712b6713a7b68d6e8003a781feba36c31143470b4efd37").unwrap();
        assert_eq!(&h[..], &expected[..], "hash_prevouts mismatch");
    }

    /// hash_sequence standalone test
    #[test]
    fn hash_sequence_bip143() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0xffffffeeu32.to_le_bytes());
        buf.extend_from_slice(&0xffffffffu32.to_le_bytes());
        let h = dsha256(&buf).unwrap();
        let expected =
            hex_decode("52b0a642eea2fb7ae638c36f6252b6750293dbe574a806984b8e4d8548339a3b").unwrap();
        assert_eq!(&h[..], &expected[..], "hash_sequence mismatch");
    }

    /// hash_outputs standalone test
    #[test]
    fn hash_outputs_bip143() {
        let mut buf = Vec::new();
        // output 0
        buf.extend_from_slice(&0x0000000006b22c20u64.to_le_bytes());
        // varstr scriptPubKey: length prefix (0x19 = 25) + 25 bytes raw
        buf.push(0x19);
        buf.extend_from_slice(
            &hex_decode("76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac").unwrap(),
        );
        // output 1
        buf.extend_from_slice(&0x000000000d519390u64.to_le_bytes());
        buf.push(0x19);
        buf.extend_from_slice(
            &hex_decode("76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac").unwrap(),
        );

        let h = dsha256(&buf).unwrap();
        let expected =
            hex_decode("863ef3e1a92afbfdb97f31ad0fc7683ee943e9abcf2501590ff8f6551f47e5e5").unwrap();
        assert_eq!(&h[..], &expected[..], "hash_outputs mismatch");
    }

    /// A3c F-21 (2026-11-19 audit, closed 2026-11-20): byte-for-byte comparison against the signed
    /// transaction published in BIP-143 for the native P2WPKH example.
    ///
    /// The previous version of this test deleted input 0's scriptSig ("we simplify by leaving it
    /// empty") and then asserted only `len() > 200`, so it pinned nothing about the bytes and could not
    /// fail for any serialization defect. The fixture below is the BIP text itself: input 0 is the P2PK
    /// input carrying its real scriptSig, input 1 is the P2WPKH input this library signs, and the
    /// expected value is the BIP's signed transaction.
    #[test]
    fn serialize_full_signed_tx_bip144() {
        // BIP-143 native P2WPKH example, signed transaction (verbatim from the BIP).
        const EXPECTED_SIGNED_TX: &str = "01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f00000000494830450221008b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c0489bc22ede944ccf4ecbab4cc618ef3ed01eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac000247304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee0121025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee635711000000";
        // input 0 (P2PK) scriptSig, taken from the same signed transaction.
        const IN0_SCRIPTSIG: &str = "4830450221008b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c0489bc22ede944ccf4ecbab4cc618ef3ed01";

        let input0 = TxIn {
            prev_out: OutPoint {
                txid: {
                    let mut t = [0u8; 32];
                    t.copy_from_slice(
                        &hex_decode(
                            "fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f",
                        )
                        .unwrap(),
                    );
                    t
                },
                vout: 0,
            },
            script_sig: hex_decode(IN0_SCRIPTSIG).unwrap().into(),
            sequence: 0xffff_ffee,
            witness: crate::types::wire_bytes::witness_empty(),
        };
        let input1 = TxIn {
            prev_out: OutPoint {
                txid: {
                    let mut t = [0u8; 32];
                    t.copy_from_slice(
                        &hex_decode(
                            "ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a",
                        )
                        .unwrap(),
                    );
                    t
                },
                vout: 1,
            },
            script_sig: Vec::new().into(),
            sequence: 0xffff_ffff,
            witness: crate::types::wire_bytes::witness_empty(),
        };
        let output0 = TxOut {
            value: 0x0000000006b22c20, // 112,340,000 sat
            script_pubkey: hex_decode("76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac")
                .unwrap()
                .into(),
        };
        let output1 = TxOut {
            value: 0x000000000d519390, // 223,450,000 sat
            script_pubkey: hex_decode("76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac")
                .unwrap()
                .into(),
        };

        let mut tx = Transaction {
            version: 1,
            inputs: bt_vec![input0, input1],
            outputs: bt_vec![output0, output1],
            lock_time: 0x11,
        };

        let mut key_buf = {
            let mut k = [0u8; 32];
            k.copy_from_slice(
                &hex_decode("619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9")
                    .unwrap(),
            );
            k
        };
        let private_key = SecretBytes::take(&mut key_buf);
        let pubkey_hash = {
            let mut p = [0u8; 20];
            p.copy_from_slice(&hex_decode("1d0f172a0ecb48aee1be1f2687d2963ae33f71a1").unwrap());
            p
        };

        let sign_input = P2WPKHSignInput {
            input_index: 1,
            private_key: &private_key,
            amount: 600_000_000,
            pubkey_hash,
        };

        let signed = sign_p2wpkh(&mut tx, &sign_input).unwrap();
        let expected = hex_decode(EXPECTED_SIGNED_TX).unwrap();
        assert_eq!(
            signed.tx_bytes.len(),
            expected.len(),
            "signed tx length differs from the BIP-143 fixture"
        );
        assert_eq!(
            &signed.tx_bytes[..],
            &expected[..],
            "signed tx differs from the BIP-143 fixture"
        );
    }

    #[test]
    fn sign_p2wpkh_core_rejects_wrong_public_key() {
        let sk = scalar_from_bytes(&[1u8; 32]).unwrap();
        let pk = base_mul(&sk);
        let wrong_sk = scalar_from_bytes(&[2u8; 32]).unwrap();
        let wrong_pk = base_mul(&wrong_sk);
        assert_ne!(pk, wrong_pk);

        let err_kind = sign_p2wpkh_core_with_key(&sk, &wrong_pk, &[0xab; 32])
            .err()
            .map(|err| err.kind);

        assert_eq!(err_kind, Some(ShlosiloErrorKind::CryptoSecp256k1SignFailed));
    }
}
