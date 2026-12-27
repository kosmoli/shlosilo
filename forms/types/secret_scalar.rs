//! SecretScalar: a non-Copy dalek Scalar secret owner (audits #9-#10 P1)
//!
//! Design (audit #10 P1-01/P1-02 refactor):
//! - **Whitelisted operations**: never expose `&Scalar` to callers — `Scalar: Copy`, so any callback
//!   returning a generic `R` or `&Scalar` lets the value escape (reproduced by the 10th re-review
//!   with a minimal out-of-repo program). All consumption goes through this module's whitelist: point mul / scalar add / write_bytes.
//! - **Internal Zeroizing<Scalar>**: construction never establishes a plain `let s: Scalar` intermediate binding
//!   (last round's `let s = ...; Self { scalar: s }` source binding was not covered by any wrapper's Drop —
//!   for a Copy type, copying into the owner after construction cannot prove the source stack slot was erased).
//! - If arithmetic results need continued protection, this module returns a new SecretScalar; public point results
//!   (EdwardsPoint/compressed bytes) are not secrets and are returned directly.

use curve25519_dalek::scalar::Scalar;
use zeroize::Zeroize;

pub struct SecretScalar {
    scalar: Zeroizing<Scalar>,
}

// Zeroizing<Scalar> provides Deref<Target=Scalar> and Drop zeroization
use zeroize::Zeroizing;

impl SecretScalar {
    /// Construct from bytes. raw is the caller's buffer — this function builds the Scalar directly
    /// inside a Zeroizing; no plain `let s: Scalar` intermediate binding ever lands.
    pub fn from_bytes_mod_order(raw: [u8; 32]) -> Self {
        Self {
            scalar: Zeroizing::new(Scalar::from_bytes_mod_order(raw)),
        }
    }

    /// Construct from a byte slice (e.g. the expose() result of an existing owner like view_sec).
    pub fn from_slice(bytes: &[u8; 32]) -> Self {
        Self::from_bytes_mod_order(*bytes)
    }

    /// Whether the reduced scalar is zero.
    pub fn is_zero(&self) -> bool {
        *self.scalar == Scalar::ZERO
    }

    /// Whitelist: scalar addition (bytes form, monero key_offset derivation).
    /// Returns a new owner. Audit #11 P1-01: expressions go straight into the owner — the previous
    /// version's three plain bindings `let o = ...; let sum = ...; let out = ...;`
    /// (whose comment claimed "temporary o is taken over by Zeroizing", contradicting the code) are all eliminated
    pub fn add_bytes(&self, other: &[u8; 32]) -> Self {
        Self {
            scalar: Zeroizing::new(*self.scalar + Scalar::from_bytes_mod_order(*other)),
        }
    }

    /// Whitelist: basepoint multiplication (r·G) → compressed point (public value).
    pub fn mul_basepoint(&self) -> [u8; 32] {
        use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
        self.with(|v| (ED25519_BASEPOINT_TABLE * v).compress().to_bytes())
    }

    /// Whitelist: arbitrary point multiplication (point * scalar) → compressed point (public value).
    /// Accepts compressed point bytes (decompressed internally). Audit #11 P0-01: decompression failure returns Err
    /// (untrusted point encodings can arrive from hostile signing requests — an expect panic on device
    /// with panic=abort is a full-device DoS; restores the pre-refactor totality)
    pub fn mul_point(
        &self,
        point_bytes: &[u8; 32],
    ) -> Result<[u8; 32], crate::error::ShlosiloError> {
        let point: curve25519_dalek::EdwardsPoint =
            curve25519_dalek::edwards::CompressedEdwardsY(*point_bytes)
                .decompress()
                .ok_or_else(|| {
                    crate::error::ShlosiloError::new(
                        crate::error::ShlosiloErrorKind::EncodingInvalidFormat,
                    )
                })?;
        Ok(self.with(|v| (point * v).compress().to_bytes()))
    }

    /// Whitelist: arbitrary point multiplication whose compressed result is
    /// secret (for example an ECDH shared point). The byte slot is owned from
    /// creation and zeroized on drop; use `mul_point` only for public results.
    pub fn mul_point_secret(
        &self,
        point_bytes: &[u8; 32],
    ) -> Result<crate::types::SecretBytes<32>, crate::error::ShlosiloError> {
        let point: curve25519_dalek::EdwardsPoint =
            curve25519_dalek::edwards::CompressedEdwardsY(*point_bytes)
                .decompress()
                .ok_or_else(|| {
                    crate::error::ShlosiloError::new(
                        crate::error::ShlosiloErrorKind::EncodingInvalidFormat,
                    )
                })?;
        Ok(self.with(|v| {
            let shared_point = Zeroizing::new(point * v);
            let mut shared = Zeroizing::new(shared_point.compress().to_bytes());
            crate::types::SecretBytes::take(&mut shared)
        }))
    }

    /// Whitelist: point multiplication + cofactor (8Ra = (A_v·r)·8 variant, compressed point input).
    /// The compressed result is secret and stays inside `SecretBytes` until the caller explicitly borrows it.
    pub fn mul_point_cofactor(
        &self,
        point_bytes: &[u8; 32],
    ) -> Result<crate::types::SecretBytes<32>, crate::error::ShlosiloError> {
        let point: curve25519_dalek::EdwardsPoint =
            curve25519_dalek::edwards::CompressedEdwardsY(*point_bytes)
                .decompress()
                .ok_or_else(|| {
                    crate::error::ShlosiloError::new(
                        crate::error::ShlosiloErrorKind::EncodingInvalidFormat,
                    )
                })?;
        Ok(self.with(|v| cofactor_compress(Zeroizing::new(point * v))))
    }

    /// Whitelist: multi-scalar multiplication (monero stealth = B_dest + Hs·G).
    /// Returns a compressed point (public value).
    pub fn mul_basepoint_add_point(&self, point: &curve25519_dalek::EdwardsPoint) -> [u8; 32] {
        use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
        self.with(|v| (point + ED25519_BASEPOINT_TABLE * v).compress().to_bytes())
    }

    /// Whitelist: field addition, in-place accumulation (blinding mask accumulation).
    /// Audit #12 P1-01: takes an owner input — the old signature add_assign(&Scalar) made a plain Scalar
    /// held by callers (a secret not managed by any owner) a legitimate input;
    /// now only another SecretScalar is accepted.
    pub fn add_assign(&mut self, other: &SecretScalar) {
        *self.scalar += *other.scalar;
    }

    /// Whitelist: explicit immediate zeroization (normal-path cleanup; error paths covered by Drop).
    pub fn zeroize_now(&mut self) {
        self.scalar.zeroize();
    }

    /// Whitelist: add another SecretScalar → new SecretScalar.
    /// Audit #11 P1-01: expressions go straight into the owner (last version built a plain sum first, then copied)
    pub fn add_secret(&self, other: &SecretScalar) -> SecretScalar {
        Self {
            scalar: Zeroizing::new(self.with(|a| other.with(|b| a + b))),
        }
    }

    /// Whitelist: subtract another SecretScalar → new SecretScalar.
    /// genRctSimple's last input `a[last] = Σout_masks − Σprev_pseudo`.
    pub fn sub_secret(&self, other: &SecretScalar) -> SecretScalar {
        Self {
            scalar: Zeroizing::new(self.with(|a| other.with(|b| a - b))),
        }
    }

    /// Whitelist: write out bytes (public consumption such as wire serialization).
    pub fn write_bytes(&self, out: &mut [u8; 32]) {
        *out = self.scalar.to_bytes();
    }

    /// Read a copy of the bytes (audit #12 P1-01: narrowed to crate-private — the public API must not let
    /// secrets Copy-escape; consumers could only rely on the convention "go straight into the next owner/hash",
    /// which the type system cannot enforce; legitimate in-crate uses: wire serialization before push_take, test assertions).
    // Chain axis: today the only runtime caller family is the XMR sum-of-masks
    // accumulator (`chain::xmr::tx_signer`), so a build without that chain sees it as
    // unused. The accessor itself stays on every face (its API-surface pin below is
    // chain-independent) — only the lint is relaxed.
    #[cfg_attr(not(feature = "chain-xmr"), allow(dead_code))]
    pub(crate) fn to_bytes(&self) -> [u8; 32] {
        self.scalar.to_bytes()
    }

    /// Internal: controlled borrow (only for this module's whitelist implementations)
    fn with<R>(&self, f: impl FnOnce(&Scalar) -> R) -> R {
        f(&self.scalar)
    }
}

/// Cofactor-multiply a secret point and compress it without ever binding the
/// cofactor result as a plain `EdwardsPoint`.
pub(crate) fn cofactor_compress(
    point: Zeroizing<curve25519_dalek::EdwardsPoint>,
) -> crate::types::SecretBytes<32> {
    let cofactored = Zeroizing::new(point.mul_by_cofactor());
    let mut bytes = Zeroizing::new(cofactored.compress().to_bytes());
    crate::types::SecretBytes::take(&mut bytes)
}

impl core::fmt::Debug for SecretScalar {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretScalar([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    static_assertions::assert_not_impl_any!(SecretScalar: Clone, Copy);

    /// Audit #10 P1-01: the whitelisted API no longer exposes &Scalar — point mul/addition returns a public point
    /// or a new owner; there is no generic callback that could copy the underlying Scalar out.
    /// (The old API `with_scalar<R>(&self, f: impl FnOnce(&Scalar) -> R)` was removed:
    ///  with Scalar: Copy, `|s| *s` could legally escape — re-review judged it an owner-escape vulnerability)
    #[test]
    fn whitelist_ops_return_public_or_owner() {
        let owner = SecretScalar::from_bytes_mod_order([0x77u8; 32]);
        // point mul: returns a compressed point (public value) — no Scalar escape path
        let pub_point = owner.mul_basepoint();
        assert_ne!(pub_point, [0u8; 32]);
        // scalar add: returns a new owner
        let sum = owner.add_bytes(&[0x11u8; 32]);
        let mut expect = [0u8; 32];
        expect.copy_from_slice(
            &(Scalar::from_bytes_mod_order([0x77u8; 32])
                + Scalar::from_bytes_mod_order([0x11u8; 32]))
            .to_bytes(),
        );
        assert_eq!(sum.to_bytes(), expect);
    }

    /// Audit #10 P1-02: construction establishes no plain let s intermediate binding (a Zeroizing<Scalar>
    /// internally); this test locks the API surface against regression.
    #[test]
    fn construction_contract() {
        // Note: from_bytes_mod_order reduces mod l — non-canonical encodings (e.g. all bytes 0x42)
        // change their byte representation; tests use canonical small scalars (0x42 only in the lowest byte)
        let mut raw = [0u8; 32];
        raw[0] = 0x42;
        let owner = SecretScalar::from_bytes_mod_order(raw);
        let mut out = [0u8; 32];
        owner.write_bytes(&mut out);
        assert_eq!(out, raw);
        // mul_basepoint (BP+ scenario)
        let p = owner.mul_basepoint();
        assert_ne!(p, [0u8; 32]);
    }

    #[test]
    fn secret_point_multiplication_returns_drop_zeroized_owner() {
        let owner = SecretScalar::from_bytes_mod_order([0x77u8; 32]);
        let point = curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
            * &curve25519_dalek::Scalar::from(9u8);
        let point_bytes = point.compress().to_bytes();
        let mut slot = core::mem::MaybeUninit::<crate::types::SecretBytes<32>>::uninit();
        // SAFETY: initialize the returned owner and observe its real byte
        // storage after Drop; the stack allocation remains live.
        unsafe {
            let slot_ptr = slot.as_mut_ptr();
            slot_ptr.write(owner.mul_point_secret(&point_bytes).expect("secret point"));
            let bytes_ptr = (*slot_ptr).expose() as *const [u8; 32];
            assert!((*bytes_ptr).iter().any(|&byte| byte != 0));
            core::ptr::drop_in_place(slot_ptr);
            assert_eq!(*bytes_ptr, [0u8; 32]);
        }
    }

    /// Audit #11 P0-01: untrusted compressed point decompression failure → Err (no panic).
    /// The re-review reproduced the panic with an out-of-repo PoC using [0x02;32] (on device = abort/DoS).
    /// Totality is a hard gate for this type's API — any regression fails.
    #[test]
    fn invalid_point_encoding_returns_err_not_panic() {
        let owner = SecretScalar::from_bytes_mod_order([0x42u8; 32]);
        // [0x02;32] is not a valid compressed point (the re-review PoC's encoding)
        assert!(owner.mul_point(&[0x02u8; 32]).is_err());
        assert!(owner.mul_point_cofactor(&[0x02u8; 32]).is_err());
        // valid points still work (no false positives)
        let pt = curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
            * &curve25519_dalek::Scalar::from(1u8);
        let pt_bytes = pt.compress().to_bytes();
        assert!(owner.mul_point(&pt_bytes).is_ok());
        assert!(owner.mul_point_secret(&pt_bytes).is_ok());
        assert!(owner.mul_point_cofactor(&pt_bytes).is_ok());
    }

    /// add_secret: owner + owner → owner (field arithmetic fully closed)
    #[test]
    fn add_secret_returns_owner() {
        let a = SecretScalar::from_bytes_mod_order([1u8; 32]);
        let b = SecretScalar::from_bytes_mod_order([2u8; 32]);
        let c = a.add_secret(&b);
        let mut out = [0u8; 32];
        c.write_bytes(&mut out);
        let expect =
            Scalar::from_bytes_mod_order([1u8; 32]) + Scalar::from_bytes_mod_order([2u8; 32]);
        assert_eq!(out, expect.to_bytes());
    }

    /// sub_secret: owner − owner → owner (used for genRctSimple's last mask)
    #[test]
    fn sub_secret_returns_owner() {
        let a = SecretScalar::from_bytes_mod_order([7u8; 32]);
        let b = SecretScalar::from_bytes_mod_order([3u8; 32]);
        let c = a.sub_secret(&b);
        let mut out = [0u8; 32];
        c.write_bytes(&mut out);
        let expect =
            Scalar::from_bytes_mod_order([7u8; 32]) - Scalar::from_bytes_mod_order([3u8; 32]);
        assert_eq!(out, expect.to_bytes());
    }

    /// Audit #12 P1-01 API gate: whitelisted inputs/outputs create no plain Scalar channels —
    /// add_assign only accepts owners; to_bytes exits the public surface (pub(crate), integration tests
    /// are rejected at compile time); public outputs are only compressed points (public values) and write_bytes (into the caller's buffer).
    #[test]
    fn add_assign_owner_only_api_gate() {
        assert!(core::mem::needs_drop::<SecretScalar>());
        static_assertions::assert_not_impl_any!(SecretScalar: Clone, Copy);
        let mut acc = SecretScalar::from_bytes_mod_order([1u8; 32]);
        let b = SecretScalar::from_bytes_mod_order([2u8; 32]);
        acc.add_assign(&b);
        let mut out = [0u8; 32];
        acc.write_bytes(&mut out);
        let expect =
            Scalar::from_bytes_mod_order([1u8; 32]) + Scalar::from_bytes_mod_order([2u8; 32]);
        assert_eq!(out, expect.to_bytes());
    }

    #[test]
    fn cofactor_compress_keeps_the_point_owner_until_compression() {
        let source = include_str!("secret_scalar.rs");
        let start = source
            .find("pub(crate) fn cofactor_compress")
            .expect("cofactor helper exists");
        let rest = &source[start..];
        let end = rest.find("impl core::fmt::Debug").expect("helper end");
        let body = &rest[..end];
        assert!(body.contains("Zeroizing::new(point.mul_by_cofactor())"));
        assert!(!body.contains("point.mul_by_cofactor().compress()"));
    }

    #[test]
    fn production_cofactor_sites_use_the_owner_helper() {
        fn body<'a>(source: &'a str, name: &str) -> &'a str {
            let start = source.find(name).expect("production function exists");
            let rest = &source[start..];
            let end = rest.find("\n}\n").expect("production function end");
            &rest[..end + 3]
        }
        let signer = include_str!("../chain/xmr/tx_signer.rs");
        let derive_output = body(signer, "fn derive_output(");
        assert!(derive_output.contains("cofactor_compress(ecdh_point)"));
        assert!(!derive_output.contains("mul_by_cofactor"));

        let subaddress = include_str!("../chain/xmr/subaddress.rs");
        let calc_offset = body(subaddress, "pub fn calc_output_key_offset_owned(");
        assert!(calc_offset.contains("cofactor_compress(shared_point)"));
        assert!(!calc_offset.contains("mul_by_cofactor"));
    }

    #[test]
    fn reviewed_secret_paths_build_owners_directly() {
        fn body<'a>(source: &'a str, name: &str) -> &'a str {
            let start = source.find(name).expect("production function exists");
            let rest = &source[start..];
            let end = rest.find("\n}\n").expect("production function end");
            &rest[..end + 3]
        }
        let export = include_str!("../chain/xmr/key_image_export.rs");
        let encrypt = body(export, "fn encrypt_export_payload_into");
        assert!(encrypt.contains("zeroize::Zeroizing::new("));
        assert!(encrypt.contains("reduce_scalar_to_dalek(view_sk)"));
        assert!(!encrypt.contains("let plain ="));
        assert!(!encrypt.contains("let v_scalar = Scalar::from_bytes_mod_order"));

        let unsigned = include_str!("../chain/xmr/unsigned_txset.rs");
        let decrypt = body(unsigned, "fn decrypt_unsigned_txset_with_chacha_key(");
        assert!(decrypt.contains("zeroize::Zeroizing::new("));
        assert!(decrypt.contains("reduce_scalar_to_dalek(view_sk)"));
        assert!(!decrypt.contains("let plain ="));
        assert!(!decrypt.contains("let v_scalar = Scalar::from_bytes_mod_order"));

        let subaddress = include_str!("../chain/xmr/subaddress.rs");
        let spend = body(subaddress, "pub fn derive_input_spend_key(");
        assert!(spend.contains("let sum = zeroize::Zeroizing::new(*s + *o)"));
        assert!(!spend.contains("let sum = *s + *o"));
        assert!(!spend.contains("(*s + *o).to_bytes()"));

        let builder = include_str!("../chain/xmr/tx_builder.rs");
        let build = body(builder, "pub fn build_and_sign_tx");
        assert!(build.contains("hash_to_scalar_zeroizing(&buf[..n])"));
        assert!(build.contains("derive_simplified_shared_key_owned"));
        assert!(!build.contains("hash_to_scalar(&buf[..n])"));
        let simplified = body(builder, "pub fn derive_simplified_shared_key_owned");
        assert!(simplified.contains("zeroize::Zeroizing::new(hasher.finalize().into())"));
        assert!(simplified.contains("zeroize::Zeroizing::new([0u8; 32])"));
        assert!(!simplified.contains("let result = hasher.finalize()"));
    }

    #[test]
    fn production_mask_and_digest_results_stay_in_owners() {
        fn body<'a>(source: &'a str, name: &str) -> &'a str {
            let start = source.find(name).expect("production function exists");
            let rest = &source[start..];
            let end = rest.find("\n}\n").expect("production function end");
            &rest[..end + 3]
        }
        let signer = include_str!("../chain/xmr/tx_signer.rs");
        let sign = body(signer, "pub fn sign_tx_from_construction_with_rngs_into");
        assert!(sign.contains(
            "let h = zeroize::Zeroizing::new(crate::encoding::keccak256::hash(&ad[..])?)"
        ));
        assert!(sign.contains("let mut m8 = zeroize::Zeroizing::new([0u8; 8])"));
        assert!(sign.contains("let vt_full = zeroize::Zeroizing::new(crate::encoding::keccak256::hash(&vt[..vt_len])?)"));
        assert!(sign.contains("SecretBytes::take(&mut hashed)"));
        assert!(!sign.contains("SecretBytes::new(*hash_to_scalar_zeroizing"));
        assert!(!sign.contains("SecretBytes::new(*hashed)"));
        assert!(!sign.contains("u64::from_le_bytes"));
        assert!(!sign.contains("let xor_val"));
        assert!(sign.contains("encrypted_amount[i] = amount_bytes[i] ^ m8[i]"));
        assert!(sign.contains("enc8[i] = zero_pid[i] ^ xor[i]"));
        assert!(!sign.contains("*m8"));
        assert!(!sign.contains("*xor"));
        let derive = body(signer, "fn derive_output(");
        assert!(derive.contains("SecretBytes::take(&mut hashed)"));
        assert!(!derive.contains("SecretBytes::new(*hashed)"));
        assert!(!derive.contains("u64::from_le_bytes"));
        assert!(derive.contains("encrypted_amount[i] = amount_bytes[i] ^ mask8[i]"));
        assert!(!derive.contains("*mask8"));
        let pid = body(signer, "fn payment_id_xor(");
        assert!(pid.contains("-> zeroize::Zeroizing<[u8; 8]>"));
        assert!(pid.contains("let mut out = zeroize::Zeroizing::new([0u8; 8])"));
        assert!(pid.contains("zeroize::Zeroizing::new("));
        assert!(!pid.contains("*h"));
    }

    #[test]
    fn planned_eight_ra_is_borrowed_not_copied() {
        let signer = include_str!("../chain/xmr/tx_signer.rs");
        assert!(signer.contains("change_eight_ra: Some(change_eight_ra)"));
        assert!(!signer.contains("SecretBytes::new(*change_eight_ra.expose())"));
        assert!(signer.contains("fn eight_ra(&self) -> &[u8; 32]"));
        let business = include_str!("../business/sign.rs");
        assert!(!business.contains("SecretBytes::new(*change_eight_ra.expose())"));
        let start = business
            .find("fn derive_output_key_image_for_destination(")
            .expect("business KI helper");
        let rest = &business[start..];
        let end = rest.find("\n}\n").expect("business KI helper end");
        let body = &rest[..end + 3];
        assert!(body
            .contains("let shared_key = crate::chain::xmr::subaddress::hash_to_scalar_zeroizing"));
        assert!(!body.contains("let shared_key = zeroize::Zeroizing::new("));
    }
}
