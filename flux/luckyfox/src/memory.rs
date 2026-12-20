//! The seven spans `flux/shell` borrows for one session, owned by this carrier.
//!
//! `flux/shell` allocates nothing: `run_once` borrows a [`Workspaces`] and every buffer forms
//! needs is carved from it (`WorkspaceSizes::compute` reads the sizes out of forms' own
//! layout numbers). Something has to own that memory. The one-shot review flow allocates one
//! owner at start-up; the product loop allocates it lazily for a retained session and drops it
//! on teardown.
//!
//! # Why this is not a field of the carrier
//!
//! `run_once(&mut carrier, &config, &mut workspaces)` borrows both at the same time, so a
//! workspace living *inside* the carrier could not be lent to the call that also borrows the
//! carrier. The owner therefore sits next to the carrier for the duration of a session — which
//! is also the shape a device build wants (the arena is a static, not a local).
//!
//! # The retention pool
//!
//! `pairing_ki` is the one span that carries state *between* requests inside a session: the
//! XMR pairing leg writes one key-image record per wallet transfer and the signing leg reads
//! them back (design 2026-11-30 §2 I2/I6). The one-shot review flow uses one `run_once` call;
//! the product loop keeps these spans for the whole retained [`shlosilo::types::key_session::KeySession`]
//! and clears the pairing pool whenever that session is replaced or torn down.

use shlosilo::business::sign::{SignWsLayout, WalletKiRecord};
use shlosilo::chain::btc::psbt::KvRec;
use shlosilo_flux_shell::{WorkspaceSizes, Workspaces};

/// The "no record retained yet" record.
///
/// forms gives [`WalletKiRecord`] no `EMPTY` const, and all-zero is exactly the state the
/// pairing leg overwrites before anything reads it (the sign leg only reads `[..count]`).
const NO_KI_RECORD: WalletKiRecord = WalletKiRecord {
    transfer_idx: 0,
    wallet_fp: [0u8; 8],
    key_image: [0u8; 32],
    out_pub: [0u8; 32],
    subaddress_major: 0,
    subaddress_minor: 0,
};

/// The spans one session borrows, owned.
pub struct ShellMemory {
    request: Vec<u8>,
    review_arena: Vec<u8>,
    review_recs: Vec<KvRec>,
    review_typed: Vec<u8>,
    sign_ws: Vec<u8>,
    out: Vec<u8>,
    pairing_ki: Vec<WalletKiRecord>,
}

impl ShellMemory {
    /// Allocate exactly what `flux/shell` asks for — no slack, no multiplication.
    pub fn new() -> ShellMemory {
        let sizes = WorkspaceSizes::compute();
        ShellMemory {
            request: vec![0u8; sizes.request],
            review_arena: vec![0u8; sizes.review_arena],
            review_recs: vec![KvRec::EMPTY; sizes.review_recs],
            review_typed: vec![0u8; sizes.review_typed],
            sign_ws: vec![0u8; sizes.sign_ws],
            out: vec![0u8; sizes.out],
            pairing_ki: vec![NO_KI_RECORD; sizes.pairing_ki],
        }
    }

    /// Borrow the seven spans for one [`shlosilo_flux_shell::run_once`] call.
    pub fn borrow(&mut self) -> Workspaces<'_> {
        Workspaces::new(
            &mut self.request,
            &mut self.review_arena,
            &mut self.review_recs,
            &mut self.review_typed,
            &mut self.sign_ws,
            &mut self.out,
            &mut self.pairing_ki,
        )
    }

    /// Erase retained key images while keeping every allocated span in place.
    ///
    /// The caller owns the pairing count separately and must reset it to zero as well.
    /// Invoked by the product controller when the retained session is torn down.
    pub fn clear_pairing_ki(&mut self) {
        self.pairing_ki.fill(NO_KI_RECORD);
    }

    /// Bytes held, from the spans themselves.
    pub fn total_bytes(&self) -> usize {
        self.request.len()
            + self.review_arena.len()
            + self.review_recs.len() * core::mem::size_of::<KvRec>()
            + self.review_typed.len()
            + self.sign_ws.len()
            + self.out.len()
            + self.pairing_ki.len() * core::mem::size_of::<WalletKiRecord>()
    }

    /// The sign workspace this owner covers is exactly the one forms expects to carve.
    ///
    /// Publishing the number on the run line is what makes a mismatch visible on the board
    /// instead of deep inside a carve.
    pub fn sign_ws_len(&self) -> usize {
        SignWsLayout::compute().total
    }

    /// The key-image retention pool's slot count — the pairing leg's ceiling, and the number
    /// the sign leg's `key_images` fill can draw on.
    pub fn pairing_ki_len(&self) -> usize {
        self.pairing_ki.len()
    }
}

impl Default for ShellMemory {
    fn default() -> Self {
        ShellMemory::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clearing_pairing_ki_erases_records_without_releasing_spans() {
        let mut memory = ShellMemory::new();
        memory.pairing_ki[0] = WalletKiRecord {
            transfer_idx: 7,
            wallet_fp: [1; 8],
            key_image: [2; 32],
            out_pub: [3; 32],
            subaddress_major: 4,
            subaddress_minor: 5,
        };
        memory.clear_pairing_ki();
        assert!(memory
            .pairing_ki
            .iter()
            .all(|record| record.transfer_idx == 0
                && record.wallet_fp == [0; 8]
                && record.key_image == [0; 32]
                && record.out_pub == [0; 32]
                && record.subaddress_major == 0
                && record.subaddress_minor == 0));
        assert_eq!(
            memory.pairing_ki_len(),
            WorkspaceSizes::compute().pairing_ki
        );
        assert_eq!(
            memory.total_bytes(),
            WorkspaceSizes::compute().total_bytes()
        );
    }

    #[test]
    fn the_owner_covers_the_layout_the_flow_carves() {
        let memory = ShellMemory::new();
        let sizes = WorkspaceSizes::compute();
        assert_eq!(memory.request.len(), sizes.request);
        assert_eq!(memory.review_recs.len(), sizes.review_recs);
        assert_eq!(memory.sign_ws.len(), sizes.sign_ws);
        assert_eq!(memory.sign_ws_len(), sizes.sign_ws);
        assert_eq!(memory.total_bytes(), sizes.total_bytes());
        assert_eq!(memory.pairing_ki_len(), sizes.pairing_ki);
        // Borrowing hands over the same lengths (the flow re-checks nothing, so this is the
        // one place a wiring mistake could hide).
        let mut memory = memory;
        let workspaces = memory.borrow();
        assert_eq!(workspaces.request.len(), sizes.request);
        assert_eq!(workspaces.out.len(), sizes.out);
        assert_eq!(workspaces.pairing_ki.len(), sizes.pairing_ki);
    }
}
