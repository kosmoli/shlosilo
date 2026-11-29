//! The six spans `flux/shell` borrows for one run, owned by this carrier.
//!
//! `flux/shell` allocates nothing: `run_once` borrows a [`Workspaces`] and every buffer forms
//! needs is carved from it (`WorkspaceSizes::compute` reads the sizes out of forms' own
//! layout numbers). Something has to own that memory, and on a device it is the carrier's
//! statics — this is the same thing with a `Vec` per span, allocated once at start-up.
//!
//! # Why this is not a field of the carrier
//!
//! `run_once(&mut carrier, &config, &mut workspaces)` borrows both at the same time, so a
//! workspace living *inside* the carrier could not be lent to the call that also borrows the
//! carrier. The owner therefore sits next to the carrier and outlives one run — which is also
//! the shape a device build wants (the arena is a static, not a local).

use shlosilo::business::sign::SignWsLayout;
use shlosilo::chain::btc::psbt::KvRec;
use shlosilo_flux_shell::{WorkspaceSizes, Workspaces};

/// The spans one run borrows, owned.
pub struct ShellMemory {
    request: Vec<u8>,
    review_arena: Vec<u8>,
    review_recs: Vec<KvRec>,
    review_typed: Vec<u8>,
    sign_ws: Vec<u8>,
    out: Vec<u8>,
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
        }
    }

    /// Borrow the six spans for one [`shlosilo_flux_shell::run_once`] call.
    pub fn borrow(&mut self) -> Workspaces<'_> {
        Workspaces::new(
            &mut self.request,
            &mut self.review_arena,
            &mut self.review_recs,
            &mut self.review_typed,
            &mut self.sign_ws,
            &mut self.out,
        )
    }

    /// Bytes held, from the spans themselves.
    pub fn total_bytes(&self) -> usize {
        self.request.len()
            + self.review_arena.len()
            + self.review_recs.len() * core::mem::size_of::<KvRec>()
            + self.review_typed.len()
            + self.sign_ws.len()
            + self.out.len()
    }

    /// The sign workspace this owner covers is exactly the one forms expects to carve.
    ///
    /// Publishing the number on the run line is what makes a mismatch visible on the board
    /// instead of deep inside a carve.
    pub fn sign_ws_len(&self) -> usize {
        SignWsLayout::compute().total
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
    fn the_owner_covers_the_layout_the_flow_carves() {
        let memory = ShellMemory::new();
        let sizes = WorkspaceSizes::compute();
        assert_eq!(memory.request.len(), sizes.request);
        assert_eq!(memory.review_recs.len(), sizes.review_recs);
        assert_eq!(memory.sign_ws.len(), sizes.sign_ws);
        assert_eq!(memory.sign_ws_len(), sizes.sign_ws);
        assert_eq!(memory.total_bytes(), sizes.total_bytes());
        // Borrowing hands over the same lengths (the flow re-checks nothing, so this is the
        // one place a wiring mistake could hide).
        let mut memory = memory;
        let workspaces = memory.borrow();
        assert_eq!(workspaces.request.len(), sizes.request);
        assert_eq!(workspaces.out.len(), sizes.out);
    }
}
