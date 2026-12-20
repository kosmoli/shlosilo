//! Chain-neutral pico2 console session storage.
//!
//! XMR builds keep a `KeySession`; other chain subsets keep mnemonic indices
//! so they do not depend on Monero scalar primitives.

use shlosilo::entropy::mnemonic::{Mnemonic, WordCount};
use shlosilo::types::key_session::KeySession;

pub const CONSOLE_LINE_CAP: usize = 8192;

/// Command-line storage with a const constructor for the static console state
/// and volatile zeroization on every drop path.
pub struct ConsoleLine([u8; CONSOLE_LINE_CAP]);

impl ConsoleLine {
    pub const fn new() -> Self {
        Self([0u8; CONSOLE_LINE_CAP])
    }

    #[cfg(test)]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn wipe(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: `byte` is a live, exclusively borrowed mutable reference.
            unsafe { core::ptr::write_volatile(byte, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    pub fn append_byte(&mut self, byte: u8, len: &mut usize, overflow: &mut bool) {
        if *overflow {
            return;
        }
        if *len < self.0.len() {
            self.0[*len] = byte;
            *len += 1;
        } else {
            *overflow = true;
            *len = 0;
            self.wipe();
        }
    }
}

impl core::ops::Deref for ConsoleLine {
    type Target = [u8; CONSOLE_LINE_CAP];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl core::ops::DerefMut for ConsoleLine {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ConsoleLine {
    fn drop(&mut self) {
        self.wipe();
    }
}

pub struct ConsoleSession {
    key: Option<KeySession>,
    mnemonic: Option<MnemonicSession>,
}

struct MnemonicSession {
    indices: shlosilo::types::Zeroizing<[u16; 24]>,
    len: u8,
}

impl ConsoleSession {
    pub fn from_mnemonic(
        mnemonic: Mnemonic,
        derive_key_session: bool,
    ) -> Result<Self, shlosilo::error::ShlosiloError> {
        if !derive_key_session {
            let indices = mnemonic.indices();
            let mut store = shlosilo::types::Zeroizing::new([0u16; 24]);
            store[..indices.len()].copy_from_slice(indices);
            return Ok(Self {
                key: None,
                mnemonic: Some(MnemonicSession {
                    indices: store,
                    len: indices.len() as u8,
                }),
            });
        }

        let session = KeySession::from_mnemonic(&mnemonic, b"")?;
        drop(mnemonic);
        Ok(Self {
            key: Some(session),
            mnemonic: None,
        })
    }

    pub fn key_session(&self) -> Option<&KeySession> {
        self.key.as_ref()
    }

    pub fn mnemonic(&self) -> Option<Mnemonic> {
        let mnemonic = self.mnemonic.as_ref()?;
        let count = mnemonic.len as usize;
        if count > mnemonic.indices.len() {
            return None;
        }
        let word_count = WordCount::try_from_count(count)?;
        Mnemonic::from_indices(&mnemonic.indices[..count], word_count).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mnemonic_fallback_needs_no_monero_primitives() {
        for len in [16usize, 20, 24, 28, 32] {
            let mnemonic = Mnemonic::from_entropy(&[0x11; 32][..len]).expect("mnemonic");
            let count = mnemonic.indices().len();
            let mut expected = [0u16; 24];
            expected[..count].copy_from_slice(mnemonic.indices());
            let session = ConsoleSession::from_mnemonic(mnemonic, false).expect("fallback session");
            assert!(session.key_session().is_none());
            let restored = session.mnemonic().expect("restored mnemonic");
            assert_eq!(restored.indices(), &expected[..count]);
        }
    }

    #[test]
    fn xmr_session_derives_key_session_and_drops_mnemonic() {
        if !shlosilo::limits::CHAIN_XMR {
            return;
        }
        let mnemonic = Mnemonic::from_entropy(&[0x22; 16]).expect("mnemonic");
        let expected = KeySession::from_mnemonic(&mnemonic, b"").expect("expected session");
        let session = ConsoleSession::from_mnemonic(mnemonic, true).expect("key session");
        let key = session.key_session().expect("key session");
        assert_eq!(key.seed().expose(), expected.seed().expose());
        assert_eq!(
            key.monero().spend_sk.expose(),
            expected.monero().spend_sk.expose()
        );
        assert_eq!(
            key.monero().view_sk.expose(),
            expected.monero().view_sk.expose()
        );
        for len in [20usize, 24, 28] {
            let mnemonic = Mnemonic::from_entropy(&[0x33; 32][..len]).expect("mnemonic");
            assert!(ConsoleSession::from_mnemonic(mnemonic, true).is_err());
        }
    }

    #[test]
    fn overflow_wipes_line_immediately_without_newline() {
        let mut line = ConsoleLine::new();
        let mut len = 0usize;
        let mut overflow = false;
        for _ in 0..CONSOLE_LINE_CAP {
            line.append_byte(0x5a, &mut len, &mut overflow);
        }
        assert!(!overflow);
        line.append_byte(0x41, &mut len, &mut overflow);
        assert!(overflow);
        assert_eq!(len, 0);
        assert!(line.as_slice().iter().all(|byte| *byte == 0));
        line.append_byte(0x42, &mut len, &mut overflow);
        assert!(line.as_slice().iter().all(|byte| *byte == 0));
    }

    #[test]
    fn mnemonic_indices_zeroize_on_drop() {
        let mut slot = core::mem::MaybeUninit::<MnemonicSession>::uninit();
        slot.write(MnemonicSession {
            indices: shlosilo::types::Zeroizing::new([0x1111u16; 24]),
            len: 12,
        });
        let ptr = slot.as_mut_ptr();
        // SAFETY: capture only the inner array storage before drop; the
        // `MaybeUninit` backing storage stays alive while we inspect it.
        let indices_ptr = unsafe { (*ptr).indices.as_ptr() as *const [u16; 24] };
        unsafe { core::ptr::drop_in_place(ptr) };
        let indices = unsafe { core::ptr::read(indices_ptr) };
        assert_eq!(indices, [0u16; 24]);
    }

    #[test]
    fn key_session_path_drops_mnemonic_before_publication() {
        let source = include_str!("console_session.rs");
        let start = source
            .find("pub fn from_mnemonic")
            .expect("constructor exists");
        let rest = &source[start..];
        let end = rest
            .find("\n    pub fn key_session")
            .expect("constructor end");
        let body = &rest[..end];
        let derive = body.find("KeySession::from_mnemonic").expect("derivation");
        let drop = body.find("drop(mnemonic)").expect("mnemonic drop");
        let publish = body[drop..]
            .find("Ok(Self")
            .map(|offset| drop + offset)
            .expect("session publication");
        assert!(derive < drop && drop < publish);
    }
}
