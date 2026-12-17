//! Dependency-free deterministic test fixtures for RNG contract tests.
//!
//! These roots are public test data. They must never be used as production
//! entropy; root integration tests wrap them with `RequestEntropy::from_platform`.

use std::collections::VecDeque;

/// A fixed, public test root. Never use this as production entropy.
pub struct FixedEntropy([u8; 32]);

impl FixedEntropy {
    /// Construct a fixed deterministic test fixture.
    pub const fn new(root: [u8; 32]) -> Self {
        Self(root)
    }

    /// Return a copy of the deterministic test root.
    pub const fn root(&self) -> [u8; 32] {
        self.0
    }
}

/// An ordered, consume-once sequence of public test roots.
///
/// Exhaustion returns `None`; these values must never be used as production
/// entropy.
pub struct ScriptedEntropy {
    roots: VecDeque<[u8; 32]>,
}

impl ScriptedEntropy {
    /// Construct a scripted source from test roots in consumption order.
    pub fn new(roots: impl IntoIterator<Item = [u8; 32]>) -> Self {
        Self {
            roots: roots.into_iter().collect(),
        }
    }

    /// Return the next deterministic test root, or `None` once exhausted.
    pub fn next_root(&mut self) -> Option<[u8; 32]> {
        self.roots.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::{FixedEntropy, ScriptedEntropy};

    const ROOT_A: [u8; 32] = [0x11; 32];
    const ROOT_B: [u8; 32] = [0x22; 32];

    #[test]
    fn fixed_entropy_returns_a_copy_of_the_supplied_root() {
        let fixed = FixedEntropy::new(ROOT_A);

        assert_eq!(fixed.root(), ROOT_A);
        assert_eq!(fixed.root(), ROOT_A);
    }

    #[test]
    fn scripted_entropy_returns_roots_in_order_then_none() {
        let roots = [ROOT_A, ROOT_B];
        let mut scripted = ScriptedEntropy::new(roots);

        assert_eq!(scripted.next_root(), Some(ROOT_A));
        assert_eq!(scripted.next_root(), Some(ROOT_B));
        assert_eq!(scripted.next_root(), None);
    }

    #[test]
    fn scripted_exhaustion_is_fail_closed() {
        let mut empty = ScriptedEntropy::new([]);
        assert_eq!(empty.next_root(), None);
        assert_eq!(empty.next_root(), None);

        let mut scripted = ScriptedEntropy::new([ROOT_A]);
        assert_eq!(scripted.next_root(), Some(ROOT_A));
        assert_eq!(scripted.next_root(), None);
        assert_eq!(scripted.next_root(), None);
    }
}
