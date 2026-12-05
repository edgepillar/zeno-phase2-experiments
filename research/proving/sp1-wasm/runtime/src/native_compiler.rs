use alloc::vec::Vec;

use crate::{ReplayError, instrument};

// Keeps the same deployment interface as the reference compiler while the
// opt-in guest is qualified against the pinned Go implementation.
#[derive(Default)]
pub(crate) struct Compiler {
    _private: (),
}

impl Compiler {
    pub(crate) fn instrument(&mut self, source: &[u8]) -> Result<Option<Vec<u8>>, ReplayError> {
        Ok(instrument::instrument(source).ok())
    }
}
