//! Offline API-hash pack and coherence-gated lookup.

pub mod pack;
pub use pack::{InvalidPack, Pack};

#[cfg(test)]
mod vectors;

use std::borrow::Cow;
use std::sync::Arc;

/// Immutable bytes that passed validation and can be shared across analysis options.
#[derive(Clone)]
pub struct Database(Arc<Cow<'static, [u8]>>);

impl Database {
    /// Open a caller-supplied pack, including validation of its sorted indexes.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, InvalidPack> {
        Pack::open(&bytes)?.validate()?;
        Ok(Self(Arc::new(Cow::Owned(bytes))))
    }

    /// The pinned Core pack is linked into native engines. Web builds supply it as a lazy asset.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn bundled() -> Self {
        Self(Arc::new(Cow::Borrowed(include_bytes!(
            "../data/api-hash.pack"
        ))))
    }

    pub fn pack(&self) -> Result<Pack<'_>, InvalidPack> {
        Pack::open(&self.0)
    }
}

impl std::fmt::Debug for Database {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("Database")
            .field("bytes", &self.0.len())
            .finish()
    }
}
