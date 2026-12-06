//! Offline API-hash pack and coherence-gated lookup.

pub mod pack;
pub use pack::{InvalidPack, Pack};

#[cfg(test)]
mod vectors;

use std::borrow::Cow;
use std::sync::Arc;
#[cfg(feature = "decompiler")]
use std::sync::OnceLock;

struct DatabaseInner {
    bytes: Cow<'static, [u8]>,
    #[cfg(feature = "decompiler")]
    core_filter: OnceLock<Arc<[u64]>>,
}

/// Immutable bytes that passed validation and can be shared across analysis options.
#[derive(Clone)]
pub struct Database(Arc<DatabaseInner>);

impl Database {
    /// Open a caller-supplied pack, including validation of its sorted indexes.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, InvalidPack> {
        Pack::open(&bytes)?.validate()?;
        Ok(Self::wrap(Cow::Owned(bytes)))
    }

    /// Open bytes that were already validated out of band, running only structural
    /// header/bounds checks (`Pack::open`). Every lookup remains bounds-checked.
    pub fn from_validated_bytes(bytes: Vec<u8>) -> Result<Self, InvalidPack> {
        Pack::open(&bytes)?;
        Ok(Self::wrap(Cow::Owned(bytes)))
    }

    /// The pinned Core pack is linked into native engines. Web builds supply it as a lazy asset.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn bundled() -> Self {
        Self::wrap(Cow::Borrowed(include_bytes!("../data/api-hash.pack")))
    }

    fn wrap(bytes: Cow<'static, [u8]>) -> Self {
        Self(Arc::new(DatabaseInner {
            bytes,
            #[cfg(feature = "decompiler")]
            core_filter: OnceLock::new(),
        }))
    }

    pub fn pack(&self) -> Result<Pack<'_>, InvalidPack> {
        Pack::open(&self.0.bytes)
    }

    #[cfg(feature = "decompiler")]
    pub(crate) fn core_filter_cache(&self) -> &OnceLock<Arc<[u64]>> {
        &self.0.core_filter
    }

    /// Serialize the precomputed core-record membership bitset so a caller can
    /// cache it next to a validated pack and avoid scanning tens of millions of
    /// records on later runs.
    #[cfg(feature = "decompiler")]
    pub fn build_core_filter_bytes(&self) -> Result<Vec<u8>, InvalidPack> {
        let pack = self.pack()?;
        let bits = self
            .0
            .core_filter
            .get_or_init(|| pack.build_core_filter().into());
        let mut out = Vec::with_capacity(bits.len() * 8);
        for &word in bits.iter() {
            out.extend_from_slice(&word.to_le_bytes());
        }
        Ok(out)
    }

    /// Attach a previously cached core-record bitset produced by
    /// [`Self::build_core_filter_bytes`]. Ignores bytes whose length does not
    /// match this pack's expected bitset size.
    #[cfg(feature = "decompiler")]
    pub fn load_core_filter_bytes(&self, bytes: &[u8]) {
        let Ok(pack) = self.pack() else {
            return;
        };
        let words = pack.core_filter_word_count();
        if bytes.len() != words * 8 {
            return;
        }
        let mut bits = Vec::with_capacity(words);
        for chunk in bytes.chunks_exact(8) {
            if let Ok(arr) = <[u8; 8]>::try_from(chunk) {
                bits.push(u64::from_le_bytes(arr));
            }
        }
        let _ = self.0.core_filter.set(bits.into());
    }
}

impl std::fmt::Debug for Database {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.debug_struct("Database")
            .field("bytes", &self.0.bytes.len())
            .finish()
    }
}
