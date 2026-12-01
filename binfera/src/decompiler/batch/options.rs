//! Options shared by batch and individual decompilation callers.
use super::*;
use crate::api::Format;
use crate::decompiler::{PreparedSessionFacts, ResourceLimits};

/// Whether resource-limited functions are retried after the ordinary queue settles.
#[derive(Debug, Clone, Default)]
pub enum RetryPolicy {
    #[default]
    Deferred,
    Skip,
    Only(Vec<u64>),
}

#[derive(Debug, Clone, Default)]
pub struct BatchOptions {
    pub retry: RetryPolicy,
    /// Limits for ordinary attempts; deferred retries use `ResourceLimits::retry()`.
    pub limits: ResourceLimits,
    pub format: Format,
    pub arch: Option<String>,
    pub os: Option<String>,
    /// Zero-based shard index and shard count. Every shard announces the full function set.
    pub shard: Option<(usize, usize)>,
    /// Attach recovery's per-address evidence to the `start` event (benchmark use).
    pub evidence: bool,
    /// Attach learned triage profiles to the inventory using the existing native recovery.
    pub triage: bool,
    /// Optional pack for the trusted string filter.
    pub triage_pack: Option<std::path::PathBuf>,
    /// A validated offline API-hash pack for the recovered image.
    pub api_hash_pack: Option<crate::api_hash::Database>,
}

impl BatchOptions {
    pub(super) fn collect_triage(&self, native: &Analysis) -> crate::triage::Profiles {
        if !self.triage {
            return Default::default();
        }
        let trusted_hashes = self
            .triage_pack
            .as_ref()
            .and_then(|path| std::fs::read(path).ok())
            .and_then(|bytes| crate::family::FamilyPack::trusted_string_hashes(&bytes).ok())
            .unwrap_or_default();
        crate::triage::collect(native, &trusted_hashes)
    }

    pub(super) fn validate(&self) -> Result<(), DecompileError> {
        if self
            .shard
            .is_some_and(|(index, count)| count == 0 || index >= count)
        {
            return Err(DecompileError::Request(
                "shard index must be less than a nonzero count".into(),
            ));
        }
        Ok(())
    }

    /// Recover the input and create its native session, applying explicit raw-code options.
    pub fn open(&self, bytes: &[u8]) -> Result<(DecompilerSession, Analysis), DecompileError> {
        self.open_with_signature_jobs(bytes, Jobs::SERIAL)
    }

    pub(super) fn open_with_signature_jobs(
        &self,
        bytes: &[u8],
        signature_jobs: Jobs,
    ) -> Result<(DecompilerSession, Analysis), DecompileError> {
        let started = std::time::Instant::now();
        let (facts, analysis) = self.prepare(bytes, signature_jobs)?;
        let session = facts.open_timed(&analysis, started)?;
        Ok((session, analysis))
    }

    pub(super) fn prepare(
        &self,
        bytes: &[u8],
        signature_jobs: Jobs,
    ) -> Result<(PreparedSessionFacts, Analysis), DecompileError> {
        use crate::decompiler::{CallingConvention as C, DecompilerSession};
        let convention = match (self.format, self.os.as_deref().unwrap_or("auto")) {
            (Format::Sc32, "auto" | "windows") => Some(C::WindowsX86),
            (Format::Sc64, "auto" | "windows") => Some(C::WindowsX64),
            (Format::Sc32, "linux") => Some(C::SystemVX86),
            (Format::Sc64, "linux") => Some(C::SystemVX64),
            (Format::Sc32 | Format::Sc64, _) => {
                return Err(crate::decompiler::DecompileError::Request(
                    "raw code supports --os windows or linux".into(),
                ))
            }
            _ => None,
        };
        let (mut facts, analysis) = if let Some(convention) = convention {
            let compatible = match self.format {
                Format::Sc32 => matches!(self.arch.as_deref().unwrap_or("auto"), "auto" | "i386"),
                Format::Sc64 => matches!(
                    self.arch.as_deref().unwrap_or("auto"),
                    "auto" | "amd64" | "x86_64"
                ),
                _ => true,
            };
            if !compatible {
                return Err(crate::decompiler::DecompileError::Request(
                    "raw-code format conflicts with --arch".into(),
                ));
            }
            DecompilerSession::prepare_shellcode(bytes, convention)
        } else {
            DecompilerSession::prepare_bytes(bytes, self.arch.as_deref(), signature_jobs)
        }?;
        if let Some(pack) = &self.api_hash_pack {
            facts.apply_api_hash_pack(&analysis, pack)?;
        }
        Ok((facts, analysis))
    }
}
