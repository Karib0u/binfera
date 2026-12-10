//! Ephemeral recovery handoff between the CLI parent and its persistent workers.
//! The private file belongs to one invocation of the same executable.
use super::*;
use crate::decompiler::PreparedSessionFacts;
use sha2::{Digest, Sha256};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

const MAGIC: &[u8; 8] = b"BNVR0005";
const MAX_SNAPSHOT_SIZE: usize = 1_073_741_824;

fn config() -> impl bincode::config::Config {
    bincode::config::standard().with_limit::<MAX_SNAPSHOT_SIZE>()
}
fn error(error: impl std::fmt::Display) -> DecompileError {
    DecompileError::Input(format!("worker recovery snapshot: {error}"))
}
fn options_key(options: &BatchOptions) -> String {
    format!("{:?}", (options.format, &options.arch, &options.os))
}

/// Prepare native and optional compatibility recovery once, before starting workers.
/// Returns false for inputs handled by the serial managed/data-only paths.
#[doc(hidden)]
pub fn prepare(bytes: &[u8], options: &BatchOptions, path: &Path) -> Result<bool, DecompileError> {
    prepare_with_signature_jobs(bytes, options, path, Jobs::SERIAL)
}

/// Load bundled compatibility signatures with the parent's startup budget.
#[doc(hidden)]
pub fn prepare_with_signature_jobs(
    bytes: &[u8],
    options: &BatchOptions,
    path: &Path,
    signature_jobs: Jobs,
) -> Result<bool, DecompileError> {
    options.validate()?;
    if options.format == Format::Dotnet
        || (options.format == Format::Auto && crate::extract::dotnet::looks_like_dotnet_pe(bytes))
        || unsupported_elf_cpu(bytes).is_some()
    {
        return Ok(false);
    }
    let repaired = crate::extract::elf::without_corrupt_section_headers(bytes);
    let bytes = repaired.as_deref().unwrap_or(bytes);
    let (facts, native) = options.prepare(bytes, signature_jobs)?;
    write(bytes, options, path, native, facts)?;
    Ok(true)
}

pub(super) fn write(
    bytes: &[u8],
    options: &BatchOptions,
    path: &Path,
    mut native: Analysis,
    facts: PreparedSessionFacts,
) -> Result<(), DecompileError> {
    let mut output = BufWriter::new(std::fs::File::create(path).map_err(error)?);
    output.write_all(MAGIC).map_err(error)?;
    output.write_all(&Sha256::digest(bytes)).map_err(error)?;
    bincode::serde::encode_into_std_write(options_key(options), &mut output, config())
        .map_err(error)?;
    let compatible = selection::needs_compatibility(&native);
    // The listing carries its own instruction table when compatibility runs. Native registration
    // uses recovered function blocks and prepared facts, so it needs no second copy of the table.
    let instructions = compatible.then(|| std::mem::take(&mut native.instructions));
    bincode::serde::encode_into_std_write((&native, &facts, compatible), &mut output, config())
        .map_err(error)?;
    if let Some(instructions) = instructions {
        native.instructions = instructions;
    }
    let (listed, rejected, warnings) = facts.select_analysis(bytes, native);
    let packed = crate::packing::detect(&listed.image, bytes);
    if compatible {
        bincode::serde::encode_into_std_write(listed, &mut output, config()).map_err(error)?;
    }
    bincode::serde::encode_into_std_write((&rejected, &warnings, &packed), &mut output, config())
        .map_err(error)?;
    output.flush().map_err(error)?;
    if output.get_ref().metadata().map_err(error)?.len() > MAX_SNAPSHOT_SIZE as u64 {
        return Err(error("snapshot exceeds size limit"));
    }
    Ok(())
}

pub(super) struct CachedRecovery {
    pub(super) session: DecompilerSession,
    pub(super) analysis: Analysis,
    pub(super) rejected: BTreeSet<u64>,
    pub(super) triage: Profiles,
    pub(super) packed: Option<Packing>,
}

pub(super) fn open(
    bytes: &[u8],
    options: &BatchOptions,
    path: &Path,
) -> Result<CachedRecovery, DecompileError> {
    let started = std::time::Instant::now();
    let file = std::fs::File::open(path).map_err(error)?;
    if file.metadata().map_err(error)?.len() > MAX_SNAPSHOT_SIZE as u64 {
        return Err(error("snapshot exceeds size limit"));
    }
    let mut input = BufReader::new(file);
    let mut header = [0u8; 40];
    input.read_exact(&mut header).map_err(error)?;
    if &header[..8] != MAGIC || header[8..] != Sha256::digest(bytes)[..] {
        return Err(error("version or input hash mismatch"));
    }
    let saved_options: String =
        bincode::serde::decode_from_reader(&mut input, config()).map_err(error)?;
    if saved_options != options_key(options) {
        return Err(error("input options mismatch"));
    }
    let (native, facts, compatible): (Analysis, PreparedSessionFacts, bool) =
        bincode::serde::decode_from_reader(&mut input, config()).map_err(error)?;
    let mut triage = options.collect_triage(&native);
    facts.mark_triage_libraries(&mut triage);
    let mut session = facts.open(&native)?;
    let analysis = if compatible {
        drop(native);
        bincode::serde::decode_from_reader(&mut input, config()).map_err(error)?
    } else {
        native
    };
    let (rejected, warnings, packed): (_, Vec<String>, Option<Packing>) =
        bincode::serde::decode_from_reader(&mut input, config()).map_err(error)?;
    session.warnings.extend(warnings);
    session.initialization_ms = started.elapsed().as_secs_f64() * 1000.0;
    Ok(CachedRecovery {
        session,
        analysis,
        rejected,
        triage,
        packed,
    })
}
