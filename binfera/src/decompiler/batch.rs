//! Whole-image decompilation with typed, streamed events.
//!
//! Selection, sharding, supporting callees and bounded retries live here so native,
//! WebAssembly and language bindings can use the same policy. The caller owns output.
use super::{
    external, Decompilation, DecompilationTimings, DecompileError, DecompilerSession,
    ExternalDecompiler,
};
use crate::api::Format;
use crate::extract::recovery::Analysis;
use crate::packing::Packing;
use crate::parallel::Jobs;
use crate::triage::Profiles;
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use std::path::Path;

#[cfg(not(target_arch = "wasm32"))]
mod cache;
mod evidence;
mod graph;
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use cache::{
    prepare as prepare_decompile_all,
    prepare_with_signature_jobs as prepare_decompile_all_with_signature_jobs,
};
mod listings;
#[cfg(not(target_arch = "wasm32"))]
mod on_demand;
#[cfg(not(target_arch = "wasm32"))]
pub use on_demand::{
    FoundString, FunctionSummary, NamedAddress, OnDemandDecompiler, ReferenceSite, References,
    QUERY_SCHEMA,
};
mod options;
pub(super) use crate::extract::recovery::listing::{self as selection, needs_compatibility};
use crate::image_info::unsupported_elf_cpu;
pub use evidence::StartEvidence;
pub use graph::{FunctionGraph, GraphBlock, GraphEdge, GraphEdgeKind, Reference};
use listings::{emit_data_only_elf, emit_managed_methods};
pub use options::{BatchOptions, RetryPolicy};

pub type InstructionRow = (u64, String, String);

// `Start` is sent once per run, so it stays inline rather than boxed.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum BatchEvent {
    Start {
        functions: Vec<u64>,
        /// Each listed function's size in instructions, in `functions` order: how much
        /// decompiling it takes, roughly, for a front end's progress. Empty where unknown.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        weights: Vec<u32>,
        /// With `--shard`: the total weight of the functions this shard decompiles.
        #[serde(skip_serializing_if = "Option::is_none")]
        shard_weight: Option<u64>,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        names: BTreeMap<u64, String>,
        /// Globals the program fills with `GetProcAddress` and a literal name, by address: the API
        /// each holds. A listing names them like imports.
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        resolved: BTreeMap<u64, String>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        resolved_api_hashes: Vec<super::ResolvedApiHash>,
        #[serde(skip_serializing_if = "Option::is_none")]
        arch: Option<String>,
        /// The external decompiler that wrote the text; absent for the built-in one.
        #[serde(skip_serializing_if = "Option::is_none")]
        engine: Option<String>,
        warnings: Vec<String>,
        packed: Option<Packing>,
        /// Seed kinds and unwind fragments, only with [`BatchOptions::evidence`].
        #[serde(skip_serializing_if = "Option::is_none")]
        evidence: Option<Box<StartEvidence>>,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        triage: Profiles,
    },
    Function(Box<BatchFunction>),
    Settled,
    Done {
        warnings: Vec<String>,
    },
}

#[derive(Debug, Default, Serialize)]
pub struct BatchFunction {
    pub address: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extra: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_retry: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_pending: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warnings: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incomplete: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown_callees: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub asm: Vec<InstructionRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resolved_api_hashes: Vec<super::ResolvedApiHash>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cfg: Option<FunctionGraph>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calls: Option<Vec<u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_refs: Option<Vec<Reference>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<std::collections::BTreeMap<u64, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lines: Option<Vec<Vec<u64>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame: Option<Vec<super::StackSlot>>,
    /// Named call arguments, for the listing's argument comments.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_args: Option<Vec<super::CallArgument>>,
    /// x86 calls with a known stack effect, as `[call, bytes popped]`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_pops: Option<Vec<(u64, i32)>>,
    /// The data symbols the text names, with their analyzed types: the listing's data items.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub globals: Option<Vec<super::GlobalSymbol>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timings: Option<DecompilationTimings>,
}

/// Emit the function inventory, each completed function and final diagnostics.
/// Returning an error from `emit` stops the batch immediately.
pub fn decompile_all(
    bytes: &[u8],
    options: &BatchOptions,
    emit: impl FnMut(BatchEvent) -> Result<(), DecompileError>,
) -> Result<(), DecompileError> {
    decompile_all_with_signature_jobs(bytes, options, Jobs::SERIAL, emit)
}

/// Set the native PE startup budget for loading bundled compatibility signatures.
#[doc(hidden)]
pub fn decompile_all_with_signature_jobs(
    bytes: &[u8],
    options: &BatchOptions,
    signature_jobs: Jobs,
    emit: impl FnMut(BatchEvent) -> Result<(), DecompileError>,
) -> Result<(), DecompileError> {
    decompile_all_impl(
        bytes,
        options,
        Recovery::InProcess,
        signature_jobs,
        None,
        emit,
    )
    .map(|_| ())
}

/// [`decompile_all`] with the text from `engine`. Recovery, names, listings and graphs are the
/// same; managed and data-only images have no native text, so they never reach the engine.
pub fn decompile_all_external(
    bytes: &[u8],
    options: &BatchOptions,
    signature_jobs: Jobs,
    engine: &mut dyn ExternalDecompiler,
    emit: impl FnMut(BatchEvent) -> Result<(), DecompileError>,
) -> Result<(), DecompileError> {
    decompile_all_impl(
        bytes,
        options,
        Recovery::InProcess,
        signature_jobs,
        Some(engine),
        emit,
    )
    .map(|_| ())
}

/// Use the invocation-local recovery snapshot created by `prepare_decompile_all`.
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub fn decompile_all_cached(
    bytes: &[u8],
    options: &BatchOptions,
    path: &Path,
    emit: impl FnMut(BatchEvent) -> Result<(), DecompileError>,
) -> Result<(), DecompileError> {
    decompile_all_impl(
        bytes,
        options,
        Recovery::Cached(path),
        Jobs::SERIAL,
        None,
        emit,
    )
    .map(|_| ())
}

/// Write a recovery snapshot when there is enough native work for multiple processes.
/// Returns the recovered function count for worker dispatch, or emits the batch in-process.
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub fn decompile_all_or_prepare_workers(
    bytes: &[u8],
    options: &BatchOptions,
    cache: &Path,
    min_functions: usize,
    signature_jobs: Jobs,
    emit: impl FnMut(BatchEvent) -> Result<(), DecompileError>,
) -> Result<Option<(usize, Profiles)>, DecompileError> {
    decompile_all_impl(
        bytes,
        options,
        Recovery::PrepareWorkers {
            cache,
            min_functions,
        },
        signature_jobs,
        None,
        emit,
    )
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
enum Recovery<'a> {
    InProcess,
    Cached(&'a Path),
    PrepareWorkers {
        cache: &'a Path,
        min_functions: usize,
    },
}

fn decompile_all_impl(
    bytes: &[u8],
    options: &BatchOptions,
    recovery: Recovery<'_>,
    signature_jobs: Jobs,
    mut engine: Option<&mut dyn ExternalDecompiler>,
    mut emit: impl FnMut(BatchEvent) -> Result<(), DecompileError>,
) -> Result<Option<(usize, Profiles)>, DecompileError> {
    let repaired = crate::extract::elf::without_corrupt_section_headers(bytes);
    let bytes = repaired.as_deref().unwrap_or(bytes);
    let shard = options.shard;
    options.validate()?;
    if options.format == Format::Dotnet
        || (options.format == Format::Auto && crate::extract::dotnet::looks_like_dotnet_pe(bytes))
    {
        return emit_managed_methods(bytes, options, &mut emit).map(|()| None);
    }
    if matches!(options.format, Format::Auto | Format::Elf) {
        if let Some(cpu) = unsupported_elf_cpu(bytes) {
            return emit_data_only_elf(bytes, cpu, &mut emit).map(|()| None);
        }
    }
    // The listed analysis can be the compatibility one, which keeps few of the native seeds.
    let (mut session, analysis, rejected, native_seeds, triage, packed) = match recovery {
        #[cfg(not(target_arch = "wasm32"))]
        Recovery::Cached(path) => {
            let cached = cache::open(bytes, options, path)?;
            (
                cached.session,
                cached.analysis,
                cached.rejected,
                None,
                cached.triage,
                cached.packed,
            )
        }
        _ => {
            let started = std::time::Instant::now();
            crate::progress::report("recover", 0, 0);
            let (facts, native) = options.prepare(bytes, signature_jobs)?;
            let mut triage = options.collect_triage(&native);
            facts.mark_triage_libraries(&mut triage);
            #[cfg(not(target_arch = "wasm32"))]
            if let Recovery::PrepareWorkers {
                cache,
                min_functions,
            } = recovery
            {
                let function_count = native.functions.len();
                if function_count >= min_functions {
                    cache::write(bytes, options, cache, native, facts)?;
                    return Ok(Some((function_count, triage)));
                }
            }
            crate::progress::report("decompiler", 0, 0);
            let mut session = facts.open_timed(&native, started)?;
            let native_seeds = options.evidence.then(|| native.seeds.clone());
            let (analysis, rejected) = selection::select_analysis(bytes, native, &mut session);
            let packed = crate::packing::detect(&analysis.image, bytes);
            (session, analysis, rejected, native_seeds, triage, packed)
        }
    };
    session.set_limits(options.limits)?;
    if let Some(engine) = engine.as_deref_mut() {
        external::open(engine, bytes, options.arch.as_deref(), &analysis.image)?;
    }
    let functions = selection::listed_functions(&analysis, &rejected, &session);
    let addresses: Vec<u64> = functions.iter().copied().collect();
    let weights: Vec<u32> = addresses
        .iter()
        .map(|address| {
            analysis.functions.get(address).map_or(1, |function| {
                function
                    .blocks
                    .iter()
                    .map(|block| block.insns.len())
                    .sum::<usize>()
                    .clamp(1, u32::MAX as usize) as u32
            })
        })
        .collect();
    let mut queue: VecDeque<u64> = match shard {
        Some((index, count)) if count > 1 => {
            let weighted = weights
                .iter()
                .map(|&weight| weight as usize)
                .zip(addresses.iter().copied())
                .collect();
            balanced_shard(weighted, index, count).into()
        }
        _ => addresses.iter().copied().collect(),
    };
    // What this shard was dealt, for a front end to see which shard will finish last.
    let shard_weight = matches!(shard, Some((_, count)) if count > 1).then(|| {
        let by_address: BTreeMap<u64, u32> = addresses
            .iter()
            .copied()
            .zip(weights.iter().copied())
            .collect();
        queue
            .iter()
            .map(|address| u64::from(by_address[address]))
            .sum::<u64>()
    });
    // The viewer reads branches out of the listing, and AArch64 text is not x86's.
    let arch_name = analysis.image.architecture.name();
    emit(BatchEvent::Start {
        shard_weight,
        names: addresses
            .iter()
            .filter_map(|&a| session.function_name(a).map(|n| (a, n)))
            .collect(),
        functions: addresses.clone(),
        weights: weights.clone(),
        triage,
        resolved: session.resolved_imports().clone(),
        resolved_api_hashes: session.resolved_api_hashes().to_vec(),
        arch: Some(arch_name.into()),
        engine: engine.as_deref().map(|engine| engine.name().to_owned()),
        warnings: session.warnings().to_vec(),
        packed,
        evidence: options.evidence.then(|| {
            Box::new(StartEvidence::collect(
                bytes,
                &analysis,
                native_seeds,
                |address| session.function_name(address),
            ))
        }),
    })?;
    // Cap on callees found only through decompiled text, so a pathological image stays bounded.
    const MAX_EXTRA: usize = 2000;
    let mut seen: std::collections::BTreeSet<u64> = addresses.iter().copied().collect();
    let mut deferred = match &options.retry {
        RetryPolicy::Only(addresses) => {
            queue.clear();
            addresses
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<VecDeque<_>>()
        }
        _ => VecDeque::new(),
    };
    if let Some(engine) = engine.as_deref_mut() {
        let requests: Vec<u64> = queue
            .iter()
            .map(|address| address.wrapping_sub(analysis.image.load_bias))
            .collect();
        engine.queue(&requests).map_err(DecompileError::External)?;
    }
    let mut settled = false;
    let references = graph::reference_index(&analysis);
    let mut extras = 0usize;
    // An engine fault poisons the session, and every later request then fails without trying.
    // Rebuild it and retry. Each rebuild repeats recovery, so bound the total time spent
    // rebuilding rather than their count: a cheap image can recover from hundreds of faults, and
    // an expensive one stops early.
    const MAX_REBUILDS: usize = 512;
    const REBUILD_BUDGET: std::time::Duration = std::time::Duration::from_secs(120);
    let mut rebuilds = 0usize;
    let mut rebuild_time = std::time::Duration::ZERO;
    let mut resource_retries = 0usize;
    loop {
        let (address, resource_retry) = if let Some(address) = queue.pop_front() {
            (address, false)
        } else {
            if !settled {
                emit(BatchEvent::Settled)?;
                settled = true;
            }
            match deferred.pop_front() {
                Some(address) => (address, true),
                None => break,
            }
        };
        let extra = !functions.contains(&address);
        if resource_retry {
            session.set_resource_retry_limits();
        }
        let mut decompiled = match engine.as_deref_mut() {
            Some(engine) => session.decompile_external(engine, &analysis, address),
            None => session.decompile_function(address),
        };
        let poisoned = matches!(&decompiled, Err(crate::decompiler::DecompileError::Native { message, .. })
            if message.contains("session failed previously"));
        if poisoned && rebuilds < MAX_REBUILDS && rebuild_time < REBUILD_BUDGET {
            rebuilds += 1;
            let began = std::time::Instant::now();
            drop(session);
            session = match recovery {
                #[cfg(not(target_arch = "wasm32"))]
                Recovery::Cached(path) => cache::open(bytes, options, path)?.session,
                _ => options.open(bytes)?.0,
            };
            rebuild_time += began.elapsed();
            if resource_retry {
                session.set_resource_retry_limits();
            } else {
                session.set_limits(options.limits)?;
            }
            decompiled = session.decompile_function(address);
        }
        if resource_retry {
            session.set_limits(options.limits)?;
        }
        let retry_pending = !resource_retry
            && resource_retries < 16
            && decompiled.as_ref().is_err_and(is_resource_limit);
        if retry_pending {
            resource_retries += 1;
            if !matches!(options.retry, RetryPolicy::Skip) {
                deferred.push_back(address);
            }
        }
        if extra && decompiled.is_err() && !retry_pending && !resource_retry {
            continue;
        }
        if let Ok(result) = &decompiled {
            if let Some(next) = discover_callees(&result.text) {
                for callee in next {
                    if extras < MAX_EXTRA
                        && !rejected.contains(&callee)
                        && !session.is_import_thunk(callee)
                        && !session.is_local_label(callee)
                        && session.is_code_address(callee)
                        && seen.insert(callee)
                    {
                        extras += 1;
                        queue.push_back(callee);
                    }
                }
            }
        }
        let record = function_record(
            &session,
            &analysis,
            &references,
            BatchFunction {
                address,
                extra: Some(extra),
                resource_retry: Some(resource_retry),
                retry_pending: retry_pending.then_some(true),
                ..Default::default()
            },
            decompiled,
            engine.is_none(),
        );
        emit(BatchEvent::Function(Box::new(record)))?;
    }
    emit(BatchEvent::Done {
        warnings: session.warnings().to_vec(),
    })?;
    Ok(None)
}

fn is_resource_limit(error: &DecompileError) -> bool {
    matches!(error, DecompileError::Native { message, .. }
        if message == "native work limit exceeded" || message == "native decompilation deadline exceeded")
}

fn function_record(
    session: &DecompilerSession,
    analysis: &Analysis,
    references: &BTreeMap<u64, Vec<u64>>,
    record: BatchFunction,
    decompiled: Result<Decompilation, DecompileError>,
    // The built-in decompiler names every instruction behind its text, so code no line names is
    // not this function's. Another engine may name one instruction a line, which proves nothing.
    every_instruction_mapped: bool,
) -> BatchFunction {
    let address = record.address;
    // Instruction listing in address order, as [address, hex bytes, text]; see `shown_blocks`
    // for which of the recovery's blocks it covers.
    let used: std::collections::BTreeSet<u64> = decompiled
        .as_ref()
        .map(|r| r.line_addresses.iter().flatten().copied().collect())
        .unwrap_or_default();
    let unknown = BTreeSet::new();
    let labels = session.function_labels(address);
    let mut listing: Vec<_> =
        if record.extra == Some(true) || !analysis.functions.contains_key(&address) {
            // Not a recovered function (an extra, or a Go function recovery missed): take the
            // decoded instructions it spans.
            listings::extra_listing(&analysis.instructions, address, &used)
        } else {
            analysis
                .functions
                .get(&address)
                .map(|function| {
                    listings::shown_blocks(
                        function,
                        if every_instruction_mapped {
                            &used
                        } else {
                            &unknown
                        },
                        |block| block == address || labels.contains_key(&block),
                        |block| block != address && analysis.functions.contains_key(&block),
                    )
                    .into_iter()
                    .flat_map(|block| block.insns.iter())
                    .collect()
                })
                .unwrap_or_default()
        };
    listing.sort_by_key(|insn| insn.address);
    let asm: Vec<_> = listing
        .iter()
        .map(|insn| {
            let bytes: String = insn.bytes.iter().map(|b| format!("{b:02x}")).collect();
            (insn.address, bytes, insn.disassembly().unwrap_or_default())
        })
        .collect();
    let cfg = graph::function_graph(analysis, address, &asm);
    let calls = Some(graph::calls(&listing));
    let data_refs = Some(graph::data_references(references, &asm));
    let resolved_api_hashes = session.api_hashes_for_function(address).to_vec();
    match decompiled {
        Ok(result) => BatchFunction {
            address: result.address,
            name: result.name,
            text: Some(result.text),
            warnings: Some(result.warnings),
            notes: Some(result.notes),
            incomplete: Some(result.incomplete),
            unknown_callees: Some(result.unknown_callees),
            ms: Some(result.timings.decompilation_ms),
            timings: Some(result.timings),
            asm,
            resolved_api_hashes,
            cfg,
            calls,
            data_refs,
            labels: Some(labels.into_iter().map(|(a, n)| (a, n.to_owned())).collect()),
            lines: Some(result.line_addresses),
            frame: Some(result.frame),
            call_args: (!result.call_args.is_empty()).then_some(result.call_args),
            call_pops: (!result.call_pops.is_empty()).then_some(result.call_pops),
            globals: (!result.globals.is_empty()).then_some(result.globals),
            ..record
        },
        Err(e) => BatchFunction {
            extra: None,
            name: session.function_name(address),
            asm,
            resolved_api_hashes,
            cfg,
            calls,
            data_refs,
            error: Some(e.to_string()),
            ..record
        },
    }
}

/// Place the largest functions first on the lightest shard, and return the shard's functions
/// largest first. A batch takes at least as long as its slowest function, so that one must not wait
/// behind the rest of its shard. Positive weights mean that only the first `weighted.len()` shards
/// can receive work, even for a very large `count`.
fn balanced_shard(mut weighted: Vec<(usize, u64)>, index: usize, count: usize) -> Vec<u64> {
    let active = count.min(weighted.len());
    if index >= active {
        return Vec::new();
    }
    weighted.sort_unstable_by_key(|&(weight, address)| (Reverse(weight), address));
    let mut loads: BinaryHeap<_> = (0..active).map(|shard| Reverse((0, shard))).collect();
    let mut addresses = Vec::new();
    for (weight, address) in weighted {
        if let Some(mut load) = loads.peek_mut() {
            let Reverse((total, shard)) = *load;
            if shard == index {
                addresses.push(address);
            }
            *load = Reverse((total + weight, shard));
        }
    }
    addresses
}

fn discover_callees(text: &str) -> Option<Vec<u64>> {
    let mut found = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find("FUN_") {
        rest = &rest[at + 4..];
        let digits: String = rest.chars().take_while(char::is_ascii_hexdigit).collect();
        if (6..=16).contains(&digits.len()) {
            if let Ok(address) = u64::from_str_radix(&digits, 16) {
                found.push(address);
            }
        }
    }
    (!found.is_empty()).then_some(found)
}

#[cfg(test)]
mod tests {
    use super::balanced_shard;

    #[test]
    fn balanced_shards_partition_the_inventory() {
        let weighted = vec![(2, 0x10), (8, 0x20), (1, 0x30), (8, 0x40), (3, 0x50)];
        for count in [1, 2, 3, 8] {
            let mut addresses: Vec<_> = (0..count)
                .flat_map(|index| balanced_shard(weighted.clone(), index, count))
                .collect();
            addresses.sort_unstable();
            assert_eq!(addresses, [0x10, 0x20, 0x30, 0x40, 0x50]);
        }
        assert!(balanced_shard(Vec::new(), 0, 8).is_empty());
        assert!(balanced_shard(weighted, usize::MAX - 1, usize::MAX).is_empty());
    }

    #[test]
    fn balanced_shards_spread_heavy_functions_and_break_ties_deterministically() {
        // Round-robin would put all three heavy functions on shard zero.
        let weighted = vec![
            (20, 0x10),
            (1, 0x20),
            (1, 0x30),
            (20, 0x40),
            (1, 0x50),
            (1, 0x60),
            (20, 0x70),
        ];
        for input in [weighted.clone(), weighted.into_iter().rev().collect()] {
            assert_eq!(balanced_shard(input.clone(), 0, 3), [0x10, 0x20, 0x60]);
            // Each shard starts with its heaviest function.
            assert_eq!(balanced_shard(input.clone(), 1, 3), [0x40, 0x30]);
            assert_eq!(balanced_shard(input, 2, 3), [0x70, 0x50]);
        }
    }
}
