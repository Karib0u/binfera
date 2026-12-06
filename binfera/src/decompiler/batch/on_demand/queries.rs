//! Read-only questions about a recovered image, answered from the recovery an
//! [`OnDemandDecompiler`] already holds: no decompilation, no emulation.
//!
//! These back the `--decompile-serve` query operations and `--query`, the stable machine
//! contract documented in `docs/cli.md` ("Query contract"). Field names and meanings here are
//! part of [`QUERY_SCHEMA`]; change them only with a schema bump.
use super::OnDemandDecompiler;
use crate::extract::decoder::Flow;
use crate::extract::features::strings::{extract_ascii_strings, extract_unicode_strings};
use crate::extract::stackstr::{self, StackStringKind};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Version of the query contract: the `--decompile-serve` records and `--query` output.
pub const QUERY_SCHEMA: u32 = 1;

/// Strings shorter than this are not reported (capa's default).
const MIN_STRING: usize = 4;
/// Longer strings are cut here and marked `truncated`.
const MAX_STRING: usize = 1024;

#[derive(Debug, Serialize)]
pub struct FunctionSummary {
    pub address: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Lowest instruction address and the end of the highest instruction, for a function
    /// recovery delimited. Bodies need not be contiguous: `instructions` counts what lies inside.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bounds: Option<(u64, u64)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instructions: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct NamedAddress {
    pub address: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// For a callee: true when the target is an import slot rather than recovered code.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub import: bool,
    /// True when the only transfer is a jump to another function's entry (a tail call).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub tail: bool,
}

/// Lookups built on the first query that needs them and kept for the session.
#[derive(Default)]
pub(super) struct QueryIndex {
    /// Instruction address to the recovered functions whose blocks hold it.
    owners: BTreeMap<u64, Vec<u64>>,
    /// Function entry to its call targets; `true` marks a target reached only by a tail jump.
    callees: BTreeMap<u64, BTreeMap<u64, bool>>,
    /// Call target to the functions that call or tail-jump to it.
    callers: BTreeMap<u64, BTreeSet<u64>>,
}

#[derive(Debug, Serialize)]
pub struct ReferenceSite {
    /// The instruction that refers to the address.
    pub from: u64,
    /// Recovered functions whose body holds that instruction (several when bodies are shared).
    pub functions: Vec<u64>,
}

#[derive(Debug, Serialize)]
pub struct References {
    pub code: Vec<ReferenceSite>,
    pub data: Vec<ReferenceSite>,
}

#[derive(Debug, Serialize)]
pub struct FoundString {
    pub address: u64,
    pub value: String,
    /// `ascii` or `utf16`.
    pub encoding: &'static str,
    /// `static` (in a non-executable section), `stack` or `stack_xmm_xor` (built by code).
    pub kind: &'static str,
    /// For a stack string: the function its writes were seen in, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<u64>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

impl OnDemandDecompiler {
    /// Every listed function with its name, bounds and instruction count.
    pub fn function_summaries(&self) -> Vec<FunctionSummary> {
        self.functions
            .iter()
            .map(|&address| {
                let body = self.analysis.functions.get(&address).map(|function| {
                    let insns: BTreeMap<u64, u64> = function
                        .blocks
                        .iter()
                        .flat_map(|block| &block.insns)
                        .map(|insn| (insn.address, insn.next_address))
                        .collect();
                    let start = insns.keys().next().copied();
                    let end = insns.values().copied().max();
                    (start.zip(end), insns.len())
                });
                FunctionSummary {
                    address,
                    name: self.session.function_name(address),
                    bounds: body.and_then(|(bounds, _)| bounds),
                    instructions: body.map(|(_, count)| count),
                }
            })
            .collect()
    }

    /// Whether `address` starts a listed or recovered function.
    pub fn is_function(&self, address: u64) -> bool {
        self.functions.contains(&address) || self.analysis.functions.contains_key(&address)
    }

    /// Whether `address` is something code calls: a function entry, an import slot, or any
    /// recovered call target.
    pub fn is_call_target(&self, address: u64) -> bool {
        self.is_function(address)
            || self.analysis.image.import_locations.contains_key(&address)
            || self.index().callers.contains_key(&address)
    }

    /// Functions that call `address` (a function or an import slot), directly or through a
    /// tail jump.
    pub fn callers(&self, address: u64) -> Vec<NamedAddress> {
        let index = self.index();
        index
            .callers
            .get(&address)
            .into_iter()
            .flatten()
            .map(|&caller| {
                let tail = index.callees[&caller][&address];
                NamedAddress {
                    tail,
                    ..self.named(caller)
                }
            })
            .collect()
    }

    /// What the function at `address` calls: direct targets, imports called through their slot,
    /// and other functions it tail-jumps to.
    pub fn callees(&self, address: u64) -> Vec<NamedAddress> {
        self.index()
            .callees
            .get(&address)
            .into_iter()
            .flatten()
            .map(|(&callee, &tail)| NamedAddress {
                tail,
                ..self.named(callee)
            })
            .collect()
    }

    /// Instructions that refer to `address`, by code flow (calls, jumps) and as data.
    pub fn references_to(&self, address: u64) -> References {
        let owners = &self.index().owners;
        let sites = |sources: Option<&Vec<u64>>| -> Vec<ReferenceSite> {
            let unique: BTreeSet<u64> = sources.into_iter().flatten().copied().collect();
            unique
                .into_iter()
                .map(|from| ReferenceSite {
                    from,
                    functions: owners.get(&from).cloned().unwrap_or_default(),
                })
                .collect()
        };
        References {
            code: sites(self.analysis.code_xrefs.get(&address)),
            data: sites(self.analysis.data_xrefs.get(&address)),
        }
    }

    /// The function's instructions in address order, as `[address, hex bytes, text]` rows (the
    /// `asm` rows of a decompiled function record). Covers every recovered block, not only the
    /// ones the decompiled text uses.
    pub fn listing(&self, address: u64) -> Vec<(u64, String, String)> {
        let mut insns: Vec<_> = match self.analysis.functions.get(&address) {
            Some(function) => function
                .blocks
                .iter()
                .flat_map(|block| &block.insns)
                .collect(),
            None => super::super::listings::extra_listing(
                &self.analysis.instructions,
                address,
                &BTreeSet::new(),
            ),
        };
        insns.sort_by_key(|insn| insn.address);
        insns.dedup_by_key(|insn| insn.address);
        insns
            .into_iter()
            .map(|insn| {
                let bytes: String = insn.bytes.iter().map(|b| format!("{b:02x}")).collect();
                (insn.address, bytes, insn.disassembly().unwrap_or_default())
            })
            .collect()
    }

    /// Printable ASCII and UTF-16LE runs in the image's non-executable sections, by virtual
    /// address, then the strings its code builds on the stack. `bytes` is the file the session
    /// was opened from.
    pub fn strings(&self, bytes: &[u8]) -> Vec<FoundString> {
        let mut out = Vec::new();
        for section in self
            .analysis
            .image
            .sections
            .iter()
            .filter(|s| !s.permissions.execute && s.file_size > 0)
        {
            let Some(data) = usize::try_from(section.file_offset).ok().and_then(|start| {
                let size = usize::try_from(section.file_size).ok()?;
                bytes.get(start..start.saturating_add(size).min(bytes.len()))
            }) else {
                continue;
            };
            let mut found: Vec<(usize, String, &'static str)> =
                extract_ascii_strings(data, MIN_STRING)
                    .into_iter()
                    .map(|s| (s.offset, s.s, "ascii"))
                    .chain(
                        extract_unicode_strings(data, MIN_STRING)
                            .into_iter()
                            .map(|s| (s.offset, s.s, "utf16")),
                    )
                    .collect();
            found.sort_by_key(|(offset, _, _)| *offset);
            out.extend(found.into_iter().map(|(offset, value, encoding)| {
                let (value, truncated) = cut(value);
                FoundString {
                    address: section.address + offset as u64,
                    value,
                    encoding,
                    kind: "static",
                    function: None,
                    truncated,
                }
            }));
        }
        out.extend(
            stackstr::recover(&self.analysis.image)
                .into_iter()
                .map(|s| {
                    let (value, truncated) = cut(s.value);
                    FoundString {
                        address: s.address,
                        value,
                        encoding: s.encoding.as_str(),
                        kind: match s.kind {
                            StackStringKind::Stack => "stack",
                            StackStringKind::StackXmmXor => "stack_xmm_xor",
                        },
                        function: s.func_addr,
                        truncated,
                    }
                }),
        );
        out
    }

    fn named(&self, address: u64) -> NamedAddress {
        let import = self.analysis.image.import_locations.get(&address);
        NamedAddress {
            address,
            name: self
                .session
                .function_name(address)
                .or_else(|| import.cloned()),
            import: import.is_some() && !self.analysis.functions.contains_key(&address),
            tail: false,
        }
    }

    fn index(&self) -> &QueryIndex {
        self.index.get_or_init(|| self.build_index())
    }

    fn build_index(&self) -> QueryIndex {
        let mut index = QueryIndex::default();
        let imports = &self.analysis.image.import_locations;
        for (&entry, function) in &self.analysis.functions {
            for insn in function.blocks.iter().flat_map(|block| &block.insns) {
                let owners = index.owners.entry(insn.address).or_default();
                if owners.last() != Some(&entry) {
                    owners.push(entry);
                }
                let target = match insn.flow {
                    Flow::Call => insn.direct_target.map(|t| (t, false)),
                    Flow::IndirectCall => insn
                        .memory_target
                        .filter(|slot| imports.contains_key(slot))
                        .map(|t| (t, false)),
                    Flow::UnconditionalBranch => insn
                        .direct_target
                        .filter(|t| *t != entry && self.is_function(*t))
                        .map(|t| (t, true)),
                    Flow::IndirectBranch => insn
                        .memory_target
                        .filter(|slot| imports.contains_key(slot))
                        .map(|t| (t, true)),
                    _ => None,
                };
                if let Some((target, tail)) = target {
                    let calls = index.callees.entry(entry).or_default();
                    // A target that is also called directly is not only a tail call.
                    let only_tail = calls.get(&target).copied().unwrap_or(true) && tail;
                    calls.insert(target, only_tail);
                    index.callers.entry(target).or_default().insert(entry);
                }
            }
        }
        index
    }
}

fn cut(value: String) -> (String, bool) {
    match value.char_indices().nth(MAX_STRING) {
        Some((end, _)) => (value[..end].to_owned(), true),
        None => (value, false),
    }
}
