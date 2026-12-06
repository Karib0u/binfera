//! Session metadata computed from Rust recovery and handed to native workers.
use super::*;

#[cfg_attr(
    not(target_arch = "wasm32"),
    derive(serde::Serialize, serde::Deserialize)
)]
pub(super) struct PreparedSessionFacts {
    convention: CallingConvention,
    go: Option<GoFacts>,
    build: BuildFacts,
    format: FormatFacts,
}

#[cfg_attr(
    not(target_arch = "wasm32"),
    derive(serde::Serialize, serde::Deserialize)
)]
pub(super) enum FormatFacts {
    Pe(Box<PeFacts>),
    PeOther(BTreeMap<u64, String>),
    Elf(ElfFacts),
    Macho(MachoFacts),
    Raw,
}

#[cfg_attr(
    not(target_arch = "wasm32"),
    derive(serde::Serialize, serde::Deserialize)
)]
pub(super) struct PeFacts {
    pub(super) recognized: BTreeMap<u64, String>,
    pub(super) conflicts: BTreeMap<u64, Vec<String>>,
    pub(super) libraries: BTreeMap<u64, String>,
    pub(super) thunks: BTreeMap<u64, String>,
    pub(super) cookie_checks: Vec<u64>,
    pub(super) export_addresses: Vec<(u64, String)>,
    pub(super) dll_entry: Option<u64>,
    pub(super) rtti: rtti::Rtti,
    pub(super) methods: BTreeMap<u64, rtti::Method>,
    pub(super) ecx_this: BTreeSet<u64>,
    pub(super) delphi_labels: Vec<(u64, String)>,
    pub(super) unwind_ranges: Option<Vec<(u64, u64)>>,
}

#[cfg_attr(
    not(target_arch = "wasm32"),
    derive(serde::Serialize, serde::Deserialize)
)]
pub(super) struct ElfFacts {
    pub(super) pc_fixups: Vec<u64>,
    pub(super) symbols: BTreeMap<u64, String>,
    pub(super) thunks: BTreeMap<u64, String>,
    pub(super) ranges: Vec<(u64, u64)>,
    pub(super) mips_gp: Option<u64>,
    pub(super) mips_set_t9: bool,
    pub(super) linux_syscalls: bool,
}

#[cfg_attr(
    not(target_arch = "wasm32"),
    derive(serde::Serialize, serde::Deserialize)
)]
pub(super) struct MachoFacts {
    pub(super) metadata: crate::extract::loader::macho_metadata::Metadata,
    pub(super) thunks: BTreeMap<u64, String>,
    pub(super) selector_stubs: macho::SelectorStubs,
}

impl PreparedSessionFacts {
    pub(super) fn new(
        analysis: &Analysis,
        names: BTreeMap<u64, String>,
        convention: CallingConvention,
        go: Option<GoBinary>,
        format: FormatFacts,
    ) -> Result<Self, DecompileError> {
        let build = BuildFacts::prepare(analysis, names, convention, go.as_ref())?;
        let go = go.map(|go| GoFacts::prepare(analysis, convention, go, &build));
        Ok(Self {
            convention,
            go,
            build,
            format,
        })
    }

    pub(super) fn mark_triage_libraries(&self, profiles: &mut crate::triage::Profiles) {
        if let FormatFacts::Pe(pe) = &self.format {
            for address in pe.libraries.keys() {
                if let Some(profile) = profiles.get_mut(address) {
                    profile.mark_library();
                }
            }
        }
    }

    pub(super) fn apply_api_hash_pack(
        &mut self,
        analysis: &Analysis,
        database: &crate::api_hash::Database,
    ) -> Result<(), DecompileError> {
        let pack = database
            .pack()
            .map_err(|error| DecompileError::Input(error.to_string()))?;
        let hits = api_hashes::find(
            analysis,
            pack,
            self.convention,
            Some(database.core_filter_cache()),
        );
        for (slot, name) in hits.slots {
            if !self.build.code_pointer_slots.contains_key(&slot) {
                self.build.resolved_imports.entry(slot).or_insert(name);
            }
        }
        self.build.resolved_api_hashes = hits.rows;
        Ok(())
    }

    pub(super) fn open_timed(
        self,
        analysis: &Analysis,
        started: Instant,
    ) -> Result<DecompilerSession, DecompileError> {
        let mut session = self.open(analysis)?;
        if analysis.image.format == ImageFormat::Pe && analysis.image.architecture.is_x86() {
            session.initialization_ms = started.elapsed().as_secs_f64() * 1000.0;
        }
        Ok(session)
    }

    pub(super) fn open(self, analysis: &Analysis) -> Result<DecompilerSession, DecompileError> {
        let Self {
            convention,
            go,
            build,
            format,
        } = self;
        let go_facts = go.as_ref();
        let mut session =
            DecompilerSession::build(analysis, convention, go_facts.map(|go| &go.binary), &build)?;
        match format {
            FormatFacts::Pe(pe) => session.apply_pe(analysis, go_facts, *pe)?,
            FormatFacts::PeOther(thunks) => {
                for (address, name) in thunks {
                    if let Some(function) = import_function(convention, &name) {
                        session
                            .native
                            .apply_prototype(address, function)
                            .map_err(|e| DecompileError::Initialization(e.to_string()))?;
                    }
                }
            }
            FormatFacts::Elf(elf) => session.apply_elf(analysis, &build.names, go_facts, elf)?,
            FormatFacts::Macho(macho) => session.apply_macho(analysis, go_facts, macho)?,
            FormatFacts::Raw => session.warnings.push(
                "Raw code has no platform metadata; the calling convention is supplied by the caller."
                    .into(),
            ),
        }
        session.apply_dwarf(analysis, go_facts.map(|go| &go.binary));
        session.prepopulate_data_symbols(&build)?;
        Ok(session)
    }

    /// Compatibility recovery only consults Rust-side facts and adds listing diagnostics.
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn select_analysis(
        &self,
        bytes: &[u8],
        native: Analysis,
    ) -> (Analysis, BTreeSet<u64>, Vec<String>) {
        let mut listing = PreparedListing {
            facts: self,
            warnings: Vec::new(),
        };
        let (analysis, rejected) = batch::selection::select_analysis(bytes, native, &mut listing);
        (analysis, rejected, listing.warnings)
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct PreparedListing<'a> {
    facts: &'a PreparedSessionFacts,
    warnings: Vec<String>,
}

#[cfg(not(target_arch = "wasm32"))]
impl batch::selection::ListingContext for PreparedListing<'_> {
    fn is_code_address(&self, address: u64) -> bool {
        in_executable_ranges(&self.facts.build.executable_ranges, address)
    }

    fn is_local_label(&self, address: u64) -> bool {
        self.facts.build.local_labels.contains(&address)
    }

    fn is_named_function(&self, address: u64) -> bool {
        self.is_code_address(address)
            && (self.facts.build.names.contains_key(&address)
                || self
                    .facts
                    .go
                    .as_ref()
                    .is_some_and(|go| go.duff_entries.iter().any(|entry| entry.address == address)))
    }

    fn is_import_thunk(&self, address: u64) -> bool {
        self.facts.build.thunks.contains_key(&address)
            || matches!(&self.facts.format, FormatFacts::Elf(elf) if elf.thunks.contains_key(&address))
    }

    fn warn(&mut self, message: String) {
        self.warnings.push(message);
    }
}

#[cfg_attr(
    not(target_arch = "wasm32"),
    derive(serde::Serialize, serde::Deserialize)
)]
pub(super) struct GoFacts {
    pub(super) binary: GoBinary,
    pub(super) stack_checks: Vec<(u64, u64, u32)>,
    pub(super) write_barriers: BTreeMap<u64, String>,
    pub(super) duff_entries: Vec<DuffEntry>,
}

#[cfg_attr(
    not(target_arch = "wasm32"),
    derive(serde::Serialize, serde::Deserialize)
)]
pub(super) struct DuffEntry {
    pub(super) address: u64,
    pub(super) kind: String,
    pub(super) alias: String,
    pub(super) details: Option<golang_flow::Duff>,
}

impl GoFacts {
    fn prepare(
        analysis: &Analysis,
        convention: CallingConvention,
        binary: GoBinary,
        build: &BuildFacts,
    ) -> Self {
        let mut stack_checks = Vec::new();
        let mut write_barriers = BTreeMap::new();
        let mut duff_entries = Vec::new();
        if convention.is_go() {
            let image = &analysis.image;
            stack_checks = golang_flow::stack_checks(image, &binary);
            write_barriers = golang_flow::arm64_write_barriers(image, &binary);
            // Code calls into Duff's device to copy or clear fewer bytes. Each target gets
            // the helper's convention.
            for (helper, copy) in [("runtime.duffzero", false), ("runtime.duffcopy", true)] {
                let Some(kind) = golang_names::special(helper, binary.version(), convention.wide())
                else {
                    continue;
                };
                let Some(body) = golang_flow::duff_helper(image, &binary, helper) else {
                    continue;
                };
                let targets: BTreeSet<u64> = analysis
                    .functions
                    .values()
                    .flat_map(|function| &function.blocks)
                    .flat_map(|block| &block.insns)
                    .filter(|insn| insn.flow == Flow::Call)
                    .filter_map(|insn| insn.direct_target)
                    .filter(|target| {
                        body.entry <= *target
                            && *target < body.end
                            && in_executable_ranges(&build.executable_ranges, *target)
                    })
                    .collect();
                for address in targets {
                    duff_entries.push(DuffEntry {
                        address,
                        kind: kind.clone(),
                        alias: format!(
                            "go_{}_{address:x}",
                            if copy { "duffcopy" } else { "duffzero" }
                        ),
                        details: golang_flow::duff(image, address, body.end, copy),
                    });
                }
            }
        }
        Self {
            binary,
            stack_checks,
            write_barriers,
            duff_entries,
        }
    }
}

#[cfg_attr(
    not(target_arch = "wasm32"),
    derive(serde::Serialize, serde::Deserialize)
)]
pub(super) struct BuildFacts {
    pub(super) names: BTreeMap<u64, String>,
    pub(super) exceptions: crate::msvc_eh::ExceptionInfo,
    pub(super) funclet_labels: BTreeMap<u64, (u64, String)>,
    pub(super) executable_ranges: Vec<(u64, u64)>,
    pub(super) sections: Vec<SectionMapping>,
    pub(super) data_symbol_references: Vec<binfera_ghidra::DataSymbolReference>,
    pub(super) macho_header_end: u64,
    pub(super) is_rust: bool,
    pub(super) thunks: BTreeMap<u64, String>,
    pub(super) resolved_imports: BTreeMap<u64, String>,
    pub(super) resolved_api_hashes: Vec<ResolvedApiHash>,
    pub(super) code_pointer_slots: BTreeMap<u64, u64>,
    pub(super) local_labels: BTreeSet<u64>,
    pub(super) flow_overrides: Vec<FlowOverride>,
    pub(super) call_arguments: win64_args::Calls,
    pub(super) fastcall: Vec<u64>,
    pub(super) caller_return_uses: BTreeMap<u64, u32>,
    pub(super) recursive_cdecl: BTreeSet<u64>,
    pub(super) x86_low32_returns: BTreeSet<u64>,
    pub(super) x86_forwarded_imports: BTreeSet<u64>,
}

#[cfg_attr(
    not(target_arch = "wasm32"),
    derive(serde::Serialize, serde::Deserialize)
)]
pub(super) struct SectionMapping {
    pub(super) index: usize,
    pub(super) length: usize,
    pub(super) code: bool,
}

#[cfg_attr(
    not(target_arch = "wasm32"),
    derive(serde::Serialize, serde::Deserialize)
)]
#[derive(Clone, Copy)]
pub(super) enum FlowOverride {
    Branch {
        site: u64,
        target: u64,
        length: u32,
        pop: u32,
    },
    VariadicForwarder {
        entry: u64,
        fixed: u32,
        callee: u64,
    },
}

impl BuildFacts {
    pub(super) fn prepare(
        analysis: &Analysis,
        mut names: BTreeMap<u64, String>,
        convention: CallingConvention,
        go: Option<&GoBinary>,
    ) -> Result<Self, DecompileError> {
        let image = &analysis.image;
        validate_image(image)?;
        let mut profile = TargetProfile::of(image);
        if image.format == ImageFormat::Sc {
            profile.abi = if convention.is_windows() {
                Abi::Windows
            } else if convention.is_darwin() {
                Abi::Darwin
            } else {
                Abi::SystemV
            };
        }
        if !convention.fits(profile) {
            return Err(DecompileError::Request(format!(
                "{convention:?} does not match the {:?} {:?} image",
                image.format, image.architecture
            )));
        }
        if let Some(go) = go {
            for helper in ["runtime.duffzero", "runtime.duffcopy"] {
                if let Some(body) = golang_flow::duff_helper(image, go, helper) {
                    for target in analysis
                        .instructions
                        .values()
                        .filter(|i| i.flow == Flow::Call)
                        .filter_map(|i| i.direct_target)
                        .filter(|t| body.entry < *t && *t < body.end)
                    {
                        names.entry(target).or_insert_with(|| {
                            format!(
                                "go_{}_{target:x}",
                                if helper == "runtime.duffcopy" {
                                    "duffcopy"
                                } else {
                                    "duffzero"
                                }
                            )
                        });
                    }
                }
            }
        }
        if let Some(debug) = &analysis.dwarf {
            for (address, function) in &debug.functions {
                names
                    .entry(*address)
                    .or_insert_with(|| function.name.clone());
            }
        }
        let mut exceptions = crate::msvc_eh::ExceptionInfo::read(image);
        exceptions.link_functions(analysis);
        let exception_names = exceptions.names();
        let funclet_labels: BTreeMap<_, _> = exceptions
            .contained_funclets(analysis)
            .into_iter()
            .map(|(label, owner)| {
                let name = exception_names
                    .get(&label)
                    .cloned()
                    .unwrap_or_else(|| format!("eh_resume_{owner:x}_{label:x}"));
                (label, (owner, name))
            })
            .collect();
        for (address, name) in exception_names {
            // A caller can supply partial recovery. Do not register a missing
            // function without its flow overrides; explicit selection handles it.
            if analysis.functions.contains_key(&address) {
                names.entry(address).or_insert(name);
            }
        }

        let (sections, executable_ranges) = map_sections(image)?;
        let thunks = import_thunks(analysis);
        let (resolved_imports, code_pointer_slots) = if convention.is_windows() {
            (
                resolved_imports::find(analysis, &thunks),
                code_pointer_slots::find(analysis),
            )
        } else {
            (BTreeMap::new(), BTreeMap::new())
        };
        let mut flow_overrides = Vec::new();
        let mut local_labels: BTreeSet<_> = funclet_labels.keys().copied().collect();
        for insn in analysis.instructions.values() {
            if recovery::idioms::delphi_handler(image, insn) {
                local_labels.insert(u64::from(insn.x86_instruction().immediate32()));
            }
            if let Some((site, target)) = recovery::idioms::delphi_finally(image, insn) {
                flow_overrides.push(FlowOverride::Branch {
                    site,
                    target,
                    length: 1,
                    pop: 4,
                });
                local_labels.insert(target);
            }
            if insn.flow == Flow::IndirectBranch {
                let preceding: Vec<_> = analysis
                    .instructions
                    .range(insn.address.saturating_sub(80)..insn.address)
                    .map(|(_, op)| op)
                    .collect();
                if let Some(target) = recovery::idioms::gcc_variadic(image, insn, &preceding) {
                    local_labels.insert(target + 32);
                    flow_overrides.push(FlowOverride::Branch {
                        site: insn.address,
                        target,
                        length: insn.bytes.len() as u32,
                        pop: 0,
                    });
                    if let Some((entry, fixed, callee)) =
                        recovery::idioms::gcc_variadic_forwarder(image, insn, &preceding)
                    {
                        if analysis.functions.contains_key(&entry) {
                            flow_overrides.push(FlowOverride::VariadicForwarder {
                                entry,
                                fixed,
                                callee,
                            });
                        }
                    }
                }
            }
        }
        local_labels.retain(|address| {
            !analysis
                .seeds
                .get(address)
                .is_some_and(|kinds| kinds.contains(&recovery::SeedKind::CallTarget))
        });

        let is_rust = go.is_none() && rust::detected(analysis, &names);
        let fastcall = if convention == CallingConvention::WindowsX86 {
            conventions::fastcall(analysis, is_rust)
        } else {
            Vec::new()
        };
        Ok(Self {
            is_rust,
            names,
            exceptions,
            funclet_labels,
            executable_ranges,
            sections,
            data_symbol_references: data_symbols::references(analysis),
            macho_header_end: data_symbols::header_end(image),
            thunks,
            resolved_imports,
            resolved_api_hashes: Vec::new(),
            code_pointer_slots,
            local_labels,
            flow_overrides,
            call_arguments: win64_args::calls(analysis),
            fastcall,
            caller_return_uses: caller_return_uses(analysis),
            recursive_cdecl: recursive_cdecl(analysis),
            x86_low32_returns: x86_low32_returns(analysis),
            x86_forwarded_imports: x86_forwarded_imports(analysis),
        })
    }
}

type ExecutableRanges = Vec<(u64, u64)>;

fn map_sections(
    image: &LoadedImage,
) -> Result<(Vec<SectionMapping>, ExecutableRanges), DecompileError> {
    let mut sections = Vec::new();
    let mut executable_ranges = Vec::new();
    // PE sections are mapped padded to FileAlignment (Vivisect parity), so in an image with
    // small section alignment, such as a UEFI driver, one section's padding covers the start
    // of the next. Each section is clipped at the next one's start for the engine.
    let mut starts: Vec<u64> = image.sections.iter().map(|s| s.address).collect();
    starts.sort_unstable();
    for (index, section) in image.sections.iter().enumerate() {
        let next = starts
            .iter()
            .find(|start| **start > section.address)
            .copied()
            .unwrap_or(u64::MAX);
        let virtual_size = section.virtual_size.min(next - section.address);
        if virtual_size == 0 {
            continue;
        }
        let size = usize::try_from(virtual_size)
            .map_err(|_| DecompileError::Input("section size overflow".into()))?;
        let bytes = image.section_bytes(index).ok_or_else(|| {
            DecompileError::Input(format!("unmapped section at {:#x}", section.address))
        })?;
        const MAX_ZERO_FILL: usize = 16 << 20;
        let length = size.min(bytes.len() + MAX_ZERO_FILL);
        let end = section
            .address
            .checked_add(length as u64)
            .ok_or_else(|| DecompileError::Input("section address overflow".into()))?;
        // Native import registration clears read-only only on each IAT
        // slot, retaining constants and strings elsewhere in the section.
        // Zero-filled space that the file does not carry (a packer's unpack target) holds no
        // code to read. Ghidra reports bad instruction data there and ends the flow; mapping
        // it as executable would decode the zeros as instructions until the limit.
        let code = section.permissions.execute
            && !(section.file_size == 0 && image.is_uninitialized(section.address));
        sections.push(SectionMapping {
            index,
            length,
            code,
        });
        if code {
            let mut start = section.address;
            for range in &image.code_exclusions {
                if range.start >= end {
                    break;
                }
                if range.end <= start {
                    continue;
                }
                if start < range.start {
                    executable_ranges.push((start, range.start));
                }
                start = range.end.min(end);
            }
            if start < end {
                executable_ranges.push((start, end));
            }
        }
    }

    executable_ranges.sort_unstable();
    Ok((sections, executable_ranges))
}
