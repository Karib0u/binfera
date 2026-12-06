//! Apply the pack's gate to already recovered instructions and code-referenced tables.
use super::{resolved_imports, CallingConvention};
use crate::api_hash::pack::{self, Annotation, Constant, Context, Pack, Profile, Width};
use crate::extract::decoder::{DecodedInstruction, Flow};
use crate::extract::image::{ImageFormat, LoadedImage};
use crate::extract::recovery::{Analysis, Function};
use iced_x86::{Mnemonic, OpKind, Register};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, OnceLock};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(not(target_arch = "wasm32"), derive(serde::Deserialize))]
pub struct ResolvedApiHash {
    pub variant: String,
    pub xor_key: Option<u32>,
    pub module: String,
    pub name: String,
    pub module_alternatives: Vec<String>,
    /// The VA also locates data slots and raw-code offsets in the listing.
    pub address: u64,
    pub site_rva: u64,
    pub function: u64,
    pub value: String,
    pub reference_address: Option<u64>,
    pub resolver_call: Option<u64>,
    /// The global pointer slot through which an indirect call resolves, when known.
    pub indirect_call_target: Option<u64>,
    pub indirect_call_site: Option<u64>,
}

impl ResolvedApiHash {
    pub(super) fn comment(&self) -> String {
        let api = if self.module.is_empty() {
            self.name.clone()
        } else {
            format!("{}!{}", self.module, self.name)
        };
        let mut detail = self.variant.clone();
        if let Some(key) = self.xor_key {
            detail.push_str(&format!(", XOR {key:#010x}"));
        }
        if !self.module_alternatives.is_empty() {
            detail.push_str(&format!("; also {}", self.module_alternatives.join(", ")));
        }
        // A caller-supplied pack may contain comment delimiters in labels.
        let body = format!("{api} ({detail})")
            .replace(['\r', '\n'], " ")
            .replace("*/", "* /")
            .replace("/*", "/ *");
        format!("/* {body} */")
    }

    pub(super) fn instruction_site(&self) -> u64 {
        self.reference_address.unwrap_or(self.address)
    }
}

#[derive(Clone, Copy)]
struct Operand {
    constant: Constant,
    function: u64,
    reference: Option<u64>,
    call: Option<u64>,
    slot: Option<u64>,
    indirect: Option<u64>,
}

impl Operand {
    fn new(constant: Constant, function: u64) -> Self {
        Self {
            constant,
            function,
            reference: None,
            call: None,
            slot: None,
            indirect: None,
        }
    }
}

#[derive(Default)]
pub(super) struct Findings {
    pub(super) rows: Vec<ResolvedApiHash>,
    pub(super) slots: BTreeMap<u64, String>,
}

struct Choice {
    score: (u8, usize, usize),
    finding: ResolvedApiHash,
    conflict: bool,
}

/// A membership filter for the core records. It avoids per-variant searches in ordinary code
/// and data. A set bit never counts as evidence: every scope still goes through Pack::resolve.
///
/// Small packs build the bitset upfront (~1 ms). Large packs (e.g. a 200 MB desktop pack with
/// tens of millions of records) start with an exact memoized binary-search cache and only build
/// the bitset if a scan queries more than `BITSET_PROMOTION_THRESHOLD` unique constants, sharing
/// the built bitset through the owning `Database`.
enum CoreFilter<'a> {
    Exact {
        pack: Pack<'a>,
        variants32: Vec<pack::Variant<'a>>,
        variants64: Vec<pack::Variant<'a>>,
        cache: HashMap<(Width, u64), bool>,
        shared: Option<&'a OnceLock<Arc<[u64]>>>,
    },
    Bitset {
        bits: Arc<[u64]>,
        has_32: bool,
        has_64: bool,
    },
}

impl<'a> CoreFilter<'a> {
    const EAGER_RECORD_LIMIT: usize = 250_000;
    const BITSET_PROMOTION_THRESHOLD: usize = 512;

    fn new(pack: Pack<'a>, shared: Option<&'a OnceLock<Arc<[u64]>>>) -> Self {
        let mut variants32 = Vec::new();
        let mut variants64 = Vec::new();
        let mut total_records = 0usize;
        for variant in pack
            .variants()
            .filter(|v| v.flags & pack::format::EXPLICIT_ONLY == 0)
        {
            total_records = total_records.saturating_add(variant.len());
            match variant.width {
                Width::Bits32 => variants32.push(variant),
                Width::Bits64 => variants64.push(variant),
            }
        }
        let has_32 = !variants32.is_empty();
        let has_64 = !variants64.is_empty();
        if let Some(bits) = shared.and_then(|cache| cache.get()) {
            return Self::Bitset {
                bits: Arc::clone(bits),
                has_32,
                has_64,
            };
        }
        if total_records <= Self::EAGER_RECORD_LIMIT {
            let bits = Self::get_or_build_bitset(pack, shared);
            return Self::Bitset {
                bits,
                has_32,
                has_64,
            };
        }
        Self::Exact {
            pack,
            variants32,
            variants64,
            cache: HashMap::new(),
            shared,
        }
    }

    fn get_or_build_bitset(pack: Pack<'_>, shared: Option<&OnceLock<Arc<[u64]>>>) -> Arc<[u64]> {
        if let Some(cache) = shared {
            return Arc::clone(cache.get_or_init(|| Self::build_bitset(pack)));
        }
        Self::build_bitset(pack)
    }

    fn build_bitset(pack: Pack<'_>) -> Arc<[u64]> {
        pack.build_core_filter().into()
    }

    fn position(len: usize, value: u64, width: Width) -> (usize, u64) {
        Pack::core_filter_position(len, value, width)
    }

    fn has_width(&self, width: Width) -> bool {
        match self {
            Self::Exact {
                variants32,
                variants64,
                ..
            } => match width {
                Width::Bits32 => !variants32.is_empty(),
                Width::Bits64 => !variants64.is_empty(),
            },
            Self::Bitset { has_32, has_64, .. } => match width {
                Width::Bits32 => *has_32,
                Width::Bits64 => *has_64,
            },
        }
    }

    fn may_match(&mut self, constant: Constant) -> bool {
        match self {
            Self::Bitset { bits, .. } => {
                let (word, bit) = Self::position(bits.len(), constant.value, constant.width);
                bits[word] & bit != 0
            }
            Self::Exact {
                pack,
                variants32,
                variants64,
                cache,
                shared,
            } => {
                if let Some(&hit) = cache.get(&(constant.width, constant.value)) {
                    return hit;
                }
                if cache.len() >= Self::BITSET_PROMOTION_THRESHOLD {
                    let bits = Self::get_or_build_bitset(*pack, *shared);
                    let has_32 = !variants32.is_empty();
                    let has_64 = !variants64.is_empty();
                    let (word, bit) = Self::position(bits.len(), constant.value, constant.width);
                    let hit = bits[word] & bit != 0;
                    *self = Self::Bitset {
                        bits,
                        has_32,
                        has_64,
                    };
                    return hit;
                }
                let variants = match constant.width {
                    Width::Bits32 => variants32.as_slice(),
                    Width::Bits64 => variants64.as_slice(),
                };
                let hit = variants
                    .iter()
                    .any(|variant| variant.has_core_record(*pack, constant.value));
                cache.insert((constant.width, constant.value), hit);
                hit
            }
        }
    }
}

struct Scan<'a> {
    image: &'a LoadedImage,
    pack: Pack<'a>,
    platform: u8,
    filter: CoreFilter<'a>,
    sites: BTreeMap<u64, Choice>,
}

impl Scan<'_> {
    fn resolve(
        &mut self,
        operands: &[Operand],
        context: Context,
        rank: u8,
        profile: Option<Profile>,
    ) {
        let minimum = match context {
            Context::ExportParser | Context::IndirectCall => 2,
            _ => 3,
        };
        if operands.len() < minimum {
            return;
        }
        if profile.is_none() {
            let mut matched = 0usize;
            for operand in operands {
                if self.filter.may_match(operand.constant) {
                    matched += 1;
                    if matched >= minimum {
                        break;
                    }
                }
            }
            if matched < minimum {
                return;
            }
        }
        let constants: Vec<_> = operands.iter().map(|operand| operand.constant).collect();
        let result = if let Some(profile) = profile {
            self.pack
                .resolve_profiles(&constants, self.platform, None, context, [profile])
        } else {
            self.pack.resolve(&constants, self.platform, None, context)
        };
        if let Some(result) = result {
            let score = (rank, result.core_support, result.annotations.len());
            let xor = (result.profile.xor != 0)
                .then_some(result.profile.xor)
                .or_else(|| self.pack.variant(result.profile.variant)?.fixed_xor());
            for annotation in result.annotations {
                if let Some(operand) = operands
                    .iter()
                    .find(|o| o.constant.address == annotation.constant.address)
                {
                    self.record(operand, annotation, result.variant, xor, score);
                }
            }
        }
    }

    fn record(
        &mut self,
        operand: &Operand,
        item: Annotation<'_>,
        variant: &str,
        xor_key: Option<u32>,
        score: (u8, usize, usize),
    ) {
        let address = operand.constant.address;
        let finding = ResolvedApiHash {
            variant: variant.into(),
            xor_key,
            module: item.api.module.into(),
            name: item.api.name.into(),
            module_alternatives: item
                .module_alternatives
                .into_iter()
                .map(str::to_owned)
                .collect(),
            address,
            site_rva: address.saturating_sub(self.image.image_base),
            function: operand.function,
            value: format!(
                "0x{:0width$x}",
                operand.constant.value,
                width = 2 * operand.constant.width.bytes()
            ),
            reference_address: operand.reference,
            resolver_call: operand.call,
            indirect_call_target: operand.slot,
            indirect_call_site: operand.indirect,
        };
        use std::collections::btree_map::Entry;
        match self.sites.entry(address) {
            Entry::Vacant(entry) => {
                entry.insert(Choice {
                    score,
                    finding,
                    conflict: false,
                });
            }
            Entry::Occupied(mut entry) => {
                let prev = entry.get_mut();
                if score > prev.score {
                    *prev = Choice {
                        score,
                        finding,
                        conflict: false,
                    };
                } else if score == prev.score
                    && (finding.name != prev.finding.name || finding.module != prev.finding.module)
                {
                    prev.conflict = true;
                }
            }
        }
    }

    fn plausible(&self, constant: Constant) -> bool {
        let value = constant.value;
        value > 0xffff
            && value != u64::MAX
            && value != u64::from(u32::MAX)
            && self.image.section_containing(value).is_none()
    }
}

fn instructions(function: &Function) -> Vec<&DecodedInstruction> {
    let mut list: Vec<_> = function.blocks.iter().flat_map(|b| &b.insns).collect();
    list.sort_unstable_by_key(|i| i.address);
    list.dedup_by_key(|i| i.address);
    list
}

fn immediate(insn: &DecodedInstruction) -> Option<Constant> {
    let op = insn.x86_instruction();
    let (value, width) = if op
        .op_kinds()
        .any(|k| matches!(k, OpKind::Immediate32 | OpKind::Immediate32to64))
    {
        (u64::from(op.immediate32()), Width::Bits32)
    } else if op.op_kinds().any(|k| k == OpKind::Immediate64) {
        (op.immediate64(), Width::Bits64)
    } else {
        return None;
    };
    Some(Constant {
        address: insn.address,
        value,
        width,
    })
}

fn result_transfer(after: &[&DecodedInstruction], call: &DecodedInstruction) -> Option<u64> {
    let mut next = call.next_address;
    for insn in after.iter().take(6) {
        if insn.address != next {
            break;
        }
        let op = insn.x86_instruction();
        if matches!(insn.flow, Flow::IndirectCall | Flow::IndirectBranch)
            && op.op0_kind() == OpKind::Register
            && op.op0_register().full_register() == Register::RAX
        {
            return Some(insn.address);
        }
        if insn.flow != Flow::Next
            || (op.op0_kind() == OpKind::Register
                && op.op0_register().full_register() == Register::RAX
                && writes_first(op.mnemonic()))
        {
            break;
        }
        next = insn.next_address;
    }
    None
}

fn writes_first(op: Mnemonic) -> bool {
    !matches!(
        op,
        Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push | Mnemonic::Bt
    )
}

#[derive(Default)]
struct Routine {
    parser: bool,
    masked_table: bool,
}

impl Routine {
    fn inspect(function: &Function, windows: bool, wide: bool) -> Self {
        if !windows {
            return Self::default();
        }
        let mut fields = BTreeMap::<Register, u8>::new();
        let (mut lfanew, mut directory, mut sdbm, mut key, mut table, mut indexed_cmp) =
            (false, false, false, false, false, false);
        for insn in instructions(function).into_iter().take(180) {
            let op = insn.x86_instruction();
            sdbm |= op.mnemonic() == Mnemonic::Imul
                && op.op2_kind() == OpKind::Immediate32
                && op.immediate32() == 65599;
            if !op.op_kinds().any(|k| k == OpKind::Memory) {
                continue;
            }
            let reg = op.memory_base();
            let offset = op.memory_displacement64();
            if !wide && reg == Register::EBP && op.memory_index() == Register::None {
                key |= op.mnemonic() == Mnemonic::Xor && offset == 12;
                table |= op.mnemonic() == Mnemonic::Mov
                    && op.op0_kind() == OpKind::Memory
                    && op.op1_kind() == OpKind::Register
                    && op.op1_register() == Register::EDX
                    && (offset as i32) < 0
                    && insn.address.saturating_sub(function.addr) < 48;
            }
            indexed_cmp |= op.mnemonic() == Mnemonic::Cmp
                && op.memory_index() != Register::None
                && op.memory_index_scale() == 4;
            if reg == Register::None
                || op.is_ip_rel_memory_operand()
                || matches!(reg.full_register(), Register::RBP | Register::RSP)
            {
                continue;
            }
            lfanew |= offset == 0x3c;
            directory |= matches!(offset, 0x78 | 0x88);
            let field = match offset {
                0x18 => 1,
                0x1c => 2,
                0x20 => 4,
                0x24 => 8,
                _ => 0,
            };
            if field != 0 {
                *fields.entry(reg.full_register()).or_default() |= field;
            }
        }
        let parser = lfanew && directory && fields.values().any(|m| m.count_ones() >= 2);
        Self {
            parser,
            masked_table: parser && sdbm && key && table && indexed_cmp,
        }
    }
}

#[derive(Clone, Copy)]
enum TableSource {
    Fixed(u64),
    Frame(i32),
}

#[derive(Default)]
struct Arguments {
    registers: BTreeMap<Register, Constant>,
    pushes: Vec<(Option<Constant>, Option<u32>)>,
    tables: BTreeMap<i32, Constant>,
    table: Option<(u64, TableSource)>,
}

impl Arguments {
    fn clear(&mut self) {
        self.registers.clear();
        self.pushes.clear();
        self.table = None;
    }

    fn inspect(&mut self, insn: &DecodedInstruction, wide: bool, imm: Option<Constant>) {
        let op = insn.x86_instruction();
        if op.mnemonic() == Mnemonic::Push && !wide {
            let pushed = match op.op0_kind() {
                OpKind::Register => self
                    .registers
                    .get(&op.op0_register().full_register())
                    .copied(),
                _ => imm,
            };
            let word = match op.op0_kind() {
                OpKind::Immediate8to32 => Some(op.immediate8to32() as u32),
                _ => pushed.map(|c| c.value as u32),
            };
            if self.pushes.len() == 8 {
                self.pushes.remove(0);
            }
            self.pushes.push((pushed, word));
        } else if op.is_stack_instruction()
            || (op.op0_kind() == OpKind::Register
                && op.op0_register().full_register() == Register::RSP
                && writes_first(op.mnemonic()))
        {
            self.pushes.clear();
        }

        if op.op0_kind() == OpKind::Register && writes_first(op.mnemonic()) {
            let dst = op.op0_register().full_register();
            let copied = match op.mnemonic() {
                Mnemonic::Mov if op.op1_kind() == OpKind::Register => self
                    .registers
                    .get(&op.op1_register().full_register())
                    .copied(),
                Mnemonic::Mov => imm,
                _ => None,
            };
            if let Some(value) = copied {
                self.registers.insert(dst, value);
            } else {
                self.registers.remove(&dst);
            }
            if !wide && dst == Register::RDX {
                let table = match op.mnemonic() {
                    Mnemonic::Lea
                        if op.memory_base() == Register::EBP
                            && op.memory_index() == Register::None =>
                    {
                        Some(TableSource::Frame(op.memory_displacement32() as i32))
                    }
                    Mnemonic::Lea => insn.memory_target.map(TableSource::Fixed),
                    Mnemonic::Mov => imm.map(|c| TableSource::Fixed(c.value)),
                    _ => None,
                };
                self.table = table.map(|t| (insn.address, t));
            }
        }
        if !wide
            && op.op0_kind() == OpKind::Memory
            && op.memory_base() == Register::EBP
            && op.memory_index() == Register::None
        {
            let offset = op.memory_displacement32() as i32;
            if offset < 0 && op.mnemonic() == Mnemonic::Mov {
                if let Some(c) = imm {
                    self.tables.insert(offset, c);
                } else {
                    self.tables.remove(&offset);
                }
            }
        }
    }

    fn values(
        &self,
        convention: CallingConvention,
        call: u64,
    ) -> impl Iterator<Item = (usize, Constant)> + '_ {
        let registers: &[Register] = if !convention.wide() {
            &[
                Register::RCX,
                Register::RDX,
                Register::RAX,
                Register::RBX,
                Register::RSI,
                Register::RDI,
            ]
        } else if convention.is_windows() {
            &[Register::RCX, Register::RDX, Register::R8, Register::R9]
        } else {
            &[
                Register::RDI,
                Register::RSI,
                Register::RDX,
                Register::RCX,
                Register::R8,
                Register::R9,
            ]
        };
        let reg = registers
            .iter()
            .enumerate()
            .filter_map(|(i, r)| Some((i, *self.registers.get(r)?)));
        let stack = self
            .pushes
            .iter()
            .rev()
            .take(6)
            .enumerate()
            .filter_map(|(i, (c, _))| Some((i + 8, (*c)?)));
        reg.chain(stack)
            .filter(move |(_, c)| call.saturating_sub(c.address) <= 72)
    }

    fn masked(&self, image: &LoadedImage, function: u64, call: u64) -> Option<(u32, Vec<Operand>)> {
        let (site, source) = self.table?;
        if call.saturating_sub(site) > 48 || self.pushes.len() < 3 {
            return None;
        }
        let mut args = self.pushes.iter().rev();
        let count = args.next()?.1?;
        let key = args.next()?.1?;
        if !(4..=8192).contains(&count) || key <= 0xffff {
            return None;
        }
        let operands = match source {
            TableSource::Frame(offset) if offset < 0 => {
                let end = offset.checked_add(4 * count as i32)?.min(0);
                self.tables
                    .range(offset..end)
                    .filter(|(at, _)| (*at - offset) % 4 == 0)
                    .map(|(_, c)| Operand::new(*c, function))
                    .collect()
            }
            TableSource::Frame(_) => return None,
            TableSource::Fixed(address) => {
                let section = image.section_containing(address)?;
                if section.permissions.execute {
                    return None;
                }
                let bytes = image.file_backed_at(address, count as usize * 4)?;
                words(bytes, address, Width::Bits32)
                    .map(|c| Operand {
                        reference: Some(site),
                        ..Operand::new(c, function)
                    })
                    .collect()
            }
        };
        Some((key, operands))
    }
}

fn table_reference(image: &LoadedImage, address: u64) -> bool {
    image.section_containing(address).is_some_and(|section| {
        !section.permissions.execute
            && (image.format == ImageFormat::Elf
                || matches!(section.name.split('$').next(), Some(".rdata" | ".data")))
    })
}

fn words(bytes: &[u8], address: u64, width: Width) -> impl Iterator<Item = Constant> + '_ {
    bytes
        .chunks_exact(width.bytes())
        .enumerate()
        .map(move |(i, chunk)| {
            let mut raw = [0; 8];
            raw[..chunk.len()].copy_from_slice(chunk);
            Constant {
                address: address + (i * width.bytes()) as u64,
                value: u64::from_le_bytes(raw),
                width,
            }
        })
}

pub(super) fn find(
    analysis: &Analysis,
    pack: Pack<'_>,
    convention: CallingConvention,
    shared_filter: Option<&OnceLock<Arc<[u64]>>>,
) -> Findings {
    let image = &analysis.image;
    if !image.architecture.is_x86() || image.format == ImageFormat::Macho {
        return Findings::default();
    }
    let platform = if convention.is_windows() {
        pack::WINDOWS
    } else {
        pack::POSIX
    };
    let mut scan = Scan {
        image,
        pack,
        platform,
        filter: CoreFilter::new(pack, shared_filter),
        sites: BTreeMap::new(),
    };
    let wide = convention.wide();
    let routines: BTreeMap<_, _> = analysis
        .functions
        .iter()
        .map(|(&at, function)| {
            (
                at,
                Routine::inspect(function, convention.is_windows(), wide),
            )
        })
        .collect();
    let sdbm = pack.variant_named("sdbm/exact");
    let mut calls: BTreeMap<(u64, usize), Vec<Operand>> = BTreeMap::new();
    let mut references = BTreeMap::new();
    let mut indirect_sites = BTreeMap::new();
    for (&function, recovered) in &analysis.functions {
        let own = instructions(recovered);
        let parser = routines.get(&function).is_some_and(|r| r.parser);
        let mut local = Vec::<Operand>::new();
        let mut args = Arguments::default();
        let mut next = function;
        for (i, insn) in own.iter().enumerate() {
            if insn.address != next {
                args.clear();
            }
            next = insn.next_address;
            let op = insn.x86_instruction();
            if let Some(target) = insn.memory_target {
                if insn.flow == Flow::IndirectCall && op.op0_kind() == OpKind::Memory {
                    indirect_sites.entry(target).or_insert(insn.address);
                }
                if (op.mnemonic() == Mnemonic::Lea
                    || (op.mnemonic() == Mnemonic::Mov && op.op1_kind() == OpKind::Memory))
                    && table_reference(image, target)
                {
                    references.entry(target).or_insert((function, insn.address));
                }
            }
            if insn.flow == Flow::Call {
                if let Some(target) = insn
                    .direct_target
                    .filter(|&target| target != next && routines.contains_key(&target))
                {
                    let after = &own[i + 1..];
                    let slot =
                        resolved_imports::result_store(after, wide, next).filter(|&address| {
                            !image.import_locations.contains_key(&address)
                                && image
                                    .section_containing(address)
                                    .is_some_and(|s| s.permissions.write && !s.permissions.execute)
                        });
                    let indirect = result_transfer(after, insn);
                    for (argument, c) in args
                        .values(convention, insn.address)
                        .filter(|(_, c)| scan.plausible(*c))
                    {
                        calls.entry((target, argument)).or_default().push(Operand {
                            constant: c,
                            function,
                            reference: None,
                            call: Some(insn.address),
                            slot,
                            indirect,
                        });
                    }
                    if let Some(variant) =
                        sdbm.filter(|_| routines.get(&target).is_some_and(|r| r.masked_table))
                    {
                        if let Some((xor, constants)) = args.masked(image, function, insn.address) {
                            scan.resolve(
                                &constants,
                                Context::ExportParser,
                                6,
                                Some(Profile {
                                    variant: variant.id,
                                    xor,
                                }),
                            );
                        }
                    }
                }
                args.clear();
                continue;
            }
            if !matches!(insn.flow, Flow::Next | Flow::ConditionalBranch) {
                args.clear();
                continue;
            }
            let imm = immediate(insn);
            if matches!(op.mnemonic(), Mnemonic::Mov | Mnemonic::Push)
                || (parser && op.mnemonic() == Mnemonic::Cmp)
            {
                if let Some(c) = imm {
                    if scan.plausible(c) {
                        local.push(Operand::new(c, function));
                    } else if matches!(op.mnemonic(), Mnemonic::Mov | Mnemonic::Push)
                        && table_reference(image, c.value)
                    {
                        references
                            .entry(c.value)
                            .or_insert((function, insn.address));
                    }
                }
            }
            args.inspect(insn, wide, imm);
        }
        let context = if parser {
            Context::ExportParser
        } else {
            Context::Function
        };
        for cluster in local.chunk_by(|a, b| b.constant.address - a.constant.address <= 112) {
            scan.resolve(cluster, context, if parser { 4 } else { 1 }, None);
        }
    }

    for ((target, _), mut uses) in calls {
        uses.sort_unstable_by_key(|o| (o.constant.address, o.call, o.function));
        uses.dedup_by_key(|o| o.constant.address);
        if routines.get(&target).is_some_and(|r| r.parser) {
            scan.resolve(&uses, Context::ExportParser, 5, None);
        } else {
            scan.resolve(&uses, Context::Function, 3, None);
            // The reduced quorum applies only to actual consumers of the return register.
            let indirect: Vec<_> = uses
                .iter()
                .filter(|o| o.indirect.is_some())
                .copied()
                .collect();
            scan.resolve(&indirect, Context::IndirectCall, 5, None);
        }
    }

    for (address, (function, reference)) in references {
        // A window starts at the code reference; a later reference starts a fresh window.
        let Some(bytes) = image.file_backed_at(address, 1024) else {
            continue;
        };
        for width in [Width::Bits32, Width::Bits64] {
            if !address.is_multiple_of(width.bytes() as u64) || !scan.filter.has_width(width) {
                continue;
            }
            let mut candidates = Vec::new();
            for c in words(bytes, address, width) {
                if scan.plausible(c) && scan.filter.may_match(c) {
                    candidates.push(c);
                }
            }
            for run in
                candidates.chunk_by(|a, b| b.address - a.address <= (width.bytes() * 3) as u64)
            {
                if run.len() < 3 || run[0].address - address > (2 * width.bytes()) as u64 {
                    continue;
                }
                let operands: Vec<_> = run
                    .iter()
                    .map(|&constant| Operand {
                        reference: Some(reference),
                        ..Operand::new(constant, function)
                    })
                    .collect();
                scan.resolve(&operands, Context::Table, 2, None);
            }
        }
    }

    let mut findings = Findings::default();
    let mut slots: BTreeMap<u64, BTreeSet<String>> = BTreeMap::new();
    for mut hit in scan
        .sites
        .into_values()
        .filter(|choice| !choice.conflict)
        .map(|c| c.finding)
    {
        if let Some(slot) = hit.indirect_call_target {
            slots.entry(slot).or_default().insert(hit.name.clone());
            hit.indirect_call_site = hit
                .indirect_call_site
                .or_else(|| indirect_sites.get(&slot).copied());
        }
        findings.rows.push(hit);
    }
    findings.slots = slots
        .into_iter()
        .filter_map(|(slot, names)| {
            (names.len() == 1)
                .then(|| names.into_iter().next().map(|name| (slot, name)))
                .flatten()
        })
        .collect();
    findings
        .rows
        .sort_unstable_by_key(|hit| (hit.function, hit.address));
    findings
}

/// Annotate mapped lines, or keep the finding inside the body if its operand was optimized away.
pub(super) fn annotate(
    text: String,
    lines: &mut Vec<Vec<u64>>,
    hits: &[ResolvedApiHash],
) -> String {
    if hits.is_empty() {
        return text;
    }
    let mut parts: Vec<_> = text.split('\n').map(str::to_owned).collect();
    let mut unmapped = Vec::new();
    for hit in hits {
        let comment = hit.comment();
        if let Some(line) = lines
            .iter()
            .position(|addresses| addresses.contains(&hit.instruction_site()))
        {
            if let Some(part) = parts.get_mut(line) {
                part.push(' ');
                part.push_str(&comment);
                continue;
            }
        }
        unmapped.push(format!("  {comment}"));
    }
    if !unmapped.is_empty() {
        let at = parts
            .iter()
            .rposition(|part| part.trim() == "}")
            .unwrap_or(parts.len());
        if !lines.is_empty() {
            lines.splice(
                at.min(lines.len())..at.min(lines.len()),
                std::iter::repeat_n(Vec::new(), unmapped.len()),
            );
        }
        parts.splice(at..at, unmapped);
    }
    parts.join("\n")
}
