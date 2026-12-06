//! x86 / x86-64 stack-string replay.
//!
//! A byte-wise prefilter finds candidate instructions (stack stores of
//! printable immediates, register loads of printable constants, SSE loads
//! from absolute or RIP-relative data, SSE stores to the stack, SSE XORs).
//! Clusters of candidates are decoded with iced; everything else is never
//! decoded at all.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};

use super::{Base, Frame, Limits, Sink, Source, Span};
use crate::extract::image::{Architecture, LoadedImage};

/// Candidates closer than this belong to one cluster.
const CLUSTER_GAP: usize = 64;
/// Decoded past the last candidate, for the trailing register stores.
const WINDOW_TAIL: usize = 48;
/// A function start at most this far before a cluster is where decoding
/// begins.
const FUNCTION_LOOKBACK: usize = 256;

pub(super) fn scan(image: &LoadedImage, limits: &Limits, sink: &mut Sink) {
    let bitness = if image.architecture == Architecture::X64 {
        64
    } else {
        32
    };
    let mut scan_budget = limits.max_scan_bytes;
    let mut decode_budget = limits.max_decode_bytes;
    let mut tracker = Tracker::new(bitness, image, limits);
    for (index, section) in image.sections.iter().enumerate() {
        if !section.permissions.execute || scan_budget == 0 || decode_budget == 0 || sink.full() {
            continue;
        }
        let Some(data) = image.section_bytes(index) else {
            continue;
        };
        let backed = usize::try_from(section.file_size).unwrap_or(usize::MAX);
        let data = &data[..data.len().min(backed).min(scan_budget)];
        scan_budget -= data.len();
        for window in windows(data, bitness) {
            if decode_budget == 0 || sink.full() {
                break;
            }
            let end = window.end.min(window.start.saturating_add(decode_budget));
            let Some(code) = data.get(window.start..end) else {
                continue;
            };
            decode_budget -= code.len();
            let Some(ip) = section.address.checked_add(window.start as u64) else {
                continue;
            };
            tracker.run(
                code,
                ip,
                window
                    .func_start
                    .map(|s| section.address.wrapping_add(s as u64)),
                sink,
            );
        }
    }
}

struct Window {
    start: usize,
    end: usize,
    func_start: Option<usize>,
}

fn printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

/// The ModRM byte at `at` addresses `[esp/rsp + disp]` (via SIB) or
/// `[ebp/rbp + disp]`; returns the length of ModRM, SIB and displacement.
fn stack_modrm(code: &[u8], at: usize) -> Option<usize> {
    let modrm = *code.get(at)?;
    let mode = modrm >> 6;
    let rm = modrm & 7;
    let disp = match mode {
        1 => 1,
        2 => 4,
        _ => return None,
    };
    match rm {
        4 => {
            let sib = *code.get(at + 1)?;
            // base esp, no index
            (sib & 7 == 4 && (sib >> 3) & 7 == 4).then_some(2 + disp)
        }
        5 => Some(1 + disp),
        _ => None,
    }
}

/// Weight of a candidate instruction starting at `i`: 0 for none, 1 for a
/// store or constant load that needs company, 2 for an SSE load from data
/// (its store may be up to the XMM expiry away).
fn anchor(code: &[u8], i: usize) -> u8 {
    let Some(&op) = code.get(i) else {
        return 0;
    };
    match op {
        0xC6 | 0xC7 => {
            let Some(&modrm) = code.get(i + 1) else {
                return 0;
            };
            if (modrm >> 3) & 7 != 0 {
                return 0;
            }
            match stack_modrm(code, i + 1) {
                Some(len) => code.get(i + 1 + len).is_some_and(|&b| printable(b)) as u8,
                None => 0,
            }
        }
        0xB8..=0xBF => {
            let Some(imm) = code.get(i + 1..i + 5) else {
                return 0;
            };
            let text = imm.iter().filter(|&&b| printable(b)).count();
            let other = imm.iter().filter(|&&b| !printable(b) && b != 0).count();
            (text >= 2 && other == 0) as u8
        }
        0x0F => {
            let Some(&op2) = code.get(i + 1) else {
                return 0;
            };
            match op2 {
                // movups/movaps/movdqa/movq/movsd/movlps stores
                0x11 | 0x29 | 0x7F | 0xD6 | 0x13 => stack_modrm(code, i + 2).is_some() as u8,
                // movups/movaps/movdqa/movq/movsd loads from absolute or rip-relative data
                0x10 | 0x28 | 0x6F | 0x7E | 0x12 => {
                    code.get(i + 2).is_some_and(|&m| m & 0xC7 == 0x05) as u8 * 2
                }
                // xorps/xorpd/pxor
                0x57 | 0xEF => 1,
                _ => 0,
            }
        }
        _ => 0,
    }
}

fn is_prefix(b: u8, bitness: u32) -> bool {
    matches!(b, 0x66 | 0xF2 | 0xF3) || (bitness == 64 && (0x40..=0x4F).contains(&b))
}

/// Set in [`pairs`] for an (opcode, next byte) pair [`anchor`] may accept.
const CANDIDATE: u8 = 1;
/// Set for `ret`/`int3`/`nop` followed by `int3`/`nop`: function padding.
const PADDING: u8 = 2;

/// Classification of every two-byte sequence, so the prefilter touches
/// [`anchor`] only for exact opcode + ModRM (or second opcode byte) matches
/// rather than for every `0x0F` escape or `mov`.
fn pairs() -> &'static [u8] {
    static TABLE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = vec![0u8; 1 << 16];
        for second in 0..=255u8 {
            let mode = second >> 6;
            let stack =
                (second >> 3) & 7 == 0 && matches!(mode, 1 | 2) && matches!(second & 7, 4 | 5);
            let index = |first: u8| usize::from(first) | usize::from(second) << 8;
            if stack {
                table[index(0xC6)] = CANDIDATE;
                table[index(0xC7)] = CANDIDATE;
            }
            if matches!(
                second,
                0x11 | 0x29 | 0x7F | 0xD6 | 0x13 | 0x10 | 0x28 | 0x6F | 0x7E | 0x12 | 0x57 | 0xEF
            ) {
                table[index(0x0F)] = CANDIDATE;
            }
            if printable(second) {
                for op in 0xB8..=0xBF {
                    table[index(op)] = CANDIDATE;
                }
            }
            if matches!(second, 0xCC | 0x90) {
                table[index(0xC3)] = PADDING;
            }
        }
        table[0xCC | 0xCC << 8] = PADDING;
        table[0x90 | 0x90 << 8] = PADDING;
        table
    })
}

/// Most code bytes between a function start and its first candidate
/// for the start to be reported.
const FUNCTION_REACH: usize = 0x1_0000;

fn windows(code: &[u8], bitness: u32) -> Vec<Window> {
    let mut out: Vec<Window> = Vec::new();
    // (first, last, weight, function start when the cluster began)
    let mut cluster: Option<(usize, usize, u32, Option<usize>)> = None;
    let close = |first: usize, last: usize, func: Option<usize>, out: &mut Vec<Window>| {
        let func_start = func.filter(|&f| f <= first && first - f <= FUNCTION_REACH);
        let mut start = first;
        let mut backed = 0;
        while start > 0 && backed < 4 && is_prefix(code[start - 1], bitness) {
            start -= 1;
            backed += 1;
        }
        // Decoding from a nearby function start keeps the instruction
        // stream aligned and shows the prologue; otherwise back over
        // prefixes.
        if let Some(f) = func_start.filter(|f| first - f <= FUNCTION_LOOKBACK) {
            start = f;
        }
        let end = last.saturating_add(WINDOW_TAIL).min(code.len());
        if let Some(previous) = out.last_mut() {
            if start <= previous.end {
                previous.end = previous.end.max(end);
                return;
            }
        }
        out.push(Window {
            start,
            end,
            func_start,
        });
    };
    // The byte after the latest run of `int3`/`nop` padding that follows a
    // `ret` or more padding.
    let mut func: Option<usize> = None;
    let table = pairs();
    let mut i = 0usize;
    while i < code.len() {
        let next = code.get(i + 1).copied().unwrap_or(0);
        let class = table[usize::from(code[i]) | usize::from(next) << 8];
        if class == 0 {
            i += 1;
            continue;
        }
        if class == PADDING {
            // `ret` then padding, or padding continuing where the last
            // run ended (`nop` only extends a run, `int3 int3` starts one).
            if code[i] != 0x90 || func == Some(i + 1) || code.get(i.wrapping_sub(1)) == Some(&0xC3)
            {
                func = Some(i + 2);
            }
            i += 1;
            continue;
        }
        let w = anchor(code, i);
        if w > 0 {
            cluster = match cluster {
                Some((first, last, weight, f)) if i - last <= CLUSTER_GAP => {
                    Some((first, i, weight + u32::from(w), f))
                }
                Some((first, last, weight, f)) => {
                    if weight >= 2 {
                        close(first, last, f, &mut out);
                    }
                    Some((i, i, u32::from(w), func))
                }
                None => Some((i, i, u32::from(w), func)),
            };
        }
        i += 1;
    }
    if let Some((first, last, weight, f)) = cluster {
        if weight >= 2 {
            close(first, last, f, &mut out);
        }
    }
    out
}

#[derive(Clone, Copy)]
struct Gpr {
    value: u64,
    /// One bit per known byte.
    known: u8,
    at: u64,
}

#[derive(Clone, Copy)]
struct Xmm {
    bytes: [u8; 16],
    /// First instruction that contributed.
    start: u64,
    /// Load address, for expiry.
    at: u64,
    rdata: Option<Span>,
    xored: bool,
    xor_key: Option<u8>,
}

struct Tracker<'a> {
    bitness: u32,
    image: &'a LoadedImage,
    limits: &'a Limits,
    frame: Frame,
    gpr: [Option<Gpr>; 16],
    xmm: [Option<Xmm>; 16],
    func: Option<u64>,
    after_boundary: bool,
    /// How far the stack pointer has moved (pushes, pops, `sub`/`add
    /// rsp, imm`) since the window began: `[rsp + d]` is slot `d + sp_delta`,
    /// so a `push` between two stores does not split a string.
    sp_delta: i64,
}

fn gpr_index(reg: Register) -> Option<usize> {
    if !reg.is_gpr() {
        return None;
    }
    let full = reg.full_register();
    let index = (full as usize).checked_sub(Register::RAX as usize)?;
    (index < 16).then_some(index)
}

fn high_byte(reg: Register) -> bool {
    matches!(
        reg,
        Register::AH | Register::CH | Register::DH | Register::BH
    )
}

fn xmm_index(reg: Register) -> Option<usize> {
    let n = if reg.is_xmm() {
        (reg as usize).checked_sub(Register::XMM0 as usize)?
    } else if reg.is_ymm() {
        (reg as usize).checked_sub(Register::YMM0 as usize)?
    } else if reg.is_zmm() {
        (reg as usize).checked_sub(Register::ZMM0 as usize)?
    } else {
        return None;
    };
    (n < 16).then_some(n)
}

fn is_immediate(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
    )
}

fn uniform(bytes: &[u8]) -> Option<u8> {
    let first = *bytes.first()?;
    bytes.iter().all(|&b| b == first).then_some(first)
}

impl<'a> Tracker<'a> {
    fn new(bitness: u32, image: &'a LoadedImage, limits: &'a Limits) -> Self {
        Self {
            bitness,
            image,
            limits,
            frame: Frame::new(),
            gpr: [None; 16],
            xmm: [None; 16],
            func: None,
            after_boundary: false,
            sp_delta: 0,
        }
    }

    fn run(&mut self, code: &[u8], ip: u64, func_start: Option<u64>, sink: &mut Sink) {
        self.gpr = [None; 16];
        self.sp_delta = 0;
        self.func = func_start;
        self.after_boundary = false;
        let mut decoder = Decoder::with_ip(self.bitness, code, ip, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        while decoder.can_decode() && !sink.full() {
            decoder.decode_out(&mut insn);
            self.step(&insn, sink);
        }
        self.frame.flush(self.func, sink);
    }

    fn flush(&mut self, sink: &mut Sink) {
        self.frame.flush(self.func, sink);
    }

    fn reset_gprs(&mut self) {
        self.gpr = [None; 16];
    }

    /// `[esp/rsp/ebp/rbp + disp]` with no index register.
    fn stack_slot(&self, insn: &Instruction, op: u32) -> Option<(Base, i64)> {
        if insn.op_kind(op) != OpKind::Memory || insn.memory_index() != Register::None {
            return None;
        }
        let base = match insn.memory_base() {
            Register::RSP | Register::ESP => Base::Sp,
            Register::RBP | Register::EBP => Base::Fp,
            _ => return None,
        };
        let disp = if insn.memory_base().size() == 8 {
            insn.memory_displacement64() as i64
        } else {
            i64::from(insn.memory_displacement32() as i32)
        };
        match base {
            Base::Sp => Some((base, disp.checked_add(self.sp_delta)?)),
            Base::Fp => Some((base, disp)),
        }
    }

    /// Bytes at an absolute or RIP-relative memory operand, from file-backed
    /// data.
    fn data_operand(&self, insn: &Instruction, op: u32, len: usize) -> Option<(Span, [u8; 16])> {
        if insn.op_kind(op) != OpKind::Memory || insn.memory_index() != Register::None {
            return None;
        }
        let address = if insn.is_ip_rel_memory_operand() {
            insn.ip_rel_memory_address()
        } else if insn.memory_base() == Register::None {
            if self.bitness == 64 {
                insn.memory_displacement64()
            } else {
                u64::from(insn.memory_displacement32())
            }
        } else {
            return None;
        };
        let bytes = self.image.file_backed_at(address, len)?;
        if bytes.len() != len || len > 16 {
            return None;
        }
        let mut out = [0u8; 16];
        out[..len].copy_from_slice(bytes);
        Some((
            Span {
                start: address,
                end: address.checked_add(len as u64)?,
            },
            out,
        ))
    }

    fn xmm_get(&self, reg: Register, ip: u64) -> Option<Xmm> {
        let x = self.xmm[xmm_index(reg)?]?;
        (ip.saturating_sub(x.at) <= self.limits.xmm_expiry).then_some(x)
    }

    fn xmm_set(&mut self, reg: Register, value: Option<Xmm>) {
        if let Some(i) = xmm_index(reg) {
            self.xmm[i] = value;
        }
    }

    fn gpr_set(&mut self, reg: Register, value: u64, ip: u64) {
        let Some(i) = gpr_index(reg) else {
            return;
        };
        let size = reg.size();
        let (new, known) = match size {
            8 => (value, 0xFF),
            // A 32-bit write zero-extends.
            4 => (value & 0xFFFF_FFFF, 0xFF),
            _ => {
                let Some(old) = self.gpr[i] else {
                    let (shift, mask) = if high_byte(reg) {
                        (8, 0x02)
                    } else {
                        (0, (1u8 << size) - 1)
                    };
                    self.gpr[i] = Some(Gpr {
                        value: (value & ((1u64 << (8 * size)) - 1)) << shift,
                        known: mask,
                        at: ip,
                    });
                    return;
                };
                let shift = if high_byte(reg) { 8 } else { 0 };
                let width = (1u64 << (8 * size)) - 1;
                let merged = (old.value & !(width << shift)) | ((value & width) << shift);
                let bits = if high_byte(reg) {
                    0x02
                } else {
                    (1u8 << size) - 1
                };
                self.gpr[i] = Some(Gpr {
                    value: merged,
                    known: old.known | bits,
                    at: old.at,
                });
                return;
            }
        };
        self.gpr[i] = Some(Gpr {
            value: new,
            known,
            at: ip,
        });
    }

    fn gpr_bytes(&self, reg: Register) -> Option<(Vec<u8>, u64)> {
        let g = self.gpr[gpr_index(reg)?]?;
        let size = reg.size();
        let shift = if high_byte(reg) { 1 } else { 0 };
        let need: u8 = (((1u16 << size) - 1) as u8) << shift;
        if g.known & need != need {
            return None;
        }
        let bytes = g.value.to_le_bytes();
        Some((bytes.get(shift..shift + size)?.to_vec(), g.at))
    }

    fn write_reg(&mut self, reg: Register, sink: &mut Sink) {
        if let Some(i) = gpr_index(reg) {
            self.gpr[i] = None;
            match reg.full_register() {
                Register::RSP => {
                    self.frame.flush_base(Base::Sp, self.func, sink);
                    self.sp_delta = 0;
                }
                Register::RBP => self.frame.flush_base(Base::Fp, self.func, sink),
                _ => {}
            }
        } else if xmm_index(reg).is_some() {
            self.xmm_set(reg, None);
        }
    }

    fn store(&mut self, base: Base, disp: i64, bytes: &[u8], source: Source) {
        self.frame.write(base, disp, bytes, source, self.limits);
    }

    fn step(&mut self, insn: &Instruction, sink: &mut Sink) {
        let ip = insn.ip();
        let end = insn.next_ip();
        if self
            .frame
            .idle_since(ip)
            .is_some_and(|idle| idle > self.limits.max_gap)
        {
            self.frame.soft_flush(self.func, sink);
        }
        if self.frame.len() > self.limits.max_frame_bytes {
            self.flush(sink);
        }
        if insn.is_invalid() {
            self.flush(sink);
            self.reset_gprs();
            return;
        }
        let mnemonic = insn.mnemonic();
        if self.after_boundary && !matches!(mnemonic, Mnemonic::Int3 | Mnemonic::Nop) {
            self.func = Some(ip);
            self.after_boundary = false;
        }
        match insn.flow_control() {
            FlowControl::Return
            | FlowControl::UnconditionalBranch
            | FlowControl::IndirectBranch
            | FlowControl::Interrupt
            | FlowControl::Exception => {
                self.flush(sink);
                self.reset_gprs();
                self.after_boundary = true;
                return;
            }
            FlowControl::Call | FlowControl::IndirectCall => {
                self.flush(sink);
                self.reset_gprs();
                self.xmm = [None; 16];
                return;
            }
            _ => {}
        }
        let ops = insn.op_count();
        match mnemonic {
            Mnemonic::Mov if ops == 2 => {
                let k1 = insn.op_kind(1);
                if let Some((base, disp)) = self.stack_slot(insn, 0) {
                    let size = insn.memory_size().size();
                    if is_immediate(k1) {
                        let bytes = insn.immediate(1).to_le_bytes();
                        if let Some(b) = bytes.get(..size) {
                            self.store(base, disp, b, Source::code(ip, end));
                        }
                    } else if k1 == OpKind::Register {
                        match self.gpr_bytes(insn.op1_register()) {
                            Some((b, at)) if b.len() == size => {
                                self.store(base, disp, &b, Source::code(at, end));
                            }
                            _ => self.frame.clobber(base, disp, size),
                        }
                    } else {
                        self.frame.clobber(base, disp, size);
                    }
                    return;
                }
                if insn.op_kind(0) == OpKind::Register && gpr_index(insn.op0_register()).is_some() {
                    let dst = insn.op0_register();
                    if is_immediate(k1) {
                        self.gpr_set(dst, insn.immediate(1), ip);
                        return;
                    }
                    if k1 == OpKind::Register && dst.size() >= 4 {
                        let src = insn.op1_register();
                        if let (Some(d), Some(s)) = (gpr_index(dst), gpr_index(src)) {
                            if src.size() == dst.size()
                                && !matches!(dst.full_register(), Register::RSP | Register::RBP)
                            {
                                self.gpr[d] = self.gpr[s].map(|g| Gpr {
                                    value: if dst.size() == 4 {
                                        g.value & 0xFFFF_FFFF
                                    } else {
                                        g.value
                                    },
                                    known: if dst.size() == 4 {
                                        if g.known & 0x0F == 0x0F {
                                            0xFF
                                        } else {
                                            g.known & 0x0F
                                        }
                                    } else {
                                        g.known
                                    },
                                    at: g.at,
                                });
                                return;
                            }
                        }
                    }
                }
            }
            Mnemonic::Xor
                if ops == 2
                    && insn.op_kind(0) == OpKind::Register
                    && insn.op_kind(1) == OpKind::Register
                    && insn.op0_register() == insn.op1_register()
                    && gpr_index(insn.op0_register()).is_some() =>
            {
                self.gpr_set(insn.op0_register(), 0, ip);
                return;
            }
            Mnemonic::Movdqa
            | Mnemonic::Movdqu
            | Mnemonic::Movaps
            | Mnemonic::Movups
            | Mnemonic::Movapd
            | Mnemonic::Movupd
            | Mnemonic::Vmovdqa
            | Mnemonic::Vmovdqu
            | Mnemonic::Vmovaps
            | Mnemonic::Vmovups
            | Mnemonic::Vmovapd
            | Mnemonic::Vmovupd
                if ops == 2 =>
            {
                if self.sse_move(insn, 16, sink) {
                    return;
                }
            }
            Mnemonic::Movq
            | Mnemonic::Movsd
            | Mnemonic::Vmovq
            | Mnemonic::Vmovsd
            | Mnemonic::Movlps
                if ops == 2 =>
            {
                if self.sse_move(insn, 8, sink) {
                    return;
                }
            }
            Mnemonic::Pxor
            | Mnemonic::Xorps
            | Mnemonic::Xorpd
            | Mnemonic::Vpxor
            | Mnemonic::Vxorps
            | Mnemonic::Vxorpd => {
                if self.sse_xor(insn) {
                    return;
                }
            }
            Mnemonic::Add | Mnemonic::Sub
                if ops == 2
                    && insn.op_kind(0) == OpKind::Register
                    && insn.op0_register().full_register() == Register::RSP
                    && is_immediate(insn.op_kind(1)) =>
            {
                let imm = if insn.op0_register().size() == 4 {
                    i64::from(insn.immediate(1) as u32 as i32)
                } else {
                    insn.immediate(1) as i64
                };
                let delta = if mnemonic == Mnemonic::Add {
                    self.sp_delta.checked_add(imm)
                } else {
                    self.sp_delta.checked_sub(imm)
                };
                match delta.filter(|d| d.unsigned_abs() <= self.limits.max_disp.unsigned_abs()) {
                    Some(d) => self.sp_delta = d,
                    None => {
                        self.frame.flush_base(Base::Sp, self.func, sink);
                        self.sp_delta = 0;
                    }
                }
                return;
            }
            Mnemonic::Push
            | Mnemonic::Pop
            | Mnemonic::Pushf
            | Mnemonic::Pushfd
            | Mnemonic::Pushfq
            | Mnemonic::Popf
            | Mnemonic::Popfd
            | Mnemonic::Popfq
            | Mnemonic::Pushad
            | Mnemonic::Popad
            | Mnemonic::Pusha
            | Mnemonic::Popa => {
                let increment = i64::from(insn.stack_pointer_increment());
                self.sp_delta = self.sp_delta.saturating_add(increment);
                if increment < 0 {
                    // the pushed value lands in the slot now at [rsp]
                    self.frame
                        .clobber(Base::Sp, self.sp_delta, increment.unsigned_abs() as usize);
                }
                // `pop reg` / `popad` write registers.
                if increment > 0 {
                    if insn.op_count() == 1 && insn.op_kind(0) == OpKind::Register {
                        let reg = insn.op0_register();
                        if reg.full_register() == Register::RSP {
                            self.write_reg(reg, sink);
                        } else if let Some(i) = gpr_index(reg) {
                            self.gpr[i] = None;
                        }
                    } else {
                        self.reset_gprs();
                    }
                }
                return;
            }
            Mnemonic::Leave | Mnemonic::Enter => {
                self.flush(sink);
                self.sp_delta = 0;
                if mnemonic == Mnemonic::Leave {
                    self.gpr[5] = None; // rbp
                }
                return;
            }
            _ => {}
        }
        self.generic(insn, sink);
    }

    /// `mov{dqa,dqu,aps,ups,apd,upd,q,sd}` loads, copies and stores.
    fn sse_move(&mut self, insn: &Instruction, len: usize, sink: &mut Sink) -> bool {
        let ip = insn.ip();
        let k0 = insn.op_kind(0);
        let k1 = insn.op_kind(1);
        if k0 == OpKind::Register && xmm_index(insn.op0_register()).is_some() {
            let dst = insn.op0_register();
            if !dst.is_xmm() {
                // ymm/zmm: wider than anything tracked.
                self.xmm_set(dst, None);
                return true;
            }
            if k1 == OpKind::Memory {
                if insn.mnemonic() == Mnemonic::Movlps {
                    self.xmm_set(dst, None);
                    return true;
                }
                let value = self.data_operand(insn, 1, len).map(|(span, bytes)| Xmm {
                    bytes,
                    start: ip,
                    at: ip,
                    rdata: Some(span),
                    xored: false,
                    xor_key: None,
                });
                self.xmm_set(dst, value);
                return true;
            }
            if k1 == OpKind::Register && xmm_index(insn.op1_register()).is_some() {
                // movsd xmm, xmm merges the low half; the rest copy.
                let value = if matches!(insn.mnemonic(), Mnemonic::Movsd | Mnemonic::Vmovsd) {
                    None
                } else {
                    self.xmm_get(insn.op1_register(), ip).map(|mut x| {
                        if len == 8 {
                            x.bytes[8..].fill(0);
                        }
                        x
                    })
                };
                self.xmm_set(dst, value);
                return true;
            }
            self.xmm_set(dst, None);
            return true;
        }
        if k1 == OpKind::Register && xmm_index(insn.op1_register()).is_some() {
            if let Some((base, disp)) = self.stack_slot(insn, 0) {
                let src = insn.op1_register();
                let len = if src.is_xmm() {
                    len
                } else {
                    insn.memory_size().size()
                };
                match self.xmm_get(src, ip).filter(|_| src.is_xmm()) {
                    Some(x) => {
                        let source = Source {
                            code: Span {
                                start: x.start,
                                end: insn.next_ip(),
                            },
                            rdata: x.rdata,
                            xor_key: x.xor_key,
                            xored: x.xored,
                        };
                        if let Some(bytes) = x.bytes.get(..len) {
                            self.store(base, disp, bytes, source);
                        }
                    }
                    None => self.frame.clobber(base, disp, len),
                }
                let _ = sink;
                return true;
            }
        }
        false
    }

    /// `pxor`/`xorps`/`xorpd` and their VEX forms.
    fn sse_xor(&mut self, insn: &Instruction) -> bool {
        let ip = insn.ip();
        let ops = insn.op_count();
        if insn.op_kind(0) != OpKind::Register {
            return false;
        }
        let dst = insn.op0_register();
        if !dst.is_xmm() {
            self.xmm_set(dst, None);
            return true;
        }
        let (a, b) = match ops {
            2 => (0, 1),
            3 => (1, 2),
            _ => return false,
        };
        if insn.op_kind(a) != OpKind::Register {
            self.xmm_set(dst, None);
            return true;
        }
        let ra = insn.op_register(a);
        if insn.op_kind(b) == OpKind::Register && insn.op_register(b) == ra {
            self.xmm_set(
                dst,
                Some(Xmm {
                    bytes: [0; 16],
                    start: ip,
                    at: ip,
                    rdata: None,
                    xored: false,
                    xor_key: None,
                }),
            );
            return true;
        }
        let left = self.xmm_get(ra, ip);
        let right = match insn.op_kind(b) {
            OpKind::Register => self.xmm_get(insn.op_register(b), ip),
            OpKind::Memory => self.data_operand(insn, b, 16).map(|(span, bytes)| Xmm {
                bytes,
                start: ip,
                at: ip,
                rdata: Some(span),
                xored: false,
                xor_key: None,
            }),
            _ => None,
        };
        let value = match (left, right) {
            (Some(l), Some(r)) => {
                let mut bytes = [0u8; 16];
                for (i, out) in bytes.iter_mut().enumerate() {
                    *out = l.bytes[i] ^ r.bytes[i];
                }
                // The mask is whichever side is one repeated byte; the
                // data side keeps its `.rdata` span.
                let (key, data) = match (uniform(&r.bytes), uniform(&l.bytes)) {
                    (Some(k), _) => (Some(k), l),
                    (None, Some(k)) => (Some(k), r),
                    (None, None) => (None, l),
                };
                Some(Xmm {
                    bytes,
                    start: l.start.min(r.start),
                    at: l.at.max(r.at),
                    rdata: data.rdata.or(l.rdata).or(r.rdata),
                    xored: true,
                    xor_key: key,
                })
            }
            _ => None,
        };
        self.xmm_set(dst, value);
        true
    }

    /// Anything else: forget what it may have written.
    fn generic(&mut self, insn: &Instruction, sink: &mut Sink) {
        let mnemonic = insn.mnemonic();
        let reads_only = matches!(
            mnemonic,
            Mnemonic::Cmp
                | Mnemonic::Test
                | Mnemonic::Bt
                | Mnemonic::Nop
                | Mnemonic::Ucomiss
                | Mnemonic::Ucomisd
                | Mnemonic::Comiss
                | Mnemonic::Comisd
                | Mnemonic::Ptest
                | Mnemonic::Prefetchnta
                | Mnemonic::Prefetcht0
                | Mnemonic::Prefetcht1
                | Mnemonic::Prefetcht2
                | Mnemonic::Prefetchw
                | Mnemonic::Jmp
        ) || matches!(insn.flow_control(), FlowControl::ConditionalBranch);
        if !reads_only {
            let writes_two = matches!(
                mnemonic,
                Mnemonic::Xchg | Mnemonic::Xadd | Mnemonic::Cmpxchg
            );
            for op in 0..insn.op_count().min(if writes_two { 2 } else { 1 }) {
                match insn.op_kind(op) {
                    OpKind::Register => self.write_reg(insn.op_register(op), sink),
                    OpKind::Memory => {
                        if let Some((base, disp)) = self.stack_slot(insn, op) {
                            self.frame
                                .clobber(base, disp, insn.memory_size().size().max(1));
                        }
                    }
                    _ => {}
                }
            }
        }
        let implicit = insn.has_rep_prefix()
            || insn.has_repne_prefix()
            || (0..insn.op_count()).any(|op| {
                matches!(
                    insn.op_kind(op),
                    OpKind::MemorySegSI
                        | OpKind::MemorySegESI
                        | OpKind::MemorySegRSI
                        | OpKind::MemoryESDI
                        | OpKind::MemoryESEDI
                        | OpKind::MemoryESRDI
                        | OpKind::MemorySegDI
                        | OpKind::MemorySegEDI
                        | OpKind::MemorySegRDI
                )
            })
            || matches!(
                mnemonic,
                Mnemonic::Mul
                    | Mnemonic::Div
                    | Mnemonic::Idiv
                    | Mnemonic::Cdq
                    | Mnemonic::Cqo
                    | Mnemonic::Cwd
                    | Mnemonic::Cdqe
                    | Mnemonic::Cwde
                    | Mnemonic::Cbw
                    | Mnemonic::Cpuid
                    | Mnemonic::Rdtsc
                    | Mnemonic::Rdtscp
                    | Mnemonic::Syscall
                    | Mnemonic::Sysenter
                    | Mnemonic::Int
                    | Mnemonic::Xlatb
                    | Mnemonic::Lahf
                    | Mnemonic::Loop
                    | Mnemonic::Loope
                    | Mnemonic::Loopne
                    | Mnemonic::Jrcxz
                    | Mnemonic::Jecxz
                    | Mnemonic::Cmpxchg8b
                    | Mnemonic::Cmpxchg16b
                    | Mnemonic::Rdmsr
                    | Mnemonic::Xgetbv
            )
            || (mnemonic == Mnemonic::Imul && insn.op_count() == 1);
        if implicit {
            self.reset_gprs();
        }
    }
}
