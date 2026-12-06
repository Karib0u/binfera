//! AArch64 stack-string replay: `MOVZ`/`MOVN`/`MOVK` build a `W`/`X`
//! register, `STR`/`STUR`/`STRB`/`STRH`/`STP` spill it to `[sp|x29 + imm]`.
//!
//! Instructions are fixed-width, so the sweep classifies each word with a
//! few masks instead of running a full decoder.

use super::{Base, Frame, Limits, Sink, Source};
use crate::extract::image::LoadedImage;

pub(super) fn scan(image: &LoadedImage, limits: &Limits, sink: &mut Sink) {
    let mut budget = limits.max_scan_bytes_aarch64;
    for (index, section) in image.sections.iter().enumerate() {
        if !section.permissions.execute || budget == 0 || sink.full() {
            continue;
        }
        let Some(data) = image.section_bytes(index) else {
            continue;
        };
        let backed = usize::try_from(section.file_size).unwrap_or(usize::MAX);
        let data = &data[..data.len().min(backed).min(budget)];
        budget -= data.len();
        // Instructions are 4-byte aligned relative to the section.
        let mut tracker = Tracker::new(limits, Some(section.address));
        for (i, word) in data.as_chunks::<4>().0.iter().enumerate() {
            if sink.full() {
                break;
            }
            let Some(address) = section.address.checked_add(4 * i as u64) else {
                break;
            };
            let w = u32::from_le_bytes(*word);
            // Nothing tracked: only a move-wide can start a string, and only
            // a branch can move the function boundary.
            if tracker.idle(address) && !may_start(w) {
                continue;
            }
            tracker.step(w, address, sink);
        }
        tracker.frame.flush(tracker.func, sink);
    }
}

/// What matters while nothing is tracked: move-wide immediates, which can
/// start a string, and the branches that end a function (`B`, `BR`, `RET`,
/// `BRK`), which move the function boundary.
fn may_start(w: u32) -> bool {
    w & 0x1F80_0000 == 0x1280_0000
        || w & 0xFC00_0000 == 0x1400_0000
        || (w & 0xFE00_0000 == 0xD600_0000 && (w >> 21) & 0xF != 1)
        || w & 0xFFE0_0000 == 0xD420_0000
}

fn has_text(value: u64) -> bool {
    value.to_le_bytes().iter().any(|&b| super::is_text_byte(b))
}

#[derive(Clone, Copy)]
struct Reg {
    value: u64,
    at: u64,
}

pub(super) struct Tracker<'a> {
    limits: &'a Limits,
    frame: Frame,
    regs: [Option<Reg>; 31],
    /// One bit per register in `regs` that holds a value.
    live: u32,
    /// The last instruction that gave a register a value.
    last_set: u64,
    func: Option<u64>,
    after_boundary: bool,
}

const SP: u32 = 31;
/// Code bytes after which a register built by move-wides is forgotten.
const REG_EXPIRY: u64 = 256;
const FP: u32 = 29;

fn base(rn: u32) -> Option<Base> {
    match rn {
        SP => Some(Base::Sp),
        FP => Some(Base::Fp),
        _ => None,
    }
}

fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    (i64::from(value) << shift) >> shift
}

impl<'a> Tracker<'a> {
    pub(super) fn new(limits: &'a Limits, func: Option<u64>) -> Self {
        Self {
            limits,
            frame: Frame::new(),
            regs: [None; 31],
            live: 0,
            last_set: 0,
            func,
            after_boundary: false,
        }
    }

    /// Nothing tracked could still reach a string. Register values older
    /// than [`REG_EXPIRY`] are dropped here.
    fn idle(&mut self, address: u64) -> bool {
        if self.live != 0 && address.saturating_sub(self.last_set) > REG_EXPIRY {
            self.clear_regs(u32::MAX);
        }
        self.live == 0 && self.frame.len() == 0 && !self.after_boundary
    }

    /// A value with no text byte cannot contribute to a string (`MOVK`
    /// sequences start with the `MOVZ` of a non-zero chunk), so it is
    /// not kept.
    fn set(&mut self, rd: u32, value: Option<Reg>) {
        let value = value.filter(|r| has_text(r.value));
        if let Some(r) = self.regs.get_mut(rd as usize) {
            *r = value;
            if let Some(v) = value {
                self.live |= 1 << rd;
                self.last_set = self.last_set.max(v.at);
            } else {
                self.live &= !(1 << rd);
            }
        }
    }

    fn clear_regs(&mut self, mask: u32) {
        if self.live & mask == 0 {
            return;
        }
        for (i, r) in self.regs.iter_mut().enumerate() {
            if mask & (1 << i) != 0 {
                *r = None;
            }
        }
        self.live &= !mask;
    }

    /// The value of `rt` and the instruction that started building it;
    /// register 31 is the zero register here.
    fn value(&self, rt: u32) -> Option<(u64, Option<u64>)> {
        if rt == 31 {
            return Some((0, None));
        }
        let r = (*self.regs.get(rt as usize)?)?;
        Some((r.value, Some(r.at)))
    }

    fn store(&mut self, rt: u32, rn: u32, disp: i64, size: usize, address: u64) {
        let Some(base) = base(rn) else {
            return;
        };
        match self.value(rt) {
            Some((value, at)) => {
                let bytes = value.to_le_bytes();
                let source = Source::code(at.unwrap_or(address), address.saturating_add(4));
                self.frame
                    .write(base, disp, &bytes[..size.min(8)], source, self.limits);
            }
            None => self.frame.clobber(base, disp, size),
        }
    }

    fn flush(&mut self, sink: &mut Sink) {
        self.frame.flush(self.func, sink);
    }

    fn boundary(&mut self, sink: &mut Sink) {
        self.flush(sink);
        self.clear_regs(u32::MAX);
        self.after_boundary = true;
    }

    pub(super) fn step(&mut self, w: u32, address: u64, sink: &mut Sink) {
        if self
            .frame
            .idle_since(address)
            .is_some_and(|idle| idle > self.limits.max_gap)
        {
            self.frame.soft_flush(self.func, sink);
        }
        if self.frame.len() > self.limits.max_frame_bytes {
            self.flush(sink);
        }
        // nop, padding and `udf #0` do not start a function.
        if self.after_boundary && w != 0xD503_201F && w != 0 {
            self.func = Some(address);
            self.after_boundary = false;
        }
        let rd = w & 0x1F;
        let sf = w >> 31 == 1;

        // MOVN / MOVZ / MOVK (move wide immediate)
        if w & 0x1F80_0000 == 0x1280_0000 {
            let opc = (w >> 29) & 3;
            let hw = (w >> 21) & 3;
            let imm = u64::from((w >> 5) & 0xFFFF);
            if !sf && hw > 1 {
                self.set(rd, None);
                return;
            }
            let shift = 16 * hw;
            let mask32 = |v: u64| if sf { v } else { v & 0xFFFF_FFFF };
            let value = match opc {
                0 => Some(Reg {
                    value: mask32(!(imm << shift)),
                    at: address,
                }),
                2 => Some(Reg {
                    value: mask32(imm << shift),
                    at: address,
                }),
                3 => self.regs.get(rd as usize).copied().flatten().map(|r| Reg {
                    value: mask32((r.value & !(0xFFFF << shift)) | (imm << shift)),
                    at: r.at,
                }),
                _ => None,
            };
            if rd != 31 {
                self.set(rd, value);
            }
            return;
        }

        // STR/LDR (immediate, unsigned offset), general registers
        if w & 0x3F00_0000 == 0x3900_0000 {
            let size = 1usize << (w >> 30);
            let opc = (w >> 22) & 3;
            let rn = (w >> 5) & 0x1F;
            let rt = w & 0x1F;
            if opc == 0 {
                let disp = i64::from((w >> 10) & 0xFFF) * size as i64;
                self.store(rt, rn, disp, size, address);
            } else if rt != 31 {
                self.set(rt, None);
            }
            return;
        }

        // STUR/LDUR and pre/post-indexed STR/LDR (9-bit immediate)
        if w & 0x3F20_0000 == 0x3800_0000 {
            let size = 1usize << (w >> 30);
            let opc = (w >> 22) & 3;
            let mode = (w >> 10) & 3;
            let rn = (w >> 5) & 0x1F;
            let rt = w & 0x1F;
            let disp = sign_extend((w >> 12) & 0x1FF, 9);
            if opc == 0 && mode == 0 {
                self.store(rt, rn, disp, size, address);
                return;
            }
            if mode == 1 || mode == 3 {
                // writeback moves the base
                self.writeback(rn, sink);
            }
            if opc != 0 && rt != 31 {
                self.set(rt, None);
            }
            return;
        }

        // STP/LDP, general registers (signed offset, pre/post-index)
        if w & 0x3A00_0000 == 0x2800_0000 && (w >> 26) & 1 == 0 {
            let opc = w >> 30;
            let load = (w >> 22) & 1 == 1;
            let mode = (w >> 23) & 3;
            let rn = (w >> 5) & 0x1F;
            let rt = w & 0x1F;
            let rt2 = (w >> 10) & 0x1F;
            let size = match opc {
                0 => 4,
                2 => 8,
                _ => 0,
            };
            if load {
                if rt != 31 {
                    self.set(rt, None);
                }
                if rt2 != 31 {
                    self.set(rt2, None);
                }
            } else if mode == 2 && size > 0 {
                let disp = sign_extend((w >> 15) & 0x7F, 7) * size as i64;
                self.store(rt, rn, disp, size, address);
                self.store(rt2, rn, disp + size as i64, size, address);
            }
            if mode == 1 || mode == 3 {
                self.writeback(rn, sink);
            }
            return;
        }

        // Other loads and stores (SIMD, register offset, exclusive, ...):
        // stores leave the general registers alone; general-register loads
        // overwrite Rt (and Rt2 for pairs).
        if w & 0x0A00_0000 == 0x0800_0000 {
            let simd = (w >> 26) & 1 == 1;
            let load = (w >> 22) & 1 == 1;
            if !simd && load {
                self.set(w & 0x1F, None);
                self.set((w >> 10) & 0x1F, None);
            }
            return;
        }

        // Branches, exception generation, system
        if w & 0x1C00_0000 == 0x1400_0000 {
            // B / BL
            if w & 0x7C00_0000 == 0x1400_0000 {
                if w >> 31 == 1 {
                    self.call(sink);
                } else {
                    self.boundary(sink);
                }
                return;
            }
            // BR / BLR / RET / ERET (unconditional branch, register)
            if w & 0xFE00_0000 == 0xD600_0000 {
                if (w >> 21) & 0xF == 1 {
                    self.call(sink);
                } else {
                    self.boundary(sink);
                }
                return;
            }
            // BRK / HLT / SVC
            if w & 0xFF00_0000 == 0xD400_0000 {
                if (w >> 21) & 7 == 1 {
                    self.boundary(sink);
                } else {
                    self.call(sink);
                }
                return;
            }
            // conditional branches, CBZ/TBZ, system instructions: no register writes
            // tracked here, except MRS, which writes Rt.
            if w & 0xFFF0_0000 == 0xD530_0000 {
                self.set(rd, None);
            }
            return;
        }

        // Data processing, immediate (ADD/SUB/logical/bitfield/extract/ADR)
        if w & 0x1C00_0000 == 0x1000_0000 {
            let add_sub = w & 0x1F00_0000 == 0x1100_0000;
            let logical = w & 0x1F80_0000 == 0x1200_0000;
            if rd == SP && (add_sub && (w >> 29) & 1 == 0 || logical) {
                self.writeback(SP, sink);
                return;
            }
            if rd == FP {
                self.writeback(FP, sink);
            }
            if rd != 31 {
                self.set(rd, None);
            }
            return;
        }

        // Data processing, register: writes Rd (31 is zr here, except for
        // extended-register ADD/SUB, which may write sp).
        if w & 0x0E00_0000 == 0x0A00_0000 {
            if rd == SP && w & 0x1F20_0000 == 0x0B20_0000 {
                self.writeback(SP, sink);
                return;
            }
            if rd == FP {
                self.writeback(FP, sink);
            }
            if rd != 31 {
                self.set(rd, None);
            }
            // SIMD/FP data processing writes only vector registers.
        }
    }

    fn writeback(&mut self, rn: u32, sink: &mut Sink) {
        if let Some(base) = base(rn) {
            self.frame.flush_base(base, self.func, sink);
        }
        if rn != SP {
            self.set(rn, None);
        }
    }

    fn call(&mut self, sink: &mut Sink) {
        self.flush(sink);
        // x0-x18 and the link register are not preserved across a call.
        self.clear_regs(0x7_FFFF | 1 << 30);
    }
}
