//! Static data references for the decompiler's initial symbol table.
use super::{
    Analysis, Architecture, InstructionInfoFactory, LoadedImage, Mnemonic, OpAccess, OpKind,
    Register,
};
use crate::extract::decoder::{aarch64_opcode, sign_extend};
use crate::extract::recovery::BasicBlock;
use binfera_ghidra::DataSymbolReference;
use disarm64::InsnOpcode;
use disarm64_defn::InsnClass;
use std::collections::BTreeMap;

pub(super) fn references(analysis: &Analysis) -> Vec<DataSymbolReference> {
    let mut refs = BTreeMap::<u64, DataSymbolReference>::new();
    let mut record = |address, size, address_taken, written| {
        if address == 0 || analysis.image.section_containing(address).is_none() {
            return;
        }
        let entry = refs.entry(address).or_default();
        entry.address = address;
        entry.mixed_sizes |= size != 0 && entry.size != 0 && entry.size != size;
        entry.size = entry.size.max(size);
        entry.address_taken |= address_taken;
        entry.written |= written;
    };
    if analysis.image.architecture.is_x86() {
        let mut info = InstructionInfoFactory::new();
        for insn in analysis.instructions.values() {
            let op = insn.x86_instruction();
            if let Some(target) = insn.memory_target {
                if op.memory_index() != Register::None {
                    // An indexed operand supplies a table base, without an exact access.
                    record(target, 0, false, false);
                } else if op.mnemonic() == Mnemonic::Lea {
                    record(target, 0, true, false);
                } else if let Some(slot) = op.op_kinds().position(|kind| kind == OpKind::Memory) {
                    let access = info.info(op).op_access(slot as u32);
                    if !matches!(access, OpAccess::None | OpAccess::NoMemAccess) {
                        let written = matches!(
                            access,
                            OpAccess::Write
                                | OpAccess::CondWrite
                                | OpAccess::ReadWrite
                                | OpAccess::ReadCondWrite
                        );
                        record(target, op.memory_size().size() as u32, false, written);
                    }
                }
            }
            // Absolute addresses can be materialized without a memory operand,
            // especially in 32-bit PE and non-PIE code.
            if matches!(op.mnemonic(), Mnemonic::Mov | Mnemonic::Push) {
                for (slot, kind) in op.op_kinds().enumerate() {
                    if matches!(
                        kind,
                        OpKind::Immediate32 | OpKind::Immediate64 | OpKind::Immediate32to64
                    ) {
                        record(op.immediate(slot as u32), 0, true, false);
                    }
                }
            }
        }
    } else if analysis.image.architecture == Architecture::AArch64 {
        for block in analysis
            .functions
            .values()
            .flat_map(|function| &function.blocks)
        {
            aarch64_references(block, &mut record);
        }
    }
    // Relocations and other recovery references still mark boundaries even
    // when their access width or purpose is unknown.
    for &target in analysis.data_xrefs.keys() {
        record(target, 0, false, false);
    }
    refs.into_values().collect()
}

pub(super) fn header_end(image: &LoadedImage) -> u64 {
    use crate::extract::image::ImageFormat;

    if image.format != ImageFormat::Macho || image.image_base != 0 {
        return 0;
    }
    // A linked 64-bit Mach-O has a 32-byte header followed by sizeofcmds bytes.
    let Some(size) = image
        .bytes_at(20, 4)
        .and_then(|bytes| bytes.try_into().ok())
    else {
        return 0;
    };
    32 + u64::from(u32::from_le_bytes(size))
}

fn aarch64_references(block: &BasicBlock, record: &mut impl FnMut(u64, u32, bool, bool)) {
    // Track only the common PC-relative forms within a recovered block.
    // When an instruction's writes are unknown, forget the chain.
    let mut known = [None::<u64>; 32];
    for insn in &block.insns {
        let Some(op) = aarch64_opcode(insn) else {
            known.fill(None);
            continue;
        };
        let bits = op.bits();
        let def = op.definition();
        let dest = (bits & 31) as usize;
        let base = ((bits >> 5) & 31) as usize;
        let vector = bits & (1 << 26) != 0;
        match def.class {
            InsnClass::PCRELADDR if dest != 31 => {
                let imm = (((bits >> 5) & 0x7ffff) << 2) | ((bits >> 29) & 3);
                let offset = sign_extend(imm, 21);
                let address = if bits >> 31 != 0 {
                    (insn.address & !0xfff).wrapping_add_signed(offset << 12)
                } else {
                    let address = insn.address.wrapping_add_signed(offset);
                    record(address, 0, true, false);
                    address
                };
                known[dest] = Some(address);
            }
            InsnClass::ADDSUB_IMM if def.mnemonic == "add" && bits >> 31 != 0 && dest != 31 => {
                let shift = if bits & (1 << 22) != 0 { 12 } else { 0 };
                let offset = u64::from((bits >> 10) & 0xfff) << shift;
                known[dest] = known[base].map(|address| address.wrapping_add(offset));
                if let Some(address) = known[dest] {
                    record(address, 0, true, false);
                }
            }
            InsnClass::LOADLIT if matches!(def.mnemonic, "ldr" | "ldrsw") => {
                let offset = sign_extend((bits >> 5) & 0x7ffff, 19) * 4;
                let size = if def.mnemonic == "ldrsw" {
                    4
                } else {
                    4 << (bits >> 30)
                };
                record(insn.address.wrapping_add_signed(offset), size, false, false);
                if !vector {
                    known[dest] = None;
                }
            }
            InsnClass::LDST_POS | InsnClass::LDST_IMM9
                if def.mnemonic.starts_with("ld") || def.mnemonic.starts_with("st") =>
            {
                let store = def.mnemonic.starts_with("st");
                let size = if vector && bits & (1 << 23) != 0 {
                    16
                } else {
                    1 << (bits >> 30)
                };
                let mode = (bits >> 10) & 3;
                let address = known[base].map(|address| {
                    if def.class == InsnClass::LDST_POS {
                        address.wrapping_add(u64::from((bits >> 10) & 0xfff) * u64::from(size))
                    } else if mode == 1 {
                        address
                    } else {
                        address.wrapping_add_signed(sign_extend((bits >> 12) & 0x1ff, 9))
                    }
                });
                if let Some(address) = address {
                    record(address, size, false, store);
                }
                if def.class == InsnClass::LDST_IMM9 && mode & 1 != 0 {
                    known[base] = None;
                }
                if !store && !vector {
                    known[dest] = None;
                }
            }
            InsnClass::ADDSUB_IMM
            | InsnClass::ADDSUB_SHIFT
            | InsnClass::LOG_IMM
            | InsnClass::LOG_SHIFT
            | InsnClass::MOVEWIDE
            | InsnClass::BITFIELD
            | InsnClass::CONDSEL => {
                known[dest] = None;
            }
            _ if def.mnemonic == "nop" => {}
            _ => known.fill(None),
        }
    }
}
