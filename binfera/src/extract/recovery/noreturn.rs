//! No-return analysis: which call targets terminate control flow.
//!
//! Vivisect's code flow stops at a call whose target never returns -- there is
//! no fallthrough edge, so the caller's function ends there instead of
//! absorbing whatever bytes follow. The machinery is spread across four
//! pinned upstream sites, all of which this module ports:
//!
//! | Upstream | What it does |
//! |---|---|
//! | `vivisect/parsers/pe.py:416-436` | seeds the PE no-return API names |
//! | `vivisect/parsers/elf.py:295-305` | seeds the ELF no-return API names |
//! | `vivisect/__init__.py:479-546` | resolves those names to import VAs (`addNoReturnApi`, `addNoReturnApiRegex`, `checkNoRetApi`) |
//! | `envi/codeflow.py:230-261` | suppresses the fallthrough of a `BR_PROC` branch to a no-return target (`addNoFlow`) |
//! | `vivisect/analysis/generic/noret.py` | propagates: a function with no returning leaf block is itself no-return |
//!
//! The set is keyed by *address* exactly as `CodeFlowContext._cf_noret` is: it
//! holds import locations (IAT/GOT slot VAs) and function entry VAs in the
//! same map. Only the latter ever suppress a fallthrough -- see the note in
//! `recovery.rs`'s `IndirectCall` arm for why `call [ExitProcess]` does not.
//! An import reaches the set's effective half by way of a *thunk*
//! (`checkNoRetApi`), which callers reach with a direct call.

use std::collections::BTreeSet;

use super::decoder;
use super::decoder::DecodedInstruction;
use super::decoder::Flow;
use super::engine::{memory_target, Analysis, Function, RecoveryBackend, SeedKind};
use super::image::{Architecture, ImageFormat, LoadedImage};

/// Literal no-return import names registered by the pinned PE loader
/// (`vivisect/parsers/pe.py:416-436`, via `addNoReturnApi`). Lowercased here
/// because `addNoReturnApi` lowercases before comparing.
const PE_NORETURN_APIS: &[&str] = &[
    "ntdll.rtlexituserthread",
    "kernel32.exitprocess",
    "kernel32.exitthread",
    "kernel32.fatalexit",
    "ntoskrnl.kebugcheckex",
];

/// The `addNoReturnApiRegex` patterns from the same block. Every one of them
/// has the shape `^<prefix>.*\.<suffix>$` under `re.IGNORECASE`, so they are
/// stored as (prefix, suffix) pairs and matched literally rather than pulling
/// in a regex engine for eight fixed patterns.
const PE_NORETURN_API_PATTERNS: &[(&str, &str)] = &[
    ("msvcr", "._cxxthrowexception"),
    ("msvcr", ".abort"),
    ("msvcr", ".exit"),
    ("msvcr", "._exit"),
    ("msvcr", ".quick_exit"),
    (
        "api_ms_win_crt_runtime_",
        "._invalid_parameter_noinfo_noreturn",
    ),
    ("api_ms_win_crt_runtime_", ".exit"),
    ("api_ms_win_crt_runtime_", "._exit"),
];

/// `vivisect/parsers/elf.py:295-305`. The ELF loader registers imports under
/// the literal library name `*`, so these match the import location name
/// directly.
const ELF_NORETURN_APIS: &[&str] = &[
    "*.abort",
    "*.exit",
    "*._exit",
    "*.longjmp",
    "*._setjmp",
    "*.j__zst9terminatev",
    "*.std::terminate(void)",
    "*.__assert_fail",
    "*.__stack_chk_fail",
    "*.pthread_exit",
];

/// Maximum number of discovery passes run to reach the no-return fixpoint.
/// Each pass can only *add* addresses to a set bounded by the function count,
/// so this is a guard against pathological input, not a correctness knob: on
/// the 200-sample corpus no sample needs more than three.
pub(crate) const MAX_PASSES: usize = 6;

fn matches_noreturn_api(format: ImageFormat, name: &str) -> bool {
    let name = name.to_lowercase();
    match format {
        ImageFormat::Pe => {
            PE_NORETURN_APIS.contains(&name.as_str())
                || PE_NORETURN_API_PATTERNS.iter().any(|(prefix, suffix)| {
                    // `^prefix.*\.suffix$`: `.*` matches any run of characters
                    // (including dots), so the pattern is exactly a prefix and
                    // a suffix that must not overlap.
                    name.len() >= prefix.len().saturating_add(suffix.len())
                        && name.starts_with(prefix)
                        && name.ends_with(suffix)
                })
        }
        ImageFormat::Elf => ELF_NORETURN_APIS.contains(&name.as_str()),
        // A raw blob has no import table, so no name can be resolved.
        ImageFormat::Sc => false,
        // Mach-O uses the pinned Ghidra data rather than Vivisect's ELF list.
        ImageFormat::Macho => name
            .rsplit_once('.')
            .is_some_and(|(_, name)| macho_noreturn(name)),
    }
}

/// Ghidra 12.1.4's MachOFunctionsThatDoNotReturn, with its underscore normalization.
pub(crate) fn macho_noreturn(name: &str) -> bool {
    let name = name.trim_start_matches('_');
    include_str!("../../../data/MachOFunctionsThatDoNotReturn")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
        .any(|line| line.eq_ignore_ascii_case(name))
}

/// The import locations whose name matches a pinned no-return API -- the state
/// `addNoReturnApi` installs by walking `getImports()` and calling
/// `cfctx.addNoReturnAddr(lva)` for each match. This is known before any code
/// flow runs, so it is the seed the first discovery pass starts from.
pub(crate) fn seed_addresses(image: &LoadedImage) -> BTreeSet<u64> {
    image
        .import_locations
        .iter()
        .filter(|(_, name)| matches_noreturn_api(image.format, name))
        .map(|(&address, _)| address)
        .collect()
}

/// The import location a function is a thunk to, if its *entry* instruction
/// branches or calls through a known import slot. Port of
/// `vivisect/analysis/generic/thunks.py::analyzeFunction`, which walks the
/// `REF_CODE` xrefs *from the function VA* and calls
/// `makeFunctionThunk(funcva, linfo)` when one lands on a `LOC_IMPORT`;
/// `makeFunctionThunk` then routes the import's name through
/// `checkNoRetApi` (`vivisect/__init__.py:1762`).
///
/// Reads the generic `Flow`/`memory_target` boundary for x86, so that half
/// is architecture-independent without a gate on its own: for AArch64
/// `memory_target` is always `None` (see `decoder.rs`), since AArch64 has no
/// single instruction whose *own* operand computes a GOT slot address the
/// way x86 `jmp [rip+X]` does. Its PLT stub is `adrp`+`ldr`+`br` instead, so
/// this also tries `decoder::aarch64_plt_got_target` on the function's first
/// two instructions, resolving straight to the GOT slot address -- the same
/// thing `memory_target` gives the x86 branch, and deliberately *not* the
/// stub's own address, since `propagate`'s `seed.contains(&slot)` check
/// needs to compare against `import_locations`' original, relocation-derived
/// keys. This must not depend on `run_aarch64_plt_wave` having already run
/// (it recomputes the pattern itself) since `noreturn::seed_addresses` is
/// captured once, before the first recovery pass -- an AArch64-thunk-to-a-
/// no-return-API needs to resolve on that very first pass, not one pass
/// behind.
fn import_thunk_location(analysis: &Analysis, function: &Function) -> Option<u64> {
    let insn = analysis.instructions.get(&function.addr)?;
    // elf/elfplt.py recognizes the complete PLT stub, including a CET
    // landing pad before the jump. generic/thunks.py only checks the entry.
    let plt_jump = (analysis.image.format == ImageFormat::Elf
        && analysis
            .image
            .elf_plt_ranges
            .iter()
            .any(|&(start, end)| start <= function.addr && function.addr < end)
        && function.blocks.len() == 1)
        .then(|| function.blocks.first().and_then(|block| block.insns.last()))
        .flatten()
        .filter(|last| last.flow == Flow::IndirectBranch);
    let insn = plt_jump.unwrap_or(insn);
    let target = if matches!(insn.flow, Flow::IndirectCall | Flow::IndirectBranch) {
        memory_target(insn)?
    } else {
        let second = analysis.instructions.get(&insn.next_address)?;
        decoder::aarch64_plt_got_target(insn, second)?
    };
    analysis
        .image
        .import_locations
        .contains_key(&target)
        .then_some(target)
}

/// Port of `vivisect/analysis/generic/noret.py::analyzeFunction`: walk the
/// function's leaf blocks (nodes with no outgoing edge) and decide whether any
/// of them can return.
///
/// Upstream sets `hasret` for exactly two kinds of leaf -- one ending in
/// `IF_RET`, and one ending in an unresolved `IF_BRANCH` -- and leaves it
/// false for every other terminator, including a block that simply stops
/// because the next bytes would not decode. binfera used to treat that last
/// case as returning, on the theory that inferring "no-return" from its own
/// recovery gap would turn a missing-code bug into a truncated-caller bug.
/// Measured, the theory had it backwards: the gap is usually the *same* gap
/// upstream has, and not propagating from it is what lets binfera fall
/// through a call upstream treats as terminal and absorb unrelated code.
fn function_never_returns(
    analysis: &Analysis,
    function: &Function,
    backend: RecoveryBackend,
) -> bool {
    // A target inside an existing instruction has conflicting decodings.
    // Vivisect keeps the original location's size/flags in codeblocks.py;
    // our alternate stream can instead stop on invalid or privileged bytes.
    // That recovery gap is not evidence that callers cannot return.
    // x86 instructions are at most 15 bytes; AArch64 starts do not overlap.
    if analysis
        .instructions
        .range(function.addr.saturating_sub(14)..function.addr)
        .any(|(_, insn)| insn.next_address > function.addr)
    {
        return false;
    }
    // noret.py bails on import thunks before looking at the graph at all;
    // their no-return status comes from `checkNoRetApi` instead.
    if import_thunk_location(analysis, function).is_some() {
        return false;
    }
    // graphutil.buildFunctionGraph omits edges without a code block at the
    // exact destination. An unresolved jump is therefore a returning leaf.
    let block_starts: BTreeSet<_> = function.blocks.iter().map(|block| block.addr).collect();
    for block in function.blocks.iter().filter(|block| {
        !block
            .succs
            .iter()
            .any(|edge| block_starts.contains(&edge.target))
    }) {
        let Some(last) = block.insns.last() else {
            continue;
        };
        // On MIPS, a returning or branching block ends in its delay slot (`Flow::Next`);
        // the controlling instruction immediately before it carries the actual flow.
        let control = super::engine::controlling_instruction(analysis, last);
        // `if vw.isNoReturnVa(lva): continue` -- a leaf ending in a call whose
        // fallthrough was suppressed is exactly the non-returning case.
        if analysis.noreturn_calls.contains(&control.address) {
            continue;
        }
        // Extent containment can cut a fallthrough at the next independent
        // unwind entry. That boundary supplies no proof about returning.
        if matches!(control.flow, Flow::Next | Flow::Call | Flow::IndirectCall)
            && last.next_address != function.addr
            && analysis
                .seeds
                .get(&last.next_address)
                .is_some_and(|kinds| kinds.contains(&SeedKind::Unwind))
        {
            // Native only: a call followed by nothing but alignment padding up
            // to another function's unwind entry is a call that does not
            // return. Compilers never pad a path that is executed into the
            // next function, so the fallthrough is dead. mingw's
            // `__stack_chk_fail` (`call [TerminateProcess]`, `nop`s, next
            // `.pdata` start) is the case that matters: without this every
            // cookie-checking caller absorbs the code that follows it.
            // Vivisect has no such rule, so compatibility keeps returning.
            if backend == RecoveryBackend::Native
                && ends_in_call_then_padding(analysis, &block.insns)
            {
                continue;
            }
            return false;
        }
        match control.flow {
            // `linfo & envi.IF_RET`
            Flow::Return => return false,
            // `linfo & envi.IF_BRANCH` -- "be wary of dynamic branches we
            // couldn't resolve".
            Flow::UnconditionalBranch | Flow::ConditionalBranch | Flow::IndirectBranch => {
                return false
            }
            // Everything else -- `int3`/`ud2`/`eret`/`drps`, a call whose
            // fallthrough is gone, or a block cut short because the next
            // bytes do not decode -- is neither `IF_RET` nor `IF_BRANCH`, so
            // upstream lets `hasret` stay false and the function is marked
            // no-return.
            Flow::Terminal | Flow::Next | Flow::Call | Flow::IndirectCall => {}
        }
    }
    true
}

/// x86 alignment padding: `nop`, `xchg ax, ax` and the multi-byte `nop`
/// forms (`0f 1f /0`), with any run of `66` and `2e` prefixes, as GCC, clang
/// and MSVC emit between functions. `int3` padding needs no rule: it is
/// already a terminal leaf.
pub(crate) fn is_x86_padding(insn: &DecodedInstruction) -> bool {
    let bytes = insn.bytes.as_slice();
    let opcode = bytes
        .iter()
        .position(|&b| b != 0x66 && b != 0x2e)
        .map_or(&[][..], |i| &bytes[i..]);
    matches!(opcode, [0x90]) || matches!(opcode, [0x0f, 0x1f, ..])
}

/// The leaf ends in a call followed only by padding, in that order, with at
/// least one padding byte or the call itself as the last instruction.
fn ends_in_call_then_padding(analysis: &Analysis, insns: &[DecodedInstruction]) -> bool {
    if !matches!(
        analysis.image.architecture,
        Architecture::X86 | Architecture::X64
    ) {
        return false;
    }
    insns
        .iter()
        .rev()
        .find(|insn| !is_x86_padding(insn))
        .is_some_and(|insn| matches!(insn.flow, Flow::Call | Flow::IndirectCall))
}

/// Recompute the full no-return address set from a completed recovery pass.
/// Returns the union of `seed` (the import locations, which never change) and
/// every function entry the two propagation rules mark.
pub(crate) fn propagate(
    analysis: &Analysis,
    seed: &BTreeSet<u64>,
    backend: RecoveryBackend,
) -> BTreeSet<u64> {
    let mut result = seed.clone();
    for function in analysis.functions.values() {
        // `checkNoRetApi`: a thunk inherits the no-return status of the
        // import it forwards to.
        if import_thunk_location(analysis, function).is_some_and(|slot| seed.contains(&slot)) {
            result.insert(function.addr);
            continue;
        }
        if function_never_returns(analysis, function, backend) {
            result.insert(function.addr);
        }
    }
    result
}

pub(super) fn completed_function_never_returns(
    analysis: &Analysis,
    function: &Function,
    known: &BTreeSet<u64>,
) -> bool {
    if import_thunk_location(analysis, function).is_some_and(|slot| known.contains(&slot)) {
        return true;
    }
    // The pinned blob analysis does not register generic.noret.
    matches!(analysis.image.format, ImageFormat::Pe | ImageFormat::Elf)
        && !function.blocks.is_empty()
        && function_never_returns(analysis, function, RecoveryBackend::VivisectCompat)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn pe_literal_and_regex_api_names_match_case_insensitively() {
        assert!(matches_noreturn_api(
            ImageFormat::Pe,
            "kernel32.ExitProcess"
        ));
        assert!(matches_noreturn_api(ImageFormat::Pe, "KERNEL32.EXITTHREAD"));
        assert!(matches_noreturn_api(ImageFormat::Pe, "msvcr100.exit"));
        assert!(matches_noreturn_api(
            ImageFormat::Pe,
            "msvcrt._CxxThrowException"
        ));
        assert!(matches_noreturn_api(
            ImageFormat::Pe,
            "api_ms_win_crt_runtime_l1_1_0._invalid_parameter_noinfo_noreturn"
        ));
        // `^msvcr.*\.exit$` must not match a longer symbol that merely ends
        // in "exit", nor a different library.
        assert!(!matches_noreturn_api(ImageFormat::Pe, "msvcr100.quickexit"));
        assert!(!matches_noreturn_api(ImageFormat::Pe, "kernel32.ExitCode"));
        assert!(!matches_noreturn_api(ImageFormat::Pe, "ucrtbase.exit"));
        // The ELF list is not in scope for a PE.
        assert!(!matches_noreturn_api(ImageFormat::Pe, "*.abort"));
    }

    #[test]
    fn elf_api_names_match_the_star_library_form() {
        assert!(matches_noreturn_api(ImageFormat::Elf, "*.__stack_chk_fail"));
        assert!(matches_noreturn_api(ImageFormat::Elf, "*.pthread_exit"));
        assert!(!matches_noreturn_api(ImageFormat::Elf, "*.printf"));
        assert!(!matches_noreturn_api(
            ImageFormat::Elf,
            "kernel32.ExitProcess"
        ));
    }

    #[test]
    fn shellcode_has_no_noreturn_apis() {
        assert!(!matches_noreturn_api(
            ImageFormat::Sc,
            "kernel32.exitprocess"
        ));
    }

    #[test]
    fn mips_return_with_delay_slot_is_not_noreturn() -> Result<(), Box<dyn std::error::Error>> {
        use super::super::engine::analyze_shellcode_native;
        // Little-endian MIPS32 at base 0x0:
        // 0x00: jal 0x18         (0x0c00_0006)
        // 0x04: nop              (0x0000_0000)
        // 0x08: addiu $v0, $0, 1 (0x2402_0001)
        // 0x0c: jr $ra           (0x03e0_0008)
        // 0x10: nop              (0x0000_0000)
        // 0x14: nop              (0x0000_0000)
        // 0x18: addiu $v0, $0,42 (0x2402_002a)
        // 0x1c: jr $ra           (0x03e0_0008)
        // 0x20: nop              (0x0000_0000)
        let words: [u32; 9] = [
            0x0c00_0006,
            0x0000_0000,
            0x2402_0001,
            0x03e0_0008,
            0x0000_0000,
            0x0000_0000,
            0x2402_002a,
            0x03e0_0008,
            0x0000_0000,
        ];
        let mut bytes = Vec::with_capacity(words.len() * 4);
        for word in words {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        let analysis = analyze_shellcode_native(&bytes, Architecture::Mips)?;
        assert!(
            !analysis.noreturn.contains(&0x18),
            "MIPS callee ending in `jr $ra; nop` must not be marked noreturn"
        );
        assert!(
            !analysis.noreturn.contains(&0x0),
            "MIPS caller ending in `jr $ra; nop` must not be marked noreturn"
        );
        let caller = analysis.functions.get(&0x0).ok_or("missing caller")?;
        let caller_addrs: BTreeSet<u64> = caller
            .blocks
            .iter()
            .flat_map(|b| b.insns.iter().map(|i| i.address))
            .collect();
        assert!(
            caller_addrs.contains(&0x08) && caller_addrs.contains(&0x0c),
            "caller must keep post-call instructions after returning MIPS `jal`: {caller_addrs:?}"
        );
        Ok(())
    }
}
