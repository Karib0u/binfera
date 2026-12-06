#![cfg(feature = "decompiler")]
use binfera_ghidra::{Language, NativeOutput, Session, ValueType};

fn session() -> anyhow::Result<Session> {
    session_with(&[0x8d, 0x41, 0x01, 0xc3])
}

fn session_with(helper: &[u8]) -> anyhow::Result<Session> {
    let mut session = Session::new(Language::X86Windows64)?;
    let mut code = vec![0xcc; 96];
    code[..helper.len()].copy_from_slice(helper);
    code[32..46].copy_from_slice(&[
        0x48, 0x83, 0xec, 0x28, 0xe8, 0xd7, 0xff, 0xff, 0xff, 0x48, 0x83, 0xc4, 0x28, 0xc3,
    ]); // caller: call helper
    code[64..70].copy_from_slice(&[0xb9, 0, 0, 0, 0, 0xc3]); // unrelated void function
    session.add_section(0x1000, &code, true, true)?;
    for (address, name) in [
        (0x1000, "helper"),
        (0x1020, "caller"),
        (0x1040, "unrelated"),
    ] {
        session.add_function(address, name, false)?;
    }
    Ok(session)
}

fn assert_same_output(left: &NativeOutput, right: &NativeOutput) {
    assert_eq!(left.text, right.text);
    assert_eq!(left.warnings, right.warnings);
    assert_eq!(left.notes, right.notes);
    assert_eq!(left.file_warnings, right.file_warnings);
    assert_eq!(left.incomplete, right.incomplete);
    assert_eq!(left.unknown_callees, right.unknown_callees);
}

#[test]
fn unrelated_return_hints_preserve_cached_callee_analysis() -> anyhow::Result<()> {
    // The second helper reads EDI, which is not a Windows x64 argument register.
    for (helper, counted_strings) in [
        (&[0x8d, 0x41, 0x01, 0xc3][..], false),
        (&[0x89, 0xf8, 0xc3][..], false),
        (&[0x8d, 0x41, 0x01, 0xc3][..], true),
    ] {
        let mut session = session_with(helper)?;
        session.set_counted_strings(counted_strings)?;
        let first = session.decompile(0x1020, 10_000, 10_000, 20_000_000)?;
        assert!(first.inference_cache_misses > 0);
        let hinted = session.decompile_with_hints(0x1040, 10_000, 10_000, 20_000_000, 4, false)?;
        assert_eq!(hinted.inference_cache_evictions, 0);
        let again = session.decompile(0x1020, 10_000, 10_000, 20_000_000)?;
        assert_same_output(&first, &again);
        assert!(again.inference_cache_hits > 0);
        assert_eq!(again.inference_cache_misses, 0);
    }
    Ok(())
}

#[test]
fn explicit_signatures_and_instruction_limits_still_invalidate_cached_facts() -> anyhow::Result<()>
{
    let mut session = session()?;
    session.decompile(0x1020, 10_000, 10_000, 20_000_000)?;
    let changed_limit = session.decompile(0x1020, 10_000, 9_000, 20_000_000)?;
    assert!(changed_limit.inference_cache_evictions > 0);
    assert!(changed_limit.inference_cache_misses > 0);
    session.set_signature(0x1000, ValueType::U64, &[ValueType::U64])?;
    let explicit = session.decompile(0x1020, 10_000, 9_000, 20_000_000)?;
    assert_eq!(explicit.inference_cache_hits, 0);
    assert!(explicit.text.contains("helper("));
    Ok(())
}

#[test]
fn temporary_return_hints_preserve_transitive_inferences() -> anyhow::Result<()> {
    let mut session = Session::new(Language::X86Windows64)?;
    let mut code = vec![0xcc; 128];
    code[..6].copy_from_slice(&[0xb9, 0, 0, 0, 0, 0xc3]);
    code[32..46].copy_from_slice(&[
        0x48, 0x83, 0xec, 0x28, 0xe8, 0xd7, 0xff, 0xff, 0xff, 0x48, 0x83, 0xc4, 0x28, 0xc3,
    ]);
    code[96..112].copy_from_slice(&[
        0x48, 0x83, 0xec, 0x28, 0xe8, 0xb7, 0xff, 0xff, 0xff, 0x48, 0x83, 0xc4, 0x28, 0x31, 0xc0,
        0xc3,
    ]);
    session.add_section(0x1000, &code, true, true)?;
    for (address, name) in [(0x1000, "leaf"), (0x1020, "middle"), (0x1060, "outer")] {
        session.add_function(address, name, false)?;
    }
    let first = session.decompile(0x1060, 10_000, 10_000, 20_000_000)?;
    assert!(first.inference_cache_misses >= 2);
    let hinted = session.decompile_with_hints(0x1000, 10_000, 10_000, 20_000_000, 4, false)?;
    assert_eq!(hinted.inference_cache_evictions, 0);
    let again = session.decompile(0x1060, 10_000, 10_000, 20_000_000)?;
    assert!(again.inference_cache_hits > 0);
    assert_eq!(again.inference_cache_misses, 0);
    assert_same_output(&first, &again);
    Ok(())
}

fn shared_memory_callee(language: Language) -> anyhow::Result<Session> {
    // Both callers use the same address as the middle function. Give the two
    // callers different access sizes, so their request-local globals can differ.
    let (leaf, middle, first, second): (&[u8], &[u8], &[u8], &[u8]) = match language {
        Language::X86Windows64 => (
            &[0xb8, 3, 0, 0, 0, 0xc3], // mov eax,3; ret
            &[
                0x48, 0x83, 0xec, 0x28, 0xe8, 0xd7, 0xff, 0xff, 0xff, // call leaf
                0x03, 0x05, 0xd1, 0x0f, 0, 0, // add eax,[0x2000]
                0x48, 0x83, 0xc4, 0x28, 0xc3,
            ],
            &[
                0x48, 0x83, 0xec, 0x28, 0xe8, 0xd7, 0xff, 0xff, 0xff, // call middle
                0x03, 0x05, 0xb1, 0x0f, 0, 0, // add eax,[0x2000]
                0x48, 0x83, 0xc4, 0x28, 0xc3,
            ],
            &[
                0x48, 0x83, 0xec, 0x28, 0xe8, 0xb7, 0xff, 0xff, 0xff, // call middle
                0x0f, 0xb6, 0x0d, 0x90, 0x0f, 0, 0, // movzx ecx,byte ptr [0x2000]
                0x01, 0xc8, 0x48, 0x83, 0xc4, 0x28, 0xc3,
            ],
        ),
        Language::X86Windows32 => (
            &[0xb8, 3, 0, 0, 0, 0xc3],
            &[
                0xe8, 0xdb, 0xff, 0xff, 0xff, 0x03, 0x05, 0, 0x20, 0, 0, 0xc3,
            ],
            &[
                0xe8, 0xdb, 0xff, 0xff, 0xff, 0x03, 0x05, 0, 0x20, 0, 0, 0xc3,
            ],
            &[
                0xe8, 0xbb, 0xff, 0xff, 0xff, 0x0f, 0xb6, 0x0d, 0, 0x20, 0, 0, 0x01, 0xc8, 0xc3,
            ],
        ),
        Language::AArch64Apple => (
            &[0x60, 0, 0x80, 0x52, 0xc0, 3, 0x5f, 0xd6], // mov w0,#3; ret
            &[
                0xfe, 0x0f, 0x1f, 0xf8, // str x30,[sp,#-16]!
                0xf7, 0xff, 0xff, 0x97, // bl leaf
                0xc1, 0x7e, 0, 0x18, // ldr w1,0x2000
                0x00, 0, 1, 0x0b, // add w0,w0,w1
                0xfe, 0x07, 0x41, 0xf8, // ldr x30,[sp],#16
                0xc0, 3, 0x5f, 0xd6,
            ],
            &[
                0xfe, 0x0f, 0x1f, 0xf8, 0xf7, 0xff, 0xff, 0x97, // bl middle
                0xc1, 0x7d, 0, 0x18, // ldr w1,0x2000
                0x00, 0, 1, 0x0b, 0xfe, 0x07, 0x41, 0xf8, 0xc0, 3, 0x5f, 0xd6,
            ],
            &[
                0xfe, 0x0f, 0x1f, 0xf8, 0xef, 0xff, 0xff, 0x97, // bl middle
                0xc1, 0x7c, 0, 0x58, // ldr x1,0x2000
                0x00, 0, 1, 0xcb, // sub x0,x0,x1
                0xfe, 0x07, 0x41, 0xf8, 0xc0, 3, 0x5f, 0xd6,
            ],
        ),
        _ => unreachable!(),
    };
    let mut session = Session::new(language)?;
    let mut code = [0xcc; 128];
    for (i, body) in [leaf, middle, first, second].into_iter().enumerate() {
        code[i * 32..][..body.len()].copy_from_slice(body);
    }
    session.add_section(0x1000, &code, true, true)?;
    session.add_section(0x2000, &[42, 0, 0, 0, 0, 0, 0, 0], false, false)?;
    for (i, name) in ["leaf", "middle", "first", "second"]
        .into_iter()
        .enumerate()
    {
        session.add_function(0x1000 + 32 * i as u64, name, false)?;
    }
    Ok(session)
}

#[test]
fn memory_touching_call_chains_reuse_inference_in_both_orders() -> anyhow::Result<()> {
    for language in [
        Language::X86Windows32,
        Language::X86Windows64,
        Language::AArch64Apple,
    ] {
        let mut forward = shared_memory_callee(language)?;
        let first = forward.decompile(0x1040, 10_000, 10_000, 20_000_000)?;
        let second = forward.decompile(0x1060, 10_000, 10_000, 20_000_000)?;
        let mut reverse = shared_memory_callee(language)?;
        let reverse_second = reverse.decompile(0x1060, 10_000, 10_000, 20_000_000)?;
        let reverse_first = reverse.decompile(0x1040, 10_000, 10_000, 20_000_000)?;
        assert!(
            first.inference_cache_misses >= 2,
            "{language:?}: {}",
            first.text
        );
        assert!(reverse_second.inference_cache_misses >= 2, "{language:?}");
        for cached in [&second, &reverse_first] {
            assert!(cached.inference_cache_hits > 0, "{language:?}");
            assert_eq!(cached.inference_cache_misses, 0, "{language:?}");
            assert_eq!(cached.inference_cache_evictions, 0, "{language:?}");
            assert!(!cached.globals.is_empty(), "{language:?}: {}", cached.text);
            assert!(
                cached
                    .notes
                    .iter()
                    .any(|note| note.contains("prototypes inferred")),
                "{language:?}: {}",
                cached.text
            );
            if language == Language::X86Windows64 {
                assert_eq!(
                    cached.analysis_passes, 2,
                    "baseline and combined data/inference"
                );
            }
        }
        assert_same_output(&first, &reverse_first);
        assert_same_output(&second, &reverse_second);
    }
    Ok(())
}

#[test]
fn recursive_inferences_respect_the_active_caller_and_its_hint() -> anyhow::Result<()> {
    let setup = || -> anyhow::Result<Session> {
        let mut session = Session::new(Language::X86Windows32)?;
        let mut code = [0xcc; 96];
        // first calls second, while second calls first and outside calls second.
        for (i, rel) in [27i32, -37, -37].into_iter().enumerate() {
            let body = &mut code[i * 32..][..6];
            body[0] = 0xe8;
            body[1..5].copy_from_slice(&rel.to_le_bytes());
            body[5] = 0xc3;
        }
        session.add_section(0x1000, &code, true, true)?;
        for (address, name) in [(0x1000, "first"), (0x1020, "second"), (0x1040, "outside")] {
            session.add_function(address, name, false)?;
        }
        Ok(session)
    };
    let mut cold = setup()?;
    let hinted = cold.decompile_with_hints(0x1000, 10_000, 10_000, 20_000_000, 4, true)?;
    let cold_outside = cold.decompile(0x1040, 10_000, 10_000, 20_000_000)?;

    let mut warm = setup()?;
    let warm_outside = warm.decompile(0x1040, 10_000, 10_000, 20_000_000)?;
    assert!(warm_outside.inference_cache_misses >= 2);
    assert_same_output(&cold_outside, &warm_outside);
    let warm_hinted = warm.decompile_with_hints(0x1000, 10_000, 10_000, 20_000_000, 4, true)?;
    assert_eq!(warm_hinted.inference_cache_hits, 0);
    assert!(warm_hinted.inference_cache_misses > 0);
    assert_same_output(&hinted, &warm_hinted);
    Ok(())
}

#[test]
fn cache_hits_and_cached_exhaustion_preserve_the_work_limit() -> anyhow::Result<()> {
    use binfera::decompiler::{DecompilerSession, ResourceLimits};
    let fixture = include_bytes!("../../tests/decompiler/fixtures.dll");
    let pe = goblin::pe::PE::parse(fixture)?;
    let switches = pe
        .exports
        .iter()
        .find(|e| e.name == Some("switches"))
        .ok_or_else(|| anyhow::anyhow!("switches export missing from the fixture"))?;
    let target = pe.image_base + switches.rva as u64;
    let mut max_work = 200;
    while max_work <= 100_000 {
        let limits = ResourceLimits {
            max_work,
            ..Default::default()
        };
        max_work += max_work / 4 + 1;
        let mut cold = DecompilerSession::from_pe(fixture)?;
        cold.set_limits(limits)?;
        let Ok(first) = cold.decompile_function(target) else {
            continue;
        };
        if !first
            .warnings
            .iter()
            .any(|w| w.contains("inference skipped"))
        {
            continue;
        }
        let exhausted = cold.decompile_function(target)?;

        let mut warm = DecompilerSession::from_pe(fixture)?;
        let full = warm.decompile_function(target)?;
        warm.set_limits(limits)?;
        let cached = warm.decompile_function(target)?;
        for output in [&exhausted, &cached] {
            assert_eq!(first.text, output.text);
            assert_eq!(first.warnings, output.warnings);
            assert_eq!(first.notes, output.notes);
            assert_eq!(first.incomplete, output.incomplete);
        }
        assert!(cached.timings.inference_cache_hits > 0);
        assert!(exhausted.timings.analysis_passes < first.timings.analysis_passes);
        cold.set_limits(ResourceLimits::default())?;
        let retried = cold.decompile_function(target)?;
        assert_eq!(retried.text, full.text);
        assert_eq!(retried.warnings, full.warnings);
        assert_eq!(retried.notes, full.notes);
        return Ok(());
    }
    anyhow::bail!("no budget exhausted callee inference");
}

#[cfg(feature = "capa-corpus")]
#[test]
fn type_recovery_retry_stays_inside_the_inferred_tree() -> anyhow::Result<()> {
    use binfera::decompiler::DecompilerSession;
    let sample = include_bytes!("../../tests/testfiles/Practical Malware Analysis Lab 12-01.exe_");
    let caller = 0x4023de;
    let callee = 0x403af1;

    let mut forward = DecompilerSession::from_pe(sample)?;
    let first = forward.decompile_function(caller)?;
    assert!(first.text.contains("___old_sbh_alloc_block("));
    assert!(first.warnings.is_empty(), "{:?}", first.warnings);
    let second = forward.decompile_function(callee)?;

    let mut reverse = DecompilerSession::from_pe(sample)?;
    let reverse_second = reverse.decompile_function(callee)?;
    let reverse_first = reverse.decompile_function(caller)?;
    for (left, right) in [(&first, &reverse_first), (&second, &reverse_second)] {
        assert_eq!(left.text, right.text);
        assert_eq!(left.warnings, right.warnings);
        assert_eq!(left.notes, right.notes);
    }
    Ok(())
}

#[cfg(feature = "capa-corpus")]
#[test]
fn sibling_requests_preserve_output_and_diagnostics() -> anyhow::Result<()> {
    use binfera::decompiler::{DecompilerSession, ResourceLimits};
    let sample = include_bytes!("../../tests/testfiles/fb690a23b66d4f90dac83f1b4d6dec0074aff68d6ef62c2613120bd4d17cfbdd.exe_");
    let mut session = DecompilerSession::from_pe(sample)?;
    session.set_limits(ResourceLimits {
        timeout_ms: 60_000,
        ..Default::default()
    })?;
    let target = 0x14009a994;
    let sibling = 0x14009a858;
    let first = session.decompile_function(target)?;
    let prior = session.decompile_function(sibling)?;
    let again = session.decompile_function(target)?;
    assert_eq!(first.text, again.text);
    assert_eq!(first.warnings, again.warnings);
    assert_eq!(first.notes, again.notes);
    let sibling_again = session.decompile_function(sibling)?;
    assert_eq!(prior.text, sibling_again.text);
    assert_eq!(prior.warnings, sibling_again.warnings);
    assert_eq!(prior.notes, sibling_again.notes);

    let mut fresh = DecompilerSession::from_pe(sample)?;
    fresh.set_limits(ResourceLimits {
        timeout_ms: 60_000,
        ..Default::default()
    })?;
    let sibling_first = fresh.decompile_function(sibling)?;
    assert_eq!(prior.text, sibling_first.text);
    assert_eq!(prior.warnings, sibling_first.warnings);
    assert_eq!(prior.notes, sibling_first.notes);
    let target_after = fresh.decompile_function(target)?;
    assert_eq!(first.text, target_after.text);
    assert_eq!(first.warnings, target_after.warnings);
    assert_eq!(first.notes, target_after.notes);
    Ok(())
}
