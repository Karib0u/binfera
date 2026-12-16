#![cfg(feature = "native")]
//! A function's output must not depend on which functions the session decompiled before it.
//! `--decompile-all` deals functions to workers, so with a different `--jobs` a function follows
//! different ones.
use binfera_ghidra::{DataSymbolReference, Language, Session};

const DATA: u64 = 0x3000;

fn session() -> Result<Session, Box<dyn std::error::Error>> {
    let mut session = Session::new(Language::X86Windows64)?;
    let mut code = vec![0xcc; 0x60];
    // 0x1000 callee: movzx eax, word [0x3000]; ret
    code[..9].copy_from_slice(&[0x0f, 0xb7, 0x04, 0x25, 0x00, 0x30, 0x00, 0x00, 0xc3]);
    // 0x1010 caller: sub rsp,0x28; call 0x1000; mov rcx, qword [0x3000]; add rax,rcx;
    // add rsp,0x28; ret
    code[0x10..0x2a].copy_from_slice(&[
        0x48, 0x83, 0xec, 0x28, 0xe8, 0xe7, 0xff, 0xff, 0xff, 0x48, 0x8b, 0x0c, 0x25, 0x00, 0x30,
        0x00, 0x00, 0x48, 0x01, 0xc8, 0x48, 0x83, 0xc4, 0x28, 0xc3, 0xcc,
    ]);
    // 0x1040 reader: movzx eax, word [0x3000]; movzx ecx, word [0x3002]; add eax,ecx; ret
    code[0x40..0x53].copy_from_slice(&[
        0x0f, 0xb7, 0x04, 0x25, 0x00, 0x30, 0x00, 0x00, 0x0f, 0xb7, 0x0c, 0x25, 0x02, 0x30, 0x00,
        0x00, 0x01, 0xc8, 0xc3,
    ]);
    session.add_section(0x1000, &code, true, true)?;
    for (address, name) in [(0x1000, "callee"), (0x1010, "caller"), (0x1040, "reader")] {
        session.add_function(address, name, false)?;
    }
    session.add_section(DATA, &[0x11; 16], false, false)?;
    // The session names the word at 0x3002 for every request, as recovery does for data that
    // all of an image's functions access with one width.
    session.prepopulate_data_symbols(
        &[DataSymbolReference {
            address: DATA + 2,
            size: 2,
            ..Default::default()
        }],
        0,
    )?;
    Ok(session)
}

fn decompile(session: &mut Session, address: u64) -> Result<String, Box<dyn std::error::Error>> {
    Ok(session.decompile(address, 10_000, 10_000, 20_000_000)?.text)
}

#[test]
fn removing_a_request_symbol_keeps_the_next_symbols_extent(
) -> Result<(), Box<dyn std::error::Error>> {
    // The caller's eight-byte read takes a request-local symbol at 0x3000 that covers the
    // session's word at 0x3002. Inferring the callee then adds and removes its own word at
    // 0x3000. Ghidra's interval map used to stretch 0x3002's word back over 0x3000 on that
    // removal, so every later request read 0x3000 as 0x3002 (seen in ntdll as
    // `CONCAT22(DAT_18016a662,DAT_18016a662)`).
    let alone = decompile(&mut session()?, 0x1040)?;
    assert!(alone.contains("DAT_00003000"), "{alone}");
    assert!(alone.contains("DAT_00003002"), "{alone}");

    let mut shared = session()?;
    let caller = decompile(&mut shared, 0x1010)?;
    assert!(caller.contains("callee()"), "{caller}");
    for _ in 0..2 {
        assert_eq!(decompile(&mut shared, 0x1040)?, alone);
        assert_eq!(decompile(&mut shared, 0x1010)?, caller);
    }
    Ok(())
}
