#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use super::*;
use crate::extract::image::{Architecture, ImageFormat, LoadedImage, MappedSection, Permissions};

const TEXT: u64 = 0x1_4000_1000;
const RDATA: u64 = 0x1_4000_2000;

fn shellcode(code: &[u8], arch: Architecture) -> LoadedImage {
    LoadedImage::from_shellcode_at(code, arch, 0x1000)
}

/// `.text` (rx) at [`TEXT`] and `.rdata` (r) at [`RDATA`].
fn two_sections(arch: Architecture, code: &[u8], rdata: &[u8]) -> LoadedImage {
    let mut bytes = code.to_vec();
    let rdata_off = bytes.len() as u64;
    bytes.extend_from_slice(rdata);
    let section = |name: &str, address, file_offset, size, execute| MappedSection {
        name: name.into(),
        address,
        virtual_size: size,
        file_offset,
        file_size: size,
        permissions: Permissions {
            read: true,
            write: false,
            execute,
        },
    };
    LoadedImage::for_test(
        ImageFormat::Pe,
        arch,
        0x1_4000_0000,
        vec![
            section(".text", TEXT, 0, code.len() as u64, true),
            section(".rdata", RDATA, rdata_off, rdata.len() as u64, false),
        ],
        BTreeMap::new(),
        bytes,
    )
}

fn values(found: &[StackString]) -> Vec<&str> {
    found.iter().map(|s| s.value.as_str()).collect()
}

// ---------------------------------------------------------------- x86 / x64

#[test]
fn x64_immediate_ascii_stack_string() {
    let code = [
        0xC3, 0xCC, 0xCC, 0xCC, // end of the previous function, padding
        0x55, // push rbp
        0x48, 0x89, 0xE5, // mov rbp, rsp
        0x48, 0x83, 0xEC, 0x40, // sub rsp, 0x40
        0xC7, 0x45, 0xE0, b'k', b'e', b'r', b'n', // mov dword [rbp-0x20], 'kern'
        0xC7, 0x45, 0xE4, b'e', b'l', b'3', b'2', // mov dword [rbp-0x1c], 'el32'
        0x66, 0xC7, 0x45, 0xE8, b'.', b'd', // mov word [rbp-0x18], '.d'
        0x66, 0xC7, 0x45, 0xEA, b'l', b'l', // mov word [rbp-0x16], 'll'
        0xC6, 0x45, 0xEC, 0x00, // mov byte [rbp-0x14], 0
        0x48, 0x8D, 0x4D, 0xE0, // lea rcx, [rbp-0x20]
        0xE8, 0, 0, 0, 0, // call
        0xC9, 0xC3, // leave; ret
    ];
    let image = shellcode(&code, Architecture::X64);
    let found = recover(&image);
    assert_eq!(values(&found), ["kernel32.dll"]);
    let s = &found[0];
    assert_eq!(s.kind, StackStringKind::Stack);
    assert_eq!(s.encoding, StackStringEncoding::Ascii);
    assert_eq!(s.address, 0x1000 + 12);
    assert_eq!(s.func_addr, Some(0x1000 + 4));
    assert_eq!(
        s.pieces,
        [Piece {
            code_span: Span {
                start: 0x1000 + 12,
                end: 0x1000 + 38
            },
            rdata_span: None,
            xor_key: None,
        }]
    );
}

#[test]
fn x64_register_and_movabs_stack_string() {
    let code = [
        0xB8, b'V', b'i', b'r', b't', // mov eax, 'Virt'
        0x89, 0x44, 0x24, 0x20, // mov [rsp+0x20], eax
        0x41, 0xB8, b'u', b'a', b'l', b'A', // mov r8d, 'ualA'
        0x44, 0x89, 0x44, 0x24, 0x24, // mov [rsp+0x24], r8d
        0x48, 0xB8, b'l', b'l', b'o', b'c', b'E', b'x', 0, 0, // movabs rax, 'llocEx\0\0'
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp+0x28], rax
        0xE8, 0, 0, 0, 0, // call
        0xC3,
    ];
    let found = recover(&shellcode(&code, Architecture::X64));
    assert_eq!(values(&found), ["VirtualAllocEx"]);
    assert_eq!(
        found[0].pieces[0].code_span,
        Span {
            start: 0x1000,
            end: 0x1000 + 35
        }
    );
}

#[test]
fn x86_immediate_utf16le_stack_string() {
    let code = [
        0x55, // push ebp
        0x8B, 0xEC, // mov ebp, esp
        0x83, 0xEC, 0x20, // sub esp, 0x20
        0xC7, 0x45, 0xE0, b'n', 0, b't', 0, // mov dword [ebp-0x20], L"nt"
        0xC7, 0x45, 0xE4, b'd', 0, b'l', 0, // L"dl"
        0xC7, 0x45, 0xE8, b'l', 0, b'.', 0, // L"l."
        0xC7, 0x45, 0xEC, b'd', 0, b'l', 0, // L"dl"
        0xC7, 0x45, 0xF0, b'l', 0, 0, 0, // L"l\0"
        0x8D, 0x45, 0xE0, // lea eax, [ebp-0x20]
        0x50, // push eax
        0xE8, 0, 0, 0, 0, // call
        0x8B, 0xE5, 0x5D, 0xC3, // mov esp, ebp; pop ebp; ret
    ];
    let found = recover(&shellcode(&code, Architecture::X86));
    assert_eq!(values(&found), ["ntdll.dll"]);
    assert_eq!(found[0].encoding, StackStringEncoding::Utf16);
    assert_eq!(found[0].kind, StackStringKind::Stack);
}

#[test]
fn x86_sib_byte_stores_and_overwrites() {
    // mov byte [esp+0x10+i], c for "whoami", stored out of order, with
    // the first byte written twice (last write wins).
    let mut code = vec![0x83, 0xEC, 0x20]; // sub esp, 0x20
    let text = b"whoami";
    code.extend_from_slice(&[0xC6, 0x44, 0x24, 0x10, b'X']);
    for (i, &c) in text.iter().enumerate().rev() {
        code.extend_from_slice(&[0xC6, 0x44, 0x24, 0x10 + i as u8, c]);
    }
    code.extend_from_slice(&[0xC6, 0x44, 0x24, 0x16, 0x00, 0xC3]);
    let found = recover(&shellcode(&code, Architecture::X86));
    assert_eq!(values(&found), ["whoami"]);
}

/// A `push` between two `[esp+d]` stores moves esp; the slots are
/// normalised, so the string is not split (real case: `\notepad.exe`
/// built around `push 0x104`).
#[test]
fn x86_push_between_esp_relative_stores() {
    let code = [
        0xC7, 0x44, 0x24, 0x2C, b'\\', 0, b'n', 0, // mov dword [esp+0x2c], L"\\n"
        0x68, 0x04, 0x01, 0x00, 0x00, // push 0x104
        0xC7, 0x44, 0x24, 0x34, b'o', 0, b't', 0, // [esp+0x34] is the old [esp+0x30]
        0xC7, 0x44, 0x24, 0x38, b'e', 0, b'p', 0, //
        0xC7, 0x44, 0x24, 0x3C, b'a', 0, b'd', 0, //
        0x83, 0xC4, 0x04, // add esp, 4
        0xC7, 0x44, 0x24, 0x3C, b'.', 0, b'e', 0, // back to unshifted offsets
        0xC7, 0x44, 0x24, 0x40, b'x', 0, b'e', 0, //
        0xC3,
    ];
    let found = recover(&shellcode(&code, Architecture::X86));
    assert_eq!(values(&found), ["\\notepad.exe"]);
    assert_eq!(found[0].encoding, StackStringEncoding::Utf16);
}

/// Compilers interleave unrelated code with string construction: the
/// first characters, a long run of pointer spills, then the rest.
#[test]
fn x86_string_completed_after_a_long_gap() {
    // previous function's end, padding, prologue: decoding starts at the
    // function, so the lone first store is seen too
    let mut code = vec![
        0xC3, 0xCC, 0xCC, 0x55, 0x8B, 0xEC, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00,
    ];
    code.extend_from_slice(&[0xC7, 0x85, 0x40, 0xFF, 0xFF, 0xFF, b'A', 0, b'z', 0]); // mov dword [ebp-0xc0], L"Az"
    for i in 0..16u8 {
        // lea eax, [ebp-x]; mov [ebp-0x100+4i], eax
        code.extend_from_slice(&[0x8D, 0x45, 0x80 + i, 0x89, 0x85, 4 * i, 0xFF, 0xFF, 0xFF]);
    }
    for (k, pair) in [b"er", b"ba", b"ij", b"an", b"i\0"].iter().enumerate() {
        code.extend_from_slice(&[
            0xC7,
            0x85,
            0x44 + 4 * k as u8,
            0xFF,
            0xFF,
            0xFF,
            pair[0],
            0,
            pair[1],
            0,
        ]);
    }
    code.push(0xC3);
    let found = recover(&shellcode(&code, Architecture::X86));
    assert_eq!(values(&found), ["Azerbaijani"]);
    assert_eq!(found[0].func_addr, Some(0x1003));
    // the first store and the rest are separate pieces of code
    let spans: Vec<Span> = found[0].pieces.iter().map(|p| p.code_span).collect();
    assert_eq!(
        spans,
        [
            Span {
                start: 0x100C,
                end: 0x1016
            },
            Span {
                start: 0x1016 + 16 * 9,
                end: 0x1016 + 16 * 9 + 50
            },
        ]
    );
}

/// After a gap, a slot overwritten by a shorter string does not bring the
/// earlier string's leftover tail back.
#[test]
fn x64_overwrite_after_gap_reports_each_string_once() {
    let mut code = Vec::new();
    for (k, chunk) in [b"kern", b"el32", b".dll"].iter().enumerate() {
        code.extend_from_slice(&[0xC7, 0x45, 0xE0 + 4 * k as u8]);
        code.extend_from_slice(&chunk[..]);
    }
    code.extend_from_slice(&[0xC6, 0x45, 0xEC, 0x00]);
    code.extend(std::iter::repeat_n(0x90, 100)); // > max_gap
    code.extend_from_slice(&[0xC7, 0x45, 0xE0, b'n', b't', b'd', b'l']);
    code.extend_from_slice(&[0xC7, 0x45, 0xE4, b'l', 0, 0, 0]);
    code.push(0xC3);
    let found = recover(&shellcode(&code, Architecture::X64));
    assert_eq!(values(&found), ["kernel32.dll", "ntdll"]);
}

/// Stack strings that are also ordinary static strings are not repeated.
#[test]
fn x64_immediate_copy_of_a_static_string_is_dropped() {
    let code = [
        0xC7, 0x45, 0xE0, b'k', b'e', b'r', b'n', //
        0xC7, 0x45, 0xE4, b'e', b'l', b'3', b'2', //
        0xC3,
    ];
    let found = recover(&two_sections(Architecture::X64, &code, b"\0kernel32\0"));
    assert!(found.is_empty(), "{found:?}");
    let found = recover(&two_sections(Architecture::X64, &code, b"\0user32\0"));
    assert_eq!(values(&found), ["kernel32"]);
}

fn rip_disp(insn_end: usize, target: u64) -> [u8; 4] {
    let next = TEXT + insn_end as u64;
    i32::try_from(target as i64 - next as i64)
        .unwrap()
        .to_le_bytes()
}

#[test]
fn x64_movdqa_pxor_rdata_with_immediate_tail() {
    let plain = b"CreateRemoteThre";
    let key = 0x5A;
    let mut rdata: Vec<u8> = plain.iter().map(|b| b ^ key).collect();
    rdata.extend_from_slice(&[key; 16]);

    let mut code: Vec<u8> = vec![
        0xC3, 0xCC, 0xCC, 0xCC, // previous function, padding
        0x55, // push rbp
        0x48, 0x89, 0xE5, // mov rbp, rsp
        0x48, 0x83, 0xEC, 0x40, // sub rsp, 0x40
    ];
    let load_data = code.len();
    code.extend_from_slice(&[0x66, 0x0F, 0x6F, 0x05]); // movdqa xmm0, [rip+data]
    code.extend_from_slice(&rip_disp(code.len() + 4, RDATA));
    code.extend_from_slice(&[0x66, 0x0F, 0x6F, 0x0D]); // movdqa xmm1, [rip+mask]
    code.extend_from_slice(&rip_disp(code.len() + 4, RDATA + 16));
    code.extend_from_slice(&[0x66, 0x0F, 0xEF, 0xC1]); // pxor xmm0, xmm1
    code.extend_from_slice(&[0xF3, 0x0F, 0x7F, 0x45, 0xD0]); // movdqu [rbp-0x30], xmm0
    let store_end = code.len();
    code.extend_from_slice(&[0xC7, 0x45, 0xE0, b'a', b'd', 0, 0]); // mov dword [rbp-0x20], 'ad'
    let tail_end = code.len();
    code.extend_from_slice(&[0x48, 0x8D, 0x4D, 0xD0]); // lea rcx, [rbp-0x30]
    code.extend_from_slice(&[0xE8, 0, 0, 0, 0, 0xC9, 0xC3]); // call; leave; ret

    let found = recover(&two_sections(Architecture::X64, &code, &rdata));
    assert_eq!(values(&found), ["CreateRemoteThread"]);
    let s = &found[0];
    assert_eq!(s.kind, StackStringKind::StackXmmXor);
    assert_eq!(s.kind.as_str(), "stack_xmm_xor");
    assert_eq!(s.func_addr, Some(TEXT + 4));
    assert_eq!(s.address, TEXT + load_data as u64);
    assert_eq!(
        s.pieces,
        [
            Piece {
                code_span: Span {
                    start: TEXT + load_data as u64,
                    end: TEXT + store_end as u64
                },
                rdata_span: Some(Span {
                    start: RDATA,
                    end: RDATA + 16
                }),
                xor_key: Some(key),
            },
            Piece {
                code_span: Span {
                    start: TEXT + store_end as u64,
                    end: TEXT + tail_end as u64
                },
                rdata_span: None,
                xor_key: None,
            },
        ]
    );
}

#[test]
fn x64_xorps_with_rip_mask_and_multibyte_key() {
    let plain = b"SeDebugPrivilege";
    let mask: Vec<u8> = (0..16u8).map(|i| 0x31 + i * 7).collect();
    let mut rdata: Vec<u8> = plain.iter().zip(&mask).map(|(p, m)| p ^ m).collect();
    rdata.extend_from_slice(&mask);

    let mut code: Vec<u8> = Vec::new();
    code.extend_from_slice(&[0x0F, 0x28, 0x15]); // movaps xmm2, [rip+data]
    code.extend_from_slice(&rip_disp(code.len() + 4, RDATA));
    code.extend_from_slice(&[0x0F, 0x28, 0xDA]); // movaps xmm3, xmm2
    code.extend_from_slice(&[0x0F, 0x57, 0x1D]); // xorps xmm3, [rip+mask]
    code.extend_from_slice(&rip_disp(code.len() + 4, RDATA + 16));
    code.extend_from_slice(&[0x0F, 0x11, 0x5C, 0x24, 0x30]); // movups [rsp+0x30], xmm3
    code.extend_from_slice(&[0xC6, 0x44, 0x24, 0x40, 0x00]); // mov byte [rsp+0x40], 0
    code.push(0xC3);

    let found = recover(&two_sections(Architecture::X64, &code, &rdata));
    assert_eq!(values(&found), ["SeDebugPrivilege"]);
    assert_eq!(found[0].kind, StackStringKind::StackXmmXor);
    assert_eq!(found[0].pieces.len(), 1);
    assert_eq!(found[0].pieces[0].xor_key, None);
    assert_eq!(
        found[0].pieces[0].rdata_span,
        Some(Span {
            start: RDATA,
            end: RDATA + 16
        })
    );
}

#[test]
fn x64_plain_xmm_copy_of_rdata_is_a_static_duplicate() {
    let mut code: Vec<u8> = Vec::new();
    code.extend_from_slice(&[0x0F, 0x10, 0x05]); // movups xmm0, [rip+data]
    code.extend_from_slice(&rip_disp(code.len() + 4, RDATA));
    code.extend_from_slice(&[0x0F, 0x11, 0x44, 0x24, 0x20]); // movups [rsp+0x20], xmm0
    code.push(0xC3);
    let found = recover(&two_sections(Architecture::X64, &code, b"GetProcAddressXX"));
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn x64_stale_xmm_state_expires() {
    let plain = b"CreateRemoteThre";
    let mut rdata: Vec<u8> = plain.iter().map(|b| b ^ 0x11).collect();
    rdata.extend_from_slice(&[0x11; 16]);
    let mut code: Vec<u8> = Vec::new();
    code.extend_from_slice(&[0x66, 0x0F, 0x6F, 0x05]); // movdqa xmm0, [rip+data]
    code.extend_from_slice(&rip_disp(code.len() + 4, RDATA));
    code.extend_from_slice(&[0x66, 0x0F, 0x6F, 0x0D]); // movdqa xmm1, [rip+mask]
    code.extend_from_slice(&rip_disp(code.len() + 4, RDATA + 16));
    // > 4096 bytes of unrelated code (nops) before the XOR and the store.
    code.extend(std::iter::repeat_n(0x90, 5000));
    code.extend_from_slice(&[0x66, 0x0F, 0xEF, 0xC1]); // pxor xmm0, xmm1
    code.extend_from_slice(&[0xF3, 0x0F, 0x7F, 0x45, 0xD0]); // movdqu [rbp-0x30], xmm0
    code.push(0xC3);
    assert!(recover(&two_sections(Architecture::X64, &code, &rdata)).is_empty());
}

#[test]
fn x86_movq_from_absolute_address() {
    // 32-bit: movq xmm0, [disp32]; pxor xmm0, [disp32]; movq [ebp-0x10], xmm0
    let plain = b"cmd.exe ";
    let key = 0x77;
    let mut rdata: Vec<u8> = plain.iter().map(|b| b ^ key).collect();
    rdata.extend_from_slice(&[0; 8]);
    rdata.extend_from_slice(&[key; 16]);
    let rdata_va = RDATA as u32;
    let mask_va = rdata_va + 16;
    let mut code: Vec<u8> = vec![0xF3, 0x0F, 0x7E, 0x05]; // movq xmm0, [abs]
    code.extend_from_slice(&rdata_va.to_le_bytes());
    code.extend_from_slice(&[0x66, 0x0F, 0xEF, 0x05]); // pxor xmm0, [abs]
    code.extend_from_slice(&mask_va.to_le_bytes());
    code.extend_from_slice(&[0x66, 0x0F, 0xD6, 0x45, 0xF0]); // movq [ebp-0x10], xmm0
    code.extend_from_slice(&[0xC7, 0x45, 0xF8, b'/', b'c', 0, 0]); // mov dword [ebp-8], '/c'
    code.push(0xC3);
    let mut image = two_sections(Architecture::X86, &code, &rdata);
    // 32-bit addresses
    image.sections[0].address = TEXT & 0xFFFF_FFFF;
    image.sections[1].address = RDATA & 0xFFFF_FFFF;
    let found = recover(&image);
    assert_eq!(values(&found), ["cmd.exe /c"]);
    assert_eq!(found[0].kind, StackStringKind::StackXmmXor);
    assert_eq!(found[0].pieces[0].xor_key, Some(key));
}

// ---------------------------------------------------------------- AArch64

fn movz(sf: bool, rd: u32, imm: u16, hw: u32) -> u32 {
    (u32::from(sf) << 31)
        | (0b10 << 29)
        | (0b100101 << 23)
        | (hw << 21)
        | (u32::from(imm) << 5)
        | rd
}

fn movk(sf: bool, rd: u32, imm: u16, hw: u32) -> u32 {
    movz(sf, rd, imm, hw) | (0b11 << 29)
}

/// MOVZ + MOVK x3 building `bytes` (little-endian) in an X register.
fn mov64(rd: u32, bytes: &[u8; 8]) -> [u32; 4] {
    let v = u64::from_le_bytes(*bytes);
    let chunk = |i: u32| (v >> (16 * i)) as u16;
    [
        movz(true, rd, chunk(0), 0),
        movk(true, rd, chunk(1), 1),
        movk(true, rd, chunk(2), 2),
        movk(true, rd, chunk(3), 3),
    ]
}

fn mov32(rd: u32, bytes: &[u8; 4]) -> [u32; 2] {
    let v = u32::from_le_bytes(*bytes);
    [
        movz(false, rd, v as u16, 0),
        movk(false, rd, (v >> 16) as u16, 1),
    ]
}

/// STR (unsigned offset); size: 0 byte, 1 half, 2 word, 3 double.
fn str_imm(size: u32, rt: u32, rn: u32, offset: u32) -> u32 {
    (size << 30) | 0x3900_0000 | ((offset >> size) << 10) | (rn << 5) | rt
}

fn stur(size: u32, rt: u32, rn: u32, offset: i32) -> u32 {
    (size << 30) | 0x3800_0000 | (((offset as u32) & 0x1FF) << 12) | (rn << 5) | rt
}

fn stp64(rt: u32, rt2: u32, rn: u32, offset: i32) -> u32 {
    0xA900_0000 | ((((offset / 8) as u32) & 0x7F) << 15) | (rt2 << 10) | (rn << 5) | rt
}

const RET: u32 = 0xD65F_03C0;
const BL: u32 = 0x9400_0000;
const PROLOGUE: [u32; 2] = [
    0xA9BD_7BFD, // stp x29, x30, [sp, #-0x30]!
    0x9100_03FD, // mov x29, sp
];

fn arm_image(words: &[u32]) -> LoadedImage {
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    shellcode(&code, Architecture::AArch64)
}

#[test]
fn aarch64_movz_movk_stp_and_strh() {
    let mut words = vec![RET];
    words.extend(PROLOGUE);
    words.extend(mov64(8, b"cmd.exe "));
    words.extend(mov64(9, b"/c whoam"));
    words.push(stp64(8, 9, 31, 0x10)); // stp x8, x9, [sp, #0x10]
    words.push(movz(false, 10, u16::from(b'i'), 0)); // mov w10, #'i'
    words.push(str_imm(1, 10, 31, 0x20)); // strh w10, [sp, #0x20]
    words.push(BL);
    words.push(RET);
    let found = recover(&arm_image(&words));
    assert_eq!(values(&found), ["cmd.exe /c whoami"]);
    let s = &found[0];
    assert_eq!(s.kind, StackStringKind::Stack);
    assert_eq!(s.func_addr, Some(0x1004));
    assert_eq!(s.address, 0x100C);
    assert_eq!(
        s.pieces,
        [Piece {
            code_span: Span {
                start: 0x100C,
                end: 0x1000 + 4 * 14
            },
            rdata_span: None,
            xor_key: None,
        }]
    );
}

#[test]
fn aarch64_stur_on_frame_pointer_and_str_word() {
    let mut words = PROLOGUE.to_vec();
    words.extend(mov32(11, b"Soft"));
    words.push(stur(2, 11, 29, -0x18)); // stur w11, [x29, #-0x18]
    words.extend(mov32(12, b"ware"));
    words.push(stur(2, 12, 29, -0x14)); // stur w12, [x29, #-0x14]
    words.push(stur(0, 31, 29, -0x10)); // sturb wzr, [x29, #-0x10]
                                        // and a UTF-16LE string through str w (unsigned offset) on sp
    words.extend(mov32(1, &[b'c', 0, b'a', 0]));
    words.push(str_imm(2, 1, 31, 0x40));
    words.extend(mov32(1, &[b'l', 0, b'c', 0]));
    words.push(str_imm(2, 1, 31, 0x44));
    words.extend(mov32(1, &[b'.', 0, b'e', 0]));
    words.push(str_imm(2, 1, 31, 0x48));
    words.extend(mov32(1, &[b'x', 0, b'e', 0]));
    words.push(str_imm(2, 1, 31, 0x4C));
    words.push(str_imm(1, 31, 31, 0x50)); // strh wzr, [sp, #0x50]
    words.push(BL);
    let found = recover(&arm_image(&words));
    let mut got: Vec<(&str, StackStringEncoding)> = found
        .iter()
        .map(|s| (s.value.as_str(), s.encoding))
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            ("Software", StackStringEncoding::Ascii),
            ("calc.exe", StackStringEncoding::Utf16)
        ]
    );
}

#[test]
fn aarch64_sp_adjustment_and_call_break_strings() {
    let mut words = mov64(8, b"Hello Wo").to_vec();
    words.push(str_imm(3, 8, 31, 0x10));
    words.push(0xD100_83FF); // sub sp, sp, #0x20
    words.extend(mov64(8, b"rld!!!!!"));
    words.push(str_imm(3, 8, 31, 0x18));
    // neither half alone is two writes
    assert!(recover(&arm_image(&words)).is_empty());
}

// ---------------------------------------------------------------- noise

fn xorshift(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

#[test]
fn random_bytes_yield_no_strings() {
    for seed in [1u64, 0xDEAD_BEEF, 0x1234_5678_9ABC_DEF0] {
        let noise = xorshift(seed, 1 << 20);
        for arch in [Architecture::X86, Architecture::X64, Architecture::AArch64] {
            let found = recover(&shellcode(&noise, arch));
            assert!(found.is_empty(), "{arch:?} seed {seed:#x}: {found:?}");
        }
    }
}

#[test]
fn printable_text_as_code_yields_no_strings() {
    let text = b"The quick brown fox jumps over the lazy dog. 0123456789 ".repeat(4096);
    for arch in [Architecture::X86, Architecture::X64, Architecture::AArch64] {
        assert!(recover(&shellcode(&text, arch)).is_empty(), "{arch:?}");
    }
}

#[test]
fn caps_bound_the_work_and_never_panic() {
    // a dense field of candidate stores, far more than the caps allow
    let mut code = Vec::new();
    for i in 0..200_000u32 {
        code.extend_from_slice(&[0xC7, 0x45, (i % 64) as u8 * 4, b'a', b'b', b'c', b'd']);
    }
    let limits = Limits {
        max_decode_bytes: 4096,
        max_strings: 3,
        ..Limits::default()
    };
    for arch in [Architecture::X86, Architecture::X64, Architecture::AArch64] {
        let found = recover_with(&shellcode(&code, arch), &limits);
        assert!(found.len() <= 3);
    }
    // truncated instructions at the very end of a section
    for cut in 1..12 {
        let code = [0x66, 0x0F, 0x6F, 0x05, 0, 0, 0, 0, 0xC7, 0x45, 0xE0, b'a'];
        let _ = recover(&shellcode(&code[..cut], Architecture::X64));
        let _ = recover(&shellcode(&code[..cut], Architecture::AArch64));
    }
}
