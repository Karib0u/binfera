use super::pack::{Constant, Context, Pack, Profile, Width, POSIX, WINDOWS};

const FIXTURE: &[u8] = include_bytes!("fixture.pack");

fn constant(address: u64, value: u64, width: Width) -> Constant {
    Constant {
        address,
        value,
        width,
    }
}

pub(super) fn verify() -> Result<usize, &'static str> {
    use Width::{Bits32, Bits64};
    let pack = Pack::open(FIXTURE).map_err(|_| "fixture pack open")?;
    pack.validate().map_err(|_| "fixture pack validate")?;
    let vectors = [
        (
            "crc32c/exact",
            0x49a5c95b,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "VirtualAlloc",
        ),
        (
            "rol7-xor-carberp/exact",
            0x723eb0d5,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "CloseHandle",
        ),
        (
            "lockbit3-ror13-dll-seeded",
            0x83e0511d,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "FindFirstFileExW",
        ),
        (
            "murmur2-32-s9747b28c/exact",
            0xd13a3b16,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "VirtualAlloc",
        ),
        (
            "murmur2-64-s00000001/exact",
            0x7fb2bda6cccd0290,
            Bits64,
            WINDOWS,
            "kernel32.dll",
            "VirtualAlloc",
        ),
        (
            "murmur3-32-s00000001/exact",
            0x98f63265,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "VirtualAlloc",
        ),
        (
            "murmur3-64-s9747b28c/exact",
            0x8dd70940309c18f1,
            Bits64,
            WINDOWS,
            "kernel32.dll",
            "VirtualAlloc",
        ),
        (
            "ror13/exact",
            0x91afca54,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "VirtualAlloc",
        ),
        (
            "sdbm/exact",
            0x39d1a64a,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "VirtualAlloc",
        ),
        (
            "crc32/exact",
            0x09ce0d4a,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "VirtualAlloc",
        ),
        (
            "crc32/exact-nul",
            0x86aa8709,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "GetSystemInfo",
        ),
        (
            "qakbot-crc32-xor-218fe95b",
            0x0e8f3f6a4,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "GetProcAddress",
        ),
        (
            "block-api-ror13-legacy",
            0x0726774c,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "LoadLibraryA",
        ),
        (
            "djb2-add/exact",
            0x382c0f97,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "VirtualAlloc",
        ),
        (
            "fnv1-32/exact",
            0xc143c5b9,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "VirtualAlloc",
        ),
        (
            "fnv1a-64/exact",
            0xfa55e32c9d72a921,
            Bits64,
            WINDOWS,
            "kernel32.dll",
            "VirtualAlloc",
        ),
        (
            "sha256-first32-le/exact",
            0xc137bd02,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "VirtualAlloc",
        ),
        (
            "md5-first32-be/exact",
            0xa0a81327,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "VirtualAlloc",
        ),
        (
            "adler32/exact",
            0x1f7004d3,
            Bits32,
            WINDOWS,
            "kernel32.dll",
            "VirtualAlloc",
        ),
        (
            "elf-sysv-pjw/exact",
            0x07383353,
            Bits32,
            POSIX,
            "libc.so.6",
            "malloc",
        ),
        (
            "fnv1a-64/exact",
            0xd9c0619da0f59bad,
            Bits64,
            POSIX,
            "libc.so.6",
            "malloc",
        ),
    ];
    for &(label, value, width, platform, module, name) in &vectors {
        let v = pack.variant_named(label).ok_or(label)?;
        let hit = pack
            .candidate(
                Profile {
                    variant: v.id,
                    xor: 0,
                },
                constant(0, value, width),
                platform,
                Some(module),
            )
            .ok_or(label)?;
        if hit.api.name != name || hit.api.module != module {
            return Err(label);
        }
    }

    let pw = [
        constant(0x10, 0x91afca54, Bits32),
        constant(0x14, 0x7946c61b, Bits32),
        constant(0x18, 0x7c0dfcaa, Bits32),
    ];
    for count in [1, 2] {
        if pack
            .resolve(&pw[..count], WINDOWS, None, Context::Function)
            .is_some()
        {
            return Err("unqualified isolated or two-hit function");
        }
    }
    let duplicate = [pw[0], constant(0x20, pw[0].value, Bits32), pw[1]];
    if pack
        .resolve(&duplicate, WINDOWS, None, Context::Function)
        .is_some()
    {
        return Err("duplicates cannot count as distinct API names");
    }
    let strong = pack
        .resolve(&pw[..2], WINDOWS, None, Context::ExportParser)
        .ok_or("parser threshold")?;
    if strong.variant != "ror13/exact" || strong.core_support != 2 {
        return Err("parser support");
    }
    let gate = pack
        .resolve(&pw, WINDOWS, None, Context::Function)
        .ok_or("function threshold")?;
    if gate.core_support != 3
        || gate.annotations.len() != 3
        || gate.annotations[0].api.module != "kernel32.dll"
        || gate.annotations[0].module_alternatives != ["kernelbase.dll"]
    {
        return Err("alias priority and alternatives");
    }
    let switched = pack.resolve(&pw, WINDOWS, Some("kernelbase.dll"), Context::ExportParser);
    if switched.is_some() {
        return Err("module filter must reduce support");
    }
    let mixed = [pw[0], pw[1], constant(0x18, 0xc97c1fff, Bits32)];
    if pack
        .resolve(&mixed, WINDOWS, None, Context::Function)
        .is_some()
    {
        return Err("mixed algorithms must not pool support");
    }

    let posix = [
        constant(1, 0xd9c0619da0f59bad, Bits64),
        constant(2, 0x7f625478d788e11b, Bits64),
        constant(3, 0xfe81b4a2bc80ceae, Bits64),
    ];
    if pack
        .resolve(&posix, WINDOWS, None, Context::Table)
        .is_some()
        || pack
            .resolve(&posix, POSIX, Some("libc.so.6"), Context::Table)
            .is_none_or(|r| r.variant != "fnv1a-64/exact" || r.core_support != 3)
    {
        return Err("64-bit platform gate");
    }

    let xor = 0x6a2b3c4d;
    let masked = [0x39d1a64a, 0x0b23cae4, 0x80e96588, 0xdf2bbbec];
    let masked: Vec<_> = masked
        .into_iter()
        .enumerate()
        .map(|(i, value)| constant(i as u64, u64::from(value ^ xor), Bits32))
        .collect();
    let profile = Profile {
        variant: pack.variant_named("sdbm/exact").ok_or("SDBM profile")?.id,
        xor,
    };
    if pack
        .resolve_profiles(
            &masked[..3],
            WINDOWS,
            None,
            Context::ExportParser,
            [profile],
        )
        .is_some()
        || pack
            .resolve_profiles(&masked, WINDOWS, None, Context::ExportParser, [profile])
            .is_none_or(|r| r.core_support != 4 || r.annotations.len() != 4)
    {
        return Err("witnessed XOR requires four core APIs");
    }

    let collision = pack
        .variant_named("loselose/exact")
        .ok_or("LoseLose profile")?;
    if pack.candidates(collision, 131).count() != 2
        || pack
            .candidate(
                Profile {
                    variant: collision.id,
                    xor: 0,
                },
                constant(0, 131, Bits32),
                WINDOWS,
                None,
            )
            .is_some()
    {
        return Err("same-tier collision");
    }
    for end in [0, 7, 31, 32, FIXTURE.len() - 1] {
        if Pack::open(&FIXTURE[..end]).is_ok() {
            return Err("truncated pack");
        }
    }
    let mut malformed = FIXTURE.to_vec();
    let end = malformed.len();
    malformed[end - 1] = 0xff;
    if Pack::open(&malformed)
        .ok()
        .is_none_or(|p| p.validate().is_ok())
    {
        return Err("out-of-range API ID");
    }
    Ok(vectors.len() + 10)
}

#[test]
fn shared_native_and_wasm_vectors() {
    assert_eq!(verify(), Ok(31));
}

#[test]
fn baked_xor_variants_still_require_four_apis() -> Result<(), &'static str> {
    let pack = Pack::open(FIXTURE).map_err(|_| "fixture pack open")?;
    let variant = pack
        .variant_named("qakbot-crc32-xor-218fe95b")
        .ok_or("QakBot profile")?;
    assert_eq!(variant.fixed_xor(), Some(0x218fe95b));
    let profile = Profile {
        variant: variant.id,
        xor: 0,
    };
    let constants = [0x2841e411, 0x31898674, 0xe8f3f6a4, 0x1e4e54d6]
        .into_iter()
        .enumerate()
        .map(|(i, value)| constant(i as u64, value, Width::Bits32))
        .collect::<Vec<_>>();
    assert!(pack
        .resolve_profiles(
            &constants[..3],
            WINDOWS,
            None,
            Context::ExportParser,
            [profile]
        )
        .is_none());
    assert_eq!(
        pack.resolve_profiles(&constants, WINDOWS, None, Context::ExportParser, [profile])
            .map(|r| r.core_support),
        Some(4)
    );
    Ok(())
}
