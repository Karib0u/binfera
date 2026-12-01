use super::{
    image::{Image, Reader},
    slice, Format,
};
use memchr::memmem;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Signature {
    #[default]
    None,
    Upx,
    Aspack,
    Mpress,
    Petite,
    Nspack,
    PeCompact,
    Themida,
    WinLicense,
    VmProtect,
    Enigma,
    Rlpack,
    Mew,
    Fsg,
    Kkrunchy,
    SimplePack,
    Yoda,
    Nsis,
    Inno,
    Sfx7z,
    SfxRar,
    SfxZip,
    PyInstaller,
    AutoIt,
}

impl Signature {
    pub fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::None => return None,
            Self::Upx => "UPX",
            Self::Aspack => "ASPack",
            Self::Mpress => "MPRESS",
            Self::Petite => "Petite",
            Self::Nspack => "NsPack",
            Self::PeCompact => "PECompact",
            Self::Themida => "Themida",
            Self::WinLicense => "WinLicense",
            Self::VmProtect => "VMProtect",
            Self::Enigma => "Enigma Protector",
            Self::Rlpack => "RLPack",
            Self::Mew => "MEW",
            Self::Fsg => "FSG",
            Self::Kkrunchy => "kkrunchy",
            Self::SimplePack => "Simple Pack",
            Self::Yoda => "yoda's Crypter",
            Self::Nsis => "NSIS",
            Self::Inno => "Inno",
            Self::Sfx7z => "7z SFX",
            Self::SfxRar => "RAR SFX",
            Self::SfxZip => "ZIP SFX",
            Self::PyInstaller => "PyInstaller",
            Self::AutoIt => "AutoIt",
        })
    }

    pub fn bundler(self) -> bool {
        self as u8 >= Self::Nsis as u8
    }
}

fn starts(name: &[u8], prefix: &[u8]) -> bool {
    name.get(..prefix.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
}

pub(crate) fn packer(image: &Image<'_>, dense: bool) -> Signature {
    use Signature::*;
    let sections = &image.sections;
    let has = |prefix| sections.iter().any(|s| starts(s.name, prefix));
    if has(&b"upx0"[..]) && has(&b"upx1"[..]) {
        return Upx;
    }
    if image.format != Format::Macho
        && memmem::find(slice(image.bytes, 0, 4096), b"UPX!").is_some()
        && (dense || has(&b"upx"[..]))
    {
        return Upx;
    }
    if has(&b"mpress1"[..]) && has(&b"mpress2"[..]) || has(&b".mpress"[..]) && dense {
        return Mpress;
    }
    if has(&b".aspack"[..]) && (has(&b".adata"[..]) || dense) {
        return Aspack;
    }
    for (prefix, signature) in [
        (&b".petite"[..], Petite),
        (b".nsp", Nspack),
        (b"pec2", PeCompact),
        (b"pecompact", PeCompact),
        (b".themida", Themida),
        (b".winlice", WinLicense),
        (b".vmp", VmProtect),
        (b".enigma", Enigma),
        (b".rlpack", Rlpack),
        (b".mew", Mew),
        (b"fsg!", Fsg),
        (b".kkrunch", Kkrunchy),
        (b".spack", SimplePack),
        (b".y0da", Yoda),
    ] {
        if dense && has(prefix) {
            return signature;
        }
    }
    None
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

const PYI_MAGIC: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";

fn pyi(bytes: &[u8], tail: &[u8]) -> bool {
    let Some(position) = memmem::rfind(tail, PYI_MAGIC) else {
        return false;
    };
    let pos = tail.as_ptr() as usize - bytes.as_ptr() as usize + position;
    let r = Reader(bytes, true);
    let (Some(pkg), Some(toc), Some(size), Some(version)) = (
        r.u32(pos + 8),
        r.u32(pos + 12),
        r.u32(pos + 16),
        r.u32(pos + 20),
    ) else {
        return false;
    };
    if !(20..=399).contains(&version) || toc == 0 || size < 18 {
        return false;
    }
    [88usize, 24].into_iter().any(|cookie| {
        let Some(end) = pos.checked_add(cookie).filter(|&end| end <= bytes.len()) else {
            return false;
        };
        let Some(start) = end.checked_sub(pkg).filter(|&start| start > 0) else {
            return false;
        };
        let Some(at) = start
            .checked_add(toc)
            .filter(|&at| at.checked_add(size) == Some(pos))
        else {
            return false;
        };
        let first = r.u32(at).unwrap_or(0);
        (18..=size).contains(&first) && bytes.get(at + 17).is_some_and(|&n| n.is_ascii_alphabetic())
    })
}

pub(crate) fn bundler(
    image: &Image<'_>,
    before: &[u8],
    after: &[u8],
    resource: &[u8],
    inno_table: &[u8],
) -> Signature {
    use Signature::*;
    let bytes = image.bytes;
    let pe = image.format == Format::Pe;
    let strip_end = image.macho_signature;
    let unsigned = if strip_end > 0 {
        bytes.get(..strip_end).unwrap_or(bytes)
    } else {
        bytes
    };
    for end in [after, before, unsigned] {
        let tail = &end[end.len().saturating_sub(16 * 1024)..];
        if pyi(bytes, tail) {
            return PyInstaller;
        }
    }
    if !pe {
        return None;
    }
    if inno_table.starts_with(b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a") {
        let table = Reader(inno_table, false);
        if table.u32(12) == Some(2)
            && table.u64(16).is_some_and(|size| size <= bytes.len() as u64)
            && inno_table
                .get(..60)
                .is_some_and(|data| table.u32(60) == Some(crc32(data) as usize))
            && table
                .u64(40)
                .and_then(|at| usize::try_from(at).ok())
                .is_some_and(|at| slice(bytes, at, 64).starts_with(b"Inno Setup Setup Data ("))
        {
            return Inno;
        }
    }
    for overlay in [before, after] {
        let head = slice(overlay, 0, 16 * 1024);
        if let Some(at) = memmem::find(head, b"\xef\xbe\xad\xdeNullsoftInst").filter(|&n| n >= 4) {
            let r = Reader(overlay, false);
            let length = r.u32(at + 20).unwrap_or(0);
            if r.u32(at + 16).unwrap_or(0) >= 32
                && length >= 28
                && length <= overlay.len() - (at - 4)
            {
                return Nsis;
            }
        }
        let tail = &overlay[overlay.len().saturating_sub(16 * 1024)..];
        if memmem::find(head, b"Inno Setup Setup Data (").is_some()
            || memmem::find(tail, b"Inno Setup Setup Data (").is_some()
        {
            return Inno;
        }
        if let Some(at) = memmem::find(head, b"7z\xbc\xaf\x27\x1c") {
            let r = Reader(overlay, false);
            let valid = overlay.get(at + 12..at + 32).is_some_and(|header| {
                let (Some(offset), Some(size)) = (r.u64(at + 12), r.u64(at + 20)) else {
                    return false;
                };
                r.u32(at + 8) == Some(crc32(header) as usize)
                    && size > 0
                    && offset
                        .checked_add(size)
                        .is_some_and(|n| n <= (overlay.len() - at - 32) as u64)
            });
            if valid {
                return Sfx7z;
            }
        }
        if memmem::find(head, b"Rar!\x1a\x07\x00").is_some_and(|at| head.get(at + 9) == Some(&0x73))
            || memmem::find(head, b"Rar!\x1a\x07\x01\x00")
                .is_some_and(|at| head.get(at + 13) == Some(&1))
        {
            return SfxRar;
        }
        if let (Some(local), Some(eocd)) = (
            memmem::find(head, b"PK\x03\x04"),
            memmem::rfind(tail, b"PK\x05\x06"),
        ) {
            let r = Reader(overlay, false);
            let eocd = overlay.len() - tail.len() + eocd;
            let offset = r.u32(eocd + 16).unwrap_or(usize::MAX);
            let central = [
                offset,
                offset.saturating_add(local),
                offset.saturating_sub(bytes.len() - overlay.len()),
            ];
            if r.u16(eocd + 10).unwrap_or(0) > 0
                && central
                    .into_iter()
                    .any(|at| at < eocd && slice(overlay, at, 4) == b"PK\x01\x02")
            {
                return SfxZip;
            }
        }
    }
    // Both the compiled script envelope and its version tag must be present.
    for region in [before, after, resource] {
        let head = slice(region, 0, 4096);
        if memmem::find(
            head,
            b"\xa3\x48\x4b\xbe\x98\x6c\x4a\xa9\x99\x4c\x53\x0a\x86\xd6\x48\x7d",
        )
        .is_some_and(|at| matches!(head.get(at + 16..at + 24), Some(b"AU3!EA06" | b"AU3!EA05")))
        {
            return AutoIt;
        }
    }
    None
}

pub(crate) fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    memmem::find(bytes, needle).is_some()
}

pub(crate) fn go_pclntab(bytes: &[u8]) -> bool {
    // The magic alone can occur in a byte table. Check minLC, ptrSize and nfunc.
    for i in memchr::memchr_iter(0xff, bytes).take(2048) {
        let Some(header) = bytes.get(i..i + 16) else {
            continue;
        };
        let (big, quantum, word) = match header[..8] {
            [0xf0 | 0xf1 | 0xfa | 0xfb, 255, 255, 255, 0, 0, q, w] => (false, q, w),
            [255, 255, 255, 0xf0 | 0xf1 | 0xfa | 0xfb, 0, 0, q, w] => (true, q, w),
            _ => continue,
        };
        if !matches!(quantum, 1 | 2 | 4) || !matches!(word, 4 | 8) {
            continue;
        }
        let r = Reader(header, big);
        let functions = if word == 8 {
            r.u64(8)
        } else {
            r.u32(8).map(|n| n as u64)
        };
        if functions.is_some_and(|n| (1..=4_000_000).contains(&n)) {
            return true;
        }
    }
    false
}
