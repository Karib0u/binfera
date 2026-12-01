use super::{
    image::{Image, Reader},
    slice,
};

pub(crate) struct Imports {
    pub dlls: i32,
    pub total: i32,
    pub flags: u32,
    pub truncated: bool,
}

impl Imports {
    pub fn loader_only(&self) -> bool {
        !self.truncated && self.total < 20 && self.flags & 3 == 3 && self.flags & 12 != 0
    }

    pub fn resource(&self) -> bool {
        self.flags & 0x30 != 0
    }
    pub fn memory(&self) -> bool {
        self.flags & 12 != 0
    }
    pub fn crypto(&self) -> bool {
        self.flags & 0x40 != 0
    }
    pub fn dynamic(&self) -> bool {
        self.flags & 3 == 3
    }
}

pub(crate) fn imports(image: &Image<'_>) -> Imports {
    let mut result = Imports {
        dlls: 0,
        total: 0,
        flags: 0,
        truncated: false,
    };
    let Some(pe) = &image.pe else {
        return result;
    };
    let r = Reader(image.bytes, false);
    let Some(start) = (pe.directories[1].0 != 0)
        .then(|| image.rva_to_offset(pe.directories[1].0))
        .flatten()
    else {
        return result;
    };
    let word = if pe.wide { 8 } else { 4 };
    for dll in 0..96 {
        let start = start + dll * 20;
        let (Some(mut thunk), Some(first)) = (r.u32(start), r.u32(start + 16)) else {
            result.truncated = true;
            return result;
        };
        if first == 0 {
            return result;
        }
        if thunk == 0 {
            thunk = first;
        }
        result.dlls += 1;
        let Some(thunk) = image.rva_to_offset(thunk) else {
            result.truncated = true;
            continue;
        };
        for i in 0..1536 {
            let at = thunk + i * word;
            let value = if pe.wide {
                r.u64(at)
            } else {
                r.u32(at).map(|v| v as u64)
            };
            let Some(value) = value else {
                result.truncated = true;
                break;
            };
            if value == 0 {
                break;
            }
            result.total += 1;
            if result.total == 1536 {
                result.truncated = true;
                return result;
            }
            if value >> (word * 8 - 1) != 0 || value > u32::MAX as u64 {
                continue;
            }
            let Some(at) = image.rva_to_offset(value as usize) else {
                continue;
            };
            let name = slice(image.bytes, at + 2, 48);
            let name = &name[..memchr::memchr(0, name).unwrap_or(name.len())];
            result.flags |= match name {
                b"LoadLibraryA" | b"LoadLibraryW" | b"LoadLibraryExA" | b"LoadLibraryExW" => 1,
                b"GetProcAddress" => 2,
                b"VirtualAlloc" | b"VirtualAllocEx" | b"NtAllocateVirtualMemory" => 4,
                b"VirtualProtect" | b"VirtualProtectEx" | b"NtProtectVirtualMemory" => 8,
                b"FindResourceA" | b"FindResourceW" | b"FindResourceExA" | b"FindResourceExW" => 16,
                b"LoadResource" | b"LockResource" => 32,
                b"CryptDecrypt" | b"BCryptDecrypt" | b"RtlDecompressBuffer" => 64,
                _ => 0,
            };
        }
    }
    result.truncated = true;
    result
}

// Distinguish structured documentation and media from opaque payload data.
pub(crate) fn passive_data(data: &[u8]) -> bool {
    if data.starts_with(b"ITSF") {
        let r = Reader(data, false);
        return matches!(r.u32(4), Some(2 | 3))
            && r.u32(8)
                .is_some_and(|size| (0x58..=data.len()).contains(&size));
    }
    data.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR")
        || matches!(data.get(..6), Some(b"GIF87a" | b"GIF89a"))
        || data.starts_with(b"\xff\xd8\xff\xe0") && data.get(6..11) == Some(b"JFIF\0")
}

fn plausible_inner_pe(data: &[u8]) -> bool {
    if !data.starts_with(b"MZ") || data.len() < 4096 {
        return false;
    }
    let r = Reader(data, false);
    let Some(nt) = r.u32(0x3c).filter(|&n| (64..=8192).contains(&n)) else {
        return false;
    };
    if slice(data, nt, 4) != b"PE\0\0" {
        return false;
    }
    if !matches!(r.u16(nt + 4), Some(0x14c | 0x8664 | 0xaa64 | 0x1c4)) {
        return false;
    }
    let count = r.u16(nt + 6).unwrap_or(0);
    let opt = r.u16(nt + 20).unwrap_or(0);
    if !(1..=64).contains(&count) || opt < 96 || !matches!(r.u16(nt + 24), Some(0x10b | 0x20b)) {
        return false;
    }
    let table = nt + 24 + opt;
    if table + count * 40 > data.len() {
        return false;
    }
    let mut code = false;
    for i in 0..count {
        let offset = table + i * 40;
        let size = r.u32(offset + 16).unwrap_or(0);
        let at = r.u32(offset + 20).unwrap_or(0);
        if size == 0 {
            continue;
        }
        if at < table || at.checked_add(size).is_none_or(|end| end > data.len()) {
            return false;
        }
        code |= size >= 512 && r.u32(offset + 36).is_some_and(|n| n & 0x2000_0000 != 0);
    }
    code
}

pub(crate) struct Resources<'a> {
    pub count: i32,
    pub largest: &'a [u8],
    pub largest_generic: &'a [u8],
    pub largest_generic_id: (usize, usize),
    pub largest_type: usize,
    pub inno_table: &'a [u8],
    pub largest_embedded_pe: usize,
}

pub(crate) fn resources<'a>(image: &Image<'a>) -> Resources<'a> {
    let mut result = Resources {
        count: 0,
        largest: &[],
        largest_generic: &[],
        largest_generic_id: (0, 0),
        largest_type: 0,
        inno_table: &[],
        largest_embedded_pe: 0,
    };
    let Some(pe) = &image.pe else {
        return result;
    };
    let (rva, size) = pe.directories[2];
    let Some(file) = (size >= 16).then(|| image.rva_to_offset(rva)).flatten() else {
        return result;
    };
    let r = Reader(slice(image.bytes, file, size), false);
    let mut directories = [(0usize, 0usize, 0usize, 0u8); 96];
    let mut queued = 1;
    let mut next = 0;
    let mut budget = 384;
    while next < queued && budget > 0 {
        let (dir, root_type, name_id, depth) = directories[next];
        next += 1;
        let count = r.u16(dir + 12).unwrap_or(0) + r.u16(dir + 14).unwrap_or(0);
        for i in 0..count.min(budget) {
            let at = dir + 16 + i * 8;
            let (Some(id), Some(child)) = (r.u32(at), r.u32(at + 4)) else {
                break;
            };
            budget -= 1;
            let kind = if depth == 0 { id } else { root_type };
            let name_id = if depth == 1 { id } else { name_id };
            let offset = child & 0x7fff_ffff;
            if child & 0x8000_0000 != 0 {
                if depth < 2 && queued < directories.len() {
                    directories[queued] = (offset, kind, name_id, depth + 1);
                    queued += 1;
                }
                continue;
            }
            let (Some(rva), Some(size)) = (r.u32(offset), r.u32(offset + 4)) else {
                continue;
            };
            if size == 0 {
                continue;
            }
            let Some(file) = image.rva_to_offset(rva) else {
                continue;
            };
            let data = slice(image.bytes, file, size);
            if data.len() != size {
                continue;
            }
            result.count += 1;
            if kind == 10 && name_id == 11111 {
                result.inno_table = data;
            }
            if data.len() > result.largest.len() {
                result.largest = data;
                result.largest_type = kind;
            }
            // RT_RCDATA and user-defined resource types are useful payload hosts.
            if (kind == 10 || kind > 24) && !passive_data(data) {
                if data.len() > result.largest_generic.len() {
                    result.largest_generic = data;
                    result.largest_generic_id = (kind, name_id);
                }
                if data.len() > result.largest_embedded_pe && plausible_inner_pe(data) {
                    result.largest_embedded_pe = data.len();
                }
            }
        }
    }
    result
}

pub(crate) fn overlay<'a>(image: &Image<'a>) -> (&'a [u8], &'a [u8], bool) {
    let bytes = image.bytes;
    let mut start = image.overlay_offset.min(bytes.len());
    let Some(pe) = &image.pe else {
        return (&bytes[start..], &[], false);
    };
    let r = Reader(bytes, false);
    let nt = r.u32(0x3c).unwrap_or(0);
    // COFF symbol and string tables can be appended after the final section.
    let symbols = r.u32(nt + 12).unwrap_or(0);
    let count = r.u32(nt + 16).unwrap_or(0);
    if symbols >= start && symbols - start <= 16 && count > 0 {
        let table_end = count
            .checked_mul(18)
            .and_then(|n| symbols.checked_add(n))
            .and_then(|strings| {
                let length = r.u32(strings).filter(|&n| n >= 4)?;
                strings.checked_add(length).filter(|&n| n <= bytes.len())
            });
        if let Some(end) = table_end {
            start = end;
        }
    }
    let (cert, size) = pe.directories[4];
    if cert >= start
        && cert - start <= bytes.len() - start
        && size >= 8
        && cert.checked_add(size).is_some_and(|end| end <= bytes.len())
        && r.u32(cert).is_some_and(|n| n >= 8 && n <= size)
        && matches!(r.u16(cert + 4), Some(0x100 | 0x200))
        && matches!(r.u16(cert + 6), Some(1 | 2 | 4))
    {
        (&bytes[start..cert], &bytes[cert + size..], true)
    } else {
        (&bytes[start..], &[], false)
    }
}

pub(crate) fn has_tls_callbacks(image: &Image<'_>) -> bool {
    let Some(pe) = &image.pe else {
        return false;
    };
    let (rva, size) = pe.directories[9];
    let (field, width) = if pe.wide { (24, 8) } else { (12, 4) };
    if size < field + width {
        return false;
    }
    let Some(at) = image.rva_to_offset(rva) else {
        return false;
    };
    let r = Reader(image.bytes, false);
    let read = |offset| {
        if pe.wide {
            r.u64(offset)
        } else {
            r.u32(offset).map(|n| n as u64)
        }
    };
    read(at + field)
        .and_then(|va| va.checked_sub(pe.base))
        .and_then(|rva| usize::try_from(rva).ok())
        .and_then(|rva| image.rva_to_offset(rva))
        .and_then(read)
        .is_some_and(|callback| callback != 0)
}
