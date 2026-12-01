use super::{slice, Format};

pub(crate) const MAX_SECTIONS: usize = 96;
type Directory = (usize, usize);

#[derive(Clone, Copy, Default)]
pub(crate) struct Section<'a> {
    pub name: &'a [u8],
    pub offset: usize,
    pub size: usize,
    pub address: u64,
    pub memory: u64,
    pub execute: bool,
    pub write: bool,
}

impl<'a> Section<'a> {
    pub fn data(self, bytes: &'a [u8]) -> &'a [u8] {
        slice(bytes, self.offset, self.size)
    }

    pub fn contains(self, address: u64) -> bool {
        address >= self.address && address - self.address < self.memory.max(self.size as u64)
    }
}

pub(crate) struct Image<'a> {
    pub bytes: &'a [u8],
    pub format: Format,
    pub sections: Vec<Section<'a>>,
    pub section_count: usize,
    pub entry: Option<u64>,
    pub overlay_offset: usize,
    pub pe: Option<Pe>,
    pub has_symbols: bool,
    pub x86: bool,
    pub macho_crypt: bool,
    pub macho_signature: usize,
}

#[derive(Default)]
pub(crate) struct Pe {
    pub directories: [Directory; 16],
    pub header: usize,
    pub base: u64,
    pub wide: bool,
    pub dll: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Reader<'a>(pub &'a [u8], pub bool);

impl Reader<'_> {
    pub fn u16(self, offset: usize) -> Option<usize> {
        let bytes = self.0.get(offset..)?.get(..2)?.try_into().ok()?;
        Some(if self.1 {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        } as usize)
    }

    pub fn u32(self, offset: usize) -> Option<usize> {
        let bytes = self.0.get(offset..)?.get(..4)?.try_into().ok()?;
        Some(if self.1 {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        } as usize)
    }

    pub fn u64(self, offset: usize) -> Option<u64> {
        let bytes = self.0.get(offset..)?.get(..8)?.try_into().ok()?;
        Some(if self.1 {
            u64::from_be_bytes(bytes)
        } else {
            u64::from_le_bytes(bytes)
        })
    }

    fn word(self, offset: usize, wide: bool) -> Option<u64> {
        if wide {
            self.u64(offset)
        } else {
            Some(self.u32(offset)? as u64)
        }
    }
}

fn name(bytes: &[u8]) -> &[u8] {
    &bytes[..memchr::memchr(0, bytes).unwrap_or(bytes.len())]
}

impl<'a> Image<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        match bytes.get(..4)? {
            b if b.starts_with(b"MZ") => Self::parse_pe(bytes),
            b"\x7fELF" => Self::parse_elf(bytes),
            _ => Self::parse_macho(bytes),
        }
    }

    fn new(bytes: &'a [u8], format: Format, section_count: usize) -> Self {
        Self {
            bytes,
            format,
            sections: Vec::with_capacity(section_count.min(MAX_SECTIONS)),
            section_count,
            entry: None,
            overlay_offset: 0,
            pe: None,
            has_symbols: false,
            x86: false,
            macho_crypt: false,
            macho_signature: 0,
        }
    }

    pub fn rva_to_offset(&self, address: usize) -> Option<usize> {
        self.sections
            .iter()
            .find_map(|section| {
                let relative = (address as u64).checked_sub(section.address)?;
                if relative >= section.size as u64 {
                    return None;
                }
                let offset = section.offset.checked_add(relative as usize)?;
                (offset < self.bytes.len()).then_some(offset)
            })
            .or_else(|| {
                let pe = self.pe.as_ref()?;
                (address < pe.header && address < self.bytes.len()).then_some(address)
            })
    }

    fn parse_pe(bytes: &'a [u8]) -> Option<Self> {
        let r = Reader(bytes, false);
        let nt = r.u32(0x3c)?;
        let signature = bytes.get(nt..)?.get(..24)?;
        if !signature.starts_with(b"PE\0\0") {
            return None;
        }
        let count = r.u16(nt + 6)?;
        let opt_size = r.u16(nt + 20)?;
        let opt = nt + 24;
        let table = opt.checked_add(opt_size)?;
        let end = table.checked_add(count * 40)?;
        if bytes.len() < end || count == 0 {
            return None;
        }
        let optional = Reader(bytes.get(opt..table)?, false);
        let wide = match optional.u16(0)? {
            0x20b => true,
            0x10b => false,
            _ => return None,
        };
        let mut pe = Pe {
            header: optional.u32(60)?.max(end).min(bytes.len()),
            base: optional.word(if wide { 24 } else { 28 }, wide)?,
            wide,
            dll: r.u16(nt + 22)? & 0x2000 != 0,
            ..Pe::default()
        };
        let dir_start = if wide { 112 } else { 96 };
        let dir_count = optional.u32(dir_start - 4)?;
        for (i, slot) in pe.directories.iter_mut().take(dir_count).enumerate() {
            let offset = dir_start + i * 8;
            *slot = (
                optional.u32(offset).unwrap_or(0),
                optional.u32(offset + 4).unwrap_or(0),
            );
        }
        let mut image = Self::new(bytes, Format::Pe, count);
        let entry = optional.u32(16)? as u64;
        image.entry = (entry != 0).then_some(entry);
        image.x86 = matches!(r.u16(nt + 4)?, 0x14c | 0x8664);
        image.has_symbols = r.u32(nt + 12)? != 0;
        image.overlay_offset = pe.header;
        for i in 0..count.min(MAX_SECTIONS) {
            let offset = table + i * 40;
            let file = r.u32(offset + 20)?;
            let raw = r.u32(offset + 16)?;
            let size = raw.min(bytes.len().saturating_sub(file));
            let flags = r.u32(offset + 36)?;
            if size > 0 {
                image.overlay_offset = image.overlay_offset.max(file + size);
            }
            image.sections.push(Section {
                name: name(&bytes[offset..offset + 8]),
                offset: file,
                size,
                address: r.u32(offset + 12)? as u64,
                memory: r.u32(offset + 8)? as u64,
                execute: flags & 0x2000_0000 != 0,
                write: flags & 0x8000_0000 != 0,
            });
        }
        // A truncated section table cannot establish where an overlay begins.
        if count > MAX_SECTIONS {
            image.overlay_offset = bytes.len();
        }
        image.pe = Some(pe);
        Some(image)
    }

    fn parse_elf(bytes: &'a [u8]) -> Option<Self> {
        let wide = match *bytes.get(4)? {
            1 => false,
            2 => true,
            _ => return None,
        };
        let r = Reader(
            bytes,
            match *bytes.get(5)? {
                1 => false,
                2 => true,
                _ => return None,
            },
        );
        let word = if wide { 8 } else { 4 };
        let ph = usize::try_from(r.word(24 + word, wide)?).ok()?;
        let sh = usize::try_from(r.word(24 + 2 * word, wide)?).ok()?;
        let tail = 28 + 3 * word;
        let ph_size = r.u16(tail + 2)?;
        let ph_count = r.u16(tail + 4)?;
        let sh_size = r.u16(tail + 6)?;
        let mut sh_count = r.u16(tail + 8)?;
        let mut names_idx = r.u16(tail + 10)?;
        let sh_valid = sh > 0 && sh_size >= if wide { 64 } else { 40 };
        let sh_field = |index: usize, relative: usize| {
            r.word(
                sh.checked_add(index.checked_mul(sh_size)?)?
                    .checked_add(relative)?,
                wide,
            )
        };
        if sh_valid && sh_count == 0 {
            sh_count = usize::try_from(sh_field(0, 8 + 3 * word)?).ok()?;
        }
        if sh_valid && names_idx == 0xffff {
            names_idx = r.u32(sh.checked_add(8 + 4 * word)?)?;
        }
        let mut image = Self::new(bytes, Format::Elf, sh_count.saturating_sub(1));
        let entry = r.word(24, wide)?;
        image.entry = (entry != 0).then_some(entry);
        image.x86 = matches!(r.u16(18)?, 3 | 62);
        if sh_valid {
            let names = match (
                sh_field(names_idx, 8 + 2 * word),
                sh_field(names_idx, 8 + 3 * word),
            ) {
                (Some(off), Some(size)) if names_idx < sh_count => {
                    slice(bytes, off as usize, size as usize)
                }
                _ => &[],
            };
            for i in 1..sh_count.min(MAX_SECTIONS + 1) {
                let Some(off) = sh.checked_add(i * sh_size) else {
                    break;
                };
                let Some(header) = bytes.get(off..).and_then(|b| b.get(..sh_size)) else {
                    break;
                };
                let s = Reader(header, r.1);
                let kind = s.u32(4)?;
                image.has_symbols |= kind == 2;
                let flags = s.word(8, wide)?;
                if flags & 2 == 0 {
                    continue;
                }
                let file = usize::try_from(s.word(8 + 2 * word, wide)?).ok()?;
                let memory = s.word(8 + 3 * word, wide)?;
                let raw = usize::try_from(memory).ok()?;
                image.sections.push(Section {
                    name: name(names.get(s.u32(0)?..).unwrap_or_default()),
                    offset: file,
                    size: if kind == 8 {
                        0
                    } else {
                        raw.min(bytes.len().saturating_sub(file))
                    },
                    address: s.word(8 + word, wide)?,
                    memory,
                    execute: flags & 4 != 0,
                    write: flags & 1 != 0,
                });
            }
        }
        if !image.sections.iter().any(|s| s.execute) && ph_size >= if wide { 56 } else { 32 } {
            image.sections.clear();
            image.section_count = ph_count;
            for i in 0..ph_count.min(MAX_SECTIONS) {
                let Some(off) = ph.checked_add(i * ph_size) else {
                    break;
                };
                let Some(header) = bytes.get(off..).and_then(|b| b.get(..ph_size)) else {
                    break;
                };
                let p = Reader(header, r.1);
                if p.u32(0)? != 1 {
                    continue;
                }
                let flags = p.u32(if wide { 4 } else { 24 })?;
                let base = if wide { 8 } else { 4 };
                let file = usize::try_from(p.word(base, wide)?).ok()?;
                image.sections.push(Section {
                    name: b"",
                    offset: file,
                    size: usize::try_from(p.word(base + 3 * word, wide)?)
                        .ok()?
                        .min(bytes.len().saturating_sub(file)),
                    address: p.word(base + word, wide)?,
                    memory: p.word(base + 4 * word, wide)?,
                    execute: flags & 1 != 0,
                    write: flags & 2 != 0,
                });
            }
        }
        if image.sections.is_empty() {
            return None;
        }
        let mapped_end = image
            .sections
            .iter()
            .filter(|s| s.size > 0)
            .map(|s| s.offset + s.size)
            .max()
            .unwrap_or(0);
        // A section table and its non-allocated sections are legitimate file data.
        image.overlay_offset = if sh_valid && sh_count > 0 {
            bytes.len()
        } else {
            mapped_end
        };
        Some(image)
    }

    fn parse_macho(mut bytes: &'a [u8]) -> Option<Self> {
        if matches!(
            bytes.get(..4)?,
            b"\xca\xfe\xba\xbe" | b"\xca\xfe\xba\xbf" | b"\xbe\xba\xfe\xca" | b"\xbf\xba\xfe\xca"
        ) {
            let fat = Reader(bytes, bytes[0] == 0xca);
            let wide = matches!(bytes[3], 0xbf) || bytes[0] == 0xbf;
            let stride = if wide { 32 } else { 20 };
            let mut selected = None;
            for i in 0..fat.u32(4)?.min(32) {
                let at = 8 + i * stride;
                if !matches!(fat.u32(at)?, 7 | 12 | 0x01000007 | 0x0100000c) {
                    continue;
                }
                let offset = usize::try_from(fat.word(at + 8, wide)?).ok()?;
                let size =
                    usize::try_from(fat.word(at + if wide { 16 } else { 12 }, wide)?).ok()?;
                let candidate = bytes.get(offset..)?.get(..size)?;
                if selected.is_none() || matches!(fat.u32(at)?, 0x01000007 | 0x0100000c) {
                    selected = Some(candidate);
                }
                if matches!(fat.u32(at)?, 0x01000007 | 0x0100000c) {
                    break;
                }
            }
            bytes = selected?;
        }
        let (big, wide) = match bytes.get(..4)? {
            b"\xfe\xed\xfa\xce" => (true, false),
            b"\xce\xfa\xed\xfe" => (false, false),
            b"\xfe\xed\xfa\xcf" => (true, true),
            b"\xcf\xfa\xed\xfe" => (false, true),
            _ => return None,
        };
        let r = Reader(bytes, big);
        let mut image = Self::new(bytes, Format::Macho, 24);
        image.section_count = 0;
        image.x86 = matches!(r.u32(4)?, 7 | 0x01000007);
        let mut at = if wide { 32usize } else { 28 };
        let limit = at.checked_add(r.u32(20)?)?;
        if limit > bytes.len() {
            return None;
        }
        let mut entry_file = None;
        let mut text_segment = None;
        for _ in 0..r.u32(16)?.min(256) {
            let command = r.u32(at)?;
            let size = r.u32(at + 4)?;
            let end = at.checked_add(size)?;
            if size < 8 || end > limit {
                return None;
            }
            let c = Reader(&bytes[at..end], big);
            match command {
                1 | 0x19 => {
                    let is64 = command == 0x19;
                    let word = if is64 { 8 } else { 4 };
                    let start = if is64 { 72 } else { 56 };
                    let stride = if is64 { 80 } else { 68 };
                    let count = c.u32(32 + 4 * word)?;
                    if count > size.saturating_sub(start) / stride {
                        return None;
                    }
                    image.section_count += count;
                    let seg_name = name(c.0.get(8..24)?);
                    let prot = c.u32(28 + 4 * word)?;
                    if seg_name == b"__TEXT" {
                        text_segment = Some((c.word(24, is64)?, c.word(24 + 2 * word, is64)?));
                    }
                    for i in 0..count.min(MAX_SECTIONS - image.sections.len()) {
                        let head = start + i * stride;
                        let s = Reader(&c.0[head..head + stride], big);
                        let sect_name = name(&s.0[..16]);
                        let flags = s.u32(48 + 2 * word)?;
                        let raw = s.word(32 + word, is64)?;
                        let file = s.u32(32 + 2 * word)?;
                        image.sections.push(Section {
                            name: sect_name,
                            offset: file,
                            size: if matches!(flags & 255, 1 | 12 | 18) {
                                0
                            } else {
                                usize::try_from(raw)
                                    .ok()?
                                    .min(bytes.len().saturating_sub(file))
                            },
                            address: s.word(32, is64)?,
                            memory: raw,
                            execute: sect_name == b"__text" || flags & 0x8000_0400 != 0,
                            write: prot & 2 != 0,
                        });
                    }
                }
                0x8000_0028 => entry_file = c.u64(8),
                0x1d => image.macho_signature = c.u32(8)?,
                0x21 | 0x2c => image.macho_crypt |= c.u32(16)? != 0,
                2 => image.has_symbols |= c.u32(12)? != 0,
                _ => {}
            }
            at = end;
        }
        if let (Some(file), Some((address, segment_file))) = (entry_file, text_segment) {
            image.entry = file
                .checked_sub(segment_file)
                .and_then(|delta| address.checked_add(delta));
        }
        if image.sections.is_empty() {
            return None;
        }
        image.overlay_offset = bytes.len();
        Some(image)
    }
}
