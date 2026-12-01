use super::{
    image::{Image, Section},
    pe, signatures, slice, Format, Signature,
};

#[derive(Clone, Copy)]
#[repr(usize)]
pub(super) enum Feature {
    Pe,
    Elf,
    LogSize,
    Sections,
    Executable,
    Rwx,
    EmptyVirtual,
    EmptyExecutable,
    EmptyExecutableRatio,
    ExecMaxEntropy,
    ExecMeanEntropy,
    DataMaxEntropy,
    VirtualRawRatio,
    EpIndex,
    EpSectionEntropy,
    EpWx,
    EpExecutable,
    EpEntropy256,
    EpEntropy1024,
    EpDistinct,
    EpZero,
    EpMode,
    EpPosition,
    ProloguesPerMib,
    ExecRatio,
    NonStandard,
    EpNonStandard,
    TextEntropy,
    TextSize,
    Imports,
    Dlls,
    ImportsPer100KiB,
    LoaderOnly,
    ImportMemory,
    ImportResource,
    ImportCrypto,
    ImportDynamic,
    ImportTruncated,
    OverlayLogSize,
    OverlayRatio,
    OverlayEntropy,
    Resources,
    ResourceLogSize,
    ResourceRatio,
    ResourceEntropy,
    ResourceType,
    GenericResourceRatio,
    GenericResourceEntropy,
    DenseDataRatio,
    DenseSpanRatio,
    DenseSpanEntropy,
    DenseSpanLogSize,
    Go,
    Rust,
    Clr,
    Rich,
    TlsCallbacks,
    Debug,
    Signed,
    Dll,
    Symbols,
    MachCrypt,
    EmbeddedPeRatio,
    Count,
}

pub(super) const FEATURE_COUNT: usize = Feature::Count as usize;

#[derive(Clone, Debug)]
pub(super) struct Features<'a> {
    pub dense_location: Option<DenseLocation<'a>>,
    pub values: [i32; FEATURE_COUNT],
    pub signature: Signature,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum DenseLocation<'a> {
    Overlay,
    Resource { kind: usize, id: usize },
    Section(&'a [u8]),
}

impl<'a> Features<'a> {
    pub fn from_bytes(bytes: &'a [u8]) -> Option<Self> {
        Some(extract(&Image::parse(bytes)?))
    }

    pub fn value(&self, feature: Feature) -> i32 {
        self.values[feature as usize]
    }
}

fn fraction(count: u64, total: u64) -> i32 {
    (count.saturating_mul(1000) / total.max(1)).min(1_000_000) as i32
}

// Integer log2 in Q12, using a normalized mantissa and linear interpolation.
fn log2(n: u64) -> i32 {
    if n <= 1 {
        return 0;
    }
    let exponent = 63 - n.leading_zeros();
    let normalized = n << (63 - exponent);
    let index = ((normalized >> 55) & 255) as usize;
    let fraction = ((normalized >> 47) & 255) as i32;
    let low = LOG2[index];
    (exponent as i32) * 4096 + low + (((LOG2[index + 1] - low) * fraction) >> 8)
}

include!("log_table.rs");

#[derive(Default)]
struct Profile {
    entropy: i32,
    distinct: i32,
    zero: i32,
    mode: i32,
    prologues: usize,
    sampled: usize,
}

fn profile(bytes: &[u8], prologues: bool, blocks: usize) -> Profile {
    if bytes.is_empty() || blocks == 0 {
        return Profile::default();
    }
    const BLOCK: usize = 512;
    let mut counts = [0u32; 256];
    let mut sampled = 0;
    let mut hits = 0;
    let mut add = |region: &[u8]| {
        for &byte in region {
            counts[byte as usize] += 1;
        }
        sampled += region.len();
        if prologues {
            hits += memchr::memchr_iter(0x55, region)
                .filter(|&i| {
                    let tail = &region[i + 1..];
                    tail.starts_with(b"\x8b\xec")
                        || tail.starts_with(b"\x89\xe5")
                        || tail.starts_with(b"\x48\x89\xe5")
                })
                .count();
        }
    };
    if bytes.len() <= blocks * BLOCK {
        add(bytes);
    } else {
        for i in 0..blocks {
            let at = (bytes.len() - BLOCK) as u64 * i as u64 / (blocks - 1).max(1) as u64;
            add(&bytes[at as usize..at as usize + BLOCK]);
        }
    }
    let mut sum = 0;
    let mut distinct = 0;
    let mut mode = 0;
    for n in counts.into_iter().filter(|&n| n > 0) {
        sum += i64::from(n) * i64::from(log2(n as u64));
        distinct += 1;
        mode = mode.max(n);
    }
    let entropy = ((i64::from(log2(sampled as u64)) * sampled as i64 - sum) * 1000
        / (4096 * sampled as i64)) as i32;
    Profile {
        entropy,
        distinct,
        zero: fraction(counts[0] as u64, sampled as u64),
        mode: fraction(mode as u64, sampled as u64),
        prologues: hits,
        sampled,
    }
}

fn standard(section: Section<'_>, format: Format) -> bool {
    let n = section.name;
    match format {
        Format::Pe => {
            matches!(
                n,
                b".text"
                    | b".rdata"
                    | b".data"
                    | b".bss"
                    | b".rsrc"
                    | b".reloc"
                    | b".pdata"
                    | b".xdata"
                    | b".idata"
                    | b".edata"
                    | b".tls"
                    | b".gfids"
                    | b".00cfg"
                    | b".debug"
                    | b".CRT"
                    | b".didat"
                    | b".sdata"
                    | b".sxdata"
                    | b".orpc"
                    | b".arch"
                    | b"INIT"
                    | b"PAGE"
            ) || n.starts_with(b"/")
        }
        Format::Elf => {
            [
                b".text".as_slice(),
                b".note",
                b".init",
                b".fini",
                b".rel",
                b".gnu",
                b".plt",
                b".got",
                b".data",
                b".rodata",
                b".bss",
                b".eh_frame",
                b".dynamic",
                b".dyn",
                b".interp",
                b".gcc",
                b".ARM",
                b".tbss",
                b".tdata",
            ]
            .iter()
            .any(|prefix| n.starts_with(prefix))
                || matches!(n, b".gopclntab" | b".gosymtab" | b".hash")
        }
        Format::Macho => n.starts_with(b"__"),
    }
}

fn extract<'a>(image: &Image<'a>) -> Features<'a> {
    use Feature::*;
    let mut values = [0; FEATURE_COUNT];
    let bytes = image.bytes;
    let len = bytes.len() as u64;
    let mut set = |feature: Feature, value: i32| values[feature as usize] = value;
    let pe = image.pe.as_ref();
    set(Pe, i32::from(image.format == Format::Pe));
    set(Elf, i32::from(image.format == Format::Elf));
    set(LogSize, log2(len));
    set(Sections, image.section_count.min(1000) as i32);
    set(Symbols, i32::from(image.has_symbols));
    set(MachCrypt, i32::from(image.macho_crypt));
    if let Some(pe) = pe {
        set(Dll, i32::from(pe.dll));
        set(
            Clr,
            i32::from(pe.directories[14].0 != 0 && pe.directories[14].1 >= 72),
        );
        set(
            Debug,
            i32::from(pe.directories[6].0 != 0 && pe.directories[6].1 >= 28),
        );
        set(
            Rich,
            i32::from(signatures::contains(
                slice(bytes, 64, pe.header.saturating_sub(64).min(2048)),
                b"Rich",
            )),
        );
        set(TlsCallbacks, i32::from(pe::has_tls_callbacks(image)));
        let imports = pe::imports(image);
        set(Imports, imports.total);
        set(Dlls, imports.dlls);
        set(
            ImportsPer100KiB,
            (imports.total as u64 * 102_400 / len.max(1)).min(10_000) as i32,
        );
        set(LoaderOnly, i32::from(imports.loader_only()));
        set(ImportMemory, i32::from(imports.memory()));
        set(ImportResource, i32::from(imports.resource()));
        set(ImportCrypto, i32::from(imports.crypto()));
        set(ImportDynamic, i32::from(imports.dynamic()));
        set(ImportTruncated, i32::from(imports.truncated));
    }
    let res = pe::resources(image);
    let res_profile = profile(res.largest, false, 8);
    let generic_entropy = if res.largest.as_ptr() == res.largest_generic.as_ptr() {
        res_profile.entropy
    } else {
        profile(res.largest_generic, false, 8).entropy
    };
    set(Resources, res.count);
    set(
        EmbeddedPeRatio,
        fraction(res.largest_embedded_pe as u64, len),
    );
    set(ResourceLogSize, log2(res.largest.len() as u64));
    set(ResourceRatio, fraction(res.largest.len() as u64, len));
    set(ResourceEntropy, res_profile.entropy);
    set(ResourceType, res.largest_type.min(25) as i32);
    set(
        GenericResourceRatio,
        fraction(res.largest_generic.len() as u64, len),
    );
    set(GenericResourceEntropy, generic_entropy);
    let (before, after, signed) = pe::overlay(image);
    let overlay = if before.len() >= after.len() {
        before
    } else {
        after
    };
    let overlay_entropy = profile(overlay, false, 8).entropy;
    set(Signed, i32::from(signed));
    set(OverlayLogSize, log2((before.len() + after.len()) as u64));
    set(
        OverlayRatio,
        fraction((before.len() + after.len()) as u64, len),
    );
    set(OverlayEntropy, overlay_entropy);
    let mut go = false;
    let mut rust = false;
    let mut executable = 0;
    let mut executable_size = 0;
    let mut rwx = 0;
    let mut empty = 0;
    let mut empty_exec = 0;
    let mut empty_exec_max = 0;
    let mut non_standard = 0;
    let mut max_exec_entropy = 0;
    let mut exec_entropy_weighted = 0;
    let mut entropy_exec_size = 0;
    let mut max_data_entropy = 0;
    let mut total_raw = 0;
    let mut total_virtual = 0u64;
    let mut hits = 0;
    let mut sampled_code = 0;
    let mut dense_noncode = 0u64;
    let mut dense_span = (0, 0, None);
    let mut record_dense = |size: usize, entropy, location| {
        if size >= 4096 && entropy > 7300 && size > dense_span.0 {
            dense_span = (size, entropy, Some(location));
        }
    };
    if !pe::passive_data(overlay) {
        record_dense(overlay.len(), overlay_entropy, DenseLocation::Overlay);
    }
    let (kind, id) = res.largest_generic_id;
    record_dense(
        res.largest_generic.len(),
        generic_entropy,
        DenseLocation::Resource { kind, id },
    );
    if overlay_entropy > 7300 && overlay.len() >= 4096 {
        dense_noncode += overlay.len() as u64;
    }

    let mut section_budget = 128;
    let mut marker_budget = 64 * 1024;
    let ep_index = image.entry.and_then(|ep| {
        image
            .sections
            .iter()
            .position(|s| s.size > 0 && s.contains(ep))
            .or_else(|| image.sections.iter().position(|s| s.contains(ep)))
    });
    set(EpIndex, ep_index.map_or(-1, |i| i as i32));
    for (i, &section) in image.sections.iter().enumerate() {
        let data = section.data(bytes);
        let is_ep = Some(i) == ep_index;
        let is_text = matches!(section.name, b".text" | b"__text");
        let usual = standard(section, image.format);
        non_standard += i32::from(!usual);
        total_raw += data.len() as u64;
        total_virtual = total_virtual.saturating_add(section.memory);
        executable += i32::from(section.execute);
        rwx += i32::from(section.execute && section.write);
        if section.execute {
            executable_size += data.len() as u64;
        }
        if data.is_empty() && section.memory >= 4096 {
            empty += 1;
            if section.execute {
                empty_exec += 1;
                empty_exec_max = empty_exec_max.max(section.memory);
            }
        }
        let blocks = if is_text || is_ep {
            8
        } else if section_budget >= 4 {
            4
        } else {
            0
        };
        if !is_text && !is_ep {
            section_budget -= blocks.min(data.len().div_ceil(512));
        }
        let stats = profile(data, section.execute && image.x86, blocks);
        if section.execute {
            hits += stats.prologues;
            sampled_code += stats.sampled;
        }
        if data.len() >= 4096 && stats.sampled > 0 {
            if section.execute {
                max_exec_entropy = max_exec_entropy.max(stats.entropy);
                exec_entropy_weighted += i64::from(stats.entropy) * data.len() as i64;
                entropy_exec_size += data.len() as i64;
            } else {
                max_data_entropy = max_data_entropy.max(stats.entropy);
                if section.name != b".rsrc" || res.count == 0 {
                    record_dense(
                        data.len(),
                        stats.entropy,
                        DenseLocation::Section(section.name),
                    );
                }
                if stats.entropy > 7300 {
                    dense_noncode += data.len() as u64;
                }
            }
        }
        if is_text {
            set(TextEntropy, stats.entropy);
            set(TextSize, log2(data.len() as u64));
        }
        if is_ep {
            let delta = (image.entry.unwrap_or(section.address) - section.address) as usize;
            let ep = data.get(delta..).unwrap_or_default();
            let short = profile(slice(ep, 0, 256), false, 1);
            set(EpSectionEntropy, stats.entropy);
            set(EpWx, i32::from(section.execute && section.write));
            set(EpExecutable, i32::from(section.execute));
            set(EpEntropy256, short.entropy);
            set(EpEntropy1024, profile(slice(ep, 0, 1024), false, 2).entropy);
            set(EpDistinct, short.distinct);
            set(EpZero, short.zero);
            set(EpMode, short.mode);
            set(EpPosition, fraction(delta as u64, data.len() as u64));
            set(EpNonStandard, i32::from(!usual));
        }
        go |= matches!(
            section.name,
            b".gopclntab" | b".go.buildinfo" | b"__gopclntab" | b"__go_buildinfo"
        );
        if (!(go && rust))
            && marker_budget > 0
            && matches!(
                section.name,
                b".rdata" | b".rodata" | b".data" | b"__rodata" | b"__cstring" | b"__const"
            )
        {
            let width = 8192.min(marker_budget / 2);
            for window in [
                slice(data, 0, width),
                &data[data.len().saturating_sub(width)..],
            ] {
                if !go {
                    go = signatures::contains(window, b"\xff Go buildinf:")
                        || signatures::go_pclntab(window);
                }
                if !rust {
                    rust = [
                        b"/rustc/".as_slice(),
                        b"library/core/src/",
                        b"library/std/src/",
                        b"rust_begin_unwind",
                        b"rust_eh_personality",
                    ]
                    .iter()
                    .any(|marker| signatures::contains(window, marker));
                }
                marker_budget -= window.len();
            }
        }
    }
    if !go {
        go = signatures::contains(slice(bytes, 0, 8192), b"\xff Go buildinf:");
    }
    set(Go, i32::from(go));
    set(Rust, i32::from(rust));
    set(Executable, executable);
    set(Rwx, rwx);
    set(EmptyVirtual, empty);
    set(EmptyExecutable, empty_exec);
    set(EmptyExecutableRatio, fraction(empty_exec_max, len));
    set(ExecMaxEntropy, max_exec_entropy);
    set(
        ExecMeanEntropy,
        (exec_entropy_weighted / entropy_exec_size.max(1)) as i32,
    );
    set(DataMaxEntropy, max_data_entropy);
    set(VirtualRawRatio, fraction(total_virtual, total_raw));
    set(
        ProloguesPerMib,
        (hits * 1_048_576 / sampled_code.max(1)) as i32,
    );
    set(ExecRatio, fraction(executable_size, len));
    set(NonStandard, non_standard);
    set(DenseDataRatio, fraction(dense_noncode, len).min(1000));
    set(DenseSpanRatio, fraction(dense_span.0 as u64, len));
    set(DenseSpanLogSize, log2(dense_span.0 as u64));
    set(DenseSpanEntropy, dense_span.1);

    let signature = signatures::bundler(image, before, after, res.largest_generic, res.inno_table);
    let signature = if signature == Signature::None {
        signatures::packer(
            image,
            max_exec_entropy >= 6750 || max_data_entropy >= 7150 || empty_exec > 0,
        )
    } else {
        signature
    };
    Features {
        dense_location: dense_span.2,
        values,
        signature,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sampled_integer_entropy_uses_the_expected_scale() {
        assert_eq!(profile(&[0; 4096], false, 8).entropy, 0);
        let all: Vec<_> = (0..=255).cycle().take(4096).collect();
        assert_eq!(profile(&all, false, 8).entropy, 8000);
    }
}
