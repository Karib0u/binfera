use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::{Profile, Profiles, CAPA};
use crate::diff::fingerprint::{function_instructions, ReferenceLookup};
use crate::diff::Ref;
use crate::family::{is_known_library_symbol, normalize_origin_string, origin_string_hash};

use crate::extract::decoder::{DecodedInstruction, Flow};
use crate::extract::image::{Architecture, LoadedImage};
use crate::extract::recovery::{Analysis, EdgeKind};
use iced_x86::{OpKind, Register};

#[derive(Default)]
pub struct Operations {
    pub conditional: u32,
    pub bitwise: u32,
    pub arithmetic: u32,
    pub indirect_calls: u32,
    pub indirect_jumps: u32,
    pub memory: u32,
    pub immediates: u32,
    pub magic: bool,
    pub peb: bool,
}

fn crypto_constant(value: u64) -> bool {
    matches!(
        value,
        0xEDB88320
            | 0x04C11DB7
            | 0x82F63B78
            | 0x9E3779B9
            | 0x61C88647
            | 0xC6EF3720
            | 0x811C9DC5
            | 0x01000193
            | 0xCBF29CE484222325
            | 0x100000001B3
            | 0x6A09E667
            | 0xBB67AE85
            | 0x3C6EF372
            | 0xA54FF53A
            | 0x5A827999
            | 0x6ED9EBA1
            | 0x428A2F98
            | 0x71374491
            | 0x637C777B
            | 0x7B777C63
            | 0x67452301
            | 0xEFCDAB89
    )
}

fn crypto_mnemonic(mnemonic: &str) -> bool {
    [
        "aes", "vaes", "sha1", "sha256", "sha512", "sha3", "crc32", "pclmul", "vpclmul",
    ]
    .iter()
    .any(|prefix| mnemonic.starts_with(prefix))
}

fn immediate(text: &str) -> Option<u64> {
    let text = text.trim_start_matches('#');
    let (negative, text) = text.strip_prefix('-').map_or((false, text), |v| (true, v));
    let value = match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok()?,
        None => text.parse().ok()?,
    };
    Some(if negative {
        0u64.wrapping_sub(value)
    } else {
        value
    })
}

impl Operations {
    pub fn add(
        &mut self,
        insn: &DecodedInstruction,
        image: &LoadedImage,
        risc_assembly: Option<&str>,
    ) {
        self.conditional += u32::from(insn.flow == Flow::ConditionalBranch);
        self.indirect_calls += u32::from(insn.flow == Flow::IndirectCall);
        self.indirect_jumps += u32::from(insn.flow == Flow::IndirectBranch);
        let arch = image.architecture;
        if arch.is_x86() {
            use iced_x86::Mnemonic::*;
            let op = insn.x86_instruction();
            let mnemonic = op.mnemonic();
            let hardware_crypto = matches!(
                mnemonic,
                Aesenc
                    | Aesenclast
                    | Aesdec
                    | Aesdeclast
                    | Aesimc
                    | Aeskeygenassist
                    | Vaesenc
                    | Vaesenclast
                    | Vaesdec
                    | Vaesdeclast
                    | Sha1msg1
                    | Sha1msg2
                    | Sha1nexte
                    | Sha1rnds4
                    | Sha256msg1
                    | Sha256msg2
                    | Sha256rnds2
                    | Crc32
                    | Pclmulqdq
                    | Vpclmulqdq
            );
            self.bitwise += u32::from(
                hardware_crypto
                    || matches!(
                        mnemonic,
                        Xor | Xorps
                            | Xorpd
                            | Pxor
                            | Vpxor
                            | Vpxord
                            | Vpxorq
                            | And
                            | Or
                            | Not
                            | Shl
                            | Shr
                            | Sal
                            | Sar
                            | Rol
                            | Ror
                            | Rcl
                            | Rcr
                            | Shld
                            | Shrd
                            | Bswap
                    ),
            );
            self.arithmetic += u32::from(matches!(mnemonic, Add | Sub | Adc | Sbb | Imul | Mul));
            self.magic |= hardware_crypto;
            let kinds = op.op_kinds();
            let mut has_memory = false;
            for (i, kind) in kinds.enumerate() {
                match kind {
                    OpKind::Immediate8
                    | OpKind::Immediate8_2nd
                    | OpKind::Immediate16
                    | OpKind::Immediate32
                    | OpKind::Immediate64
                    | OpKind::Immediate8to16
                    | OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32to64 => {
                        let value = op.immediate(i as u32);
                        if image.section_containing(value).is_none() {
                            self.immediates += 1;
                            self.magic |= crypto_constant(value)
                                || ((value >> 32) == u32::MAX as u64
                                    && crypto_constant(u64::from(value as u32)));
                        }
                    }
                    OpKind::Memory
                    | OpKind::MemorySegSI
                    | OpKind::MemorySegESI
                    | OpKind::MemorySegRSI
                    | OpKind::MemorySegDI
                    | OpKind::MemorySegEDI
                    | OpKind::MemorySegRDI
                    | OpKind::MemoryESDI
                    | OpKind::MemoryESEDI
                    | OpKind::MemoryESRDI => has_memory = true,
                    _ => {}
                }
            }
            self.memory += u32::from(has_memory && mnemonic != Lea);
            self.peb |= has_memory
                && op.memory_index() == Register::None
                && op.memory_base() == Register::None
                && ((arch == Architecture::X86
                    && op.segment_prefix() == Register::FS
                    && op.memory_displacement64() == 0x30)
                    || (arch == Architecture::X64
                        && op.segment_prefix() == Register::GS
                        && op.memory_displacement64() == 0x60));
            return;
        }

        // Binfera exposes RISC operands through the decoded instruction's listing.
        let Some(text) = risc_assembly else {
            return;
        };
        let (mnemonic, operands) = text.split_once(' ').unwrap_or((text, ""));
        let op = mnemonic.split('.').next().unwrap_or(mnemonic);
        let hardware_crypto = crypto_mnemonic(op);
        self.bitwise += u32::from(
            hardware_crypto
                || matches!(
                    op,
                    "xor"
                        | "xori"
                        | "eor"
                        | "eors"
                        | "and"
                        | "andi"
                        | "ands"
                        | "orr"
                        | "ori"
                        | "or"
                        | "nor"
                        | "not"
                        | "bic"
                        | "sll"
                        | "sllv"
                        | "sra"
                        | "srav"
                        | "srl"
                        | "srlv"
                        | "lsl"
                        | "lsls"
                        | "lsr"
                        | "lsrs"
                        | "asr"
                        | "asrs"
                        | "ror"
                        | "rotr"
                        | "rrx"
                        | "rev"
                        | "rbit"
                        | "extr"
                ),
        );
        self.arithmetic += u32::from(matches!(
            op,
            "add"
                | "adds"
                | "addu"
                | "addi"
                | "addiu"
                | "sub"
                | "subs"
                | "subu"
                | "mul"
                | "mult"
                | "multu"
                | "madd"
                | "msub"
                | "smull"
                | "umull"
        ));
        self.magic |= hardware_crypto;
        self.memory += u32::from(
            operands.contains('[')
                || (arch.is_risc32()
                    && (operands.contains('(')
                        || op.starts_with("ldm")
                        || op.starts_with("stm")
                        || matches!(op, "push" | "pop"))),
        );
        let mips = matches!(arch, Architecture::Mips | Architecture::MipsBe);
        for value in operands.split(|c: char| c.is_ascii_whitespace() || ",[]!".contains(c)) {
            if !value.starts_with('#') && !(mips && insn.flow == Flow::Next) {
                continue;
            }
            if let Some(number) =
                immediate(value).filter(|&n| image.section_containing(n).is_none())
            {
                self.immediates += 1;
                self.magic |= crypto_constant(number);
            }
        }
    }
}

pub const API_CATEGORIES: &[&[&str]] = &[
    &[
        "crypt",
        "bcrypt",
        "ncrypt",
        "evp_",
        "aes_",
        "rc4",
        "sha256",
        "sha1",
        "libsodium",
    ],
    &[
        "internet",
        "http",
        "winhttp",
        "wsastartup",
        "wsasocket",
        "connect",
        "socket",
        "send",
        "recv",
        "getaddrinfo",
        "gethostby",
        "dnsquery",
        "curl_",
        "ssl_connect",
        "urldownload",
    ],
    &[
        "openprocess",
        "createprocess",
        "createremotethread",
        "writeprocessmemory",
        "readprocessmemory",
        "ntwritevirtualmemory",
        "ntreadvirtualmemory",
        "ntmapviewofsection",
        "virtualallocex",
        "queueuserapc",
        "setthreadcontext",
        "ntcreatethreadex",
        "process_vm_",
        "ptrace",
        "execve",
    ],
    &[
        "regopen",
        "regcreate",
        "regset",
        "regdelete",
        "regquery",
        "create service",
        "createservice",
        "openscmanager",
        "startservice",
        "ntsetvaluekey",
    ],
    &[
        "createfile",
        "openfile",
        "readfile",
        "writefile",
        "deletefile",
        "movefile",
        "findfirstfile",
        "findnextfile",
        "getfile",
        "fopen",
        "fwrite",
        "fread",
        "opendir",
        "readdir",
        "unlink",
        "rename",
    ],
    &[
        "isdebuggerpresent",
        "checkremotedebuggerpresent",
        "ntqueryinformationprocess",
        "ptrace",
        "outputdebugstring",
        "ntsetinformationthread",
        "debugactiveprocess",
    ],
    &[
        "loadlibrary",
        "getprocaddress",
        "ldrloaddll",
        "ldrgetprocedureaddress",
        "dlopen",
        "dlsym",
        "mapviewoffile",
        "virtualprotect",
        "virtualalloc",
        "mprotect",
        "mmap",
    ],
];

pub fn api_name(binding: &str) -> String {
    binding
        .rsplit(['.', '!'])
        .next()
        .unwrap_or(binding)
        .trim_start_matches('_')
        .split('@')
        .next()
        .unwrap_or(binding)
        .to_ascii_lowercase()
}

pub fn api_category(name: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|p| match *p {
        "connect" | "socket" | "send" | "recv" | "rename" | "mmap" | "mprotect" | "ptrace" => {
            name == *p
        }
        _ => name.starts_with(p),
    })
}

pub fn high_entropy(text: &str) -> bool {
    if text.len() < 12 {
        return false;
    }
    let mut counts = [0u32; 256];
    for byte in text.bytes() {
        counts[byte as usize] += 1;
    }
    let n = text.len() as f32;
    let entropy: f32 = counts
        .into_iter()
        .filter(|&v| v != 0)
        .map(|v| {
            let p = v as f32 / n;
            -p * p.log2()
        })
        .sum();
    entropy >= 3.8
}

pub struct CallGraph {
    pub children: BTreeMap<u64, Vec<u64>>,
    pub parents: BTreeMap<u64, u32>,
    pub depth: BTreeMap<u64, u32>,
    pub reachable: BTreeSet<u64>,
}

impl CallGraph {
    pub fn new(analysis: &Analysis) -> Self {
        let mut children = BTreeMap::new();
        let mut parents = BTreeMap::new();
        for (&addr, function) in &analysis.functions {
            let targets: BTreeSet<_> = analysis
                .callees
                .get(&addr)
                .into_iter()
                .flatten()
                .copied()
                .chain(
                    function
                        .blocks
                        .iter()
                        .flat_map(|b| &b.succs)
                        .filter(|e| e.kind == EdgeKind::TailCall)
                        .map(|e| e.target),
                )
                .filter(|t| *t != addr && analysis.functions.contains_key(t))
                .collect();
            for &target in &targets {
                *parents.entry(target).or_insert(0) += 1;
            }
            children.insert(addr, targets.into_iter().collect::<Vec<_>>());
        }

        let mut depth = BTreeMap::new();
        let mut active = BTreeSet::new();
        for &root in children.keys() {
            if depth.contains_key(&root) {
                continue;
            }
            active.insert(root);
            let mut stack = vec![(root, 0, 0)];
            while let Some((addr, next, longest)) = stack.last_mut() {
                if let Some(&child) = children[addr].get(*next) {
                    *next += 1;
                    if let Some(done) = depth.get(&child) {
                        *longest = (*longest).max(1 + done);
                    } else if active.insert(child) {
                        stack.push((child, 0, 0));
                    }
                } else if let Some((addr, _, longest)) = stack.pop() {
                    active.remove(&addr);
                    depth.insert(addr, longest);
                    if let Some((_, _, parent)) = stack.last_mut() {
                        *parent = (*parent).max(1 + longest);
                    }
                }
            }
        }

        let mut reachable = BTreeSet::new();
        let mut queue = VecDeque::new();
        if let Some(entry) = analysis
            .image
            .entry_point
            .filter(|v| children.contains_key(v))
        {
            queue.push_back(entry);
            reachable.insert(entry);
        }
        while let Some(addr) = queue.pop_front() {
            for &child in &children[&addr] {
                if reachable.insert(child) {
                    queue.push_back(child);
                }
            }
        }
        Self {
            children,
            parents,
            depth,
            reachable,
        }
    }
}

/// Read the model inputs from the already recovered native image. `trusted_hashes` supplies the trusted
/// string filter when available. With no filter, eligible normalized strings are untrusted.
pub fn collect(analysis: &Analysis, trusted_hashes: &[u64]) -> Profiles {
    let graph = CallGraph::new(analysis);
    let lookup = ReferenceLookup::new(analysis);
    let mut profiles = Profiles::new();
    let mut sizes = Vec::with_capacity(analysis.functions.len());
    for (&address, function) in &analysis.functions {
        let own: BTreeSet<_> = function.blocks.iter().map(|block| block.addr).collect();
        let mut edges = 0;
        let mut back_edges = 0;
        for block in &function.blocks {
            for edge in &block.succs {
                if own.contains(&edge.target) {
                    edges += 1;
                    back_edges += usize::from(edge.target <= block.addr);
                }
            }
        }
        let mut pages = BTreeMap::new();
        let mut refs = Vec::new();
        let mut ops = Operations::default();
        let mut count = 0;
        let mut bytes = 0;
        let mut sites: Vec<(u64, String)> = Vec::new();
        let mut previous: Option<u64> = None;
        for insn in function_instructions(function) {
            let at = insn.address;
            match (previous.map(|last| at - last), sites.last_mut()) {
                (Some(delta @ 1..=15), Some((_, deltas))) => {
                    deltas.push(char::from(b"0123456789abcdef"[delta as usize]));
                }
                _ => sites.push((at, String::new())),
            }
            previous = Some(at);
            let risc_assembly = if analysis.image.architecture.is_x86() {
                None
            } else {
                insn.disassembly()
            };
            let targets = lookup.operand_targets(insn, &mut pages, risc_assembly.as_deref());
            if insn.is_alignment_filler() {
                continue;
            }
            count += 1;
            bytes += insn.bytes.len();
            ops.add(insn, &analysis.image, risc_assembly.as_deref());
            lookup.add_refs(insn, &own, targets, &mut refs);
        }
        sizes.push(count);
        let mut strings = BTreeSet::new();
        let mut imports = BTreeSet::new();
        for reference in refs {
            match reference {
                Ref::Str(text) => {
                    strings.insert(text);
                }
                Ref::Api(name) => {
                    imports.insert(api_name(&name));
                }
                Ref::Call(_) => {}
            }
        }
        let entropy = strings.iter().filter(|s| high_entropy(s)).count();
        let untrusted = strings
            .iter()
            .filter_map(|s| normalize_origin_string(s))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .filter(|s| {
                trusted_hashes
                    .binary_search(&origin_string_hash(s))
                    .is_err()
            })
            .count();
        let callees = graph.children[&address].len();
        let blocks = function.blocks.len();
        let n = count.max(1) as f32;
        let mut features = Vec::with_capacity(CAPA);
        features.extend([
            count as f32,
            bytes as f32,
            blocks as f32,
            edges as f32,
            (edges as f32 - blocks as f32 + 2.0).max(0.0),
            back_edges as f32,
            count as f32 / blocks.max(1) as f32,
            ops.conditional as f32 / n,
            ops.bitwise as f32 / n,
            ops.arithmetic as f32 / n,
            ops.indirect_calls as f32,
            ops.indirect_jumps as f32,
            ops.memory as f32 / n,
            ops.immediates as f32,
            f32::from(ops.magic),
            f32::from(ops.peb),
            strings.len() as f32,
            entropy as f32,
            untrusted as f32,
            imports.len() as f32,
        ]);
        features.extend(
            API_CATEGORIES
                .iter()
                .map(|p| imports.iter().filter(|s| api_category(s, p)).count() as f32),
        );
        features.extend([
            graph.parents.get(&address).copied().unwrap_or(0) as f32,
            callees as f32,
            graph.depth[&address] as f32,
            f32::from(callees == 0),
            f32::from(graph.reachable.contains(&address)),
            0.0, // filled from the binary-wide instruction counts below
        ]);
        let library = lookup.is_import_thunk(address)
            || analysis
                .elf_function_symbols
                .get(&address)
                .is_some_and(|names| names.iter().any(|name| is_known_library_symbol(name)));
        profiles.insert(
            address,
            Profile {
                features,
                sites,
                library,
            },
        );
    }
    sizes.sort_unstable();
    for profile in profiles.values_mut() {
        let count = profile.features[0] as usize;
        let below = sizes.partition_point(|&n| n < count);
        let through = sizes.partition_point(|&n| n <= count);
        profile.features[32] = (below + through) as f32 / (2 * sizes.len()) as f32;
    }
    profiles
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::diff::fingerprint::from_analysis;
    use crate::diff::FingerprintOptions;
    use crate::extract::recovery::{analyze_with_backend, RecoveryBackend};

    #[test]
    fn reuses_the_fingerprints_reference_semantics() {
        let samples = [
            include_bytes!("../../../web/public/demo.exe").as_slice(),
            include_bytes!("../../tests/fixtures/risc/aarch64.elf").as_slice(),
            include_bytes!("../../tests/fixtures/risc/mipsel.elf").as_slice(),
        ];
        for bytes in samples {
            let analysis = analyze_with_backend(bytes, RecoveryBackend::Native).unwrap();
            let fp = from_analysis(bytes, bytes, &analysis, &FingerprintOptions::default());
            let trusted = fp
                .functions
                .iter()
                .flat_map(|f| &f.refs)
                .find_map(|r| match r {
                    Ref::Str(value) => normalize_origin_string(value),
                    _ => None,
                });
            let trusted_hashes: Vec<_> = trusted.iter().map(|s| origin_string_hash(s)).collect();
            let profiles = collect(&analysis, &trusted_hashes);
            for record in fp.functions {
                let profile = &profiles[&record.address];
                let strings: BTreeSet<_> = record
                    .refs
                    .iter()
                    .filter_map(|r| match r {
                        Ref::Str(text) => Some(text.as_str()),
                        _ => None,
                    })
                    .collect();
                let untrusted = strings
                    .iter()
                    .filter_map(|text| normalize_origin_string(text))
                    .filter(|text| trusted.as_ref() != Some(text))
                    .collect::<BTreeSet<_>>();
                let imports: BTreeSet<_> = record
                    .refs
                    .iter()
                    .filter_map(|r| match r {
                        Ref::Api(name) => Some(api_name(name)),
                        _ => None,
                    })
                    .collect();
                assert_eq!(profile.features[0], record.instructions as f32);
                assert_eq!(profile.features[2], record.blocks as f32);
                assert_eq!(
                    profile.features[16],
                    strings.len() as f32,
                    "{:#x}",
                    record.address
                );
                assert_eq!(
                    profile.features[18],
                    untrusted.len() as f32,
                    "{:#x}",
                    record.address
                );
                assert_eq!(
                    profile.features[19],
                    imports.len() as f32,
                    "{:#x}",
                    record.address
                );
                for (i, category) in API_CATEGORIES.iter().enumerate() {
                    assert_eq!(
                        profile.features[20 + i],
                        imports.iter().filter(|s| api_category(s, category)).count() as f32
                    );
                }
            }
        }
    }
}
