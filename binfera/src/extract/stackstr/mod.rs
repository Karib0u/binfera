//! Static stack-string reconstruction, with no emulation.
//!
//! Malware builds strings on the stack so they never appear in a data
//! section: a run of `mov byte [rbp-0x20], 'k'` immediates, a register
//! loaded with a constant and spilled, an XMM register loaded from `.rdata`,
//! XORed with a mask and stored, or (AArch64) `MOVZ`/`MOVK` sequences
//! followed by `STR`/`STP`. This module replays only those writes into a
//! virtual per-frame byte map and reads printable ASCII and UTF-16LE runs out
//! of it whenever the frame is flushed.
//!
//! It is deliberately cheap: x86 code is first scanned byte-wise for
//! candidate opcodes, and only the windows around clusters of candidates are
//! decoded. AArch64 words are classified with a handful of bit masks. Every
//! stage is bounded by the caps in [`Limits`], so a huge input costs a fixed
//! budget, and every read is bounds-checked.
//!
//! Each recovered string carries its provenance: the code span of every
//! contributing write, the `.rdata` span an XMM piece was loaded from, the
//! single-byte XOR key when the mask was uniform, and the function the
//! writes were seen in.

mod aarch64;
mod x86;

use std::collections::BTreeMap;

use serde::Serialize;

use super::image::{Architecture, LoadedImage};

/// A half-open address range, `[start, end)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Span {
    pub start: u64,
    pub end: u64,
}

impl Span {
    fn union(self, other: Span) -> Span {
        Span {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StackStringKind {
    /// Immediates, registers loaded with constants, or plain XMM copies.
    Stack,
    /// At least one piece was decoded by an XMM `pxor`/`xorps`/`xorpd`.
    StackXmmXor,
}

impl StackStringKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stack => "stack",
            Self::StackXmmXor => "stack_xmm_xor",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StackStringEncoding {
    Ascii,
    Utf16,
}

impl StackStringEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Utf16 => "utf16",
        }
    }
}

/// One contributing write (or a merged run of adjacent immediate writes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Piece {
    /// The instructions that produced these bytes: for an XMM piece, from
    /// the first load through the store.
    pub code_span: Span,
    /// Where the bytes were loaded from, for an XMM piece.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdata_span: Option<Span>,
    /// The XOR key, when the mask was a single repeated byte.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub xor_key: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StackString {
    pub value: String,
    pub encoding: StackStringEncoding,
    pub kind: StackStringKind,
    /// The first contributing instruction.
    pub address: u64,
    /// The start of the function the writes were seen in, when a boundary
    /// was observed before them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub func_addr: Option<u64>,
    pub pieces: Vec<Piece>,
}

/// Tunables and work caps. With the defaults the whole pass stays under
/// ~15 ms however large the input: sections past the scan caps are not
/// examined.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Shortest string reported, in characters.
    pub min_len: usize,
    /// Most code bytes between two consecutive writes of one string.
    pub max_gap: u64,
    /// x86 executable bytes run through the prefilter (~1 ns/byte).
    pub max_scan_bytes: usize,
    /// AArch64 executable bytes swept (~0.6 ns/byte).
    pub max_scan_bytes_aarch64: usize,
    /// x86 bytes actually decoded, across all windows.
    pub max_decode_bytes: usize,
    /// Distinct byte cells one frame may hold before it is flushed.
    pub max_frame_bytes: usize,
    /// Largest stack displacement considered.
    pub max_disp: i64,
    /// An XMM value is forgotten this many code bytes after its load.
    pub xmm_expiry: u64,
    /// Strings reported.
    pub max_strings: usize,
    /// Static-section bytes searched when deduplicating.
    pub max_dedup_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            min_len: 5,
            max_gap: 48,
            max_scan_bytes: 8 << 20,
            max_scan_bytes_aarch64: 12 << 20,
            max_decode_bytes: 384 << 10,
            max_frame_bytes: 4096,
            max_disp: 0x1_0000,
            xmm_expiry: 4096,
            max_strings: 4096,
            max_dedup_bytes: 16 << 20,
        }
    }
}

/// Recover stack strings from every executable section of `image`.
pub fn recover(image: &LoadedImage) -> Vec<StackString> {
    recover_with(image, &Limits::default())
}

pub fn recover_with(image: &LoadedImage, limits: &Limits) -> Vec<StackString> {
    let mut sink = Sink::new(limits);
    match image.architecture {
        Architecture::X86 | Architecture::X64 => x86::scan(image, limits, &mut sink),
        Architecture::AArch64 => aarch64::scan(image, limits, &mut sink),
        _ => {}
    }
    sink.finish(image, limits)
}

/// Where a run of frame bytes came from.
#[derive(Debug, Clone, Copy)]
pub(super) struct Source {
    code: Span,
    rdata: Option<Span>,
    xor_key: Option<u8>,
    xored: bool,
}

impl Source {
    pub(super) fn code(start: u64, end: u64) -> Self {
        Self {
            code: Span { start, end },
            rdata: None,
            xor_key: None,
            xored: false,
        }
    }
}

/// Stack slots are addressed through one of two bases; their offsets are
/// not comparable, so each gets its own byte map.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Base {
    Sp,
    Fp,
}

/// The virtual stack frame: which byte each slot last received, and from
/// which write.
pub(super) struct Frame {
    cells: BTreeMap<(Base, i64), (u8, u32)>,
    sources: Vec<Source>,
    last_write: Option<u64>,
    /// Sources before this index were already reported by a soft flush:
    /// their bytes stay, to complete strings a later write extends, but a
    /// string made only of them is not reported again.
    fresh_from: u32,
}

/// Sources one frame may accumulate across soft flushes.
const MAX_FRAME_SOURCES: usize = 1 << 14;

impl Frame {
    pub(super) fn new() -> Self {
        Self {
            cells: BTreeMap::new(),
            sources: Vec::new(),
            last_write: None,
            fresh_from: 0,
        }
    }

    /// Code bytes since the last write, if any.
    pub(super) fn idle_since(&self, address: u64) -> Option<u64> {
        self.last_write.map(|last| address.saturating_sub(last))
    }

    /// Record `bytes` stored at `base + disp`.
    pub(super) fn write(
        &mut self,
        base: Base,
        disp: i64,
        bytes: &[u8],
        source: Source,
        limits: &Limits,
    ) -> bool {
        if disp.unsigned_abs() > limits.max_disp.unsigned_abs() {
            return false;
        }
        // Zeros and other non-text bytes end strings exactly as a missing
        // slot does; recording them would only cost time on ordinary spills.
        if !bytes.iter().any(|&b| is_text_byte(b)) {
            self.clobber(base, disp, bytes.len());
            return false;
        }
        let Ok(index) = u32::try_from(self.sources.len()) else {
            return false;
        };
        self.sources.push(source);
        for (i, &b) in bytes.iter().enumerate() {
            let Some(at) = disp.checked_add(i as i64) else {
                break;
            };
            self.cells.insert((base, at), (b, index));
        }
        self.last_write = Some(source.code.end);
        true
    }

    /// A write whose value is unknown: the slots no longer hold anything
    /// we can read.
    pub(super) fn clobber(&mut self, base: Base, disp: i64, len: usize) {
        if self.cells.is_empty() {
            return;
        }
        for i in 0..len.min(64) {
            if let Some(at) = disp.checked_add(i as i64) {
                self.cells.remove(&(base, at));
            }
        }
    }

    pub(super) fn len(&self) -> usize {
        self.cells.len()
    }

    /// The writes have paused for longer than `max_gap`: report what the
    /// frame holds now, but keep its bytes, since compilers interleave
    /// unrelated code with string construction.
    pub(super) fn soft_flush(&mut self, func_addr: Option<u64>, sink: &mut Sink) {
        if self.sources.len() > MAX_FRAME_SOURCES {
            self.flush(func_addr, sink);
            return;
        }
        self.report(func_addr, sink);
        self.fresh_from = u32::try_from(self.sources.len()).unwrap_or(u32::MAX);
        self.last_write = None;
    }

    /// Read every string out of the frame and empty it.
    #[inline]
    pub(super) fn flush(&mut self, func_addr: Option<u64>, sink: &mut Sink) {
        if self.cells.is_empty() && self.last_write.is_none() {
            return;
        }
        self.flush_slow(func_addr, sink);
    }

    #[inline(never)]
    fn flush_slow(&mut self, func_addr: Option<u64>, sink: &mut Sink) {
        self.report(func_addr, sink);
        self.cells.clear();
        self.sources.clear();
        self.last_write = None;
        self.fresh_from = 0;
    }

    fn report(&self, func_addr: Option<u64>, sink: &mut Sink) {
        let fresh = self.fresh_from;
        if self.sources.len() > fresh as usize {
            let mut segment: Vec<(u8, u32)> = Vec::new();
            let mut previous: Option<(Base, i64)> = None;
            for (&(base, at), &cell) in &self.cells {
                let contiguous =
                    previous.is_some_and(|(b, p)| b == base && p.checked_add(1) == Some(at));
                if !contiguous && !segment.is_empty() {
                    sink.segment(&segment, &self.sources, fresh, func_addr);
                    segment.clear();
                }
                segment.push(cell);
                previous = Some((base, at));
            }
            if !segment.is_empty() {
                sink.segment(&segment, &self.sources, fresh, func_addr);
            }
        }
    }

    /// Drop the slots addressed through one base (its register changed).
    pub(super) fn flush_base(&mut self, base: Base, func_addr: Option<u64>, sink: &mut Sink) {
        if self.cells.keys().any(|(b, _)| *b == base) {
            // Strings never span both bases, so flushing everything at
            // once loses nothing the other base could still extend.
            self.flush(func_addr, sink);
        }
    }
}

/// A string made only of bytes a soft flush already reported is not new;
/// one that extends them must add a string's worth of new bytes, or an old
/// string plus a few stray bytes beside it would be reported again.
fn enough_fresh(cells: &[(u8, u32)], fresh: u32, min_bytes: usize) -> bool {
    let new = cells.iter().filter(|c| c.1 >= fresh).count();
    new == cells.len() || new >= min_bytes
}

pub(super) fn is_text_byte(b: u8) -> bool {
    matches!(b, 0x20..=0x7e | b'\t' | b'\n' | b'\r')
}

/// Collects candidate strings, then filters and deduplicates them.
pub(super) struct Sink {
    min_len: usize,
    max_strings: usize,
    found: Vec<Candidate>,
}

struct Candidate {
    value: String,
    raw: Vec<u8>,
    encoding: StackStringEncoding,
    sources: Vec<Source>,
    func_addr: Option<u64>,
}

impl Sink {
    fn new(limits: &Limits) -> Self {
        Self {
            min_len: limits.min_len.max(1),
            max_strings: limits.max_strings,
            found: Vec::new(),
        }
    }

    pub(super) fn full(&self) -> bool {
        self.found.len() >= self.max_strings
    }

    fn segment(
        &mut self,
        cells: &[(u8, u32)],
        sources: &[Source],
        fresh: u32,
        func_addr: Option<u64>,
    ) {
        if cells.iter().all(|c| c.1 < fresh) {
            return;
        }
        let bytes: Vec<u8> = cells.iter().map(|c| c.0).collect();
        let mut used = vec![false; bytes.len()];
        // UTF-16LE first, so its characters are not mistaken for a run of
        // one-byte ASCII strings.
        let mut i = 0usize;
        while i + 1 < bytes.len() {
            let mut j = i;
            while j + 1 < bytes.len() && is_text_byte(bytes[j]) && bytes[j + 1] == 0 {
                j += 2;
            }
            let chars = (j - i) / 2;
            if chars >= self.min_len {
                let value: String = bytes[i..j].iter().step_by(2).map(|&b| b as char).collect();
                if enough_fresh(&cells[i..j], fresh, 2 * self.min_len) {
                    self.push(
                        &bytes[i..j],
                        value,
                        StackStringEncoding::Utf16,
                        &cells[i..j],
                        sources,
                        func_addr,
                    );
                }
                used[i..j].iter_mut().for_each(|u| *u = true);
                i = j;
            } else {
                i += 1;
            }
        }
        let mut i = 0usize;
        while i < bytes.len() {
            if used[i] || !is_text_byte(bytes[i]) {
                i += 1;
                continue;
            }
            let start = i;
            while i < bytes.len() && !used[i] && is_text_byte(bytes[i]) {
                i += 1;
            }
            if i - start >= self.min_len && enough_fresh(&cells[start..i], fresh, self.min_len) {
                let value: String = bytes[start..i].iter().map(|&b| b as char).collect();
                self.push(
                    &bytes[start..i],
                    value,
                    StackStringEncoding::Ascii,
                    &cells[start..i],
                    sources,
                    func_addr,
                );
            }
        }
    }

    fn push(
        &mut self,
        raw: &[u8],
        value: String,
        encoding: StackStringEncoding,
        cells: &[(u8, u32)],
        sources: &[Source],
        func_addr: Option<u64>,
    ) {
        if self.full() {
            return;
        }
        let mut indices: Vec<u32> = cells.iter().map(|c| c.1).collect();
        indices.dedup();
        let sources: Vec<Source> = indices
            .iter()
            .filter_map(|&i| sources.get(i as usize).copied())
            .collect();
        if !plausible(value.trim_end_matches(['\r', '\n', '\t']), &sources) {
            return;
        }
        self.found.push(Candidate {
            value,
            raw: raw.to_vec(),
            encoding,
            sources,
            func_addr,
        });
    }

    fn finish(mut self, image: &LoadedImage, limits: &Limits) -> Vec<StackString> {
        self.drop_fragments();
        let mut dedup = StaticText::new(image, limits.max_dedup_bytes);
        let mut out: Vec<StackString> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for c in self.found {
            let xored = c.sources.iter().any(|s| s.xored);
            // Verbatim XMM copies of `.rdata`: the static string is already
            // listed.
            if !xored && c.sources.iter().all(|s| s.rdata.is_some()) {
                continue;
            }
            if dedup.contains(&c.raw) {
                continue;
            }
            let pieces = pieces(&c.sources, limits.max_gap);
            let Some(address) = pieces.iter().map(|p| p.code_span.start).min() else {
                continue;
            };
            if !seen.insert((c.value.clone(), address)) {
                continue;
            }
            out.push(StackString {
                value: c.value,
                encoding: c.encoding,
                kind: if xored {
                    StackStringKind::StackXmmXor
                } else {
                    StackStringKind::Stack
                },
                address,
                func_addr: c.func_addr,
                pieces,
            });
        }
        out.sort_by(|a, b| {
            a.address
                .cmp(&b.address)
                .then_with(|| a.value.cmp(&b.value))
        });
        out
    }
}

impl Sink {
    /// A soft flush may report the start of a string that later writes
    /// extend: drop a candidate contained in a longer one from the same
    /// function that was built from the same writes.
    fn drop_fragments(&mut self) {
        let mut groups: std::collections::HashMap<(Option<u64>, StackStringEncoding), Vec<usize>> =
            std::collections::HashMap::new();
        for (i, c) in self.found.iter().enumerate() {
            groups.entry((c.func_addr, c.encoding)).or_default().push(i);
        }
        let mut drop = vec![false; self.found.len()];
        for members in groups.values() {
            if members.len() < 2 || members.len() > 512 {
                continue;
            }
            for &a in members {
                let small = &self.found[a];
                drop[a] = members.iter().any(|&b| {
                    let big = &self.found[b];
                    b != a
                        && big.value.len() > small.value.len()
                        && big.value.contains(small.value.as_str())
                        && small
                            .sources
                            .iter()
                            .all(|s| big.sources.iter().any(|t| t.code == s.code))
                });
            }
        }
        let mut i = 0;
        self.found.retain(|_| {
            i += 1;
            !drop[i - 1]
        });
    }
}

/// Machine code that happens to store printable immediates rarely does so
/// in more than one instruction, and rarely spells words.
fn plausible(value: &str, sources: &[Source]) -> bool {
    let len = value.chars().count();
    if len == 0 {
        return false;
    }
    let xored = sources.iter().any(|s| s.xored);
    if !xored && sources.len() < 2 {
        return false;
    }
    let mut run = 0usize;
    let word = value.chars().any(|c| {
        run = if c.is_ascii_alphabetic() { run + 1 } else { 0 };
        run >= 3
    });
    if !word {
        return false;
    }
    let letters = value.chars().filter(char::is_ascii_alphabetic).count();
    let alnum = value.chars().filter(char::is_ascii_alphanumeric).count();
    if letters < 2 || alnum * 10 < len * 4 {
        return false;
    }
    let mut chars = value.chars();
    let first = chars.next();
    !chars.all(|c| Some(c) == first)
}

fn pieces(sources: &[Source], max_gap: u64) -> Vec<Piece> {
    let mut out: Vec<Piece> = Vec::new();
    let mut last_plain = false;
    for s in sources {
        let plain = s.rdata.is_none() && !s.xored;
        if let Some(last) = out.last_mut() {
            let near = s.code.start.saturating_sub(last.code_span.end) <= max_gap
                && last.code_span.start.saturating_sub(s.code.end) <= max_gap;
            if plain && last_plain && near {
                // Neighbouring immediate writes read as one piece of code.
                last.code_span = last.code_span.union(s.code);
                continue;
            }
            if last.code_span == s.code && last.rdata_span == s.rdata {
                continue;
            }
        }
        out.push(Piece {
            code_span: s.code,
            rdata_span: s.rdata,
            xor_key: s.xor_key,
        });
        last_plain = plain;
    }
    out
}

/// Bytes of the non-executable sections, to drop strings that also exist
/// as ordinary static strings.
struct StaticText<'a> {
    sections: Vec<&'a [u8]>,
    budget: usize,
}

impl<'a> StaticText<'a> {
    fn new(image: &'a LoadedImage, budget: usize) -> Self {
        let sections = image
            .sections
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.permissions.execute)
            .filter_map(|(i, _)| image.section_bytes(i))
            .filter(|b| !b.is_empty())
            .collect();
        Self { sections, budget }
    }

    fn contains(&mut self, needle: &[u8]) -> bool {
        if needle.is_empty() {
            return false;
        }
        let finder = memchr::memmem::Finder::new(needle);
        for section in &self.sections {
            if section.len() > self.budget {
                return false;
            }
            self.budget -= section.len();
            if finder.find(section).is_some() {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests;
