//! Pseudocode from another decompiler, over this crate's own recovery.
//!
//! Recovery, names, listings, graphs and references stay Binfera's; an [`ExternalDecompiler`]
//! supplies the text of a function, the instructions behind each line and what it is unsure of.
//! This module checks the image is one both sides lay out the same way, translates addresses, and
//! renames functions and data to the names the rest of the output uses. Running the other program
//! is the caller's business (the CLI's `zword` module).
use super::{
    default_function_name, Decompilation, DecompilationTimings, DecompileError, DecompilerSession,
};
use crate::extract::image::{select_macho_slice, ImageFormat, LoadedImage};
use crate::extract::recovery::Analysis;
use std::ops::Range;

/// One line of an external decompiler's text.
#[derive(Debug, Clone, Default)]
pub struct ExternalLine {
    pub text: String,
    /// Instructions the line stands for, at the addresses of [`ExternalDecompiler::open`]'s image.
    pub addresses: Vec<u64>,
    /// Byte ranges of `text` that name a function, global or string, and its address. A range may
    /// include a cast or `&` before the name.
    pub symbols: Vec<(Range<usize>, u64)>,
}

/// One function as an external decompiler returned it.
#[derive(Debug, Clone, Default)]
pub struct ExternalFunction {
    pub lines: Vec<ExternalLine>,
    /// Gaps: each one makes the function incomplete.
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
    /// A call's arguments were guessed because its callee has no known prototype.
    pub unknown_callees: bool,
    pub milliseconds: f64,
}

/// A decompiler outside this crate. Addresses are the image's own: before any load bias.
pub trait ExternalDecompiler {
    /// Name and version, for the `engine` field of the output.
    fn name(&self) -> &str;
    /// Load one thin PE, ELF or Mach-O image. Called once, before the other methods.
    fn open(&mut self, image: &[u8]) -> Result<(), String>;
    /// The functions about to be requested, in order, so work can start ahead of the requests.
    fn queue(&mut self, _addresses: &[u64]) -> Result<(), String> {
        Ok(())
    }
    fn decompile(&mut self, address: u64) -> Result<ExternalFunction, String>;
}

/// Hand `bytes` to the engine, or say why it cannot share this image's addresses.
pub(super) fn open(
    engine: &mut dyn ExternalDecompiler,
    bytes: &[u8],
    arch: Option<&str>,
    image: &LoadedImage,
) -> Result<(), DecompileError> {
    let refuse = |reason: &str| {
        Err(DecompileError::External(format!(
            "{} cannot decompile this file: {reason}",
            engine.name()
        )))
    };
    let bytes = match image.format {
        ImageFormat::Sc => return refuse("raw shellcode has no supported container"),
        // Sections of an object file have no addresses; each tool invents its own layout.
        ImageFormat::Elf if is_relocatable_elf(bytes) => {
            return refuse("relocatable object files have no fixed addresses")
        }
        ImageFormat::Macho => {
            select_macho_slice(bytes, arch)
                .map_err(|e| DecompileError::Input(e.to_string()))?
                .0
        }
        _ => bytes,
    };
    engine.open(bytes).map_err(DecompileError::External)
}

fn is_relocatable_elf(bytes: &[u8]) -> bool {
    const ET_REL: [u8; 2] = [1, 0];
    let big_endian = bytes.get(5) == Some(&2);
    bytes.get(16..18).is_some_and(|kind| {
        if big_endian {
            [kind[1], kind[0]] == ET_REL
        } else {
            kind == ET_REL
        }
    })
}

impl DecompilerSession {
    /// Like [`DecompilerSession::decompile_function`], with the text from `engine`, which must
    /// have opened the image `analysis` was recovered from.
    pub(super) fn decompile_external(
        &self,
        engine: &mut dyn ExternalDecompiler,
        analysis: &Analysis,
        address: u64,
    ) -> Result<Decompilation, DecompileError> {
        let image = &analysis.image;
        if !self.in_code(address) {
            return Err(DecompileError::Request(format!(
                "{address:#x} is not in executable mapped memory"
            )));
        }
        let requested = address.wrapping_sub(image.load_bias);
        let output = engine.decompile(requested).map_err(|message| {
            DecompileError::External(format!("{} at {address:#x}: {message}", engine.name()))
        })?;
        let name = self
            .function_name(address)
            .unwrap_or_else(|| default_function_name(address, self.convention.wide()));
        let names = Names {
            session: self,
            image,
            entry: (address, &name),
        };
        // Ghidra's text starts with an empty line and ends with a newline; consumers split on
        // `\n` and index the line map by the result.
        let mut text = String::from("\n");
        let mut line_addresses = vec![Vec::new()];
        for line in &output.lines {
            text.push_str(&names.render(line));
            text.push('\n');
            let mut addresses: Vec<u64> = line
                .addresses
                .iter()
                .map(|a| a.wrapping_add(image.load_bias))
                .collect();
            addresses.sort_unstable();
            addresses.dedup();
            line_addresses.push(addresses);
        }
        line_addresses.push(Vec::new());
        let mut warnings = output.warnings;
        if output.unknown_callees {
            warnings.push("Unknown callee prototype: forwarded arguments or return types may be missing. The arguments of some calls are inferred.".into());
        }
        if lost_its_body(&output.lines, analysis, address) {
            warnings.push(
                "The pseudocode is empty but the function has instructions; read the assembly."
                    .into(),
            );
        }
        let mut notes = output.notes;
        notes.push(format!(
            "Pseudocode by {}; validate it against machine code.",
            engine.name()
        ));
        Ok(Decompilation {
            address,
            name: Some(name),
            calling_convention: self.convention,
            text,
            line_addresses,
            resolved_api_hashes: self.api_hashes_for_function(address).to_vec(),
            incomplete: !warnings.is_empty(),
            warnings,
            notes,
            exception_handling: Vec::new(),
            unknown_callees: output.unknown_callees,
            globals: Vec::new(),
            frame: Vec::new(),
            call_args: Vec::new(),
            call_pops: Vec::new(),
            timings: DecompilationTimings::external(self.initialization_ms, output.milliseconds),
        })
    }
}

/// A body with no statement for a function whose instructions do more than return.
fn lost_its_body(lines: &[ExternalLine], analysis: &Analysis, address: u64) -> bool {
    const TRIVIAL: usize = 3;
    let body: String = lines
        .iter()
        .map(|line| line.text.as_str())
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect();
    let empty = body
        .split_once('{')
        .is_some_and(|(_, rest)| rest.trim() == "}");
    empty
        && analysis.functions.get(&address).is_some_and(|function| {
            function.blocks.iter().map(|b| b.insns.len()).sum::<usize>() > TRIVIAL
        })
}

/// The names the rest of Binfera's output uses.
struct Names<'a> {
    session: &'a DecompilerSession,
    image: &'a LoadedImage,
    /// The function being printed; several exports can share its address.
    entry: (u64, &'a str),
}

impl Names<'_> {
    fn render(&self, line: &ExternalLine) -> String {
        let mut symbols: Vec<_> = line.symbols.iter().collect();
        symbols.sort_by_key(|(range, _)| range.start);
        let mut out = String::with_capacity(line.text.len() + 16);
        let mut at = 0;
        for (range, address) in symbols {
            let Some(old) = line.text.get(range.clone()).filter(|_| range.start >= at) else {
                continue;
            };
            let Some(before) = line.text.get(at..range.start) else {
                continue;
            };
            // The span can carry a cast or `&`, and string literals and comments have one too.
            let start = old
                .rfind([' ', '&', '*', '(', ')'])
                .map_or(0, |last| last + 1);
            let (prefix, identifier) = old.split_at(start);
            out.push_str(&self.plain(before));
            out.push_str(prefix);
            if old.contains('"') || identifier.is_empty() {
                out.push_str(identifier);
            } else {
                let address = address.wrapping_add(self.image.load_bias);
                out.push_str(&self.symbol(identifier, address));
            }
            at = range.end;
        }
        out.push_str(&self.plain(line.text.get(at..).unwrap_or_default()));
        out
    }

    fn symbol(&self, old: &str, address: u64) -> String {
        if address == self.entry.0 {
            return self.entry.1.to_owned();
        }
        if let Some(name) = self.session.function_name(address) {
            return name;
        }
        if let Some(import) = self.image.import_locations.get(&address) {
            // `kernel32.CreateFileW`, `*.malloc`.
            return import
                .rsplit_once('.')
                .map_or(import.as_str(), |(_, n)| n)
                .to_owned();
        }
        let generated = old.rsplit_once('_').is_some_and(|(_, digits)| {
            u64::from_str_radix(digits, 16)
                .is_ok_and(|value| value.wrapping_add(self.image.load_bias) == address)
        });
        if !generated {
            return old.to_owned();
        }
        let function = default_function_name(address, self.session.convention.wide());
        // `g_` is data even inside code: a jump table.
        if self.session.in_code(address) && !old.starts_with("g_") {
            return function;
        }
        function.replacen("FUN_", "DAT_", 1)
    }

    /// Text no symbol covers. Generated names are still renamed: an engine can return a line
    /// without its symbols.
    fn plain(&self, text: &str) -> String {
        const GENERATED: [&str; 3] = ["sub_", "g_", "import_"];
        let text = self.rebase(text);
        if !GENERATED.iter().any(|prefix| text.contains(prefix)) {
            return text;
        }
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let mut out = String::with_capacity(text.len() + 16);
        let mut rest = text.as_str();
        while let Some(start) = rest.find(word) {
            let (before, tail) = rest.split_at(start);
            let end = tail.find(|c| !word(c)).unwrap_or(tail.len());
            let (identifier, after) = tail.split_at(end);
            out.push_str(before);
            let address = GENERATED
                .iter()
                .find_map(|prefix| identifier.strip_prefix(prefix))
                .and_then(|digits| u64::from_str_radix(digits, 16).ok())
                .map(|value| value.wrapping_add(self.image.load_bias));
            match address {
                Some(address) => out.push_str(&self.symbol(identifier, address)),
                None => out.push_str(identifier),
            }
            rest = after;
        }
        out.push_str(rest);
        out
    }

    /// Dereferenced literal addresses (`*(uint64_t*)0x5048`) move with a loaded image. Other
    /// literals are left alone: nothing says they are addresses.
    fn rebase(&self, text: &str) -> String {
        const MARK: &str = "*)0x";
        if self.image.load_bias == 0 || !text.contains(MARK) {
            return text.to_owned();
        }
        let mut out = String::with_capacity(text.len() + 8);
        let mut rest = text;
        while let Some(at) = rest.find(MARK) {
            let (head, tail) = rest.split_at(at + MARK.len());
            let length = tail
                .find(|c: char| !c.is_ascii_hexdigit())
                .unwrap_or(tail.len());
            let (digits, after) = tail.split_at(length);
            out.push_str(head);
            match u64::from_str_radix(digits, 16)
                .map(|value| value.wrapping_add(self.image.load_bias))
            {
                Ok(address) if self.image.sections.iter().any(|s| s.contains_va(address)) => {
                    out.push_str(&format!("{address:x}"));
                }
                _ => out.push_str(digits),
            }
            rest = after;
        }
        out.push_str(rest);
        out
    }
}

impl DecompilationTimings {
    fn external(initialization_ms: f64, decompilation_ms: f64) -> Self {
        Self {
            initialization_ms,
            decompilation_ms,
            initial_ms: 0.0,
            data_ms: 0.0,
            returns_ms: 0.0,
            inference_ms: 0.0,
            print_ms: 0.0,
            analysis_passes: 0,
            inference_cache_hits: 0,
            inference_cache_misses: 0,
            inference_cache_invalidations: 0,
            inference_cache_evictions: 0,
            inference_invalidation_reasons: Vec::new(),
        }
    }
}
