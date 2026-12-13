#![forbid(unsafe_code)]

#[cfg(not(target_arch = "wasm32"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::parser::ValueSource;
use clap::{CommandFactory, FromArgMatches, Parser};

use binfera::api::{self, AnalysisError, PhaseTimings};
use binfera::capabilities::{find_dynamic_capabilities, find_static_capabilities, MatchingRuleSet};
use binfera::diff::{self, DiffError, Fingerprint, FingerprintOptions, Verdict};
use binfera::engine::MatchResults;
use binfera::extract::recovery::RecoveryError;
use binfera::freeze::Freeze;
use binfera::parallel::{AnalysisOptions, Jobs};
use binfera::rd::{ResultDocument, ARCH_AUTO, OS_AUTO};
use binfera::render::{default, verbose, vverbose};
use binfera::rules::{load_rule_directory, load_rule_sources, Rule};

#[cfg(all(feature = "decompiler", not(target_arch = "wasm32")))]
mod decompile_serve;
#[cfg(all(feature = "decompiler", not(target_arch = "wasm32")))]
mod decompile_workers;
#[cfg(not(target_arch = "wasm32"))]
mod embedded_rules;
mod family_cmd;
#[cfg(all(feature = "decompiler", not(target_arch = "wasm32")))]
mod zword;

// Supported input formats and native/managed detection are documented in docs/cli.md.
#[derive(Parser)]
#[command(name = "binfera", version = binfera::VERSION_STRING, about = "See what a binary does: capabilities, decompiled C and diffs for PE, ELF and Mach-O", long_about = None)]
#[command(group(clap::ArgGroup::new("decompile_batch_or_serve").args(["decompile_all", "decompile_serve"])))]
struct Cli {
    /// path to file to analyze (PE, ELF, Mach-O, or a freeze file)
    ///
    /// Optional only so `binfera fetch-rules` can run without one; every
    /// analysis still requires it.
    input_file: Option<PathBuf>,

    /// download the pinned rules (an explicit action -- binfera never
    /// fetches anything while analysing a sample)
    #[command(subcommand)]
    command: Option<Command>,

    /// path to rule file or directory [default: ./rules, else rules/ beside
    /// the executable, else the rules built into this binary]
    #[arg(short = 'r', long = "rules", env = "BINFERA_RULES_DIR", global = true)]
    rules: Option<PathBuf>,

    /// path to a .sig/.pat file or directory used to identify library
    /// functions; embedded signatures are used by default
    #[arg(short = 's', long = "signatures")]
    signatures: Option<PathBuf>,

    /// select input format
    #[arg(short = 'f', long = "format", value_enum, default_value_t = Format::Auto, global = true)]
    format: Format,

    /// Offline API hash pack for decompilation (defaults to the native Core pack).
    #[arg(long, global = true, value_name = "PATH")]
    api_hash_pack: Option<PathBuf>,

    /// Which decompiler writes the pseudocode [default: ghidra, the built-in one]. `zword` runs the
    /// separately installed zword program (experimental); functions, names, listings and graphs
    /// still come from binfera
    #[cfg(not(target_arch = "wasm32"))]
    #[arg(long, global = true, value_name = "ENGINE", env = "BINFERA_DECOMPILER", value_parser = ["ghidra", "zword"])]
    decompiler: Option<String>,

    /// With --decompiler zword: the zword executable [default: beside binfera, then PATH and the
    /// usual install directories]
    #[cfg(not(target_arch = "wasm32"))]
    #[arg(long, global = true, value_name = "PATH", env = "BINFERA_ZWORD")]
    zword: Option<PathBuf>,

    /// Decompile a supported native image function by virtual address (requires decompiler feature).
    /// Repeat the option for several functions; more than one needs --unit
    #[arg(long, value_parser = parse_function_address, conflicts_with_all = ["dump_code_layout", "dump_features", "dump_matches", "file_only", "signatures", "tag"])]
    decompile_function: Vec<u64>,

    /// Emulate one function by virtual address and emit JSON (requires decompiler feature).
    #[arg(long, value_parser = parse_function_address, conflicts_with_all = ["decompile_function", "decompile_all", "image_info", "dump_code_layout", "dump_features", "dump_matches", "file_only", "signatures", "tag"])]
    emulate: Option<u64>,

    /// Integer/pointer arguments, decimal or 0x-prefixed hex; repeat for each ABI slot.
    #[arg(long, requires = "emulate", value_parser = parse_emulation_value)]
    emulate_arg: Vec<u64>,

    /// Read a full emulation request as JSON from stdin.
    #[arg(long, requires = "emulate", conflicts_with = "emulate_arg")]
    emulate_request: bool,

    /// Execute each recovered call site, starting from its caller's entry.
    #[arg(long, requires = "emulate")]
    emulate_call_sites: bool,

    #[arg(long, requires = "emulate")]
    emulate_max_steps: Option<u64>,

    #[arg(long, requires = "emulate")]
    emulate_timeout_ms: Option<u32>,

    /// Maximum call sites to execute (1..128; default 32).
    #[arg(long, requires = "emulate_call_sites")]
    emulate_max_sites: Option<usize>,

    /// With --decompile-function: emit a self-contained C translation unit (prelude, types,
    /// callee prototypes from the type archive, marked guesses for the rest, the function
    /// bodies) that a C compiler accepts. With --json the guesses are listed
    #[arg(long, requires = "decompile_function")]
    unit: bool,

    /// Decompile every recovered function of a supported native image, streaming one JSON
    /// object per line (requires decompiler feature). Used by the web UI.
    #[arg(long, conflicts_with_all = ["decompile_function", "dump_code_layout", "dump_features", "dump_matches", "file_only", "signatures", "tag"])]
    decompile_all: bool,

    /// Answer decompilation and query requests over stdin/stdout JSONL from one analysis of the
    /// file (requires decompiler feature). The first record is the function inventory; see
    /// "Query contract" in docs/cli.md for the requests and records.
    #[arg(long, conflicts_with_all = ["decompile_function", "emulate", "image_info", "dump_code_layout", "dump_features", "dump_matches", "file_only", "signatures", "tag"])]
    decompile_serve: bool,

    /// Answer one query-contract request and exit: functions, strings, or (with --address)
    /// callers, callees, xrefs, disasm, decompile. Prints one JSON record (requires decompiler
    /// feature). Never runs or changes the sample.
    #[arg(long, value_name = "OP", value_parser = clap::builder::PossibleValuesParser::new(["decompile", "functions", "callers", "callees", "xrefs", "disasm", "strings"]), conflicts_with_all = ["decompile_function", "decompile_all", "decompile_serve", "emulate", "image_info", "packing", "triage", "dump_code_layout", "dump_features", "dump_matches", "file_only", "signatures", "tag"])]
    query: Option<String>,

    /// With --query: the virtual address the request is about.
    #[arg(long, value_name = "ADDR", value_parser = parse_function_address, requires = "query")]
    address: Option<u64>,

    /// With --decompile-all: decompile only shard INDEX of COUNT (`INDEX/COUNT`, zero-based). Every
    /// shard lists all functions in its `start` record. Recovered functions are balanced by
    /// instruction count, and running all COUNT shards covers each of them once. A callee that
    /// recovery never listed is decompiled by each shard that finds it, so consumers must dedupe by address
    #[arg(long, value_name = "INDEX/COUNT", value_parser = parse_shard, requires = "decompile_all")]
    shard: Option<(usize, usize)>,

    /// Invocation-local recovery handoff used by the native worker pool.
    #[arg(long, hide = true, requires = "decompile_batch_or_serve")]
    decompile_cache: Option<PathBuf>,

    /// Report progress through recovery, capability extraction and matching on stderr, as JSON
    /// lines: `{"type":"progress","phase":"match","done":120,"total":480}`.
    #[arg(long)]
    progress: bool,

    /// Leave resource-limited functions for an explicit retry.
    #[arg(long, requires = "decompile_all", conflicts_with = "decompile_retry")]
    no_resource_retry: bool,

    #[arg(long, hide = true, value_parser = parse_function_address, requires = "decompile_all", conflicts_with = "shard")]
    decompile_retry: Vec<u64>,

    /// With --decompile-all: add every seeded address's evidence kinds and the chained x64
    /// unwind fragments to the `start` record, for `scripts/bench/recovery.py`. Runs in-process
    #[arg(long, hide = true, requires = "decompile_all")]
    start_evidence: bool,

    /// Rank functions from native recovery, or attach profiles to a decompilation inventory.
    #[arg(long, requires = "input_file", conflicts_with_all = ["image_info", "decompile_function", "dump_code_layout", "dump_features", "dump_matches", "emulate"])]
    triage: bool,

    /// Use the trusted string filter from a family pack when profiling.
    #[arg(long, requires = "triage", value_name = "PACK")]
    triage_pack: Option<PathBuf>,

    /// Use a completed `--json` capability report to refine standalone triage.
    #[arg(
        long,
        requires = "triage",
        conflicts_with = "decompile_batch_or_serve",
        value_name = "JSON"
    )]
    triage_capa: Option<PathBuf>,

    /// Retry an explicitly selected function with a larger budget for baseline analysis.
    #[arg(long, requires = "decompile_function")]
    resource_retry: bool,

    /// Emit normalized image headers, mappings, imports and exports without code recovery.
    #[arg(long, conflicts_with_all = ["decompile_all", "decompile_function", "dump_code_layout", "dump_features", "dump_matches", "file_only", "signatures", "tag"])]
    image_info: bool,

    /// Classify in-place packing, embedded payloads and installer wrappers.
    #[arg(long, conflicts_with_all = ["image_info", "decompile_all", "decompile_function", "decompile_serve", "emulate", "triage", "dump_code_layout", "dump_features", "dump_matches", "file_only"])]
    packing: bool,

    /// Try x86/x64 raw code when image inspection finds no executable header.
    #[arg(long, requires = "image_info")]
    guess_shellcode: bool,

    /// emit JSON instead of text
    #[arg(short = 'j', long = "json", global = true)]
    json: bool,

    /// enable verbose result document (no effect with --json). Repeating
    /// the short flag (`-vv`, via clap's short-flag clustering) selects
    /// vverbose, matching upstream's separate `-v`/`-vv` flags.
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::Count)]
    verbose: u8,

    /// enable very verbose result document (no effect with --json)
    #[arg(long = "vverbose")]
    vverbose: bool,

    /// filter on rule meta field values
    #[arg(short = 't', long = "tag")]
    tag: Option<String>,

    /// select sample OS: auto, linux, macos, windows
    #[arg(long = "os", default_value = OS_AUTO)]
    os: String,

    /// select sample architecture (binfera addition; upstream has no
    /// `--arch` flag)
    #[arg(long = "arch", default_value = ARCH_AUTO, global = true)]
    arch: String,

    /// disable all output but errors
    #[arg(short = 'q', long = "quiet")]
    quiet: bool,

    /// number of threads used for rule parsing and for per-function feature
    /// extraction and matching [default: logical cores, capped by the work items].
    /// Capability results are byte-identical across job counts.
    /// With --decompile-all, use up to N native worker processes, capped at
    /// 16 and the available cores [default: up to 8 available cores for
    /// larger batches]. Use --jobs 1 for serial decompilation. Recovery is
    /// prepared once; function records stream as workers finish.
    /// Native x86/x64 PE startup uses up to N threads to load bundled signatures
    /// [default: available cores, capped by the number of databases].
    #[arg(long = "jobs", value_name = "N", value_parser = parse_jobs, global = true)]
    jobs: Option<Jobs>,

    /// refuse a file once code recovery has decoded N instructions, before it runs out of memory
    /// (exit code 14). Memory grows with the instructions decoded, roughly 0.6 to 1.3 KB each.
    /// 0 removes the limit [default: no limit; 2500000 in the WebAssembly build]
    #[arg(long = "max-instructions", value_name = "N", global = true)]
    max_instructions: Option<usize>,

    /// print per-phase timings (rule loading, extraction, matching, result
    /// construction, total) to stderr
    #[arg(long = "timing")]
    timing: bool,

    /// print "<rule name>@<address>" lines (one per matched location),
    /// sorted for deterministic diffing -- a difftest debug surface, kept
    /// alongside `-j`.
    #[arg(long = "dump-matches", hide = true)]
    dump_matches: bool,

    /// print "<scope>\t<feature>\t<address>" lines (one per extracted
    /// global/file feature), sorted for deterministic diffing -- a difftest
    /// debug surface, the raw-feature-set counterpart to `--dump-matches`.
    #[arg(long = "dump-features", hide = true)]
    dump_features: bool,

    /// Keep raw PE/ELF analysis on the file-scope extractors, skipping code
    /// recovery. Used only by the file-scope differential gate.
    #[arg(long = "file-only", hide = true)]
    file_only: bool,

    /// Emit recovered functions, basic blocks, seeds, and diagnostics as
    /// deterministic JSON for the code-layout differential gate.
    #[arg(long = "dump-code-layout", hide = true)]
    dump_code_layout: bool,
}

#[derive(clap::Subcommand)]
enum Command {
    /// Clone the pinned rules release into a directory (default:
    /// `./rules`), so `binfera` can find it without `-r`.
    ///
    /// Release archives already ship the rules; this is for `cargo install`
    /// users and source checkouts without the submodule. It runs `git`, and
    /// only when you ask -- analysis never reaches the network.
    FetchRules {
        /// where to clone into
        #[arg(default_value = "rules")]
        directory: PathBuf,

        /// rules release to fetch [default: the pinned one this binary
        /// targets]
        #[arg(long = "ref")]
        reference: Option<String>,
    },

    /// Run the local Model Context Protocol server on stdin/stdout.
    ///
    /// Lets an MCP client (Claude Code, Codex) open binaries, read decompiled code and save
    /// annotations and reports into persistent Binfera projects. No network listener is opened;
    /// logs go to stderr. Register with `claude mcp add --scope user binfera -- binfera mcp`.
    #[cfg(not(target_arch = "wasm32"))]
    Mcp,

    /// Compare two binaries: file structure, functions and capabilities.
    ///
    /// Each input is a binary or a file written by `binfera fingerprint`. Exits 0 when nothing
    /// compared differs, 1 when something does, and with the usual error codes otherwise.
    Diff {
        /// the older or reference file
        a: PathBuf,
        /// the file to compare with it
        b: PathBuf,

        /// skip rule matching; only file structure and functions are compared
        #[arg(long = "no-capabilities")]
        no_capabilities: bool,

        /// A's `--json` result document, instead of running the rules
        #[arg(
            long = "caps-a",
            alias = "capa-a",
            value_name = "FILE",
            requires = "caps_b"
        )]
        caps_a: Option<PathBuf>,

        /// B's `--json` result document, instead of running the rules
        #[arg(
            long = "caps-b",
            alias = "capa-b",
            value_name = "FILE",
            requires = "caps_a"
        )]
        caps_b: Option<PathBuf>,

        /// compare one pair of functions down to their instructions
        #[arg(long = "pair", value_name = "A:B", value_parser = parse_pair)]
        pair: Option<(u64, u64)>,

        /// with --pair: the function match as a JSON list of [a, b] addresses, for fingerprints
        /// that hold only the listings. Otherwise it is worked out from the inputs
        #[arg(long = "function-map", value_name = "FILE", requires = "pair")]
        function_map: Option<PathBuf>,
    },

    /// Write the facts `binfera diff` compares, one JSON object per line, to stdout.
    Fingerprint {
        input: PathBuf,

        /// leave out function listings, which `diff --pair` needs
        #[arg(long = "no-detail")]
        no_detail: bool,
    },

    /// Print the version, rules release, source commit and query-contract schema.
    ///
    /// With --json, one JSON object for tools that record which binfera produced a result.
    Version,

    /// Query offline malware-family and trusted-software fingerprint packs.
    Family {
        #[command(subcommand)]
        command: family_cmd::FamilyCommand,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Format {
    Auto,
    Pe,
    Elf,
    Sc32,
    Sc64,
    Freeze,
    Dotnet,
    /// A binfera extension: pinned capa has no Mach-O loader. `Auto` also
    /// detects it, after PE and ELF.
    Macho,
}

impl From<Format> for api::Format {
    fn from(f: Format) -> api::Format {
        match f {
            Format::Auto => api::Format::Auto,
            Format::Pe => api::Format::Pe,
            Format::Elf => api::Format::Elf,
            Format::Sc32 => api::Format::Sc32,
            Format::Sc64 => api::Format::Sc64,
            Format::Freeze => api::Format::Freeze,
            Format::Dotnet => api::Format::Dotnet,
            Format::Macho => api::Format::Macho,
        }
    }
}

// exit codes mirrored from capa/main.py's E_* constants. E_INVALID_SIG and
// E_INVALID_FILE_TYPE no longer appear here: both errors now originate
// inside `binfera::api`, which carries its own copies
// (`AnalysisError::exit_code`) -- see `impl From<AnalysisError> for
// CliError` below.
const E_MISSING_FILE: u8 = 11;
const E_INVALID_RULE: u8 = 12;
const E_CORRUPT_FILE: u8 = 13;
const E_FILE_LIMITATION: u8 = 14;

struct CliError {
    code: u8,
    message: String,
}

impl CliError {
    fn new(code: u8, message: impl Into<String>) -> CliError {
        CliError {
            code,
            message: message.into(),
        }
    }
}

/// `binfera::api::AnalysisError`'s message text and exit code already
/// reproduce what this binary produced for the same failure before the
/// analysis API was hoisted into the library -- see that type's doc comment.
impl From<AnalysisError> for CliError {
    fn from(e: AnalysisError) -> CliError {
        CliError::new(e.exit_code(), e.to_string())
    }
}

/// Modes that never read rules. An explicit `--rules` with one of them is a mistake worth
/// reporting; `BINFERA_RULES_DIR` in the environment is not, so this is checked here rather
/// than as a clap conflict (clap counts an environment value as the argument being present).
const RULELESS_MODES: [(&str, &str); 6] = [
    (
        "decompile_function",
        "--decompile-function <DECOMPILE_FUNCTION>",
    ),
    ("emulate", "--emulate <EMULATE>"),
    ("decompile_all", "--decompile-all"),
    ("decompile_serve", "--decompile-serve"),
    ("query", "--query <OP>"),
    ("image_info", "--image-info"),
];

fn explicit_rules_conflict(matches: &clap::ArgMatches) -> Option<&'static str> {
    let given = |id: &str| matches.value_source(id) == Some(ValueSource::CommandLine);
    if !given("rules") {
        return None;
    }
    RULELESS_MODES
        .iter()
        .find(|(id, _)| given(id))
        .map(|(_, flag)| *flag)
}

fn main() -> ExitCode {
    let matches = Cli::command().get_matches();
    if let Some(flag) = explicit_rules_conflict(&matches) {
        Cli::command()
            .error(
                clap::error::ErrorKind::ArgumentConflict,
                format!("the argument '{flag}' cannot be used with '--rules <RULES>'"),
            )
            .exit();
    }
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    if cli.progress {
        binfera::progress::set_hook(report_progress);
    }
    match run(&cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {}", e.message);
            ExitCode::from(e.code)
        }
    }
}

/// Writes a progress report to stderr: every change of phase, the end of a phase, and otherwise
/// at most ten a second, so a fast loop does not flood the stream.
fn report_progress(phase: &str, done: usize, total: usize) {
    use std::io::Write;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    // Avoid acquiring the global mutex and reading the hardware clock on every function across
    // parallel worker threads (slow on VMs with trapped clocks). Phase starts (done == 0) and
    // completions (done == total) always pass; intermediate ticks stride up to 64 on large batches.
    let stride = (total / 128).clamp(1, 64);
    if done != 0 && done != total && !done.is_multiple_of(stride) {
        return;
    }
    static LAST: Mutex<Option<(String, Instant)>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let now = Instant::now();
    let due = match last.as_ref() {
        Some((previous, at)) => {
            previous != phase
                || done == total
                || now.duration_since(*at) >= Duration::from_millis(100)
        }
        None => true,
    };
    if !due {
        return;
    }
    *last = Some((phase.to_owned(), now));
    let line =
        serde_json::json!({"type": "progress", "phase": phase, "done": done, "total": total});
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

enum RuleSource {
    Directory(PathBuf),
    #[cfg(not(target_arch = "wasm32"))]
    Embedded,
}

impl RuleSource {
    fn label(&self) -> String {
        match self {
            RuleSource::Directory(dir) => canonical_path_string(dir),
            #[cfg(not(target_arch = "wasm32"))]
            RuleSource::Embedded => embedded_rules::label().to_owned(),
        }
    }

    fn is_missing_default(&self, explicit: bool) -> bool {
        match self {
            RuleSource::Directory(dir) => !explicit && !dir.is_dir(),
            #[cfg(not(target_arch = "wasm32"))]
            RuleSource::Embedded => false,
        }
    }

    fn load(&self, options: &AnalysisOptions, hint: bool) -> Result<Vec<Rule>, CliError> {
        match self {
            RuleSource::Directory(dir) => load_rule_directory(dir, options).map_err(|e| {
                let suffix = if hint {
                    "\nPoint --rules (or BINFERA_RULES_DIR) at a directory of rules, or run `binfera fetch-rules`."
                } else {
                    ""
                };
                CliError::new(
                    E_INVALID_RULE,
                    format!("loading rules from {}: {e}{suffix}", dir.display()),
                )
            }),
            #[cfg(not(target_arch = "wasm32"))]
            RuleSource::Embedded => {
                let entries = embedded_rules::entries().ok_or_else(|| {
                    CliError::new(
                        E_INVALID_RULE,
                        "embedded rule pack is empty or corrupt".to_owned(),
                    )
                })?;
                load_rule_sources(&entries, options).map_err(|e| {
                    CliError::new(E_INVALID_RULE, format!("loading embedded rules: {e}"))
                })
            }
        }
    }
}

impl Cli {
    /// The rule source to load, resolving the default when neither
    /// `--rules` nor `BINFERA_RULES_DIR` was given.
    ///
    /// `./rules` comes first: that is a source checkout with the capa-rules
    /// submodule initialised, and it is what every existing invocation means.
    /// The fallback is `rules/` beside the executable, which is how the release
    /// archive is laid out -- without it, an unpacked archive only works when
    /// the working directory happens to be the archive's own. Last, the rules
    /// built into the binary are parsed directly from memory.
    fn rule_source(&self) -> RuleSource {
        if let Some(explicit) = &self.rules {
            return RuleSource::Directory(explicit.clone());
        }
        // The variable's old name, still honoured.
        if let Some(legacy) = std::env::var_os("CAPA_RULES_DIR").filter(|v| !v.is_empty()) {
            return RuleSource::Directory(PathBuf::from(legacy));
        }
        // An empty folder (an uninitialised submodule, say) is not a rule set: skip it.
        let has_rules = |dir: &std::path::Path| {
            std::fs::read_dir(dir).is_ok_and(|mut entries| {
                entries.any(|e| e.is_ok_and(|e| !e.file_name().to_string_lossy().starts_with('.')))
            })
        };
        let cwd_rules = PathBuf::from("rules");
        if has_rules(&cwd_rules) {
            return RuleSource::Directory(cwd_rules);
        }
        if let Some(beside_exe) = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join("rules")))
            .filter(|beside_exe| has_rules(beside_exe))
        {
            return RuleSource::Directory(beside_exe);
        }
        // Last, the rules built into the binary, parsed directly from memory.
        #[cfg(not(target_arch = "wasm32"))]
        if embedded_rules::is_available() {
            return RuleSource::Embedded;
        }
        RuleSource::Directory(cwd_rules)
    }

    /// The analysis-shaped knobs `binfera::api` reads. `os`/`arch` collapse
    /// their `"auto"` CLI sentinel to `None` here -- `api`'s `AnalysisOptions`
    /// uses `Option` so [`AnalysisOptions::SERIAL`] can stay a `const` (see
    /// its doc comment); presentation flags (`--json`, verbosity, `--timing`,
    /// the `--dump-*` debug flags) stay on `Cli` and never reach this struct.
    fn analysis_options(&self) -> AnalysisOptions {
        AnalysisOptions {
            jobs: self.jobs.unwrap_or_else(Jobs::available),
            format: self.format.into(),
            os: (self.os != OS_AUTO).then(|| self.os.clone()),
            arch: (self.arch != ARCH_AUTO).then(|| self.arch.clone()),
            file_only: self.file_only,
            signatures_path: self.signatures.clone(),
        }
    }
}

/// `--shard`'s value parser: `INDEX/COUNT` with `INDEX < COUNT`.
fn parse_shard(raw: &str) -> Result<(usize, usize), String> {
    let invalid = || format!("`{raw}` is not a shard of the form INDEX/COUNT with INDEX < COUNT");
    let (index, count) = raw.split_once('/').ok_or_else(invalid)?;
    let index: usize = index.parse().map_err(|_| invalid())?;
    let count: usize = count.parse().map_err(|_| invalid())?;
    if count == 0 || index >= count {
        return Err(invalid());
    }
    Ok((index, count))
}

/// `--jobs`' value parser, so `--jobs 0` fails at argument-parsing time with
/// clap's own contextual message (flag name, offending value, and the reason)
/// rather than somewhere inside the analysis.
fn parse_jobs(raw: &str) -> Result<Jobs, String> {
    let count: usize = raw
        .parse()
        .map_err(|_| format!("`{raw}` is not a whole number of threads"))?;
    Jobs::new(count).map_err(|e| e.to_string())
}

/// Wall-clock time per analysis phase, printed by `--timing` and consumed by
/// `scripts/bench.py`. Separated because the phases scale differently:
/// rule loading is fixed per invocation, extraction and matching are the two
/// that `--jobs` can move, and only a split like this can show which one a
/// change actually affected.
///
/// `rules` and `total` are this binary's own bookkeeping (rule loading stays
/// a CLI-side step, ahead of `binfera::api`, per that module's doc
/// comment); the other four fold in from an [`api::PhaseTimings`] returned by
/// [`api::load_input`]/[`api::analyze_with_timings`].
#[derive(Default)]
struct Timings {
    rules: Duration,
    load_and_recover: Duration,
    extraction: Duration,
    matching: Duration,
    result: Duration,
    total: Duration,
}

impl Timings {
    fn report(&self) {
        for (phase, elapsed) in [
            ("rules", self.rules),
            ("load+recovery", self.load_and_recover),
            ("extraction", self.extraction),
            ("matching", self.matching),
            ("result", self.result),
            ("total", self.total),
        ] {
            eprintln!("timing\t{phase}\t{:.6}", elapsed.as_secs_f64());
        }
    }

    fn fold_phases(&mut self, phases: &PhaseTimings) {
        self.load_and_recover += phases.load_and_recover;
        self.extraction += phases.extraction;
        self.matching += phases.matching;
        self.result += phases.result;
    }
}

fn timed<T>(slot: &mut Duration, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let value = f();
    *slot += start.elapsed();
    value
}

fn run(cli: &Cli) -> Result<ExitCode, CliError> {
    if let Some(limit) = cli.max_instructions {
        binfera::extract::recovery::set_instruction_limit((limit > 0).then_some(limit));
    }

    match &cli.command {
        Some(Command::FetchRules {
            directory,
            reference,
        }) => {
            fetch_rules(directory, reference.as_deref())?;
            return Ok(ExitCode::SUCCESS);
        }
        #[cfg(not(target_arch = "wasm32"))]
        Some(Command::Mcp) => {
            let exe = std::env::current_exe().map_err(|e| {
                CliError::new(
                    E_CORRUPT_FILE,
                    format!("cannot locate the binfera executable: {e}"),
                )
            })?;
            // Without a flag, agents see the text the desktop app shows.
            let decompiler = cli
                .decompiler
                .as_deref()
                .and_then(binfera_project::Decompiler::parse)
                .unwrap_or_else(
                    || binfera_project::Decompiler::saved(&binfera_project::data_dir()),
                );
            let decompiler = binfera_project::DecompilerChoice::new(
                decompiler,
                cli.zword.as_deref(),
                Some(&exe),
            );
            binfera_mcp::serve_stdio_with_options(
                exe,
                binfera::VERSION_STRING,
                cli.api_hash_pack.as_deref(),
                decompiler,
            )
            .map_err(|e| CliError::new(E_CORRUPT_FILE, format!("mcp server: {e}")))?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(Command::Fingerprint { input, no_detail }) => {
            run_fingerprint(cli, input, !no_detail)?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(Command::Version) => {
            print_version(cli.json);
            return Ok(ExitCode::SUCCESS);
        }
        Some(Command::Family { command }) => {
            family_cmd::run_family_command(command, cli.json, cli.max_instructions.is_none())?;
            return Ok(ExitCode::SUCCESS);
        }
        Some(Command::Diff {
            a,
            b,
            no_capabilities,
            caps_a,
            caps_b,
            pair,
            function_map,
        }) => {
            let capabilities = match (caps_a, caps_b) {
                (Some(left), Some(right)) => DiffCapabilities::Files(left, right),
                _ if *no_capabilities => DiffCapabilities::None,
                _ => DiffCapabilities::Rules,
            };
            return run_diff(cli, a, b, capabilities, *pair, function_map.as_deref());
        }
        None => {}
    }

    let started = Instant::now();
    let mut timings = Timings::default();
    let result = run_analysis(cli, &mut timings);
    timings.total = started.elapsed();
    if cli.timing && cli.decompile_function.is_empty() {
        timings.report();
    }
    result.map(|()| ExitCode::SUCCESS)
}

enum DiffCapabilities<'a> {
    None,
    Rules,
    Files(&'a PathBuf, &'a PathBuf),
}

/// `A:B`, two function addresses.
fn parse_pair(raw: &str) -> Result<(u64, u64), String> {
    let (a, b) = raw
        .split_once(':')
        .ok_or_else(|| format!("`{raw}` is not a pair of addresses of the form A:B"))?;
    Ok((parse_function_address(a)?, parse_function_address(b)?))
}

fn read_input(path: &std::path::Path) -> Result<Vec<u8>, CliError> {
    std::fs::read(path)
        .map_err(|e| CliError::new(E_MISSING_FILE, format!("reading {}: {e}", path.display())))
}

fn diff_error(error: DiffError) -> CliError {
    match error {
        DiffError::Analysis(error) => CliError::from(error),
        DiffError::Recovery(ref too_large @ RecoveryError::TooLarge { .. }) => {
            CliError::new(E_FILE_LIMITATION, too_large.to_string())
        }
        other => CliError::new(E_CORRUPT_FILE, other.to_string()),
    }
}

fn fingerprint_of(
    cli: &Cli,
    path: &std::path::Path,
    bytes: &[u8],
    detail: bool,
) -> Result<Fingerprint, CliError> {
    if diff::is_fingerprint(bytes) {
        return Fingerprint::read_ndjson(bytes).map_err(diff_error);
    }
    let options = FingerprintOptions {
        format: cli.format.into(),
        arch: (cli.arch != ARCH_AUTO).then(|| cli.arch.clone()),
        detail,
        name: path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default(),
    };
    diff::fingerprint(bytes, &options).map_err(diff_error)
}

fn run_fingerprint(cli: &Cli, input: &std::path::Path, detail: bool) -> Result<(), CliError> {
    let bytes = read_input(input)?;
    let print = fingerprint_of(cli, input, &bytes, detail)?;
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    print.write_ndjson(&mut out).map_err(diff_error)
}

fn read_result_document(path: &std::path::Path) -> Result<ResultDocument, CliError> {
    let bytes = std::fs::read(path)
        .map_err(|e| CliError::new(E_MISSING_FILE, format!("reading {}: {e}", path.display())))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| CliError::new(E_CORRUPT_FILE, format!("reading {}: {e}", path.display())))
}

/// Runs the rules over both binaries. A failure on one sample is reported rather than fatal: the
/// rest of the comparison still stands.
fn diff_analyses(
    cli: &Cli,
    inputs: [(&std::path::Path, &[u8]); 2],
    warnings: &mut Vec<String>,
) -> Result<Option<(ResultDocument, ResultDocument)>, CliError> {
    if inputs.iter().any(|(_, bytes)| diff::is_fingerprint(bytes)) {
        warnings.push(
            "capabilities were not compared: a fingerprint has no code to run rules over; pass --caps-a and --caps-b"
                .to_string(),
        );
        return Ok(None);
    }
    let rule_source = cli.rule_source();
    if rule_source.is_missing_default(cli.rules.is_some()) {
        warnings.push(
            "capabilities were not compared: no rules found; pass --rules or run `binfera fetch-rules`"
                .to_string(),
        );
        return Ok(None);
    }
    let options = cli.analysis_options();
    let rules = rule_source.load(&options, false)?;
    let ruleset = MatchingRuleSet::new(rules)
        .map_err(|e| CliError::new(E_INVALID_RULE, format!("building the rule set: {e}")))?;
    let rules_path = rule_source.label();
    let mut analyze = |(path, bytes): (&std::path::Path, &[u8])| {
        let input = api::Input {
            bytes,
            sample_path: canonical_path_string(path),
            rules_paths: vec![rules_path.clone()],
            argv: Some(Vec::new()),
        };
        api::analyze(&input, &ruleset, &options)
            .map_err(|e| {
                warnings.push(format!(
                    "capabilities were not compared: {}: {e}",
                    path.display()
                ))
            })
            .ok()
    };
    let [left, right] = inputs;
    Ok(analyze(left).zip(analyze(right)))
}

fn run_diff(
    cli: &Cli,
    a: &std::path::Path,
    b: &std::path::Path,
    capabilities: DiffCapabilities<'_>,
    pair: Option<(u64, u64)>,
    function_map: Option<&std::path::Path>,
) -> Result<ExitCode, CliError> {
    let (bytes_a, bytes_b) = (read_input(a)?, read_input(b)?);
    let detail = pair.is_some();
    let print_a = fingerprint_of(cli, a, &bytes_a, detail)?;
    let print_b = fingerprint_of(cli, b, &bytes_b, detail)?;

    if let Some((at_a, at_b)) = pair {
        let missing = |at: u64, path: &std::path::Path| {
            CliError::new(
                E_CORRUPT_FILE,
                format!("{} has no listing for function {at:#x}", path.display()),
            )
        };
        let left = print_a.details.get(&at_a).ok_or_else(|| missing(at_a, a))?;
        let right = print_b.details.get(&at_b).ok_or_else(|| missing(at_b, b))?;
        let forward: BTreeMap<u64, u64> = match function_map {
            Some(path) => {
                let bytes = std::fs::read(path).map_err(|e| {
                    CliError::new(E_MISSING_FILE, format!("reading {}: {e}", path.display()))
                })?;
                serde_json::from_slice::<Vec<(u64, u64)>>(&bytes)
                    .map_err(|e| {
                        CliError::new(E_CORRUPT_FILE, format!("reading {}: {e}", path.display()))
                    })?
                    .into_iter()
                    .collect()
            }
            None => diff::function_map(&print_a, &print_b),
        };
        let diff = diff::diff_functions(left, right, Some(&forward));
        if cli.json {
            serde_json::to_writer(std::io::stdout().lock(), &diff)
                .map_err(|e| CliError::new(E_CORRUPT_FILE, e.to_string()))?;
            println!();
        } else {
            print!("{}", binfera::render::diff::render_pair(&diff));
        }
        return Ok(ExitCode::SUCCESS);
    }

    let mut warnings = Vec::new();
    let documents = match capabilities {
        DiffCapabilities::None => None,
        DiffCapabilities::Files(left, right) => {
            Some((read_result_document(left)?, read_result_document(right)?))
        }
        DiffCapabilities::Rules => diff_analyses(
            cli,
            [(a, bytes_a.as_slice()), (b, bytes_b.as_slice())],
            &mut warnings,
        )?,
    };
    let mut document = diff::compare(
        &print_a,
        &print_b,
        documents.as_ref().map(|(left, right)| (left, right)),
    );
    document.warnings.extend(warnings);
    if cli.json {
        serde_json::to_writer(std::io::stdout().lock(), &document)
            .map_err(|e| CliError::new(E_CORRUPT_FILE, e.to_string()))?;
        println!();
    } else {
        print!("{}", binfera::render::diff::render(&document));
    }
    Ok(match document.verdict {
        Verdict::Changed => ExitCode::from(1),
        Verdict::Identical | Verdict::Equivalent => ExitCode::SUCCESS,
    })
}

/// `capa fetch-rules`: clone the pinned capa-rules release.
///
/// Shelling out to `git` rather than linking an HTTP or git client: this is a
/// one-shot convenience the user invoked by name, `git` is already installed
/// wherever a checkout came from, and a network stack inside the analysis
/// binary is exactly what "no auto-download at analysis time" is meant to
/// avoid having.
fn fetch_rules(directory: &std::path::Path, reference: Option<&str>) -> Result<(), CliError> {
    const RULES_REPO: &str = "https://github.com/mandiant/capa-rules.git";
    let reference = reference.unwrap_or(binfera::RULES_PIN);

    if directory.exists() {
        return Err(CliError::new(
            E_MISSING_FILE,
            format!(
                "{} already exists; remove it or pass another directory",
                directory.display()
            ),
        ));
    }

    eprintln!(
        "cloning {RULES_REPO} at {reference} into {}",
        directory.display()
    );
    let status = std::process::Command::new("git")
        .args(["clone", "--depth", "1", "--branch", reference, RULES_REPO])
        .arg(directory)
        .status()
        .map_err(|e| {
            CliError::new(
                E_MISSING_FILE,
                format!(
                    "running git: {e}\n`binfera fetch-rules` needs git on PATH; alternatively \
                         download the rules from {RULES_REPO} yourself and point -r at them."
                ),
            )
        })?;
    if !status.success() {
        return Err(CliError::new(
            E_MISSING_FILE,
            format!("git clone failed ({status})"),
        ));
    }
    eprintln!(
        "rules ready: {} (binfera {} uses rules {})",
        directory.display(),
        binfera::version(),
        binfera::RULES_PIN
    );
    Ok(())
}

/// Canonicalizes a path for `meta.sample.path`/`meta.analysis.rules`,
/// falling back to the given path unchanged if canonicalization fails (a
/// relative path under a working directory that's since moved, say) --
/// matches the pre-hoist behavior exactly.
fn canonical_path_string(path: &std::path::Path) -> String {
    path.canonicalize()
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

fn run_analysis(cli: &Cli, timings: &mut Timings) -> Result<(), CliError> {
    let options = cli.analysis_options();

    let Some(input_file) = cli.input_file.as_ref() else {
        return Err(CliError::new(
            E_MISSING_FILE,
            "no input file given\nUsage: binfera [OPTIONS] <INPUT_FILE>, or `binfera fetch-rules` to \
             download the pinned rules first.",
        ));
    };

    if !input_file.exists() {
        return Err(CliError::new(
            E_MISSING_FILE,
            format!("input file does not exist: {}", input_file.display()),
        ));
    }

    let bytes = read_input(input_file)?;

    if cli.decompile_serve {
        return run_decompile_serve(&bytes, cli);
    }

    if let Some(op) = &cli.query {
        return run_query(&bytes, cli, op, cli.address);
    }

    if cli.packing {
        let packed = if matches!(cli.format, Format::Sc32 | Format::Sc64) {
            None
        } else {
            binfera::packing::detect_bytes(&bytes)
        };
        if cli.json {
            println!("{}", serde_json::json!({ "packed": packed }));
        } else if let Some(packing) = packed {
            println!("{}", packing.summary());
            for evidence in packing.evidence {
                println!("  {evidence}");
            }
        } else {
            println!("No packing indicators");
        }
        return Ok(());
    }

    if cli.image_info {
        let info = match cli.format {
            Format::Sc32 => binfera::image_info::inspect_shellcode(&bytes, Some(false)),
            Format::Sc64 => binfera::image_info::inspect_shellcode(&bytes, Some(true)),
            _ if cli.guess_shellcode
                && !binfera::extract::looks_like_pe(&bytes)
                && !binfera::extract::looks_like_elf(&bytes)
                && !binfera::extract::looks_like_macho(&bytes) =>
            {
                binfera::image_info::inspect_shellcode(&bytes, None)
            }
            _ => binfera::image_info::inspect(&bytes, Some(&cli.arch)),
        }
        .map_err(|e| CliError::new(E_CORRUPT_FILE, e.to_string()))?;
        serde_json::to_writer(std::io::stdout().lock(), &info)
            .map_err(|e| CliError::new(E_CORRUPT_FILE, e.to_string()))?;
        println!();
        return Ok(());
    }

    if cli.emulate.is_some() || !cli.decompile_function.is_empty() || cli.dump_code_layout {
        let repaired = binfera::extract::elf::without_corrupt_section_headers(&bytes);
        let bytes = repaired.as_deref().unwrap_or(&bytes);
        if let Some(address) = cli.emulate {
            return run_emulation(cli, bytes, address);
        }
        if !cli.decompile_function.is_empty() {
            return run_decompilation(cli, bytes, &cli.decompile_function);
        }
        return print_code_layout(bytes);
    }
    if cli.decompile_all {
        return run_decompile_all(&bytes, cli);
    }
    if cli.triage {
        return run_triage(&bytes, cli);
    }

    let rule_source = cli.rule_source();
    let input = api::Input {
        bytes: &bytes,
        sample_path: canonical_path_string(input_file),
        rules_paths: vec![rule_source.label()],
        argv: Some(std::env::args().skip(1).collect()),
    };

    if cli.dump_features {
        // `--dump-features` always wants the file-scope-only extraction,
        // regardless of `--file-only`'s own value -- mirrors the pre-hoist
        // `cli.file_only || cli.dump_features` dispatch in `load_input`.
        let dump_options = AnalysisOptions {
            file_only: true,
            ..options.clone()
        };
        let mut phases = PhaseTimings::default();
        let (parsed, _resolved_format) =
            api::load_input(input.bytes, &dump_options, &mut phases).map_err(CliError::from)?;
        timings.fold_phases(&phases);
        print_dump_features(&parsed.freeze);
        return Ok(());
    }

    let ruleset = timed(&mut timings.rules, || {
        let mut rules: Vec<Rule> = rule_source.load(&options, true)?;

        if let Some(tag) = &cli.tag {
            rules = api::filter_rules_by_tag(rules, tag);
        }

        MatchingRuleSet::new(rules).map_err(|e| {
            CliError::new(
                E_INVALID_RULE,
                format!("building the matching rule set: {e}"),
            )
        })
    })?;

    if cli.dump_matches {
        let mut phases = PhaseTimings::default();
        let (parsed, _resolved_format) =
            api::load_input(input.bytes, &options, &mut phases).map_err(CliError::from)?;
        timings.fold_phases(&phases);
        let matches = timed(&mut timings.matching, || match &parsed.freeze {
            Freeze::Static(sf) => find_static_capabilities(&ruleset, sf, &options)
                .map(|c| c.matches)
                .map_err(|e| matching_failed(cli, e)),
            Freeze::Dynamic(df) => find_dynamic_capabilities(&ruleset, df)
                .map(|c| c.matches)
                .map_err(|e| matching_failed(cli, e)),
        })?;
        print_dump_matches(&ruleset, &matches);
        return Ok(());
    }

    let (doc, phases) =
        api::analyze_with_timings(&input, &ruleset, &options).map_err(CliError::from)?;
    timings.fold_phases(&phases);

    let vverbose_level = cli.vverbose || cli.verbose >= 2;
    let verbose_level = cli.verbose >= 1;

    let output = if cli.json {
        serde_json::to_string(&doc).map_err(|e| {
            CliError::new(E_CORRUPT_FILE, format!("serializing result document: {e}"))
        })?
    } else if vverbose_level {
        vverbose::render(&doc)
    } else if verbose_level {
        verbose::render(&doc)
    } else {
        default::render(&doc)
    };

    println!("{output}");
    Ok(())
}

/// Names the sample alongside whatever the matcher said, for the
/// `--dump-matches` debug surface -- the one remaining direct
/// `find_static_capabilities`/`find_dynamic_capabilities` call site left in
/// this binary (the normal path's matching happens inside
/// `binfera::api::analyze_with_timings`, which has its own copy of this
/// for the same reason: `find_dynamic_capabilities` and
/// `find_static_capabilities` return unrelated error types).
fn matching_failed(cli: &Cli, error: impl std::fmt::Display) -> CliError {
    let sample = cli
        .input_file
        .as_deref()
        .unwrap_or_else(|| std::path::Path::new("<no input file>"));
    CliError::new(
        E_CORRUPT_FILE,
        format!("matching {}: {error}", sample.display()),
    )
}

/// prints one deterministically sorted `"<rule name>@<address>"` line per
/// (rule, matched location) pair -- see `scripts/difftest.py` for the
/// counterpart that extracts the same shape from `capa -j`.
fn print_dump_matches(ruleset: &MatchingRuleSet, matches: &MatchResults) {
    let mut lines: Vec<(String, String)> = Vec::new();
    for (rule_name, results) in matches {
        if ruleset.get(rule_name).is_some_and(|r| r.is_subscope_rule()) {
            continue;
        }
        let mut addrs: Vec<binfera::address::Address> =
            results.iter().map(|(addr, _)| *addr).collect();
        addrs.sort();
        addrs.dedup();
        for addr in addrs {
            lines.push((rule_name.clone(), addr.canonical_key()));
        }
    }
    lines.sort();
    for (rule_name, addr) in lines {
        println!("{rule_name}@{addr}");
    }
}

/// prints one deterministically sorted `"<scope>\t<feature>\t<address>"`
/// line per extracted global/file feature -- see `scripts/difftest.py`'s
/// `--mode file-features` for the counterpart that extracts the same shape
/// from a Python-side dump script. Global features have no address (mirrors
/// the freeze wire format's `GlobalFeature`, which carries no address
/// field), so their line omits the trailing column entirely.
fn print_dump_features(parsed: &Freeze) {
    let Freeze::Static(sf) = parsed else {
        // dynamic (CAPE/etc.) inputs have no file-only-extractor
        // counterpart to diff against; this surface only concerns itself
        // with static PE/ELF extraction.
        return;
    };

    let mut lines: Vec<String> = Vec::new();
    for f in &sf.global_features {
        lines.push(format!("global\t{f}"));
    }
    for (addr, f) in &sf.file_features {
        lines.push(format!("file\t{f}\t{}", addr.canonical_key()));
    }
    for (function_addr, function) in &sf.functions {
        for (addr, feature) in &function.features {
            lines.push(format!(
                "function\t{}\t{feature}\t{}",
                function_addr.canonical_key(),
                addr.canonical_key()
            ));
        }
        for (block_addr, block) in &function.basic_blocks {
            for (addr, feature) in &block.features {
                lines.push(format!(
                    "basic block\t{}\t{}\t{feature}\t{}",
                    function_addr.canonical_key(),
                    block_addr.canonical_key(),
                    addr.canonical_key()
                ));
            }
            for (instruction_addr, instruction) in &block.instructions {
                for (addr, feature) in &instruction.features {
                    lines.push(format!(
                        "instruction\t{}\t{}\t{}\t{feature}\t{}",
                        function_addr.canonical_key(),
                        block_addr.canonical_key(),
                        instruction_addr.canonical_key(),
                        addr.canonical_key()
                    ));
                }
            }
        }
    }
    lines.sort();
    for line in lines {
        println!("{line}");
    }
}

fn run_triage(bytes: &[u8], cli: &Cli) -> Result<(), CliError> {
    use binfera::extract::image::Architecture;
    use binfera::extract::recovery::{self, RecoveryBackend};
    use binfera::triage::{self, CapabilitySites};

    let error = |message: String| CliError::new(E_CORRUPT_FILE, message);
    let repaired = binfera::extract::elf::without_corrupt_section_headers(bytes);
    let analysis = match cli.format {
        Format::Sc32 => recovery::analyze_shellcode_native(bytes, Architecture::X86),
        Format::Sc64 => recovery::analyze_shellcode_native(bytes, Architecture::X64),
        _ if binfera::extract::looks_like_macho(bytes) => {
            recovery::analyze_macho(bytes, Some(&cli.arch))
        }
        _ => recovery::analyze_with_backend(
            repaired.as_deref().unwrap_or(bytes),
            RecoveryBackend::Native,
        ),
    }
    .map_err(|e| match e {
        RecoveryError::TooLarge { .. } => CliError::new(E_FILE_LIMITATION, e.to_string()),
        _ => error(e.to_string()),
    })?;
    let trusted_hashes = triage_pack(cli)
        .as_deref()
        .map(|path| {
            let bytes = read_input(path)?;
            binfera::family::FamilyPack::trusted_string_hashes(&bytes)
                .map_err(|e| error(e.to_string()))
        })
        .transpose()?;
    let capa = cli
        .triage_capa
        .as_deref()
        .map(|path| {
            let doc = serde_json::from_slice::<serde_json::Value>(&read_input(path)?)
                .map_err(|e| error(e.to_string()))?;
            if !triage::is_report_for_sample(&doc, bytes) {
                return Err(error(
                    "expected a capability report for the same input".into(),
                ));
            }
            let delta = if matches!(cli.format, Format::Sc32 | Format::Sc64) {
                doc["meta"]["analysis"]["base_address"]["value"]
                    .as_u64()
                    .unwrap_or_default()
            } else {
                0
            };
            Ok(CapabilitySites::from_document_with_base(&doc, delta))
        })
        .transpose()?;
    let profiles = triage::collect(&analysis, trusted_hashes.as_deref().unwrap_or_default());
    let mut ranked: Vec<_> = profiles
        .iter()
        .filter_map(|(&address, profile)| {
            Some((
                address,
                profile.is_library(),
                profile.rank(address, capa.as_ref())?,
            ))
        })
        .collect();
    ranked.sort_by(|a, b| b.2.score.total_cmp(&a.2.score).then(a.0.cmp(&b.0)));
    if cli.json {
        let rows: Vec<_> = ranked.iter().map(|(address, library, importance)| {
            serde_json::json!({"address": address, "library": library, "importance": importance})
        }).collect();
        serde_json::to_writer(std::io::stdout().lock(), &rows).map_err(|e| error(e.to_string()))?;
        println!();
    } else {
        for (address, _, score) in ranked {
            let reasons = score
                .reasons
                .iter()
                .map(|r| r.label.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            println!("{address:#x}\t{:.3}\t{reasons}", score.score);
        }
    }
    Ok(())
}

fn triage_pack(cli: &Cli) -> Option<PathBuf> {
    cli.triage_pack
        .clone()
        .or_else(|| std::env::var_os("BINFERA_TRIAGE_PACK").map(PathBuf::from))
}

fn print_code_layout(bytes: &[u8]) -> Result<(), CliError> {
    let analysis = binfera::extract::recovery::analyze(bytes).map_err(|error| {
        CliError::new(E_CORRUPT_FILE, format!("recovering code layout: {error}"))
    })?;
    let functions: Vec<_> = analysis
        .functions
        .values()
        .map(|function| {
            serde_json::json!({
                "address": function.addr,
                "instruction_count": function.blocks.iter().map(|block| block.insns.len()).sum::<usize>(),
                "basic_blocks": function.blocks.iter().map(|block| block.addr).collect::<Vec<_>>(),
                // Per-instruction addresses (not just the count) so the layout
                // oracle can compare instruction *ownership* per function, not a
                // global flattened set.
                "instructions": function.blocks.iter().flat_map(|block| block.insns.iter().map(|insn| insn.address)).collect::<Vec<_>>(),
                "calls": analysis.callees.get(&function.addr).map(|targets| targets.iter().copied().collect::<Vec<_>>()).unwrap_or_default(),
                "edges": function.blocks.iter().flat_map(|block| block.succs.iter().map(move |edge| serde_json::json!({
                    "source": block.addr,
                    "target": edge.target,
                    "kind": format!("{:?}", edge.kind),
                }))).collect::<Vec<_>>(),
                "noreturn": analysis.is_noreturn_va(function.addr),
            })
        })
        .collect();
    let seeds: Vec<_> = analysis
        .seeds
        .iter()
        .map(|(address, kinds)| {
            serde_json::json!({
                "address": address,
                "kinds": kinds.iter().map(|kind| format!("{kind:?}")).collect::<Vec<_>>(),
            })
        })
        .collect();
    let diagnostics: Vec<_> = analysis
        .diagnostics
        .iter()
        .map(|diagnostic| {
            serde_json::json!({
                "address": diagnostic.address,
                "message": diagnostic.message,
            })
        })
        .collect();
    let output = serde_json::json!({
        "functions": functions,
        "seeds": seeds,
        "diagnostics": diagnostics,
    });
    println!(
        "{}",
        serde_json::to_string(&output).map_err(|error| {
            CliError::new(E_CORRUPT_FILE, format!("serializing code layout: {error}"))
        })?
    );
    Ok(())
}

fn parse_function_address(value: &str) -> Result<u64, String> {
    let digits = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    u64::from_str_radix(digits, 16)
        .map_err(|e| format!("invalid hexadecimal function address: {e}"))
}

fn parse_emulation_value(text: &str) -> Result<u64, String> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse(),
    }
    .map_err(|_| "expected an unsigned integer or 0x-prefixed hex value".into())
}

#[cfg(not(feature = "decompiler"))]
fn run_emulation(_: &Cli, _: &[u8], _: u64) -> Result<(), CliError> {
    Err(CliError::new(
        E_CORRUPT_FILE,
        "emulation is disabled; rebuild with --features decompiler",
    ))
}

#[cfg(feature = "decompiler")]
fn run_emulation(cli: &Cli, bytes: &[u8], address: u64) -> Result<(), CliError> {
    use binfera::emulate::{Emulator, Request};
    let error = |e: String| CliError::new(E_CORRUPT_FILE, e);
    let mut req = if cli.emulate_request {
        use std::io::Read;
        let mut input = Vec::new();
        std::io::stdin()
            .lock()
            .take(8 * 1024 * 1024 + 1)
            .read_to_end(&mut input)
            .map_err(|e| error(e.to_string()))?;
        if input.len() > 8 * 1024 * 1024 {
            return Err(error("emulation request exceeds 8 MiB".into()));
        }
        let req: Request = serde_json::from_slice(&input).map_err(|e| error(e.to_string()))?;
        if req.address != address {
            return Err(error("request address differs from --emulate".into()));
        }
        req
    } else {
        Request {
            address,
            args: cli.emulate_arg.clone(),
            ..Request::default()
        }
    };
    if let Some(steps) = cli.emulate_max_steps {
        req.max_steps = steps;
    }
    if let Some(timeout) = cli.emulate_timeout_ms {
        req.timeout_ms = timeout;
    }
    let mut emulator = Emulator::open(bytes, &decompiler_options(cli, bytes)?)
        .map_err(|e| error(e.to_string()))?;
    let result = if cli.emulate_call_sites {
        serde_json::to_value(
            emulator
                .call_sites(&req, cli.emulate_max_sites.unwrap_or(32))
                .map_err(|e| error(e.to_string()))?,
        )
    } else {
        serde_json::to_value(emulator.run(&req).map_err(|e| error(e.to_string()))?)
    }
    .map_err(|e| error(e.to_string()))?;
    if !cli.quiet {
        serde_json::to_writer(std::io::stdout().lock(), &result)
            .map_err(|e| error(e.to_string()))?;
        println!();
    }
    Ok(())
}

fn print_version(json: bool) {
    #[cfg(all(feature = "decompiler", not(target_arch = "wasm32")))]
    let (decompiler, schema) = (true, Some(binfera::decompiler::QUERY_SCHEMA));
    #[cfg(any(not(feature = "decompiler"), target_arch = "wasm32"))]
    let (decompiler, schema): (bool, Option<u32>) = (false, None);
    if json {
        println!(
            "{}",
            serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "rules": binfera::RULES_PIN,
                "commit": binfera::BUILD_COMMIT,
                "decompiler": decompiler,
                "query_schema": schema,
            })
        );
    } else {
        println!("binfera {}", binfera::VERSION_STRING);
    }
}

#[cfg(all(feature = "decompiler", not(target_arch = "wasm32")))]
fn run_decompile_serve(bytes: &[u8], cli: &Cli) -> Result<(), CliError> {
    decompile_serve::run(bytes, cli)
}

#[cfg(all(feature = "decompiler", not(target_arch = "wasm32")))]
fn run_query(bytes: &[u8], cli: &Cli, op: &str, address: Option<u64>) -> Result<(), CliError> {
    decompile_serve::run_once(bytes, cli, op, address)
}

#[cfg(any(not(feature = "decompiler"), target_arch = "wasm32"))]
fn run_query(_: &[u8], _: &Cli, _: &str, _: Option<u64>) -> Result<(), CliError> {
    Err(CliError::new(
        E_CORRUPT_FILE,
        "--query requires a native build with --features decompiler",
    ))
}

#[cfg(any(not(feature = "decompiler"), target_arch = "wasm32"))]
fn run_decompile_serve(_: &[u8], _: &Cli) -> Result<(), CliError> {
    Err(CliError::new(
        E_CORRUPT_FILE,
        "on-demand decompilation requires a native build with --features decompiler",
    ))
}

#[cfg(not(feature = "decompiler"))]
fn run_decompile_all(_: &[u8], _: &Cli) -> Result<(), CliError> {
    Err(CliError::new(
        E_CORRUPT_FILE,
        "native decompilation is disabled; rebuild with --features decompiler",
    ))
}

/// Serialize the library's batch events as NDJSON for native and browser callers.
#[cfg(feature = "decompiler")]
fn run_decompile_all(bytes: &[u8], cli: &Cli) -> Result<(), CliError> {
    use binfera::decompiler::decompile_all_with_signature_jobs;
    let options = decompiler_options(cli, bytes)?;
    let signature_jobs = if cfg!(target_arch = "wasm32") || !cli.decompile_retry.is_empty() {
        Jobs::SERIAL
    } else {
        let available = Jobs::available();
        cli.jobs.unwrap_or(available).min(available)
    };
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::with_capacity(64 * 1024, stdout.lock());
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(mut engine) = open_zword(cli)? {
        return binfera::decompiler::decompile_all_external(
            bytes,
            &options,
            signature_jobs,
            &mut engine,
            |event| write_batch_event(&mut out, event, cli.timing),
        )
        .map_err(decompile_error);
    }
    #[cfg(not(target_arch = "wasm32"))]
    if cli.decompile_cache.is_none() && cli.decompile_retry.is_empty() && !cli.start_evidence {
        if cli.shard.is_some() && cli.jobs.is_some_and(|jobs| jobs.get() > 1) {
            return Err(CliError::new(
                E_CORRUPT_FILE,
                "--jobs greater than 1 cannot be combined with --shard",
            ));
        }
        let jobs = signature_jobs
            .get()
            .min(if cli.jobs.is_some() { 16 } else { 8 });
        if cli.shard.is_none() && jobs > 1 {
            return decompile_workers::run(bytes, cli, &options, signature_jobs, jobs, &mut out);
        }
    }
    let emit = |event| write_batch_event(&mut out, event, cli.timing);
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(path) = &cli.decompile_cache {
        return binfera::decompiler::decompile_all_cached(bytes, &options, path, emit)
            .map_err(decompile_error);
    }
    decompile_all_with_signature_jobs(bytes, &options, signature_jobs, emit)
        .map_err(decompile_error)
}

/// The zword engine when `--decompiler zword` asks for it.
#[cfg(all(feature = "decompiler", not(target_arch = "wasm32")))]
fn open_zword(cli: &Cli) -> Result<Option<zword::Zword>, CliError> {
    if cli.decompiler.as_deref() != Some(binfera_project::Decompiler::Zword.name()) {
        return Ok(None);
    }
    let executable = std::env::current_exe().ok();
    let path = binfera_project::find_zword(cli.zword.as_deref(), executable.as_deref())
        .ok_or_else(|| {
            CliError::new(
                E_MISSING_FILE,
                match &cli.zword {
                    Some(path) => format!("zword was not found at {}", path.display()),
                    None => {
                        "zword was not found. Install it from https://github.com/sai2fast/zword, \
                             or pass its path with --zword or BINFERA_ZWORD"
                            .to_owned()
                    }
                },
            )
        })?;
    // Reads mostly wait on their own process, and more than 16 gained nothing.
    let jobs = cli.jobs.unwrap_or_else(Jobs::available).get().min(16);
    zword::Zword::new(&path, jobs)
        .map(Some)
        .map_err(|e| CliError::new(E_CORRUPT_FILE, e))
}

#[cfg(feature = "decompiler")]
fn write_batch_event(
    out: &mut impl std::io::Write,
    mut event: binfera::decompiler::BatchEvent,
    timing: bool,
) -> Result<(), binfera::decompiler::DecompileError> {
    use binfera::decompiler::{BatchEvent, DecompileError};
    if !timing {
        if let BatchEvent::Function(record) = &mut event {
            record.timings = None;
        }
    }
    serde_json::to_writer(&mut *out, &event).map_err(|e| DecompileError::Output(e.to_string()))?;
    writeln!(out)
        .and_then(|()| out.flush())
        .map_err(|e| DecompileError::Output(e.to_string()))
}

#[cfg(feature = "decompiler")]
fn decompile_error(error: binfera::decompiler::DecompileError) -> CliError {
    let code = match error {
        binfera::decompiler::DecompileError::TooLarge(_) => E_FILE_LIMITATION,
        _ => E_CORRUPT_FILE,
    };
    CliError::new(code, error.to_string())
}

#[cfg(not(feature = "decompiler"))]
fn run_decompilation(_: &Cli, _: &[u8], _: &[u64]) -> Result<(), CliError> {
    Err(CliError::new(
        E_CORRUPT_FILE,
        "native decompilation is disabled; rebuild with --features decompiler",
    ))
}

#[cfg(feature = "decompiler")]
fn may_use_api_hash_pack(bytes: &[u8], cli: &Cli) -> bool {
    // Explicit `--api-hash-pack` always loads and validates so flag errors surface immediately.
    if cli.api_hash_pack.is_some() {
        return true;
    }
    match cli.format {
        Format::Sc32 | Format::Sc64 => return true,
        Format::Macho | Format::Dotnet | Format::Freeze => return false,
        Format::Pe | Format::Elf | Format::Auto => {}
    }
    if binfera::extract::looks_like_macho(bytes) {
        return false;
    }
    if bytes.starts_with(b"\x7fELF") {
        let Some(class_endian) = bytes.get(5).copied() else {
            return false;
        };
        let Some(machine_bytes) = bytes.get(18..20).and_then(|s| <[u8; 2]>::try_from(s).ok())
        else {
            return false;
        };
        let machine = if class_endian == 2 {
            u16::from_be_bytes(machine_bytes)
        } else {
            u16::from_le_bytes(machine_bytes)
        };
        // EM_386 (3) and EM_X86_64 (62); api_hashes::find skips all non-x86 architectures.
        return matches!(machine, 3 | 62);
    }
    if binfera::extract::looks_like_pe(bytes) {
        return !binfera::extract::dotnet::looks_like_dotnet_pe(bytes);
    }
    false
}

#[cfg(all(feature = "decompiler", not(target_arch = "wasm32")))]
#[derive(Eq, PartialEq)]
struct ApiHashPackStamp {
    path: String,
    len: u64,
    modified_secs: u64,
    modified_nanos: u32,
}

#[cfg(all(feature = "decompiler", not(target_arch = "wasm32")))]
fn api_hash_pack_stamp(path: &std::path::Path) -> Option<ApiHashPackStamp> {
    let canonical = std::fs::canonicalize(path).ok()?;
    let meta = std::fs::metadata(&canonical).ok()?;
    let modified = meta
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some(ApiHashPackStamp {
        path: canonical.to_string_lossy().into_owned(),
        len: meta.len(),
        modified_secs: modified.as_secs(),
        modified_nanos: modified.subsec_nanos(),
    })
}

#[cfg(all(feature = "decompiler", not(target_arch = "wasm32")))]
fn api_hash_stamp_key(canonical: &str) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in canonical.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("api-hash-{hash:016x}")
}

#[cfg(all(feature = "decompiler", not(target_arch = "wasm32")))]
fn is_validated_api_hash_stamp(stamp: &ApiHashPackStamp) -> bool {
    let key = api_hash_stamp_key(&stamp.path);
    let cache = binfera_project::data_dir()
        .join("cache")
        .join(format!("{key}.stamp.json"));
    let Ok(raw) = std::fs::read(&cache) else {
        return false;
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return false;
    };
    val.get("path").and_then(serde_json::Value::as_str) == Some(stamp.path.as_str())
        && val.get("len").and_then(serde_json::Value::as_u64) == Some(stamp.len)
        && val.get("modified_secs").and_then(serde_json::Value::as_u64) == Some(stamp.modified_secs)
        && val
            .get("modified_nanos")
            .and_then(serde_json::Value::as_u64)
            == Some(u64::from(stamp.modified_nanos))
}

#[cfg(all(feature = "decompiler", not(target_arch = "wasm32")))]
fn load_cached_api_hash_filter(stamp: &ApiHashPackStamp, db: &binfera::api_hash::Database) {
    let key = api_hash_stamp_key(&stamp.path);
    let path = binfera_project::data_dir()
        .join("cache")
        .join(format!("{key}.filter.bin"));
    if let Ok(bytes) = std::fs::read(&path) {
        db.load_core_filter_bytes(&bytes);
    }
}

#[cfg(all(feature = "decompiler", not(target_arch = "wasm32")))]
fn write_cache_atomic(target: &std::path::Path, bytes: &[u8]) {
    use std::io::Write;
    let Ok(mut temp) = binfera_project::cache_tempfile(target) else {
        return;
    };
    if temp.write_all(bytes).is_err() || temp.flush().is_err() {
        return;
    }
    #[cfg(windows)]
    let target = target
        .parent()
        .and_then(|dir| dir.canonicalize().ok())
        .and_then(|dir| Some(dir.join(target.file_name()?)))
        .unwrap_or_else(|| target.to_path_buf());
    let _ = temp.persist(target);
}

#[cfg(all(feature = "decompiler", not(target_arch = "wasm32")))]
fn save_validated_api_hash_stamp(stamp: &ApiHashPackStamp, db: &binfera::api_hash::Database) {
    let dir = binfera_project::data_dir().join("cache");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let key = api_hash_stamp_key(&stamp.path);
    if stamp.len > 4 * 1024 * 1024 {
        if let Ok(filter_bytes) = db.build_core_filter_bytes() {
            write_cache_atomic(&dir.join(format!("{key}.filter.bin")), &filter_bytes);
        }
    }
    let val = serde_json::json!({
        "path": stamp.path,
        "len": stamp.len,
        "modified_secs": stamp.modified_secs,
        "modified_nanos": stamp.modified_nanos,
    });
    if let Ok(encoded) = serde_json::to_vec(&val) {
        write_cache_atomic(&dir.join(format!("{key}.stamp.json")), &encoded);
    }
}

#[cfg(feature = "decompiler")]
fn load_api_hash_pack(
    cli: &Cli,
    bytes: &[u8],
) -> Result<Option<binfera::api_hash::Database>, CliError> {
    use binfera::api_hash::Database;

    // Persistent workers receive the analyzed findings in their recovery snapshot.
    if cli.decompile_cache.is_some() && cli.decompile_all {
        return Ok(None);
    }
    if !may_use_api_hash_pack(bytes, cli) {
        return Ok(None);
    }

    #[cfg(not(target_arch = "wasm32"))]
    let path = binfera_project::resolve_api_hash_pack(cli.api_hash_pack.as_deref());
    #[cfg(target_arch = "wasm32")]
    let path = cli.api_hash_pack.clone();

    let Some(path) = path else {
        #[cfg(not(target_arch = "wasm32"))]
        return Ok(Some(Database::bundled()));
        #[cfg(target_arch = "wasm32")]
        return Ok(None);
    };

    let error = |message| {
        CliError::new(
            E_CORRUPT_FILE,
            format!("API-hash pack {}: {message}", path.display()),
        )
    };
    let pack_bytes = std::fs::read(&path).map_err(|e| error(e.to_string()))?;
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(stamp) = api_hash_pack_stamp(&path) {
        if is_validated_api_hash_stamp(&stamp) {
            let db =
                Database::from_validated_bytes(pack_bytes).map_err(|e| error(e.to_string()))?;
            load_cached_api_hash_filter(&stamp, &db);
            return Ok(Some(db));
        }
        let db = Database::from_bytes(pack_bytes).map_err(|e| error(e.to_string()))?;
        save_validated_api_hash_stamp(&stamp, &db);
        return Ok(Some(db));
    }
    Database::from_bytes(pack_bytes)
        .map(Some)
        .map_err(|e| error(e.to_string()))
}

#[cfg(feature = "decompiler")]
fn decompiler_options(
    cli: &Cli,
    bytes: &[u8],
) -> Result<binfera::decompiler::BatchOptions, CliError> {
    Ok(binfera::decompiler::BatchOptions {
        api_hash_pack: load_api_hash_pack(cli, bytes)?,
        format: cli.format.into(),
        arch: Some(cli.arch.clone()),
        os: Some(cli.os.clone()),
        shard: cli.shard,
        evidence: cli.start_evidence,
        triage: cli.triage,
        triage_pack: triage_pack(cli),
        limits: Default::default(),
        retry: if !cli.decompile_retry.is_empty() {
            binfera::decompiler::RetryPolicy::Only(cli.decompile_retry.clone())
        } else if cli.no_resource_retry {
            binfera::decompiler::RetryPolicy::Skip
        } else {
            binfera::decompiler::RetryPolicy::Deferred
        },
    })
}

#[cfg(feature = "decompiler")]
fn run_decompilation(cli: &Cli, bytes: &[u8], addresses: &[u64]) -> Result<(), CliError> {
    if !matches!(
        cli.format,
        Format::Auto | Format::Pe | Format::Elf | Format::Macho | Format::Sc32 | Format::Sc64
    ) || !matches!(
        cli.arch.as_str(),
        "auto"
            | "i386"
            | "amd64"
            | "aarch64"
            | "x86_64"
            | "arm64"
            | "arm64e"
            | "arm"
            | "thumb"
            | "mips"
            | "mipsel"
    ) || !matches!(
        cli.os.as_str(),
        "auto" | "windows" | "linux" | "macos" | "ios"
    ) {
        return Err(CliError::new(
            E_CORRUPT_FILE,
            "decompilation requires a supported native PE, ELF or Mach-O image (x86, x86-64, AArch64, ARM32/Thumb or MIPS32), or explicit sc32/sc64 raw code",
        ));
    }
    let error = decompile_error;
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(mut engine) = open_zword(cli)? {
        let [address] = addresses else {
            return Err(CliError::new(
                E_CORRUPT_FILE,
                "--decompiler zword takes one --decompile-function at a time",
            ));
        };
        if cli.unit {
            return Err(CliError::new(
                E_CORRUPT_FILE,
                "--unit needs the built-in decompiler; drop --decompiler zword",
            ));
        }
        let options = decompiler_options(cli, bytes)?;
        let session =
            binfera::decompiler::OnDemandDecompiler::open(bytes, &options, None).map_err(error)?;
        session
            .open_external(&mut engine, bytes, options.arch.as_deref())
            .map_err(error)?;
        let result = session
            .external_text(&mut engine, *address)
            .map_err(error)?;
        return print_decompilation(cli, &result, session.warnings());
    }
    let (mut session, _) = decompiler_options(cli, bytes)?.open(bytes).map_err(error)?;
    if cli.resource_retry {
        session.set_resource_retry_limits();
    }
    if cli.unit {
        let unit = session.decompile_unit(addresses).map_err(error)?;
        if cli.quiet {
            return Ok(());
        }
        if cli.json {
            let mut json = serde_json::to_value(&unit)
                .map_err(|e| CliError::new(E_CORRUPT_FILE, e.to_string()))?;
            json["file_warnings"] = serde_json::json!(session.warnings());
            let hashes: Vec<_> = session
                .resolved_api_hashes()
                .iter()
                .filter(|hit| addresses.contains(&hit.function))
                .collect();
            if !hashes.is_empty() {
                json["resolved_api_hashes"] = serde_json::json!(hashes);
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&json)
                    .map_err(|e| CliError::new(E_CORRUPT_FILE, e.to_string()))?
            );
        } else {
            print!("{}", unit.text);
            for warning in session.warnings() {
                eprintln!("warning: {warning}");
            }
            if !unit.guesses.is_empty() || unit.unrewritten > 0 {
                eprintln!(
                    "note: {} declarations are guesses and {} sub-piece accesses were not rewritten; use --json for the list",
                    unit.guesses.len(),
                    unit.unrewritten
                );
            }
        }
        return Ok(());
    }
    let [address] = addresses else {
        return Err(CliError::new(
            E_CORRUPT_FILE,
            "several functions need --unit",
        ));
    };
    let result = session.decompile_function(*address).map_err(error)?;
    print_decompilation(cli, &result, session.warnings())
}

#[cfg(feature = "decompiler")]
fn print_decompilation(
    cli: &Cli,
    result: &binfera::decompiler::Decompilation,
    file_warnings: &[String],
) -> Result<(), CliError> {
    if cli.quiet {
        return Ok(());
    }
    if cli.json {
        let mut json = serde_json::to_value(result)
            .map_err(|e| CliError::new(E_CORRUPT_FILE, e.to_string()))?;
        json["file_warnings"] = serde_json::json!(file_warnings);
        if cli.resource_retry {
            json["lines"] = serde_json::json!(result.line_addresses);
            json["frame"] = serde_json::to_value(&result.frame)
                .map_err(|e| CliError::new(E_CORRUPT_FILE, e.to_string()))?;
        }
        // Keep default JSON deterministic, including across --jobs values.
        // The reusable API always returns timings; the CLI includes them on request.
        if !cli.timing {
            if let Some(object) = json.as_object_mut() {
                object.remove("timings");
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&json)
                .map_err(|e| CliError::new(E_CORRUPT_FILE, e.to_string()))?
        );
    } else {
        print!("{}", result.text);
        for warning in file_warnings.iter().chain(&result.warnings) {
            eprintln!("warning: {warning}");
        }
        for note in &result.notes {
            eprintln!("note: {note}");
        }
        if cli.timing {
            eprintln!(
                "decompiler initialization: {:.3} ms; function: {:.3} ms",
                result.timings.initialization_ms, result.timings.decompilation_ms
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod shard_tests {
    use super::parse_shard;

    #[test]
    fn shard_must_name_an_index_inside_the_count() {
        assert_eq!(parse_shard("0/1"), Ok((0, 1)));
        assert_eq!(parse_shard("2/4"), Ok((2, 4)));
        for bad in ["4/4", "0/0", "1", "a/2", "1/b", "-1/2", ""] {
            assert!(parse_shard(bad).is_err(), "{bad:?} should be rejected");
        }
    }
}
