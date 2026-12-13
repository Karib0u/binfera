//! `--decompiler zword`: pseudocode from the zword program
//! (<https://github.com/sai2fast/zword>), run as a child process.
//!
//! Each run keeps zword's analysis store in its own temporary directory, so nothing about a
//! sample outlives it. A single function is one `zword decompile`. A batch first runs
//! `sweep-export`, which decompiles the whole image in one process, and then reads each stored
//! result with its line addresses (`read-decompilation`), which costs little more than starting a
//! process. The text is the same, except that `decompile` prints a few more string literals.
//!
//! Mach-O functions are read back with `decompile` instead: zword 0.2.1 drops the result of some
//! functions that return a floating-point value from a Mach-O sweep, and calls them complete.
use binfera::decompiler::{ExternalDecompiler, ExternalFunction, ExternalLine};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// Batches at least this large are swept first.
const SWEEP_MINIMUM: usize = 32;
const FUNCTION_TIMEOUT: Duration = Duration::from_secs(120);
const IMAGE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const MAX_OUTPUT: u64 = 64 * 1024 * 1024;
/// Pages of at most 1 MiB of text, zword's own limit, for one function.
const MAX_PAGES: usize = 32;

type Answer = Result<ExternalFunction, String>;

pub(super) struct Zword {
    runner: Arc<Runner>,
    name: String,
    jobs: usize,
    image: Option<Arc<Image>>,
    batch: Option<Batch>,
}

/// The input as zword knows it.
struct Image {
    directory: TempDir,
    file: PathBuf,
    id: String,
    macho: bool,
    /// The stored result of each function zword found in its sweep.
    swept: OnceLock<HashMap<u64, String>>,
    /// A second store without a sweep. After a sweep, zword 0.2.1's `decompile` refuses some
    /// functions ("the store or the decompiler changed"); a fresh store answers those.
    fresh: OnceLock<Result<PathBuf, String>>,
}

impl Image {
    fn store(&self) -> PathBuf {
        self.directory.path().join("store")
    }
}

struct Batch {
    pending: HashSet<u64>,
    ready: HashMap<u64, Answer>,
    answers: Receiver<(u64, Answer)>,
    workers: Vec<std::thread::JoinHandle<()>>,
}

impl Zword {
    pub(super) fn new(path: &Path, jobs: usize) -> Result<Zword, String> {
        let version = binfera_project::zword_version(path)
            .map_err(|e| format!("cannot run zword ({}): {e}", path.display()))?;
        // "zword 0.2.1 (commit f1623bdaf8a3, ...)"
        let name = version
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        Ok(Zword {
            runner: Arc::new(Runner::new(path.to_path_buf())),
            name,
            jobs: jobs.max(1),
            image: None,
            batch: None,
        })
    }
}

impl ExternalDecompiler for Zword {
    fn name(&self) -> &str {
        &self.name
    }

    fn open(&mut self, bytes: &[u8]) -> Result<(), String> {
        let directory = tempfile::Builder::new()
            .prefix("binfera-zword-")
            .tempdir()
            .map_err(|e| format!("cannot create a zword store: {e}"))?;
        let file = directory.path().join("input.bin");
        std::fs::write(&file, bytes).map_err(|e| format!("cannot write zword's input: {e}"))?;
        let id = self
            .runner
            .prepare(&file, &directory.path().join("store"))?;
        self.image = Some(Arc::new(Image {
            directory,
            file,
            id,
            macho: bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]),
            swept: OnceLock::new(),
            fresh: OnceLock::new(),
        }));
        Ok(())
    }

    fn queue(&mut self, addresses: &[u64]) -> Result<(), String> {
        let image = self.image.clone().ok_or("no image is open")?;
        if addresses.len() >= SWEEP_MINIMUM {
            // Only a head start: a function the sweep missed is decompiled when it is read.
            if let Ok(swept) = self.runner.sweep(&image, self.jobs) {
                let _ = image.swept.set(swept);
            }
        }
        let workers = self.jobs.min(addresses.len());
        let (sender, answers) = sync_channel(workers * 2 + 1);
        let next = Arc::new(AtomicUsize::new(0));
        let queue: Arc<[u64]> = addresses.into();
        let mut threads = Vec::new();
        for _ in 0..workers {
            let (sender, next, queue) = (sender.clone(), Arc::clone(&next), Arc::clone(&queue));
            let (runner, image) = (Arc::clone(&self.runner), Arc::clone(&image));
            threads.push(std::thread::spawn(move || {
                while let Some(&address) = queue.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let answer = runner.decompile(&image, address);
                    if sender.send((address, answer)).is_err() {
                        return;
                    }
                }
            }));
        }
        self.batch = Some(Batch {
            pending: addresses.iter().copied().collect(),
            ready: HashMap::new(),
            answers,
            workers: threads,
        });
        Ok(())
    }

    fn decompile(&mut self, address: u64) -> Answer {
        if let Some(batch) = &mut self.batch {
            if batch.pending.remove(&address) {
                loop {
                    if let Some(answer) = batch.ready.remove(&address) {
                        return answer;
                    }
                    let (done, answer) = batch
                        .answers
                        .recv()
                        .map_err(|_| "the zword workers stopped".to_owned())?;
                    batch.ready.insert(done, answer);
                }
            }
        }
        let image = self.image.as_deref().ok_or("no image is open")?;
        self.runner.decompile(image, address)
    }
}

impl Drop for Zword {
    fn drop(&mut self) {
        self.runner.stop();
        // The workers share the temporary directory; it is deleted with their last reference.
        if let Some(Batch {
            answers, workers, ..
        }) = self.batch.take()
        {
            drop(answers);
            for worker in workers {
                let _ = worker.join();
            }
        }
    }
}

/// Runs zword commands, each with a deadline.
struct Runner {
    program: PathBuf,
    children: Mutex<Children>,
    next: AtomicU64,
    stopped: AtomicBool,
}

#[derive(Default)]
struct Children {
    running: HashMap<u64, Running>,
    watched: bool,
}

struct Running {
    child: Child,
    deadline: Instant,
    expired: bool,
}

impl Runner {
    fn new(program: PathBuf) -> Runner {
        Runner {
            program,
            children: Mutex::default(),
            next: AtomicU64::new(0),
            stopped: AtomicBool::new(false),
        }
    }

    fn children(&self) -> std::sync::MutexGuard<'_, Children> {
        // Every update is a single insert, remove or kill, so a poisoned map is still whole.
        self.children.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        for entry in self.children().running.values_mut() {
            let _ = entry.child.kill();
        }
    }

    /// One command's stdout. zword reports its own failures there as JSON, so the exit status
    /// matters only when nothing was printed.
    fn run(self: &Arc<Self>, command: &mut Command, timeout: Duration) -> Result<Vec<u8>, String> {
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(command, 0x0800_0000);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let mut stdout = {
            let mut children = self.children();
            if self.stopped.load(Ordering::SeqCst) {
                return Err("zword was stopped".into());
            }
            let mut child = command
                .spawn()
                .map_err(|e| format!("cannot run {}: {e}", self.program.display()))?;
            let stdout = child.stdout.take().ok_or("zword has no output pipe")?;
            if !std::mem::replace(&mut children.watched, true) {
                let runner = Arc::clone(self);
                std::thread::spawn(move || runner.watch());
            }
            children.running.insert(
                id,
                Running {
                    child,
                    deadline: Instant::now() + timeout,
                    expired: false,
                },
            );
            stdout
        };
        let mut output = Vec::new();
        let read = stdout
            .by_ref()
            .take(MAX_OUTPUT + 1)
            .read_to_end(&mut output);
        let entry = self.children().running.remove(&id);
        let (status, expired) = match entry {
            Some(mut entry) => {
                if output.len() as u64 > MAX_OUTPUT || read.is_err() {
                    let _ = entry.child.kill();
                }
                (entry.child.wait().ok(), entry.expired)
            }
            None => (None, false),
        };
        read.map_err(|e| format!("cannot read zword's output: {e}"))?;
        if expired {
            return Err(format!("zword took longer than {} s", timeout.as_secs()));
        }
        if output.len() as u64 > MAX_OUTPUT {
            return Err("zword's answer is too large".into());
        }
        if output.is_empty() && !status.is_some_and(|status| status.success()) {
            return Err(match status {
                Some(status) => format!("zword failed ({status})"),
                None => "zword failed".into(),
            });
        }
        Ok(output)
    }

    /// Kill commands past their deadline, until none is left.
    fn watch(&self) {
        loop {
            std::thread::sleep(Duration::from_millis(100));
            let mut children = self.children();
            if children.running.is_empty() {
                children.watched = false;
                return;
            }
            let now = Instant::now();
            for entry in children
                .running
                .values_mut()
                .filter(|entry| entry.deadline <= now)
            {
                entry.expired = true;
                let _ = entry.child.kill();
            }
        }
    }

    fn command(&self, name: &str, target: impl AsRef<std::ffi::OsStr>, store: &Path) -> Command {
        let mut command = Command::new(&self.program);
        command.arg(name).arg(target).arg("--store").arg(store);
        command
    }

    /// Import and index the input; returns zword's ID for it.
    fn prepare(self: &Arc<Self>, file: &Path, store: &Path) -> Result<String, String> {
        let mut command = self.command("prepare", file, store);
        command.args(["--wait", "--no-strings"]);
        let output = self.run(&mut command, IMAGE_TIMEOUT)?;
        let reply: Reply = parse(&output)?;
        reply.refusal()?;
        reply
            .binary_id
            .ok_or_else(|| "zword did not identify the file".into())
    }

    /// Decompile the whole image into the store. Returns the stored result of each function.
    fn sweep(self: &Arc<Self>, image: &Image, jobs: usize) -> Result<HashMap<u64, String>, String> {
        #[derive(Deserialize)]
        struct Swept {
            decompilation_artifact_id: Option<String>,
        }
        let table = image.directory.path().join("sweep.tsv");
        let mut command = self.command("sweep-export", &image.file, &image.store());
        command
            .arg("--output")
            .arg(&table)
            .args(["--workers", &jobs.clamp(1, 64).to_string()]);
        self.run(&mut command, IMAGE_TIMEOUT)?;
        // address, status, base64 text, details
        let file = std::fs::File::open(&table).map_err(|e| e.to_string())?;
        let mut swept = HashMap::new();
        for line in BufReader::new(file).lines() {
            let line = line.map_err(|e| e.to_string())?;
            let mut columns = line.split('\t');
            let address = columns.next().and_then(hex);
            let artifact = columns
                .nth(2)
                .and_then(|details| serde_json::from_str::<Swept>(details).ok())
                .and_then(|details| details.decompilation_artifact_id);
            if let (Some(address), Some(artifact)) = (address, artifact) {
                swept.insert(address, artifact);
            }
        }
        Ok(swept)
    }

    /// A swept function's stored text.
    fn read(self: &Arc<Self>, image: &Image, address: u64, artifact: &str) -> Answer {
        let started = Instant::now();
        let mut function = ExternalFunction::default();
        let mut offset = 0;
        loop {
            let mut command = self.command("read-decompilation", &image.id, &image.store());
            command.args([&format!("0x{address:x}"), artifact]).args([
                "--limit",
                "128",
                "--offset",
                &offset.to_string(),
            ]);
            let reply: Reply = parse(&self.run(&mut command, FUNCTION_TIMEOUT)?)?;
            reply.refusal()?;
            if offset == 0 {
                describe(&reply.status, reply.confidence.as_ref(), &mut function);
            }
            for line in reply.lines {
                line.append(&mut function);
            }
            match reply.next_offset {
                Some(next) if next > offset => offset = next,
                Some(_) => return Err("zword repeated a page".into()),
                None => break,
            }
        }
        function.milliseconds = started.elapsed().as_secs_f64() * 1000.0;
        Ok(function)
    }

    fn decompile(self: &Arc<Self>, image: &Image, address: u64) -> Answer {
        let artifact = image.swept.get().map(|swept| swept.get(&address));
        if let Some(Some(artifact)) = artifact.filter(|_| !image.macho) {
            if let Ok(function) = self.read(image, address, artifact) {
                return Ok(function);
            }
        }
        // zword answers for the function around an address. Where its sweep found no function
        // starting here, ask for exactly this start first.
        let unknown_start = artifact.is_some_and(|artifact| artifact.is_none());
        match self.decompile_in(image, &image.store(), address, unknown_start) {
            Err(message) if message.contains("the store or the decompiler changed") => {
                let store = image
                    .fresh
                    .get_or_init(|| {
                        let store = image.directory.path().join("fresh");
                        self.prepare(&image.file, &store).map(|_| store)
                    })
                    .clone()?;
                self.decompile_in(image, &store, address, unknown_start)
            }
            answer => answer,
        }
    }

    /// Try both ways of naming a function, `assume_entry` first when asked to.
    fn decompile_in(
        self: &Arc<Self>,
        image: &Image,
        store: &Path,
        address: u64,
        assume_entry: bool,
    ) -> Answer {
        let first = self.request(image, store, address, assume_entry);
        if let Ok(Some(function)) = first {
            return Ok(function);
        }
        match self.request(image, store, address, !assume_entry) {
            Ok(Some(function)) => Ok(function),
            Ok(None) => Err("zword returned another function".into()),
            Err(second) => Err(first.err().unwrap_or(second)),
        }
    }

    /// `None` when the answer is for another address.
    fn request(
        self: &Arc<Self>,
        image: &Image,
        store: &Path,
        address: u64,
        assume_entry: bool,
    ) -> Result<Option<ExternalFunction>, String> {
        let started = Instant::now();
        let mut function = ExternalFunction::default();
        let mut offset = 0;
        for page in 0..MAX_PAGES {
            let mut command = self.command("decompile", &image.id, store);
            command
                .arg(format!("0x{address:x}"))
                .args([
                    "--evidence",
                    "--budget-ms",
                    "600000",
                    "--max-bytes",
                    "1048576",
                ])
                .args(["--offset", &offset.to_string()]);
            if assume_entry {
                command.arg("--assume-entry");
            }
            let reply: Reply = parse(&self.run(&mut command, FUNCTION_TIMEOUT)?)?;
            reply.refusal()?;
            if reply.address.as_ref().and_then(Address::value) != Some(address) {
                return Ok(None);
            }
            if page == 0 {
                if let Some(details) = &reply.decompilation {
                    let status = details.status.as_deref().unwrap_or(&reply.status);
                    describe(status, details.confidence.as_ref(), &mut function);
                }
            }
            let received = reply.lines.len();
            for line in reply.lines {
                line.append(&mut function);
            }
            if reply.complete_text {
                function.milliseconds = started.elapsed().as_secs_f64() * 1000.0;
                return Ok(Some(function));
            }
            if received == 0 {
                break;
            }
            offset += received;
        }
        Err("zword did not return the whole function".into())
    }
}

/// The fields of zword's answers that Binfera reads.
#[derive(Deserialize)]
struct Reply {
    #[serde(default)]
    status: String,
    message: Option<String>,
    binary_id: Option<String>,
    address: Option<Address>,
    #[serde(default)]
    complete_text: bool,
    #[serde(default)]
    lines: Vec<Line>,
    decompilation: Option<Details>,
    /// `read-decompilation` only.
    confidence: Option<Confidence>,
    next_offset: Option<u64>,
}

#[derive(Deserialize)]
struct Details {
    status: Option<String>,
    confidence: Option<Confidence>,
}

#[derive(Deserialize)]
struct Confidence {
    #[serde(default)]
    heuristic_arity_calls: u64,
    #[serde(default)]
    live_unknown_values: u64,
}

#[derive(Deserialize)]
struct Line {
    text: String,
    source: Option<Source>,
    control_address: Option<Address>,
    #[serde(default)]
    tokens: Vec<Vec<serde_json::Value>>,
}

#[derive(Deserialize)]
struct Source {
    address: Address,
}

/// `decompile` writes addresses as hexadecimal strings, `read-decompilation` as numbers.
#[derive(Deserialize)]
#[serde(untagged)]
enum Address {
    Number(u64),
    Text(String),
}

impl Address {
    fn value(&self) -> Option<u64> {
        match self {
            Address::Number(value) => Some(*value),
            Address::Text(text) => hex(text),
        }
    }
}

fn parse(output: &[u8]) -> Result<Reply, String> {
    serde_json::from_slice(output).map_err(|e| format!("cannot read zword's answer: {e}"))
}

fn hex(text: &str) -> Option<u64> {
    u64::from_str_radix(text.strip_prefix("0x")?, 16).ok()
}

impl Reply {
    fn refusal(&self) -> Result<(), String> {
        match self.status.as_str() {
            "error" | "unsupported" | "failed" | "preparing" | "busy" => Err(self
                .message
                .clone()
                .unwrap_or_else(|| format!("zword answered {}", self.status))),
            _ => Ok(()),
        }
    }
}

/// What zword says is missing from a function.
fn describe(status: &str, confidence: Option<&Confidence>, function: &mut ExternalFunction) {
    if status != "complete" {
        function.warnings.push(format!(
            "zword marked this function {status}: some instructions or values are missing from its pseudocode."
        ));
    }
    if let Some(confidence) = confidence {
        if confidence.live_unknown_values > 0 {
            function.warnings.push(format!(
                "zword could not determine {} value(s) the code uses (`unknown_…`).",
                confidence.live_unknown_values
            ));
        }
        function.unknown_callees = confidence.heuristic_arity_calls > 0;
    }
}

impl Line {
    fn append(self, function: &mut ExternalFunction) {
        // "// assumes: microsoft_x64 at 3 calls with inferred arguments; ..." is about the text,
        // not part of it.
        if let Some(assumptions) = self.text.strip_prefix("// assumes: ") {
            function.notes.push(format!("zword assumes {assumptions}."));
            return;
        }
        // "// name: main (inferred)": a guess zword does not use in the text itself.
        if let Some(name) = self.text.strip_prefix("// name: ") {
            function
                .notes
                .push(format!("zword suggests the name {name}."));
            return;
        }
        let addresses = [
            self.source
                .as_ref()
                .and_then(|source| source.address.value()),
            self.control_address.as_ref().and_then(Address::value),
        ];
        function.lines.push(ExternalLine {
            symbols: self.tokens.iter().filter_map(|t| symbol(t)).collect(),
            addresses: addresses.into_iter().flatten().collect(),
            text: self.text,
        });
    }
}

/// A token is `[start, length, kind, origin, basis, flags, ...]`. With flag 2 an entity follows
/// as `[kind, value]`, and entity kind 2 is an address, a string when it exceeds 2^53.
fn symbol(token: &[serde_json::Value]) -> Option<(std::ops::Range<usize>, u64)> {
    const HAS_ENTITY: u64 = 2;
    const ADDRESS: u64 = 2;
    let number = |index: usize| token.get(index)?.as_u64();
    if number(5)? & HAS_ENTITY == 0 || number(6)? != ADDRESS {
        return None;
    }
    let value = token.get(7)?;
    let address = value.as_u64().or_else(|| hex(value.as_str()?))?;
    let start = usize::try_from(number(0)?).ok()?;
    let length = usize::try_from(number(1)?).ok()?;
    Some((start..start.checked_add(length)?, address))
}
