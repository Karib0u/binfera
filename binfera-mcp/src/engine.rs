//! Analysis access for the MCP server. The server has no parser or decompiler of its own: it runs
//! the `binfera` executable as an isolated child process (so a decompiler crash cannot take the
//! server down) and keeps the results in an on-disk cache keyed by file hash and engine version.
use crate::code_origin::FamilyAnalysis;
use crate::worker::{Worker, WorkerPool};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use binfera::triage::{CapabilitySites, Profiles};
use binfera_project::{DecompilerChoice, Project};
use tempfile::NamedTempFile;

/// Prevent child processes from flashing a console window when invoked from a GUI host on Windows.
pub(crate) fn hide_console_window(command: &mut Command) {
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(command, 0x0800_0000);
    #[cfg(not(windows))]
    let _ = command;
}

const JOB_TIMEOUT: Duration = Duration::from_secs(60 * 60);

#[derive(Clone, Debug)]
pub enum JobState {
    Running { since: Instant },
    Failed(String),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Job {
    Decompile,
    Capa,
}
impl Job {
    fn suffix(self) -> &'static str {
        match self {
            Job::Decompile => "decomp.jsonl",
            Job::Capa => "capa.json",
        }
    }
}

pub struct FunctionEntry {
    pub address: u64,
    pub name: String,
    pub calls: Vec<u64>,
    pub lines: usize,
    pub warnings: usize,
    /// Addresses the function reads or takes the address of (strings, tables, globals).
    pub data_refs: Vec<u64>,
    offset: u64,
    length: usize,
}

impl FunctionEntry {
    pub(crate) fn from_record(address: u64, value: &Value, name: Option<&str>) -> Self {
        let text = value["text"].as_str().unwrap_or("");
        Self {
            address,
            name: value["name"]
                .as_str()
                .or(name)
                .map(str::to_owned)
                .or_else(|| function_name(text))
                .unwrap_or_else(|| format!("FUN_{address:08x}")),
            calls: value["calls"]
                .as_array()
                .map(|c| c.iter().filter_map(Value::as_u64).collect())
                .unwrap_or_default(),
            lines: text.lines().count(),
            warnings: value["warnings"].as_array().map_or(0, Vec::len),
            data_refs: value["data_refs"]
                .as_array()
                .map(|r| r.iter().filter_map(|d| d["to"].as_u64()).collect())
                .unwrap_or_default(),
            offset: 0,
            length: 0,
        }
    }
}

pub struct Index {
    pub(crate) resolved_api_hashes: Vec<Value>,
    pub functions: Vec<FunctionEntry>,
    by_address: HashMap<u64, usize>,
    /// Function entry addresses in ascending order, for finding the function an address is in.
    starts: Vec<u64>,
    pub callers: HashMap<u64, Vec<u64>>,
    /// Data address to the functions referencing it.
    pub refs_to: HashMap<u64, Vec<u64>>,
    pub triage: Profiles,
    disk: Option<(PathBuf, Mutex<File>)>,
}

impl Index {
    pub(crate) fn is_complete(&self) -> bool {
        self.disk.is_some()
    }

    pub(crate) fn from_ready(value: &Value) -> Result<Self, String> {
        let addresses = value["functions"]
            .as_array()
            .filter(|_| value["type"] == "ready")
            .ok_or("expected an on-demand decompiler inventory")?;
        let mut functions = Vec::with_capacity(addresses.len());
        let mut by_address = HashMap::with_capacity(addresses.len());
        for address in addresses {
            let address = address
                .as_u64()
                .ok_or("invalid address in decompiler inventory")?;
            let name = value["names"][address.to_string()].as_str();
            by_address.insert(address, functions.len());
            functions.push(FunctionEntry::from_record(address, &Value::Null, name));
        }
        let mut starts: Vec<_> = by_address.keys().copied().collect();
        starts.sort_unstable();
        Ok(Self {
            functions,
            by_address,
            starts,
            callers: HashMap::new(),
            refs_to: HashMap::new(),
            triage: read_triage(value),
            disk: None,
            resolved_api_hashes: value["resolved_api_hashes"]
                .as_array()
                .cloned()
                .unwrap_or_default(),
        })
    }

    /// The recovered function whose code most plausibly contains `address` (the nearest entry at
    /// or below it). Callers confirm with the function's own instruction list.
    pub fn owner(&self, address: u64) -> Option<&FunctionEntry> {
        let n = self.starts.partition_point(|s| *s <= address);
        n.checked_sub(1).and_then(|i| self.get(self.starts[i]))
    }

    pub fn get(&self, address: u64) -> Option<&FunctionEntry> {
        self.by_address.get(&address).map(|&i| &self.functions[i])
    }
    /// The full decompiler record of one function, read back from the cache file.
    pub fn record(&self, entry: &FunctionEntry) -> Result<Value, String> {
        let (path, reader) = self
            .disk
            .as_ref()
            .ok_or("no disk record for this function")?;
        binfera_project::touch_cache_file(path);
        // Offsets belong to the file that was indexed, even after an atomic replacement.
        let mut file = reader.lock().unwrap();
        file.seek(SeekFrom::Start(entry.offset))
            .map_err(|e| e.to_string())?;
        let mut buffer = vec![0u8; entry.length];
        file.read_exact(&mut buffer).map_err(|e| e.to_string())?;
        serde_json::from_slice(&buffer).map_err(|e| e.to_string())
    }
}

/// Where a virtual address lives in the file, from the normalised image headers.
pub struct Image {
    input: Mutex<NamedTempFile>,
    sections: Vec<Section>,
    pub imports: Vec<(String, String, u64)>,
    pub exports: Vec<(String, u64)>,
    /// Strings the code builds on the stack (`stackStrings` in the image
    /// metadata), listed after the static strings.
    stack_strings: Vec<StringEntry>,
}
struct Section {
    va: u64,
    off: u64,
    size: u64,
    executable: bool,
}

pub struct StringEntry {
    pub address: u64,
    pub value: String,
    pub encoding: &'static str,
    /// For a string the code builds on the stack: `stack` or
    /// `stack_xmm_xor`, and where its bytes came from.
    pub stack: Option<StackOrigin>,
}

pub struct StackOrigin {
    pub tag: &'static str,
    /// The function start the scanner saw, when it saw one.
    pub func_addr: Option<u64>,
    /// `code_span`, `rdata_span` and `xor_key` of each contributing write.
    pub pieces: Value,
}

impl StackOrigin {
    fn parse(entry: &Value) -> Option<(u64, String, &'static str, StackOrigin)> {
        let tag = match entry["kind"].as_str()? {
            "stack_xmm_xor" => "stack_xmm_xor",
            _ => "stack",
        };
        let encoding = match entry["encoding"].as_str()? {
            "utf16" => "utf16",
            _ => "ascii",
        };
        Some((
            entry["address"].as_u64()?,
            entry["value"].as_str()?.to_string(),
            encoding,
            StackOrigin {
                tag,
                func_addr: entry["func_addr"].as_u64(),
                pieces: entry["pieces"].clone(),
            },
        ))
    }
}

impl Image {
    fn parse(input: NamedTempFile, info: &Value) -> Image {
        let sections = info["sections"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|s| Section {
                va: s["va"].as_u64().unwrap_or(0),
                off: s["off"].as_u64().unwrap_or(0),
                size: s["size"].as_u64().unwrap_or(0),
                executable: s["perms"].as_str().is_some_and(|p| p.contains('x')),
            })
            .collect();
        let imports = info["imports"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|i| {
                (
                    i["dll"].as_str().unwrap_or("").to_string(),
                    i["name"].as_str().unwrap_or("").to_string(),
                    i["va"].as_u64().unwrap_or(0),
                )
            })
            .collect();
        let exports = info["exports"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|e| {
                (
                    e["name"].as_str().unwrap_or("").to_string(),
                    e["va"].as_u64().unwrap_or(0),
                )
            })
            .collect();
        let stack_strings = info["stackStrings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(StackOrigin::parse)
            .map(|(address, value, encoding, stack)| StringEntry {
                address,
                value,
                encoding,
                stack: Some(stack),
            })
            .collect();
        Image {
            input: Mutex::new(input),
            sections,
            imports,
            exports,
            stack_strings,
        }
    }

    fn read(&self, va: u64, max: usize) -> Option<Vec<u8>> {
        let s = self
            .sections
            .iter()
            .find(|s| va >= s.va && va < s.va + s.size)?;
        let start = s.off + (va - s.va);
        let len = (s.size - (va - s.va)).min(max as u64) as usize;
        let mut file = self.input.lock().ok()?;
        file.seek(SeekFrom::Start(start)).ok()?;
        let mut buffer = vec![0u8; len];
        let n = file.read(&mut buffer).ok()?;
        buffer.truncate(n);
        Some(buffer)
    }

    /// The string at `va`, if the bytes there read as printable ASCII or UTF-16LE text.
    pub fn string_at(&self, va: u64) -> Option<StringEntry> {
        let bytes = self.read(va, 512)?;
        let ascii: Vec<u8> = bytes
            .iter()
            .copied()
            .take_while(|b| (0x20..0x7f).contains(b) || matches!(b, b'\n' | b'\r' | b'\t'))
            .collect();
        if ascii.len() >= 4 && bytes.get(ascii.len()).is_none_or(|b| *b == 0) {
            return Some(StringEntry {
                address: va,
                value: String::from_utf8_lossy(&ascii).into_owned(),
                encoding: "ascii",
                stack: None,
            });
        }
        let wide: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|c| (0x20..0x7f).contains(c))
            .collect();
        (wide.len() >= 4).then(|| StringEntry {
            address: va,
            value: String::from_utf16_lossy(&wide),
            encoding: "utf16",
            stack: None,
        })
    }

    /// Stack strings recovered from the code, owned by the function whose start precedes them.
    pub fn stack_strings(&self) -> &[StringEntry] {
        &self.stack_strings
    }

    /// Printable runs of at least five characters in the non-executable sections, then the
    /// strings the code builds on the stack.
    pub fn scan_strings(&self, limit: usize) -> Vec<StringEntry> {
        let mut out = Vec::new();
        for s in self
            .sections
            .iter()
            .filter(|s| !s.executable && s.size > 0 && s.size <= 256 << 20)
        {
            let Some(data) = self.read(s.va, s.size as usize) else {
                continue;
            };
            let mut i = 0;
            while i < data.len() && out.len() < limit {
                let ascii_run = data[i..]
                    .iter()
                    .take_while(|b| (0x20..0x7f).contains(*b))
                    .count();
                if ascii_run >= 5 {
                    out.push(StringEntry {
                        address: s.va + i as u64,
                        value: String::from_utf8_lossy(&data[i..i + ascii_run.min(400)])
                            .into_owned(),
                        encoding: "ascii",
                        stack: None,
                    });
                    i += ascii_run + 1;
                    continue;
                }
                let wide_run = data[i..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .take_while(|c| c[1] == 0 && (0x20..0x7f).contains(&c[0]))
                    .count();
                if wide_run >= 5 {
                    let value: String = data[i..i + wide_run.min(400) * 2]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| c[0] as char)
                        .collect();
                    out.push(StringEntry {
                        address: s.va + i as u64,
                        value,
                        encoding: "utf16",
                        stack: None,
                    });
                    i += wide_run * 2 + 2;
                    continue;
                }
                i += 1;
            }
        }
        for entry in &self.stack_strings {
            if out.len() >= limit {
                break;
            }
            out.push(StringEntry {
                address: entry.address,
                value: entry.value.clone(),
                encoding: entry.encoding,
                stack: entry.stack.as_ref().map(|o| StackOrigin {
                    tag: o.tag,
                    func_addr: o.func_addr,
                    pieces: o.pieces.clone(),
                }),
            });
        }
        out
    }
}

pub struct Engine {
    pub exe: PathBuf,
    pub cache_dir: PathBuf,
    pub version: String,
    pub(crate) family: FamilyAnalysis,
    jobs: Arc<Mutex<HashMap<(String, Job), JobState>>>,
    indexes: HashMap<String, Arc<Index>>,
    workers: WorkerPool,
    api_hash_pack: Option<PathBuf>,
    api_hash_key: Option<String>,
    decompiler: DecompilerChoice,
    images: HashMap<String, Arc<Image>>,
    strings: HashMap<String, Arc<Vec<StringEntry>>>,
    capability_sites: HashMap<String, Arc<CapabilitySites>>,
}

/// `FUN_00401000` out of `unsigned char * FUN_00401000(void)`.
fn function_name(text: &str) -> Option<String> {
    let line = text.lines().find(|l| l.contains('('))?;
    let head = line.split('(').next()?;
    let name = head
        .rsplit(|c: char| c.is_whitespace() || c == '*')
        .find(|t| !t.is_empty())?;
    Some(name.to_string())
}

impl Engine {
    pub fn new(exe: PathBuf, cache_dir: PathBuf, version: String) -> Engine {
        Self::with_options(exe, cache_dir, version, None, DecompilerChoice::default())
    }

    pub(crate) fn with_options(
        exe: PathBuf,
        cache_dir: PathBuf,
        version: String,
        explicit: Option<&Path>,
        decompiler: DecompilerChoice,
    ) -> Engine {
        let api_hash_pack = binfera_project::find_api_hash_pack(
            explicit,
            cache_dir.parent().unwrap_or(&cache_dir),
            Some(&exe),
        );
        let api_hash_key = binfera_project::api_hash_cache_key(api_hash_pack.as_deref()).ok();
        let _ = std::fs::create_dir_all(&cache_dir);
        let prune_dir = cache_dir.clone();
        std::thread::spawn(move || {
            let _ = binfera_project::prune_cache(&prune_dir, binfera_project::cache_max_bytes());
        });
        let family = FamilyAnalysis::new(&exe, &cache_dir, &version);
        Engine {
            exe,
            cache_dir,
            version,
            family,
            jobs: Arc::default(),
            indexes: HashMap::new(),
            workers: WorkerPool::new(api_hash_pack.clone(), decompiler.clone()),
            api_hash_pack,
            api_hash_key,
            decompiler,
            images: HashMap::new(),
            strings: HashMap::new(),
            capability_sites: HashMap::new(),
        }
    }

    fn cache_file(&self, sha: &str, job: Job) -> PathBuf {
        let safe: String = self
            .version
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let suffix = job.suffix();
        if job == Job::Decompile {
            let key = self
                .api_hash_key
                .as_deref()
                .unwrap_or("apihash1.unavailable");
            let engine = self
                .decompiler
                .cache_key()
                .map_or_else(String::new, |engine| format!("-{engine}"));
            self.cache_dir
                .join(format!("{sha}-{safe}-{key}{engine}.{suffix}"))
        } else {
            self.cache_dir.join(format!("{sha}-{safe}.{suffix}"))
        }
    }

    pub fn is_ready(&self, sha: &str, job: Job) -> bool {
        let file = self.cache_file(sha, job);
        if !file.is_file() {
            return false;
        }
        binfera_project::touch_cache_file(&file);
        true
    }

    /// `"ready"`, `"running"` or `"failed: ..."`; starts the job when it has not run yet.
    pub fn status(&self, sha: &str, job: Job) -> String {
        if self.is_ready(sha, job) {
            return "ready".into();
        }
        match self.jobs.lock().unwrap().get(&(sha.to_string(), job)) {
            Some(JobState::Running { since }) => {
                format!("running ({}s)", since.elapsed().as_secs())
            }
            Some(JobState::Failed(e)) => format!("failed: {e}"),
            None => "not started".into(),
        }
    }

    /// Starts `job` for the file in the background unless it is cached, running, or already failed.
    pub fn ensure(&self, sha: &str, input: Arc<NamedTempFile>, job: Job) {
        if self.is_ready(sha, job) {
            return;
        }
        {
            let mut jobs = self.jobs.lock().unwrap();
            if jobs.contains_key(&(sha.to_string(), job)) {
                return;
            }
            jobs.insert(
                (sha.to_string(), job),
                JobState::Running {
                    since: Instant::now(),
                },
            );
        }
        let jobs = Arc::clone(&self.jobs);
        let exe = self.exe.clone();
        let target = self.cache_file(sha, job);
        let key = (sha.to_string(), job);
        let pack = self.api_hash_pack.clone();
        let decompiler = self.decompiler.clone();
        std::thread::spawn(move || {
            let outcome = run_job(
                &exe,
                input.path(),
                job,
                &target,
                pack.as_deref(),
                &decompiler,
            );
            let mut jobs = jobs.lock().unwrap();
            match outcome {
                Ok(()) => {
                    jobs.remove(&key);
                }
                Err(e) => {
                    jobs.insert(key, JobState::Failed(e));
                }
            }
        });
    }

    /// Forgets a failed job so it can be retried.
    pub fn clear_failure(&self, sha: &str, job: Job) {
        let mut jobs = self.jobs.lock().unwrap();
        if matches!(jobs.get(&(sha.to_string(), job)), Some(JobState::Failed(_))) {
            jobs.remove(&(sha.to_string(), job));
        }
    }

    pub fn index(&mut self, sha: &str) -> Result<Arc<Index>, String> {
        if let Some(index) = self.indexes.get(sha) {
            binfera_project::touch_cache_file(&self.cache_file(sha, Job::Decompile));
            return Ok(Arc::clone(index));
        }
        if !self.is_ready(sha, Job::Decompile) {
            return Err(format!(
                "decompilation is {}; retry shortly",
                self.status(sha, Job::Decompile)
            ));
        }
        self.workers.remove(sha);
        let file = self.cache_file(sha, Job::Decompile);
        let index = Arc::new(build_index(&file)?);
        self.indexes.insert(sha.to_string(), Arc::clone(&index));
        Ok(index)
    }

    pub(crate) fn prewarm(&self, sha: &str, input: Arc<NamedTempFile>) {
        if !self.is_ready(sha, Job::Decompile) {
            let _ = self.workers.with(
                &self.exe,
                sha,
                self.cache_file(sha, Job::Decompile),
                || Ok(input),
                |_| Ok(()),
            );
        }
    }

    fn with_worker<T>(
        &mut self,
        project: &Project,
        warm: impl FnOnce(&mut Worker) -> Result<T, String>,
        cached: impl FnOnce(Arc<Index>) -> Result<T, String>,
    ) -> Result<T, String> {
        let sha = &project.sha256;
        if self.indexes.contains_key(sha) || self.cache_file(sha, Job::Decompile).is_file() {
            return cached(self.index(sha)?);
        }
        let result = self.workers.with(
            &self.exe,
            sha,
            self.cache_file(sha, Job::Decompile),
            || self.input(project).map(Arc::new),
            warm,
        );
        // The batch may have published while a worker was starting or recovering.
        if result.is_err() && self.is_ready(sha, Job::Decompile) {
            return cached(self.index(sha)?);
        }
        result
    }

    pub(crate) fn functions(&mut self, project: &Project) -> Result<Arc<Index>, String> {
        self.with_worker(project, Worker::inventory, Ok)
    }

    pub(crate) fn function(
        &mut self,
        project: &Project,
        address: u64,
    ) -> Result<Option<(Arc<Index>, Value)>, String> {
        self.with_worker(
            project,
            |worker| {
                let index = worker.inventory()?;
                if index.get(address).is_none() {
                    return Ok(None);
                }
                let record = worker.record(address)?;
                Ok(Some((index, record)))
            },
            |index| {
                let Some(entry) = index.get(address) else {
                    return Ok(None);
                };
                let record = index.record(entry)?;
                Ok(Some((index, record)))
            },
        )
    }

    pub fn data_dir(&self) -> Result<&Path, String> {
        self.cache_dir
            .parent()
            .ok_or("missing data directory".into())
    }

    pub fn input(&self, project: &Project) -> Result<NamedTempFile, String> {
        binfera_project::snapshot_input(self.data_dir()?, project).map_err(|e| e.to_string())
    }

    pub fn image(&mut self, project: &Project) -> Result<Arc<Image>, String> {
        let sha = &project.sha256;
        if let Some(image) = self.images.get(sha) {
            return Ok(Arc::clone(image));
        }
        let input = self.input(project)?;
        let info = self.image_info(input.path())?;
        let image = Arc::new(Image::parse(input, &info));
        self.images.insert(sha.to_string(), Arc::clone(&image));
        Ok(image)
    }

    pub fn strings(&mut self, project: &Project) -> Result<Arc<Vec<StringEntry>>, String> {
        let sha = &project.sha256;
        if let Some(strings) = self.strings.get(sha) {
            return Ok(Arc::clone(strings));
        }
        let strings = Arc::new(self.image(project)?.scan_strings(200_000));
        self.strings.insert(sha.to_string(), Arc::clone(&strings));
        Ok(strings)
    }

    /// Only a completed capa run selects the post-capa model, even if it had zero hits.
    pub fn capability_sites(&mut self, sha: &str) -> Option<Arc<CapabilitySites>> {
        if let Some(sites) = self.capability_sites.get(sha) {
            return Some(Arc::clone(sites));
        }
        let sites = Arc::new(CapabilitySites::from_document(&self.capa(sha).ok()?));
        self.capability_sites
            .insert(sha.to_owned(), Arc::clone(&sites));
        Some(sites)
    }

    /// Functions the signature matcher identified as library code: `(address, name)`.
    pub fn library_functions(&self, sha: &str) -> Option<Vec<(u64, String)>> {
        let capa = self.capa(sha).ok()?;
        Some(
            capa["meta"]["analysis"]["library_functions"]
                .as_array()?
                .iter()
                .filter_map(|f| {
                    Some((
                        f["address"]["value"].as_u64()?,
                        f["name"].as_str()?.to_string(),
                    ))
                })
                .collect(),
        )
    }

    pub fn capa(&self, sha: &str) -> Result<Value, String> {
        let file = self.cache_file(sha, Job::Capa);
        let bytes = std::fs::read(&file)
            .map_err(|_| format!("capability analysis is {}", self.status(sha, Job::Capa)))?;
        let report = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        binfera_project::touch_cache_file(&file);
        Ok(report)
    }

    /// Normalised headers, sections, imports and exports (fast; run synchronously).
    /// Emulation runs in a fresh child with request/output files and an overall deadline.
    pub fn emulate(
        &self,
        path: &Path,
        request: &Value,
        call_sites: Option<usize>,
    ) -> Result<Value, String> {
        let address = request["address"]
            .as_u64()
            .ok_or("missing emulation address")?;
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let input_path = dir.path().join("request.json");
        let output_path = dir.path().join("result.json");
        let error_path = dir.path().join("error.txt");
        {
            let mut writer = BufWriter::new(File::create(&input_path).map_err(|e| e.to_string())?);
            serde_json::to_writer(&mut writer, request).map_err(|e| e.to_string())?;
            writer.flush().map_err(|e| e.to_string())?;
        }
        if std::fs::metadata(&input_path)
            .map_err(|e| e.to_string())?
            .len()
            > 8 * 1024 * 1024
        {
            return Err("emulation request exceeds 8 MiB".into());
        }
        let mut command = Command::new(&self.exe);
        hide_console_window(&mut command);
        if let Some(pack) = &self.api_hash_pack {
            command.arg("--api-hash-pack").arg(pack);
        }
        command
            .env_remove("BINFERA_RULES_DIR")
            .env_remove("CAPA_RULES_DIR")
            .arg(path)
            .args(["--emulate", &format!("0x{address:x}"), "--emulate-request"])
            .stdin(File::open(&input_path).map_err(|e| e.to_string())?)
            .stdout(File::create(&output_path).map_err(|e| e.to_string())?)
            .stderr(File::create(&error_path).map_err(|e| e.to_string())?);
        if let Some(max_sites) = call_sites {
            command.args([
                "--emulate-call-sites",
                "--emulate-max-sites",
                &max_sites.to_string(),
            ]);
        }
        let mut child = command.spawn().map_err(|e| e.to_string())?;
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None)
                    if started.elapsed() < Duration::from_secs(120)
                        && std::fs::metadata(&output_path).map_or(0, |m| m.len())
                            <= 16 * 1024 * 1024 =>
                {
                    std::thread::sleep(Duration::from_millis(20));
                }
                result => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(match result {
                        Err(e) => e.to_string(),
                        _ => "emulation exceeded its process time or output limit".into(),
                    });
                }
            }
        };
        if !status.success() {
            let mut error = String::new();
            File::open(error_path)
                .map_err(|e| e.to_string())?
                .take(16384)
                .read_to_string(&mut error)
                .map_err(|e| e.to_string())?;
            return Err(format!("emulation failed: {}", error.trim()));
        }
        if std::fs::metadata(&output_path)
            .map_err(|e| e.to_string())?
            .len()
            > 16 * 1024 * 1024
        {
            return Err("emulation output exceeds 16 MiB".into());
        }
        serde_json::from_reader(BufReader::new(
            File::open(output_path).map_err(|e| e.to_string())?,
        ))
        .map_err(|e| e.to_string())
    }

    pub fn image_info(&self, path: &Path) -> Result<Value, String> {
        let mut command = Command::new(&self.exe);
        hide_console_window(&mut command);
        let output = command
            .args(["--image-info", "--json"])
            .arg(path)
            .env_remove("BINFERA_RULES_DIR")
            .env_remove("CAPA_RULES_DIR")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("cannot run {}: {e}", self.exe.display()))?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
        }
        serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())
    }
}

fn read_triage(record: &Value) -> Profiles {
    record
        .get("triage")
        .and_then(|value| Profiles::deserialize(value).ok())
        .unwrap_or_default()
}

fn build_index(file: &PathBuf) -> Result<Index, String> {
    let mut reader = BufReader::new(File::open(file).map_err(|e| e.to_string())?);
    let mut functions = Vec::new();
    let mut names = HashMap::new();
    let mut triage = Profiles::new();
    let mut resolved_api_hashes = Vec::new();
    let mut offset = 0u64;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if line.contains("\"type\":\"start\"") {
            if let Ok(value) = serde_json::from_str::<Value>(&line) {
                if value.get("triage").is_some() {
                    triage = read_triage(&value);
                }
                if let Some(rows) = value["resolved_api_hashes"].as_array() {
                    resolved_api_hashes.clone_from(rows);
                }
                if let Some(items) = value["names"].as_object() {
                    for (address, name) in items {
                        if let (Ok(address), Some(name)) = (address.parse::<u64>(), name.as_str()) {
                            names.insert(address, name.to_owned());
                        }
                    }
                }
            }
        }
        // Cheap prefilter: only function records need parsing. It must not depend on key order:
        // a writer that sorts keys puts `type` last, and a
        // starts-with check then drops every function. Escaped quotes inside strings cannot match this substring.
        if line.contains("\"type\":\"function\"") {
            if let Ok(value) = serde_json::from_str::<Value>(&line) {
                if value["type"].as_str() == Some("function") {
                    if let Some(address) = value["address"].as_u64() {
                        let mut entry = FunctionEntry::from_record(
                            address,
                            &value,
                            names.get(&address).map(String::as_str),
                        );
                        entry.offset = offset;
                        entry.length = n;
                        functions.push(entry);
                    }
                }
            }
        }
        offset += n as u64;
    }
    // Deferred retries replace the earlier record, including its file offset.
    let mut by_address = HashMap::new();
    let mut unique = Vec::new();
    for f in functions {
        if let Some(&index) = by_address.get(&f.address) {
            unique[index] = f;
        } else {
            by_address.insert(f.address, unique.len());
            unique.push(f);
        }
    }
    let mut callers: HashMap<u64, Vec<u64>> = HashMap::new();
    for f in &unique {
        for callee in &f.calls {
            callers.entry(*callee).or_default().push(f.address);
        }
    }
    let mut refs_to: HashMap<u64, Vec<u64>> = HashMap::new();
    for f in &unique {
        for to in &f.data_refs {
            let list = refs_to.entry(*to).or_default();
            if list.last() != Some(&f.address) {
                list.push(f.address);
            }
        }
    }
    let mut starts: Vec<u64> = unique.iter().map(|f| f.address).collect();
    starts.sort_unstable();
    Ok(Index {
        functions: unique,
        starts,
        by_address,
        callers,
        refs_to,
        triage,
        disk: Some((file.clone(), Mutex::new(reader.into_inner()))),
        resolved_api_hashes,
    })
}

fn run_job(
    exe: &Path,
    path: &Path,
    job: Job,
    target: &Path,
    api_hash_pack: Option<&Path>,
    decompiler: &DecompilerChoice,
) -> Result<(), String> {
    let mut command = Command::new(exe);
    hide_console_window(&mut command);
    // `BINFERA_RULES_DIR` is clap's environment fallback for `--rules`; only the capability run
    // reads rules, so only it sees the variable. The server may start from
    // any directory, where `./rules` does not exist: fall back to a rules directory kept beside the
    // project database (`<data dir>/rules`).
    if job == Job::Capa {
        if std::env::var_os("BINFERA_RULES_DIR").is_none()
            && std::env::var_os("CAPA_RULES_DIR").is_none()
        {
            if let Some(rules) = target
                .parent()
                .and_then(|cache| cache.parent())
                .map(|data| data.join("rules"))
                .filter(|p| p.is_dir())
            {
                command.env("BINFERA_RULES_DIR", rules);
            }
        }
    } else {
        command
            .env_remove("BINFERA_RULES_DIR")
            .env_remove("CAPA_RULES_DIR");
    }
    match job {
        // The CLI sizes the worker pool from the available cores and the recovered batch.
        Job::Decompile => {
            if let Some(pack) = api_hash_pack {
                command.arg("--api-hash-pack").arg(pack);
            }
            command.args(["--decompile-all", "--triage", "--json"]);
            decompiler.configure(&mut command);
            &mut command
        }
        Job::Capa => command.arg("--json"),
    };
    if job == Job::Decompile {
        configure_triage_pack(&mut command, exe, target);
    }
    run_cached(command, path, target, || Ok(()))
}

pub(crate) fn configure_triage_pack(command: &mut Command, exe: &Path, target: &Path) {
    if let Some(pack) = target
        .parent()
        .and_then(Path::parent)
        .and_then(|data| binfera_project::find_family_pack(data, Some(exe)))
    {
        command.env("BINFERA_TRIAGE_PACK", pack);
    }
}

/// Kills a child process and any shard workers it spawned.
fn kill_tree(pid: u32) {
    #[cfg(unix)]
    let _ = Command::new("kill")
        .args(["-KILL", "--", &format!("-{pid}")])
        .stderr(Stdio::null())
        .status();
    #[cfg(windows)]
    {
        let mut command = Command::new("taskkill");
        command
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
        let _ = command.status();
    }
}

/// Run an engine command with a verified input and publish only completed output.
pub(crate) fn run_cached(
    mut command: Command,
    path: &Path,
    target: &Path,
    validate: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let out = binfera_project::cache_tempfile(target).map_err(|e| e.to_string())?;
    let mut err = binfera_project::cache_tempfile(target).map_err(|e| e.to_string())?;
    command
        .arg(path)
        .stdin(Stdio::null())
        .stdout(out.reopen().map_err(|e| e.to_string())?)
        .stderr(err.reopen().map_err(|e| e.to_string())?);
    // Isolate the job in its own process group so a timeout kills `--decompile-all` shard workers too.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = command.spawn().map_err(|e| {
        format!(
            "cannot run {}: {e}",
            command.get_program().to_string_lossy()
        )
    })?;
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() <= JOB_TIMEOUT => {
                std::thread::sleep(Duration::from_millis(200));
            }
            result => {
                kill_tree(child.id());
                let _ = child.kill();
                let _ = child.wait();
                return Err(result
                    .err()
                    .map_or_else(|| "timed out".into(), |e| e.to_string()));
            }
        }
    };
    if !status.success() {
        let mut message = String::new();
        let _ = err.seek(SeekFrom::Start(0));
        let _ = err.read_to_string(&mut message);
        let tail: Vec<&str> = message.lines().rev().take(3).collect();
        return Err(format!(
            "exit {}: {}",
            status.code().unwrap_or(-1),
            tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
        ));
    }
    validate()?;
    binfera_project::publish_cache_file(out, target).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_strings_from_image_metadata_follow_static_strings() {
        let mut file = NamedTempFile::new().unwrap();
        std::io::Write::write_all(&mut file, b"\0static text\0").unwrap();
        let info = serde_json::json!({
            "sections": [{"va": 0x2000, "off": 0, "size": 13, "perms": "r--"}],
            "stackStrings": [{
                "value": "CreateRemoteThread",
                "encoding": "ascii",
                "kind": "stack_xmm_xor",
                "address": 0x1010,
                "func_addr": 0x1000,
                "pieces": [{"code_span": {"start": 0x1010, "end": 0x1030},
                            "rdata_span": {"start": 0x2000, "end": 0x2010}, "xor_key": 90}],
            }],
        });
        let image = Image::parse(file, &info);
        let strings = image.scan_strings(10);
        let values: Vec<&str> = strings.iter().map(|s| s.value.as_str()).collect();
        assert_eq!(values, ["static text", "CreateRemoteThread"]);
        let stack = strings[1].stack.as_ref().unwrap();
        assert_eq!(stack.tag, "stack_xmm_xor");
        assert_eq!(stack.func_addr, Some(0x1000));
        assert_eq!(image.stack_strings().len(), 1);
        assert!(strings[0].stack.is_none());
        // the limit applies to both kinds together
        assert_eq!(image.scan_strings(1).len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn cached_image_reads_the_verified_snapshot_after_original_changes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("engine");
        std::fs::write(
            &exe,
            r#"#!/bin/sh
test "$(cat "$3")" = 'original text' || exit 1
printf '%s\n' '{"sections":[{"va":4096,"off":0,"size":13,"perms":"r"}]}'
"#,
        )
        .unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
        let original = dir.path().join("original.bin");
        std::fs::write(&original, b"original text").unwrap();
        let store = binfera_project::Store::open_in_memory().unwrap();
        let project = store.open_project(&original).unwrap();
        let mut engine = Engine::new(exe, dir.path().join("cache"), "test".into());
        let image = engine.image(&project).unwrap();
        assert_eq!(image.string_at(4096).unwrap().value, "original text");

        std::fs::write(&original, b"modified text").unwrap();
        assert!(engine.input(&project).is_err());
        assert!(Arc::ptr_eq(&image, &engine.image(&project).unwrap()));
        assert_eq!(image.string_at(4096).unwrap().value, "original text");
        assert_eq!(engine.strings(&project).unwrap()[0].value, "original text");
    }

    fn write(name: &str, lines: &[&str]) -> PathBuf {
        let path = std::env::temp_dir().join(format!("binfera-mcp-{}-{name}", std::process::id()));
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        path
    }

    /// The index must not depend on where `type` sits in a record: a writer that sorts keys
    /// alphabetically puts it last.
    #[test]
    fn index_ignores_key_order() {
        let start = r#"{"type":"start","functions":[4096],"arch":"x64"}"#;
        let ordered = r#"{"type":"function","address":4096,"text":"\nvoid FUN_1000(void)\n{\n}\n","calls":[],"data_refs":[]}"#;
        let sorted = r#"{"address":4096,"calls":[],"data_refs":[],"text":"\nvoid FUN_1000(void)\n{\n}\n","type":"function"}"#;
        for (name, line) in [("ordered", ordered), ("sorted", sorted)] {
            let path = write(name, &[start, line]);
            let index = build_index(&path).unwrap();
            std::fs::remove_file(&path).ok();
            assert_eq!(index.functions.len(), 1, "{name}");
            assert_eq!(index.functions[0].address, 4096, "{name}");
        }
    }
    #[test]
    fn index_uses_inventory_names_and_last_record_offsets() {
        let start = r#"{"type":"start","functions":[4096,8192],"names":{"4096":"large.init","8192":"failed.init"}}"#;
        let pending = r#"{"type":"function","address":4096,"error":"limit","retry_pending":true,"calls":[8192]}"#;
        let failed = r#"{"type":"function","address":8192,"error":"failed"}"#;
        let retried = r#"{"type":"function","address":4096,"name":"large.init","text":"void large_init(void) {}","calls":[12288]}"#;
        let path = write("replaced", &[start, pending, failed, retried]);
        let index = build_index(&path).unwrap();
        assert_eq!(index.functions.len(), 2);
        let large = &index.functions[index.by_address[&4096]];
        assert_eq!(large.name, "large.init");
        assert_eq!(large.calls, vec![12288]);
        assert_eq!(
            index.record(large).unwrap()["text"],
            "void large_init(void) {}"
        );
        assert_eq!(
            large.offset as usize,
            start.len() + pending.len() + failed.len() + 3
        );
        assert_eq!(index.functions[index.by_address[&8192]].name, "failed.init");
        assert!(!index.callers.contains_key(&8192));
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_jobs_publish_only_completed_output() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("engine");
        std::fs::write(
            &exe,
            r#"#!/bin/sh
for sample; do :; done
case "$sample" in
    */first)
        printf 'first start\n'
        touch "$sample.started"
        for i in $(seq 500); do
            [ -f "${sample%/*}/second.started" ] && break
            sleep 0.01
        done
        printf 'first done\n'
        ;;
    */second)
        printf 'second start\n'
        touch "$sample.started"
        for i in $(seq 500); do
            [ -f "${sample%/*}/release" ] && break
            sleep 0.01
        done
        printf 'second error\n' >&2
        printf 'second partial\n'
        exit 1
        ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
        let target = dir.path().join("sample-test.decomp.jsonl");
        let run = |name: &str| {
            let (exe, target, sample) = (exe.clone(), target.clone(), dir.path().join(name));
            std::thread::spawn(move || {
                run_job(
                    &exe,
                    &sample,
                    Job::Decompile,
                    &target,
                    None,
                    &DecompilerChoice::default(),
                )
            })
        };
        let first = run("first");
        let deadline = Instant::now() + Duration::from_secs(5);
        while !dir.path().join("first.started").exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(dir.path().join("first.started").exists());
        let second = run("second");
        let completed = first.join().unwrap();
        std::fs::write(dir.path().join("release"), []).unwrap();
        let failed = second.join().unwrap();
        completed.unwrap();
        assert!(failed.unwrap_err().contains("second error"));
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "first start\nfirst done\n"
        );
        assert!(std::fs::read_dir(dir.path()).unwrap().all(|entry| {
            entry
                .unwrap()
                .path()
                .extension()
                .is_none_or(|ext| ext != "part")
        }));
    }

    #[cfg(unix)]
    #[test]
    fn indexed_records_keep_their_offsets_across_atomic_replacement() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.decomp.jsonl");
        std::fs::write(
            &path,
            r#"{"type":"function","address":4096,"text":"original"}"#,
        )
        .unwrap();
        let index = build_index(&path).unwrap();
        let mut replacement = binfera_project::cache_tempfile(&path).unwrap();
        writeln!(replacement, r#"{{"type":"start"}}"#).unwrap();
        writeln!(
            replacement,
            r#"{{"type":"function","address":4096,"text":"replacement"}}"#
        )
        .unwrap();
        replacement.persist(&path).unwrap();
        assert_eq!(
            index.record(index.get(4096).unwrap()).unwrap()["text"],
            "original"
        );
        let new = build_index(&path).unwrap();
        assert_eq!(
            new.record(new.get(4096).unwrap()).unwrap()["text"],
            "replacement"
        );
    }
}
