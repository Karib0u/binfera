use crate::engine::Index;
use binfera_project::DecompilerChoice;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

const START_TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_LINE: u64 = 64 * 1024 * 1024;

/// Keep one warm process per server. Opening a different image evicts the previous one.
pub(crate) struct WorkerPool {
    slot: Arc<Mutex<Option<Worker>>>,
    api_hash_pack: Option<PathBuf>,
    decompiler: DecompilerChoice,
}

impl WorkerPool {
    pub(crate) fn new(api_hash_pack: Option<PathBuf>, decompiler: DecompilerChoice) -> Self {
        Self::with_idle_timeout(IDLE_TIMEOUT, api_hash_pack, decompiler)
    }

    fn with_idle_timeout(
        idle_timeout: Duration,
        api_hash_pack: Option<PathBuf>,
        decompiler: DecompilerChoice,
    ) -> Self {
        let slot = Arc::new(Mutex::new(None::<Worker>));
        let weak = Arc::downgrade(&slot);
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(200));
            let Some(slot) = weak.upgrade() else { break };
            let mut slot = slot.lock().unwrap();
            if slot.as_mut().is_some_and(|worker| {
                worker.last_used.elapsed() >= idle_timeout
                    || worker.target.is_file()
                    || !matches!(worker.child.try_wait(), Ok(None))
            }) {
                slot.take();
            }
        });
        Self {
            slot,
            api_hash_pack,
            decompiler,
        }
    }

    pub(crate) fn remove(&self, sha: &str) {
        let mut slot = self.slot.lock().unwrap();
        if slot.as_ref().is_some_and(|worker| worker.sha == sha) {
            slot.take();
        }
    }

    pub(crate) fn with<T>(
        &self,
        exe: &Path,
        sha: &str,
        target: PathBuf,
        input: impl FnOnce() -> Result<Arc<NamedTempFile>, String>,
        use_worker: impl FnOnce(&mut Worker) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut slot = self.slot.lock().unwrap();
        if target.is_file() {
            if slot.as_ref().is_some_and(|worker| worker.sha == sha) {
                slot.take();
            }
            return Err("the full decompilation index is ready".into());
        }
        if slot.as_ref().is_none_or(|worker| worker.sha != sha) {
            let input = input()?;
            slot.take();
            *slot = Some(Worker::spawn(
                exe,
                sha.to_owned(),
                target,
                input,
                self.api_hash_pack.as_deref(),
                &self.decompiler,
            )?);
        }
        let worker = slot.as_mut().unwrap();
        let result = use_worker(worker);
        worker.last_used = Instant::now();
        if result.is_err() {
            slot.take();
        }
        result
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        self.slot.lock().unwrap().take();
    }
}

pub(crate) struct Worker {
    sha: String,
    target: PathBuf,
    _input: Arc<NamedTempFile>,
    child: Child,
    stdin: ChildStdin,
    output: Receiver<Result<Value, String>>,
    started: Instant,
    last_used: Instant,
    inventory: Option<Arc<Index>>,
}

impl Worker {
    fn spawn(
        exe: &Path,
        sha: String,
        target: PathBuf,
        input: Arc<NamedTempFile>,
        api_hash_pack: Option<&Path>,
        decompiler: &DecompilerChoice,
    ) -> Result<Self, String> {
        let started = Instant::now();
        let mut command = Command::new(exe);
        crate::engine::hide_console_window(&mut command);
        crate::engine::configure_triage_pack(&mut command, exe, &target);
        if let Some(pack) = api_hash_pack {
            command.arg("--api-hash-pack").arg(pack);
        }
        command.args(["--decompile-serve", "--triage"]);
        decompiler.configure(&mut command);
        let mut child = command
            .arg(input.path())
            .env_remove("BINFERA_RULES_DIR")
            .env_remove("CAPA_RULES_DIR")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("cannot start on-demand decompiler: {e}"))?;
        let stdin = child.stdin.take().expect("configured a stdin pipe");
        let stdout = child.stdout.take().expect("configured a stdout pipe");
        let (send, output) = mpsc::sync_channel(1);
        let reader = std::thread::Builder::new().spawn(move || {
            let mut stdout = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                let record = match stdout.by_ref().take(MAX_LINE + 1).read_line(&mut line) {
                    Ok(0) => break,
                    Ok(n) if n as u64 <= MAX_LINE && line.ends_with('\n') => {
                        serde_json::from_str(&line).map_err(|e| e.to_string())
                    }
                    Ok(_) => Err("invalid or oversized JSONL response".into()),
                    Err(e) => Err(e.to_string()),
                };
                let failed = record.is_err();
                if send.send(record).is_err() || failed {
                    break;
                }
            }
        });
        if let Err(error) = reader {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("cannot start decompiler output reader: {error}"));
        }
        Ok(Self {
            sha,
            target,
            _input: input,
            child,
            stdin,
            output,
            started,
            last_used: started,
            inventory: None,
        })
    }

    pub(crate) fn inventory(&mut self) -> Result<Arc<Index>, String> {
        if let Some(index) = &self.inventory {
            return Ok(Arc::clone(index));
        }
        let ready = self.receive(START_TIMEOUT.saturating_sub(self.started.elapsed()))?;
        let index = Arc::new(Index::from_ready(&ready)?);
        self.inventory = Some(Arc::clone(&index));
        Ok(index)
    }

    pub(crate) fn record(&mut self, address: u64) -> Result<Value, String> {
        self.inventory()?;
        self.request(address, REQUEST_TIMEOUT)
    }

    fn request(&mut self, address: u64, timeout: Duration) -> Result<Value, String> {
        let request = json!({"address": address});
        // Only send one small request at a time, after the child has announced readiness.
        writeln!(self.stdin, "{request}")
            .map_err(|e| format!("cannot send on-demand decompilation request: {e}"))?;
        let value = self.receive(timeout)?;
        if value["type"] != "function" || value["address"].as_u64() != Some(address) {
            return Err("unexpected on-demand decompilation response".into());
        }
        Ok(value)
    }

    fn receive(&self, timeout: Duration) -> Result<Value, String> {
        match self.output.recv_timeout(timeout) {
            Ok(result) => {
                result.map_err(|e| format!("invalid on-demand decompilation output: {e}"))
            }
            Err(RecvTimeoutError::Timeout) => Err("on-demand decompiler timed out".into()),
            Err(RecvTimeoutError::Disconnected) => Err("on-demand decompiler exited".into()),
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const STALLED_WORKER: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/stalled_worker.sh"
    );

    fn gone(pid: u32) -> bool {
        !Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    }

    #[test]
    fn request_timeout_kills_and_reaps_child() {
        let dir = tempfile::tempdir().unwrap();
        let pool = WorkerPool::new(None, DecompilerChoice::default());
        let mut pid = 0;
        let error = pool
            .with(
                Path::new(STALLED_WORKER),
                "sample",
                dir.path().join("batch"),
                || Ok(Arc::new(NamedTempFile::new_in(dir.path()).unwrap())),
                |worker| {
                    pid = worker.child.id();
                    worker.inventory()?;
                    worker.request(4096, Duration::from_millis(30))
                },
            )
            .unwrap_err();
        assert_eq!(error, "on-demand decompiler timed out");
        assert!(pool.slot.lock().unwrap().is_none());
        assert!(gone(pid));
    }

    #[test]
    fn an_idle_worker_is_reaped_without_a_new_request() {
        let dir = tempfile::tempdir().unwrap();
        let pool = WorkerPool::with_idle_timeout(
            Duration::from_millis(50),
            None,
            DecompilerChoice::default(),
        );
        let pid = pool
            .with(
                Path::new(STALLED_WORKER),
                "sample",
                dir.path().join("batch"),
                || Ok(Arc::new(NamedTempFile::new_in(dir.path()).unwrap())),
                |worker| {
                    worker.inventory()?;
                    Ok(worker.child.id())
                },
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !pool.slot.lock().unwrap().is_none() {
            assert!(Instant::now() < deadline, "worker still in the pool");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(gone(pid));
    }
}
