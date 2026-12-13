//! Process isolation for the native engine, with recovery performed by the parent.
use super::{decompile_error, write_batch_event, Cli, CliError, E_CORRUPT_FILE};
use binfera::decompiler::{decompile_all_or_prepare_workers, BatchOptions};
use binfera::parallel::Jobs;
use clap::ValueEnum;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};

struct Workers(Vec<Child>);
impl Drop for Workers {
    fn drop(&mut self) {
        for worker in &mut self.0 {
            let _ = worker.kill();
            let _ = worker.wait();
        }
    }
}
fn error(message: impl ToString) -> CliError {
    CliError::new(E_CORRUPT_FILE, message.to_string())
}
fn emit(out: &mut impl Write, event: &Value) -> Result<(), CliError> {
    serde_json::to_writer(&mut *out, event).map_err(error)?;
    writeln!(out).and_then(|()| out.flush()).map_err(error)
}
fn emit_raw(out: &mut impl Write, line: &str) -> Result<(), CliError> {
    out.write_all(line.as_bytes()).map_err(error)?;
    writeln!(out).and_then(|()| out.flush()).map_err(error)
}

/// Lightweight envelope parsed from each worker JSONL record without building a DOM for large
/// `function` payloads (`asm`, `cfg`, `lines`, `text`).
#[derive(Deserialize)]
struct RecordHeader {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    address: Option<u64>,
    #[serde(default)]
    retry_pending: bool,
    #[serde(default)]
    text: Option<StringPresent>,
    #[serde(default)]
    error: Option<serde::de::IgnoredAny>,
}

/// Matches any JSON string without allocating it; rejects non-string values.
struct StringPresent;
impl<'de> Deserialize<'de> for StringPresent {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = StringPresent;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(StringPresent)
            }
        }
        deserializer.deserialize_str(Visitor)
    }
}

struct WorkerMessage {
    header: RecordHeader,
    raw: String,
}

/// Run at most `jobs` processes, starting the next task as soon as a slot is free. `on_event`
/// receives each worker's records with the worker's index, and can queue more commands.
fn run_stage(
    commands: Vec<Command>,
    jobs: usize,
    mut on_event: impl FnMut(usize, WorkerMessage, &mut VecDeque<Command>) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let mut pending: VecDeque<_> = commands.into_iter().collect();
    let mut workers = Workers(Vec::new());
    let mut readers = Vec::new();
    let (sender, receiver) = std::sync::mpsc::sync_channel(32);
    let mut sender = Some(sender);
    let mut active = 0;
    let mut done = BTreeSet::new();
    loop {
        while active < jobs {
            let Some(mut command) = pending.pop_front() else {
                break;
            };
            // Avoid flashing a console window per worker when invoked from a GUI app on Windows.
            #[cfg(windows)]
            std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
            let mut child = command
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .map_err(error)?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| error("worker stdout is unavailable"))?;
            let id = workers.0.len();
            workers.0.push(child);
            active += 1;
            let sender = sender
                .as_ref()
                .cloned()
                .ok_or_else(|| error("worker channel closed before dispatch"))?;
            readers.push(std::thread::spawn(move || {
                for line in BufReader::with_capacity(64 * 1024, stdout).lines() {
                    let record = line.map_err(|e| e.to_string()).and_then(|raw| {
                        serde_json::from_str::<RecordHeader>(&raw)
                            .map(|header| WorkerMessage { header, raw })
                            .map_err(|e| e.to_string())
                    });
                    let failed = record.is_err();
                    if sender.send((id, Some(record))).is_err() || failed {
                        return;
                    }
                }
                let _ = sender.send((id, None));
            }));
        }
        if active == 0 {
            sender.take();
            break;
        }
        let (id, record) = receiver.recv().map_err(error)?;
        if let Some(record) = record {
            let message = record.map_err(error)?;
            if message.header.kind == "done" {
                done.insert(id);
            }
            on_event(id, message, &mut pending)?;
        } else {
            let status = workers.0[id].wait().map_err(error)?;
            if !status.success() || !done.contains(&id) {
                return Err(error(format!(
                    "decompiler worker {id} stopped before completing (status {status})"
                )));
            }
            active -= 1;
        }
    }
    for reader in readers {
        reader
            .join()
            .map_err(|_| error("worker output reader failed"))?;
    }
    Ok(())
}

pub(super) fn run(
    bytes: &[u8],
    cli: &Cli,
    options: &BatchOptions,
    signature_jobs: Jobs,
    jobs: usize,
    out: &mut impl Write,
) -> Result<(), CliError> {
    let directory = tempfile::Builder::new()
        .prefix(&format!("binfera-decompile-{}-", std::process::id()))
        .tempdir()
        .map_err(error)?;
    let cache = directory.path().join("recovery.bin");
    let started = std::time::Instant::now();
    // Starting a worker pool roughly doubled the warm runtime of the eight-function
    // fixtures DLL. Keep small batches in-process unless the caller opts into workers.
    let min_functions = if cli.jobs.is_some() { 2 } else { 16 };
    let Some((function_count, triage)) = decompile_all_or_prepare_workers(
        bytes,
        options,
        &cache,
        min_functions,
        signature_jobs,
        |event| write_batch_event(out, event, cli.timing),
    )
    .map_err(decompile_error)?
    else {
        return Ok(());
    };
    let jobs = jobs.min(function_count);
    // Reuse the original file on disk when available so we do not write a duplicate copy of a
    // raw malware sample into %TEMP% (which triggers AV/Defender scans and quarantine on Windows).
    // Each worker verifies the input's SHA-256 against the recovery snapshot before using it.
    let input = match cli.input_file.as_deref() {
        Some(path) if path.is_file() => path.to_path_buf(),
        _ => {
            let copy = directory.path().join("input.bin");
            std::fs::write(&copy, bytes).map_err(error)?;
            copy
        }
    };
    let executable = std::env::current_exe().map_err(error)?;
    if cli.timing {
        eprintln!(
            "Decompile preparation: {:.3}s; persistent workers: {jobs}; recovery prepared once",
            started.elapsed().as_secs_f64()
        );
    }
    let format = cli
        .format
        .to_possible_value()
        .ok_or_else(|| error("invalid input format"))?;
    let command = || {
        let mut command = Command::new(&executable);
        command
            .arg(&input)
            .arg("--decompile-all")
            .arg("--decompile-cache")
            .arg(&cache)
            .arg("--format")
            .arg(format.get_name())
            .arg("--arch")
            .arg(&cli.arch)
            .arg("--os")
            .arg(&cli.os);
        if let Some(limit) = cli.max_instructions {
            command.arg("--max-instructions").arg(limit.to_string());
        }
        if cli.timing {
            command.arg("--timing");
        }
        command
    };
    let shards: Vec<Command> = (0..jobs)
        .map(|shard| {
            let mut worker = command();
            worker
                .arg("--no-resource-retry")
                .arg("--shard")
                .arg(format!("{shard}/{jobs}"));
            worker
        })
        .collect();
    let shard_count = shards.len();
    // The retry cap applies to the image, independently of its shard count.
    const MAX_RETRIES: usize = 16;
    let retry = !cli.no_resource_retry;
    // A function that hit a resource limit is retried by a worker of its own as soon as a slot is
    // free, rather than after every shard: one retry can take longer than the rest of the batch.
    let retry_worker = |addresses: &mut BTreeSet<u64>| {
        let mut worker = command();
        for address in std::mem::take(addresses) {
            worker
                .arg("--decompile-retry")
                .arg(format!("0x{address:x}"));
        }
        worker
    };
    let mut start: Option<Value> = None;
    let mut warnings = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut failed: BTreeMap<u64, String> = BTreeMap::new();
    let mut deferred = BTreeSet::new();
    let mut unscheduled = BTreeSet::new();
    let (mut shards_done, mut retry_workers) = (0, 0);
    run_stage(shards, jobs, |worker, message, queue| {
        let from_shard = worker < shard_count;
        match message.header.kind.as_str() {
            "start" if !from_shard => {}
            "start" => {
                let mut event: Value = serde_json::from_str(&message.raw).map_err(error)?;
                if let Some(previous) = &start {
                    if event["functions"] != previous["functions"] {
                        return Err(error("worker function inventories disagree"));
                    }
                } else {
                    if !triage.is_empty() {
                        event["triage"] = serde_json::to_value(&triage).map_err(error)?;
                    }
                    // One worker's share means nothing once the stream is merged.
                    if let Some(fields) = event.as_object_mut() {
                        fields.remove("shard_weight");
                    }
                    emit(out, &event)?;
                    start = Some(event);
                }
            }
            "function" => {
                let address = message
                    .header
                    .address
                    .ok_or_else(|| error("worker function has no address"))?;
                if seen.contains(&address) {
                    return Ok(());
                }
                if !from_shard {
                    // A retry's record replaces the deferred one.
                    if !message.header.retry_pending {
                        seen.insert(address);
                    }
                    emit_raw(out, &message.raw)?;
                } else if message.header.retry_pending {
                    // Different shards can discover the same supporting callee.
                    if deferred.insert(address) {
                        emit_raw(out, &message.raw)?;
                        if retry && deferred.len() <= MAX_RETRIES {
                            unscheduled.insert(address);
                        }
                    }
                } else if message.header.text.is_some() && message.header.error.is_none() {
                    deferred.remove(&address);
                    unscheduled.remove(&address);
                    failed.remove(&address);
                    seen.insert(address);
                    emit_raw(out, &message.raw)?;
                } else {
                    failed.insert(address, message.raw);
                }
            }
            "settled" => {}
            "done" => {
                let event: Value = serde_json::from_str(&message.raw).map_err(error)?;
                if let Some(items) = event["warnings"].as_array() {
                    warnings.extend(items.iter().filter_map(Value::as_str).map(str::to_owned));
                }
                if from_shard {
                    shards_done += 1;
                    if shards_done == shard_count {
                        // Every ordinary attempt is in: report the failures nothing will retry.
                        for (address, raw) in std::mem::take(&mut failed) {
                            if !deferred.contains(&address) {
                                emit_raw(out, &raw)?;
                            }
                        }
                        emit(out, &serde_json::json!({"type":"settled"}))?;
                    }
                } else {
                    retry_workers -= 1;
                }
            }
            _ => return Err(error("unexpected worker event")),
        }
        // A slot is free once a shard has finished and is not already given to a retry.
        if !unscheduled.is_empty() && shards_done > retry_workers {
            retry_workers += 1;
            queue.push_back(retry_worker(&mut unscheduled));
        }
        Ok(())
    })?;
    if start.is_none() {
        return Err(error("decompiler workers emitted no inventory"));
    }
    emit(
        out,
        &serde_json::json!({"type":"done", "warnings":warnings}),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::RecordHeader;

    #[test]
    fn record_header_parses_function_states_and_ignores_large_payloads() {
        let ok: RecordHeader = serde_json::from_str(
            r#"{"type":"function","address":4096,"text":"void f() {}","asm":[[4096,"ret",""]],"cfg":{"blocks":[]}}"#,
        )
        .unwrap();
        assert_eq!(ok.kind, "function");
        assert_eq!(ok.address, Some(4096));
        assert!(!ok.retry_pending);
        assert!(ok.text.is_some());
        assert!(ok.error.is_none());

        let failed: RecordHeader = serde_json::from_str(
            r#"{"type":"function","address":8192,"text":null,"error":"limit exceeded"}"#,
        )
        .unwrap();
        assert!(failed.text.is_none());
        assert!(failed.error.is_some());

        let deferred: RecordHeader = serde_json::from_str(
            r#"{"type":"function","address":12288,"retry_pending":true,"error":null}"#,
        )
        .unwrap();
        assert!(deferred.retry_pending);
        assert!(deferred.error.is_none());
    }
}
