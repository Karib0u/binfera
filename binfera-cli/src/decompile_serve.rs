use super::{
    decompile_error, decompiler_options, parse_function_address, write_batch_event, Cli, CliError,
};
use binfera::decompiler::{BatchEvent, DecompileError, OnDemandDecompiler};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

pub(super) fn run(bytes: &[u8], cli: &Cli) -> Result<(), CliError> {
    let mut session = OnDemandDecompiler::open(
        bytes,
        &decompiler_options(cli, bytes)?,
        cli.decompile_cache.as_deref(),
    )
    .map_err(decompile_error)?;
    let mut out = std::io::stdout().lock();
    let mut ready = json!({
        "type": "ready",
        "functions": session.functions(),
        "names": session.names(),
        "arch": session.arch(),
        "resolved_api_hashes": session.resolved_api_hashes(),
    });
    if !session.triage().is_empty() {
        ready["triage"] = json!(session.triage());
    }
    write_line(&mut out, &ready).map_err(decompile_error)?;
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| decompile_error(DecompileError::Request(e.to_string())))?;
        let address = serde_json::from_str::<Value>(&line)
            .ok()
            .and_then(|request| {
                request["address"]
                    .as_u64()
                    .or_else(|| parse_function_address(request["address"].as_str()?).ok())
            });
        let Some(address) = address else {
            write_line(
                &mut out,
                &json!({"type": "error", "error": "expected an address"}),
            )
            .map_err(decompile_error)?;
            continue;
        };
        let record = session.decompile(address).map_err(decompile_error)?;
        write_batch_event(&mut out, BatchEvent::Function(Box::new(record)), cli.timing)
            .map_err(decompile_error)?;
    }
    Ok(())
}

fn write_line(out: &mut impl Write, value: &Value) -> Result<(), DecompileError> {
    serde_json::to_writer(&mut *out, value).map_err(|e| DecompileError::Output(e.to_string()))?;
    writeln!(out)
        .and_then(|()| out.flush())
        .map_err(|e| DecompileError::Output(e.to_string()))
}
