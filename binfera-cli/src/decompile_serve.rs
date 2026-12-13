//! `--decompile-serve` and `--query`: the on-demand session and its query contract
//! (`docs/cli.md`, "Query contract"). Every request is answered from one recovery of the image;
//! nothing here executes or changes the sample.
use super::{
    decompile_error, decompiler_options, parse_function_address, write_batch_event, Cli, CliError,
};

/// Exit status of a `--query` the session could not answer (as for other usage errors).
const E_QUERY: u8 = 2;
use binfera::decompiler::{
    BatchEvent, DecompileError, ExternalDecompiler, OnDemandDecompiler, QUERY_SCHEMA,
};
use serde_json::{json, Value};
use std::io::{BufRead, BufWriter, Write};

/// Operations a request may name. `decompile` is the default when `op` is absent.
pub(super) const OPS: [&str; 7] = [
    "decompile",
    "functions",
    "callers",
    "callees",
    "xrefs",
    "disasm",
    "strings",
];

/// The recovered image, and the decompiler that writes its text when it is not the built-in one.
struct Session {
    image: OnDemandDecompiler,
    engine: Option<super::zword::Zword>,
}

pub(super) fn run(bytes: &[u8], cli: &Cli) -> Result<(), CliError> {
    let mut session = open(bytes, cli)?;
    let stdout = std::io::stdout();
    let mut out = BufWriter::with_capacity(64 * 1024, stdout.lock());
    write_line(&mut out, &ready(&session)).map_err(decompile_error)?;
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| decompile_error(DecompileError::Request(e.to_string())))?;
        let request = serde_json::from_str::<Value>(&line).unwrap_or(Value::Null);
        answer(&mut session, bytes, &request, cli, &mut out)?;
    }
    Ok(())
}

/// `--query OP [--address A]`: open the session, answer one request, and exit.
pub(super) fn run_once(
    bytes: &[u8],
    cli: &Cli,
    op: &str,
    address: Option<u64>,
) -> Result<(), CliError> {
    let mut session = open(bytes, cli)?;
    let stdout = std::io::stdout();
    let mut out = BufWriter::with_capacity(64 * 1024, stdout.lock());
    let mut request = json!({ "op": op });
    if let Some(address) = address {
        request["address"] = json!(address);
    }
    match answer(&mut session, bytes, &request, cli, &mut out)? {
        None => Ok(()),
        Some(error) => Err(CliError::new(E_QUERY, error)),
    }
}

fn open(bytes: &[u8], cli: &Cli) -> Result<Session, CliError> {
    let options = decompiler_options(cli, bytes)?;
    let image = OnDemandDecompiler::open(bytes, &options, cli.decompile_cache.as_deref())
        .map_err(decompile_error)?;
    let mut engine = super::open_zword(cli)?;
    if let Some(engine) = &mut engine {
        image
            .open_external(engine, bytes, options.arch.as_deref())
            .map_err(decompile_error)?;
    }
    Ok(Session { image, engine })
}

fn ready(session: &Session) -> Value {
    let Session {
        image: session,
        engine,
    } = session;
    let mut ready = json!({
        "type": "ready",
        "schema": QUERY_SCHEMA,
        "binfera": binfera::VERSION_STRING,
        "functions": session.functions(),
        "names": session.names(),
        "arch": session.arch(),
        "resolved_api_hashes": session.resolved_api_hashes(),
        "ops": OPS,
    });
    if let Some(engine) = engine {
        ready["engine"] = json!(engine.name());
    }
    if !session.triage().is_empty() {
        ready["triage"] = json!(session.triage());
    }
    ready
}

/// Answer one request with one record. Returns the error message when the record written is an
/// `error` record (the session goes on; a one-shot `--query` exits non-zero).
fn answer(
    session: &mut Session,
    bytes: &[u8],
    request: &Value,
    cli: &Cli,
    out: &mut impl Write,
) -> Result<Option<String>, CliError> {
    let Session {
        image: session,
        engine,
    } = session;
    let op = request["op"].as_str().unwrap_or("decompile");
    let address = request["address"]
        .as_u64()
        .or_else(|| parse_function_address(request["address"].as_str()?).ok());
    let problem = if !request.is_object() {
        Some("expected a JSON object".to_owned())
    } else if !OPS.contains(&op) {
        Some(format!("unknown op; expected one of {}", OPS.join(", ")))
    } else if address.is_none() && !matches!(op, "functions" | "strings") {
        Some("expected an address".to_owned())
    } else if matches!(op, "callees" | "disasm")
        && !session.is_function(address.unwrap_or_default())
    {
        // `decompile` keeps accepting addresses outside the inventory, as before.
        Some("no recovered function starts at this address".to_owned())
    } else if op == "callers" && !session.is_call_target(address.unwrap_or_default()) {
        Some("nothing calls this address: it is not a function, an import or a call target".into())
    } else {
        None
    };
    if let Some(error) = problem {
        let mut record = json!({ "type": "error", "op": op, "error": error });
        if let Some(address) = address {
            record["address"] = json!(address);
        }
        write_line(out, &record).map_err(decompile_error)?;
        return Ok(Some(error));
    }
    let address = address.unwrap_or_default();
    let mut record = match op {
        "decompile" => {
            let record = match engine {
                Some(engine) => session.decompile_external(engine, address),
                None => session.decompile(address).map_err(decompile_error)?,
            };
            write_batch_event(out, BatchEvent::Function(Box::new(record)), cli.timing)
                .map_err(decompile_error)?;
            return Ok(None);
        }
        "functions" => json!({ "functions": session.function_summaries() }),
        "callers" => json!({ "address": address, "callers": session.callers(address) }),
        "callees" => json!({ "address": address, "callees": session.callees(address) }),
        "xrefs" => {
            let references = session.references_to(address);
            json!({ "address": address, "code": references.code, "data": references.data })
        }
        "disasm" => json!({ "address": address, "instructions": session.listing(address) }),
        _ => json!({ "strings": session.strings(bytes) }),
    };
    record["type"] = json!(op);
    record["schema"] = json!(QUERY_SCHEMA);
    write_line(out, &record).map_err(decompile_error)?;
    Ok(None)
}

fn write_line(out: &mut (impl Write + ?Sized), value: &Value) -> Result<(), DecompileError> {
    serde_json::to_writer(&mut *out, value).map_err(|e| DecompileError::Output(e.to_string()))?;
    writeln!(out)
        .and_then(|()| out.flush())
        .map_err(|e| DecompileError::Output(e.to_string()))
}
