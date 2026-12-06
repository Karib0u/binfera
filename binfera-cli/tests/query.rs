//! The query contract: `--query`, the query operations of `--decompile-serve`, and
//! `binfera version --json` (docs/cli.md, "Query contract").
#![cfg(feature = "decompiler")]

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../tests/decompiler/fixtures.dll"
);

fn binfera() -> Command {
    Command::new(env!("CARGO_BIN_EXE_binfera"))
}

fn query(op: &str, address: Option<u64>) -> (bool, Value) {
    let mut command = binfera();
    command.args([FIXTURE, "--query", op]);
    if let Some(address) = address {
        command.args(["--address", &format!("{address:#x}")]);
    }
    let output = command.output().unwrap();
    let record = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "{op}: {e}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.success(), record)
}

/// The fixture's functions by name.
fn functions() -> Vec<Value> {
    let (ok, record) = query("functions", None);
    assert!(ok);
    assert_eq!(record["type"], "functions");
    assert_eq!(record["schema"], 1);
    record["functions"].as_array().unwrap().clone()
}

fn address_of(name: &str) -> u64 {
    functions()
        .iter()
        .find(|f| f["name"] == name)
        .and_then(|f| f["address"].as_u64())
        .unwrap_or_else(|| panic!("no function named {name}"))
}

#[test]
fn functions_carry_names_bounds_and_sizes() {
    let functions = functions();
    let arithmetic = functions
        .iter()
        .find(|f| f["name"] == "arithmetic")
        .expect("the fixture's first export");
    let address = arithmetic["address"].as_u64().unwrap();
    let bounds = arithmetic["bounds"].as_array().unwrap();
    assert_eq!(bounds[0].as_u64(), Some(address));
    assert!(bounds[1].as_u64().unwrap() > address);
    assert!(arithmetic["instructions"].as_u64().unwrap() > 0);
}

#[test]
fn disasm_lists_the_function_in_address_order() {
    let address = address_of("arithmetic");
    let (ok, record) = query("disasm", Some(address));
    assert!(ok);
    let rows = record["instructions"].as_array().unwrap();
    assert_eq!(rows[0][0].as_u64(), Some(address));
    let addresses: Vec<u64> = rows.iter().map(|r| r[0].as_u64().unwrap()).collect();
    assert!(addresses.windows(2).all(|w| w[0] < w[1]));
    assert!(rows
        .iter()
        .all(|r| r[1].as_str().is_some_and(|b| !b.is_empty())));
    assert!(rows
        .iter()
        .all(|r| r[2].as_str().is_some_and(|t| !t.is_empty())));
}

#[test]
fn imports_called_through_their_slot_are_callees_and_have_callers() {
    let caller = address_of("imported_call");
    let (ok, record) = query("callees", Some(caller));
    assert!(ok);
    let tick = record["callees"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "kernel32.GetTickCount")
        .expect("imported_call calls GetTickCount")
        .clone();
    assert_eq!(tick["import"], true);

    let slot = tick["address"].as_u64().unwrap();
    let (ok, record) = query("callers", Some(slot));
    assert!(ok, "{record}");
    assert!(record["callers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["address"].as_u64() == Some(caller)));

    let (ok, record) = query("xrefs", Some(slot));
    assert!(ok);
    let sites: Vec<&Value> = record["code"]
        .as_array()
        .unwrap()
        .iter()
        .chain(record["data"].as_array().unwrap())
        .collect();
    assert!(sites
        .iter()
        .any(|s| s["functions"].as_array().unwrap().contains(&json!(caller))));
}

#[test]
fn strings_have_addresses_inside_the_image() {
    let (ok, record) = query("strings", None);
    assert!(ok);
    let strings = record["strings"].as_array().unwrap();
    assert!(!strings.is_empty());
    for s in strings {
        assert!(s["address"].as_u64().unwrap() > 0);
        assert!(s["value"].as_str().unwrap().len() >= 4);
        assert!(matches!(s["encoding"].as_str(), Some("ascii" | "utf16")));
        assert!(matches!(
            s["kind"].as_str(),
            Some("static" | "stack" | "stack_xmm_xor")
        ));
    }
}

#[test]
fn unanswerable_query_prints_an_error_record_and_exits_2() {
    let output = binfera()
        .args([FIXTURE, "--query", "callees", "--address", "0x1"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let record: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(record["type"], "error");
    assert_eq!(record["op"], "callees");
    assert_eq!(record["address"], 1);
}

#[test]
fn serve_answers_query_operations_in_one_session() {
    let mut child = binfera()
        .args([FIXTURE, "--decompile-serve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut requests = child.stdin.take().unwrap();
    let mut responses = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut response =
        || -> Value { serde_json::from_str(&responses.next().unwrap().unwrap()).unwrap() };

    let ready = response();
    assert_eq!(ready["type"], "ready");
    assert_eq!(ready["schema"], 1);
    assert!(ready["ops"].as_array().unwrap().contains(&json!("xrefs")));
    let address = ready["functions"][0].as_u64().unwrap();

    for op in ["functions", "disasm", "callees", "xrefs", "strings"] {
        writeln!(
            requests,
            "{}",
            json!({"op": op, "address": format!("{address:#x}")})
        )
        .unwrap();
        let record = response();
        assert_eq!(record["type"], op, "{record}");
        assert_eq!(record["schema"], 1);
    }
    // Errors are records; the session goes on.
    writeln!(requests, "{}", json!({"op": "nope"})).unwrap();
    assert_eq!(response()["type"], "error");
    // A request without `op` is still a decompilation, as before the query contract.
    writeln!(requests, "{}", json!({"address": address})).unwrap();
    assert_eq!(response()["type"], "function");

    drop(requests);
    assert!(child.wait().unwrap().success());
}

#[test]
fn version_json_names_the_build_and_schema() {
    let output = binfera().args(["version", "--json"]).output().unwrap();
    assert!(output.status.success());
    let version: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(version["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(version["rules"], binfera::RULES_PIN);
    assert_eq!(version["commit"], binfera::BUILD_COMMIT);
    assert_eq!(version["decompiler"], true);
    assert_eq!(version["query_schema"], 1);
}

#[test]
fn rules_in_the_environment_do_not_block_ruleless_modes() {
    // `BINFERA_RULES_DIR` is clap's fallback for `--rules`. Tools set it for capability runs;
    // the decompiler and query modes must still start with it in the environment.
    for args in [
        vec!["--query", "functions"],
        vec!["--decompile-serve"],
        vec!["--image-info"],
    ] {
        let output = binfera()
            .arg(FIXTURE)
            .args(&args)
            .env("BINFERA_RULES_DIR", env!("CARGO_MANIFEST_DIR"))
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn explicit_rules_with_a_ruleless_mode_is_still_an_error() {
    let output = binfera()
        .args([FIXTURE, "--query", "functions", "--rules", "rules"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be used with '--rules"));
}
