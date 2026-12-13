//! `--decompiler zword`, against a stand-in for the zword program (`fixtures/zword.sh`).
#![cfg(all(feature = "decompiler", unix))]

use serde_json::Value;
use std::io::Write;
use std::process::{Command, Output, Stdio};

const ZWORD: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/zword.sh");
/// A position-independent image: loaded at 0x100000, linked at zero.
const PIE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../binfera/tests/fixtures/aarch64_decompiler/pie.elf"
);
const OBJECT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../binfera/tests/fixtures/elf_rel/module64.elf"
);
const CALLER: &str = "0x110384";

fn binfera(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_binfera"));
    command
        .args(args)
        .env_remove("BINFERA_DECOMPILER")
        .env_remove("BINFERA_ZWORD");
    command
}

fn zword(args: &[&str]) -> Command {
    let mut command = binfera(args);
    command.args(["--decompiler", "zword", "--zword", ZWORD]);
    command
}

fn records(output: &Output) -> Vec<Value> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn function(records: &[Value], address: u64) -> &Value {
    records
        .iter()
        .find(|r| r["type"] == "function" && r["address"] == address)
        .unwrap()
}

#[test]
fn text_uses_the_names_and_addresses_of_the_rest_of_the_output() {
    let output = zword(&[PIE, "--query", "decompile", "--address", CALLER])
        .output()
        .unwrap();
    let record = &records(&output)[0];
    assert_eq!(
        record["text"],
        "\nuint64_t caller(uint64_t x0) {\n    \
         ninth((uint64_t)&DAT_130568, \"g_30568\");\n    \
         return *(uint64_t*)0x130568 + 0x30568 + DAT_130570 + DAT_110400[x0];\n}\n"
    );
    let empty: [u64; 0] = [];
    let lines = record["lines"].as_array().unwrap();
    assert_eq!(lines[1], serde_json::json!(empty));
    assert_eq!(lines[2], serde_json::json!([0x110388, 0x11038c]));
    assert_eq!(lines[3], serde_json::json!([0x110394]));
    assert_eq!(lines.len(), 6);
    // An inferred argument list is a gap, like an unknown callee in the built-in decompiler.
    assert_eq!(record["incomplete"], true);
    assert_eq!(record["unknown_callees"], true);
    assert!(record["notes"].to_string().contains("aapcs64 at 1 call"));
}

#[test]
fn a_batch_keeps_binferas_recovery_and_reports_each_failure() {
    let temporary = tempfile::tempdir().unwrap();
    let built_in = records(&binfera(&[PIE, "--decompile-all"]).output().unwrap());
    let output = zword(&[PIE, "--decompile-all"])
        .env("TMPDIR", temporary.path())
        .output()
        .unwrap();
    let external = records(&output);
    assert!(built_in[0].get("engine").is_none());
    assert_eq!(external[0]["engine"], "zword 0.2.1");
    for field in ["functions", "names", "weights", "arch"] {
        assert_eq!(external[0][field], built_in[0][field], "{field}");
    }
    for address in external[0]["functions"].as_array().unwrap() {
        let address = address.as_u64().unwrap();
        let (ours, theirs) = (function(&built_in, address), function(&external, address));
        // zword does not name every instruction behind a line, so nothing rules out code a tail
        // call reaches: rows can be added, never lost.
        let rows = theirs["asm"].as_array().unwrap();
        for row in ours["asm"].as_array().unwrap() {
            assert!(rows.contains(row), "{row} of {address:#x}");
        }
    }
    // `ninth` needed `--assume-entry`, and its body is empty although the code is not.
    let ninth = function(&external, 0x11035c);
    assert_eq!(ninth["text"], "\nvoid ninth() {\n}\n");
    assert!(ninth["warnings"]
        .to_string()
        .contains("pseudocode is empty"));
    let failed = function(&external, 0x110344);
    assert!(failed["error"]
        .as_str()
        .unwrap()
        .contains("no such function"));
    assert_eq!(external.last().unwrap()["type"], "done");
    // The sample's copy and zword's store are gone.
    assert_eq!(std::fs::read_dir(temporary.path()).unwrap().count(), 0);
}

#[test]
fn a_session_survives_a_failed_function() {
    let mut child = zword(&[PIE, "--decompile-serve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let requests = format!("{{\"address\":\"0x110344\"}}\n{{\"address\":\"{CALLER}\"}}\n");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(requests.as_bytes())
        .unwrap();
    let records = records(&child.wait_with_output().unwrap());
    assert_eq!(records[0]["engine"], "zword 0.2.1");
    assert!(records[1]["error"].is_string());
    assert!(records[2]["text"].is_string());
}

#[test]
fn unusable_requests_say_why() {
    for (mut command, expected) in [
        (
            zword(&[OBJECT, "--decompile-all"]),
            "relocatable object files have no fixed addresses",
        ),
        (
            zword(&[PIE, "--decompile-function", CALLER, "--unit"]),
            "--unit needs the built-in decompiler",
        ),
        (
            binfera(&[
                PIE,
                "--decompile-all",
                "--decompiler",
                "zword",
                "--zword",
                "/nonexistent",
            ]),
            "zword was not found at /nonexistent",
        ),
        // Any program that is not zword.
        (
            binfera(&[
                PIE,
                "--decompile-all",
                "--decompiler",
                "zword",
                "--zword",
                "/bin/ls",
            ]),
            "cannot run zword",
        ),
    ] {
        let output = command.output().unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{stderr}");
    }
}

/// Sweeps a real image with a real zword, which CI does not have:
/// `BINFERA_TEST_ZWORD=/path/to/zword cargo test -p binfera-cli --features decompiler --test zword -- --ignored`
#[test]
#[ignore = "needs BINFERA_TEST_ZWORD"]
fn a_real_zword_decompiles_every_function() {
    let program = std::env::var("BINFERA_TEST_ZWORD").unwrap();
    let sample = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../binfera/tests/fixtures/go/register_abi.exe"
    );
    let output = binfera(&[sample, "--decompile-all", "--decompiler", "zword"])
        .args(["--zword", &program])
        .output()
        .unwrap();
    let records = records(&output);
    let inventory = records[0]["functions"].as_array().unwrap();
    assert!(inventory.len() > 1000);
    for address in inventory {
        let record = function(&records, address.as_u64().unwrap());
        assert!(record["error"].is_null(), "{}", record["error"]);
        let lines = record["lines"].as_array().unwrap().len();
        assert_eq!(lines, record["text"].as_str().unwrap().split('\n').count());
    }
}
