#![cfg(feature = "decompiler")]
use serde_json::Value;
use std::collections::BTreeMap;
use std::process::Command;

#[test]
fn workers_match_serial_bodies_and_emit_one_inventory_and_completion() {
    let input =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/decompiler/fixtures.dll");
    let mut reference = None;
    for jobs in [Some("1"), None, Some("4"), Some("8")] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_binfera"));
        command.arg(&input).arg("--decompile-all");
        if let Some(jobs) = jobs {
            command.args(["--jobs", jobs]);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let events: Vec<Value> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events.iter().filter(|v| v["type"] == "start").count(), 1);
        assert_eq!(events.iter().filter(|v| v["type"] == "done").count(), 1);
        assert_eq!(events.iter().filter(|v| v["type"] == "settled").count(), 1);
        assert!(events
            .iter()
            .filter(|v| v["type"] == "function")
            .all(|v| v.get("timings").is_none()));
        let mut functions = BTreeMap::new();
        let mut metadata = Vec::new();
        for mut event in events {
            if event["type"] != "function" {
                metadata.push(event);
                continue;
            }
            let address = event["address"].as_u64().unwrap();
            event.as_object_mut().unwrap().remove("ms");
            event.as_object_mut().unwrap().remove("timings");
            assert!(functions.insert(address, event).is_none());
        }
        assert!(!functions.is_empty());
        let stable = (metadata, functions);
        if let Some(previous) = &reference {
            assert_eq!(previous, &stable, "jobs={jobs:?}");
        } else {
            reference = Some(stable);
        }
    }
}

#[test]
fn default_workers_are_reserved_for_larger_batches() {
    let jobs = binfera::parallel::Jobs::available().get().min(8);
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("functions.bin");
    for callees in [7_i32, 16] {
        // The entry point calls each six-byte leaf in turn.
        let mut bytes = Vec::new();
        for index in 0..callees {
            let target = 5 * callees + 1 + 6 * index;
            let next = 5 * (index + 1);
            bytes.push(0xe8);
            bytes.extend((target - next).to_le_bytes());
        }
        bytes.push(0xc3);
        for index in 0..callees {
            bytes.push(0xb8);
            bytes.extend(index.to_le_bytes());
            bytes.push(0xc3);
        }
        std::fs::write(&input, bytes).unwrap();

        let output = Command::new(env!("CARGO_BIN_EXE_binfera"))
            .arg(&input)
            .args(["-f", "sc64", "--decompile-all", "--timing"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        if callees == 16 && jobs > 1 {
            assert!(
                stderr.contains(&format!("persistent workers: {jobs};")),
                "{stderr}"
            );
        } else {
            assert!(!stderr.contains("persistent workers:"), "{stderr}");
        }
    }
}

#[test]
fn retry_only_selects_multiple_addresses_in_one_session() {
    let input =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/decompiler/fixtures.dll");
    let export =
        binfera::decompiler::DecompilerSession::from_pe(&std::fs::read(&input).unwrap()).unwrap();
    // Pick a supplied name from the public inventory, independently of PE link addresses.
    let output = Command::new(env!("CARGO_BIN_EXE_binfera"))
        .arg(&input)
        .args(["--decompile-all", "--no-resource-retry", "--jobs", "1"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let start: Value = serde_json::from_str(
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    let addresses: Vec<_> = start["functions"]
        .as_array()
        .unwrap()
        .iter()
        .take(2)
        .map(|value| value.as_u64().unwrap())
        .collect();
    assert_eq!(addresses.len(), 2);
    assert!(addresses
        .iter()
        .all(|&address| export.function_name(address).is_some()));
    let output = Command::new(env!("CARGO_BIN_EXE_binfera"))
        .arg(&input)
        .args(["--decompile-all", "--timing"])
        .args(
            addresses
                .iter()
                .flat_map(|address| ["--decompile-retry".to_owned(), format!("0x{address:x}")]),
        )
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let events: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(events[1]["type"], "settled");
    let records: Vec<_> = events.iter().filter(|v| v["type"] == "function").collect();
    assert_eq!(records.len(), addresses.len());
    for (record, address) in records.iter().zip(addresses) {
        assert_eq!(record["address"], address);
        assert_eq!(record["resource_retry"], true);
        assert!(record["text"].is_string());
        let timings = &record["timings"];
        assert_eq!(
            timings["initialization_ms"],
            records[0]["timings"]["initialization_ms"]
        );
        assert_eq!(timings["analysis_passes"], 1);
        for phase in ["data_ms", "returns_ms", "inference_ms"] {
            assert_eq!(timings[phase].as_f64(), Some(0.0));
        }
    }
}
