use std::process::Command;

#[test]
fn embedded_rules_parse_in_memory_without_unpacking_to_disk() {
    let repo_rules = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../rules");
    if !repo_rules.join("anti-analysis").is_dir() {
        return;
    }
    let workdir = tempfile::tempdir().unwrap();
    let data_dir = tempfile::tempdir().unwrap();
    let sample = workdir.path().join("tiny.bin");
    std::fs::write(&sample, [0x31, 0xc0, 0x40, 0xc3]).unwrap();

    // Run from a directory with no `./rules` and an empty BINFERA_DATA_DIR.
    let embedded = Command::new(env!("CARGO_BIN_EXE_binfera"))
        .current_dir(workdir.path())
        .env_remove("BINFERA_RULES_DIR")
        .env_remove("CAPA_RULES_DIR")
        .env("BINFERA_DATA_DIR", data_dir.path())
        .args(["-f", "sc32", "--json"])
        .arg(&sample)
        .output()
        .unwrap();
    assert!(
        embedded.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&embedded.stderr)
    );
    // Nothing should have been unpacked to disk.
    assert!(
        !data_dir.path().join("embedded-rules").exists(),
        "embedded rules must be parsed in memory without unpacking to disk"
    );

    let disk = Command::new(env!("CARGO_BIN_EXE_binfera"))
        .current_dir(workdir.path())
        .env_remove("BINFERA_RULES_DIR")
        .env_remove("CAPA_RULES_DIR")
        .args(["-f", "sc32", "--json", "--rules"])
        .arg(&repo_rules)
        .arg(&sample)
        .output()
        .unwrap();
    assert!(
        disk.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&disk.stderr)
    );

    let embedded_doc: serde_json::Value = serde_json::from_slice(&embedded.stdout).unwrap();
    let disk_doc: serde_json::Value = serde_json::from_slice(&disk.stdout).unwrap();
    assert_eq!(
        embedded_doc["meta"]["analysis"]["rules"],
        serde_json::json!(["embedded"])
    );
    assert_eq!(embedded_doc["rules"], disk_doc["rules"]);
}
