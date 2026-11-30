#![cfg(unix)]

use binfera_mcp::Server;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

struct Fixture {
    server: Server,
    dir: tempfile::TempDir,
    project: Value,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("engine");
        std::fs::write(
            &exe,
            r#"#!/bin/sh
dir=${0%/*}
case "$1" in
    --decompile-serve)
        printf '%s\n' "$$" >> "$dir/workers"
        printf '%s\n' '{"type":"ready","functions":[4096,8192],"names":{"4096":"main_fn","8192":"helper"},"arch":"x86-64"}'
        while IFS= read -r request; do
            if [ -f "$dir/crash" ]; then
                rm "$dir/crash"
                exit 7
            fi
            case "$request" in
                '{"address":4096}')
                    printf '%s\n' '{"type":"function","address":4096,"name":"main_fn","text":"int main_fn(int param_1) { return helper(param_1); }","calls":[8192],"asm":[[4096,"90","nop"],[4097,"c3","ret"]]}'
                    ;;
                '{"address":8192}')
                    printf '%s\n' '{"type":"function","address":8192,"name":"helper","text":"int helper(int n) { return n; }","asm":[]}'
                    ;;
                *) exit 1 ;;
            esac
        done
        ;;
    --decompile-all)
        for i in $(seq 500); do
            [ -f "$dir/release" ] && break
            sleep 0.02
        done
        printf '%s\n' '{"type":"start","functions":[4096,8192],"names":{"4096":"main_fn","8192":"helper"}}'
        printf '%s\n' '{"type":"function","address":4096,"name":"main_fn","text":"int main_fn(int param_1) { return helper(param_1) + 1; }","calls":[8192],"asm":[[4096,"90","nop"],[4097,"c3","ret"]]}'
        printf '%s\n' '{"type":"function","address":8192,"name":"helper","text":"int helper(int n) { return n; }","asm":[]}'
        printf '%s\n' '{"type":"done"}'
        ;;
    --image-info)
        printf '%s\n' '{"sections":[],"entry":4096}'
        ;;
    --json)
        printf '%s\n' '{"rules":{}}'
        ;;
    *) exit 1 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sample = dir.path().join("sample");
        std::fs::write(&sample, b"on-demand fixture").unwrap();
        let mut server = Server::new(exe, dir.path(), "test").unwrap();
        let opened = call(&mut server, "open_binary", json!({"path": sample}));
        assert!(opened["analysis_status"]
            .as_str()
            .unwrap()
            .starts_with("running"));
        Self {
            server,
            dir,
            project: opened["project_id"].clone(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn workers(&self) -> Vec<u32> {
        std::fs::read_to_string(self.path("workers"))
            .unwrap()
            .lines()
            .map(|s| s.parse().unwrap())
            .collect()
    }

    fn call(&mut self, tool: &str, mut args: Value) -> Value {
        args["project_id"] = self.project.clone();
        call(&mut self.server, tool, args)
    }

    fn read(&mut self, address: &str) -> Value {
        self.call(
            "get_function",
            json!({"address": address, "include_assembly": true}),
        )
    }

    fn release(&self) {
        std::fs::write(self.path("release"), []).unwrap();
    }
}

fn rpc(server: &mut Server, tool: &str, args: Value) -> Value {
    server
        .handle(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": args},
        }))
        .unwrap()["result"]
        .clone()
}

fn call(server: &mut Server, tool: &str, args: Value) -> Value {
    let result = rpc(server, tool, args);
    assert_eq!(result["isError"], false, "{tool}: {result}");
    result["structuredContent"].clone()
}

fn running(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

fn wait_until(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "condition did not become true");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn decompile_cache_exists(data: &Path) -> bool {
    std::fs::read_dir(data.join("cache")).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".decomp.jsonl")
    })
}

#[test]
fn reads_and_edits_functions_during_batch_then_switches_to_the_disk_index() {
    let mut fixture = Fixture::new();
    let listed = fixture.call("list_functions", json!({"search": "main_fn"}));
    assert_eq!(listed["functions"][0]["address"], "0x1000");
    assert_eq!(
        fixture.call("get_overview", json!({}))["functions_discovered"],
        2
    );

    let first = fixture.read("0x1000");
    assert_eq!(
        first["pseudocode"],
        "int main_fn(int param_1) { return helper(param_1); }"
    );
    assert_eq!(first["callees"][0]["name"], "helper");
    assert!(!decompile_cache_exists(fixture.dir.path()));
    let workers = fixture.workers();
    assert_eq!(workers.len(), 1);

    let mut elapsed = Vec::new();
    for address in ["0x2000", "0x1000", "0x2000", "0x1000", "0x2000"] {
        let start = Instant::now();
        assert_eq!(fixture.read(address)["address"], address);
        elapsed.push(start.elapsed());
    }
    elapsed.sort_unstable();
    assert!(elapsed[2] < Duration::from_millis(50), "{elapsed:?}");
    assert_eq!(fixture.workers(), workers);
    assert!(running(workers[0]));

    let edits = fixture.call(
        "apply_annotations",
        json!({"edits": [
            {"kind":"rename_function","target":"0x1000","value":"renamed_main"},
            {"kind":"rename_function","target":"0x2000","value":"renamed_helper"},
            {"kind":"rename_variable","target":"0x1000:param_1","value":"count"},
            {"kind":"add_comment","target":"0x1000","value":"Function comment"},
            {"kind":"add_comment","target":"0x1001","value":"Instruction comment"}
        ]}),
    );
    assert_eq!(edits["rejected"], json!([]));
    let warm = fixture.read("0x1000");
    assert_eq!(
        warm["pseudocode"],
        "int renamed_main(int count) { return renamed_helper(count); }"
    );
    assert_eq!(warm["callees"][0]["name"], "renamed_helper");
    assert_eq!(warm["comments"][0]["text"], "Function comment");
    assert_eq!(
        warm["assembly"]["instructions"][1]["comment"],
        "Instruction comment"
    );
    assert!(!decompile_cache_exists(fixture.dir.path()));

    fixture.release();
    wait_until(|| decompile_cache_exists(fixture.dir.path()) && !running(workers[0]));
    let cached = fixture.read("0x1000");
    assert_eq!(
        cached["pseudocode"],
        "int renamed_main(int count) { return renamed_helper(count) + 1; }"
    );
    assert_eq!(cached["comments"], warm["comments"]);
    assert_eq!(cached["assembly"], warm["assembly"]);
    assert_eq!(fixture.read("0x2000")["caller_count"], 1);
    assert_eq!(fixture.workers(), workers);

    fixture.call("undo_ai_run", json!({"run_id": edits["run_id"]}));
    assert_eq!(fixture.read("0x1000")["name"], "main_fn");
}

#[test]
fn a_crashed_worker_is_reaped_and_the_server_respawns_it() {
    let mut fixture = Fixture::new();
    std::fs::write(fixture.path("crash"), []).unwrap();
    let result = rpc(
        &mut fixture.server,
        "get_function",
        json!({
            "project_id": fixture.project, "address": "0x1000",
        }),
    );
    assert_eq!(result["isError"], true);
    assert!(result["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("decompiler exited"));
    let first = fixture.workers()[0];
    assert!(!running(first));

    assert_eq!(fixture.read("0x2000")["name"], "helper");
    let workers = fixture.workers();
    assert_eq!(workers.len(), 2);
    assert_ne!(workers[1], first);
    assert!(running(workers[1]));
    fixture.release();
    drop(fixture.server);
    assert!(!running(workers[1]));
}
