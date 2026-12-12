//! End-to-end check of DEV-20: a local "channel bot" reaches the Develop board only through
//! `nexus-develop mcp --channel=NAME`, and only after the person ran `nexus-develop channel allow NAME`.
//!
//! Inputs: the real `nexus-develop` binary (built by cargo for this test) and a fresh temporary data folder.
//! Trust boundary: the bot's JSON-RPC lines on stdin are untrusted.
//! Security checks covered (NIST AC-3/AC-6, CWE-862): a channel that was never allowed is refused, an allowed
//! channel can add a goal but not remove items, and a revoked channel stops working.
//! Dependencies: std only (plus serde_json, already a dependency of the crate).

use serde_json::{json, Value};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

/// Runs `nexus-develop` with the given arguments and data folder; returns (exit ok, stdout, stderr).
fn run(dir: &Path, args: &[&str], stdin: &str) -> (bool, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-develop"))
        .arg(format!("--nexus-data-dir={}", dir.display()))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start nexus-develop");
    // Commands such as `channel allow` never read stdin and may exit before the write: a broken pipe then only
    // means the input was not needed (the exit status and output below still decide the test).
    match child.stdin.take().unwrap().write_all(stdin.as_bytes()) {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        other => other.unwrap(),
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// One JSON-RPC line for the bot.
fn rpc(id: u64, method: &str, params: Value) -> String {
    format!("{}\n", json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
}

#[test]
fn channel_bot_adds_a_goal_only_when_allowed() {
    let tmp = std::env::temp_dir().join(format!("nexus-dev20-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    // The person makes a project.
    let (ok, out, err) = run(&tmp, &["act", "projectCreate", r#"{"name":"Chat goals"}"#], "");
    assert!(ok, "projectCreate failed: {err}");
    let project: Value = serde_json::from_str(out.trim()).unwrap();
    let pid = project["value"]["id"].as_str().unwrap().to_string();

    // SECURITY: a channel that was never allowed is refused before any message is read.
    let (ok, _, err) = run(&tmp, &["mcp", "--channel=bot"], &rpc(1, "initialize", json!({})));
    assert!(!ok, "unallowed channel must be refused");
    assert!(err.contains("bot"), "refusal should name the channel: {err}");

    // The person allows it with the default actions.
    let (ok, out, err) = run(&tmp, &["channel", "allow", "bot"], "");
    assert!(ok, "allow failed: {err}");
    assert!(out.contains("itemAdd"), "{out}");

    // The bot adds a goal, then tries to remove it.
    let add = json!({ "name": "develop_act", "arguments": { "action": "itemAdd", "payload": {
        "projectId": pid, "kind": "goal", "title": "Ship the release notes", "priority": 1 } } });
    let mut input = rpc(1, "initialize", json!({}));
    input += &rpc(2, "tools/list", json!({}));
    input += &rpc(3, "tools/call", add);
    input += &rpc(4, "tools/call", json!({ "name": "develop_act", "arguments": { "action": "itemRemove", "payload": { "id": "x" } } }));
    input += &rpc(5, "tools/call", json!({ "name": "develop_read", "arguments": {} }));
    let (ok, out, err) = run(&tmp, &["mcp", "--channel=bot"], &input);
    assert!(ok, "mcp channel failed: {err}");
    let lines: Vec<Value> = out.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 5, "{out}");
    let tools = lines[1]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 2);
    let added = &lines[2]["result"];
    assert_eq!(added["isError"], json!(false), "{added}");
    assert!(added["content"][0]["text"].as_str().unwrap().contains("Ship the release notes"));
    let removed = &lines[3]["result"];
    assert_eq!(removed["isError"], json!(true), "itemRemove must be refused: {removed}");
    assert!(lines[4]["result"]["content"][0]["text"].as_str().unwrap().contains("Ship the release notes"));

    // The goal is on the board for the person too.
    let (ok, out, _) = run(&tmp, &["show", "--json"], "");
    assert!(ok);
    assert!(out.contains("Ship the release notes"), "{out}");

    // The log has the calls but not the goal text.
    let log = std::fs::read_to_string(tmp.join("develop").join("channel-log.jsonl")).unwrap();
    assert!(log.contains("itemAdd") && log.contains("itemRemove"));
    assert!(!log.contains("Ship the release notes"), "log must not hold payloads");

    // SECURITY: after revoke the bot is refused again.
    let (ok, _, _) = run(&tmp, &["channel", "revoke", "bot"], "");
    assert!(ok);
    let (ok, _, _) = run(&tmp, &["mcp", "--channel=bot"], &rpc(1, "initialize", json!({})));
    assert!(!ok, "revoked channel must be refused");

    // SECURITY: --channel and --thread together are refused.
    let (ok, _, _) = run(&tmp, &["mcp", "--channel=bot", "--thread=th_00000000000000c0"], "");
    assert!(!ok);

    let _ = std::fs::remove_dir_all(&tmp);
}
