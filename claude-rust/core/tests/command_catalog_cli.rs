//! File: claude-rust/core/tests/command_catalog_cli.rs
//! Purpose: SHP-22: the real `nexus-develop` program shows the same commands in its help text, in `commands` and over
//!          MCP. A subcommand or an action that is in one of them and not in the table fails here.
//! Security: a model is offered no action that only the person may use (NIST AC-6, CWE-749).

use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};

use claude_rust_core::command_catalog::{mcp_actions, of, Area, Place, COMMANDS};
use serde_json::{json, Value};

/// Runs the program with its own data folder; the answer is (exit code, stdout, stderr).
fn run(dir: &std::path::Path, args: &[&str], stdin: &str) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-develop"))
        .arg(format!("--nexus-data-dir={}", dir.display()))
        .args(args)
        .env_remove("NEXUS_AGENT_RUN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("nexus-develop starts");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn temp() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nexus-cat-cli-{}",
        claude_rust_core::rng::random_hex(6).unwrap()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn the_help_text_and_the_table_name_the_same_subcommands() {
    let dir = temp();
    let (_, out, err) = run(&dir, &["--help"], "");
    let help = out + &err;
    let in_help: BTreeSet<&str> = help
        .lines()
        .filter_map(|l| l.strip_prefix("  nexus-develop "))
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    // An action of the window that is a subcommand of the same name (`converge`) is in the table once, as the action.
    let same_name = |c: &&claude_rust_core::command_catalog::Command| matches!(c.cli, Place::At(w) if w.strip_prefix("nexus-develop ") == Some(c.id));
    let in_table: BTreeSet<&str> = of(Area::Program)
        .chain(COMMANDS.iter().filter(same_name))
        .map(|c| c.id)
        .collect();
    assert_eq!(in_help, in_table);
    // Every action is in the help text by its own name.
    let words: BTreeSet<&str> = help.split_whitespace().collect();
    for c in of(Area::Board).chain(of(Area::Coord)) {
        assert!(words.contains(c.id), "{} is not in the help text", c.id);
    }
    // Words of the table that start with this program name a subcommand that exists.
    for c in COMMANDS {
        if let Place::At(w) = c.cli {
            if let Some(rest) = w.strip_prefix("nexus-develop ") {
                assert!(
                    in_help.contains(rest.split(' ').next().unwrap()),
                    "{}: {w}",
                    c.id
                );
            }
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn the_mcp_server_offers_the_actions_and_tools_of_the_table() {
    let dir = temp();
    let act = |a: &str, p: Value| -> Value {
        let (code, out, err) = run(&dir, &["act", a, &p.to_string()], "");
        assert_eq!(code, 0, "{err}");
        serde_json::from_str(out.trim()).unwrap()
    };
    let pid = act("projectCreate", json!({ "name": "Catalog" }))["value"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let tid = act("threadCreate", json!({ "projectId": pid, "title": "One" }))["value"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let ask = format!(
        "{}\n",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })
    );
    let (_, out, err) = run(&dir, &["mcp", &format!("--thread={tid}")], &ask);
    let v: Value = serde_json::from_str(out.lines().next().unwrap_or(""))
        .unwrap_or_else(|e| panic!("{e}: {out} {err}"));
    let tools = v["result"]["tools"].as_array().unwrap();
    let names: BTreeSet<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    let table: BTreeSet<&str> = COMMANDS
        .iter()
        .filter_map(|c| {
            if let Place::At(t) = c.mcp {
                Some(t)
            } else {
                None
            }
        })
        .collect();
    assert_eq!(names, table, "tools of the server and of the table");
    for tool in ["develop_act", "coord_act"] {
        let t = tools.iter().find(|t| t["name"] == tool).unwrap();
        let have: Vec<&str> = t["inputSchema"]["properties"]["action"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(have, mcp_actions(tool), "{tool}");
        for c in COMMANDS.iter().filter(|c| c.person_only) {
            assert!(!have.contains(&c.id), "{} is offered to a model", c.id);
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn commands_prints_the_table_and_refuses_unknown_options() {
    let dir = temp();
    let (code, out, _) = run(&dir, &["commands", "--json"], "");
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["commands"].as_array().unwrap().len(), COMMANDS.len());
    assert_eq!(run(&dir, &["commands", "--area", "$(id)"], "").0, 2);
    assert_eq!(run(&dir, &["commands", "--nope"], "").0, 2);
    let _ = std::fs::remove_dir_all(dir);
}
