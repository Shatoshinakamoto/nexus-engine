//! File: claude-rust/core/src/bin/nexus-develop.rs
//!
//! Purpose: `nexus-develop`, the terminal and MCP face of the Develop board (plan DEV-6 and CLI-1 in
//! docs/roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md). It is the first piece of the planned `nexus` terminal CLI:
//!   nexus-develop show [--project ID] [--json]     print the board (a short summary by default)
//!   nexus-develop act ACTION 'JSON'                apply one board action as the person
//!   nexus-develop mcp                              serve the board to a model over MCP (stdio, JSON-RPC 2.0)
//!   nexus-develop actions                          list the actions
//! Options: --nexus-data-dir=<absolute path> (default: the NEXUS Desktop data folder of this user), --help.
//! Inputs: arguments, and in `mcp` mode one JSON-RPC message per stdin line (untrusted: a model writes them).
//! Outputs: text or JSON on stdout; errors on stderr; exit codes 0 ok, 1 refused/failed, 2 usage.
//!
//! Security controls:
//! - In `mcp` mode every call runs as the *model* actor (crate::develop): it can add and update items, notes,
//!   threads, checks and credit suggestions, but cannot remove projects, approve or run checks, confirm credits
//!   or change routing (NIST AC-6). Nothing here runs a command (no CWE-78 surface).
//! - Bounded input (CWE-400): stdin lines over 1 MiB are refused; one message at a time.
//! - Tool results are JSON text built by serde_json (no string-built JSON, CWE-116).
//! - The data folder comes from an absolute switch or the per-user default, never the working folder (CWE-427).
//!
//! Dependencies: claude_rust_core (this crate), serde_json; no new crates.
//! Attribution: MCP message shapes follow the Model Context Protocol specification
//! (https://modelcontextprotocol.io/specification); the tool surface (read + act) follows the Hermes Agent
//! Kanban toolset idea (https://hermes-agent.nousresearch.com/docs/user-guide/features/kanban), shrunk to two
//! tools so a model spends fewer prompt tokens on tool definitions.

use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use claude_rust_core::develop::{self, Actor, DevelopStore};
use claude_rust_core::paths::data_dir_from_args;
use serde_json::{json, Value};

/// The Tauri bundle id, which names the per-user data folder.
const BUNDLE: &str = "dev.nexusengine.nexus-desktop";
/// Largest stdin message in MCP mode.
const MAX_LINE: usize = 1024 * 1024;
/// MCP protocol version this server speaks.
const PROTOCOL: &str = "2025-06-18";

fn default_data_dir() -> Option<PathBuf> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let base = if cfg!(windows) {
        env("APPDATA")
    } else if cfg!(target_os = "macos") {
        env("HOME").map(|h| h.join("Library").join("Application Support"))
    } else {
        env("XDG_DATA_HOME")
            .filter(|p| p.is_absolute())
            .or_else(|| env("HOME").map(|h| h.join(".local").join("share")))
    }?;
    base.is_absolute().then(|| base.join(BUNDLE))
}

fn usage() -> &'static str {
    "nexus-develop: the NEXUS Develop board from a terminal or an MCP client\n\
     \n\
     usage:\n  nexus-develop show [--project ID] [--json]\n  nexus-develop act ACTION 'JSON'   (or - to read JSON from stdin)\n  nexus-develop mcp\n  nexus-develop actions\n\
     \n\
     options:\n  --nexus-data-dir=PATH   the NEXUS Desktop data folder (absolute; default: this user's)\n  -h, --help              this text\n"
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") || args.is_empty() {
        print!("{}", usage());
        return if args.is_empty() {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }
    let Some(root) = data_dir_from_args(args.iter().map(String::as_str)).or_else(default_data_dir)
    else {
        eprintln!("nexus-develop: cannot tell where the NEXUS Desktop data folder is; pass --nexus-data-dir=PATH");
        return ExitCode::from(2);
    };
    let store = DevelopStore::new(root.join("develop"));
    let rest: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with("--nexus-data-dir="))
        .collect();
    match rest.as_slice() {
        ["actions"] => {
            for a in develop::ACTIONS {
                println!("{a}");
            }
            ExitCode::SUCCESS
        }
        ["show", more @ ..] => show(&store, more),
        ["act", action, payload] => {
            let text = if *payload == "-" {
                let mut s = String::new();
                if io::stdin()
                    .take(MAX_LINE as u64 + 1)
                    .read_to_string(&mut s)
                    .is_err()
                    || s.len() > MAX_LINE
                {
                    eprintln!("nexus-develop: could not read the JSON from stdin (1 MiB at most)");
                    return ExitCode::from(2);
                }
                s
            } else {
                payload.to_string()
            };
            let Ok(p) = serde_json::from_str::<Value>(&text) else {
                eprintln!("nexus-develop: the payload is not JSON");
                return ExitCode::from(2);
            };
            match store.act(Actor::Person, action, &p) {
                Ok((v, rev)) => {
                    println!("{}", json!({ "ok": true, "value": v, "rev": rev }));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("nexus-develop: {e}");
                    ExitCode::from(1)
                }
            }
        }
        ["mcp"] => mcp(&store),
        _ => {
            eprint!("{}", usage());
            ExitCode::from(2)
        }
    }
}

fn show(store: &DevelopStore, more: &[&str]) -> ExitCode {
    let as_json = more.contains(&"--json");
    let project = more
        .iter()
        .position(|a| *a == "--project")
        .and_then(|i| more.get(i + 1))
        .map(|s| s.to_string());
    if project.as_deref().is_some_and(|p| !develop::is_id(p)) {
        eprintln!("nexus-develop: --project needs a project id such as pj_0123456789abcdef");
        return ExitCode::from(2);
    }
    let b = match store.load() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("nexus-develop: {e}");
            return ExitCode::from(1);
        }
    };
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&develop::view(&b, project.as_deref()))
                .unwrap_or_default()
        );
        return ExitCode::SUCCESS;
    }
    if b.projects.is_empty() {
        println!("No Develop projects yet. Create one: nexus-develop act projectCreate '{{\"name\":\"My project\"}}'");
    }
    for p in b
        .projects
        .iter()
        .filter(|p| project.as_deref().is_none_or(|x| x == p.id))
    {
        println!("{}", develop::summary_for_model(&b, &p.id, 20_000));
    }
    ExitCode::SUCCESS
}

/// The two tools a model sees.
fn tools() -> Value {
    let model_actions: Vec<&str> = develop::ACTIONS
        .iter()
        .copied()
        .filter(|a| {
            !matches!(
                *a,
                "projectRemove" | "routingSet" | "activityClear" | "checkRevoke"
            )
        })
        .collect();
    json!([
        {
            "name": "develop_read",
            "description": "Read the NEXUS Develop board: projects, threads, notes, plan/todo/goal/roadmap items, checks and credits. Default is a short summary; set full=true for JSON.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "projectId": { "type": "string", "description": "pj_ id; omit for all projects" },
                    "full": { "type": "boolean" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "develop_act",
            "description": "Change the NEXUS Develop board. Items: itemAdd {projectId, kind: plan|todo|goal|roadmap, title, detail?, priority 0-3, dependsOn?, checklist?}, itemMove {id, state: triage|queued|now|blocked|review|done|cancelled}, itemUpdate {id, ...}. Notes: noteAdd {projectId, kind: brainstorm|research|credits|artifact, title, body, sources?, threadId?, format?: markdown|code|text|json|mermaid|csv}. Checks: checkAdd {projectId, name, argv[]} (the person approves and runs them). Credits: creditAdd {projectId, name, url, licence, kind, usedIn[]} (suggestions). Done without a passed check becomes review.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": model_actions },
                    "payload": { "type": "object" }
                },
                "required": ["action", "payload"],
                "additionalProperties": false
            }
        }
    ])
}

fn reply(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn tool_text(text: String, is_error: bool) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": is_error })
}

/// Handles one JSON-RPC message; None for notifications.
pub fn handle(store: &DevelopStore, msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let id = id?; // notifications (no id) get no answer
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    Some(match method {
        "initialize" => reply(
            &id,
            json!({
                "protocolVersion": PROTOCOL,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "nexus-develop", "version": env!("CARGO_PKG_VERSION") },
                "instructions": "Use develop_read first, then develop_act. You cannot approve or run checks; ask the person."
            }),
        ),
        "ping" => reply(&id, json!({})),
        "tools/list" => reply(&id, json!({ "tools": tools() })),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            match name {
                "develop_read" => {
                    let project = args
                        .get("projectId")
                        .and_then(Value::as_str)
                        .filter(|s| develop::is_id(s))
                        .map(str::to_string);
                    match store.load() {
                        Ok(b) => {
                            if args.get("full").and_then(Value::as_bool).unwrap_or(false) {
                                reply(
                                    &id,
                                    tool_text(
                                        develop::view(&b, project.as_deref()).to_string(),
                                        false,
                                    ),
                                )
                            } else {
                                let ids: Vec<String> = match &project {
                                    Some(p) => vec![p.clone()],
                                    None => b.projects.iter().map(|p| p.id.clone()).collect(),
                                };
                                let text = if ids.is_empty() {
                                    "No projects yet. Ask the person to create one, or call develop_act projectCreate {name}.".to_string()
                                } else {
                                    ids.iter()
                                        .map(|p| develop::summary_for_model(&b, p, 6_000))
                                        .collect::<Vec<_>>()
                                        .join("\n")
                                };
                                reply(&id, tool_text(text, false))
                            }
                        }
                        Err(e) => reply(&id, tool_text(e, true)),
                    }
                }
                "develop_act" => {
                    let action = args.get("action").and_then(Value::as_str).unwrap_or("");
                    let payload = args.get("payload").cloned().unwrap_or(json!({}));
                    // SECURITY: MCP callers are models; the store applies the model actor's limits (AC-6).
                    match store.act(Actor::Model, action, &payload) {
                        Ok((v, rev)) => reply(
                            &id,
                            tool_text(
                                json!({ "ok": true, "value": v, "rev": rev }).to_string(),
                                false,
                            ),
                        ),
                        Err(e) => reply(&id, tool_text(e, true)),
                    }
                }
                _ => rpc_error(&id, -32602, "Unknown tool."),
            }
        }
        _ => rpc_error(&id, -32601, "Method not found."),
    })
}

fn mcp(store: &DevelopStore) -> ExitCode {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut out = io::stdout().lock();
    loop {
        let mut line = Vec::new();
        // SECURITY: read at most MAX_LINE + 1 bytes per message (CWE-400).
        let n = match (&mut input)
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut line)
        {
            Ok(n) => n,
            Err(_) => return ExitCode::from(1),
        };
        if n == 0 {
            return ExitCode::SUCCESS;
        }
        if line.len() > MAX_LINE {
            let _ = writeln!(
                out,
                "{}",
                rpc_error(&Value::Null, -32600, "Message too large.")
            );
            // Skip the rest of the oversized line.
            let mut sink = Vec::new();
            let _ = input.read_until(b'\n', &mut sink);
            continue;
        }
        let text = String::from_utf8_lossy(&line);
        if text.trim().is_empty() {
            continue;
        }
        let answer = match serde_json::from_str::<Value>(text.trim()) {
            Ok(msg) => handle(store, &msg),
            Err(_) => Some(rpc_error(&Value::Null, -32700, "Parse error.")),
        };
        if let Some(a) = answer {
            if writeln!(out, "{a}").and_then(|_| out.flush()).is_err() {
                return ExitCode::from(1);
            }
        }
    }
}
