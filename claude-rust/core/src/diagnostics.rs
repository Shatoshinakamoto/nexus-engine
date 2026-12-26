//! File: claude-rust/core/src/diagnostics.rs
//!
//! Purpose: `app.diagnostics`: writes a support bundle the person can attach to a bug report. It holds what the
//! Help › About text promises: versions, service states and recent errors, settings without keys, and the last
//! 500 log lines per service. It leaves out prompts, chats, memories, keys and tool output. Port of
//! claude-electron `src/main/diagnostics.ts` (same fields and order).
//! Inputs: app info, service statuses and logs, the current config, the activity-log chain check.
//! Outputs: `<data>/diagnostics/nexus-diagnostics-<time>.json` (mode 0600) and its path.
//! Security:
//!  - Built from an allow-list of fields, never by dumping objects, so new state cannot leak into it by accident
//!    (CWE-200). MCP server environment values are replaced by "(set)", even though only key-store references
//!    are allowed there, and a custom system prompt is left out (CWE-532, CWE-798). A tool server's start arguments
//!    keep their option names and lose their values, its command keeps the program's file name, its web address loses
//!    path and query, and the list of engines you registered is left out (settings and log lines), because a password
//!    can stand in any of them.
//!  - The whole serialised bundle is redacted (crate::redact: tokens, emails, home folder names, private
//!    addresses; NIST AU-9) and capped at 2 MiB (CWE-400); written atomically with mode 0600 (CWE-276).
//!
//! Dependencies: crate::redact, nexus-redact (the wider rules for log lines), crate::fsutil, crate::js, crate::config.

use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use crate::audit::ChainCheck;
use crate::config::DesktopConfig;
use crate::fsutil::write_file_atomic;
use crate::js::{iso_file_stamp, iso_string, to_js_json_pretty, truthy};
use crate::limits::{DIAGNOSTICS_LOG_LINES, MAX_DIAGNOSTICS_BYTES};
use crate::redact::redact;
use crate::service_logs::LogEntry;

/// Everything the bundle is built from.
pub struct DiagnosticsInput {
    /// The `app.info` value.
    pub info: Value,
    /// Component versions (`{tauri, webview, rust, …}`).
    pub versions: Value,
    /// `services.list` values.
    pub services: Vec<Value>,
    /// Recent log lines per service, in service order.
    pub logs: Vec<(String, Vec<LogEntry>)>,
    pub config: DesktopConfig,
    pub config_note: Option<String>,
    pub audit: ChainCheck,
    /// Whether the key store answers, and its backend name or the reason.
    pub keychain: (bool, String),
}

/// One start argument for the report: the name of an option stays, every value is replaced.
///
/// SECURITY: many tool servers take a key, a database address or a folder as an argument, and no pattern knows all
/// of their forms. So only what looks like an option name is kept (`--name` or `-x`), never a value (CWE-200,
/// CWE-532).
fn arg_for_report(arg: &str) -> String {
    let (name, value) = match arg.split_once('=') {
        Some((n, _)) => (n, true),
        None => (arg, false),
    };
    let long = name.strip_prefix("--").is_some_and(|n| {
        (1..=40).contains(&n.len())
            && n.starts_with(|c: char| c.is_ascii_lowercase())
            && n.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    let short = name.len() == 2 && name.starts_with('-') && name.as_bytes()[1].is_ascii_alphabetic();
    match (long || short, value) {
        (true, false) => name.to_string(),
        (true, true) => format!("{name}=(value not included)"),
        (false, _) => "(value not included)".into(),
    }
}

/// The option of `nexus-proxy` that takes the list of registered engines.
const ENGINE_LIST: &str = "--registered-engines";

/// The start arguments of a NEXUS service for a log line or the report: the list of registered engines is left out,
/// everything else stays as it is.
///
/// SECURITY: settings of older versions can hold an engine's token in this list (CWE-214, CWE-532). NEXUS's own options
/// take no other secret, so their values stay readable.
pub fn service_args_for_log<S: AsRef<str>>(args: &[S]) -> Vec<String> {
    let mut next_is_list = false;
    args.iter()
        .map(|a| {
            let a = a.as_ref();
            let shown = if next_is_list {
                "(list not included)".to_string()
            } else if a.strip_prefix(ENGINE_LIST).is_some_and(|r| r.starts_with('=')) {
                format!("{ENGINE_LIST}=(list not included)")
            } else {
                a.to_string()
            };
            next_is_list = !next_is_list && a == ENGINE_LIST;
            shown
        })
        .collect()
}

/// One log line for the report.
///
/// SECURITY: a line written by an older version, or by a program that repeats its command line, can hold the list of
/// registered engines. A list in a line has no safe end, so the rest of the line goes too (CWE-532). `redact_keys`
/// knows more forms than the rules of the service log, for example a token in JSON.
fn log_line_for_report(line: &str) -> String {
    let line = match line.find(ENGINE_LIST) {
        Some(at) => format!("{}{ENGINE_LIST} (rest of the line not included)", &line[..at]),
        None => line.to_string(),
    };
    nexus_redact::redact_keys(&line)
}

/// The command of a tool server for the report: the file name of the program only.
///
/// SECURITY: people also paste a whole command line into this field, with a key in it (CWE-200). So only the first word
/// counts, without its folders, and only if it looks like a file name.
fn command_for_report(command: &str) -> String {
    let c = command.trim().trim_start_matches(['"', '\'']);
    // The usual Windows folder has a space in its name; without this step only "Program" would be left.
    let c = ["Program Files (x86)", "Program Files"]
        .iter()
        .find_map(|f| c.get(3..)?.strip_prefix(f)?.strip_prefix(['/', '\\']))
        .unwrap_or(c);
    let (first, rest) = c.split_once(char::is_whitespace).unwrap_or((c, ""));
    // SECURITY: an address or a variable setting in the place of the program can end in a key that looks like a file
    // name (`https://host/mcp/KEY`, `TOKEN=aa/bb`), so nothing of it is shown (CWE-200).
    let no_program = first.contains("://") || first.contains(['=', '@', '?', '#']);
    // A folder with a space in its name (`C:\Users\Jane Doe\x.cmd`) is cut inside a folder name, which can be the name
    // of a person. Only a word that a folder separator follows later can be such a piece.
    let cut_in_folder = first.contains(['/', '\\'])
        && rest.split(char::is_whitespace).next().is_some_and(|w| {
            !w.starts_with(['-', '/', '@', '.']) && !w.contains(':') && w.contains(['/', '\\'])
        });
    if no_program || cut_in_folder {
        return "(command not included)".into();
    }
    let name = first.rsplit(['/', '\\']).next().unwrap_or_default().trim_end_matches(['"', '\'']);
    let plain = (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b));
    match (plain, rest.trim().is_empty()) {
        (true, true) => name.to_string(),
        (true, false) => format!("{name} (rest not included)"),
        (false, _) => "(command not included)".into(),
    }
}

/// The address of a tool server for the report: scheme, host and port only.
///
/// SECURITY: hosted tool servers often carry the person's key in the path or in the query (CWE-598, CWE-200).
fn address_for_report(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(u) if u.host_str().is_some() => {
            let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
            let rest = if u.path().len() > 1 || u.query().is_some() || u.fragment().is_some() {
                "/(rest not included)"
            } else {
                ""
            };
            format!(
                "{}://{}{port}{rest}",
                u.scheme(),
                u.host_str().unwrap_or_default()
            )
        }
        _ => "(address not included)".into(),
    }
}

/// Config copy for the bundle. Left out: the values of MCP env variables, the values of the start arguments of tool
/// servers, everything of their command but the program's file name, the path of their addresses, the list of
/// registered model engines, and a custom system prompt. The rest is kept; the config holds no other secrets by design.
pub fn config_for_diagnostics(config: &DesktopConfig) -> Value {
    let mut v = config.to_value();
    if let Some(services) = v.get_mut("services").and_then(Value::as_object_mut) {
        for args in services
            .values_mut()
            .filter_map(|s| s.get_mut("args").and_then(Value::as_array_mut))
        {
            let shown: Vec<String> =
                args.iter().map(|a| a.as_str().unwrap_or_default().to_string()).collect();
            *args = service_args_for_log(&shown).into_iter().map(Value::String).collect();
        }
    }
    if let Some(servers) = v.pointer_mut("/mcp/servers").and_then(Value::as_array_mut) {
        for s in servers.iter_mut() {
            if s.get("type").and_then(Value::as_str) != Some("stdio") {
                if let Some(u) = s.get_mut("url") {
                    let short = address_for_report(u.as_str().unwrap_or_default());
                    *u = Value::String(short);
                }
                continue;
            }
            if let Some(c) = s.get_mut("command") {
                let short = command_for_report(c.as_str().unwrap_or_default());
                *c = Value::String(short);
            }
            if let Some(args) = s.get_mut("args").and_then(Value::as_array_mut) {
                for a in args.iter_mut() {
                    let short = arg_for_report(a.as_str().unwrap_or_default());
                    *a = Value::String(short);
                }
            }
            if let Some(Value::Object(env)) = s.get_mut("env") {
                for value in env.values_mut() {
                    *value = Value::String("(set)".into());
                }
            }
        }
    }
    if let Some(Value::Object(tuning)) = v.get_mut("tuning") {
        if let Some(text) = tuning.get_mut("system_instructions_override") {
            if truthy(Some(text)) {
                *text = Value::String("(custom text, not included)".into());
            }
        }
    }
    v
}

fn pick(v: &Value, keys: &[&str]) -> Value {
    let mut out = Map::new();
    for k in keys {
        out.insert((*k).to_string(), v.get(*k).cloned().unwrap_or(Value::Null));
    }
    Value::Object(out)
}

/// Builds the bundle text (redacted, capped). Exported for tests.
pub fn build_diagnostics(input: &DiagnosticsInput, now: f64) -> String {
    let logs = |keep: usize| -> Value {
        let mut m = Map::new();
        for (id, entries) in &input.logs {
            let skip = entries.len().saturating_sub(keep);
            m.insert(
                id.clone(),
                Value::Array(
                    entries
                        .iter()
                        .skip(skip)
                        .map(|e| Value::String(log_line_for_report(&e.file_line())))
                        .collect(),
                ),
            );
        }
        Value::Object(m)
    };
    let mut bundle = json!({
        "createdAt": iso_string(now),
        "note": "Generated by NEXUS Desktop. It contains versions, service states, settings without keys (values of tool server arguments and variables are left out) and recent service log lines. It does not contain prompts, chats, memories, keys or tool output.",
        "app": pick(&input.info, &["name", "version", "shell", "shellVersion", "platform", "arch"]),
        "versions": input.versions,
        "services": input.services.iter().map(|s| pick(s, &["id", "state", "managed", "port", "restarts", "version", "lastError"])).collect::<Vec<_>>(),
        "settings": config_for_diagnostics(&input.config),
        "settingsNote": input.config_note,
        "auditChain": input.audit.to_value(),
        "keychain": { "ok": input.keychain.0, "detail": input.keychain.1 },
        "logs": logs(DIAGNOSTICS_LOG_LINES),
    });
    // SECURITY: one redaction pass over the whole serialised bundle, after building it from allow-listed fields.
    let mut text = redact(&to_js_json_pretty(&bundle));
    if text.len() > MAX_DIAGNOSTICS_BYTES {
        bundle["logs"] = logs(100);
        text = redact(&to_js_json_pretty(&bundle));
        if text.len() > MAX_DIAGNOSTICS_BYTES {
            let mut cut = MAX_DIAGNOSTICS_BYTES;
            while !text.is_char_boundary(cut) {
                cut -= 1;
            }
            text.truncate(cut);
        }
    }
    text
}

/// Writes the bundle and returns its path.
pub fn write_diagnostics(
    dir: &Path,
    input: &DiagnosticsInput,
    now: f64,
) -> std::io::Result<PathBuf> {
    let path = dir.join(format!("nexus-diagnostics-{}.json", iso_file_stamp(now)));
    write_file_atomic(&path, build_diagnostics(input, now).as_bytes())?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::validate_config;
    use crate::service_logs::LogStream;

    /// What people put into the start arguments and the address of a tool server never reaches the report, in any of
    /// the usual forms; the option names do, because they help to find a fault.
    #[test]
    fn arguments_and_addresses_of_tool_servers_lose_their_values() {
        let mut cfg = crate::config::default_config().to_value();
        cfg["services"]["proxy"]["args"] = json!([
            "--token-budget", "4096", "--registered-engines",
            "[{\"label\":\"a\",\"url\":\"http://127.0.0.1:8000\",\"token\":\"engine-key-1\"}]"
        ]);
        cfg["mcp"]["servers"] = json!([
            {"name": "db", "type": "stdio", "command": "npx", "env": {}, "args": [
                "-y", "@example/server", "--token", "plainword1", "--api-key=plainword2", "-pplainword3",
                "postgres://me:plainword4@db.example/x", "--Plainword5", "/srv/plainword6"
            ]},
            {"name": "web", "type": "sse", "url": "https://tools.example/mcp/plainword7?key=plainword8"},
            {"name": "bare", "type": "sse", "url": "http://127.0.0.1:3000/"}
        ]);
        let v = config_for_diagnostics(&validate_config(&cfg).unwrap());
        let text = v.to_string().to_lowercase();
        assert!(!text.contains("plainword") && !text.contains("engine-key"), "{text}");
        let none = "(value not included)";
        assert_eq!(
            v["mcp"]["servers"][0]["args"],
            json!([
                "-y", none, "--token", none, "--api-key=(value not included)", none, none, none, none
            ])
        );
        assert_eq!(
            v["mcp"]["servers"][1]["url"],
            "https://tools.example/(rest not included)"
        );
        assert_eq!(v["mcp"]["servers"][2]["url"], "http://127.0.0.1:3000");
        assert_eq!(v["mcp"]["servers"][0]["command"], "npx");
        assert_eq!(
            v["services"]["proxy"]["args"],
            json!(["--token-budget", "4096", "--registered-engines", "(list not included)"])
        );
    }

    /// The command field of a tool server can hold a whole command line; the report names the program only.
    #[test]
    fn the_command_of_a_tool_server_is_only_a_program_name() {
        for (command, shown) in [
            ("npx", "npx"),
            ("/usr/local/bin/fs-server", "fs-server"),
            (r"C:\Program Files\nodejs\npx.cmd", "npx.cmd"),
            (r#""C:\Program Files (x86)\x\y.exe" --key plainword1"#, "y.exe (rest not included)"),
            ("npx -y @x/server --token plainword1", "npx (rest not included)"),
            ("TOKEN=plainword1 node server.js", "(command not included)"),
            ("https://me:plainword1@tools.example", "(command not included)"),
            ("https://tools.example/mcp/plainword7", "(command not included)"),
            ("TOKEN=plainaaa/plainbbb node server.js", "(command not included)"),
            ("C:/Program Files/nodejs/npx.cmd", "npx.cmd"),
            (r"C:\Users\Jane Doe\npm\npx.cmd", "(command not included)"),
            ("/usr/bin/npx -y @x/server", "npx (rest not included)"),
            ("  ", "(command not included)"),
        ] {
            assert_eq!(command_for_report(command), shown, "{command}");
        }
    }

    /// The list of registered engines may hold a token (settings of older versions); it is in no line of the report, in
    /// both ways of writing the option.
    #[test]
    fn log_lines_lose_the_list_of_engines() {
        let list = r#"[{"label":"a","url":"http://127.0.0.1:8000","token":"engine-key-1"}]"#;
        assert_eq!(
            service_args_for_log(&["--port", "11435", ENGINE_LIST, list, "--debug"]).join(" "),
            "--port 11435 --registered-engines (list not included) --debug"
        );
        assert_eq!(
            service_args_for_log(&[format!("{ENGINE_LIST}={list}"), "--debug".into()]).join(" "),
            "--registered-engines=(list not included) --debug"
        );
        let entry = |line: String| LogEntry {
            ts: 0.0,
            service: "proxy",
            stream: LogStream::System,
            line,
        };
        let input = DiagnosticsInput {
            info: json!({}),
            versions: json!({}),
            services: vec![],
            logs: vec![(
                "proxy".into(),
                vec![
                    entry(format!("Starting /x/nexus-proxy --port 1 {ENGINE_LIST} {list} --debug")),
                    entry(format!("Starting /x/nexus-proxy {ENGINE_LIST}={list}")),
                    entry(r#"engine said {"token":"Zk29vQx81LmT4rPw"}"#.into()),
                    entry("ready on port 1".into()),
                ],
            )],
            config: crate::config::default_config(),
            config_note: None,
            audit: ChainCheck {
                ok: true,
                entries: 0,
                broken_at: None,
            },
            keychain: (true, "x".into()),
        };
        let text = build_diagnostics(&input, 0.0);
        assert!(!text.contains("engine-key-1") && !text.contains("Zk29vQx81LmT4rPw"), "{text}");
        assert!(text.contains("Starting /x/nexus-proxy --port 1 --registered-engines (rest of the line not included)"));
        assert!(text.contains("ready on port 1"));
    }

    #[test]
    fn leaves_out_keys_and_custom_prompts() {
        let mut cfg = crate::config::default_config().to_value();
        cfg["mcp"]["servers"] = json!([{"name": "fs", "type": "stdio", "command": "/usr/bin/fs-server", "args": [], "env": {"HF_TOKEN": "${secret:HF_TOKEN}"}}]);
        cfg["tuning"] = json!({"system_instructions_override": "My private prompt"});
        let config = validate_config(&cfg).unwrap();
        let input = DiagnosticsInput {
            info: json!({"name": "NEXUS Desktop", "version": "1.0.0", "shell": "tauri", "shellVersion": "2.12.7", "platform": "linux", "arch": "x64", "dataDir": "/home/someone/x"}),
            versions: json!({"tauri": "2.12.7"}),
            services: vec![
                json!({"id": "proxy", "state": "running", "managed": true, "port": 11435, "restarts": 0, "version": null, "lastError": null, "pid": 42}),
            ],
            logs: vec![(
                "proxy".into(),
                vec![LogEntry {
                    ts: 0.0,
                    service: "proxy",
                    stream: LogStream::Stderr,
                    line: "contact me@example.com".into(),
                }],
            )],
            config,
            config_note: None,
            audit: ChainCheck {
                ok: true,
                entries: 3,
                broken_at: None,
            },
            keychain: (true, "Secret Service".into()),
        };
        let text = build_diagnostics(&input, 0.0);
        assert!(!text.contains("secret:HF_TOKEN") && text.contains("\"HF_TOKEN\": \"(set)\""));
        assert!(
            !text.contains("My private prompt")
                && !text.contains("dataDir")
                && !text.contains("\"pid\"")
        );
        assert!(
            text.contains("1970-01-01T00:00:00.000Z stderr contact [REDACTED_EMAIL]"),
            "{text}"
        );
    }
}
