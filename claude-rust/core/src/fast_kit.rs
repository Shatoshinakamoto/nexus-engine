//! File: claude-rust/core/src/fast_kit.rs
//!
//! Purpose: NTI-41 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): the pure part of the Develop tab's "Speed up
//! this project" card. It checks what the window sends (the app command, a function id, a model name), builds the
//! argument vectors for the pinned fast-anything program (`third_party/fast-anything`, MIT OR Apache-2.0 by
//! EL4CTEO), builds the `--agent` string that makes the local NEXUS model the porting agent (`nexus ... -`, NTI-40),
//! shrinks fast-anything's JSON answers to what the card shows, and computes the SHA-256 of a port's sources so an
//! enable approval is bound to exactly the code the person was shown. No I/O except reading a port's own files.
//! Inputs: window payloads (untrusted); fast-anything's `--json` output (local program, still checked);
//! the files under `<project>/.fast/ports/<id>/`.
//! Outputs: argument vectors, small JSON values for the window, hex digests.
//!
//! Security controls:
//! - Allow-lists for every value that reaches an argument vector: function ids, model names, numbers in range, the
//!   app command as a bounded list of strings without NUL; nothing may start with `-` where fast-anything would read
//!   it as a flag (CWE-88), and `--` always separates the app command (CWE-78: no shell anywhere).
//! - The agent string is split on whitespace by fast-anything, so every part is checked to hold none (CWE-88).
//! - Port digests read only regular files inside the port folder, never through links, with size and count caps
//!   (CWE-22, CWE-59, CWE-400); the digest is checked again just before enable (CWE-367).
//! - Answers for the window are capped in size and count (CWE-400); text keeps no control characters (CWE-150).
//!
//! Dependencies: serde_json, sha2 (already in the workspace).

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Longest app command, in arguments.
pub const MAX_APP_ARGS: usize = 64;
/// Longest single argument of the app command, in bytes.
pub const MAX_ARG_BYTES: usize = 4096;
/// Most hotspots the card shows.
pub const MAX_HOTSPOTS: usize = 25;
/// Largest JSON answer read from fast-anything.
pub const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;
/// Port source caps for the enable digest.
pub const MAX_PORT_FILES: usize = 512;
pub const MAX_PORT_BYTES: u64 = 32 * 1024 * 1024;
/// Time limits (seconds) per step: a scan runs the person's app, a port runs a model and builds Rust.
pub const SCAN_SECS: u64 = 15 * 60;
pub const PORT_SECS: u64 = 90 * 60;
pub const VERIFY_SECS: u64 = 30 * 60;
pub const SWITCH_SECS: u64 = 5 * 60;

/// True for a fast-anything function id such as `fuzzy.find_duplicates`, `app.py:main` or `pkg/sub.Func`.
///
/// Security: allow-list of characters, 1..=200 bytes, no leading `-` (CWE-88), no `..` path step (CWE-22).
pub fn is_function_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.starts_with('-')
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:/$@#<>-".contains(&b))
}

/// True for a model name the local runtime knows, e.g. `qwen2.5-coder-7b-instruct`.
///
/// Security: no whitespace (fast-anything splits `--agent` on it), no leading `-` (CWE-88), 1..=128 bytes.
pub fn is_model_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:/-@+".contains(&b))
}

/// Checks the app command the person typed as a JSON list of strings.
///
/// Returns the list, or a short error for the person.
/// Security: 1..=64 strings, each 1..=4096 bytes without NUL or line breaks; the program may not start with `-`.
/// It runs only as an argument vector after `--` (CWE-78, CWE-88), and only after a native dialog shows it.
pub fn app_command(v: Option<&Value>) -> Result<Vec<String>, String> {
    let Some(Value::Array(items)) = v else {
        return Err("Say how your app runs, for example python3 app.py.".into());
    };
    if items.is_empty() || items.len() > MAX_APP_ARGS {
        return Err(format!("The app command must have 1 to {MAX_APP_ARGS} parts."));
    }
    let mut out = Vec::with_capacity(items.len());
    for it in items {
        let Some(s) = it.as_str() else {
            return Err("Every part of the app command must be text.".into());
        };
        if s.is_empty() || s.len() > MAX_ARG_BYTES || s.contains(['\0', '\n', '\r']) {
            return Err("A part of the app command is empty, too long or has a line break.".into());
        }
        out.push(s.to_string());
    }
    if out[0].starts_with('-') {
        return Err("The app command must start with a program, not an option.".into());
    }
    Ok(out)
}

/// `fast-anything --json scan [--duration N] -- <app...>`.
pub fn scan_args(app: &[String], duration: Option<u64>) -> Vec<String> {
    let mut a = vec!["--json".to_string(), "scan".to_string()];
    if let Some(d) = duration {
        a.push("--duration".into());
        a.push(d.to_string());
    }
    // SECURITY: `--` ends fast-anything's own options; the app command can never become one of them (CWE-88).
    a.push("--".into());
    a.extend(app.iter().cloned());
    a
}

/// The `--agent` value: the NEXUS terminal agent against the local runtime, task on standard input (NTI-40).
///
/// * `nexus` - absolute path of the `nexus` program, or None to use the name `nexus` from PATH.
/// * `port` - the local runtime's port on 127.0.0.1. * `model` - checked with [`is_model_name`].
///
/// Returns an error when the path holds whitespace (fast-anything would split it) and PATH cannot be used either.
/// Security: loopback endpoint only (CWE-918); mode `auto-edit` edits only inside the port crate (agent_cli path
/// checks) and refuses every command when the task comes on standard input (NTI-40); no key on the command line.
/// The one thing that does run is the fixed [`AGENT_CHECK`] (`cargo check --offline`), chosen here and never by
/// the model, inside the `nexus` sandbox (no network, writes only in the port crate): measured in NTI-44, the
/// compiler's errors going back to the model turned a 7B's Go port from "does not build" into verified 37/37.
pub fn agent_spec(nexus: Option<&Path>, port: u16, model: &str) -> Result<String, String> {
    if !is_model_name(model) {
        return Err("Pick a model name without spaces.".into());
    }
    let program = match nexus.and_then(Path::to_str) {
        // SECURITY: a path with whitespace would be split into several arguments by fast-anything (CWE-88).
        Some(p) if !p.chars().any(char::is_whitespace) => p.to_string(),
        _ => "nexus".to_string(),
    };
    // `--no-save`: the port's own agent.log keeps the run; the person's session list is not filled with port attempts.
    Ok(format!(
        "{program} --endpoint http://127.0.0.1:{port} --model {model} --mode auto-edit --no-save --check {AGENT_CHECK} -"
    ))
}

/// NTI-PC-8: the port crate's folder name under `.fast/ports/`, as fast-anything names it (`:`, `/`, `\\` → `.`).
pub fn port_dir_name(id: &str) -> String {
    id.chars()
        .map(|c| if matches!(c, ':' | '/' | '\\') { '.' } else { c })
        .collect()
}

/// What the porting agent's own log says, read from `agent.log` (the `nexus` report line and its notes).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AgentLogFacts {
    /// The model's own closing summary: the MODEL's words, never proof (only fast-anything's verify is).
    pub model_summary: Option<String>,
    /// The check could not run because cargo lacked crates offline (see `agent_cli::OFFLINE_MARKER`).
    pub offline_crates_missing: bool,
}

/// Reads the facts out of an `agent.log` (bytes; only its last 256 KiB matter). The `nexus` agent prints its report
/// as one JSON line with a `finished` key; the last such line wins. A console may write a non-UTF-8 code page, so
/// the bytes are decoded lossily. Model text is cleaned of control characters and capped (CWE-150, CWE-400).
pub fn agent_log_facts(log: &[u8]) -> AgentLogFacts {
    let tail = String::from_utf8_lossy(&log[log.len().saturating_sub(256 * 1024)..]);
    let summary = tail
        .lines()
        .rev()
        .filter(|l| l.trim_start().starts_with('{'))
        .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
        .find(|v| v.get("finished").is_some_and(Value::is_boolean))
        .and_then(|v| v.get("summary").and_then(Value::as_str).map(|s| clean_text(s, 500)))
        .filter(|s| !s.trim().is_empty());
    AgentLogFacts {
        model_summary: summary,
        offline_crates_missing: tail
            .contains("the check could not run: cargo needs crates that are not downloaded yet"),
    }
}

/// Reads `<root>/.fast/ports/<port_dir_name(id)>/agent.log`, or None when it is missing, too big or unsafe.
///
/// Security: every folder on the way must be a real folder (no symbolic link may lead out of the project, CWE-59),
/// the port folder name cannot be `.` or `..` (CWE-22), and the log is read capped without following a link at the
/// file itself (CWE-400). The log is written by a model-driven agent: callers treat what it says as untrusted text.
pub fn read_agent_log(root: &Path, id: &str) -> Option<Vec<u8>> {
    let name = port_dir_name(id);
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    let mut dir = root.to_path_buf();
    for part in [".fast", "ports", name.as_str()] {
        dir.push(part);
        // SECURITY: symlink_metadata does not follow links, so a linked folder is refused, not entered.
        if !std::fs::symlink_metadata(&dir).ok()?.file_type().is_dir() {
            return None;
        }
    }
    crate::fsutil::read_bytes_capped(&dir.join("agent.log"), 8 * 1024 * 1024)
        .ok()
        .flatten()
}

/// The one command a person runs (with network, once) so the agent's offline `cargo check` finds the port's crates.
/// Shown as text only, never run by NEXUS; the path is quoted for display, with any `"` dropped.
pub fn fetch_command(root: &Path, id: &str) -> String {
    let manifest = root
        .join(".fast")
        .join("ports")
        .join(port_dir_name(id))
        .join("Cargo.toml");
    format!(
        "cargo fetch --manifest-path \"{}\"",
        manifest.to_string_lossy().replace('"', "")
    )
}

/// NTI-44: the agent's `--check`, a JSON argv without spaces (fast-anything splits `--agent` on whitespace).
/// `--offline`: the sandbox has no network; crates come from the cache the first fast-anything build fills.
pub const AGENT_CHECK: &str = r#"["cargo","check","--offline"]"#;

/// `fast-anything --json port <id> --agent <spec> --attempts N`.
pub fn port_args(id: &str, agent: &str, attempts: u32) -> Vec<String> {
    vec![
        "--json".into(),
        "port".into(),
        id.into(),
        "--agent".into(),
        agent.into(),
        "--attempts".into(),
        attempts.clamp(1, 5).to_string(),
    ]
}

/// `fast-anything --json <verify|enable|disable> <id>` (enable never uses `--force`: only verified ports).
pub fn step_args(step: &str, id: &str) -> Vec<String> {
    vec!["--json".into(), step.into(), id.into()]
}

/// Removes control characters (keeps tab and newline) and caps the length (CWE-150, CWE-400).
pub fn clean_text(s: &str, max_chars: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .take(max_chars)
        .collect()
}

fn text(v: &Value, key: &str, max: usize) -> Value {
    v.get(key)
        .and_then(Value::as_str)
        .map_or(Value::Null, |s| Value::String(clean_text(s, max)))
}

fn num(v: &Value, key: &str) -> Value {
    v.get(key)
        .and_then(Value::as_f64)
        .filter(|f| f.is_finite())
        .map_or(Value::Null, |f| json!(f))
}

/// The scan answer, shrunk to the ranked list the card shows: worth-porting first, then by time share.
pub fn scan_view(scan: &Value) -> Value {
    let mut rows: Vec<Value> = scan
        .get("hotspots")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|h| h.get("id").and_then(Value::as_str).is_some_and(is_function_id))
                .map(|h| {
                    json!({
                        "id": text(h, "id", 200),
                        "file": text(h, "file", 300),
                        "line": h.get("line").and_then(Value::as_u64),
                        "share": num(h, "share"),
                        "selfShare": num(h, "self_share"),
                        "calls": h.get("calls").and_then(Value::as_u64),
                        "worth": h.get("worth_porting").and_then(Value::as_bool).unwrap_or(false),
                        "whyNot": text(h, "why_not", 300),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    rows.sort_by(|a, b| {
        let w = |r: &Value| r["worth"].as_bool().unwrap_or(false);
        let s = |r: &Value| r["share"].as_f64().unwrap_or(0.0);
        w(b).cmp(&w(a))
            .then(s(b).partial_cmp(&s(a)).unwrap_or(std::cmp::Ordering::Equal))
    });
    rows.truncate(MAX_HOTSPOTS);
    json!({ "hotspots": rows, "wallSeconds": num(scan, "wall_seconds") })
}

/// One port from `status`, shrunk for the card.
fn port_view(p: &Value) -> Value {
    let v = p.get("verify").filter(|v| v.is_object());
    json!({
        "id": text(p, "id", 200),
        "lang": text(p, "lang", 40),
        "recorded": p.get("recorded").and_then(Value::as_u64),
        "enabled": p.get("enabled").and_then(Value::as_bool).unwrap_or(false),
        "verified": v.is_some_and(verify_passed),
        "built": v.and_then(|v| v.get("built")).and_then(Value::as_bool).unwrap_or(false),
        "total": v.and_then(|v| v.get("total")).and_then(Value::as_u64),
        "speedup": v.and_then(|v| v.get("micro")).map_or(Value::Null, |m| num(m, "speedup")),
    })
}

/// True when a verify record says the port built and every replayed call matched: upstream's `Verify::ok()`
/// (built, total > 0, failed == 0), plus a non-empty failure list also counting as failed.
pub fn verify_passed(v: &Value) -> bool {
    let built = v.get("built").and_then(Value::as_bool).unwrap_or(false);
    let total = v.get("total").and_then(Value::as_u64).unwrap_or(0);
    let failed = v.get("failed").and_then(Value::as_u64).unwrap_or(0);
    let failures = v
        .get("failures")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    built && total > 0 && failed == 0 && !failures
}

/// The `status` answer, shrunk for the card: last scan command and every port.
pub fn status_view(status: &Value) -> Value {
    let ports: Vec<Value> = match status.get("ports") {
        Some(Value::Object(m)) => m.values().take(MAX_HOTSPOTS).map(port_view).collect(),
        Some(Value::Array(a)) => a.iter().take(MAX_HOTSPOTS).map(port_view).collect(),
        _ => vec![],
    };
    let command: Vec<Value> = status
        .get("command")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(MAX_APP_ARGS)
                .filter_map(Value::as_str)
                .map(|s| json!(clean_text(s, 300)))
                .collect()
        })
        .unwrap_or_default();
    json!({ "lang": text(status, "lang", 40), "command": command, "ports": ports, "scanned": status.get("wall_seconds").is_some_and(|v| !v.is_null()) })
}

/// The crate folder of port `id` from a `status` answer, or None.
pub fn crate_dir_of(status: &Value, id: &str) -> Option<String> {
    let port = match status.get("ports") {
        Some(Value::Object(m)) => m
            .get(id)
            .cloned()
            .or_else(|| m.values().find(|p| p["id"] == id).cloned()),
        Some(Value::Array(a)) => a.iter().find(|p| p["id"] == id).cloned(),
        _ => None,
    }?;
    port.get("crate_dir").and_then(Value::as_str).map(str::to_string)
}

/// Whether port `id` passed verify, from a `status` answer.
pub fn port_verified(status: &Value, id: &str) -> bool {
    let port = match status.get("ports") {
        Some(Value::Object(m)) => m
            .get(id)
            .cloned()
            .or_else(|| m.values().find(|p| p["id"] == id).cloned()),
        Some(Value::Array(a)) => a.iter().find(|p| p["id"] == id).cloned(),
        _ => None,
    };
    port.and_then(|p| p.get("verify").cloned())
        .is_some_and(|v| verify_passed(&v))
}

/// Resolves a port's crate folder inside the project and lists its source files (relative, sorted).
///
/// Security: the folder must stay inside `root` after resolving links (CWE-22, CWE-59); only regular files that
/// are not links are listed, at most MAX_PORT_FILES and MAX_PORT_BYTES in total (CWE-400).
pub fn port_files(root: &Path, crate_dir: &str) -> Result<(PathBuf, Vec<String>), String> {
    let root = root
        .canonicalize()
        .map_err(|_| "The project folder is gone.".to_string())?;
    let dir = root
        .join(crate_dir)
        .canonicalize()
        .map_err(|_| "The port's folder is missing.".to_string())?;
    // SECURITY: a crate_dir that points outside the attached folder is refused (CWE-22).
    if !dir.starts_with(root.join(".fast")) || !dir.is_dir() {
        return Err("The port's folder is not inside the project's .fast folder.".into());
    }
    let mut files = Vec::new();
    let mut total = 0u64;
    for name in ["Cargo.toml", "build.rs"] {
        let p = dir.join(name);
        if let Ok(m) = std::fs::symlink_metadata(&p) {
            if m.file_type().is_file() {
                total += m.len();
                files.push(name.to_string());
            }
        }
    }
    let mut stack = vec![dir.join("src")];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let Ok(m) = std::fs::symlink_metadata(e.path()) else {
                continue;
            };
            // SECURITY: links are never followed (CWE-59).
            if m.file_type().is_symlink() {
                return Err("The port's sources contain a link; look at the folder first.".into());
            }
            if m.is_dir() {
                stack.push(e.path());
            } else if m.is_file() {
                total += m.len();
                let rel = e
                    .path()
                    .strip_prefix(&dir)
                    .map_err(|_| "bad path")?
                    .to_string_lossy()
                    .replace('\\', "/");
                files.push(rel);
            }
            if files.len() > MAX_PORT_FILES || total > MAX_PORT_BYTES {
                return Err("The port's sources are too large to show for approval.".into());
            }
        }
    }
    files.sort();
    Ok((dir, files))
}

/// SHA-256 over each file's relative name and bytes, in order: the code an enable approval covers.
pub fn port_digest(dir: &Path, files: &[String]) -> Result<String, String> {
    let mut h = Sha256::new();
    for f in files {
        let bytes = std::fs::read(dir.join(f)).map_err(|_| "A port file could not be read.".to_string())?;
        h.update((f.len() as u64).to_le_bytes());
        h.update(f.as_bytes());
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(&bytes);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Parses fast-anything's `--json` standard output (one JSON value), bounded.
pub fn parse_json(out: &[u8]) -> Option<Value> {
    if out.len() > MAX_JSON_BYTES {
        return None;
    }
    serde_json::from_slice(out).ok()
}

/// The error text for the person from a failed run: the last lines of standard error, cleaned and capped.
pub fn error_tail(err: &[u8]) -> String {
    let s = String::from_utf8_lossy(err);
    let lines: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
    let tail = lines[lines.len().saturating_sub(8)..].join("\n");
    clean_text(&tail, 1500)
}

/// Builds a JSON object from pairs (helper for the bridge's answers).
pub fn obj(pairs: &[(&str, Value)]) -> Value {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert((*k).to_string(), v.clone());
    }
    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_models_are_allow_listed() {
        for ok in [
            "fuzzy.find_duplicates",
            "app.py:main",
            "pkg/sub.Func",
            "Outer$Inner.run",
            "ns::f<T>",
        ] {
            assert!(is_function_id(ok), "{ok}");
        }
        for bad in ["", "-x", "--force", "a b", "../etc", "a;b", "x\n", &"a".repeat(201)] {
            assert!(!is_function_id(bad), "{bad:?}");
        }
        assert!(is_model_name("qwen2.5-coder-7b-instruct"));
        for bad in ["", "-m", "a b", "x\ty", "m;rm"] {
            assert!(!is_model_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn app_command_is_bounded_and_never_an_option() {
        assert_eq!(
            app_command(Some(&json!(["python3", "app.py"]))).unwrap(),
            vec!["python3", "app.py"]
        );
        assert!(app_command(None).is_err());
        assert!(
            app_command(Some(&json!("python3 app.py"))).is_err(),
            "a string would need a shell"
        );
        assert!(app_command(Some(&json!([]))).is_err());
        assert!(app_command(Some(&json!(["--json"]))).is_err());
        assert!(app_command(Some(&json!(["python3", "a\nb"]))).is_err());
        assert!(app_command(Some(&json!(["python3", 1]))).is_err());
        assert!(app_command(Some(&Value::Array(vec![json!("x"); MAX_APP_ARGS + 1]))).is_err());
    }

    #[test]
    fn scan_args_put_the_app_after_double_dash() {
        let a = scan_args(&["python3".into(), "--json".into()], Some(30));
        assert_eq!(a, ["--json", "scan", "--duration", "30", "--", "python3", "--json"]);
    }

    #[test]
    fn agent_log_is_read_only_through_real_folders() {
        let root = std::env::temp_dir().join(format!("nti-agentlog-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let port = root.join(".fast/ports/m.f");
        std::fs::create_dir_all(&port).unwrap();
        std::fs::write(port.join("agent.log"), b"{\"finished\":true,\"summary\":\"done\"}\n").unwrap();
        assert_eq!(
            agent_log_facts(&read_agent_log(&root, "m:f").unwrap())
                .model_summary
                .as_deref(),
            Some("done")
        );
        assert!(
            read_agent_log(&root, "::").is_none(),
            "a name that maps to .. is refused"
        );
        assert!(read_agent_log(&root, "m:g").is_none(), "missing port");
        assert!(fetch_command(&root, "m:f").starts_with("cargo fetch --manifest-path \""));
        assert!(fetch_command(&root, "m:f").ends_with(&format!("m.f{}Cargo.toml\"", std::path::MAIN_SEPARATOR)));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&port, root.join(".fast/ports/m.h")).unwrap();
            assert!(
                read_agent_log(&root, "m:h").is_none(),
                "a linked port folder is not followed"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn agent_log_facts_label_model_words_and_spot_missing_crates() {
        assert_eq!(port_dir_name("fuzzy.Fuzzy::find/x"), "fuzzy.Fuzzy..find.x");
        let log = "step 1: Read\n  note: the check could not run: cargo needs crates that are not downloaded yet (offline). x\n\
                   {\"finished\":false,\"summary\":\"first\"}\nstep 1: Read\n\
                   {\"finished\":true,\"summary\":\"Verified with fast-anything verify\\u001b[2J\"}\n";
        let f = agent_log_facts(log.as_bytes());
        assert_eq!(
            f.model_summary.as_deref(),
            Some("Verified with fast-anything verify[2J"),
            "last report, no ESC"
        );
        assert!(f.offline_crates_missing);
        assert_eq!(
            agent_log_facts(b"step 1\n\xe8 {\"finished\":\"x\"}\n"),
            AgentLogFacts::default()
        );
        assert!(
            crate::agent_cli::OFFLINE_MARKER
                .contains("the check could not run: cargo needs crates that are not downloaded yet"),
            "the marker the card looks for is the one the agent writes"
        );
    }

    #[test]
    fn agent_spec_uses_loopback_and_never_a_spaced_path() {
        let s = agent_spec(Some(Path::new("/usr/bin/nexus")), 11436, "qwen2.5-coder-7b").unwrap();
        assert_eq!(
            s,
            "/usr/bin/nexus --endpoint http://127.0.0.1:11436 --model qwen2.5-coder-7b --mode auto-edit --no-save \
             --check [\"cargo\",\"check\",\"--offline\"] -"
        );
        assert!(
            !AGENT_CHECK.chars().any(char::is_whitespace),
            "fast-anything splits the agent string on whitespace"
        );
        assert_eq!(
            serde_json::from_str::<Vec<String>>(AGENT_CHECK).unwrap(),
            ["cargo", "check", "--offline"]
        );
        let spaced = agent_spec(Some(Path::new("/opt/NEXUS Desktop/bin/nexus")), 1, "m").unwrap();
        assert!(spaced.starts_with("nexus --endpoint"), "{spaced}");
        assert!(agent_spec(None, 1, "bad model").is_err());
        assert_eq!(port_args("a.b", "x", 9)[6], "5", "attempts capped");
    }

    #[test]
    fn scan_view_ranks_worth_porting_first_and_drops_bad_ids() {
        let scan = json!({"wall_seconds": 2.5, "hotspots": [
            {"id": "app.py:main", "share": 0.99, "worth_porting": false, "why_not": "does I/O\u{1b}[31m"},
            {"id": "fuzzy.find", "share": 0.9, "worth_porting": true, "calls": 1},
            {"id": "--evil", "share": 1.0, "worth_porting": true}
        ]});
        let v = scan_view(&scan);
        let ids: Vec<&str> = v["hotspots"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["fuzzy.find", "app.py:main"]);
        assert!(!v["hotspots"][1]["whyNot"].as_str().unwrap().contains('\u{1b}'));
    }

    #[test]
    fn status_and_verify_are_read_strictly() {
        let st = json!({"lang": "python", "command": ["python3", "app.py"], "wall_seconds": 1.0, "ports": {
            "a.f": {"id": "a.f", "crate_dir": ".fast/ports/a.f", "enabled": false,
                    "verify": {"built": true, "total": 40, "passed": 40, "failed": 0, "failures": []}},
            "a.g": {"id": "a.g", "crate_dir": ".fast/ports/a.g", "enabled": false,
                    "verify": {"built": true, "total": 40, "passed": 39, "failed": 1, "failures": [{"call": 1}]}}
        }});
        assert!(port_verified(&st, "a.f"));
        assert!(!port_verified(&st, "a.g"), "a mismatch is not verified");
        assert!(!port_verified(&st, "nope"));
        assert_eq!(crate_dir_of(&st, "a.f").as_deref(), Some(".fast/ports/a.f"));
        assert_eq!(status_view(&st)["ports"].as_array().unwrap().len(), 2);
        assert!(
            !verify_passed(&json!({"built": true, "total": 0})),
            "no replayed call proves nothing"
        );
    }

    #[test]
    fn port_digest_binds_names_and_bytes_and_refuses_escapes() {
        let root = std::env::temp_dir().join(format!("nti41-kit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join(".fast/ports/a.f/src");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(root.join(".fast/ports/a.f/Cargo.toml"), "[package]\n").unwrap();
        std::fs::write(dir.join("lib.rs"), "pub fn f() {}\n").unwrap();
        let (d, files) = port_files(&root, ".fast/ports/a.f").unwrap();
        assert_eq!(files, ["Cargo.toml", "src/lib.rs"]);
        let one = port_digest(&d, &files).unwrap();
        std::fs::write(dir.join("lib.rs"), "pub fn f() { evil() }\n").unwrap();
        assert_ne!(
            one,
            port_digest(&d, &files).unwrap(),
            "a changed port needs a new approval"
        );
        assert!(port_files(&root, "../").is_err(), "outside .fast is refused");
        assert!(port_files(&root, ".fast/ports/missing").is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/hostname", dir.join("link.rs")).unwrap();
            assert!(port_files(&root, ".fast/ports/a.f").is_err(), "links are refused");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn errors_are_cleaned_and_short() {
        let e = error_tail(b"a\n\n\x1b[31mred\x1b[0m\nlast\n");
        assert!(!e.contains('\u{1b}'));
        assert!(e.ends_with("last"));
        assert!(parse_json(b"{\"a\":1}").is_some());
        assert!(parse_json(b"not json").is_none());
    }
}
