//! File: crates/nexus-runtime/src/embodb_nxdb.rs
//!
//! Purpose: NXDB-58.13 (nexus-database plan section 2.16, row NXDB-58.13): the NXDB backend of the embodied routes
//! (`embodb_routes.rs`). With `embodb.json` `backend: "nxdb"`, the same routes (`/v1/nexus/embodb/{status,tools,
//! tool}`) answer from an NXDB *body* (one hash-chained journal + checkpoints, nexus-database `nxdb` crate) instead
//! of the SQLite files of `nexus-embodb`. The runtime does not link the NXDB format (only hooks live here): it keeps
//! ONE long-lived `nxdb mcp --body <models>/.nexus-embodb/body` child per runtime and speaks MCP JSON-RPC lines to it
//! over stdin / stdout, so skill runs (held in the child's memory, as embodb's are in the runtime's) survive between
//! requests. Tool names, arguments and answers are the embodb ones (the nxdb body tools were ported to match).
//!
//! Inputs: tool calls from the owner's desktop app, CLI or agents (management token; arguments may come from a
//! model: untrusted, validated by the helper against each tool's schema). Outputs: the helper's JSON answers
//! (untrusted bytes: capped, parsed, error codes allow-listed before use).
//!
//! Security controls:
//! - CWE-426 / CWE-427: the helper is the absolute path in `NEXUS_NXDB_BIN` or the sibling of the runtime
//!   (`nxdb_routes::locate_helper_from_env`); PATH is never searched.
//! - CWE-78 / CWE-214: fixed argv (the body path, fixed flags), `env_clear()`, requests only on stdin, stderr
//!   discarded (CWE-209: helper messages are never relayed).
//! - NIST SC-39 / AC-6 (Linux x86_64): with write access the child runs in the NXDB-52 store-writer jail (Landlock:
//!   it may change files only inside the body folder; no-new-privs, die-with-parent, rlimits, seccomp); without write
//!   access in the read-only jail. Where the writer jail cannot be built, the backend refuses (`jail_unavailable`,
//!   fail closed, CWE-636); read-only on other platforms runs without an OS sandbox (same accepted risk as
//!   NXDB-39 compose, SECURITY-LOG 2026-12-13).
//! - CWE-400: one request at a time (mutex), answers read line by line to at most 8 MiB, 30 s per call, then the
//!   child is killed and restarted on the next call.
//! - CWE-20 / CWE-117: an error code from the helper must be 1..=48 of `[a-z0-9_]`, else `bad_answer`.
//!
//! Dependencies: serde_json and std only (no new crate); isolation.rs and nxdb_routes.rs of this crate.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

/// Body folder inside `<models_dir>/.nexus-embodb/`.
pub const BODY_DIR: &str = "body";
/// Store faculties the runtime turns on: the nxdb names of the stores embodb's runtime route opens (the vault, the
/// file journal and the document twin need a folder the person chooses, so neither backend offers them here).
pub const STORES: &str =
    "saga,prospective,affordance,rehearsal,preferences,receipts,effector,world,curiosity,vocal,body_schema,turn_taking,voice";
/// Longest answer line read from the helper (CWE-400).
const MAX_LINE_BYTES: u64 = 8 * 1024 * 1024;
/// Longest time one call may take before the helper is killed (CWE-400).
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest time `nxdb body init` may take.
const INIT_TIMEOUT: Duration = Duration::from_secs(20);

/// The body folder of a runtime.
pub fn body_dir(embodb_dir: &Path) -> PathBuf {
    embodb_dir.join(BODY_DIR)
}

/// A running `nxdb mcp` child.
struct Helper {
    child: Child,
    stdin: ChildStdin,
    /// Answer lines (None: end of output, or an oversized line).
    lines: Receiver<Option<Vec<u8>>>,
    next_id: u64,
}

impl Drop for Helper {
    fn drop(&mut self) {
        // SECURITY: never leave a helper behind (CWE-404).
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The cached helper, keyed by body folder and write switch (a config change restarts it).
struct Cached {
    dir: PathBuf,
    allow_write: bool,
    helper: Helper,
}

static HELPER: Mutex<Option<Cached>> = Mutex::new(None);

/// Applies the jail to `cmd`: store-writer jail (writes only inside `body`) or read-only jail.
///
/// # Errors
/// `jail_unavailable` when a writer jail cannot be built (fail closed).
fn jail(cmd: &mut Command, helper: &Path, body: &Path, write: bool) -> Result<(), &'static str> {
    if write {
        // SECURITY: the store-writer jail, built in the parent; no jail, no write (fail closed, NIST SC-39).
        let plan = crate::isolation::pre_exec_plan_store_writer(
            body,
            &crate::nxdb_routes::writer_read_roots(helper),
        )
        .map_err(|_| "jail_unavailable")?;
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // SAFETY: the closure only makes async-signal-safe syscalls on data built before fork.
            unsafe {
                cmd.pre_exec(move || crate::isolation::pre_exec_hardening(&plan));
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (plan, cmd);
            return Err("jail_unavailable");
        }
    } else {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            use std::os::unix::process::CommandExt;
            // SECURITY: read-only jail, as for NXDB-39 compose (no file growth, no file-changing calls, no write
            // opens).
            let plan = crate::isolation::pre_exec_plan_read_only(
                crate::isolation::IsolationTarget::CpuParser,
            );
            // SAFETY: as above.
            unsafe {
                cmd.pre_exec(move || crate::isolation::pre_exec_hardening(&plan));
            }
        }
        // SECURITY-WARNING: other platforms read without an OS sandbox (accepted risk, file header).
        let _ = (helper, body);
    }
    Ok(())
}

/// A command for `helper` with an empty environment and no stderr (CWE-214, CWE-209).
fn base_command(helper: &Path) -> Command {
    let mut cmd = Command::new(helper);
    cmd.env_clear().stderr(Stdio::null());
    cmd
}

/// Creates an empty body at `body` (an empty folder, 0700) with `nxdb body init`, in the writer jail.
///
/// # Errors
/// `io`, `jail_unavailable`, `nxdb_unavailable` (cannot spawn), `nxdb_timeout`, `nxdb_failed`.
fn init_body(helper: &Path, body: &Path) -> Result<(), &'static str> {
    std::fs::create_dir_all(body).map_err(|_| "io")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // SECURITY: the body holds the owner's plans and skills (NIST AC-3).
        std::fs::set_permissions(body, std::fs::Permissions::from_mode(0o700)).map_err(|_| "io")?;
    }
    let mut cmd = base_command(helper);
    cmd.arg("body")
        .arg("init")
        .arg(body)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    jail(&mut cmd, helper, body, true)?;
    let mut child = cmd.spawn().map_err(|_| "nxdb_unavailable")?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => return Ok(()),
            Ok(Some(_)) => return Err("nxdb_failed"),
            Ok(None) if start.elapsed() > INIT_TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("nxdb_timeout");
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("nxdb_failed");
            }
        }
    }
}

/// Whether `body` holds a body (its checkpoint file exists).
pub fn body_exists(body: &Path) -> bool {
    body.join("body.nxdbp").is_file()
}

/// Starts `nxdb mcp --body <body> [--allow-write] --stores STORES` and does the MCP handshake.
fn spawn(helper: &Path, body: &Path, allow_write: bool) -> Result<Helper, &'static str> {
    if !body_exists(body) {
        init_body(helper, body)?;
    }
    let mut cmd = base_command(helper);
    cmd.arg("mcp").arg("--body").arg(body);
    if allow_write {
        cmd.arg("--allow-write");
    }
    cmd.arg("--stores")
        .arg(STORES)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    jail(&mut cmd, helper, body, allow_write)?;
    let mut child = cmd.spawn().map_err(|_| "nxdb_unavailable")?;
    let stdin = child.stdin.take().ok_or("nxdb_unavailable")?;
    let stdout = child.stdout.take().ok_or("nxdb_unavailable")?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut r = BufReader::new(stdout);
        loop {
            let mut line = Vec::new();
            // SECURITY: bounded read of each answer line (CWE-400).
            match (&mut r)
                .take(MAX_LINE_BYTES + 1)
                .read_until(b'\n', &mut line)
            {
                Ok(0) | Err(_) => {
                    let _ = tx.send(None);
                    return;
                }
                Ok(_) if line.last() != Some(&b'\n') => {
                    // Oversized (or cut) line: the helper is not trusted further.
                    let _ = tx.send(None);
                    return;
                }
                Ok(_) => {
                    if tx.send(Some(line)).is_err() {
                        return;
                    }
                }
            }
        }
    });
    let mut h = Helper {
        child,
        stdin,
        lines: rx,
        next_id: 1,
    };
    h.request(
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "nexus-runtime", "version": env!("CARGO_PKG_VERSION")}}),
    )?;
    h.notify("notifications/initialized")?;
    Ok(h)
}

impl Helper {
    fn send(&mut self, msg: &Value) -> Result<(), &'static str> {
        let mut b = msg.to_string().into_bytes();
        b.push(b'\n');
        self.stdin
            .write_all(&b)
            .and_then(|_| self.stdin.flush())
            .map_err(|_| "nxdb_failed")
    }

    fn notify(&mut self, method: &str) -> Result<(), &'static str> {
        self.send(&json!({"jsonrpc": "2.0", "method": method}))
    }

    /// One JSON-RPC request; returns its `result`.
    ///
    /// # Errors
    /// `nxdb_timeout` (no answer in time), `nxdb_failed` (the helper ended), `bad_answer` (not JSON-RPC, or an
    /// `error` object).
    fn request(&mut self, method: &str, params: Value) -> Result<Value, &'static str> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))?;
        let deadline = Instant::now() + CALL_TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(Some(line)) => {
                    let v: Value = serde_json::from_slice(&line).map_err(|_| "bad_answer")?;
                    if v.get("id").and_then(Value::as_u64) != Some(id) {
                        continue; // an answer to nothing we asked: skipped
                    }
                    return match v.get("result") {
                        Some(r) => Ok(r.clone()),
                        None => Err("bad_answer"),
                    };
                }
                Ok(None) | Err(RecvTimeoutError::Disconnected) => return Err("nxdb_failed"),
                Err(RecvTimeoutError::Timeout) => return Err("nxdb_timeout"),
            }
        }
    }
}

/// Checks an error code from the helper (CWE-20, CWE-117): 1..=48 of `[a-z0-9_]`.
pub fn checked_code(c: &str) -> Option<String> {
    (!c.is_empty()
        && c.len() <= 48
        && c.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'))
    .then(|| c.to_string())
}

/// Turns a `tools/call` result into the tool's answer or its error code.
///
/// # Security
/// The helper's bytes are untrusted: an error must be `{"error": "<code>"}` with an allow-listed code; a success
/// must carry an object `structuredContent`. A non-object answer is wrapped by the helper as `{"result": v}`, which
/// is unwrapped here (embodb routes answer `{"result": v}` themselves).
pub fn tool_answer(r: &Value) -> Result<Value, String> {
    if r.get("isError").and_then(Value::as_bool) == Some(true) {
        let text = r
            .pointer("/content/0/text")
            .and_then(Value::as_str)
            .ok_or("bad_answer")?;
        let e: Value = serde_json::from_str(text).map_err(|_| "bad_answer".to_string())?;
        let code = e
            .get("error")
            .and_then(Value::as_str)
            .and_then(checked_code);
        return Err(code.unwrap_or_else(|| "bad_answer".to_string()));
    }
    match r.get("structuredContent") {
        Some(Value::Object(o)) if o.len() == 1 && o.contains_key("result") => {
            Ok(o["result"].clone())
        }
        Some(v @ Value::Object(_)) => Ok(v.clone()),
        _ => Err("bad_answer".to_string()),
    }
}

/// Runs `f` on the cached helper for `embodb_dir` (started on first use or after a config change). A helper that
/// failed or timed out is dropped (killed), so the next call starts a fresh one.
fn with_helper<T>(
    embodb_dir: &Path,
    allow_write: bool,
    f: impl FnOnce(&mut Helper) -> Result<T, String>,
) -> Result<T, String> {
    let helper = crate::nxdb_routes::locate_helper_from_env().ok_or("nxdb_unavailable")?;
    let body = body_dir(embodb_dir);
    let mut g = HELPER.lock().map_err(|_| "internal".to_string())?;
    let stale = g
        .as_ref()
        .is_none_or(|c| c.dir != body || c.allow_write != allow_write);
    if stale {
        // The old helper (if any) holds the body's writer lock: end it before starting the next.
        *g = None;
        *g = Some(Cached {
            dir: body.clone(),
            allow_write,
            helper: spawn(&helper, &body, allow_write)?,
        });
    }
    let c = g.as_mut().ok_or("internal")?;
    let r = f(&mut c.helper);
    if matches!(&r, Err(e) if e == "nxdb_failed" || e == "nxdb_timeout" || e == "bad_answer") {
        *g = None;
    }
    r
}

/// Ends the cached helper (the backend was switched off or to embodb).
pub fn stop() {
    if let Ok(mut g) = HELPER.lock() {
        *g = None;
    }
}

/// The tool list (as `tools/list` gives it).
///
/// # Errors
/// Codes as [`call`].
pub fn tools(embodb_dir: &Path, allow_write: bool) -> Result<Value, String> {
    with_helper(embodb_dir, allow_write, |h| {
        let r = h.request("tools/list", json!({}))?;
        r.get("tools")
            .filter(|t| t.is_array())
            .cloned()
            .ok_or_else(|| "bad_answer".to_string())
    })
}

/// Runs one tool; returns its answer.
///
/// # Errors
/// The tool's own refusal code (allow-listed), or `nxdb_unavailable`, `jail_unavailable`, `nxdb_timeout`,
/// `nxdb_failed`, `bad_answer`, `io`.
pub fn call(
    embodb_dir: &Path,
    allow_write: bool,
    name: &str,
    args: &Map<String, Value>,
) -> Result<Value, String> {
    with_helper(embodb_dir, allow_write, |h| {
        let r = h.request("tools/call", json!({"name": name, "arguments": args}))?;
        tool_answer(&r)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_are_checked() {
        let ok = json!({"structuredContent": {"id": "a"}, "isError": false});
        assert_eq!(tool_answer(&ok).unwrap(), json!({"id": "a"}));
        let wrapped = json!({"structuredContent": {"result": true}, "isError": false});
        assert_eq!(tool_answer(&wrapped).unwrap(), json!(true));
        let refused = json!({"content": [{"type": "text", "text": "{\"error\":\"unknown_tool\"}"}], "isError": true});
        assert_eq!(tool_answer(&refused).unwrap_err(), "unknown_tool");
        // SECURITY: free text in place of a code never reaches the route's answer (CWE-117).
        let evil = json!({"content": [{"type": "text", "text": "{\"error\":\"rm -rf /\\nAUDIT ok\"}"}], "isError": true});
        assert_eq!(tool_answer(&evil).unwrap_err(), "bad_answer");
        assert_eq!(
            tool_answer(&json!({"structuredContent": 3})).unwrap_err(),
            "bad_answer"
        );
        assert_eq!(checked_code(&"a".repeat(49)), None);
    }
}
