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
//! - Windows writer (2026-12-20, after NXDB-52b): the helper runs in a capability-free AppContainer
//!   that is made for this run only, inside a job (sandbox_windows.rs `spawn_body_writer`): no network, full access to the
//!   body folder only, read access to the pack inbox, one process, 4 GiB, killed with the runtime (NIST SC-7, AC-6).
//! - CWE-400: one request at a time (mutex), answers read line by line to at most 8 MiB, 30 s per call, then the
//!   child is killed and restarted on the next call.
//! - CWE-20 / CWE-117: an error code from the helper must be 1..=48 of `[a-z0-9_]`, else `bad_answer`.
//!
//! Dependencies: serde_json and std only (no new crate); isolation.rs and nxdb_routes.rs of this crate.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

/// Body folder inside `<models_dir>/.nexus-embodb/`.
pub const BODY_DIR: &str = "body";
/// NXDB-58.15: folder beside the body where received swarm packs wait for the helper's import (owner-only).
pub const INBOX_DIR: &str = "nxdb-inbox";
/// Longest pack read from `nxdb body pack export` (the swarm's skills-topic cap, CWE-400).
const MAX_PACK_BYTES: u64 = nexus_swarm::topic::MAX_SKILL_PACK_BYTES;
/// Longest time one pack export may take.
const EXPORT_TIMEOUT: Duration = Duration::from_secs(60);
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
/// Windows body-writer job: committed memory cap per process (mirrors the Linux store-writer rlimit class).
#[cfg(windows)]
const WIN_MEMORY: u64 = 4 << 30;

/// The body folder of a runtime.
pub fn body_dir(embodb_dir: &Path) -> PathBuf {
    embodb_dir.join(BODY_DIR)
}

/// NXDB-58.15: the pack inbox of a runtime (beside the body, never inside it).
pub fn inbox_dir(embodb_dir: &Path) -> PathBuf {
    embodb_dir.join(INBOX_DIR)
}

/// Creates `dir` when missing, owner-only (0700 on Unix).
fn make_private_dir(dir: &Path) -> Result<(), &'static str> {
    if std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()) {
        // SECURITY: a link here could point the helper's reads elsewhere (CWE-59).
        return Err("io");
    }
    std::fs::create_dir_all(dir).map_err(|_| "io")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // SECURITY: received packs are another node's data, kept owner-only until imported (NIST AC-3, CWE-732).
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|_| "io")?;
    }
    // SECURITY: Windows: same owner-only rule through one inherited ACE (CWE-732; EMB-PC-8 finding class).
    #[cfg(windows)]
    crate::winacl::restrict_dir_to_owner(dir).map_err(|_| "io")?;
    Ok(())
}

/// The helper process: a plain child (Linux jail applied in `pre_exec`, or the unjailed read-only helper elsewhere)
/// or, on Windows with write access, a child in the body-writer AppContainer.
enum Proc {
    Std(Child),
    #[cfg(windows)]
    Jailed(crate::sandbox_windows::JailedPipeChild),
}

impl Proc {
    /// Exit status once ended: `Some(true)` success, `Some(false)` failure, `None` still running.
    fn try_wait(&mut self) -> Result<Option<bool>, ()> {
        match self {
            Proc::Std(c) => c.try_wait().map(|s| s.map(|s| s.success())).map_err(|_| ()),
            #[cfg(windows)]
            Proc::Jailed(c) => c
                .try_wait()
                .map(|s| s.map(|code| code == 0))
                .map_err(|_| ()),
        }
    }

    fn kill(&mut self) {
        match self {
            Proc::Std(c) => {
                let _ = c.kill();
                let _ = c.wait();
            }
            #[cfg(windows)]
            Proc::Jailed(c) => c.kill(),
        }
    }
}

/// A running `nxdb mcp` child.
struct Helper {
    child: Proc,
    stdin: Box<dyn Write + Send>,
    /// Answer lines (None: end of output, or an oversized line).
    lines: Receiver<Option<Vec<u8>>>,
    next_id: u64,
}

impl Drop for Helper {
    fn drop(&mut self) {
        // SECURITY: never leave a helper behind (CWE-404).
        self.child.kill();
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
fn jail(
    cmd: &mut Command,
    helper: &Path,
    body: &Path,
    write: bool,
    extra_read: Option<&Path>,
) -> Result<(), &'static str> {
    if write {
        // SECURITY: the store-writer jail, built in the parent; no jail, no write (fail closed, NIST SC-39). NXDB-58.15:
        // the pack inbox is added as a READ root only (the helper reads received packs there, never writes).
        let mut roots = crate::nxdb_routes::writer_read_roots(helper);
        roots.extend(extra_read.map(Path::to_path_buf));
        let plan = crate::isolation::pre_exec_plan_store_writer(body, &roots)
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
        let _ = (helper, body, extra_read);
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
    #[cfg(windows)]
    let mut child = {
        let args = [
            std::ffi::OsStr::new("body"),
            std::ffi::OsStr::new("init"),
            body.as_os_str(),
        ];
        // SECURITY: the body-writer AppContainer (no jail, no write: fail closed, NIST SC-39).
        let mut c = crate::sandbox_windows::spawn_body_writer(
            helper,
            body,
            &[],
            &args,
            WIN_MEMORY,
            INIT_TIMEOUT.as_secs(),
        )
        .map_err(|_| "jail_unavailable")?;
        // No request: close stdin at once; stdout is drained so a chatty child never stalls.
        c.stdin.take();
        if let Some(mut o) = c.stdout.take() {
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut o, &mut std::io::sink());
            });
        }
        Proc::Jailed(c)
    };
    #[cfg(not(windows))]
    let mut child = {
        let mut cmd = base_command(helper);
        cmd.arg("body")
            .arg("init")
            .arg(body)
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        jail(&mut cmd, helper, body, true, None)?;
        Proc::Std(cmd.spawn().map_err(|_| "nxdb_unavailable")?)
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(true)) => return Ok(()),
            Ok(Some(false)) => return Err("nxdb_failed"),
            Ok(None) if start.elapsed() > INIT_TIMEOUT => {
                child.kill();
                return Err("nxdb_timeout");
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(()) => {
                child.kill();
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
    let mut args: Vec<std::ffi::OsString> =
        vec!["mcp".into(), "--body".into(), body.as_os_str().to_owned()];
    // NXDB-58.15: a writer also takes received swarm packs from the inbox beside the body (`nxdb/pack_import`, a
    // method that is not a tool, so no model reaches it).
    let inbox = if allow_write {
        let i = body.parent().map(inbox_dir).ok_or("io")?;
        make_private_dir(&i)?;
        args.extend([
            "--allow-write".into(),
            "--pack-inbox".into(),
            i.as_os_str().to_owned(),
        ]);
        Some(i)
    } else {
        None
    };
    args.extend(["--stores".into(), STORES.into()]);
    type Started = (Proc, Box<dyn Write + Send>, Box<dyn Read + Send>);
    // Windows writer: the body-writer AppContainer; everything else: a plain child with the Linux jail (if any).
    #[cfg(windows)]
    let jailed: Option<Started> = if allow_write {
        let a: Vec<&std::ffi::OsStr> = args.iter().map(|s| s.as_os_str()).collect();
        let reads: Vec<&Path> = inbox.iter().map(PathBuf::as_path).collect();
        // SECURITY: body full access, inbox read only, nothing else of the user's (NIST AC-6). CPU time is not
        // capped (0): every call is timed out by `request` and the helper killed and restarted (CWE-400).
        let mut c =
            crate::sandbox_windows::spawn_body_writer(helper, body, &reads, &a, WIN_MEMORY, 0)
                .map_err(|_| "jail_unavailable")?;
        let i = c.stdin.take().ok_or("nxdb_unavailable")?;
        let o = c.stdout.take().ok_or("nxdb_unavailable")?;
        Some((Proc::Jailed(c), Box::new(i), Box::new(o)))
    } else {
        None
    };
    #[cfg(not(windows))]
    let jailed: Option<Started> = None;
    let (child, stdin, stdout): Started = match jailed {
        Some(t) => t,
        None => {
            let mut cmd = base_command(helper);
            cmd.args(&args).stdin(Stdio::piped()).stdout(Stdio::piped());
            jail(&mut cmd, helper, body, allow_write, inbox.as_deref())?;
            let mut child = cmd.spawn().map_err(|_| "nxdb_unavailable")?;
            let i = child.stdin.take().ok_or("nxdb_unavailable")?;
            let o = child.stdout.take().ok_or("nxdb_unavailable")?;
            (Proc::Std(child), Box::new(i), Box::new(o))
        }
    };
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

/// NXDB-58.15: builds this node's signed pack of `apps` from the NXDB body with a one-shot
/// `nxdb body pack export <body> --key-dir <embodb_dir> --app ... --out -` in the read-only jail, and returns the pack
/// JSON bytes (nexus-embodb's wire format: the same Ed25519 and ML-DSA-65 keys in `embodb_dir`, so a node keeps one
/// publisher identity across backends). The caller creates the keys first (`nexus_embodb::pack`), so the child never
/// writes.
///
/// # Errors
/// `nxdb_unavailable`, `jail_unavailable`, `nxdb_timeout`, `nxdb_failed` (any refusal, such as no body yet),
/// `too_large`, `bad_app` (an app name that could read as a flag).
///
/// Security: fixed argv (no shell, CWE-78), app names already allow-listed by the config and refused here when they
/// start with `-` (a name like `--labels` must not turn on label sharing, CWE-88); empty environment; stdout read
/// to at most the swarm's pack cap (CWE-400); 60 s, then killed; the bytes are untrusted until parsed by the caller.
pub fn pack_export(embodb_dir: &Path, apps: &[String]) -> Result<Vec<u8>, String> {
    let helper = crate::nxdb_routes::locate_helper_from_env().ok_or("nxdb_unavailable")?;
    let body = body_dir(embodb_dir);
    if !body_exists(&body) {
        // Never create a body just to share.
        return Err("nxdb_failed".into());
    }
    // SECURITY: argument injection guard (CWE-88).
    if apps.is_empty() || apps.iter().any(|a| a.is_empty() || a.starts_with('-')) {
        return Err("bad_app".into());
    }
    let mut cmd = base_command(&helper);
    cmd.arg("body")
        .arg("pack")
        .arg("export")
        .arg(&body)
        .arg("--key-dir")
        .arg(embodb_dir);
    for a in apps {
        cmd.arg("--app").arg(a);
    }
    cmd.arg("--out")
        .arg("-")
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
    // SECURITY: read-only jail: the export reads the body and the keys, and writes nothing (NIST SC-39, AC-6).
    jail(&mut cmd, &helper, &body, false, None).map_err(str::to_string)?;
    let mut child = cmd.spawn().map_err(|_| "nxdb_unavailable".to_string())?;
    let mut out = child.stdout.take().ok_or("nxdb_unavailable")?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        // SECURITY: bounded read (CWE-400).
        let r = (&mut out).take(MAX_PACK_BYTES + 2).read_to_end(&mut buf);
        let _ = tx.send(r.map(|_| buf));
    });
    let got = rx.recv_timeout(EXPORT_TIMEOUT);
    let status = match &got {
        Ok(_) => child.wait().ok(),
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("nxdb_timeout".into());
        }
    };
    let buf = got
        .map_err(|_| "nxdb_failed".to_string())?
        .map_err(|_| "nxdb_failed".to_string())?;
    if !status.is_some_and(|s| s.success()) {
        return Err("nxdb_failed".into());
    }
    if buf.len() as u64 > MAX_PACK_BYTES + 1 {
        return Err("too_large".into());
    }
    Ok(buf)
}

/// NXDB-58.15: hands a received pack (already parsed and checked as a pack by the caller) to the body's writer:
/// writes it to `<inbox>/<sha256>.pack` (new file, 0600), asks the cached writer helper to import it
/// (`nxdb/pack_import` with the person's trusted keys), then deletes the file. Starts a writer helper when the cached
/// one is read-only (the next read-only route call starts a read-only one again).
///
/// Returns the helper's import report.
///
/// # Errors
/// The helper's refusal code (allow-listed: `untrusted_publisher`, `bad_pack`, `pq_required`, `too_large`, ...),
/// or `io`, `nxdb_unavailable`, `jail_unavailable`, `nxdb_timeout`, `nxdb_failed`, `bad_answer`.
///
/// Security: the helper re-verifies both signatures, the publisher against `trusted` (deny by default), digests
/// and every row (defence in depth: NIST SI-7, CWE-345, CWE-347); the file name is the bytes' hash (no name from
/// the wire, CWE-22); the file is removed whatever the outcome.
pub fn pack_import(
    embodb_dir: &Path,
    bytes: &[u8],
    trusted: &[String],
    require_pq: bool,
) -> Result<Value, String> {
    use sha2::{Digest, Sha256};
    let inbox = inbox_dir(embodb_dir);
    make_private_dir(&inbox).map_err(str::to_string)?;
    // SECURITY: make_private_dir resets the inbox to owner-only; give the running Windows body writer of this inbox its
    // READ grant back, so it can read the pack written next (never write it, NIST AC-6).
    #[cfg(windows)]
    crate::sandbox_windows::refresh_body_writer_read(&inbox)
        .map_err(|_| "jail_unavailable".to_string())?;
    let name = format!("{}.pack", hex::encode(Sha256::digest(bytes)));
    let path = inbox.join(&name);
    {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // SECURITY: owner-only from creation, never follows a planted link (CWE-732, CWE-59).
            o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let _ = std::fs::remove_file(&path);
        let mut f = o.open(&path).map_err(|_| "io".to_string())?;
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(|_| "io".to_string())?;
    }
    let r = with_helper(embodb_dir, true, |h| {
        let a = h.request(
            "nxdb/pack_import",
            json!({"file": name, "trusted": trusted, "require_pq": require_pq}),
        )?;
        if let Some(rep) = a.get("report").filter(|v| v.is_object()) {
            return Ok(rep.clone());
        }
        let code = a.get("error").and_then(Value::as_str).ok_or("bad_answer")?;
        Err(checked_code(code).unwrap_or_else(|| "bad_answer".into()))
    });
    let _ = std::fs::remove_file(&path);
    r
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
