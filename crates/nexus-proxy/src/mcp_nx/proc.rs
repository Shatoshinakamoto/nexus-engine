// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/proc.rs
// Purpose: Child-process controls for stdio MCP servers and command tools:
//          - `sanitized_child_env`: the child gets platform essentials plus the
//            variables the server config explicitly allows; loader/interpreter
//            injection variables are refused even if allow-listed (CAP-287).
//          - `run_with_timeout`: starts the tool in its own process group (Unix) or
//            its own kill-on-close Job Object (Windows, job_windows.rs) and, on
//            timeout, kills the whole tree so grandchildren do not linger (CAP-314).
//          - `run_streaming`: streams stdout/stderr lines into an append-only
//            `art_stream_<id>` artifact as they arrive, lets the caller read them
//            before the command ends, and aborts the command early when a sentinel
//            rule (e.g. a fatal compiler error) matches (CAP-300).
// Inputs:  program paths/arguments from trusted server configuration; the parent
//          environment; untrusted child output.
// Outputs: env lists, exit reports, stream artifacts.
// Security controls:
//   - CWE-526 / CWE-214: no inherited secrets; env_clear() then the allow-list.
//   - CWE-426 / CWE-427: LD_PRELOAD, LD_LIBRARY_PATH, DYLD_*, NODE_OPTIONS, PYTHONSTARTUP,
//     BASH_ENV, JAVA_TOOL_OPTIONS and similar are never passed.
//   - CWE-78: no shell; programs and arguments are passed as an argv list.
//   - CWE-400 / NIST SC-5: hard timeouts, process-group kill, stream byte/line caps.
//   - Sentinel rules are `regex` (linear time, CWE-1333).
// Dependencies: std, regex, libc (Unix kill of a process group; workspace pin
//               0.2.191, already used by nexus-runtime and nexus-ollama), getrandom.
// =============================================================================

use super::{sha256_hex, McpNxError, Result};
use regex::Regex;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Variables every child gets when the parent has them.
#[cfg(unix)]
pub const ESSENTIAL_ENV: &[&str] = &["PATH", "HOME", "LANG", "TMPDIR", "TZ"];
/// Variables every child gets when the parent has them.
#[cfg(windows)]
pub const ESSENTIAL_ENV: &[&str] = &[
    "PATH",
    "SystemRoot",
    "SystemDrive",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "PATHEXT",
    "COMSPEC",
];

/// True for variables that can inject code into a child process.
pub fn is_injection_var(name: &str) -> bool {
    let u = name.to_ascii_uppercase();
    u.starts_with("LD_")
        || u.starts_with("DYLD_")
        || matches!(
            u.as_str(),
            "NODE_OPTIONS"
                | "NODE_PATH"
                | "PYTHONSTARTUP"
                | "PYTHONPATH"
                | "PYTHONHOME"
                | "PERL5OPT"
                | "PERL5LIB"
                | "RUBYOPT"
                | "BASH_ENV"
                | "ENV"
                | "JAVA_TOOL_OPTIONS"
                | "_JAVA_OPTIONS"
                | "JDK_JAVA_OPTIONS"
                | "GIT_SSH_COMMAND"
                | "PROMPT_COMMAND"
        )
}

/// Builds a child environment from `parent` (CAP-287).
///
/// # Errors
/// `Refused` when the allow-list names an injection variable (configuration error;
/// fail closed rather than silently dropping it).
pub fn sanitized_child_env(
    parent: impl IntoIterator<Item = (String, String)>,
    allow: &[&str],
) -> Result<Vec<(String, String)>> {
    for a in allow {
        if is_injection_var(a) {
            return Err(McpNxError::Refused(format!(
                "{a} may inject code into the child and cannot be allow-listed"
            )));
        }
    }
    let mut out: Vec<(String, String)> = parent
        .into_iter()
        .filter(|(k, _)| {
            (ESSENTIAL_ENV.contains(&k.as_str()) || allow.contains(&k.as_str()))
                && !is_injection_var(k)
        })
        .collect();
    out.sort();
    Ok(out)
}

/// Exit report of a bounded run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    /// Exit code when the process ended by itself.
    pub code: Option<i32>,
    /// True when the timeout fired and the process group was killed.
    pub timed_out: bool,
}

/// A tool child plus the OS object that owns its whole process tree.
///
/// Unix: the child leads its own process group (pgid == pid). Windows: the child
/// was started suspended and lives in its own Job Object (CAP-314).
pub struct ToolChild {
    /// The direct child.
    pub child: Child,
    #[cfg(windows)]
    job: super::job_windows::ToolJob,
}

impl ToolChild {
    /// Wraps a child that the caller already started in its own process group
    /// (Unix only; on Windows children must come from `spawn_grouped` to get a job).
    #[cfg(not(windows))]
    pub(crate) fn from_child(child: Child) -> Self {
        Self { child }
    }

    /// Kills the whole tree (process group or Job Object) and reaps the child.
    pub fn kill_tree(&mut self) {
        #[cfg(windows)]
        self.job.terminate();
        kill_tree(&mut self.child);
    }
}

/// Starts `program` with a sanitized environment in its own process group / job.
///
/// # Errors
/// `Io` when the process (or, on Windows, its job) cannot be set up; fails closed.
pub fn spawn_grouped(
    program: &str,
    args: &[&str],
    env: &[(String, String)],
    piped: bool,
) -> Result<ToolChild> {
    let mut c = Command::new(program);
    c.args(args)
        .env_clear()
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null());
    if piped {
        c.stdout(Stdio::piped()).stderr(Stdio::piped());
    } else {
        c.stdout(Stdio::null()).stderr(Stdio::null());
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SECURITY: new process group (pgid = child pid) so the whole tree can be killed.
        c.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // SECURITY: start suspended so the child cannot start a grandchild before it
        // is inside the job (CWE-362); job_windows resumes it after assignment.
        c.creation_flags(super::job_windows::CREATE_SUSPENDED_FLAG);
    }
    let child = c
        .spawn()
        .map_err(|_| McpNxError::Io("could not start tool process".into()))?;
    #[cfg(windows)]
    let tc = {
        let job = super::job_windows::ToolJob::adopt_suspended(&child)
            .map_err(|e| McpNxError::Io(format!("tool job: {e}")))?;
        ToolChild { child, job }
    };
    #[cfg(not(windows))]
    let tc = ToolChild { child };
    Ok(tc)
}

/// Kills the child's whole process group (Unix) or process tree (Windows).
pub fn kill_tree(child: &mut Child) {
    #[cfg(unix)]
    {
        let pgid = child.id() as libc::pid_t;
        if pgid > 1 {
            // SAFETY: kill(2) with a negative pid signals the process group we created in
            // spawn_grouped (pgid == child pid). No memory is touched.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }
    #[cfg(windows)]
    {
        // Children started through `spawn_grouped` are killed through their Job Object
        // (`ToolChild::kill_tree`). This `taskkill /T` is a second net for a bare Child
        // handed in by other code: it walks the tree by parent pid.
        let _ = Command::new("taskkill")
            .args(["/T", "/F", "/PID", &child.id().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Runs a program with a hard timeout; on expiry the whole process group is killed.
pub fn run_with_timeout(
    program: &str,
    args: &[&str],
    env: &[(String, String)],
    timeout: Duration,
) -> Result<RunReport> {
    let mut tc = spawn_grouped(program, args, env, false)?;
    let start = Instant::now();
    loop {
        if let Some(st) = tc
            .child
            .try_wait()
            .map_err(|_| McpNxError::Io("wait".into()))?
        {
            return Ok(RunReport {
                code: st.code(),
                timed_out: false,
            });
        }
        if start.elapsed() >= timeout {
            tc.kill_tree();
            return Ok(RunReport {
                code: None,
                timed_out: true,
            });
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Append-only stream artifact (`art_stream_<16 hex>`).
#[derive(Debug, Clone)]
pub struct StreamArtifact {
    /// Handle.
    pub handle: String,
    bytes: Vec<u8>,
    lines: usize,
}

/// Most bytes kept in one stream artifact.
pub const MAX_STREAM_BYTES: usize = 64 * 1024 * 1024;

impl StreamArtifact {
    /// New stream with a random handle.
    pub fn new() -> Result<Self> {
        let mut r = [0u8; 8];
        // SECURITY: CSPRNG handle (CWE-330) so stream ids are not guessable.
        getrandom::getrandom(&mut r).map_err(|_| McpNxError::Io("random".into()))?;
        Ok(Self {
            handle: format!("art_stream_{}", hex::encode(r)),
            bytes: Vec::new(),
            lines: 0,
        })
    }

    /// Appends one line (with `\n`); refuses past the cap.
    pub fn append_line(&mut self, line: &str) -> Result<()> {
        if self.bytes.len() + line.len() + 1 > MAX_STREAM_BYTES {
            return Err(McpNxError::Limit("stream artifact bytes".into()));
        }
        self.bytes.extend_from_slice(line.as_bytes());
        self.bytes.push(b'\n');
        self.lines += 1;
        Ok(())
    }

    /// Bytes so far.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Lines so far.
    pub fn lines(&self) -> usize {
        self.lines
    }

    /// SHA-256 of the bytes so far.
    pub fn sha256(&self) -> String {
        sha256_hex(&self.bytes)
    }
}

/// Result of a streaming run.
#[derive(Debug)]
pub struct StreamReport {
    /// The captured stream.
    pub artifact: StreamArtifact,
    /// (1-based line number, line) of the sentinel match that aborted the run.
    pub aborted_at: Option<(usize, String)>,
    /// True when the timeout fired.
    pub timed_out: bool,
    /// Exit code when the process ended by itself.
    pub code: Option<i32>,
}

/// Runs a command, streaming its output lines as they arrive (CAP-300).
///
/// `on_line(n, line)` is called for each line in arrival order, before the command
/// ends. When any `sentinels` regex matches a line, the process group is killed at once.
pub fn run_streaming(
    program: &str,
    args: &[&str],
    env: &[(String, String)],
    sentinels: &[Regex],
    timeout: Duration,
    mut on_line: impl FnMut(usize, &str),
) -> Result<StreamReport> {
    let mut tc = spawn_grouped(program, args, env, true)?;
    let (tx, rx) = mpsc::channel::<String>();
    let mut readers = Vec::new();
    if let Some(out) = tc.child.stdout.take() {
        let tx = tx.clone();
        readers.push(std::thread::spawn(move || {
            for l in BufReader::new(out)
                .lines()
                .map_while(std::result::Result::ok)
            {
                if tx.send(l).is_err() {
                    break;
                }
            }
        }));
    }
    if let Some(err) = tc.child.stderr.take() {
        let tx = tx.clone();
        readers.push(std::thread::spawn(move || {
            for l in BufReader::new(err)
                .lines()
                .map_while(std::result::Result::ok)
            {
                if tx.send(l).is_err() {
                    break;
                }
            }
        }));
    }
    drop(tx);
    let mut art = StreamArtifact::new()?;
    let start = Instant::now();
    let mut aborted_at = None;
    let mut timed_out = false;
    loop {
        let left = timeout.saturating_sub(start.elapsed());
        if left.is_zero() {
            timed_out = true;
            tc.kill_tree();
            break;
        }
        match rx.recv_timeout(left.min(Duration::from_millis(50))) {
            Ok(line) => {
                // SECURITY: cap per-line length before storing (CWE-400).
                let line: String = line.chars().take(64 * 1024).collect();
                if art.append_line(&line).is_err() {
                    tc.kill_tree();
                    break;
                }
                on_line(art.lines(), &line);
                if sentinels.iter().any(|r| r.is_match(&line)) {
                    aborted_at = Some((art.lines(), line));
                    tc.kill_tree();
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let code = if aborted_at.is_none() && !timed_out {
        tc.child.wait().ok().and_then(|s| s.code())
    } else {
        None
    };
    for r in readers {
        let _ = r.join();
    }
    Ok(StreamReport {
        artifact: art,
        aborted_at,
        timed_out,
        code,
    })
}
