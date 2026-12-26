//! File: claude-rust/core/src/spawn.rs
//!
//! Purpose: operating-system helpers for the service supervisor (crate::supervisor): finding a service program,
//! starting it without a shell in its own process group with a scrubbed environment, stopping the whole group,
//! reading a program's version, checking whether a port is taken, and the Linux process facts the orphan check
//! uses (plan section 4.8). Port of claude-electron `src/main/spawn.ts`.
//! Inputs: launch plans from crate::launch (built from the validated settings); the app's own environment
//! (partly untrusted: whatever started the app could set it).
//! Outputs: [`Spawned`] children (a handle plus their line and exit events), absolute program paths, versions.
//! Security:
//!  - Programs start with `Command::new(program).args(..)`: no shell, arguments as a list, never joined into a
//!    command line (CWE-78, STIG APSC-DV-002510).
//!  - Bare names are looked up only in absolute PATH entries; "", "." and relative entries are skipped, so a
//!    program planted in the current folder never runs (CWE-427). An absolute path must be a regular file the
//!    app may execute.
//!  - Children get the app's environment minus `NODE_OPTIONS`, `ELECTRON_*` and inherited `NEXUS_*` (compared
//!    without case on Windows, where variable names are case-insensitive), then exactly the plan's variables,
//!    with the loopback names in `NO_PROXY` (crate::netenv; CWE-15, CWE-454, CWE-668).
//!  - Each child leads its own process group on POSIX, so stop signals reach the helpers it started; on Windows
//!    `CTRL_BREAK_EVENT` asks a Windows service to stop (it runs in its own process group); `taskkill /T /F` ends the
//!    tree when that is not enough (CWE-404). Children get no stdin and no console window.
//!  - Signals for a child go through the task that owns and reaps it, so a signal can never reach a reused PID
//!    after the child was reaped. PIDs 0 and 1 are never signalled (kill(0) and kill(-1) would reach the app's
//!    own group or every process).
//!  - Output is split into bounded lines and sent through a bounded channel, so a chatty service is slowed down
//!    instead of growing memory without end (CWE-400).
//!  - The orphan check reads /proc/<pid>/exe and the start time in /proc/<pid>/stat, and an adopted process is
//!    checked again before every signal, so a reused PID that now belongs to another program is never stopped
//!    (CWE-283).
//!  - The first-run wizard's `--version` check ([`version_output`]) runs only a path the person confirmed, with
//!    that one argument, no shell, only PATH (and SystemRoot on Windows) in its environment, at most 3 seconds
//!    (then it is killed) and 4 KiB of output (CWE-78, CWE-200, CWE-400).
//!
//! Dependencies: tokio (process, net, time, sync), regex, libc on POSIX (kill, access), crate::netenv,
//! crate::service_logs.

use std::ffi::{OsStr, OsString};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use regex::Regex;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::launch::{LaunchEnv, LaunchPlan};
use crate::netenv::{child_env, is_dropped_env};
use crate::service_logs::{LineSplitter, LogStream};

/// How hard to stop a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// Ask it to stop (SIGTERM; `taskkill /T` on Windows).
    Term,
    /// Force it (SIGKILL; `taskkill /T /F` on Windows).
    Kill,
}

impl Signal {
    /// The POSIX name, as logs and tests spell it.
    pub fn as_str(self) -> &'static str {
        match self {
            Signal::Term => "SIGTERM",
            Signal::Kill => "SIGKILL",
        }
    }
}

/// What a running child reports, in order: its output lines, then exactly one `Exit`.
#[derive(Clone, Debug, PartialEq)]
pub enum ChildEvent {
    /// One raw output line (the supervisor cleans and redacts it before anyone sees it).
    Line(LogStream, String),
    /// The process ended: its exit code, or the POSIX name of the signal that ended it.
    Exit {
        code: Option<i32>,
        signal: Option<String>,
    },
}

/// A running service process as the supervisor sees it.
pub trait ChildHandle: Send + Sync {
    /// The process id, when the platform reported one.
    fn pid(&self) -> Option<u32>;
    /// Signals the process and its group. Does nothing once the process has ended.
    fn kill(&self, signal: Signal);
}

/// A started child: its handle and its events.
pub struct Spawned {
    pub handle: Arc<dyn ChildHandle>,
    pub events: mpsc::Receiver<ChildEvent>,
}

/// Starts service processes (the OS in the app, a fake in tests).
pub trait Spawner: Send + Sync {
    /// Starts `program` with the plan's arguments, environment and working folder. Must be called inside a tokio
    /// runtime.
    /// @throws io::Error when the program cannot be started.
    fn spawn(&self, plan: &LaunchPlan, program: &str) -> std::io::Result<Spawned>;
}

/// Events a child may queue before the supervisor reads them; output beyond that waits in the pipe.
const EVENT_QUEUE: usize = 1024;
/// How long the last output lines may take to arrive after a process ended (a helper that inherited the pipes
/// must not hold back the exit).
const DRAIN_AFTER_EXIT: Duration = Duration::from_millis(500);
/// `CREATE_NEW_PROCESS_GROUP`: the service leads its own process group on Windows, so `CTRL_BREAK_EVENT` reaches it
/// (and its children) and nothing else, and a Ctrl+C in the app's console cannot hit it.
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

/// `CREATE_NO_WINDOW`: no console window for service processes on Windows.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// `BELOW_NORMAL_PRIORITY_CLASS`: background service processes (runtime, proxy, gateway) yield CPU to the
/// foreground desktop window (CCR-1, NED-11).
const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;

/// Creation flags for supervised Windows background service processes (CCR-1, NED-11).
pub const fn background_service_creation_flags() -> u32 {
    CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | BELOW_NORMAL_PRIORITY_CLASS
}

/// The environment of a service process (see the header): the app's variables minus the dropped ones, the plan's
/// variables and the merged `NO_PROXY`. Variables whose name or value is not Unicode are passed through
/// unchanged unless their name is dropped.
/// @param windows compare names without case (Windows rules).
pub fn scrub_env(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
    plan_env: &[LaunchEnv],
    windows: bool,
) -> Vec<(OsString, OsString)> {
    let mut text: Vec<(String, String)> = Vec::new();
    let mut opaque: Vec<(OsString, OsString)> = Vec::new();
    for (name, value) in vars {
        let lossy = name.to_string_lossy();
        // SECURITY: on Windows "Node_Options" is the same variable as NODE_OPTIONS, so it is dropped too; the
        // full Unicode upper case is used, as in netenv::child_env (CWE-15, CWE-454, CWE-178). This check also
        // covers names that are not Unicode, which child_env never sees.
        let check = if windows {
            lossy.to_uppercase()
        } else {
            lossy.into_owned()
        };
        if is_dropped_env(&check) {
            continue;
        }
        match (name.into_string(), value.into_string()) {
            // child_env applies the rest of the Windows rules (one NO_PROXY spelling, plan variables win).
            (Ok(n), Ok(v)) => text.push((n, v)),
            (n, v) => opaque.push((
                n.map_or_else(|raw| raw, OsString::from),
                v.map_or_else(|raw| raw, OsString::from),
            )),
        }
    }
    let mut out = opaque;
    out.extend(
        child_env(text, plan_env, windows)
            .into_iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v))),
    );
    out
}

/// Reads one pipe into lines and sends them in order; flushes a last partial line at the end.
async fn pump<R: AsyncRead + Unpin>(
    mut reader: R,
    stream: LogStream,
    tx: mpsc::Sender<ChildEvent>,
) {
    let mut split = LineSplitter::default();
    let mut buf = vec![0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                for line in split.push(&buf[..n]) {
                    if tx.send(ChildEvent::Line(stream, line)).await.is_err() {
                        return;
                    }
                }
            }
        }
    }
    if let Some(line) = split.end() {
        let _ = tx.send(ChildEvent::Line(stream, line)).await;
    }
}

/// The POSIX name of a signal number, as Node.js reports it.
#[cfg(unix)]
pub fn signal_name(sig: i32) -> String {
    let known = [
        (libc::SIGHUP, "SIGHUP"),
        (libc::SIGINT, "SIGINT"),
        (libc::SIGQUIT, "SIGQUIT"),
        (libc::SIGILL, "SIGILL"),
        (libc::SIGTRAP, "SIGTRAP"),
        (libc::SIGABRT, "SIGABRT"),
        (libc::SIGBUS, "SIGBUS"),
        (libc::SIGFPE, "SIGFPE"),
        (libc::SIGKILL, "SIGKILL"),
        (libc::SIGUSR1, "SIGUSR1"),
        (libc::SIGSEGV, "SIGSEGV"),
        (libc::SIGUSR2, "SIGUSR2"),
        (libc::SIGPIPE, "SIGPIPE"),
        (libc::SIGALRM, "SIGALRM"),
        (libc::SIGTERM, "SIGTERM"),
        (libc::SIGXCPU, "SIGXCPU"),
        (libc::SIGXFSZ, "SIGXFSZ"),
        (libc::SIGSYS, "SIGSYS"),
    ];
    known
        .iter()
        .find(|(n, _)| *n == sig)
        .map(|(_, name)| (*name).to_string())
        .unwrap_or_else(|| format!("signal {sig}"))
}

fn exit_parts(status: std::io::Result<std::process::ExitStatus>) -> (Option<i32>, Option<String>) {
    let Ok(status) = status else {
        return (None, None);
    };
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return (None, Some(signal_name(sig)));
        }
    }
    (status.code(), None)
}

/// Sends `signal` to a process tree: the POSIX process group (or the single process when `group` is false); on
/// Windows `Term` is `CTRL_BREAK_EVENT` to the service's process group (a console process refuses a plain
/// `taskkill /T`), falling back to `taskkill /T` when the event cannot be sent, and `Kill` is `taskkill /T /F`.
/// @returns false when the signal could not be sent (the caller may fall back to the single process).
pub fn kill_tree(pid: u32, signal: Signal, group: bool) -> bool {
    #[cfg(unix)]
    {
        // SECURITY: never 0 or 1: kill(0)/kill(-1) would reach the app's own group or every process.
        let Ok(pid) = i32::try_from(pid) else {
            return false;
        };
        if pid <= 1 {
            return false;
        }
        let sig = match signal {
            Signal::Term => libc::SIGTERM,
            Signal::Kill => libc::SIGKILL,
        };
        let target = if group { -pid } else { pid };
        // SAFETY: kill(2) takes two integers and touches no memory of this process.
        unsafe { libc::kill(target, sig) == 0 }
    }
    #[cfg(windows)]
    {
        // SECURITY: a graceful stop lets the service close its sockets and files (CWE-404); only an own-group
        // child (group == true, started by this app) is ever sent the event, never an unrelated process.
        if signal == Signal::Term && group && windows_ctrl::send_break(pid) {
            return true;
        }
        let root = std::env::var_os("SystemRoot")
            .filter(|r| Path::new(r).is_absolute())
            .unwrap_or_else(|| OsString::from("C:\\Windows"));
        let mut cmd =
            std::process::Command::new(Path::new(&root).join("System32").join("taskkill.exe"));
        // SECURITY: the system taskkill by absolute path, arguments as a list, no shell (CWE-78, CWE-427).
        cmd.args(["/PID", &pid.to_string(), "/T"]);
        if signal == Signal::Kill {
            cmd.arg("/F");
        }
        use std::os::windows::process::CommandExt;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        cmd.spawn().is_ok()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (pid, signal, group);
        false
    }
}

/// Windows console control events (the graceful stop of a service).
#[cfg(windows)]
mod windows_ctrl {
    use std::sync::Mutex;
    use windows_sys::Win32::System::Console::{
        AttachConsole, FreeConsole, GenerateConsoleCtrlEvent, SetConsoleCtrlHandler,
        CTRL_BREAK_EVENT,
    };

    /// Attach/detach is per process, so two stops at once must not interleave.
    static CONSOLE: Mutex<()> = Mutex::new(());

    /// Sends CTRL_BREAK_EVENT to the process group led by `pid` (a service started with CREATE_NEW_PROCESS_GROUP).
    /// A GUI app has no console, so it briefly attaches to the service's hidden one; the app ignores the event
    /// itself while attached. Returns false when it could not (for example the app already has a console of its
    /// own, as in a dev run from a terminal), and the caller falls back to `taskkill`.
    /// SECURITY: `pid` is only ever a child this app started (the caller re-checks identity for adopted ones),
    /// and the event goes to that child's group alone (CWE-283).
    pub fn send_break(pid: u32) -> bool {
        let _guard = CONSOLE.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: plain Win32 calls with integer arguments; no memory of this process is touched. The handler
        // is set to "ignore" (NULL, TRUE) while attached so the event does not stop the app itself, then undone.
        unsafe {
            if AttachConsole(pid) == 0 {
                return false;
            }
            SetConsoleCtrlHandler(None, 1);
            let sent = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) != 0;
            FreeConsole();
            SetConsoleCtrlHandler(None, 0);
            sent
        }
    }
}

/// SHP-8: ties a program this process just started to this process, so it cannot outlive it (see `windows_proc`;
/// CWE-404). False when that was not possible.
#[cfg(windows)]
pub(crate) fn assign_to_job(pid: u32) -> bool {
    windows_proc::assign_to_job(pid)
}

/// Windows process helpers: the app's Job Object (children die with the app) and process identity.
#[cfg(windows)]
mod windows_proc {
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, WAIT_TIMEOUT};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE,
    };

    /// The app's one Job Object, created on first use and never closed by the app: Windows closes the handle when
    /// the app ends for any reason (quit, crash, kill), and `KILL_ON_JOB_CLOSE` then ends every process in it.
    /// Stored as an integer because a raw handle is not `Sync`; 0 means "could not be created".
    static JOB: OnceLock<usize> = OnceLock::new();

    fn job() -> Option<HANDLE> {
        let h = *JOB.get_or_init(|| {
            // SAFETY: plain Win32 calls; the limit structure is zeroed, then one flag set, and passed with its size.
            unsafe {
                let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if job.is_null() {
                    return 0;
                }
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if ok == 0 {
                    CloseHandle(job);
                    return 0;
                }
                job as usize
            }
        });
        (h != 0).then_some(h as HANDLE)
    }

    /// Puts the child `pid` (started by this app) into the app's Job Object, so it cannot outlive the app.
    /// Returns false when that was not possible (the child then behaves as before: only a normal quit stops it).
    /// SECURITY: only children this app just started are assigned; the job only ever kills its own members
    /// (CWE-404: no orphaned services keeping ports and files after a crash).
    pub fn assign_to_job(pid: u32) -> bool {
        let Some(job) = job() else { return false };
        // SAFETY: plain Win32 calls; the process handle is closed on every path.
        unsafe {
            let p = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if p.is_null() {
                return false;
            }
            let ok = AssignProcessToJobObject(job, p) != 0;
            CloseHandle(p);
            ok
        }
    }

    /// True when the process exists and has not ended.
    pub fn alive(pid: u32) -> bool {
        if pid <= 4 {
            return false;
        }
        // SAFETY: plain Win32 calls; the handle is closed on every path.
        unsafe {
            let p = OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            );
            if p.is_null() {
                return false;
            }
            let running = WaitForSingleObject(p, 0) == WAIT_TIMEOUT;
            CloseHandle(p);
            running
        }
    }

    /// (full program path, creation time as decimal text) of `pid`, or None (a process of another user, a gone
    /// one, PID 0 to 4). Both together tell a process from a later one that reuses its PID.
    pub fn identity(pid: u32) -> Option<(String, String)> {
        if pid <= 4 {
            return None;
        }
        // SAFETY: plain Win32 calls; buffers are sized as passed; the handle is closed on every path.
        unsafe {
            let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if p.is_null() {
                return None;
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let named = QueryFullProcessImageNameW(p, 0, buf.as_mut_ptr(), &mut len) != 0;
            let zero = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let (mut created, mut a, mut b, mut c) = (zero, zero, zero, zero);
            let timed = GetProcessTimes(p, &mut created, &mut a, &mut b, &mut c) != 0;
            CloseHandle(p);
            if !named || !timed {
                return None;
            }
            let exe = String::from_utf16_lossy(&buf[..len as usize]);
            let ticks =
                (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
            Some((exe, ticks.to_string()))
        }
    }
}

/// A child this app started; signals go to the task that owns and reaps it.
struct OsChild {
    pid: Option<u32>,
    signals: mpsc::UnboundedSender<Signal>,
}

impl ChildHandle for OsChild {
    fn pid(&self) -> Option<u32> {
        self.pid
    }

    fn kill(&self, signal: Signal) {
        // After the owner task has reaped the child, its receiver is gone and this does nothing.
        let _ = self.signals.send(signal);
    }
}

/// Starts services as ordinary child processes.
#[derive(Default)]
pub struct OsSpawner;

impl Spawner for OsSpawner {
    fn spawn(&self, plan: &LaunchPlan, program: &str) -> std::io::Result<Spawned> {
        let mut cmd = Command::new(program);
        cmd.args(&plan.args)
            .current_dir(&plan.cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(false);
        // SECURITY: the child sees exactly the scrubbed environment (CWE-15, CWE-454, CWE-668).
        cmd.env_clear();
        for (k, v) in scrub_env(std::env::vars_os(), &plan.env, cfg!(windows)) {
            cmd.env(k, v);
        }
        // Own process group and lowered scheduling priority on POSIX (CCR-1, NED-11); below-normal priority and
        // no console window on Windows.
        #[cfg(unix)]
        {
            cmd.process_group(0);
            // SAFETY: `libc::nice` is async-signal-safe in pre_exec; best-effort priority lowering.
            unsafe {
                cmd.pre_exec(|| {
                    libc::nice(10);
                    Ok(())
                });
            }
        }
        #[cfg(windows)]
        cmd.creation_flags(background_service_creation_flags());
        let mut child = cmd.spawn()?;
        let pid = child.id();
        // SECURITY: on Windows the child joins the app's Job Object (kill-on-close), so a crashed or killed app
        // cannot leave services running with their ports and files (CWE-404). Best effort: when it fails the
        // child is still stopped by a normal quit.
        #[cfg(windows)]
        if let Some(p) = pid {
            let _ = windows_proc::assign_to_job(p);
        }
        let group = true;
        let (tx, events) = mpsc::channel(EVENT_QUEUE);
        let (signals, mut signal_rx) = mpsc::unbounded_channel::<Signal>();
        let out = child
            .stdout
            .take()
            .map(|r| tokio::spawn(pump(r, LogStream::Stdout, tx.clone())));
        let err = child
            .stderr
            .take()
            .map(|r| tokio::spawn(pump(r, LogStream::Stderr, tx.clone())));
        tokio::spawn(async move {
            let status = loop {
                tokio::select! {
                    status = child.wait() => break status,
                    Some(signal) = signal_rx.recv() => {
                        // SECURITY: the child is not reaped yet (this task reaps it), so `pid` is still ours.
                        let sent = pid.is_some_and(|p| kill_tree(p, signal, group));
                        if !sent && signal == Signal::Kill {
                            let _ = child.start_kill();
                        } else if !sent {
                            if let Some(p) = pid {
                                kill_tree(p, signal, false);
                            }
                        }
                    }
                }
            };
            drop(signal_rx);
            let readers: Vec<_> = out.into_iter().chain(err).collect();
            let aborts: Vec<_> = readers.iter().map(|r| r.abort_handle()).collect();
            let drain = async {
                for r in readers {
                    let _ = r.await;
                }
            };
            if tokio::time::timeout(DRAIN_AFTER_EXIT, drain).await.is_err() {
                aborts.iter().for_each(|a| a.abort());
            }
            let (code, signal) = exit_parts(status);
            let _ = tx.send(ChildEvent::Exit { code, signal }).await;
        });
        Ok(Spawned {
            handle: Arc::new(OsChild { pid, signals }),
            events,
        })
    }
}

/// The executable and kernel start time of a process (Linux), used to recognise this app's own children.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcIdentity {
    pub exe: String,
    pub start_ticks: String,
}

/// Linux and Windows: the identity of `pid`, or None (other platforms, PID 0/1, a process of another user, a gone one).
pub fn proc_identity(pid: u32) -> Option<ProcIdentity> {
    #[cfg(target_os = "linux")]
    {
        if pid <= 1 {
            return None;
        }
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        let stat = crate::fsutil::read_text_capped(Path::new(&format!("/proc/{pid}/stat")), 4096)
            .ok()??;
        // Field 22 (starttime) comes after the parenthesised command name, which may itself contain spaces.
        let rest = stat.get(stat.rfind(')')? + 2..)?;
        let start = rest
            .split(' ')
            .nth(19)
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))?;
        Some(ProcIdentity {
            exe: exe.to_string_lossy().into_owned(),
            start_ticks: start.to_string(),
        })
    }
    #[cfg(windows)]
    {
        windows_proc::identity(pid).map(|(exe, start_ticks)| ProcIdentity { exe, start_ticks })
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = pid;
        None
    }
}

/// True when a process with this PID exists (POSIX; a process of another user counts as existing).
pub fn pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        let Ok(pid) = i32::try_from(pid) else {
            return false;
        };
        if pid <= 1 {
            return false;
        }
        // SAFETY: kill(2) with signal 0 only checks that the process exists; it takes integers only.
        let rc = unsafe { libc::kill(pid, 0) };
        rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        windows_proc::alive(pid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

/// A service left running by the previous session and matched by the orphan check.
struct AdoptedChild {
    pid: u32,
    identity: ProcIdentity,
}

impl ChildHandle for AdoptedChild {
    fn pid(&self) -> Option<u32> {
        Some(self.pid)
    }

    fn kill(&self, signal: Signal) {
        // SECURITY: the PID is checked again right before the signal, so a process that ended and whose PID was
        // reused by another program is never signalled (CWE-283).
        if proc_identity(self.pid).as_ref() == Some(&self.identity) {
            kill_tree(self.pid, signal, true);
        }
    }
}

/// Watches an adopted process: reports its end (no output; its pipes belonged to the last session).
/// @param poll how often to look (500 ms in the app).
pub fn adopted_child(pid: u32, identity: ProcIdentity, poll: Duration) -> Spawned {
    let (tx, events) = mpsc::channel(1);
    let watched = identity.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(poll).await;
            if !pid_alive(pid) || proc_identity(pid).as_ref() != Some(&watched) {
                let _ = tx
                    .send(ChildEvent::Exit {
                        code: None,
                        signal: None,
                    })
                    .await;
                return;
            }
            if tx.is_closed() {
                return;
            }
        }
    });
    Spawned {
        handle: Arc::new(AdoptedChild { pid, identity }),
        events,
    }
}

fn can_execute(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `c` is a valid NUL-terminated path that access(2) only reads.
        unsafe { libc::access(c.as_ptr(), libc::X_OK) == 0 }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        true
    }
}

/// True when `path` is a regular file the app may run: any regular file on Windows (where `.exe` decides), one
/// with an execute permission for this user on POSIX. Links are followed: `/usr/local/bin` often holds links.
pub fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|m| m.is_file())
        .unwrap_or(false)
        && can_execute(path)
}

/// Resolves a configured program to an absolute path.
/// @param name a bare program name (looked up in `extra_dirs`, then PATH) or an absolute path.
/// @param extra_dirs folders searched before PATH (the app's bundled `bin/` folder in packaged builds).
/// @param path_env the PATH value to search (None: no PATH search).
/// @returns the absolute path of an executable regular file, or None.
pub fn resolve_program(
    name: &str,
    extra_dirs: &[PathBuf],
    path_env: Option<&OsStr>,
) -> Option<PathBuf> {
    let as_path = Path::new(name);
    if as_path.is_absolute() {
        return is_executable_file(as_path).then(|| as_path.to_path_buf());
    }
    // SECURITY: a bare name never contains a separator (the settings validator enforces this); refuse anyway.
    if name.contains(['/', '\\']) || name.is_empty() {
        return None;
    }
    let exts: &[&str] = if cfg!(windows) { &["", ".exe"] } else { &[""] };
    let from_path: Vec<PathBuf> = path_env
        .map(|p| std::env::split_paths(p).collect())
        .unwrap_or_default();
    // SECURITY: only absolute search folders; "" and "." would mean the current folder (CWE-427).
    for dir in extra_dirs
        .iter()
        .chain(from_path.iter())
        .filter(|d| !d.as_os_str().is_empty() && d.is_absolute())
    {
        for ext in exts {
            let candidate = dir.join(format!("{name}{ext}"));
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

static VERSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)").expect("static pattern"));
const VERSION_TIMEOUT: Duration = Duration::from_secs(3);
const VERSION_MAX_BYTES: u64 = 4096;

/// Runs `<program> --version` (3 s, 4 KiB of output, only PATH in its environment, plus SystemRoot on Windows) and
/// returns the first x.y.z.
pub async fn program_version(program: &Path) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.arg("--version")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default());
    // Without SystemRoot many Windows programs cannot start, and the version would stay unknown (see version_output).
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", root);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd.spawn().ok()?;
    let mut out = child.stdout.take()?;
    let work = async {
        let mut buf = Vec::new();
        // SECURITY: bounded read; more than 4 KiB counts as a failure, as in Node's maxBuffer (CWE-400).
        (&mut out)
            .take(VERSION_MAX_BYTES + 1)
            .read_to_end(&mut buf)
            .await
            .ok()?;
        if buf.len() as u64 > VERSION_MAX_BYTES {
            return None;
        }
        child.wait().await.ok()?.success().then_some(buf)
    };
    // A program that does not answer in time is killed when `child` is dropped (kill_on_drop).
    let buf = tokio::time::timeout(VERSION_TIMEOUT, work).await.ok()??;
    VERSION
        .captures(&String::from_utf8_lossy(&buf))
        .map(|c| c[1].to_string())
}

/// Time limit of the first-run wizard's `--version` check.
pub const VERSION_CHECK_TIMEOUT: Duration = Duration::from_secs(3);

/// Runs `<program> --version` for the first-run wizard and returns what it printed (bridge `setup.checkProgram`).
/// Port of claude-electron `versionOutput`, with the same messages.
/// @param program an absolute path the person confirmed in the native dialog (or the app's own bundled copy).
/// @returns the program's standard output (invalid UTF-8 replaced), or a plain-English reason when it could not
///          run, ran too long, printed too much or ended with an error.
/// Security: no shell and one fixed argument (CWE-78); the environment holds only PATH, plus SystemRoot on Windows
/// (without it many Windows programs cannot start), so no key or token of the app's environment reaches a program
/// that is not known yet (CWE-200, CWE-526); 3 s, then the program is killed (it cannot ignore that), and 4 KiB of
/// output (CWE-400). Standard error is discarded.
pub async fn version_output(program: &Path) -> Result<String, String> {
    const COULD_NOT_RUN: &str =
        "That program could not be run. Check that it is built for this computer.";
    let mut cmd = Command::new(program);
    cmd.arg("--version")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default());
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", root);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd.spawn().map_err(|_| COULD_NOT_RUN.to_string())?;
    let mut out = child
        .stdout
        .take()
        .ok_or_else(|| COULD_NOT_RUN.to_string())?;
    let work = async {
        let mut buf = Vec::new();
        // SECURITY: bounded read; more than 4 KiB counts as a failure, as Node's maxBuffer does (CWE-400).
        let _ = (&mut out)
            .take(VERSION_MAX_BYTES + 1)
            .read_to_end(&mut buf)
            .await;
        if buf.len() as u64 > VERSION_MAX_BYTES {
            return Err("That program printed far more than a version, so it is probably not a NEXUS program.".to_string());
        }
        let status = child.wait().await.map_err(|_| COULD_NOT_RUN.to_string())?;
        if status.success() {
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
        if let Some(code) = status.code() {
            return Err(format!(
                "That program ended with exit code {code} instead of printing its version."
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            if let Some(sig) = status.signal() {
                return Err(format!(
                    "That program was stopped by {} instead of printing its version.",
                    signal_name(sig)
                ));
            }
        }
        Err(COULD_NOT_RUN.to_string())
    };
    // A program that does not answer in time is killed when `child` is dropped (kill_on_drop); a helper it started
    // that keeps the output open cannot hold the answer up, because the limit covers the whole read.
    match tokio::time::timeout(VERSION_CHECK_TIMEOUT, work).await {
        Ok(result) => result,
        Err(_) => Err("That program did not answer within 3 seconds.".to_string()),
    }
}

/// True when something accepts TCP connections on 127.0.0.1:`port` within 500 ms.
pub async fn port_in_use(port: u16) -> bool {
    let connect = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port));
    matches!(
        tokio::time::timeout(Duration::from_millis(500), connect).await,
        Ok(Ok(_))
    )
}

/// Opens an allow-listed https link in the person's default browser: `open` on macOS, `xdg-open` on other POSIX
/// systems, the URL protocol handler through `rundll32` on Windows. No shell is involved; the link is one argument.
/// Precondition: the caller checked the link with crate::links::is_allowed_external; it is checked again here.
/// Must be called inside a tokio runtime (the helper process is reaped in the background).
/// @throws io::Error when the link is refused or no opener can be started.
pub fn open_in_browser(url: &str) -> std::io::Result<()> {
    // SECURITY: defence in depth; only https links to the allow-listed hosts ever reach a helper (CWE-601, CWE-88).
    if !crate::links::is_allowed_external(url) || url.starts_with('-') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refused link",
        ));
    }
    launch_browser(url)
}

/// Opens a connector's OAuth sign-in page (crate::mcp_oauth). Unlike [`open_in_browser`] the host is not on the
/// fixed allow-list: it is the authorization server the connector named, which the person approved in a native
/// dialog that showed the host. Precondition: the caller built `url` from checked metadata.
/// @throws io::Error when the link is not https, has credentials, or no opener can be started.
pub fn open_sign_in_page(url: &str) -> std::io::Result<()> {
    // SECURITY: https only, no credentials, cannot be read as an option by the helper (CWE-88, CWE-319).
    let ok = url::Url::parse(url)
        .map(|u| {
            u.scheme() == "https"
                && u.username().is_empty()
                && u.password().is_none()
                && u.host_str().is_some()
        })
        .unwrap_or(false);
    if !ok || url.starts_with('-') || url.chars().any(char::is_control) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refused link",
        ));
    }
    launch_browser(url)
}

/// Starts the system's URL opener with one argument (no shell).
fn launch_browser(url: &str) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    let (program, args): (PathBuf, Vec<&str>) = (PathBuf::from("/usr/bin/open"), vec![url]);
    #[cfg(windows)]
    let (program, args): (PathBuf, Vec<&str>) = {
        let root = std::env::var_os("SystemRoot")
            .filter(|r| Path::new(r).is_absolute())
            .unwrap_or_else(|| OsString::from("C:\\Windows"));
        (
            Path::new(&root).join("System32").join("rundll32.exe"),
            vec!["url.dll,FileProtocolHandler", url],
        )
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let (program, args): (PathBuf, Vec<&str>) = (
        resolve_program("xdg-open", &[], std::env::var_os("PATH").as_deref()).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "xdg-open is not installed")
        })?,
        vec![url],
    );
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // The browser does not need the variables services must not see either.
    for (name, _) in std::env::vars_os() {
        if is_dropped_env(&name.to_string_lossy()) {
            cmd.env_remove(&name);
        }
    }
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    // Dropping the child without waiting is fine: tokio reaps it in the background.
    cmd.spawn().map(drop)
}

/// A scripted child for supervisor and app tests.
#[cfg(test)]
pub(crate) mod testspawn {
    use super::*;
    use std::sync::Mutex;

    /// One fake child: records signals, and the test makes it print lines or exit.
    pub struct FakeChild {
        pub pid: u32,
        pub program: String,
        pub plan: LaunchPlan,
        pub signals: Mutex<Vec<Signal>>,
        pub die_on_term: bool,
        tx: Mutex<Option<mpsc::Sender<ChildEvent>>>,
    }

    impl FakeChild {
        /// Queues an output line.
        pub fn line(&self, stream: LogStream, text: &str) {
            if let Some(tx) = self.tx.lock().unwrap().as_ref() {
                let _ = tx.try_send(ChildEvent::Line(stream, text.to_string()));
            }
        }

        /// Ends the process with an exit code (once).
        pub fn exit(&self, code: Option<i32>, signal: Option<&str>) {
            if let Some(tx) = self.tx.lock().unwrap().take() {
                let _ = tx.try_send(ChildEvent::Exit {
                    code,
                    signal: signal.map(str::to_string),
                });
            }
        }
    }

    struct Handle(Arc<FakeChild>);

    impl ChildHandle for Handle {
        fn pid(&self) -> Option<u32> {
            Some(self.0.pid)
        }

        fn kill(&self, signal: Signal) {
            if self.0.tx.lock().unwrap().is_none() {
                return;
            }
            self.0.signals.lock().unwrap().push(signal);
            if signal == Signal::Kill || self.0.die_on_term {
                self.0.exit(None, Some(signal.as_str()));
            }
        }
    }

    /// Hands out fake children and remembers them.
    pub struct FakeSpawner {
        pub die_on_term: bool,
        pub children: Mutex<Vec<Arc<FakeChild>>>,
        pub fail: Mutex<bool>,
    }

    impl FakeSpawner {
        pub fn new(die_on_term: bool) -> Arc<Self> {
            Arc::new(FakeSpawner {
                die_on_term,
                children: Mutex::new(vec![]),
                fail: Mutex::new(false),
            })
        }

        pub fn last(&self) -> Arc<FakeChild> {
            self.children
                .lock()
                .unwrap()
                .last()
                .cloned()
                .expect("a child was started")
        }

        pub fn count(&self) -> usize {
            self.children.lock().unwrap().len()
        }
    }

    impl Spawner for FakeSpawner {
        fn spawn(&self, plan: &LaunchPlan, program: &str) -> std::io::Result<Spawned> {
            if *self.fail.lock().unwrap() {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            }
            let (tx, events) = mpsc::channel(64);
            let mut children = self.children.lock().unwrap();
            let child = Arc::new(FakeChild {
                pid: 1000 + children.len() as u32,
                program: program.to_string(),
                plan: plan.clone(),
                signals: Mutex::new(vec![]),
                die_on_term: self.die_on_term,
                tx: Mutex::new(Some(tx)),
            });
            children.push(child.clone());
            Ok(Spawned {
                handle: Arc::new(Handle(child)),
                events,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Used only by the POSIX-only tests below; on Windows the import would be unused (clippy -D warnings).
    #[cfg(unix)]
    use crate::fsutil::test_dir;

    fn os(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect()
    }

    fn find<'a>(env: &'a [(OsString, OsString)], name: &str) -> Option<&'a OsStr> {
        env.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_os_str())
    }

    #[test]
    fn scrubs_the_environment_on_each_platform() {
        let plan = vec![LaunchEnv {
            name: "NEXUS_DB_PATH".into(),
            value: "/data/db".into(),
            secret: false,
        }];
        let base = os(&[
            ("PATH", "/usr/bin"),
            ("NODE_OPTIONS", "--require /tmp/evil.js"),
            ("Node_Options", "-r x"),
            ("NEXUS_PROXY_HOST", "0.0.0.0"),
            ("No_Proxy", "corp.example"),
        ]);
        let unix = scrub_env(base.clone(), &plan, false);
        assert_eq!(find(&unix, "NODE_OPTIONS"), None);
        assert_eq!(
            find(&unix, "Node_Options"),
            Some(OsStr::new("-r x")),
            "POSIX names are case-sensitive"
        );
        assert_eq!(find(&unix, "NEXUS_PROXY_HOST"), None);
        assert_eq!(find(&unix, "NEXUS_DB_PATH"), Some(OsStr::new("/data/db")));
        assert_eq!(
            find(&unix, "NO_PROXY"),
            Some(OsStr::new("127.0.0.1,localhost,::1"))
        );
        let win = scrub_env(base, &plan, true);
        assert_eq!(
            find(&win, "Node_Options"),
            None,
            "Windows names are case-insensitive"
        );
        assert_eq!(
            find(&win, "NO_PROXY"),
            Some(OsStr::new("corp.example,127.0.0.1,localhost,::1"))
        );
        assert_eq!(find(&win, "No_Proxy"), None);
    }

    /// Unix only: the names are built from raw bytes. No Windows test covers this yet.
    #[cfg(unix)]
    #[test]
    fn keeps_non_unicode_variables() {
        use std::os::unix::ffi::OsStringExt;
        let odd = OsString::from_vec(vec![0x66, 0xff]);
        let env = scrub_env(
            vec![
                (OsString::from("ODD"), odd.clone()),
                (OsString::from_vec(b"NEXUS_\xff".to_vec()), odd.clone()),
            ],
            &[],
            false,
        );
        assert_eq!(find(&env, "ODD"), Some(odd.as_os_str()));
        assert_eq!(
            env.len(),
            3,
            "ODD plus both NO_PROXY spellings; the NEXUS_ name is dropped"
        );
    }

    /// Unix only: the search list uses `:` and programs are known by their execute permission. No Windows test covers
    /// this yet.
    #[cfg(unix)]
    #[test]
    fn finds_programs_only_in_absolute_path_entries() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir("spawn-resolve");
        let good = dir.join("bin");
        std::fs::create_dir_all(&good).unwrap();
        let exe = good.join("nexus-proxy");
        crate::fsutil::test_script(&exe, "#!/bin/sh\n");
        let path = format!("rel:.::{}", good.display());
        assert_eq!(
            resolve_program("nexus-proxy", &[], Some(OsStr::new(&path))),
            Some(exe.clone())
        );
        assert_eq!(
            resolve_program("nexus-proxy", &[], Some(OsStr::new("rel:."))),
            None,
            "relative entries are skipped"
        );
        assert_eq!(
            resolve_program("../bin/nexus-proxy", &[], Some(OsStr::new(&path))),
            None
        );
        let plain = good.join("not-exec");
        std::fs::write(&plain, "x").unwrap();
        std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            resolve_program(plain.to_str().unwrap(), &[], None),
            None,
            "an absolute path must be executable"
        );
        assert_eq!(
            resolve_program(good.to_str().unwrap(), &[], None),
            None,
            "a folder is not a program"
        );
        assert_eq!(resolve_program(exe.to_str().unwrap(), &[], None), Some(exe));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn windows_identity_and_liveness_of_this_process() {
        let me = std::process::id();
        let id = proc_identity(me).expect("own process");
        assert!(id.exe.to_lowercase().ends_with(".exe"), "{}", id.exe);
        assert!(id.start_ticks.bytes().all(|b| b.is_ascii_digit()) && !id.start_ticks.is_empty());
        assert_eq!(proc_identity(me), Some(id), "stable for the same process");
        assert!(pid_alive(me));
        assert_eq!(proc_identity(0), None, "PID 0 is never matched");
        assert!(!pid_alive(4), "the System process is never ours");
    }

    /// Unix only: process groups and signals. No Windows test starts a program and stops its process tree yet.
    #[cfg(unix)]
    #[tokio::test]
    async fn runs_a_real_child_and_stops_its_group() {
        let dir = test_dir("spawn-real");
        let sh = resolve_program("sh", &[], std::env::var_os("PATH").as_deref())
            .expect("sh is installed");
        let plan = |args: &[&str]| LaunchPlan {
            service: crate::config::ServiceKind::Proxy,
            program: "sh".into(),
            args: args.iter().map(|s| s.to_string()).collect(),
            env: vec![LaunchEnv {
                name: "NEXUS_TEST_VALUE".into(),
                value: "from-plan".into(),
                secret: false,
            }],
            cwd: dir.to_string_lossy().into_owned(),
            port: 1,
            health_url: String::new(),
        };
        // Output lines arrive in order, split across chunks, then the exit code.
        let mut s = OsSpawner
            .spawn(
                &plan(&[
                    "-c",
                    "printf 'one\\ntwo'; echo \"$NEXUS_TEST_VALUE\" >&2; exit 3",
                ]),
                sh.to_str().unwrap(),
            )
            .unwrap();
        let mut got = vec![];
        while let Some(e) = s.events.recv().await {
            got.push(e);
        }
        assert!(got.contains(&ChildEvent::Line(LogStream::Stdout, "one".into())));
        assert!(got.contains(&ChildEvent::Line(LogStream::Stdout, "two".into())));
        assert!(got.contains(&ChildEvent::Line(LogStream::Stderr, "from-plan".into())));
        assert_eq!(
            got.last(),
            Some(&ChildEvent::Exit {
                code: Some(3),
                signal: None
            })
        );
        // SIGTERM to the group ends the child and the helper it started (its PID is the first output line).
        let mut s = OsSpawner
            .spawn(
                &plan(&["-c", "sleep 30 & echo $!; sleep 30; wait"]),
                sh.to_str().unwrap(),
            )
            .unwrap();
        let pid = s.handle.pid().unwrap();
        let helper: u32 = match s.events.recv().await {
            Some(ChildEvent::Line(LogStream::Stdout, line)) => line.trim().parse().unwrap(),
            other => panic!("expected the helper's PID, got {other:?}"),
        };
        assert!(pid_alive(helper));
        // The PID line is printed right after sh forks the helper, possibly before the helper has exec'd `sleep`.
        // Signalling inside that fork-to-exec window is not what a stop of a running service looks like, and on
        // the CI runner it left the helper alive (the job reaped an orphan `sleep` at its end). Wait until the
        // helper really runs `sleep` (Linux: /proc/<pid>/exe), at most 2 s, so the test checks the group stop.
        #[cfg(target_os = "linux")]
        {
            let mut waited = 0;
            while waited < 2000
                && !proc_identity(helper).is_some_and(|id| id.exe.ends_with("sleep"))
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
                waited += 10;
            }
        }
        s.handle.kill(Signal::Term);
        let mut last = None;
        while let Some(e) = s.events.recv().await {
            last = Some(e);
        }
        assert_eq!(
            last,
            Some(ChildEvent::Exit {
                code: None,
                signal: Some("SIGTERM".into())
            })
        );
        assert!(!pid_alive(pid));
        // The helper is reparented once it ends; a zombie waiting for its new parent counts as ended (some
        // containers have no init that reaps orphans).
        let ended = |p: u32| {
            !pid_alive(p)
                || std::fs::read_to_string(format!("/proc/{p}/stat"))
                    .is_ok_and(|st| st.rfind(')').and_then(|i| st.get(i + 2..i + 3)) == Some("Z"))
        };
        let mut waited = 0;
        while !ended(helper) && waited < 2000 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            waited += 20;
        }
        // On failure, show the helper's state and signal masks so the cause is visible in the CI log.
        let status_of = |p: u32| {
            std::fs::read_to_string(format!("/proc/{p}/status"))
                .map(|st| {
                    st.lines()
                        .filter(|l| {
                            [
                                "Name:", "State:", "PPid:", "SigPnd:", "ShdPnd:", "SigBlk:",
                                "SigIgn:",
                            ]
                            .iter()
                            .any(|k| l.starts_with(k))
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .unwrap_or_default()
        };
        assert!(
            ended(helper),
            "the group signal reached the helper ({})",
            status_of(helper)
        );
        s.handle.kill(Signal::Kill); // after the end: does nothing
        assert!(
            !kill_tree(0, Signal::Term, true) && !kill_tree(1, Signal::Kill, false),
            "never PID 0 or 1"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn identifies_processes_by_program_and_start_time() {
        let me = proc_identity(std::process::id()).expect("own process");
        assert!(me.exe.starts_with('/'));
        assert!(!me.start_ticks.is_empty());
        assert_eq!(proc_identity(1).map(|_| ()), None, "PID 1 is never matched");
        assert!(pid_alive(std::process::id()));
        assert_eq!(signal_name(libc::SIGKILL), "SIGKILL");
    }

    #[tokio::test]
    async fn checks_ports_and_versions() {
        // The port is held by this test the whole time: first only bound (nothing accepts, so it is not in use),
        // then listening. Closing a listener and asking again would let another test, running at the same time,
        // be given the freed port in between.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let port = socket.local_addr().unwrap().port();
        assert!(!port_in_use(port).await);
        let _listener = socket.listen(8).unwrap();
        assert!(port_in_use(port).await);
        assert_eq!(
            program_version(Path::new("/nonexistent/program")).await,
            None
        );
        #[cfg(unix)]
        {
            let dir = test_dir("spawn-version");
            let script = dir.join("tool");
            crate::fsutil::test_script(
                &script,
                "#!/bin/sh\necho \"tool version 2.9.0-rc.1 (build x)\"\n",
            );
            assert_eq!(
                program_version(&script).await.as_deref(),
                Some("2.9.0-rc.1")
            );
            crate::fsutil::test_script(
                &script,
                "#!/bin/sh\nhead -c 5000 /dev/zero | tr '\\0' 'x'; echo 1.2.3\n",
            );
            assert_eq!(
                program_version(&script).await,
                None,
                "more than 4 KiB of output is refused"
            );
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Unix only: the stand-in program is a shell script. No Windows test covers this yet.
    #[cfg(unix)]
    #[tokio::test]
    async fn the_wizards_version_check_passes_no_secrets_and_is_bounded() {
        let dir = test_dir("spawn-version-output");
        let script = |name: &str, body: &str| {
            let path = dir.join(name);
            crate::fsutil::test_script(&path, &format!("#!/bin/sh\n{body}\n"));
            path
        };
        // SECURITY: the app's environment (keys, tokens) never reaches a program that is not known yet (CWE-526):
        // apart from PATH, only what the shell itself sets may appear. (The test reads the app's environment
        // instead of changing it, because other tests run at the same time.)
        let out = version_output(&script("ok", "echo \"nexus-proxy 0.1.0\"; env"))
            .await
            .unwrap();
        assert!(out.starts_with("nexus-proxy 0.1.0\n"));
        let names: Vec<&str> = out
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once('=').map(|(k, _)| k))
            .collect();
        assert!(names.contains(&"PATH"));
        for name in &names {
            assert!(
                ["PATH", "PWD", "OLDPWD", "SHLVL", "_"].contains(name),
                "{name} reached the program"
            );
        }
        assert_eq!(
            version_output(&script("exit2", "exit 2")).await,
            Err("That program ended with exit code 2 instead of printing its version.".into())
        );
        assert_eq!(
            version_output(&script("chatty", "head -c 5000 /dev/zero | tr '\\0' 'x'")).await,
            Err("That program printed far more than a version, so it is probably not a NEXUS program.".into())
        );
        let plain = dir.join("plain");
        std::fs::write(&plain, "not a program").unwrap();
        assert_eq!(
            version_output(&plain).await,
            Err("That program could not be run. Check that it is built for this computer.".into())
        );
        assert_eq!(
            version_output(&script("crash", "kill -SEGV $$")).await,
            Err("That program was stopped by SIGSEGV instead of printing its version.".into())
        );
        let started = std::time::Instant::now();
        // A program that ignores SIGTERM is still stopped at the limit.
        assert_eq!(
            version_output(&script("slow", "trap '' TERM; sleep 10")).await,
            Err("That program did not answer within 3 seconds.".into())
        );
        assert!(
            started.elapsed() < Duration::from_secs(6),
            "stopped after about 3 seconds"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn background_service_flags_lower_priority_and_hide_window() {
        let flags = background_service_creation_flags();
        assert_ne!(flags & BELOW_NORMAL_PRIORITY_CLASS, 0);
        assert_ne!(flags & CREATE_NO_WINDOW, 0);
        assert_ne!(flags & CREATE_NEW_PROCESS_GROUP, 0);
    }
}
