// =============================================================================
// File: crates/nexus-runtime/src/supervised_service.rs
// Purpose: Wires the process supervisor (`supervisor.rs`, `UNX-RUN-02`) into the running server (RRW1-09).
//          A `ServiceSupervisor` lives in `RuntimeAppState`; management routes start, list and stop supervised
//          helper processes, and one monitor task per helper notices a crash, waits the policy backoff and
//          respawns it, until the restart budget is spent (then the helper stays down and is reported).
// Routes (all management routes: management token when configured, local Origin only):
//   POST /v1/nexus/supervisor/start  {name, program, args?, max_restarts?, window_secs?, backoff_initial_ms?,
//                                      backoff_max_ms?, memory_limit_mb?}
//   POST /v1/nexus/supervisor/stop   {name}
//   POST /v1/nexus/supervisor/sweep  {} - sweep helpers a previous run left behind (also done at start)
//   GET  /v1/nexus/supervisor        list with pid, state, restarts, last exit code, isolation, sweep report
// Isolation (2026-11-29): `isolation` "cpu-parser" | "gpu-helper" applies the `UNX-RUN-03` profile at spawn
//   (no-new-privs, die-with-parent, rlimits, and a seccomp filter: no network, no io_uring and no other processes
//   for both, and no file changes for cpu-parser; syscall_policy.rs); a platform that cannot enforce it refuses the
//   start (fail closed, CWE-636).
// Orphan sweep (2026-11-29): each running helper is recorded next to the models folder with its process identity
//   (start time, machine boot, executable); at the next start the helpers of an earlier run are killed only when
//   the live process still has that identity, so a reused pid is never touched (CWE-283). Opt out with
//   `NEXUS_SUPERVISOR_SWEEP=0`.
// Trust boundaries: HTTP body (untrusted JSON) -> validated spec -> child process. The program is NEVER a caller
//   path: it is a bare file name resolved inside one operator-configured directory (`NEXUS_SUPERVISOR_DIR`).
// Security controls:
//   - CWE-78 / CWE-426: no shell, argv vector only; the executable must be a regular file directly inside the
//     configured directory after canonicalisation (no symlink escape, no `..`), executable, and not writable by
//     group or others. Without `NEXUS_SUPERVISOR_DIR` the feature is disabled and every route answers 403.
//   - CWE-20: name, args and policy values are validated with allow-lists and hard bounds; unknown fields refused.
//   - CWE-400: at most 8 supervised helpers, restart budget and backoff bounded, args bounded.
//   - UNX-SEC-06..13: children get the sanitized environment (no inherited secrets); stdio is captured.
//   - CWE-404: dropping a helper kills it; stop kills and reaps; the monitor task ends when the helper is stopped
//     or given up.
//   - NIST SI-13 / SC-5: a crashing helper restarts with exponential backoff and cannot restart forever.
// Dependencies: crate::supervisor (existing), tokio (existing), serde (existing).
// =============================================================================

//! Supervised helper processes inside the running server.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use crate::server::RuntimeAppState;
use crate::supervisor::{
    run_probe, RestartPolicy, SupervisedBackend, SupervisedSpec, SupervisedState,
};

/// Most helpers supervised at once (`CWE-400`).
pub const MAX_SUPERVISED: usize = 8;
const MAX_ARGS: usize = 16;
const MAX_ARG_LEN: usize = 256;
const POLL_MS: u64 = 100;

/// Validated probe settings (`None` in `Entry` = probing off).
#[derive(Debug, Clone, Copy)]
struct HealthCfg {
    interval: Duration,
    timeout: Duration,
    failures: u32,
}

#[derive(Debug, Default, Clone, Copy)]
struct HealthStats {
    probes: u64,
    failed_in_row: u32,
    last_ok: Option<bool>,
    killed: u64,
}

/// The on-disk record of running helpers (`UNX-RUN-24`), shared by the
/// routes and the monitor tasks. One lock serialises writers of the file.
struct StateBook {
    dir: PathBuf,
    boot_id: u64,
    lock: Mutex<()>,
}

impl StateBook {
    fn record(&self, name: &str, pid: Option<u32>) {
        if let Some(pid) = pid {
            let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
            crate::supervisor::record_helper(&self.dir, self.boot_id, name, pid);
        }
    }
    fn forget(&self, name: &str) {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        crate::supervisor::forget_helper(&self.dir, self.boot_id, name);
    }
    fn sweep(&self) -> crate::supervisor::SweepReport {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        crate::supervisor::sweep_orphans_verified(&self.dir, self.boot_id)
    }
}

struct Entry {
    name: String,
    book: Option<Arc<StateBook>>,
    health: Option<HealthCfg>,
    health_stats: Mutex<HealthStats>,
    backend: Mutex<SupervisedBackend>,
    stop: AtomicBool,
    last_exit: Mutex<Option<i32>>,
    started: Mutex<Instant>,
    restarts: Mutex<u64>,
}

/// Registry of supervised helpers; `dir` is `None` when the feature is disabled.
pub struct ServiceSupervisor {
    dir: Option<PathBuf>,
    entries: Mutex<BTreeMap<String, Arc<Entry>>>,
    boot_id: u64,
    book: Option<Arc<StateBook>>,
    boot_sweep: Mutex<Option<crate::supervisor::SweepReport>>,
}

impl ServiceSupervisor {
    /// Reads `NEXUS_SUPERVISOR_DIR` (absolute directory holding the allowed helper executables).
    pub fn from_env() -> Self {
        Self::with_dir(Self::env_dir())
    }

    fn env_dir() -> Option<PathBuf> {
        std::env::var("NEXUS_SUPERVISOR_DIR")
            .ok()
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .and_then(|p| std::fs::canonicalize(p).ok())
            .filter(|p| p.is_dir())
    }

    /// The server's supervisor: `NEXUS_SUPERVISOR_DIR` for the helpers, the
    /// models folder for the record of running helpers, and the orphan sweep
    /// of an earlier run at start (unless `NEXUS_SUPERVISOR_SWEEP=0`).
    pub fn from_env_with_state(models_dir: &Path) -> Self {
        let sweep = std::env::var("NEXUS_SUPERVISOR_SWEEP")
            .map(|v| v != "0")
            .unwrap_or(true);
        Self::with_dir_and_state(Self::env_dir(), Some(models_dir.to_path_buf()), sweep)
    }

    /// Supervisor with an allowed directory, a folder for the state file and
    /// the choice to sweep an earlier run's helpers now (tests, embedding).
    /// Without a helper directory nothing is recorded or swept.
    pub fn with_dir_and_state(
        dir: Option<PathBuf>,
        state_dir: Option<PathBuf>,
        sweep_now: bool,
    ) -> Self {
        let mut sup = Self::with_dir(dir);
        if sup.dir.is_some() {
            if let Some(sd) = state_dir {
                let book = Arc::new(StateBook {
                    dir: sd,
                    boot_id: sup.boot_id,
                    lock: Mutex::new(()),
                });
                if sweep_now {
                    *sup.boot_sweep.get_mut().unwrap_or_else(|p| p.into_inner()) =
                        Some(book.sweep());
                }
                sup.book = Some(book);
            }
        }
        sup
    }

    /// Sweeps the helpers an earlier run left behind (`UNX-RUN-24`); the
    /// helpers of this run are never touched. `None` when no state is kept.
    pub fn sweep_orphans(&self) -> Option<crate::supervisor::SweepReport> {
        self.book.as_ref().map(|b| b.sweep())
    }

    /// Supervisor over an explicit allowed directory (tests, embedding).
    pub fn with_dir(dir: Option<PathBuf>) -> Self {
        let boot_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1);
        Self {
            dir,
            entries: Mutex::new(BTreeMap::new()),
            boot_id,
            book: None,
            boot_sweep: Mutex::new(None),
        }
    }

    /// True when a helper directory is configured.
    pub fn enabled(&self) -> bool {
        self.dir.is_some()
    }
}

/// Start request body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartRequest {
    pub name: String,
    /// Bare file name inside `NEXUS_SUPERVISOR_DIR`.
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub max_restarts: Option<u32>,
    #[serde(default)]
    pub window_secs: Option<u64>,
    #[serde(default)]
    pub backoff_initial_ms: Option<u64>,
    #[serde(default)]
    pub backoff_max_ms: Option<u64>,
    #[serde(default)]
    pub memory_limit_mb: Option<u64>,
    /// Opt in to `backend.ping` health probes (only for helpers that speak the backend protocol).
    #[serde(default)]
    pub health_probe: bool,
    #[serde(default)]
    pub health_interval_secs: Option<u64>,
    #[serde(default)]
    pub health_timeout_ms: Option<u64>,
    /// Consecutive failed probes before the helper is killed and restarted by the normal restart path.
    #[serde(default)]
    pub health_failures: Option<u32>,
    /// Isolation profile applied at spawn (`UNX-RUN-03`): `cpu-parser` or `gpu-helper`. A platform that cannot
    /// enforce it refuses the start.
    #[serde(default)]
    pub isolation: Option<String>,
}

/// Stop request body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopRequest {
    pub name: String,
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 32
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Resolves `file` inside `dir` and checks it is a safe executable (`CWE-78`, `CWE-426`, `CWE-59`).
fn resolve_program(dir: &Path, file: &str) -> Result<PathBuf, String> {
    let ok_chars = !file.is_empty()
        && file.len() <= 64
        && !file.starts_with('.')
        && file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if !ok_chars {
        return Err("program must be a bare file name (letters, digits, '.', '-', '_')".into());
    }
    let canon = std::fs::canonicalize(dir.join(file))
        .map_err(|_| "program not found in the supervisor directory".to_string())?;
    // SECURITY: a symlink or `..` that leaves the directory is refused (CWE-59, CWE-22).
    if canon.parent() != Some(dir) {
        return Err(
            "program must be a regular file directly inside the supervisor directory".into(),
        );
    }
    let meta = std::fs::metadata(&canon).map_err(|_| "program not readable".to_string())?;
    if !meta.is_file() {
        return Err("program is not a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o111 == 0 {
            return Err("program is not executable".into());
        }
        // SECURITY: a helper that group or others can rewrite is a code-injection path (CWE-732).
        if mode & 0o022 != 0 {
            return Err("program must not be writable by group or others".into());
        }
        // SECURITY (AUD-NEX-04, 2026-12-05): a hard link has no symlink to canonicalise, so a link
        // placed in the trusted directory would run a file that also lives elsewhere and can be
        // rewritten there (CWE-59, CWE-62). A program with more than one directory entry is refused.
        // Found because the refusal test passed only where the hard link could not be created
        // (non-root, other file system) and failed as root on one file system.
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err("program must not be a hard link (more than one directory entry)".into());
        }
    }
    // SECURITY (AUD-NEX-06, 2026-12-07): the same hard-link rule on Windows. NTFS hard links are
    // created by any user who can write the target's folder (`mklink /H`), and `canonicalize`
    // does not reveal them, so the link count from the open file's handle decides (CWE-59, CWE-62).
    #[cfg(windows)]
    {
        if windows_link_count(&canon)? > 1 {
            return Err("program must not be a hard link (more than one directory entry)".into());
        }
    }
    Ok(canon)
}

/// Returns the number of directory entries (hard links) of `path` on Windows (`AUD-NEX-06`).
///
/// Opens the file read-only (the handle is closed when `file` drops) and asks the file system
/// with `GetFileInformationByHandle`, which reports `nNumberOfLinks` for NTFS and ReFS.
///
/// # Errors
/// A fixed message when the file cannot be opened or queried; the caller refuses the program
/// (fail closed, CWE-636). No path text is returned, so nothing leaks into responses (CWE-209).
///
/// # Security
/// Reading the count from the opened handle (not a second path lookup) avoids a swap between
/// check and use of the name (CWE-367) for the count itself.
#[cfg(windows)]
fn windows_link_count(path: &Path) -> Result<u32, String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    let file = std::fs::File::open(path).map_err(|_| "program not readable".to_string())?;
    // SAFETY: zeroed is a valid bit pattern for this plain C struct of integers and FILETIMEs.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the handle comes from a live `File` that outlives the call, and `info` is a
    // properly aligned, writable struct of the documented type.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) };
    if ok == 0 {
        // SECURITY: unknown link state is treated as unsafe (fail closed).
        return Err("program file information could not be read".into());
    }
    Ok(info.nNumberOfLinks)
}

fn build_health(req: &StartRequest) -> Result<Option<HealthCfg>, String> {
    let any = req.health_interval_secs.is_some()
        || req.health_timeout_ms.is_some()
        || req.health_failures.is_some();
    if !req.health_probe {
        // SECURITY: refuse settings that would silently do nothing (CWE-20).
        return if any {
            Err("health_* settings need health_probe=true".into())
        } else {
            Ok(None)
        };
    }
    let interval = req.health_interval_secs.unwrap_or(10);
    let timeout = req.health_timeout_ms.unwrap_or(2000);
    let failures = req.health_failures.unwrap_or(3);
    if !(1..=300).contains(&interval) {
        return Err("health_interval_secs must be 1..=300".into());
    }
    if !(50..=30_000).contains(&timeout) {
        return Err("health_timeout_ms must be 50..=30000".into());
    }
    if !(1..=10).contains(&failures) {
        return Err("health_failures must be 1..=10".into());
    }
    Ok(Some(HealthCfg {
        interval: Duration::from_secs(interval),
        timeout: Duration::from_millis(timeout),
        failures,
    }))
}

fn build_spec(dir: &Path, req: &StartRequest) -> Result<SupervisedSpec, String> {
    if !valid_name(&req.name) {
        return Err("name must be 1..=32 characters of a-z, 0-9, '-', '_'".into());
    }
    if req.args.len() > MAX_ARGS
        || req
            .args
            .iter()
            .any(|a| a.len() > MAX_ARG_LEN || a.contains('\0'))
    {
        return Err(format!(
            "at most {MAX_ARGS} arguments of at most {MAX_ARG_LEN} characters without NUL"
        ));
    }
    let program = resolve_program(dir, &req.program)?;
    let mut policy = RestartPolicy::default();
    if let Some(v) = req.max_restarts {
        if v > 10 {
            return Err("max_restarts must be 0..=10".into());
        }
        policy.max_restarts = v;
    }
    if let Some(v) = req.window_secs {
        if !(1..=3600).contains(&v) {
            return Err("window_secs must be 1..=3600".into());
        }
        policy.window_secs = v;
    }
    if let Some(v) = req.backoff_initial_ms {
        if !(10..=60_000).contains(&v) {
            return Err("backoff_initial_ms must be 10..=60000".into());
        }
        policy.backoff_initial_ms = v;
    }
    if let Some(v) = req.backoff_max_ms {
        if !(10..=300_000).contains(&v) {
            return Err("backoff_max_ms must be 10..=300000".into());
        }
        policy.backoff_max_ms = v;
    }
    if policy.backoff_max_ms < policy.backoff_initial_ms {
        return Err("backoff_max_ms must not be below backoff_initial_ms".into());
    }
    if let Some(mb) = req.memory_limit_mb {
        if mb == 0 || mb > 1_048_576 {
            return Err("memory_limit_mb must be 1..=1048576".into());
        }
    }
    // SECURITY: an allow-list of profile names; an unknown name is refused, never ignored (CWE-20).
    let isolation = match req.isolation.as_deref() {
        None => None,
        Some("cpu-parser") => Some(crate::isolation::IsolationTarget::CpuParser),
        Some("gpu-helper") => Some(crate::isolation::IsolationTarget::GpuHelper),
        Some(_) => return Err("isolation must be \"cpu-parser\" or \"gpu-helper\"".into()),
    };
    // SECURITY: fail closed before anything spawns when the profile cannot be enforced here (CWE-636).
    crate::isolation::require_spawn_hardening(isolation)?;
    Ok(SupervisedSpec {
        name: req.name.clone(),
        program: program.to_string_lossy().into_owned(),
        args: req.args.clone(),
        policy,
        memory_limit_mb: req.memory_limit_mb,
        isolation,
        allowlist_stem: None,
    })
}

fn state_label(s: &SupervisedState) -> &'static str {
    match s {
        SupervisedState::Running => "running",
        SupervisedState::CrashedBackoff { .. } => "restarted",
        SupervisedState::GivenUp { .. } => "down",
        SupervisedState::Refused { .. } => "refused",
    }
}

fn describe(name: &str, e: &Entry) -> serde_json::Value {
    let hs = *e.health_stats.lock().unwrap_or_else(|p| p.into_inner());
    let b = e.backend.lock().unwrap_or_else(|p| p.into_inner());
    let reason = match &b.state {
        SupervisedState::GivenUp { reason } | SupervisedState::Refused { reason } => {
            Some(reason.clone())
        }
        _ => None,
    };
    serde_json::json!({
        "name": name,
        "pid": b.pid(),
        "state": state_label(&b.state),
        "reason": reason,
        "restarts": *e.restarts.lock().unwrap_or_else(|p| p.into_inner()),
        "total_crashes": b.book.total_crashes,
        "last_exit_code": *e.last_exit.lock().unwrap_or_else(|p| p.into_inner()),
        "uptime_ms": e.started.lock().map(|s| s.elapsed().as_millis() as u64).unwrap_or(0),
        "max_restarts": b.spec.policy.max_restarts,
        "isolation": b.spec.isolation.map(|t| t.as_str()),
        "health": {
            "probe": e.health.is_some(),
            "probes": hs.probes,
            "consecutive_failures": hs.failed_in_row,
            "last_ok": hs.last_ok,
            "killed_unhealthy": hs.killed,
        },
    })
}

impl ServiceSupervisor {
    /// Validates and starts a helper, then spawns its monitor task. Must be called inside a Tokio runtime.
    pub fn start(&self, req: &StartRequest) -> Result<serde_json::Value, (StatusCode, String)> {
        let dir = self.dir.as_ref().ok_or((
            StatusCode::FORBIDDEN,
            "supervisor is disabled: set NEXUS_SUPERVISOR_DIR".to_string(),
        ))?;
        let spec = build_spec(dir, req).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let health = build_health(req).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let mut map = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        if map.contains_key(&req.name) {
            return Err((
                StatusCode::CONFLICT,
                "a helper with this name is already supervised".into(),
            ));
        }
        if map.len() >= MAX_SUPERVISED {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                format!("at most {MAX_SUPERVISED} supervised helpers"),
            ));
        }
        let env = sanitized_env();
        let backend = SupervisedBackend::start(spec, &env, self.boot_id);
        if let SupervisedState::Refused { reason } | SupervisedState::GivenUp { reason } =
            &backend.state
        {
            return Err((StatusCode::UNPROCESSABLE_ENTITY, reason.clone()));
        }
        let entry = Arc::new(Entry {
            name: req.name.clone(),
            book: self.book.clone(),
            health,
            health_stats: Mutex::new(HealthStats::default()),
            backend: Mutex::new(backend),
            stop: AtomicBool::new(false),
            last_exit: Mutex::new(None),
            started: Mutex::new(Instant::now()),
            restarts: Mutex::new(0),
        });
        if let Some(book) = &entry.book {
            book.record(
                &req.name,
                entry
                    .backend
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .pid(),
            );
        }
        map.insert(req.name.clone(), Arc::clone(&entry));
        tokio::spawn(monitor(Arc::clone(&entry), env));
        Ok(describe(&req.name, &entry))
    }

    /// Stops and forgets a helper (kills and reaps the child).
    pub fn stop(&self, name: &str) -> Result<serde_json::Value, (StatusCode, String)> {
        let entry = self
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(name)
            .ok_or((
                StatusCode::NOT_FOUND,
                "no such supervised helper".to_string(),
            ))?;
        entry.stop.store(true, Ordering::Relaxed);
        entry
            .backend
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .stop();
        if let Some(book) = &entry.book {
            book.forget(name);
        }
        Ok(serde_json::json!({ "name": name, "state": "stopped" }))
    }

    /// Snapshot of all helpers.
    pub fn list(&self) -> serde_json::Value {
        let map = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        let items: Vec<_> = map.iter().map(|(n, e)| describe(n, e)).collect();
        let sweep = *self.boot_sweep.lock().unwrap_or_else(|p| p.into_inner());
        serde_json::json!({
            "enabled": self.enabled(),
            "helpers": items,
            "isolation_enforced_here": crate::isolation::linux_enforced(),
            "state_recorded": self.book.is_some(),
            "orphan_sweep_at_start": sweep,
        })
    }
}

fn sanitized_env() -> BTreeMap<String, String> {
    let scratch = std::env::temp_dir().to_string_lossy().into_owned();
    crate::backend_protocol::OfflinePolicyState::default().sanitized_backend_env(&scratch)
}

/// Watches one helper: on exit, waits the policy backoff, then respawns through `handle_exit`; ends when the helper
/// is stopped or given up. A helper that stays up for a full restart window gets its crash history cleared.
async fn monitor(entry: Arc<Entry>, env: BTreeMap<String, String>) {
    let mut last_probe = Instant::now();
    let mut probe_id = 0u64;
    loop {
        tokio::time::sleep(Duration::from_millis(POLL_MS)).await;
        if entry.stop.load(Ordering::Relaxed) {
            return;
        }
        let (exited, wait_ms, window) = {
            let mut b = entry.backend.lock().unwrap_or_else(|p| p.into_inner());
            if matches!(
                b.state,
                SupervisedState::GivenUp { .. } | SupervisedState::Refused { .. }
            ) {
                drop(b);
                if let Some(book) = &entry.book {
                    if !entry.stop.load(Ordering::Relaxed) {
                        book.forget(&entry.name);
                    }
                }
                return;
            }
            let policy = b.spec.policy.clone();
            let exited = b.poll_exit();
            // Mirror `RestartBook::record_crash` so the wait happens before the respawn, not after it.
            let cur = b.book.pending_backoff_ms();
            let next = if cur == 0 {
                policy.backoff_initial_ms
            } else {
                cur.saturating_mul(2).min(policy.backoff_max_ms)
            };
            (exited, next, policy.window_secs)
        };
        match exited {
            Some(code) => {
                *entry.last_exit.lock().unwrap_or_else(|p| p.into_inner()) = code;
                tokio::time::sleep(Duration::from_millis(wait_ms)).await;
                if entry.stop.load(Ordering::Relaxed) {
                    return;
                }
                let mut b = entry.backend.lock().unwrap_or_else(|p| p.into_inner());
                if matches!(
                    b.handle_exit(code, &env),
                    SupervisedState::CrashedBackoff { .. }
                ) {
                    *entry.restarts.lock().unwrap_or_else(|p| p.into_inner()) += 1;
                    *entry.started.lock().unwrap_or_else(|p| p.into_inner()) = Instant::now();
                    // The respawned child has a new pid: record it for the sweep.
                    if let Some(book) = &entry.book {
                        book.record(&entry.name, b.pid());
                    }
                }
            }
            None => {
                let up = entry
                    .started
                    .lock()
                    .map(|s| s.elapsed())
                    .unwrap_or_default();
                if up >= Duration::from_secs(window) {
                    entry
                        .backend
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .mark_healthy();
                }
                if let Some(cfg) = entry.health {
                    if last_probe.elapsed() >= cfg.interval {
                        last_probe = Instant::now();
                        probe_id += 1;
                        probe_once(&entry, cfg, probe_id).await;
                    }
                }
            }
        }
    }
}

/// One health probe. The pipes are taken out of the supervisor lock and used on a blocking thread under a timeout, so a
/// silent helper can never block `stop` or the monitor. A helper that fails `cfg.failures` probes in a row is killed;
/// the normal exit path then restarts it under the restart budget (NIST SI-13, SC-5; CWE-400, CWE-404).
async fn probe_once(entry: &Arc<Entry>, cfg: HealthCfg, id: u64) {
    let taken = {
        let mut b = entry.backend.lock().unwrap_or_else(|p| p.into_inner());
        let pid = b.pid();
        b.take_probe_pipes().zip(pid)
    };
    let ok = match taken {
        // No pipes: a previous probe never returned, which means the helper is not answering.
        None => false,
        Some((mut pipes, pid)) => {
            let handle = tokio::task::spawn_blocking(move || {
                let r = run_probe(&mut pipes, id);
                (r, pipes)
            });
            match tokio::time::timeout(cfg.timeout, handle).await {
                Ok(Ok((r, pipes))) => {
                    entry
                        .backend
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .restore_probe_pipes(pid, pipes);
                    r.is_ok()
                }
                // Timed out: the blocking thread keeps the pipes until the helper dies and its pipe closes.
                _ => false,
            }
        }
    };
    let mut hs = entry.health_stats.lock().unwrap_or_else(|p| p.into_inner());
    hs.probes += 1;
    hs.last_ok = Some(ok);
    if ok {
        hs.failed_in_row = 0;
        return;
    }
    hs.failed_in_row += 1;
    if hs.failed_in_row >= cfg.failures {
        hs.failed_in_row = 0;
        hs.killed += 1;
        drop(hs);
        entry
            .backend
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .kill_unhealthy();
    }
}

fn err(status: StatusCode, msg: String) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": { "type": "supervisor", "message": msg } })),
    )
        .into_response()
}

/// `POST /v1/nexus/supervisor/start`.
pub async fn handle_start(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<StartRequest>,
) -> Response {
    match state.supervised.start(&req) {
        Ok(v) => (StatusCode::CREATED, Json(v)).into_response(),
        Err((s, m)) => err(s, m),
    }
}

/// `POST /v1/nexus/supervisor/stop`.
pub async fn handle_stop(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<StopRequest>,
) -> Response {
    match state.supervised.stop(&req.name) {
        Ok(v) => Json(v).into_response(),
        Err((s, m)) => err(s, m),
    }
}

/// `POST /v1/nexus/supervisor/sweep`: sweep helpers an earlier run left
/// behind (identity-checked; this run's helpers are never touched).
pub async fn handle_sweep(State(state): State<Arc<RuntimeAppState>>) -> Response {
    if !state.supervised.enabled() {
        return err(
            StatusCode::FORBIDDEN,
            "supervisor is disabled: set NEXUS_SUPERVISOR_DIR".to_string(),
        );
    }
    match state.supervised.sweep_orphans() {
        Some(r) => Json(serde_json::json!({ "swept": r })).into_response(),
        None => err(StatusCode::CONFLICT, "no helper state is kept".to_string()),
    }
}

/// `GET /v1/nexus/supervisor`.
pub async fn handle_list(State(state): State<Arc<RuntimeAppState>>) -> Response {
    Json(state.supervised.list()).into_response()
}

/// AUD-NEX-06: the Windows hard-link rule. Runs only on Windows (the PC pass); the Unix rule is
/// covered by `serving_supervisor::unsafe_programs_and_disabled_supervisor_are_refused`.
#[cfg(all(test, windows))]
mod windows_link_tests {
    use super::*;

    #[test]
    fn hard_linked_program_is_refused_and_single_entry_is_counted_once() {
        let base = std::env::temp_dir().join(format!("nexus-aud06-{}", std::process::id()));
        let trusted = base.join("trusted");
        let outside = base.join("outside");
        std::fs::create_dir_all(&trusted).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("evil.exe"), b"MZ").unwrap();
        std::fs::write(trusted.join("ok.exe"), b"MZ").unwrap();
        // SECURITY: the link lives in the trusted folder but its data also lives outside it.
        std::fs::hard_link(outside.join("evil.exe"), trusted.join("link.exe")).unwrap();
        let dir = std::fs::canonicalize(&trusted).unwrap();
        assert_eq!(windows_link_count(&dir.join("ok.exe")).unwrap(), 1);
        assert_eq!(windows_link_count(&dir.join("link.exe")).unwrap(), 2);
        assert!(resolve_program(&dir, "ok.exe").is_ok());
        let err = resolve_program(&dir, "link.exe").unwrap_err();
        assert!(err.contains("hard link"), "{err}");
        let _ = std::fs::remove_dir_all(&base);
    }
}
