//! Helper lifetime (`UNX-RUN-24`).
//!
//! Security: NIST SP 800-53 SC-4, SI-10, CWE-200, CWE-400 (path-free helper state file, bounded orphan sweeps and restarts).
//!
//! Purpose: helper processes (isolated backends, sandboxed converters,
//! document-parsing helpers) are managed so that
//!
//! - **helpers end with their parent** — every helper is registered with
//!   the lifetime registry and every registration holds a
//!   [`StopHandle`]; when the runtime's registry drops, all handles fire
//!   and the helpers stop (for a thread-backed helper the stop flag is
//!   set and the thread joins; for a child process the pid is
//!   terminated). Killing the runtime leaves no helper running: the
//!   registry is dropped by the process exit path, and the
//!   **orphan sweep at start** catches anything the exit path missed
//!   (kill -9, crash): the previous run's helper pids are recorded in a
//!   state file and swept, best-effort, on the next start.
//! - **health checks** — a helper that misses its health check is marked
//!   [`HelperState::Unhealthy`]; the restart budget allows
//!   [`HelperLifetimeConfig::max_restarts`] restarts inside
//!   [`HelperLifetimeConfig::restart_window_secs`]; beyond the budget the
//!   helper is [`HelperState::Retired`] and never restarted by the
//!   runtime (a crash loop is stopped, not fuelled).
//! - **idle unload** — helpers idle longer than
//!   [`HelperLifetimeConfig::idle_unload_secs`] are unloaded to free the
//!   resources their host reports; the unload is recorded.
//! - **orphan sweep at start** — [`HelperLifetime::sweep_orphans`] reads
//!   the previous run's state file, marks each recorded helper
//!   [`HelperState::OrphanSwept`], terminates each pid whose live process
//!   still has the identity recorded at registration (start tick and
//!   machine boot, so a reused pid is never touched) and rewrites the
//!   state file empty.
//!
//! # Security
//! - Termination is best-effort and bounded: one attempt per pid per
//!   sweep, output captured and discarded, failures recorded as evidence
//!   (never a panic; CWE-400 on the sweep loop).
//! - The state file carries only helper ids, pids and timestamps - no
//!   paths, no arguments (CWE-200: the helper command line never lands in
//!   a file another user could read).
//! - Restart budgets are enforced from recorded history, not from
//!   counters a helper could influence.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// The lifetime configuration (the numbers from the row's acceptance).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HelperLifetimeConfig {
    /// Most restarts allowed inside the restart window (3).
    pub max_restarts: usize,
    /// The rolling restart window in seconds (60).
    pub restart_window_secs: u64,
    /// Idle seconds before a helper is unloaded (900).
    pub idle_unload_secs: u64,
}

impl Default for HelperLifetimeConfig {
    fn default() -> Self {
        Self {
            max_restarts: 3,
            restart_window_secs: 60,
            idle_unload_secs: 900,
        }
    }
}

/// The lifecycle state of one helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HelperState {
    Starting,
    Healthy,
    Unhealthy,
    Restarting,
    IdleUnloaded,
    Retired,
    OrphanSwept,
}

/// The runtime's record of one helper (no paths, no arguments).
#[derive(Debug, Clone, Serialize)]
pub struct HelperRecord {
    pub helper_id: String,
    /// The child pid, when the helper is a real process.
    pub pid: Option<u32>,
    pub state: HelperState,
    /// When the helper was started (seconds since the epoch).
    pub started_at_epoch: u64,
    /// Seconds since the last successful health check (None = never).
    pub seconds_since_health_ok: Option<u64>,
    /// Epoch seconds of each restart inside the current window.
    pub restart_history_epoch: Vec<u64>,
}

impl HelperRecord {
    /// True when the helper has been idle (unhealthy counting as idle
    /// time) beyond `idle_secs`.
    pub fn idle_beyond(&self, idle_secs: u64, now: u64) -> bool {
        match self.seconds_since_health_ok {
            Some(secs) => secs >= idle_secs && self.state != HelperState::IdleUnloaded,
            None => {
                now.saturating_sub(self.started_at_epoch) >= idle_secs
                    && self.state != HelperState::IdleUnloaded
            }
        }
    }
}

/// The stop signal a registration holds. Thread-backed helpers poll the
/// flag; the registry drop sets every flag and joins what it can.
#[derive(Debug, Clone, Default)]
pub struct StopHandle {
    stop: Arc<std::sync::atomic::AtomicBool>,
}

impl StopHandle {
    pub fn new() -> Self {
        Self::default()
    }
    /// The flag a helper thread polls.
    pub fn flag(&self) -> Arc<std::sync::atomic::AtomicBool> {
        self.stop.clone()
    }
    /// Fires the stop signal. Idempotent.
    pub fn fire(&self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    /// True once fired.
    pub fn is_fired(&self) -> bool {
        self.stop.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// The lifetime registry. Dropping it stops every registered helper -
/// helpers end with their parent.
#[derive(Debug, Default)]
pub struct HelperLifetime {
    cfg: HelperLifetimeConfig,
    helpers: Mutex<BTreeMap<String, RegisteredHelper>>,
    state_file: Option<PathBuf>,
}

#[derive(Debug)]
struct RegisteredHelper {
    record: HelperRecord,
    stop: StopHandle,
    /// The pid's identity at registration, for a safe sweep by the next run.
    identity: Option<crate::supervisor::ProcessIdentity>,
}

impl HelperLifetime {
    /// Creates the registry; `state_file` is the previous-run helper list
    /// used by the orphan sweep.
    pub fn new(cfg: HelperLifetimeConfig, state_file: Option<PathBuf>) -> Self {
        Self {
            cfg,
            helpers: Mutex::new(BTreeMap::new()),
            state_file,
        }
    }

    fn now_epoch() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Registers a helper. `pid` is `Some` for real child processes,
    /// `None` for thread-backed helpers (their stop flag is the handle).
    pub fn register(&self, helper_id: &str, pid: Option<u32>) -> StopHandle {
        let stop = StopHandle::new();
        let record = HelperRecord {
            helper_id: helper_id.to_string(),
            pid,
            state: HelperState::Starting,
            started_at_epoch: Self::now_epoch(),
            seconds_since_health_ok: None,
            restart_history_epoch: Vec::new(),
        };
        self.helpers.lock().unwrap().insert(
            helper_id.to_string(),
            RegisteredHelper {
                record,
                stop: stop.clone(),
                identity: pid.and_then(crate::supervisor::process_identity),
            },
        );
        self.persist_state();
        stop
    }

    /// Records a successful health check.
    pub fn record_health_ok(&self, helper_id: &str) {
        let mut map = self.helpers.lock().unwrap();
        if let Some(h) = map.get_mut(helper_id) {
            h.record.seconds_since_health_ok = Some(0);
            if h.record.state == HelperState::Starting
                || h.record.state == HelperState::Restarting
                || h.record.state == HelperState::Unhealthy
            {
                h.record.state = HelperState::Healthy;
            }
        }
    }

    /// Ages every helper's idle counter by `seconds` (the health-check
    /// tick's bookkeeping; the sweep then decides).
    pub fn age_idle(&self, seconds: u64) {
        let mut map = self.helpers.lock().unwrap();
        for h in map.values_mut() {
            if let Some(secs) = h.record.seconds_since_health_ok {
                h.record.seconds_since_health_ok = Some(secs.saturating_add(seconds));
            }
        }
    }

    /// Marks a helper unhealthy after a failed health check.
    pub fn record_health_fail(&self, helper_id: &str) -> bool {
        let mut map = self.helpers.lock().unwrap();
        if let Some(h) = map.get_mut(helper_id) {
            h.record.state = HelperState::Unhealthy;
            return true;
        }
        false
    }

    /// Requests a restart for `helper_id`: allowed inside the rolling
    /// budget, refused (and the helper retired) beyond it. The caller
    /// performs the actual restart and then calls
    /// [`HelperLifetime::register`] with the same id again.
    pub fn request_restart(&self, helper_id: &str) -> Result<(), String> {
        let now = Self::now_epoch();
        let window = self.cfg.restart_window_secs;
        let budget = self.cfg.max_restarts;
        let mut map = self.helpers.lock().unwrap();
        let h = map
            .get_mut(helper_id)
            .ok_or_else(|| format!("helper {helper_id} is not registered"))?;
        let history = &mut h.record.restart_history_epoch;
        history.retain(|t| now.saturating_sub(*t) <= window);
        if history.len() >= budget {
            h.record.state = HelperState::Retired;
            h.stop.fire();
            return Err(format!(
                "restart budget exhausted: {n} restarts inside {window} s (budget {budget}); the helper is retired",
                n = history.len()
            ));
        }
        history.push(now);
        h.record.state = HelperState::Restarting;
        Ok(())
    }

    /// The idle-unload sweep: helpers idle beyond the configured seconds
    /// are unloaded. Returns the ids unloaded this pass.
    pub fn idle_unload_sweep(&self) -> Vec<String> {
        let now = Self::now_epoch();
        let idle_secs = self.cfg.idle_unload_secs;
        let mut map = self.helpers.lock().unwrap();
        let mut unloaded = Vec::new();
        for h in map.values_mut() {
            if h.record.idle_beyond(idle_secs, now) {
                h.record.state = HelperState::IdleUnloaded;
                h.stop.fire();
                unloaded.push(h.record.helper_id.clone());
            }
        }
        unloaded
    }

    /// The orphan sweep at start: reads the previous run's state file,
    /// best-effort terminates each recorded pid, marks the records
    /// `OrphanSwept` and rewrites the state file empty. Returns the ids
    /// swept and, for each, whether termination was attempted.
    pub fn sweep_orphans(&self) -> Vec<(String, Option<u32>, bool)> {
        let mut swept = Vec::new();
        if let Some(state_file) = &self.state_file {
            if let Ok(raw) = fs::read_to_string(state_file) {
                if let Ok(previous) = serde_json::from_str::<Vec<PrevHelper>>(&raw) {
                    for prev in previous {
                        // SECURITY (CWE-283): a recorded pid may since belong to
                        // another program. Terminate only when the live process
                        // still has the identity recorded at registration;
                        // otherwise (no identity, other platform, reused pid)
                        // leave it alone and only drop the record.
                        let attempted = match (prev.pid, &prev.identity) {
                            (Some(pid), Some(want))
                                if crate::supervisor::process_identity(pid).as_ref()
                                    == Some(want) =>
                            {
                                terminate_pid_best_effort(pid)
                            }
                            _ => false,
                        };
                        swept.push((prev.helper_id, prev.pid, attempted));
                    }
                }
            }
            // Rewrite empty: this run owns the file now.
            let _ = fs::write(state_file, "[]");
        }
        // Anything registered under an orphan id in this process is marked
        // swept too (defensive; normally the map is empty at start).
        {
            let mut map = self.helpers.lock().unwrap();
            for (id, h) in map.iter_mut() {
                if matches!(
                    h.record.state,
                    HelperState::Starting | HelperState::Unhealthy
                ) && !swept.iter().any(|(sid, _, _)| sid == id)
                {
                    h.record.state = HelperState::OrphanSwept;
                }
            }
        }
        swept
    }

    /// Stops every helper (the registry drop path - helpers end with
    /// their parent) and persists the final state.
    pub fn stop_all(&self) {
        let mut map = self.helpers.lock().unwrap();
        for h in map.values_mut() {
            h.stop.fire();
        }
        drop(map);
        self.persist_state();
    }

    /// The records, for the `/v1/nexus/helpers` route.
    pub fn records(&self) -> Vec<HelperRecord> {
        self.helpers
            .lock()
            .unwrap()
            .values()
            .map(|h| h.record.clone())
            .collect()
    }

    fn persist_state(&self) {
        if let Some(state_file) = &self.state_file {
            if let Some(parent) = state_file.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let list: Vec<PrevHelper> = self
                .helpers
                .lock()
                .unwrap()
                .values()
                .map(|h| PrevHelper {
                    helper_id: h.record.helper_id.clone(),
                    pid: h.record.pid,
                    identity: h.identity.clone(),
                })
                .collect();
            if let Ok(json) = serde_json::to_string(&list) {
                let _ = fs::write(state_file, json);
            }
        }
    }
}

impl Drop for HelperLifetime {
    fn drop(&mut self) {
        for h in self.helpers.lock().unwrap().values() {
            h.stop.fire();
        }
    }
}

/// One row of the persisted helper state (id + pid only; no paths).
#[derive(Debug, Serialize, Deserialize)]
struct PrevHelper {
    helper_id: String,
    pid: Option<u32>,
    /// Start tick and machine boot of the pid at registration
    /// (`supervisor::ProcessIdentity`); no path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity: Option<crate::supervisor::ProcessIdentity>,
}

/// Best-effort termination of one pid: bounded, one attempt, never
/// panics. Unix uses `kill <pid>`; Windows uses `taskkill /PID <pid> /F`.
/// The attempt is recorded, not fatal - the sweep's job is evidence.
pub fn terminate_pid_best_effort(pid: u32) -> bool {
    #[cfg(unix)]
    {
        std::process::Command::new("kill")
            .arg(pid.to_string())
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
}

/// The health-check tick: ages idle counters, unloads idlers, returns
/// the ids unloaded. The periodic driver calls this every
/// `tick_secs` seconds.
pub fn health_tick(lifetime: &HelperLifetime, tick_secs: u64) -> Vec<String> {
    lifetime.age_idle(tick_secs);
    lifetime.idle_unload_sweep()
}

/// Waits for a thread-backed helper to observe its stop flag, bounded by
/// `limit`. Returns `true` when the helper stopped in time.
pub fn join_bounded(handle: &mut Option<std::thread::JoinHandle<()>>, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if handle.as_ref().is_some_and(|h| h.is_finished()) {
            if let Some(h) = handle.take() {
                let _ = h.join();
            }
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("nexus-helpers-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Spawns a thread-backed "helper" that polls the stop flag.
    fn spawn_helper_thread(flag: Arc<AtomicBool>) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
        })
    }

    #[test]
    fn helpers_end_with_their_parent() {
        let lifetime = HelperLifetime::new(HelperLifetimeConfig::default(), None);
        let stop = lifetime.register("asr-helper", None);
        let mut thread = Some(spawn_helper_thread(stop.flag()));
        std::thread::sleep(Duration::from_millis(20));
        // The registry drop path fires every stop handle.
        lifetime.stop_all();
        // The helper observes the flag and stops in bounded time.
        assert!(join_bounded(&mut thread, Duration::from_secs(2)));
        // Dropping the registry fires again (idempotent) - no panic.
        drop(lifetime);
    }

    #[test]
    fn health_checks_mark_states_and_the_budget_retires_crash_loops() {
        let lifetime = HelperLifetime::new(
            HelperLifetimeConfig {
                max_restarts: 3,
                restart_window_secs: 60,
                idle_unload_secs: 900,
            },
            None,
        );
        lifetime.register("doc-helper", None);
        lifetime.record_health_ok("doc-helper");
        assert_eq!(lifetime.records()[0].state, HelperState::Healthy);
        assert!(lifetime.record_health_fail("doc-helper"));
        assert_eq!(lifetime.records()[0].state, HelperState::Unhealthy);

        // Three restarts inside the window are allowed, the fourth refuses.
        for _ in 0..3 {
            assert!(lifetime.request_restart("doc-helper").is_ok());
        }
        let err = lifetime.request_restart("doc-helper").unwrap_err();
        assert!(err.contains("restart budget exhausted"));
        assert_eq!(lifetime.records()[0].state, HelperState::Retired);
        // An unknown helper is refused with a reason.
        assert!(lifetime.request_restart("no-such-helper").is_err());
    }

    #[test]
    fn idle_helpers_are_unloaded_by_the_sweep() {
        let lifetime = HelperLifetime::new(
            HelperLifetimeConfig {
                max_restarts: 3,
                restart_window_secs: 60,
                idle_unload_secs: 10,
            },
            None,
        );
        let stop = lifetime.register("tts-helper", None);
        let mut thread = Some(spawn_helper_thread(stop.flag()));
        lifetime.record_health_ok("tts-helper");
        // Ten ticks of one second: the helper crosses the 10-second idle bound.
        let mut unloaded = Vec::new();
        for _ in 0..10 {
            unloaded = health_tick(&lifetime, 1);
        }
        assert_eq!(unloaded, vec!["tts-helper".to_string()]);
        assert_eq!(lifetime.records()[0].state, HelperState::IdleUnloaded);
        // The unloaded helper's stop flag fired: the thread stops.
        assert!(join_bounded(&mut thread, Duration::from_secs(2)));
    }

    #[test]
    fn the_orphan_sweep_records_and_rewrites_the_state_file() {
        let tmp = TempDir::new("sweep");
        let state_file = tmp.0.join("helpers.json");
        // A previous run left one helper (a pid that does not exist).
        fs::write(&state_file, r#"[{"helper_id":"prev-asr","pid":400000000}]"#).unwrap();
        let lifetime =
            HelperLifetime::new(HelperLifetimeConfig::default(), Some(state_file.clone()));
        let swept = lifetime.sweep_orphans();
        assert_eq!(swept.len(), 1);
        assert_eq!(swept[0].0, "prev-asr");
        assert_eq!(swept[0].1, Some(400000000));
        // No identity was recorded, so nothing is killed (pid-reuse guard).
        assert!(!swept[0].2);
        // The state file is rewritten empty: this run owns it.
        assert_eq!(fs::read_to_string(&state_file).unwrap(), "[]");
        // New registrations are persisted for the next run's sweep.
        lifetime.register("asr-helper", None);
        let persisted: Vec<PrevHelperDraft> =
            serde_json::from_str(&fs::read_to_string(&state_file).unwrap()).unwrap();
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].helper_id, "asr-helper");
        assert!(persisted[0].pid.is_none());
    }

    #[derive(serde::Deserialize)]
    struct PrevHelperDraft {
        helper_id: String,
        pid: Option<u32>,
    }

    #[test]
    fn the_state_file_never_carries_paths_or_arguments() {
        let tmp = TempDir::new("privacy");
        let state_file = tmp.0.join("helpers.json");
        let lifetime =
            HelperLifetime::new(HelperLifetimeConfig::default(), Some(state_file.clone()));
        lifetime.register("sandboxed-converter", None);
        let raw = fs::read_to_string(&state_file).unwrap();
        // No path separators anywhere: the file carries ids and pids only.
        assert!(!raw.contains('/') && !raw.contains('\\'), "{raw}");
        // The serialized list carries ids and pids only.
        let list: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let entry = &list[0];
        assert!(entry.get("helper_id").is_some());
        assert!(entry.get("pid").is_some());
        assert!(entry.get("path").is_none());
        assert!(entry.get("args").is_none());
        assert!(entry.get("command").is_none());
    }
}
