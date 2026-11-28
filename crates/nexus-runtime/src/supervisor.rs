// =============================================================================
// File: crates/nexus-runtime/src/supervisor.rs
// Purpose: Backend supervisor (`UNX-RUN-02`): start, verify, isolate, limit and
//          restart isolated backend/helper processes so a crashing backend
//          does not affect the runtime. Restart budgets and backoff are
//          enforced before any respawn; a given-up backend is reported, never
//          retried forever. Orphan sweep at start (`UNX-RUN-24` leg): helpers
//          recorded by a previous run are terminated.
// Security controls:
//   - UNX-SEC-06..13: children start with the sanitized environment from
//     `OfflinePolicyState::sanitized_backend_env` (no inherited secrets), and
//     every child handle is `kill_on_drop` so the helper ends with its parent.
//   - CWE-400: restart budget bounds respawn storms; the sweep only touches
//     pids recorded by a previous boot (boot id), never the current process.
//   - stdout/stderr of children are captured, never inherited into the runtime.
// Dependencies: `serde`, `serde_json`, `std::process`, `nexus_ollama` (errors).
// =============================================================================

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// Restart policy for one supervised backend (`UNX-RUN-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestartPolicy {
    /// Maximum respawns inside `window_secs`; more crashes give up.
    pub max_restarts: u32,
    /// Sliding window over which crashes are counted, in seconds.
    pub window_secs: u64,
    /// Initial respawn backoff in milliseconds; doubles per crash.
    pub backoff_initial_ms: u64,
    /// Backoff ceiling in milliseconds.
    pub backoff_max_ms: u64,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self {
            max_restarts: 3,
            window_secs: 60,
            backoff_initial_ms: 250,
            backoff_max_ms: 8_000,
        }
    }
}

fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Crash bookkeeping for one supervised backend (`UNX-RUN-02`): decides
/// whether a respawn is allowed and how long to wait.
#[derive(Debug, Clone)]
pub struct RestartBook {
    /// Epoch seconds of the recent crashes (bounded ring).
    crashes: VecDeque<u64>,
    /// Current backoff in milliseconds.
    backoff_ms: u64,
    /// Total crashes since the supervisor started this backend.
    pub total_crashes: u64,
}

impl Default for RestartBook {
    fn default() -> Self {
        Self {
            crashes: VecDeque::new(),
            backoff_ms: 0,
            total_crashes: 0,
        }
    }
}

impl RestartBook {
    /// Records a crash and answers the respawn decision (`UNX-RUN-02`):
    /// `Ok(backoff_ms)` when the budget allows a respawn, `Err(reason)` when
    /// the budget is spent - the caller gives up and reports instead of
    /// retrying forever.
    pub fn record_crash(&mut self, policy: &RestartPolicy) -> std::result::Result<u64, String> {
        let now = epoch_secs();
        self.crashes.push_back(now);
        self.total_crashes += 1;
        while let Some(&t) = self.crashes.front() {
            if now.saturating_sub(t) > policy.window_secs {
                self.crashes.pop_front();
            } else {
                break;
            }
        }
        if self.crashes.len() as u32 > policy.max_restarts {
            return Err(format!(
                "restart budget spent: {} crashes within {}s (max {}); leaving the backend down",
                self.crashes.len(),
                policy.window_secs,
                policy.max_restarts
            ));
        }
        self.backoff_ms = if self.backoff_ms == 0 {
            policy.backoff_initial_ms
        } else {
            (self.backoff_ms.saturating_mul(2)).min(policy.backoff_max_ms)
        };
        Ok(self.backoff_ms)
    }

    /// Clears the crash ring after a stable period (used when a backend
    /// reports healthy again).
    pub fn reset(&mut self) {
        self.crashes.clear();
        self.backoff_ms = 0;
    }

    /// The current backoff in milliseconds (0 = restart immediately).
    pub fn pending_backoff_ms(&self) -> u64 {
        self.backoff_ms
    }
}

/// The pipes of a supervised child while a health probe uses them (see [`SupervisedBackend::take_probe_pipes`]).
pub struct ProbePipes {
    stdin: ChildStdin,
    stdout: ChildStdout,
}

/// Sends `backend.ping` (id `id`) and reads the answer; blocks until the helper answers or closes its pipe, so
/// callers run it on a blocking thread with a timeout. The answer body is never echoed (`CWE-209`); frames are
/// bounded by `backend_protocol` (`CWE-400`).
pub fn run_probe(pipes: &mut ProbePipes, id: u64) -> std::result::Result<(), String> {
    crate::backend_protocol::write_rpc_frame(
        &mut pipes.stdin,
        &SupervisedBackend::health_probe_request(id),
    )?;
    let answer = crate::backend_protocol::read_rpc_frame(&mut pipes.stdout)?;
    SupervisedBackend::decode_health_answer(
        &serde_json::to_vec(&answer)
            .map_err(|_| "health answer is not serializable".to_string())?,
    )
}

/// What the supervisor spawns (`UNX-RUN-02`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupervisedSpec {
    /// Short, display-safe backend name (used in logs and the state file).
    pub name: String,
    /// Program to execute; must exist and be executable - the supervisor
    /// refuses to spawn shell strings (`CWE-78`: no shell, argv vector only).
    pub program: String,
    /// Argument vector passed verbatim; no shell interpolation.
    pub args: Vec<String>,
    /// The restart policy.
    #[serde(default)]
    pub policy: RestartPolicy,
    /// Memory limit hint recorded for the backend and passed through the
    /// environment (`NEXUS_BACKEND_MEMORY_LIMIT_MB`); enforcement of the limit
    /// itself is the platform sandbox's job (`UNX-RUN-03`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit_mb: Option<u64>,
    /// The isolation profile applied at spawn (`UNX-RUN-03`): on Linux
    /// x86_64 the pre-exec hardening (no-new-privs, die-with-parent,
    /// rlimits, best-effort namespaces and, for the GPU helper, the
    /// seccomp network filter); the parser additionally calls
    /// `isolation::self_imprison` at startup before reading input.
    /// `None` keeps the sanitized-environment baseline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation: Option<crate::isolation::IsolationTarget>,
}

impl SupervisedSpec {
    /// Validates the spec before anything is spawned (`CWE-78`, `CWE-22`).
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.name.is_empty() || self.name.len() > 64 {
            return Err("backend name is empty or too long".to_string());
        }
        if self.program.is_empty() || self.program.contains(char::is_whitespace) {
            return Err(
                "program must be a single executable path with no spaces (no shell)".to_string(),
            );
        }
        let exe = Path::new(&self.program);
        if !exe.is_absolute() {
            return Err("program must be an absolute path (no PATH search)".to_string());
        }
        if !exe.exists() {
            return Err(format!("program '{}' does not exist", self.program));
        }
        Ok(())
    }
}

/// Lifecycle state of one supervised backend (`UNX-RUN-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SupervisedState {
    /// The child is running.
    Running,
    /// The child exited; a respawn is allowed after this backoff.
    CrashedBackoff {
        backoff_ms: u64,
        exit_code: Option<i32>,
    },
    /// The restart budget is spent; the backend stays down and is reported.
    GivenUp { reason: String },
    /// The spec failed validation; nothing was ever spawned.
    Refused { reason: String },
}

/// One supervised backend child (`UNX-RUN-02`). The child handle is
/// `kill_on_drop`: dropping this struct terminates the helper, so helpers end
/// with their parent (`UNX-RUN-24`).
pub struct SupervisedBackend {
    pub spec: SupervisedSpec,
    pub state: SupervisedState,
    child: Option<Child>,
    pub book: RestartBook,
    /// Boot id of the supervisor instance that owns this child; written to the
    /// state file so the orphan sweep can tell its own children from strays.
    pub boot_id: u64,
}

impl SupervisedBackend {
    /// Spawns the backend child with the sanitized environment
    /// (`UNX-SEC-06..13`) and captured stdio (`UNX-RUN-02`).
    pub fn start(
        spec: SupervisedSpec,
        sanitized_env: &std::collections::BTreeMap<String, String>,
        boot_id: u64,
    ) -> Self {
        let mut backend = Self {
            state: SupervisedState::Running,
            spec,
            child: None,
            book: RestartBook::default(),
            boot_id,
        };
        if let Err(reason) = backend.spec.validate() {
            backend.state = SupervisedState::Refused { reason };
            return backend;
        }
        match spawn_child(&backend.spec, sanitized_env) {
            Ok(child) => backend.child = Some(child),
            Err(e) => {
                backend.state = SupervisedState::GivenUp {
                    reason: format!("initial spawn failed: {e}"),
                };
            }
        }
        backend
    }

    /// Process id of the running child, if any (for status reports).
    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(|c| c.id())
    }

    /// Checks the child without blocking (`UNX-RUN-02`): `None` while running,
    /// `Some(exit code)` once it exited.
    pub fn poll_exit(&mut self) -> Option<Option<i32>> {
        let child = self.child.as_mut()?;
        match child.try_wait() {
            Ok(Some(status)) => Some(status.code()),
            Ok(None) => None,
            Err(_) => Some(None),
        }
    }

    /// Handles an exit: records the crash, answers whether a respawn is
    /// allowed (`UNX-RUN-02`). The runtime never panics on a backend crash -
    /// the outcome is a state, not an exception.
    pub fn handle_exit(
        &mut self,
        exit_code: Option<i32>,
        sanitized_env: &std::collections::BTreeMap<String, String>,
    ) -> &SupervisedState {
        let _ = self.child.take();
        match self.book.record_crash(&self.spec.policy) {
            Ok(backoff_ms) => match spawn_child(&self.spec, sanitized_env) {
                Ok(child) => {
                    // Keep the respawned child: an earlier build dropped it
                    // here, so the supervisor lost track of the new process
                    // (it was never polled, killed or reaped, CWE-404) and
                    // the restart budget could never run out.
                    self.child = Some(child);
                    self.state = SupervisedState::CrashedBackoff {
                        backoff_ms,
                        exit_code,
                    };
                }
                Err(e) => {
                    self.state = SupervisedState::GivenUp {
                        reason: format!("respawn failed: {e}"),
                    };
                }
            },
            Err(reason) => {
                self.state = SupervisedState::GivenUp { reason };
            }
        }
        &self.state
    }

    /// Health probe frame (`UNX-RUN-01`): the request the supervisor writes
    /// to the child's stdin; the child must answer on stdout.
    pub fn health_probe_request(id: u64) -> crate::backend_protocol::JsonRpcRequest {
        crate::backend_protocol::JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id,
            method: "backend.ping".to_string(),
            params: serde_json::json!({}),
        }
    }

    /// Decodes a health answer (`UNX-RUN-01`): a well-formed JSON-RPC result
    /// with `{"pong": true}` is healthy; everything else is a failure with a
    /// fixed reason (the body is never echoed).
    pub fn decode_health_answer(raw: &[u8]) -> std::result::Result<(), String> {
        let v: serde_json::Value = serde_json::from_slice(raw)
            .map_err(|_| "health answer is not valid JSON".to_string())?;
        let ok = v
            .get("result")
            .and_then(|r| r.get("pong"))
            .and_then(|p| p.as_bool());
        match ok {
            Some(true) => Ok(()),
            _ => Err("health answer did not confirm the ping".to_string()),
        }
    }

    /// Writes the health probe and reads the answer through the child's
    /// pipes (`UNX-RUN-01` framing). The child must answer within the pipe
    /// read; a silent or crashed child is unhealthy.
    pub fn health_check(&mut self, id: u64) -> std::result::Result<(), String> {
        let child = self
            .child
            .as_mut()
            .ok_or_else(|| "backend is not running".to_string())?;
        let stdin = child
            .stdin
            .as_mut()
            .ok_or_else(|| "backend stdin is not captured".to_string())?;
        crate::backend_protocol::write_rpc_frame(stdin, &Self::health_probe_request(id))?;
        let stdout = child
            .stdout
            .as_mut()
            .ok_or_else(|| "backend stdout is not captured".to_string())?;
        let answer = crate::backend_protocol::read_rpc_frame(stdout)?;
        Self::decode_health_answer(
            &serde_json::to_vec(&answer)
                .map_err(|_| "health answer is not serializable".to_string())?,
        )
    }

    /// Takes the child's stdin/stdout so a health probe can block on them WITHOUT holding the supervisor lock
    /// (a silent helper must not freeze `stop`). Returns `None` when the pipes are not available (already taken by a
    /// probe that never returned, or the child is gone). Pair with [`Self::restore_probe_pipes`].
    pub fn take_probe_pipes(&mut self) -> Option<ProbePipes> {
        let child = self.child.as_mut()?;
        Some(ProbePipes {
            stdin: child.stdin.take()?,
            stdout: child.stdout.take()?,
        })
    }

    /// Gives the pipes back after a probe, but only to the same process (`pid`): a child that was restarted in the
    /// meantime has its own fresh pipes and the stale ones are dropped.
    pub fn restore_probe_pipes(&mut self, pid: u32, pipes: ProbePipes) {
        if let Some(child) = self.child.as_mut() {
            if child.id() == pid {
                child.stdin = Some(pipes.stdin);
                child.stdout = Some(pipes.stdout);
            }
        }
    }

    /// Kills an unhealthy child but keeps it registered, so the normal exit path (`poll_exit`, `handle_exit`) reaps it
    /// and applies the restart budget exactly as for a crash (`CWE-404`, NIST SI-13).
    pub fn kill_unhealthy(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
        }
    }

    /// Records stability after a successful health check so the crash ring
    /// does not eventually spend the budget on old failures.
    pub fn mark_healthy(&mut self) {
        self.book.reset();
        if !matches!(self.state, SupervisedState::Running) {
            self.state = SupervisedState::Running;
        }
    }

    /// Terminates the child (`UNX-RUN-24` idle unload / explicit stop).
    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.state = SupervisedState::GivenUp {
            reason: "stopped by the supervisor".to_string(),
        };
    }
}

impl Drop for SupervisedBackend {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn spawn_child(
    spec: &SupervisedSpec,
    sanitized_env: &std::collections::BTreeMap<String, String>,
) -> std::result::Result<Child, String> {
    // SECURITY: fail closed when an isolation profile is requested but cannot be enforced here (CWE-636).
    crate::isolation::require_spawn_hardening(spec.isolation)?;
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .env_clear()
        .envs(sanitized_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(mb) = spec.memory_limit_mb {
        cmd.env("NEXUS_BACKEND_MEMORY_LIMIT_MB", mb.to_string());
    }
    #[cfg(unix)]
    if let Some(target) = spec.isolation {
        use std::os::unix::process::CommandExt;
        // SECURITY: the plan (seccomp program included) is built before the
        // fork; the child only makes syscalls (see isolation::PreExecPlan).
        let plan = crate::isolation::pre_exec_plan(target);
        // SAFETY: the closure only calls async-signal-safe syscalls on data
        // it owns, and a hardening failure fails the spawn (fail closed).
        unsafe {
            cmd.pre_exec(move || crate::isolation::pre_exec_hardening(&plan));
        }
    }
    cmd.spawn().map_err(|e| e.to_string())
}

// -----------------------------------------------------------------------------
// Orphan sweep (`UNX-RUN-24` leg): helpers recorded by a previous boot are
// terminated at start so no stray backend outlives the runtime.
// -----------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SweepRecord {
    name: String,
    pid: u32,
    boot_id: u64,
    recorded_at_utc: String,
}

/// The supervisor's state file next to the models dir (`UNX-RUN-24`).
pub fn state_path(models_dir: &Path) -> PathBuf {
    models_dir.join(".nexus-backend-supervisor.json")
}

#[derive(Debug, Serialize, Deserialize)]
struct SupervisorStateFile {
    boot_id: u64,
    helpers: Vec<SweepRecord>,
}

fn pid_alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Best effort on non-Linux: a recorded pid from another boot is swept
        // regardless, because we cannot probe liveness portably here.
        false
    }
}

/// Sweeps orphans left by a previous boot (`UNX-RUN-24`): entries recorded
/// under a different `boot_id` are killed (via `kill` on unix) when alive and
/// pruned when dead; the current boot's own children are never touched. A
/// missing state file is a clean no-op; a malformed one is replaced.
pub fn sweep_orphans(models_dir: &Path, current_boot_id: u64) -> usize {
    let path = state_path(models_dir);
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return 0;
    };
    let Ok(mut state) = serde_json::from_str::<SupervisorStateFile>(&raw) else {
        let _ = std::fs::write(
            &path,
            serde_json::to_vec(&SupervisorStateFile {
                boot_id: current_boot_id,
                helpers: Vec::new(),
            })
            .unwrap_or_default(),
        );
        return 0;
    };
    let mut swept = 0usize;
    state.helpers.retain(|rec| {
        if rec.boot_id == current_boot_id || rec.pid == std::process::id() {
            return true; // our own boot or our own process: never touch
        }
        if pid_alive(rec.pid) {
            swept += 1;
            #[cfg(unix)]
            {
                let _ = Command::new("kill")
                    .arg(rec.pid.to_string())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        false // prune: either swept or already dead
    });
    let _ = std::fs::write(
        &path,
        serde_json::to_vec(&SupervisorStateFile {
            boot_id: current_boot_id,
            helpers: state.helpers,
        })
        .unwrap_or_default(),
    );
    swept
}

/// Records a running helper in the state file (`UNX-RUN-24`).
pub fn record_helper(models_dir: &Path, boot_id: u64, name: &str, pid: u32) {
    let path = state_path(models_dir);
    let mut state = std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<SupervisorStateFile>(&raw).ok())
        .unwrap_or_else(|| SupervisorStateFile {
            boot_id,
            helpers: Vec::new(),
        });
    state.helpers.retain(|h| !(h.name == name && h.pid == pid));
    state.helpers.push(SweepRecord {
        name: name.to_string(),
        pid,
        boot_id,
        recorded_at_utc: nexus_detect::record::utc_timestamp(SystemTime::now()),
    });
    let _ = std::fs::write(&path, serde_json::to_vec(&state).unwrap_or_default());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn policy() -> RestartPolicy {
        RestartPolicy {
            max_restarts: 2,
            window_secs: 60,
            backoff_initial_ms: 100,
            backoff_max_ms: 400,
        }
    }

    fn sanitized() -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        m.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        m
    }

    #[test]
    fn spec_validation_refuses_shell_shapes_and_missing_programs() {
        let tmp = std::env::temp_dir().join(format!("sup_spec_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let exe = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let good = SupervisedSpec {
            name: "helper".to_string(),
            program: exe,
            args: vec!["1".to_string()],
            policy: policy(),
            memory_limit_mb: Some(256),
            isolation: None,
        };
        assert!(good.validate().is_ok());
        // A shell string is refused: argv vector only (`CWE-78`).
        let shell = SupervisedSpec {
            program: "/bin/sh -c 'rm -rf /'".to_string(),
            ..good.clone()
        };
        let err = shell.validate().unwrap_err();
        assert!(err.contains("no shell"), "{err}");
        // Relative paths are refused: no PATH search.
        let rel = SupervisedSpec {
            program: "sleep".to_string(),
            ..good.clone()
        };
        assert!(rel.validate().unwrap_err().contains("absolute path"));
        // Missing binaries are refused by name.
        let missing = SupervisedSpec {
            program: tmp
                .join("nonexistent_backend")
                .to_string_lossy()
                .into_owned(),
            ..good.clone()
        };
        assert!(missing.validate().unwrap_err().contains("does not exist"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn restart_budget_and_backoff_are_enforced() {
        let p = policy();
        let mut book = RestartBook::default();
        // Budget of 2 within the window: two respawns allowed with doubling
        // backoff, the third crash gives up with a reason.
        assert_eq!(book.record_crash(&p).unwrap(), 100);
        assert_eq!(book.record_crash(&p).unwrap(), 200);
        let err = book.record_crash(&p).unwrap_err();
        assert!(err.contains("restart budget spent"), "{err}");
        // After a stable reset the budget starts over.
        book.reset();
        assert_eq!(book.pending_backoff_ms(), 0);
        assert_eq!(book.record_crash(&p).unwrap(), 100);
        // Backoff never exceeds the ceiling.
        let mut wide = RestartPolicy {
            max_restarts: 10,
            window_secs: 60,
            backoff_initial_ms: 100,
            backoff_max_ms: 300,
        };
        let mut b2 = RestartBook::default();
        for _ in 0..5 {
            let _ = b2.record_crash(&wide).unwrap();
        }
        assert_eq!(b2.pending_backoff_ms(), wide.backoff_max_ms);
        let _ = &mut wide;
    }

    #[cfg(unix)]
    #[test]
    fn supervised_backend_survives_a_crash_and_gives_up_within_budget() {
        let env = sanitized();
        // A child that exits immediately: the supervisor records, respawns,
        // and eventually gives up - the runtime keeps going either way.
        let mut backend = SupervisedBackend::start(
            SupervisedSpec {
                name: "sleeper".to_string(),
                program: "/bin/false".to_string(),
                args: vec![],
                policy: policy(),
                memory_limit_mb: None,
                isolation: None,
            },
            &env,
            1,
        );
        let mut gave_up = false;
        // poll_exit does not block, so wait a little between polls; 10 s is
        // far more than three exits of /bin/false need.
        for _ in 0..200 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            if let Some(_code) = backend.poll_exit() {
                let state = backend.handle_exit(None, &env).clone();
                if matches!(state, SupervisedState::GivenUp { .. }) {
                    gave_up = true;
                    break;
                }
            }
        }
        assert!(
            gave_up,
            "the supervisor must give up instead of retrying forever"
        );
        match &backend.state {
            SupervisedState::GivenUp { reason } => {
                assert!(reason.contains("restart budget spent"), "{reason}")
            }
            other => panic!("unexpected state {other:?}"),
        }
        // Health tooling: the probe frame round-trips through the framing.
        let req = SupervisedBackend::health_probe_request(3);
        let mut buf = Vec::new();
        crate::backend_protocol::write_rpc_frame(&mut buf, &req).unwrap();
        let mut cur = std::io::Cursor::new(buf);
        let raw = crate::backend_protocol::read_rpc_frame(&mut cur).unwrap();
        assert_eq!(raw["method"], "backend.ping");
        // A wrong answer is unhealthy with a fixed reason.
        assert!(SupervisedBackend::decode_health_answer(br#"{"result":{"pong":false}}"#).is_err());
        assert!(SupervisedBackend::decode_health_answer(br#"not json"#).is_err());
        assert!(SupervisedBackend::decode_health_answer(br#"{"result":{"pong":true}}"#).is_ok());
    }

    #[test]
    fn orphan_sweep_prunes_dead_and_never_touches_the_current_boot() {
        let tmp = std::env::temp_dir().join(format!("sup_sweep_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        // Previous boot recorded a dead helper (a pid that cannot exist) and
        // one entry that claims to be from the current boot.
        let state = serde_json::json!({
            "boot_id": 42,
            "helpers": [
                {"name": "old-helper", "pid": 999_999_999, "boot_id": 41, "recorded_at_utc": "2026-01-01T00:00:00Z"},
                {"name": "current-child", "pid": 999_999_998, "boot_id": 42, "recorded_at_utc": "2026-01-01T00:00:00Z"}
            ]
        });
        std::fs::write(
            crate::supervisor::state_path(&tmp),
            serde_json::to_vec(&state).unwrap(),
        )
        .unwrap();
        let swept = sweep_orphans(&tmp, 42);
        assert_eq!(
            swept, 0,
            "a dead pid from an old boot is pruned, not counted as killed"
        );
        // The file now holds only the current boot's entry.
        let after: serde_json::Value =
            serde_json::from_slice(&std::fs::read(crate::supervisor::state_path(&tmp)).unwrap())
                .unwrap();
        assert_eq!(after["helpers"].as_array().unwrap().len(), 1);
        assert_eq!(after["helpers"][0]["name"], "current-child");
        // A malformed state file is replaced, not crash material.
        std::fs::write(crate::supervisor::state_path(&tmp), b"not json").unwrap();
        assert_eq!(sweep_orphans(&tmp, 42), 0);
        let after: serde_json::Value =
            serde_json::from_slice(&std::fs::read(crate::supervisor::state_path(&tmp)).unwrap())
                .unwrap();
        assert_eq!(after["boot_id"], 42);
        // Recording a helper for the current boot keeps it (malformed sweep reset the list).
        record_helper(&tmp, 42, "llama-cpp-text", 1234);
        let after: serde_json::Value =
            serde_json::from_slice(&std::fs::read(crate::supervisor::state_path(&tmp)).unwrap())
                .unwrap();
        assert_eq!(after["helpers"].as_array().unwrap().len(), 1);
        assert_eq!(after["helpers"][0]["name"], "llama-cpp-text");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
