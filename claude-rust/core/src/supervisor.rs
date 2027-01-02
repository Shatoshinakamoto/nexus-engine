//! File: claude-rust/core/src/supervisor.rs
//!
//! Purpose: starts, watches and stops the local NEXUS services (proxy, runtime, MCP gateway) and detects Ollama,
//! following the state machine of plan section 4.4: stopped → starting → running ⇄ unhealthy → crashed →
//! automatic restart with back-off (1, 2, 4 … 30 s, at most 5 restarts in 10 minutes), external when the port
//! already answers, unavailable when the program is missing. Port of claude-electron `src/main/supervisor.ts`.
//! Inputs: the validated settings (programs, ports, arguments), launch plans (crate::launch), key-store values for
//! `${secret:NAME}` references, health probes on 127.0.0.1, child events (crate::spawn), the last session's
//! pids.json.
//! Outputs: ServiceStatus updates and log lines (sent to the window as events), activity-log entries, pids.json.
//! Security:
//!  - Only programs from the validated settings run, without a shell, bound to 127.0.0.1 (crate::launch reserves
//!    the bind flags; CWE-78, NIST SC-7). Secrets are resolved from the key store only at start time and never
//!    logged (CWE-532, CWE-798); the gateway token is 32 CSPRNG bytes held in memory for this session only.
//!    NTI-86: the gateway's approver token (owner approvals, `/v1/approvals`) is another 32 CSPRNG bytes, also memory
//!    only, never given to the proxy or the window, so the caller of a tool can never approve its own call (NIST AC-5).
//!    NTI-103: the proxy's approval routes have their own approver token. Both are new for every start of the
//!    service, and the shell uses them only with a service of its own ([`ServiceState::is_own`], CWE-522).
//!  - Never stops a process it did not start: a service that already answers on its port is "external" unless
//!    the orphan check proves it is this app's own child from the last session (CWE-283).
//!  - Bounded restarts (crash-loop guard), bounded logs, fixed timeouts (CWE-400).
//!  - No service starts by itself before the first-run setup was finished or skipped (plan section 5.5), so a
//!    program the person has not seen is never run unasked at the first launch (CWE-427, CWE-829).
//!  - An engine state file chosen in the settings (plan section 5.6) is checked before every proxy start: it must
//!    still be the person's own SQLite file that no other user can change; otherwise the proxy is not started and
//!    the refusal is audited (CWE-73, CWE-367, CWE-732; NIST AU-2).
//!  - Starts, stops, crash-loop trips and adoptions are written to the activity log (NIST AU-2, AU-12).
//!  - One state change at a time per service (E_BUSY). The work of a start runs in its own task, so a caller
//!    that goes away cannot leave a service half started, and every step checks the state again after waiting,
//!    so a late health answer or exit never brings back a service that was stopped.
//!  - pids.json is written one write at a time, each with the newest records, and an exit updates it before a
//!    waiting stop returns, so quitting never leaves a half-written temporary file or an older list behind
//!    (CWE-362, CWE-459).
//!
//! Concurrency: all service state sits behind one mutex that is never held across an `.await`. Status and log
//! events are emitted while it is held, so the window receives them in the order the state changed; the host's
//! emit functions must therefore be quick and must not call back into the supervisor.
//! Dependencies: tokio (time, sync, tasks), crate::launch, crate::spawn, crate::service_logs, crate::http (Probe),
//! crate::rng, crate::js.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use serde_json::{json, Map, Value};
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::Instant;

use crate::approvals::BoxFuture;
use crate::audit::NewAuditEntry;
use crate::audit_log::{entry, now_ms};
use crate::config::{DesktopConfig, McpServer, ServiceKind, SECRET_REF};
use crate::errors::{BridgeError, ErrorCode};
use crate::http::Probe;
use crate::js::{number_value, to_js_json_pretty, utf16_prefix};
use crate::launch::{build_launch_plan, LaunchPaths, LaunchPlan, LaunchSecrets};
use crate::rng::random_hex;
use crate::service_logs::{clean_log_line, LogEntry, LogRing, LogStream, RateGate};
use crate::spawn::{ChildEvent, ChildHandle, ProcIdentity, Signal, Spawned};

/// The health route every NEXUS service answers.
pub const HEALTH_PATH: &str = "/health";
/// Ollama's version route, used to detect it.
pub const OLLAMA_PATH: &str = "/api/version";

/// One of the four services the app shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceId {
    Proxy,
    Runtime,
    Gateway,
    Ollama,
}

impl ServiceId {
    pub const ALL: [ServiceId; 4] = [
        ServiceId::Proxy,
        ServiceId::Runtime,
        ServiceId::Gateway,
        ServiceId::Ollama,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ServiceId::Proxy => "proxy",
            ServiceId::Runtime => "runtime",
            ServiceId::Gateway => "gateway",
            ServiceId::Ollama => "ollama",
        }
    }

    /// The name the window shows.
    pub fn label(self) -> &'static str {
        match self {
            ServiceId::Proxy => "NEXUS Proxy",
            ServiceId::Runtime => "NEXUS Runtime",
            ServiceId::Gateway => "MCP Gateway",
            ServiceId::Ollama => "Ollama",
        }
    }

    /// Allow-list parse of a window-supplied id.
    pub fn parse(s: &str) -> Option<ServiceId> {
        ServiceId::ALL.into_iter().find(|id| id.as_str() == s)
    }

    /// The managed service kind; None for Ollama, which is only detected.
    pub fn kind(self) -> Option<ServiceKind> {
        match self {
            ServiceId::Proxy => Some(ServiceKind::Proxy),
            ServiceId::Runtime => Some(ServiceKind::Runtime),
            ServiceId::Gateway => Some(ServiceKind::Gateway),
            ServiceId::Ollama => None,
        }
    }

    fn index(self) -> usize {
        self as usize
    }
}

impl From<ServiceKind> for ServiceId {
    fn from(kind: ServiceKind) -> Self {
        match kind {
            ServiceKind::Proxy => ServiceId::Proxy,
            ServiceKind::Runtime => ServiceId::Runtime,
            ServiceKind::Gateway => ServiceId::Gateway,
        }
    }
}

/// Lifecycle of one service. `External` means something else already listens on the port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceState {
    Stopped,
    Starting,
    Running,
    Unhealthy,
    Crashed,
    External,
    Unavailable,
}

impl ServiceState {
    pub fn as_str(self) -> &'static str {
        match self {
            ServiceState::Stopped => "stopped",
            ServiceState::Starting => "starting",
            ServiceState::Running => "running",
            ServiceState::Unhealthy => "unhealthy",
            ServiceState::Crashed => "crashed",
            ServiceState::External => "external",
            ServiceState::Unavailable => "unavailable",
        }
    }

    /// Running, Unhealthy or External: something answers on the port.
    pub fn is_up(self) -> bool {
        matches!(
            self,
            ServiceState::Running | ServiceState::Unhealthy | ServiceState::External
        )
    }

    /// Running or Unhealthy: the service answers and is this app's own process, started by it now or proven by the
    /// orphan check to be its child from the last session.
    ///
    /// SECURITY: ask this before sending a secret to the port. With External any program may be listening there
    /// (CWE-522, CWE-346).
    pub fn is_own(self) -> bool {
        matches!(self, ServiceState::Running | ServiceState::Unhealthy)
    }
}

/// What the window shows for one service (claude-ui `ServiceStatus`).
#[derive(Clone, Debug, PartialEq)]
pub struct ServiceStatus {
    pub id: ServiceId,
    pub state: ServiceState,
    /// True when the app starts and stops this service itself.
    pub managed: bool,
    pub port: u16,
    pub pid: Option<u32>,
    pub restarts: u32,
    pub started_at: Option<f64>,
    pub last_error: Option<String>,
    pub version: Option<String>,
    /// True for a service taken over from the last session until the person chose Keep or Stop on Home (PR 4c).
    pub adopted: bool,
}

fn loopback_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

impl ServiceStatus {
    fn new(id: ServiceId, port: u16) -> Self {
        ServiceStatus {
            id,
            state: ServiceState::Stopped,
            managed: id != ServiceId::Ollama,
            port,
            pid: None,
            restarts: 0,
            started_at: None,
            last_error: None,
            version: None,
            adopted: false,
        }
    }

    /// The status in the bridge's JSON shape and key order.
    pub fn to_value(&self) -> Value {
        json!({
            "id": self.id.as_str(),
            "label": self.id.label(),
            "state": self.state.as_str(),
            "managed": self.managed,
            "port": self.port,
            "url": loopback_url(self.port),
            "pid": self.pid,
            "restarts": self.restarts,
            "startedAt": self.started_at.map(number_value),
            "lastError": self.last_error,
            "version": self.version,
            "adopted": self.adopted,
        })
    }
}

/// What the orphan check needs at the next launch (plan section 4.8).
#[derive(Clone, Debug, PartialEq)]
pub struct PidRecord {
    pub pid: u32,
    pub started_at: f64,
    pub exe: String,
    pub start_ticks: Option<String>,
}

impl PidRecord {
    fn to_value(&self) -> Value {
        json!({ "pid": self.pid, "startedAt": number_value(self.started_at), "exe": self.exe, "startTicks": self.start_ticks })
    }

    /// Reads one record of pids.json; anything malformed is ignored.
    fn from_value(v: &Value) -> Option<PidRecord> {
        let pid = v
            .get("pid")?
            .as_f64()
            .filter(|p| p.fract() == 0.0 && *p > 1.0 && *p <= f64::from(u32::MAX))?
            as u32;
        let started_at = v.get("startedAt")?.as_f64()?;
        let exe = v.get("exe")?.as_str()?.to_string();
        let start_ticks = v
            .get("startTicks")
            .and_then(Value::as_str)
            .map(str::to_string);
        Some(PidRecord {
            pid,
            started_at,
            exe,
            start_ticks,
        })
    }
}

/// Timings of the state machine (plan section 4.4); shortened or driven by tokio's paused clock in tests.
#[derive(Clone, Debug)]
pub struct Timings {
    pub start_timeout: Duration,
    pub start_poll: Duration,
    pub health_every: Duration,
    pub health_background: Duration,
    pub stop_grace: Duration,
    pub kill_wait: Duration,
    pub restart_base: Duration,
    pub restart_max: Duration,
    pub crash_window: Duration,
    pub max_restarts: usize,
    pub failed_probes_for_unhealthy: u32,
}

impl Default for Timings {
    fn default() -> Self {
        Timings {
            start_timeout: Duration::from_secs(20),
            start_poll: Duration::from_millis(250),
            health_every: Duration::from_secs(2),
            health_background: Duration::from_secs(10),
            stop_grace: Duration::from_secs(5),
            kill_wait: Duration::from_secs(2),
            restart_base: Duration::from_secs(1),
            restart_max: Duration::from_secs(30),
            crash_window: Duration::from_secs(10 * 60),
            max_restarts: 5,
            failed_probes_for_unhealthy: 3,
        }
    }
}

/// Fixed facts about where things live.
#[derive(Clone, Debug, Default)]
pub struct SupervisorOptions {
    /// The app data folder (services' working folder and database location).
    pub data_dir: String,
    /// The bundled gateway script, or None when this build has none.
    pub gateway_script: Option<String>,
    /// The bundled single-executable gateway (release builds only), used while `services.gateway.binary` is the
    /// default `node`, so no separately installed Node.js is needed (plan section 11.2 step N1).
    pub gateway_program: Option<String>,
    /// True when the data folder was chosen with `--nexus-data-dir`: the runtime then keeps its community-hub
    /// publisher keys and its peer swarm inside it (crate::launch::LaunchPaths::separate_data_dir).
    pub separate_data_dir: bool,
    pub timings: Timings,
}

/// What the supervisor needs from the rest of the app; the app passes real implementations, tests pass fakes.
pub trait SupervisorHost: Send + Sync + 'static {
    /// The current validated settings.
    fn config(&self) -> DesktopConfig;
    /// GET `path` on 127.0.0.1:`port` (2xx = ok) with the body when it is JSON.
    fn probe(&self, port: u16, path: &'static str) -> BoxFuture<Probe>;
    /// True when something accepts connections on the port.
    fn port_in_use(&self, port: u16) -> BoxFuture<bool>;
    /// True when the program that listens on the port runs under another person's account (UIX-21).
    fn of_another_person(&self, _port: u16) -> BoxFuture<bool> {
        Box::pin(async { false })
    }
    /// The absolute path of a configured program, or None.
    fn resolve_program(&self, name: String) -> BoxFuture<Option<String>>;
    /// `<program> --version`.
    fn program_version(&self, program: String) -> BoxFuture<Option<String>>;
    /// Checks a chosen engine state file before the proxy starts (crate::setup_host::engine_state_problem): None
    /// when it can be used, otherwise the plain-English reason. Required, so no host can start the proxy on an
    /// unchecked file.
    fn check_engine_state(&self, path: String) -> BoxFuture<Option<String>>;
    /// Key-store values for `${secret:NAME}` references (None for a missing entry).
    fn resolve_secrets(
        &self,
        names: Vec<String>,
    ) -> BoxFuture<Result<BTreeMap<String, Option<String>>, BridgeError>>;
    /// Starts a process (crate::spawn::OsSpawner in the app).
    fn spawn(&self, plan: &LaunchPlan, program: &str) -> std::io::Result<Spawned>;
    /// Writes an activity-log entry; failures are the host's to report.
    fn audit(&self, fields: NewAuditEntry) -> BoxFuture<()>;
    /// A status changed (called with the supervisor's lock held: be quick, do not call back).
    fn emit_status(&self, status: &ServiceStatus);
    /// A log line for the window (rate-limited; same rules as `emit_status`).
    fn emit_log(&self, entry: &LogEntry);
    /// Every log line, for the log files (same rules as `emit_status`).
    fn write_log(&self, _entry: &LogEntry) {}
    /// A service this app started reached Running (the proxy re-applies saved tuning).
    fn on_running(&self, _kind: ServiceKind) {}
    /// Orphan check: a handle when the recorded process is provably this app's child from the last session.
    fn adopt(&self, _kind: ServiceKind, _record: &PidRecord) -> BoxFuture<Option<Spawned>> {
        Box::pin(async { None })
    }
    /// The process identity of a fresh child (Linux), stored in pids.json.
    fn identify(&self, _pid: u32) -> BoxFuture<Option<ProcIdentity>> {
        Box::pin(async { None })
    }
    /// Reads pids.json (None when there is none).
    fn load_pids(&self) -> BoxFuture<Option<String>>;
    /// Replaces pids.json; failures are ignored (the orphan check is a convenience).
    fn save_pids(&self, text: String) -> BoxFuture<()>;
    /// Wall-clock milliseconds, for the timestamps the window shows.
    fn now(&self) -> f64 {
        now_ms()
    }
}

/// The key-store names the MCP settings refer to with `${secret:NAME}`, first use first.
pub fn secret_refs(config: &DesktopConfig) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for s in &config.mcp.servers {
        let McpServer::Stdio { env, .. } = s else {
            continue;
        };
        for (_, v) in env {
            if let Some(cap) = SECRET_REF.captures(v) {
                if !names.iter().any(|n| n == &cap[1]) {
                    names.push(cap[1].to_string());
                }
            }
        }
    }
    names
}

struct ChildSlot {
    gen: u64,
    handle: Arc<dyn ChildHandle>,
    /// Becomes true once the supervisor has handled the exit.
    exited: watch::Receiver<bool>,
}

struct Slot {
    status: ServiceStatus,
    child: Option<ChildSlot>,
    stopping: bool,
    busy: bool,
    crashes: Vec<Instant>,
    restart: Option<AbortHandle>,
    health: Option<AbortHandle>,
    health_gen: u64,
    failed_probes: u32,
    logs: LogRing,
    gate: RateGate,
    last_stderr: String,
}

impl Slot {
    fn child_gen(&self) -> Option<u64> {
        self.child.as_ref().map(|c| c.gen)
    }

    fn clear_restart(&mut self) {
        if let Some(h) = self.restart.take() {
            h.abort();
        }
    }

    fn clear_health(&mut self) {
        self.health_gen += 1;
        if let Some(h) = self.health.take() {
            h.abort();
        }
    }
}

/// What remains to do after an exit was handled, outside the lock.
enum AfterExit {
    Nothing,
    Forget,
    CrashLoop { message: String, audit: bool },
}

fn seconds(d: Duration) -> u64 {
    (d.as_millis() as f64 / 1000.0).round() as u64
}

fn version_in(body: &Value) -> Option<String> {
    body.get("version")
        .and_then(Value::as_str)
        .map(|v| utf16_prefix(v, 32))
}

/// True for the Node.js releases that can run the bundled MCP gateway: it keeps its state with `node:sqlite`, which
/// works without a flag from 22.13, 23.4 and 24 on (plan section 4.9).
///
/// `version` is what [`SupervisorHost::program_version`] returns (`22.13.0`, also accepted with a leading `v` or a
/// pre-release suffix such as `-rc.1`). Anything that does not start with two numbers is false.
///
/// SECURITY: fails closed. A version that cannot be read never counts as new enough, so the app does not start the
/// gateway on a Node.js that would crash on its first database call (NIST SI-10, CWE-1104).
pub fn node_runs_gateway(version: &str) -> bool {
    let mut parts = version.trim().trim_start_matches('v').split(['.', '-']);
    let major = parts.next().and_then(|p| p.parse::<u32>().ok());
    let minor = parts.next().and_then(|p| p.parse::<u32>().ok());
    match (major, minor) {
        (Some(major), Some(minor)) => {
            major >= 24 || (major == 23 && minor >= 4) || (major == 22 && minor >= 13)
        }
        _ => false,
    }
}

/// A copy of one approver token.
fn token_of(slot: &Mutex<String>) -> String {
    slot.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// The service supervisor. Create it with [`Supervisor::new`], then call [`Supervisor::init`] once.
pub struct Supervisor {
    host: Arc<dyn SupervisorHost>,
    opts: SupervisorOptions,
    slots: Mutex<Vec<Slot>>,
    background: AtomicBool,
    disposed: AtomicBool,
    ollama: Mutex<Option<AbortHandle>>,
    /// One gateway token per app session, shared by the proxy and the gateway (never written to disk).
    gateway_token: String,
    /// NTI-86: the approver token for the gateway's owner approvals, new for every start of the gateway; only the
    /// gateway and this shell hold it (never the proxy, the window or a file).
    approver_token: Mutex<String>,
    /// NTI-103: separate approver token for `nexus-proxy`'s MCP-NX approval routes, new for every start of the
    /// proxy; only the proxy and this shell hold it (never the gateway, the runtime, the window or a file;
    /// NIST AC-5).
    proxy_approver_token: Mutex<String>,
    versions: Mutex<HashMap<String, Option<String>>>,
    pids: Mutex<Vec<(ServiceKind, PidRecord)>>,
    pid_writes: tokio::sync::Mutex<()>,
    next_gen: AtomicU64,
}

/// Clears a service's busy flag however its start ends (finished, failed or panicked).
struct BusyGuard(Arc<Supervisor>, ServiceId);

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.with(self.1, |s| s.busy = false);
    }
}

impl Supervisor {
    /// @throws &'static str when the CSPRNG cannot produce the gateway token (the app then does not start).
    pub fn new(
        host: Arc<dyn SupervisorHost>,
        opts: SupervisorOptions,
    ) -> Result<Arc<Self>, &'static str> {
        // SECURITY: 32 bytes from the OS CSPRNG, memory only (CWE-330, CWE-798).
        let gateway_token = random_hex(32)?;
        // SECURITY: a separate secret for approvals, so the token that calls tools cannot approve them (NIST AC-5).
        let approver_token = random_hex(32)?;
        // SECURITY: a third independent secret for nexus-proxy's MCP-NX approval routes (NTI-103, NIST AC-5).
        let proxy_approver_token = random_hex(32)?;
        let cfg = host.config();
        let slots = ServiceId::ALL
            .iter()
            .map(|&id| {
                let port = id
                    .kind()
                    .map_or(cfg.services.ollama_port, |k| cfg.services.get(k).port);
                Slot {
                    status: ServiceStatus::new(id, port),
                    child: None,
                    stopping: false,
                    busy: false,
                    crashes: vec![],
                    restart: None,
                    health: None,
                    health_gen: 0,
                    failed_probes: 0,
                    logs: LogRing::default(),
                    gate: RateGate::default(),
                    last_stderr: String::new(),
                }
            })
            .collect();
        Ok(Arc::new(Supervisor {
            host,
            opts,
            slots: Mutex::new(slots),
            background: AtomicBool::new(false),
            disposed: AtomicBool::new(false),
            ollama: Mutex::new(None),
            gateway_token,
            approver_token: Mutex::new(approver_token),
            proxy_approver_token: Mutex::new(proxy_approver_token),
            versions: Mutex::new(HashMap::new()),
            pids: Mutex::new(vec![]),
            pid_writes: tokio::sync::Mutex::new(()),
            next_gen: AtomicU64::new(0),
        }))
    }

    /// NTI-86: the approver token for the gateway's `/v1/approvals` routes, for the shell's own calls (crate::bridge
    /// `gatewayApprovals.*`). It is the one the gateway got at its last start. Never sent to the window.
    pub fn approver_token(&self) -> String {
        token_of(&self.approver_token)
    }

    /// NTI-103: the separate approver token for `nexus-proxy`'s `/v1/nexus/mcp/approvals*` routes.
    /// It is the one the proxy got at its last start. Never sent to the window, the gateway, or the runtime.
    pub fn proxy_approver_token(&self) -> String {
        token_of(&self.proxy_approver_token)
    }

    /// Makes a new approver token for the service that is about to start; the runtime has none.
    /// @throws &'static str when the CSPRNG gives nothing; the service must then not start with an old token.
    ///
    /// SECURITY: a token that an earlier process of the service held (or leaked) approves nothing at the next one
    /// (CWE-613, NIST AC-5).
    fn renew_approver_token(&self, kind: ServiceKind) -> Result<(), &'static str> {
        let slot = match kind {
            ServiceKind::Gateway => &self.approver_token,
            ServiceKind::Proxy => &self.proxy_approver_token,
            ServiceKind::Runtime => return Ok(()),
        };
        let fresh = random_hex(32)?;
        *slot.lock().unwrap_or_else(|p| p.into_inner()) = fresh;
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Slot>> {
        // A panic while the lock was held leaves consistent-enough state for the next step; keep going.
        self.slots.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Runs `f` on one service's state with the lock held.
    fn with<R>(&self, id: ServiceId, f: impl FnOnce(&mut Slot) -> R) -> R {
        let mut slots = self.lock();
        f(&mut slots[id.index()])
    }

    fn set(&self, s: &mut Slot, f: impl FnOnce(&mut ServiceStatus)) {
        let (before_state, before_adopted) = (s.status.state, s.status.adopted);
        f(&mut s.status);
        // "Left running from last session" holds only while that same process runs: any other state ends the offer
        // (port of the Electron supervisor's rule).
        let state_changed = s.status.state != before_state;
        let still_running = matches!(
            s.status.state,
            ServiceState::Running | ServiceState::Unhealthy
        );
        if state_changed && !still_running && s.status.adopted == before_adopted {
            s.status.adopted = false;
        }
        self.host.emit_status(&s.status);
    }

    /// Adds a line to a service's log (system lines are cleaned the same way as service output).
    fn log(&self, s: &mut Slot, stream: LogStream, raw: &str) {
        let entry = LogEntry {
            ts: self.host.now(),
            service: s.status.id.as_str(),
            stream,
            line: clean_log_line(raw),
        };
        if stream == LogStream::Stderr && !entry.line.is_empty() {
            s.last_stderr = entry.line.clone();
        }
        self.host.write_log(&entry);
        // SECURITY: at most 200 lines a second reach the window; the ring and files keep the rest (CWE-400).
        if s.gate.allow(Instant::now().into_std()) {
            self.host.emit_log(&entry);
        }
        s.logs.push(entry);
    }

    fn health_interval(&self) -> Duration {
        if self.background.load(Ordering::SeqCst) {
            self.opts.timings.health_background
        } else {
            self.opts.timings.health_every
        }
    }

    /// Every service's status, in the order proxy, runtime, gateway, ollama.
    pub fn list(&self) -> Vec<ServiceStatus> {
        self.lock().iter().map(|s| s.status.clone()).collect()
    }

    pub fn status(&self, id: ServiceId) -> ServiceStatus {
        self.with(id, |s| s.status.clone())
    }

    /// A window-supplied service id.
    /// @throws BridgeError E_BAD_REQUEST for anything but the four known ids.
    pub fn parse_id(id: Option<&Value>) -> Result<ServiceId, BridgeError> {
        // SECURITY: allow-list; nothing else resolves (CWE-1321 has no equivalent here, but the rule is the same).
        id.and_then(Value::as_str)
            .and_then(ServiceId::parse)
            .ok_or_else(|| BridgeError::bad_request("Unknown service."))
    }

    /// The newest `limit` log lines of a service, oldest first.
    pub fn logs(&self, id: Option<&Value>, limit: usize) -> Result<Vec<LogEntry>, BridgeError> {
        let id = Self::parse_id(id)?;
        Ok(self.with(id, |s| s.logs.tail(limit)))
    }

    /// Health checks every 2 s while the window is visible, every 10 s in the background.
    pub fn set_background(&self, background: bool) {
        self.background.store(background, Ordering::SeqCst);
    }

    /// Re-reads ports from the settings (after a save); running services keep their port until restarted.
    pub fn refresh_ports(&self) {
        let cfg = self.host.config();
        let mut slots = self.lock();
        for s in slots.iter_mut() {
            if s.child.is_some() || s.status.state == ServiceState::External {
                continue;
            }
            let port = s
                .status
                .id
                .kind()
                .map_or(cfg.services.ollama_port, |k| cfg.services.get(k).port);
            if port != s.status.port {
                self.set(s, |st| st.port = port);
            }
        }
    }

    /// First look at every service at app start: adopts or marks external what already runs, then auto-starts
    /// enabled services that have auto-start on, once the first-run setup was finished or skipped.
    pub async fn init(self: &Arc<Self>) {
        let records = self.read_pids().await;
        for kind in ServiceKind::ALL {
            let id = ServiceId::from(kind);
            let port = self.status(id).port;
            let probe = self.probe(port, HEALTH_PATH).await;
            if !probe.ok {
                continue;
            }
            let record = records
                .iter()
                .find(|(k, _)| *k == kind)
                .map(|(_, r)| r.clone());
            let adopted = match &record {
                Some(r) => self.host.adopt(kind, r).await,
                None => None,
            };
            match (adopted, record) {
                (Some(spawned), Some(record)) => {
                    let pid = spawned.handle.pid().unwrap_or(record.pid);
                    self.with(id, |s| {
                        self.attach(s, spawned);
                        self.set(s, |st| {
                            st.state = ServiceState::Running;
                            st.managed = true;
                            st.pid = Some(pid);
                            st.started_at = Some(record.started_at);
                            st.last_error = None;
                            // Shows Home's "Left running from last session: Stop / Keep" until answered.
                            st.adopted = true;
                        });
                        self.log(s, LogStream::System, &format!("Left running from the last session (PID {pid}); NEXUS Desktop manages it again."));
                        self.watch_health(s);
                    });
                    // Keep the record, so a later launch can adopt the same process again.
                    self.remember_pid(kind, Some(record));
                    self.host
                        .audit(entry("services.adopt", kind.as_str(), "auto", &format!("Re-attached to PID {pid} after matching its program and start time")))
                        .await;
                }
                _ => self.with(id, |s| self.mark_external(s, &probe.body)),
            }
        }
        self.write_pids().await;
        self.poll_ollama();
        let cfg = self.host.config();
        for kind in ServiceKind::ALL {
            let c = cfg.services.get(kind);
            if !(c.enabled
                && c.auto_start
                && self.status(kind.into()).state == ServiceState::Stopped)
            {
                continue;
            }
            // SECURITY: nothing starts by itself before the first-run setup was finished or skipped. Until then the
            // person has not seen which programs the settings point at, so a program found on PATH is never run
            // unasked (plan section 5.5; CWE-427, CWE-829). The wizard starts the proxy itself when it finishes.
            if !cfg.setup_done {
                self.with(kind.into(), |s| {
                    self.log(
                        s,
                        LogStream::System,
                        "Not started automatically: the first-run setup is not finished yet.",
                    )
                });
                continue;
            }
            let _ = self.start_id(kind.into(), "Auto-start at launch").await;
        }
    }

    /// The health check of every service.
    /// SECURITY: a second person who is signed in can start a program on the port first, and would then get the chats
    /// of this one. Nothing is sent to such a program, and it never counts as running (CWE-290, CWE-346).
    async fn probe(&self, port: u16, path: &'static str) -> Probe {
        if self.host.of_another_person(port).await {
            return Probe {
                ok: false,
                body: Value::Null,
            };
        }
        self.host.probe(port, path).await
    }

    fn mark_external(self: &Arc<Self>, s: &mut Slot, body: &Value) {
        let version = version_in(body);
        self.set(s, |st| {
            st.state = ServiceState::External;
            st.managed = false;
            st.pid = None;
            st.started_at = None;
            st.version = version;
            st.last_error = None;
        });
        let port = s.status.port;
        self.log(s, LogStream::System, &format!("Something already answers on 127.0.0.1:{port}; it was started outside NEXUS Desktop and is left alone."));
        self.watch_health(s);
    }

    /// Ollama is only detected, never started or stopped by the app.
    fn poll_ollama(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let task = tokio::spawn(async move {
            loop {
                let Some(sup) = weak.upgrade() else { return };
                if sup.disposed.load(Ordering::SeqCst) {
                    return;
                }
                let port = sup.host.config().services.ollama_port;
                let r = sup.probe(port, OLLAMA_PATH).await;
                let version = if r.ok { version_in(&r.body) } else { None };
                let other = !r.ok && sup.host.of_another_person(port).await;
                let state = if r.ok {
                    ServiceState::External
                } else {
                    ServiceState::Stopped
                };
                sup.with(ServiceId::Ollama, |s| {
                    if state != s.status.state
                        || port != s.status.port
                        || version != s.status.version
                    {
                        sup.set(s, |st| {
                            st.state = state;
                            st.port = port;
                            st.version = version;
                            st.managed = false;
                            st.last_error = (!r.ok)
                                .then(|| if other {
                                    "The Ollama on this port belongs to somebody else who is signed in on this computer.".to_string()
                                } else {
                                    "Ollama is not running (or not installed).".to_string()
                                });
                        });
                    }
                });
                let wait = sup.opts.timings.health_background;
                drop(sup);
                tokio::time::sleep(wait).await;
            }
        });
        *self.ollama.lock().unwrap_or_else(|p| p.into_inner()) = Some(task.abort_handle());
    }

    /// Starts a managed service. Returns its status, also when it ends up unavailable, external, or stopped
    /// because its port is taken by another program (`lastError` then says what to do).
    /// @throws BridgeError E_BAD_REQUEST for an unknown id, E_BUSY when it is already starting or stopping.
    pub async fn start(
        self: &Arc<Self>,
        id: Option<&Value>,
        reason: &str,
    ) -> Result<ServiceStatus, BridgeError> {
        let id = Self::parse_id(id)?;
        self.start_id(id, reason).await
    }

    async fn start_id(
        self: &Arc<Self>,
        id: ServiceId,
        reason: &str,
    ) -> Result<ServiceStatus, BridgeError> {
        let Some(kind) = id.kind() else {
            return Ok(self.status(id));
        };
        let early = self.with(id, |s| {
            if s.busy {
                return Some(Err(BridgeError::new(
                    ErrorCode::Busy,
                    format!("{} is already starting or stopping.", id.label()),
                )));
            }
            if matches!(
                s.status.state,
                ServiceState::Starting
                    | ServiceState::Running
                    | ServiceState::Unhealthy
                    | ServiceState::External
            ) {
                return Some(Ok(s.status.clone()));
            }
            s.busy = true;
            s.clear_restart();
            None
        });
        if let Some(result) = early {
            return result;
        }
        let me = Arc::clone(self);
        let reason = reason.to_string();
        // The start runs in its own task: a caller that stops waiting cannot interrupt it half-way.
        let task = tokio::spawn(async move {
            let _busy = BusyGuard(Arc::clone(&me), id);
            me.launch(kind, &reason).await
        });
        Ok(task.await.unwrap_or_else(|_| self.status(id)))
    }

    /// Sets a status that ends a start attempt and returns it.
    fn give_up(
        &self,
        id: ServiceId,
        state: ServiceState,
        error: String,
        log: Option<String>,
    ) -> ServiceStatus {
        self.with(id, |s| {
            self.set(s, |st| {
                st.state = state;
                st.last_error = Some(error);
            });
            if let Some(line) = log {
                self.log(s, LogStream::System, &line);
            }
            s.status.clone()
        })
    }

    async fn launch(self: &Arc<Self>, kind: ServiceKind, reason: &str) -> ServiceStatus {
        let id = ServiceId::from(kind);
        let cfg = self.host.config();
        let svc = cfg.services.get(kind).clone();
        let port = svc.port;
        self.with(id, |s| {
            if s.status.port != port {
                self.set(s, |st| st.port = port);
            }
        });
        if !svc.enabled {
            return self.give_up(
                id,
                ServiceState::Stopped,
                "Turned off in Settings › Services.".into(),
                None,
            );
        }
        let probe = self.probe(port, HEALTH_PATH).await;
        if probe.ok {
            return self.with(id, |s| {
                self.mark_external(s, &probe.body);
                s.status.clone()
            });
        }
        if self.host.of_another_person(port).await {
            return self.give_up(
                id,
                ServiceState::Stopped,
                format!("Port {port} is used by somebody else who is signed in on this computer. Choose another port in Settings › Services."),
                Some(format!("Port {port} belongs to a program of another account; nothing was sent to it and nothing was started.")),
            );
        }
        if self.host.port_in_use(port).await {
            // The card shows lastError with the next step; returning the status (not an error) keeps auto-start
            // and the Home buttons on one path.
            return self.give_up(
                id,
                ServiceState::Stopped,
                format!("Port {port} is used by another program. Choose another port in Settings › Services or close that program."),
                Some(format!("Port {port} is taken by a program that does not answer as {}; nothing was started.", id.label())),
            );
        }
        // SECURITY: the bundled program replaces only the default "node"; a program the person entered in Settings
        // is used as they chose it, after the same Node.js version check as before.
        let bundled = if kind == ServiceKind::Gateway && svc.binary == "node" {
            self.opts.gateway_program.clone()
        } else {
            None
        };
        if kind == ServiceKind::Gateway && self.opts.gateway_script.is_none() && bundled.is_none() {
            return self.give_up(
                id,
                ServiceState::Unavailable,
                "This build does not include the MCP gateway.".into(),
                None,
            );
        }
        let resolved = match bundled.clone() {
            Some(p) => Some(p),
            None => self.host.resolve_program(svc.binary.clone()).await,
        };
        let Some(program) = resolved else {
            // The gateway's program is Node.js, so its message says which Node.js it needs.
            let error = if kind == ServiceKind::Gateway {
                format!("The MCP gateway needs Node.js 22.13 or newer, and {} was not found. Install Node.js from nodejs.org, or enter the full path of its node program in Settings › Services.", svc.binary)
            } else {
                format!(
                    "{} was not found. Install it, or enter its full path in Settings › Services.",
                    svc.binary
                )
            };
            return self.give_up(
                id,
                ServiceState::Unavailable,
                error,
                Some(format!("Could not find the program {} (searched the app's own folder and absolute PATH entries).", svc.binary)),
            );
        };
        if kind == ServiceKind::Gateway && bundled.is_none() {
            // SECURITY: fail closed on an old or unreadable Node.js (see node_runs_gateway). Asked on every start, not
            // taken from the version cache, so a Node.js upgraded while the app runs is seen at the next start.
            let found = self.host.program_version(program.clone()).await;
            if !found.as_deref().is_some_and(node_runs_gateway) {
                let seen = found.map_or_else(
                    || "its version could not be read".to_string(),
                    |v| format!("found {}", utf16_prefix(&v, 32)),
                );
                return self.give_up(
                    id,
                    ServiceState::Unavailable,
                    format!("The MCP gateway needs Node.js 22.13 or newer ({seen}). Install a newer Node.js from nodejs.org, or enter the full path of a newer node program in Settings › Services."),
                    Some(format!("{program} is not a Node.js that can run the MCP gateway ({seen}); nothing was started.")),
                );
            }
        }

        // SECURITY: the proxy's engine state file, when the person chose one, is checked again before every start:
        // it may have been replaced or opened up since it was confirmed (CWE-73, CWE-367; plan section 5.6).
        if kind == ServiceKind::Proxy {
            if let Some(path) = cfg.engine_state_path.clone() {
                if let Some(problem) = self.host.check_engine_state(path).await {
                    let message = format!("The engine state file was not used: {problem} Choose another file in Settings › Services, or clear it to use this app's own.");
                    let status =
                        self.give_up(id, ServiceState::Stopped, message.clone(), Some(message));
                    self.host
                        .audit(entry(
                            "services.start",
                            kind.as_str(),
                            "failed",
                            &utf16_prefix(
                                &format!(
                                    "Not started: the engine state file was refused ({problem})"
                                ),
                                300,
                            ),
                        ))
                        .await;
                    return status;
                }
            }
        }

        // Key-store references are resolved just before the start; values stay in memory only.
        let mut secrets: BTreeMap<String, Option<String>> = BTreeMap::new();
        // SECURITY: only the keys this one service needs (NIST AC-6); UIX-11 features can need one too.
        let wanted = if kind == ServiceKind::Gateway { secret_refs(&cfg) } else { crate::extras::key_names(&cfg.extras, kind) };
        if kind == ServiceKind::Gateway || !wanted.is_empty() {
            match self.host.resolve_secrets(wanted).await {
                Ok(found) => secrets = found,
                Err(e) => return self.give_up(id, ServiceState::Stopped, e.message, None),
            }
        }
        let paths = LaunchPaths {
            data_dir: self.opts.data_dir.clone(),
            sep: Some(std::path::MAIN_SEPARATOR),
            gateway_script: self.opts.gateway_script.clone(),
            node_path: None,
            gateway_program: bundled.clone(),
            separate_data_dir: self.opts.separate_data_dir,
        };
        if let Err(e) = self.renew_approver_token(kind) {
            return self.give_up(id, ServiceState::Stopped, e.into(), None);
        }
        // The lookup closure lives only inside this block, so no secret-bearing borrow is held across an await.
        let planned = {
            let resolve = |name: &str| secrets.get(name).cloned().flatten();
            let secret_values = LaunchSecrets {
                gateway_token: Some(self.gateway_token.clone()),
                resolve_secret: Some(&resolve),
                approver_token: Some(self.approver_token()),
                proxy_approver_token: (kind == ServiceKind::Proxy)
                    .then(|| self.proxy_approver_token()),
            };
            build_launch_plan(&cfg, kind, &paths, &secret_values, false)
        };
        drop(secrets);
        let plan = match planned {
            Ok(plan) => plan,
            Err(e) => return self.give_up(id, ServiceState::Stopped, e.clone(), Some(e)),
        };
        // The app may have started closing while this start was looking things up; start nothing then.
        if self.disposed.load(Ordering::SeqCst) {
            return self.status(id);
        }
        let spawned = self.host.spawn(&plan, &program);
        // SECURITY: the log line shows the program and arguments only, without the list of registered engines (settings
        // of older versions can hold a token in it); the plan, whose environment holds the resolved secrets, is dropped
        // right after the start (CWE-532).
        let command_line = format!(
            "Starting {program} {}",
            crate::diagnostics::service_args_for_log(&plan.args).join(" ")
        );
        drop(plan);
        let spawned = match spawned {
            Ok(spawned) => spawned,
            Err(_) => {
                return self.give_up(
                    id,
                    ServiceState::Crashed,
                    format!("{} could not be started.", svc.binary),
                    None,
                )
            }
        };
        let pid = spawned.handle.pid();
        let started_at = self.host.now();
        let gen = self.with(id, |s| {
            s.stopping = false;
            s.failed_probes = 0;
            s.last_stderr.clear();
            let gen = self.attach(s, spawned);
            self.set(s, |st| {
                st.state = ServiceState::Starting;
                st.managed = true;
                st.pid = pid;
                st.started_at = Some(started_at);
                st.last_error = None;
            });
            self.log(s, LogStream::System, command_line.trim());
            gen
        });
        self.host
            .audit(entry("services.start", kind.as_str(), "auto", reason))
            .await;
        if let Some(pid) = pid {
            let ident = self.host.identify(pid).await;
            let record = PidRecord {
                pid,
                started_at,
                exe: ident
                    .as_ref()
                    .map_or_else(|| program.clone(), |i| i.exe.clone()),
                start_ticks: ident.map(|i| i.start_ticks),
            };
            self.record_pid(kind, Some(record)).await;
        }

        if self.wait_healthy(id, gen, port).await {
            let version = if kind == ServiceKind::Gateway {
                None
            } else {
                self.version_of(&program).await
            };
            let running = self.with(id, |s| {
                // The child may have ended while its version was read: only a still-starting service runs.
                if s.status.state != ServiceState::Starting || s.child_gen() != Some(gen) {
                    return false;
                }
                self.set(s, |st| {
                    st.state = ServiceState::Running;
                    st.version = version;
                    st.last_error = None;
                });
                self.log(
                    s,
                    LogStream::System,
                    &format!("Running on 127.0.0.1:{port}"),
                );
                self.watch_health(s);
                true
            });
            if running {
                self.host.on_running(kind);
            }
        }
        self.status(id)
    }

    async fn version_of(&self, program: &str) -> Option<String> {
        if let Some(v) = self
            .versions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(program)
        {
            return v.clone();
        }
        let v = self.host.program_version(program.to_string()).await;
        self.versions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(program.to_string(), v.clone());
        v
    }

    /// Takes over a child: its lines go to the log, its exit to [`Supervisor::exited`]. Lock held.
    fn attach(self: &Arc<Self>, s: &mut Slot, spawned: Spawned) -> u64 {
        let id = s.status.id;
        let gen = self.next_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let (tx, rx) = watch::channel(false);
        s.child = Some(ChildSlot {
            gen,
            handle: spawned.handle,
            exited: rx,
        });
        let weak: Weak<Supervisor> = Arc::downgrade(self);
        let mut events = spawned.events;
        tokio::spawn(async move {
            let mut ended: Option<(Option<i32>, Option<String>)> = None;
            while let Some(event) = events.recv().await {
                let Some(sup) = weak.upgrade() else { break };
                match event {
                    ChildEvent::Line(stream, line) => sup.with(id, |s| sup.log(s, stream, &line)),
                    ChildEvent::Exit { code, signal } => {
                        ended = Some((code, signal));
                        break;
                    }
                }
            }
            // An event stream that ends without an exit report means the process is gone.
            let (code, signal) = ended.unwrap_or((None, None));
            match weak.upgrade() {
                Some(sup) => {
                    let after = sup.exited(id, gen, code, signal.as_deref());
                    // SECURITY: pids.json is brought up to date before a waiting stop hears of the exit, so a
                    // shutdown that awaited its stops never leaves a write behind that the app's exit would cut
                    // off, leaving a temporary file (CWE-459). The state itself changed above, synchronously.
                    sup.after_exit(id, after).await;
                    let _ = tx.send(true);
                }
                None => {
                    let _ = tx.send(true);
                }
            }
        });
        gen
    }

    async fn wait_healthy(&self, id: ServiceId, gen: u64, port: u16) -> bool {
        let t = &self.opts.timings;
        let deadline = Instant::now() + t.start_timeout;
        loop {
            if !self.with(id, |s| {
                s.status.state == ServiceState::Starting && s.child_gen() == Some(gen)
            }) {
                return false;
            }
            let r = self.probe(port, HEALTH_PATH).await;
            let verdict = self.with(id, |s| {
                if s.status.state != ServiceState::Starting {
                    return Some(false);
                }
                if r.ok {
                    return Some(true);
                }
                if Instant::now() >= deadline {
                    let secs = seconds(t.start_timeout);
                    self.log(
                        s,
                        LogStream::System,
                        &format!("No healthy answer within {secs} seconds; stopping it."),
                    );
                    s.status.last_error =
                        Some(format!("Did not report healthy within {secs} seconds."));
                    if let Some(child) = &s.child {
                        child.handle.kill(Signal::Kill);
                    }
                    return Some(false);
                }
                None
            });
            if let Some(v) = verdict {
                return v;
            }
            tokio::time::sleep(t.start_poll).await;
        }
    }

    /// Health checks for a running, unhealthy or external service. Lock held.
    fn watch_health(self: &Arc<Self>, s: &mut Slot) {
        s.clear_health();
        let gen = s.health_gen;
        let id = s.status.id;
        let weak = Arc::downgrade(self);
        let task = tokio::spawn(async move {
            loop {
                let wait = match weak.upgrade() {
                    Some(sup) => sup.health_interval(),
                    None => return,
                };
                tokio::time::sleep(wait).await;
                let Some(sup) = weak.upgrade() else { return };
                if sup.disposed.load(Ordering::SeqCst) {
                    return;
                }
                let Some((state, port)) = sup.with(id, |s| {
                    (s.health_gen == gen).then_some((s.status.state, s.status.port))
                }) else {
                    return;
                };
                if !state.is_up() {
                    return;
                }
                let r = sup.probe(port, HEALTH_PATH).await;
                let keep = sup.with(id, |s| {
                    if s.health_gen != gen || s.status.state != state {
                        return false;
                    }
                    let needed = sup.opts.timings.failed_probes_for_unhealthy;
                    if state == ServiceState::External {
                        if !r.ok {
                            sup.set(s, |st| {
                                st.state = ServiceState::Stopped;
                                st.version = None;
                                st.last_error = None;
                            });
                            sup.log(
                                s,
                                LogStream::System,
                                "The service started outside NEXUS Desktop stopped answering.",
                            );
                            return false;
                        }
                    } else if r.ok {
                        s.failed_probes = 0;
                        if state == ServiceState::Unhealthy {
                            sup.set(s, |st| {
                                st.state = ServiceState::Running;
                                st.last_error = None;
                            });
                        }
                    } else {
                        s.failed_probes += 1;
                        if s.failed_probes >= needed && state == ServiceState::Running {
                            sup.set(s, |st| {
                                st.state = ServiceState::Unhealthy;
                                st.last_error = Some("Not answering health checks.".into());
                            });
                            sup.log(
                                s,
                                LogStream::System,
                                &format!("{needed} health checks in a row failed."),
                            );
                        }
                    }
                    true
                });
                if !keep {
                    return;
                }
            }
        });
        s.health = Some(task.abort_handle());
    }

    /// Handles a child's exit with the lock held; returns what is left to do outside it.
    fn exited(
        self: &Arc<Self>,
        id: ServiceId,
        gen: u64,
        code: Option<i32>,
        signal: Option<&str>,
    ) -> AfterExit {
        let disposed = self.disposed.load(Ordering::SeqCst);
        let t = self.opts.timings.clone();
        self.with(id, |s| {
            if s.child_gen() != Some(gen) {
                return AfterExit::Nothing;
            }
            s.child = None;
            s.clear_health();
            let how = match signal {
                Some(sig) => format!("ended by signal {sig}"),
                None => format!("exited with code {}", code.map_or_else(|| "unknown".to_string(), |c| c.to_string())),
            };
            if s.stopping {
                self.set(s, |st| {
                    st.state = ServiceState::Stopped;
                    st.pid = None;
                    st.started_at = None;
                    st.last_error = None;
                });
                self.log(s, LogStream::System, &format!("Stopped ({how})."));
                return AfterExit::Forget;
            }
            let now = Instant::now();
            s.crashes.retain(|at| now.duration_since(*at) < t.crash_window);
            s.crashes.push(now);
            let n = s.crashes.len();
            let detail = if s.last_stderr.is_empty() { how.clone() } else { format!("{how}: {}", utf16_prefix(&s.last_stderr, 200)) };
            self.log(s, LogStream::System, &format!("Stopped unexpectedly ({how})."));
            if n > t.max_restarts || disposed {
                // Crash-loop guard: stop retrying and tell the person (CWE-400).
                let minutes = (t.crash_window.as_secs_f64() / 60.0).round() as u64;
                let message = format!("Stopped after {n} crashes in {minutes} minutes. Check its log, then start it again.");
                self.set(s, |st| {
                    st.state = if disposed { ServiceState::Stopped } else { ServiceState::Crashed };
                    st.pid = None;
                    st.started_at = None;
                    st.last_error = (!disposed).then(|| format!("{detail}. {message}"));
                });
                if !disposed {
                    self.set(s, |st| st.state = ServiceState::Stopped);
                }
                return AfterExit::CrashLoop { message, audit: !disposed };
            }
            self.set(s, |st| {
                st.state = ServiceState::Crashed;
                st.pid = None;
                st.started_at = None;
                st.last_error = Some(detail);
            });
            let factor = 1u32 << (n - 1).min(16);
            let delay = t.restart_base.saturating_mul(factor).min(t.restart_max);
            self.log(s, LogStream::System, &format!("Restarting in {} s (attempt {n} of {}).", seconds(delay), t.max_restarts));
            self.schedule_restart(s, delay);
            AfterExit::Forget
        })
    }

    async fn after_exit(&self, id: ServiceId, after: AfterExit) {
        let Some(kind) = id.kind() else { return };
        match after {
            AfterExit::Nothing => {}
            AfterExit::Forget => self.record_pid(kind, None).await,
            AfterExit::CrashLoop { message, audit } => {
                self.record_pid(kind, None).await;
                if audit {
                    self.host
                        .audit(entry("services.crashLoop", kind.as_str(), "auto", &message))
                        .await;
                }
            }
        }
    }

    /// Lock held.
    fn schedule_restart(self: &Arc<Self>, s: &mut Slot, delay: Duration) {
        let id = s.status.id;
        let weak = Arc::downgrade(self);
        let task = tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let Some(sup) = weak.upgrade() else { return };
            let go = sup.with(id, |s| {
                // Cleared first, so the start below does not abort this very task.
                s.restart = None;
                if sup.disposed.load(Ordering::SeqCst)
                    || s.status.state != ServiceState::Crashed
                    || s.busy
                {
                    return false;
                }
                sup.set(s, |st| {
                    st.restarts += 1;
                    st.state = ServiceState::Stopped;
                });
                true
            });
            if go {
                let _ = sup.start_id(id, "Automatic restart after a crash").await;
            }
        });
        s.restart = Some(task.abort_handle());
    }

    /// Keeps a service taken over from the last session ("Left running from last session: Keep"), so Home stops
    /// offering Stop / Keep for it; the answer is recorded (NIST AU-2). Other services are left as they are.
    /// @throws BridgeError E_BAD_REQUEST for an unknown id.
    pub async fn keep(&self, id: Option<&Value>) -> Result<ServiceStatus, BridgeError> {
        let id = Self::parse_id(id)?;
        let kept = self.with(id, |s| {
            if !s.status.adopted {
                return None;
            }
            self.set(s, |st| st.adopted = false);
            self.log(s, LogStream::System, "Kept running from the last session.");
            Some(s.status.pid)
        });
        if let Some(pid) = kept {
            let pid = pid.map_or_else(|| "?".to_string(), |p| p.to_string());
            self.host
                .audit(entry(
                    "services.keep",
                    id.as_str(),
                    "allowed",
                    &format!("Kept PID {pid} running from the last session"),
                ))
                .await;
        }
        Ok(self.status(id))
    }

    /// Stops a managed service: SIGTERM to its group, then SIGKILL after 5 s. External services are left alone.
    /// @throws BridgeError E_BAD_REQUEST for an unknown id, E_BUSY while it is changing state (except starting).
    pub async fn stop(
        self: &Arc<Self>,
        id: Option<&Value>,
        reason: &str,
    ) -> Result<ServiceStatus, BridgeError> {
        let id = Self::parse_id(id)?;
        self.stop_id(id, reason).await
    }

    async fn stop_id(
        self: &Arc<Self>,
        id: ServiceId,
        reason: &str,
    ) -> Result<ServiceStatus, BridgeError> {
        let Some(kind) = id.kind() else {
            return Ok(self.status(id));
        };
        type Waiting = (Arc<dyn ChildHandle>, watch::Receiver<bool>, u64);
        let next = self.with(
            id,
            |s| -> Result<Result<Waiting, ServiceStatus>, BridgeError> {
                if s.status.state == ServiceState::External {
                    // SECURITY: a process the app did not start is never signalled (CWE-283).
                    self.set(s, |st| {
                        st.last_error = Some(
                            "Started outside NEXUS Desktop; stop it where it was started.".into(),
                        )
                    });
                    return Ok(Err(s.status.clone()));
                }
                if s.busy && s.status.state != ServiceState::Starting {
                    return Err(BridgeError::new(
                        ErrorCode::Busy,
                        format!("{} is already changing state.", id.label()),
                    ));
                }
                s.clear_restart();
                let Some(child) = &s.child else {
                    if !matches!(
                        s.status.state,
                        ServiceState::Stopped | ServiceState::Unavailable
                    ) {
                        self.set(s, |st| {
                            st.state = ServiceState::Stopped;
                            st.pid = None;
                            st.started_at = None;
                        });
                    }
                    return Ok(Err(s.status.clone()));
                };
                let waiting = (Arc::clone(&child.handle), child.exited.clone(), child.gen);
                s.stopping = true;
                s.clear_health();
                Ok(Ok(waiting))
            },
        )?;
        let (handle, mut exited, gen) = match next {
            Ok(waiting) => waiting,
            Err(status) => return Ok(status),
        };
        let t = &self.opts.timings;
        handle.kill(Signal::Term);
        let graceful = tokio::time::timeout(t.stop_grace, exited.wait_for(|done| *done))
            .await
            .is_ok();
        if !graceful {
            self.with(id, |s| {
                self.log(
                    s,
                    LogStream::System,
                    &format!(
                        "Did not stop within {} seconds; forcing it.",
                        seconds(t.stop_grace)
                    ),
                )
            });
            handle.kill(Signal::Kill);
            let _ = tokio::time::timeout(t.kill_wait, exited.wait_for(|done| *done)).await;
        }
        self.with(id, |s| {
            if s.child_gen() != Some(gen) {
                return;
            }
            // The exit report never came; treat the process as gone. Its pids.json record is kept, so if it is in
            // fact still running, the next launch's orphan check can take it over instead of calling it external.
            s.child = None;
            self.set(s, |st| {
                st.state = ServiceState::Stopped;
                st.pid = None;
                st.started_at = None;
            });
        });
        self.host
            .audit(entry("services.stop", kind.as_str(), "auto", reason))
            .await;
        Ok(self.status(id))
    }

    /// Stops, then starts a service.
    pub async fn restart(
        self: &Arc<Self>,
        id: Option<&Value>,
    ) -> Result<ServiceStatus, BridgeError> {
        let id = Self::parse_id(id)?;
        self.stop_id(id, "Restart requested").await?;
        self.start_id(id, "Restart requested").await
    }

    /// Stops every service this app started (app quit). No restarts or new starts happen afterwards. Returns once
    /// pids.json holds the final list.
    pub async fn shutdown(self: &Arc<Self>) {
        self.disposed.store(true, Ordering::SeqCst);
        if let Some(h) = self.ollama.lock().unwrap_or_else(|p| p.into_inner()).take() {
            h.abort();
        }
        let stop = |kind: ServiceKind| {
            let me = Arc::clone(self);
            async move {
                let id = ServiceId::from(kind);
                let running = me.with(id, |s| {
                    s.clear_restart();
                    s.child.is_some()
                });
                if running {
                    let _ = me.stop_id(id, "App closed").await;
                }
            }
        };
        tokio::join!(
            stop(ServiceKind::Proxy),
            stop(ServiceKind::Runtime),
            stop(ServiceKind::Gateway)
        );
        // A child that crashed during the shutdown may still be writing pids.json: wait for that turn to end.
        drop(self.pid_writes.lock().await);
    }

    // pids.json: what the orphan check needs at the next launch (plan section 4.8).

    async fn read_pids(&self) -> Vec<(ServiceKind, PidRecord)> {
        let Some(text) = self.host.load_pids().await else {
            return vec![];
        };
        let Ok(v) = serde_json::from_str::<Value>(&text) else {
            return vec![];
        };
        ServiceKind::ALL
            .iter()
            .filter_map(|k| {
                Some((
                    *k,
                    PidRecord::from_value(v.get("services")?.get(k.as_str())?)?,
                ))
            })
            .collect()
    }

    fn remember_pid(&self, kind: ServiceKind, record: Option<PidRecord>) {
        let mut cache = self.pids.lock().unwrap_or_else(|p| p.into_inner());
        let at = cache.iter().position(|(k, _)| *k == kind);
        match (record, at) {
            (Some(r), Some(i)) => cache[i].1 = r,
            (Some(r), None) => cache.push((kind, r)),
            (None, Some(i)) => {
                cache.remove(i);
            }
            (None, None) => {}
        }
    }

    async fn record_pid(&self, kind: ServiceKind, record: Option<PidRecord>) {
        self.remember_pid(kind, record);
        self.write_pids().await;
    }

    async fn write_pids(&self) {
        // One write at a time, each with the newest records, so the file ends with the latest state.
        let _turn = self.pid_writes.lock().await;
        let text = {
            let cache = self.pids.lock().unwrap_or_else(|p| p.into_inner());
            let mut services = Map::new();
            for (k, r) in cache.iter() {
                services.insert(k.as_str().to_string(), r.to_value());
            }
            to_js_json_pretty(&json!({ "v": 1, "services": services }))
        };
        self.host.save_pids(text).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{default_config, validate_config};
    use crate::spawn::testspawn::FakeSpawner;
    use std::collections::HashSet;
    use tokio::sync::mpsc;

    #[derive(Default)]
    struct Record {
        statuses: Vec<ServiceStatus>,
        logs: Vec<LogEntry>,
        audits: Vec<NewAuditEntry>,
        running: Vec<ServiceKind>,
        pids: Option<String>,
    }

    type AdoptFn = Box<dyn Fn(ServiceKind, &PidRecord) -> Option<Spawned> + Send + Sync>;

    struct TestHost {
        config: Mutex<DesktopConfig>,
        healthy: Mutex<HashSet<u16>>,
        taken: Mutex<HashSet<u16>>,
        /// Ports on which a program of another person listens.
        others: Mutex<HashSet<u16>>,
        missing: Mutex<HashSet<String>>,
        /// What `node --version` reports (None: it cannot be read); other programs report 2.9.0.
        node_version: Mutex<Option<String>>,
        secrets: BTreeMap<String, Option<String>>,
        spawner: Arc<FakeSpawner>,
        rec: Arc<Mutex<Record>>,
        /// When set, a pids.json save completes only after a few scheduler turns, like a real disk write.
        slow_pid_saves: AtomicBool,
        adopt: Option<AdoptFn>,
        /// What the engine state check answers (None: the file can be used), and the paths it was asked about.
        engine_state: Mutex<Option<String>>,
        engine_checked: Mutex<Vec<String>>,
    }

    impl SupervisorHost for TestHost {
        fn config(&self) -> DesktopConfig {
            self.config.lock().unwrap().clone()
        }
        fn probe(&self, port: u16, _path: &'static str) -> BoxFuture<Probe> {
            let ok = self.healthy.lock().unwrap().contains(&port);
            Box::pin(async move {
                Probe {
                    ok,
                    body: if ok {
                        json!({"status": "ok", "version": "2.9.0"})
                    } else {
                        Value::Null
                    },
                }
            })
        }
        fn port_in_use(&self, port: u16) -> BoxFuture<bool> {
            let used = self.taken.lock().unwrap().contains(&port);
            Box::pin(async move { used })
        }
        fn of_another_person(&self, port: u16) -> BoxFuture<bool> {
            let other = self.others.lock().unwrap().contains(&port);
            Box::pin(async move { other })
        }
        fn resolve_program(&self, name: String) -> BoxFuture<Option<String>> {
            let found =
                (!self.missing.lock().unwrap().contains(&name)).then(|| format!("/usr/bin/{name}"));
            Box::pin(async move { found })
        }
        fn program_version(&self, program: String) -> BoxFuture<Option<String>> {
            let version = if program.ends_with("/node") {
                self.node_version.lock().unwrap().clone()
            } else {
                Some("2.9.0".to_string())
            };
            Box::pin(async move { version })
        }
        fn check_engine_state(&self, path: String) -> BoxFuture<Option<String>> {
            self.engine_checked.lock().unwrap().push(path);
            let answer = self.engine_state.lock().unwrap().clone();
            Box::pin(async move { answer })
        }
        fn resolve_secrets(
            &self,
            names: Vec<String>,
        ) -> BoxFuture<Result<BTreeMap<String, Option<String>>, BridgeError>> {
            let found = names
                .iter()
                .map(|n| (n.clone(), self.secrets.get(n).cloned().flatten()))
                .collect();
            Box::pin(async move { Ok(found) })
        }
        fn spawn(&self, plan: &LaunchPlan, program: &str) -> std::io::Result<Spawned> {
            crate::spawn::Spawner::spawn(self.spawner.as_ref(), plan, program)
        }
        fn audit(&self, fields: NewAuditEntry) -> BoxFuture<()> {
            self.rec.lock().unwrap().audits.push(fields);
            Box::pin(async {})
        }
        fn emit_status(&self, status: &ServiceStatus) {
            self.rec.lock().unwrap().statuses.push(status.clone());
        }
        fn emit_log(&self, entry: &LogEntry) {
            self.rec.lock().unwrap().logs.push(entry.clone());
        }
        fn on_running(&self, kind: ServiceKind) {
            self.rec.lock().unwrap().running.push(kind);
        }
        fn adopt(&self, kind: ServiceKind, record: &PidRecord) -> BoxFuture<Option<Spawned>> {
            let handle = self.adopt.as_ref().and_then(|f| f(kind, record));
            Box::pin(async move { handle })
        }
        fn load_pids(&self) -> BoxFuture<Option<String>> {
            let text = self.rec.lock().unwrap().pids.clone();
            Box::pin(async move { text })
        }
        fn save_pids(&self, text: String) -> BoxFuture<()> {
            if !self.slow_pid_saves.load(Ordering::SeqCst) {
                self.rec.lock().unwrap().pids = Some(text);
                return Box::pin(async {});
            }
            let rec = Arc::clone(&self.rec);
            Box::pin(async move {
                for _ in 0..5 {
                    tokio::task::yield_now().await;
                }
                rec.lock().unwrap().pids = Some(text);
            })
        }
        fn now(&self) -> f64 {
            1_800_000_000_000.0
        }
    }

    struct Harness {
        sup: Arc<Supervisor>,
        host: Arc<TestHost>,
    }

    fn harness(die_on_term: bool, gateway_script: Option<&str>, adopt: Option<AdoptFn>) -> Harness {
        let host = Arc::new(TestHost {
            config: Mutex::new(default_config()),
            healthy: Mutex::new(HashSet::new()),
            taken: Mutex::new(HashSet::new()),
            others: Mutex::new(HashSet::new()),
            missing: Mutex::new(HashSet::new()),
            node_version: Mutex::new(Some("22.13.0".to_string())),
            secrets: BTreeMap::from([(
                "GH_TOKEN".to_string(),
                Some("ghp_supersecret1234567890".to_string()),
            )]),
            spawner: FakeSpawner::new(die_on_term),
            rec: Arc::new(Mutex::new(Record::default())),
            slow_pid_saves: AtomicBool::new(false),
            adopt,
            engine_state: Mutex::new(None),
            engine_checked: Mutex::new(Vec::new()),
        });
        let opts = SupervisorOptions {
            data_dir: "/data".into(),
            gateway_script: gateway_script.map(str::to_string),
            gateway_program: None,
            separate_data_dir: false,
            timings: Timings::default(),
        };
        let sup = Supervisor::new(host.clone(), opts).unwrap();
        Harness { sup, host }
    }

    async fn flush() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    async fn advance(ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
        flush().await;
    }

    fn state(h: &Harness, id: ServiceId) -> ServiceStatus {
        h.sup.status(id)
    }

    fn id(name: &str) -> Value {
        json!(name)
    }

    /// Starts a service and lets it answer health checks once its child exists.
    async fn start_running(h: &Harness, name: &str, port: u16) -> ServiceStatus {
        let sup = h.sup.clone();
        let name = name.to_string();
        let pending =
            tokio::spawn(async move { sup.start(Some(&id(&name)), "Started from the app").await });
        flush().await;
        h.host.healthy.lock().unwrap().insert(port);
        advance(250).await;
        pending.await.unwrap().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_start_binds_loopback_and_reaches_running() {
        let h = harness(true, Some("/app/gateway.js"), None);
        let engines = r#"[{"label":"a","url":"http://127.0.0.1:8000","token":"engine-key-1"}]"#;
        h.host.config.lock().unwrap().services.proxy.args =
            vec!["--registered-engines".into(), engines.into()];
        let sup = h.sup.clone();
        let pending =
            tokio::spawn(
                async move { sup.start(Some(&id("proxy")), "Started from the app").await },
            );
        flush().await;
        assert_eq!(state(&h, ServiceId::Proxy).state, ServiceState::Starting);
        let child = h.host.spawner.last();
        assert_eq!(child.program, "/usr/bin/nexus-proxy");
        assert_eq!(
            child.plan.args[..4],
            ["--host", "127.0.0.1", "--port", "11435"]
        );
        assert!(
            !child.plan.args.contains(&"--mock-ollama".to_string()),
            "the default talks to the real local upstream (demo replies are opt-in)"
        );
        h.host.healthy.lock().unwrap().insert(11435);
        advance(250).await;
        let s = pending.await.unwrap().unwrap();
        assert_eq!(
            (s.state, s.version.as_deref(), s.pid),
            (ServiceState::Running, Some("2.9.0"), Some(child.pid))
        );
        {
            // The guard is scoped so it is released before the next await.
            let rec = h.host.rec.lock().unwrap();
            assert_eq!(rec.running, vec![ServiceKind::Proxy]);
            assert_eq!(
                rec.audits
                    .iter()
                    .map(|a| a.action.as_str())
                    .collect::<Vec<_>>(),
                ["services.start"]
            );
            assert!(rec.logs.iter().any(|l| l
                .line
                .starts_with("Starting /usr/bin/nexus-proxy --host 127.0.0.1")));
            // SECURITY: the list of engines in the settings can hold a token (older versions), the log line never
            // (CWE-532).
            let line = &rec.logs.iter().find(|l| l.line.starts_with("Starting ")).unwrap().line;
            assert!(line.contains("--registered-engines (list not included)"), "{line}");
            assert!(!line.contains("engine-key-1"), "{line}");
            assert!(child.plan.args.iter().any(|a| a.contains("engine-key-1")));
            let pids: Value = serde_json::from_str(rec.pids.as_deref().unwrap()).unwrap();
            assert_eq!(pids["services"]["proxy"]["exe"], "/usr/bin/nexus-proxy");
        }
        let bad = h.sup.start(Some(&id("bogus")), "x").await.unwrap_err();
        assert_eq!(bad.code, ErrorCode::BadRequest);
        assert_eq!(s.to_value()["url"], "http://127.0.0.1:11435");
        assert_eq!(
            s.to_value()["startedAt"],
            json!(1_800_000_000_000u64),
            "timestamps print as whole numbers"
        );
        h.sup.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_taken_port_or_missing_program_starts_nothing() {
        let h = harness(true, None, None);
        h.host.taken.lock().unwrap().insert(11435);
        let s = h.sup.start(Some(&id("proxy")), "x").await.unwrap();
        assert_eq!(s.state, ServiceState::Stopped);
        assert!(s
            .last_error
            .unwrap()
            .starts_with("Port 11435 is used by another program"));
        h.host
            .missing
            .lock()
            .unwrap()
            .insert("nexus-runtime".into());
        let r = h.sup.start(Some(&id("runtime")), "x").await.unwrap();
        assert_eq!(r.state, ServiceState::Unavailable);
        assert!(r
            .last_error
            .unwrap()
            .contains("nexus-runtime was not found"));
        let mut cfg = default_config();
        cfg.services.gateway.enabled = true;
        *h.host.config.lock().unwrap() = cfg;
        let g = h.sup.start(Some(&id("gateway")), "x").await.unwrap();
        assert_eq!(
            (g.state, g.last_error.as_deref()),
            (
                ServiceState::Unavailable,
                Some("This build does not include the MCP gateway.")
            )
        );
        assert_eq!(h.host.spawner.count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_starts_by_itself_before_the_first_run_setup_is_done() {
        let fresh = harness(true, None, None);
        fresh.sup.init().await;
        assert_eq!(
            fresh.host.spawner.count(),
            0,
            "a program the person has not seen is never run at the first launch"
        );
        assert_eq!(state(&fresh, ServiceId::Proxy).state, ServiceState::Stopped);
        {
            let rec = fresh.host.rec.lock().unwrap();
            assert!(rec.logs.iter().any(|l| l.service == "proxy"
                && l.line
                    == "Not started automatically: the first-run setup is not finished yet."));
            assert!(
                !rec.logs.iter().any(|l| l.service == "runtime"),
                "a service without auto-start says nothing"
            );
        }
        fresh.sup.shutdown().await;

        let done = harness(true, None, None);
        done.host.config.lock().unwrap().setup_done = true;
        done.host.healthy.lock().unwrap().insert(11435);
        let sup = Arc::clone(&done.sup);
        let init = tokio::spawn(async move { sup.init().await });
        flush().await;
        assert_eq!(
            done.host.spawner.count(),
            0,
            "the port already answers: external, nothing started"
        );
        init.await.unwrap();
        done.sup.shutdown().await;

        let done = harness(true, None, None);
        done.host.config.lock().unwrap().setup_done = true;
        let sup = Arc::clone(&done.sup);
        let init = tokio::spawn(async move { sup.init().await });
        flush().await;
        assert_eq!(
            done.host.spawner.count(),
            1,
            "only the proxy has auto-start on by default"
        );
        assert_eq!(done.host.spawner.last().program, "/usr/bin/nexus-proxy");
        done.host.healthy.lock().unwrap().insert(11435);
        advance(250).await;
        init.await.unwrap();
        assert_eq!(state(&done, ServiceId::Proxy).state, ServiceState::Running);
        done.sup.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn uix21_a_service_of_another_person_is_never_used() {
        let h = harness(true, None, None);
        // It answers like the real one, at the first look, at a start and while it is already in use.
        for port in [11435, 11434] {
            h.host.healthy.lock().unwrap().insert(port);
            h.host.others.lock().unwrap().insert(port);
        }
        h.sup.init().await;
        let s = h.sup.start(Some(&id("proxy")), "x").await.unwrap();
        assert_eq!(s.state, ServiceState::Stopped);
        assert!(s.last_error.unwrap().contains("somebody else"));
        assert_eq!(h.host.spawner.count(), 0);
        advance(100).await;
        let ollama = state(&h, ServiceId::Ollama);
        assert!(!ollama.state.is_up());
        h.host.others.lock().unwrap().clear();
        assert!(h.sup.start(Some(&id("proxy")), "x").await.unwrap().state == ServiceState::External);
        h.host.others.lock().unwrap().insert(11435);
        advance(2_000).await;
        assert!(!state(&h, ServiceId::Proxy).state.is_up(), "the port changed hands");
        h.sup.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_external_service_is_never_stopped() {
        let h = harness(true, None, None);
        h.host.healthy.lock().unwrap().insert(11435);
        h.sup.init().await;
        assert_eq!(state(&h, ServiceId::Proxy).state, ServiceState::External);
        let s = h.sup.stop(Some(&id("proxy")), "x").await.unwrap();
        assert_eq!(s.state, ServiceState::External);
        assert!(s
            .last_error
            .unwrap()
            .starts_with("Started outside NEXUS Desktop"));
        assert_eq!(
            h.host.spawner.count(),
            0,
            "nothing was started or signalled"
        );
        h.host.healthy.lock().unwrap().remove(&11435);
        advance(2_000).await;
        assert_eq!(
            state(&h, ServiceId::Proxy).state,
            ServiceState::Stopped,
            "External goes back to Stopped when the port frees"
        );
        h.sup.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn crashes_back_off_and_the_crash_loop_guard_stops() {
        let h = harness(true, None, None);
        start_running(&h, "proxy", 11435).await;
        h.host.healthy.lock().unwrap().remove(&11435);
        let mut delays = vec![];
        for i in 0..6 {
            let child = h.host.spawner.last();
            child.line(LogStream::Stderr, "panicked at 'boom'");
            child.exit(Some(101), None);
            flush().await;
            let s = state(&h, ServiceId::Proxy);
            if i < 5 {
                assert_eq!(s.state, ServiceState::Crashed);
                assert!(
                    s.last_error
                        .as_deref()
                        .unwrap()
                        .starts_with("exited with code 101: panicked"),
                    "{s:?}"
                );
                let before = h.host.spawner.count();
                let mut waited = 0;
                while h.host.spawner.count() == before && waited < 40_000 {
                    advance(500).await;
                    waited += 500;
                }
                delays.push(waited);
                h.host.healthy.lock().unwrap().insert(11435);
                advance(250).await;
                h.host.healthy.lock().unwrap().remove(&11435);
            }
        }
        assert_eq!(delays, [1000, 2000, 4000, 8000, 16000], "1, 2, 4, 8, 16 s");
        let s = state(&h, ServiceId::Proxy);
        assert_eq!((s.state, s.restarts), (ServiceState::Stopped, 5));
        assert!(s
            .last_error
            .unwrap()
            .contains("Stopped after 6 crashes in 10 minutes"));
        assert!(h
            .host
            .rec
            .lock()
            .unwrap()
            .audits
            .iter()
            .any(|a| a.action == "services.crashLoop"));
    }

    #[tokio::test(start_paused = true)]
    async fn stop_sends_term_then_kill_after_five_seconds() {
        let h = harness(false, None, None);
        start_running(&h, "proxy", 11435).await;
        let sup = h.sup.clone();
        let stopping =
            tokio::spawn(async move { sup.stop(Some(&id("proxy")), "Stopped from the app").await });
        flush().await;
        let child = h.host.spawner.last();
        assert_eq!(*child.signals.lock().unwrap(), [Signal::Term]);
        advance(5_000).await;
        let s = stopping.await.unwrap().unwrap();
        flush().await;
        assert_eq!(*child.signals.lock().unwrap(), [Signal::Term, Signal::Kill]);
        assert_eq!(s.state, ServiceState::Stopped);
        let rec = h.host.rec.lock().unwrap();
        assert_eq!(rec.audits.last().unwrap().action, "services.stop");
        assert!(rec
            .logs
            .iter()
            .any(|l| l.line == "Did not stop within 5 seconds; forcing it."));
        let pids: Value = serde_json::from_str(rec.pids.as_deref().unwrap()).unwrap();
        assert_eq!(
            pids,
            json!({"v": 1, "services": {}}),
            "a stopped service is forgotten"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn one_state_change_at_a_time() {
        let h = harness(true, None, None);
        let sup = h.sup.clone();
        let pending = tokio::spawn(async move { sup.start(Some(&id("proxy")), "x").await });
        flush().await;
        let busy = h.sup.start(Some(&id("proxy")), "x").await.unwrap_err();
        assert_eq!(busy.code, ErrorCode::Busy);
        h.host.healthy.lock().unwrap().insert(11435);
        advance(250).await;
        assert_eq!(pending.await.unwrap().unwrap().state, ServiceState::Running);
        h.sup.shutdown().await;
        assert_eq!(state(&h, ServiceId::Proxy).state, ServiceState::Stopped);
        assert_eq!(
            *h.host.spawner.last().signals.lock().unwrap(),
            [Signal::Term],
            "quit stops what the app started"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn failed_health_checks_make_a_service_unhealthy_until_it_answers() {
        let h = harness(true, None, None);
        start_running(&h, "proxy", 11435).await;
        h.host.healthy.lock().unwrap().remove(&11435);
        advance(6_000).await;
        assert_eq!(state(&h, ServiceId::Proxy).state, ServiceState::Unhealthy);
        h.host.healthy.lock().unwrap().insert(11435);
        advance(2_000).await;
        assert_eq!(state(&h, ServiceId::Proxy).state, ServiceState::Running);
        h.sup.set_background(true);
        h.sup.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_leftover_service_is_adopted_only_when_the_orphan_check_matches() {
        let (tx, rx) = mpsc::channel(1);
        let slot = Mutex::new(Some(rx));
        struct Adopted;
        impl ChildHandle for Adopted {
            fn pid(&self) -> Option<u32> {
                Some(4242)
            }
            fn kill(&self, _signal: Signal) {}
        }
        let adopt: AdoptFn = Box::new(move |kind, record| {
            (kind == ServiceKind::Proxy && record.start_ticks.as_deref() == Some("777"))
                .then(|| {
                    slot.lock().unwrap().take().map(|events| Spawned {
                        handle: Arc::new(Adopted),
                        events,
                    })
                })
                .flatten()
        });
        let h = harness(true, None, Some(adopt));
        h.host.healthy.lock().unwrap().extend([11435, 11436]);
        let record = json!({"pid": 4242, "startedAt": 1, "exe": "/usr/bin/nexus-proxy", "startTicks": "777"});
        h.host.rec.lock().unwrap().pids = Some(json!({"v": 1, "services": {"proxy": record, "runtime": {"pid": 4243, "startedAt": 1, "exe": "/x", "startTicks": "1"}}}).to_string());
        h.sup.init().await;
        let p = state(&h, ServiceId::Proxy);
        assert_eq!(
            (p.state, p.managed, p.pid),
            (ServiceState::Running, true, Some(4242))
        );
        assert_eq!(
            state(&h, ServiceId::Runtime).state,
            ServiceState::External,
            "no match: left alone"
        );
        assert!(p.state.is_own(), "the shell's secrets may go to its own child");
        assert!(
            !state(&h, ServiceId::Runtime).state.is_own() && !ServiceState::Stopped.is_own(),
            "an external service gets none"
        );
        {
            // The guard is scoped so it is released before the next await.
            let rec = h.host.rec.lock().unwrap();
            assert!(rec
                .audits
                .iter()
                .any(|a| a.action == "services.adopt" && a.target == "proxy"));
            let pids: Value = serde_json::from_str(rec.pids.as_deref().unwrap()).unwrap();
            assert_eq!(
                pids["services"]["proxy"], record,
                "the adopted record is kept for the next launch"
            );
            assert!(pids["services"].get("runtime").is_none());
        }
        // Home offers "Left running from last session: Stop / Keep" until the person answers (PR 4c).
        assert!(state(&h, ServiceId::Proxy).adopted);
        assert!(
            !state(&h, ServiceId::Runtime).adopted,
            "an external service is not offered"
        );
        let keeps = |h: &Harness| {
            h.host
                .rec
                .lock()
                .unwrap()
                .audits
                .iter()
                .filter(|a| a.action == "services.keep")
                .count()
        };
        let runtime = h.sup.keep(Some(&json!("runtime"))).await.unwrap();
        assert!(!runtime.adopted);
        assert_eq!(
            keeps(&h),
            0,
            "Keep on a service that was not taken over changes nothing"
        );
        let kept = h.sup.keep(Some(&json!("proxy"))).await.unwrap();
        assert_eq!((kept.adopted, kept.state), (false, ServiceState::Running));
        h.sup.keep(Some(&json!("proxy"))).await.unwrap();
        assert_eq!(keeps(&h), 1, "Keep is recorded once");
        assert!(h.sup.keep(Some(&json!("__proto__"))).await.is_err());
        // The adopted process ends on its own: a crash with a restart, as for any other child.
        tx.send(ChildEvent::Exit {
            code: None,
            signal: None,
        })
        .await
        .unwrap();
        flush().await;
        assert_eq!(state(&h, ServiceId::Proxy).state, ServiceState::Crashed);
        h.sup.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_or_shutdown_returns_only_after_pids_json_is_up_to_date() {
        let h = harness(true, None, None);
        h.host.slow_pid_saves.store(true, Ordering::SeqCst);
        assert_eq!(
            start_running(&h, "proxy", 11435).await.state,
            ServiceState::Running
        );
        assert_eq!(
            start_running(&h, "runtime", 11436).await.state,
            ServiceState::Running
        );
        flush().await;
        let saved = || -> Value {
            serde_json::from_str(h.host.rec.lock().unwrap().pids.as_deref().unwrap()).unwrap()
        };
        assert!(saved()["services"].get("proxy").is_some());
        assert!(saved()["services"].get("runtime").is_some());
        // Read at once after each call: a stop returns only after pids.json is up to date, and the app exits right
        // after a shutdown, so no write may still be in progress then (CWE-459).
        let s = h.sup.stop(Some(&id("proxy")), "x").await.unwrap();
        assert_eq!(s.state, ServiceState::Stopped);
        assert!(
            saved()["services"].get("proxy").is_none(),
            "the stopped proxy is forgotten"
        );
        assert!(saved()["services"].get("runtime").is_some());
        h.sup.shutdown().await;
        assert_eq!(
            saved()["services"],
            json!({}),
            "both stopped services are forgotten"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_whose_exit_never_comes_keeps_the_record_for_the_next_launch() {
        let (tx, rx) = mpsc::channel(1);
        let slot = Mutex::new(Some(rx));
        /// A taken-over process that ignores every signal and never reports an exit.
        struct Stuck;
        impl ChildHandle for Stuck {
            fn pid(&self) -> Option<u32> {
                Some(4242)
            }
            fn kill(&self, _signal: Signal) {}
        }
        let adopt: AdoptFn = Box::new(move |kind, _record| {
            (kind == ServiceKind::Proxy)
                .then(|| {
                    slot.lock().unwrap().take().map(|events| Spawned {
                        handle: Arc::new(Stuck),
                        events,
                    })
                })
                .flatten()
        });
        let h = harness(true, None, Some(adopt));
        h.host.healthy.lock().unwrap().insert(11435);
        let record = json!({"pid": 4242, "startedAt": 1, "exe": "/usr/bin/nexus-proxy", "startTicks": "777"});
        h.host.rec.lock().unwrap().pids =
            Some(json!({"v": 1, "services": {"proxy": record}}).to_string());
        h.sup.init().await;
        assert_eq!(state(&h, ServiceId::Proxy).state, ServiceState::Running);
        let s = h.sup.stop(Some(&id("proxy")), "x").await.unwrap();
        assert_eq!((s.state, s.pid), (ServiceState::Stopped, None));
        {
            let rec = h.host.rec.lock().unwrap();
            let pids: Value = serde_json::from_str(rec.pids.as_deref().unwrap()).unwrap();
            assert_eq!(
                pids["services"]["proxy"], record,
                "kept, so a process that is in fact still running can be taken over at the next launch"
            );
        }
        h.sup.shutdown().await;
        drop(tx);
    }

    #[tokio::test(start_paused = true)]
    async fn the_gateway_needs_a_server_and_a_tool_and_secrets_never_reach_the_log() {
        let h = harness(true, Some("/app/gateway/gateway.js"), None);
        let mut cfg = default_config();
        cfg.services.gateway.enabled = true;
        *h.host.config.lock().unwrap() = cfg.clone();
        let empty = h.sup.start(Some(&id("gateway")), "x").await.unwrap();
        assert_eq!(empty.state, ServiceState::Stopped);
        assert!(empty
            .last_error
            .unwrap()
            .contains("Add at least one MCP server"));
        let mut v = cfg.to_value();
        v["mcp"]["servers"] = json!([{"name": "github", "type": "stdio", "command": "/usr/bin/gh-mcp", "args": [], "env": {"GITHUB_TOKEN": "${secret:GH_TOKEN}"}}]);
        v["mcp"]["allowedTools"] = json!(["github:list_issues"]);
        *h.host.config.lock().unwrap() = validate_config(&v).unwrap();
        let s = start_running(&h, "gateway", 11437).await;
        assert_eq!(s.state, ServiceState::Running);
        let child = h.host.spawner.last();
        assert_eq!(child.program, "/usr/bin/node");
        assert_eq!(child.plan.args[0], "/app/gateway/gateway.js");
        assert!(
            child
                .plan
                .env
                .iter()
                .any(|e| e.value.contains("ghp_supersecret")),
            "the resolved value reaches the child only"
        );
        assert!(child
            .plan
            .env
            .iter()
            .any(|e| e.name == "NEXUS_MCP_GATEWAY_HOST" && e.value == "127.0.0.1"));
        {
            // The guard is scoped so it is released before the next await.
            let rec = h.host.rec.lock().unwrap();
            let logs: String = rec
                .logs
                .iter()
                .map(|l| l.line.clone())
                .collect::<Vec<_>>()
                .join("\n");
            assert!(!logs.contains("ghp_supersecret"));
            assert!(
                !rec.pids.as_deref().unwrap().contains("ghp_"),
                "pids.json holds no secrets"
            );
        }
        assert_eq!(secret_refs(&h.host.config()), ["GH_TOKEN"]);
        h.sup.shutdown().await;
    }

    #[test]
    fn only_a_node_with_node_sqlite_runs_the_gateway() {
        for ok in [
            "22.13.0",
            "v22.13.0",
            "22.23.5",
            "23.4.0",
            "23.11.1",
            "24.0.0",
            "24.22.3",
            "25.1.0",
            "22.13.0-rc.1",
            " 22.13.1\n",
        ] {
            assert!(node_runs_gateway(ok), "{ok:?} can run the gateway");
        }
        for old in [
            "22.12.0",
            "v22.12.9",
            "23.3.0",
            "20.18.1",
            "18.20.8",
            "21.7.3",
            "0.0.0",
            "",
            "v",
            "22",
            "x.y.z",
            "22.x.0",
            "-22.13.0",
            "99999999999.0.0",
        ] {
            assert!(!node_runs_gateway(old), "{old:?} must not run the gateway");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_gateway_needs_node_22_13_or_newer_and_nothing_starts_without_it() {
        let h = harness(true, Some("/app/gateway/gateway.js"), None);
        let mut v = default_config().to_value();
        v["services"]["gateway"]["enabled"] = json!(true);
        v["mcp"]["servers"] = json!([{"name": "fixture", "type": "stdio", "command": "/usr/bin/echo-mcp", "args": [], "env": {}}]);
        v["mcp"]["allowedTools"] = json!(["fixture:echo"]);
        *h.host.config.lock().unwrap() = validate_config(&v).unwrap();
        let cases = [
            (Some("20.18.1"), "(found 20.18.1)"),
            (Some("22.12.0"), "(found 22.12.0)"),
            (None, "(its version could not be read)"),
        ];
        for (version, seen) in cases {
            *h.host.node_version.lock().unwrap() = version.map(str::to_string);
            let s = h.sup.start(Some(&id("gateway")), "x").await.unwrap();
            assert_eq!(s.state, ServiceState::Unavailable, "{version:?}");
            let error = s.last_error.unwrap();
            assert!(
                error.starts_with("The MCP gateway needs Node.js 22.13 or newer"),
                "{error}"
            );
            assert!(error.contains(seen), "{error}");
            assert_eq!(s.pid, None);
        }
        h.host.missing.lock().unwrap().insert("node".into());
        let s = h.sup.start(Some(&id("gateway")), "x").await.unwrap();
        assert_eq!(s.state, ServiceState::Unavailable);
        assert!(s
            .last_error
            .unwrap()
            .contains("needs Node.js 22.13 or newer, and node was not found"));
        assert_eq!(h.host.spawner.count(), 0, "nothing was started");
        assert!(
            h.host.rec.lock().unwrap().audits.is_empty(),
            "no start was logged as done"
        );
        // A Node.js upgraded while the app runs is seen at the next start (the version is not cached).
        h.host.missing.lock().unwrap().clear();
        *h.host.node_version.lock().unwrap() = Some("24.11.1".into());
        let s = start_running(&h, "gateway", 11437).await;
        assert_eq!(s.state, ServiceState::Running);
        assert_eq!(
            s.version, None,
            "the gateway reports no version of its own here"
        );
        assert_eq!(h.host.spawner.last().program, "/usr/bin/node");
        h.sup.shutdown().await;
    }

    /// Before 2026-12-26 one token served the whole session, so a proxy that had ended could still use its copy.
    #[tokio::test(start_paused = true)]
    async fn every_start_of_the_proxy_gets_a_new_approver_token() {
        let h = harness(true, None, None);
        let given = |h: &Harness| {
            let child = h.host.spawner.last();
            let mut env = child.plan.env.iter();
            env.find(|e| e.name == "NEXUS_MCP_NX_APPROVER_TOKEN")
                .map(|e| e.value.clone())
                .expect("the proxy gets an approver token")
        };
        let gateway = h.sup.approver_token();
        start_running(&h, "proxy", 11435).await;
        let first = given(&h);
        assert_eq!(first.len(), 64);
        assert_eq!(first, h.sup.proxy_approver_token());
        h.host.healthy.lock().unwrap().remove(&11435);
        h.sup.stop(Some(&id("proxy")), "x").await.unwrap();
        flush().await;
        start_running(&h, "proxy", 11435).await;
        let second = given(&h);
        assert_ne!(first, second);
        assert_eq!(second, h.sup.proxy_approver_token());
        assert_eq!(
            gateway,
            h.sup.approver_token(),
            "a start of the proxy leaves the gateway's token alone"
        );
        h.sup.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_start_that_never_gets_healthy_is_stopped_and_retried() {
        let h = harness(true, None, None);
        let s = h.sup.start(Some(&id("runtime")), "x").await.unwrap();
        // 20 s without a healthy answer: the child is killed, which counts as a crash with a restart.
        assert_eq!(
            *h.host.spawner.last().signals.lock().unwrap(),
            [Signal::Kill]
        );
        flush().await;
        let after = state(&h, ServiceId::Runtime);
        assert_eq!(after.state, ServiceState::Crashed, "{s:?} then {after:?}");
        assert!(h
            .host
            .rec
            .lock()
            .unwrap()
            .logs
            .iter()
            .any(|l| l.line == "No healthy answer within 20 seconds; stopping it."));
        h.sup.shutdown().await;
        assert_eq!(
            state(&h, ServiceId::Runtime).state,
            ServiceState::Crashed,
            "no restart after quit"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_engine_state_file_keeps_the_proxy_stopped() {
        let h = harness(true, None, None);
        let mut cfg = default_config();
        cfg.engine_state_path = Some("/home/me/.nexus-studio/nexus_state.db".into());
        *h.host.config.lock().unwrap() = cfg;
        *h.host.engine_state.lock().unwrap() = Some("The file belongs to another user.".into());
        let refused = h.sup.start(Some(&id("proxy")), "x").await.unwrap();
        assert_eq!(refused.state, ServiceState::Stopped);
        assert!(refused
            .last_error
            .as_deref()
            .unwrap()
            .starts_with("The engine state file was not used: The file belongs to another user. Choose another file in Settings › Services"));
        assert_eq!(h.host.spawner.count(), 0, "nothing was started");
        {
            let rec = h.host.rec.lock().unwrap();
            assert_eq!(
                rec.audits
                    .iter()
                    .map(|a| (a.action.as_str(), a.decision.as_str()))
                    .collect::<Vec<_>>(),
                [("services.start", "failed")],
                "the refusal is audited (NIST AU-2)"
            );
            assert!(rec
                .logs
                .iter()
                .any(|l| l.line.starts_with("The engine state file was not used")));
        }
        // The runtime does not use the file, so it is not checked for it.
        start_running(&h, "runtime", 11436).await;
        assert_eq!(
            *h.host.engine_checked.lock().unwrap(),
            ["/home/me/.nexus-studio/nexus_state.db"]
        );
        // Once the file passes, the proxy runs with it as --db-path.
        *h.host.engine_state.lock().unwrap() = None;
        let s = start_running(&h, "proxy", 11435).await;
        assert_eq!(s.state, ServiceState::Running);
        let child = h.host.spawner.last();
        let i = child
            .plan
            .args
            .iter()
            .position(|a| a == "--db-path")
            .unwrap();
        assert_eq!(
            child.plan.args[i + 1],
            "/home/me/.nexus-studio/nexus_state.db"
        );
        assert_eq!(h.host.engine_checked.lock().unwrap().len(), 2);
        h.sup.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_chosen_file_nothing_is_checked() {
        let h = harness(true, None, None);
        *h.host.engine_state.lock().unwrap() = Some("never used".into());
        let s = start_running(&h, "proxy", 11435).await;
        assert_eq!(s.state, ServiceState::Running);
        let child = h.host.spawner.last();
        let i = child
            .plan
            .args
            .iter()
            .position(|a| a == "--db-path")
            .unwrap();
        assert!(child.plan.args[i + 1].ends_with("nexus_state.db"));
        assert!(h.host.engine_checked.lock().unwrap().is_empty());
        h.sup.shutdown().await;
    }
}
