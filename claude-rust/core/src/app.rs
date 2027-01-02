//! File: claude-rust/core/src/app.rs
//!
//! Purpose: The running app without its window. Opens the stores in the data folder, sets up the service
//! supervisor, chat streams and model downloads, and joins them to the bridge. The Tauri shell (src-tauri) owns
//! the window, the native dialogs and the OS key store and passes them in through [`AppOptions`]; everything else
//! lives here, so the whole runtime can be tested without a window. Port of the runtime part of claude-electron
//! `src/main/main.ts` (`main()`, `reapplyTuning`, `diagnostics`, `logLine`).
//! Inputs: the data folder; the shell's dialog, key store, event sender and link opener; bridge calls from the
//! window (untrusted, checked by crate::bridge); the local services.
//! Outputs: the stores' files in the data folder (plan section 4.2); events for the window as
//! `{type: "service" | "log" | "chat" | "audit" | "pull" | "navigate", ...}` objects (the `BridgeEvent` contract).
//! Security:
//!  - The data folder and every sub-folder are created owner-only before any store opens (CWE-276, NIST AC-3).
//!  - Every window call goes through crate::bridge (sender check, allow-list, size caps, confirmations); this
//!    module adds no other way in from the window.
//!  - Service log lines reach the log files through a bounded queue drained by one writer thread, so a chatty
//!    service can never block the supervisor or grow memory without end. Lines dropped because the disk fell
//!    behind are counted, and the gap is noted in the file where it happened (CWE-400, NIST AU-9).
//!  - The app's own error lines are cleaned of escape sequences and control characters, redacted and cut to 500
//!    characters before they are written (CWE-117, CWE-532).
//!  - Saved engine tuning is sent to the proxy again at each start without a dialog, because it was confirmed
//!    when it was saved; each re-send is still written to the activity log (NIST AU-2).
//!  - A process left running by the last session is adopted only when its program and kernel start time match
//!    what this app recorded, so a reused PID is never managed or stopped (CWE-283).
//!  - Quit cancels chats and downloads, stops every service this app started within 9 seconds, then flushes and
//!    closes the log files.
//!  - The first-run wizard's helpers (crate::setup_host) get fixed paths from here (Studio's settings, the other
//!    variant's settings, the release build's bin folder), never from the window; the proxy start checks a chosen
//!    engine state file through the same helper.
//!
//! Dependencies: tokio (tasks, timeouts), the stores (config_store, audit_log, secrets, vault, service_logs),
//! crate::supervisor and crate::spawn, crate::chat, crate::models, crate::bridge, crate::catalog_search (reqwest
//! with rustls, for catalog search only), crate::diagnostics.

use std::collections::{BTreeMap, HashMap};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime};

use serde_json::{json, Value};

use crate::approvals::{Approvals, BoxFuture, DialogPort};
use crate::audit::{AuditEntry, NewAuditEntry};
use crate::audit_log::{entry, now_ms, AuditLog, AuditOptions, NowFn};
use crate::bridge::{
    Bridge, BridgeDeps, ChatPort, LoopbackHttp, PullPort, ServicesPort, ShellPort,
};
use crate::catalog_search::{FetchError, FetchReply, Fetcher, ReqwestFetcher};
use crate::chat::{ChatLimits, ChatStreams};
use crate::config::{DesktopConfig, ServiceKind};
use crate::config_store::ConfigStore;
use crate::diagnostics::{write_diagnostics, DiagnosticsInput};
use crate::errors::BridgeError;
use crate::fsutil::{read_text_capped, write_file_atomic};
use crate::http::{probe_health, HttpRequest, Probe};
use crate::js::{grouped, iso_string, utf16_prefix};
use crate::keystore::KeyStore;
use crate::launch::LaunchPlan;
use crate::limits::DIAGNOSTICS_LOG_LINES;
use crate::models::{free_bytes, Pulls};
use crate::paths::{ensure_layout, layout, DataLayout, PRODUCT_NAME};
use crate::secrets::SecretStore;
use crate::service_logs::{clean_log_line, LogEntry, LogFiles, LogStream};
use crate::setup_host::{this_computer, OsVersionRunner, SetupHost};
use crate::spawn::{
    adopted_child, port_in_use, proc_identity, program_version, resolve_program, OsSpawner,
    ProcIdentity, Spawned, Spawner,
};
use crate::supervisor::{
    PidRecord, ServiceId, ServiceStatus, Supervisor, SupervisorHost, SupervisorOptions, Timings,
};
use crate::vault::Vault;

/// How long one health probe may take (the same 2 s as claude-electron's `probeHealth`).
const PROBE_WAIT: Duration = Duration::from_secs(2);
/// Largest pids.json that is read (it holds three short records).
const PIDS_MAX_BYTES: usize = 64 * 1024;
/// How often an adopted process is checked for having ended.
const ADOPT_POLL: Duration = Duration::from_millis(500);
/// Log lines that may wait for the writer thread. Lines are at most 2,000 characters, so this bounds the queue
/// at a few MiB even in the worst case.
const LOG_QUEUE: usize = 1024;
/// Quit waits at most this long for the services to stop (claude-electron uses the same 9 s).
const SHUTDOWN_LIMIT: Duration = Duration::from_secs(9);
/// Longest error line the app writes to its own log.
const MAX_ERROR_LINE_CHARS: usize = 500;

/// Sends one event object to the app window. It is called from many places, sometimes while the supervisor's
/// lock is held, so it must be quick and must not call back into the app.
pub type EventFn = Arc<dyn Fn(Value) + Send + Sync>;
/// Opens an already-checked https link in the system browser (crate::spawn::open_in_browser in the app).
pub type OpenFn = Arc<dyn Fn(&str) -> io::Result<()> + Send + Sync>;
/// Called after a settings save changed the Quick Ask shortcut, with the new accelerator (None: turned off).
pub type ShortcutFn = Arc<dyn Fn(Option<String>) + Send + Sync>;
/// Writes one unexpected error to the app's own log: (place, message). [`log_line`] in the app.
pub type ErrorFn = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// What the shell hands to the runtime. [`AppOptions::new`] fills in the app's defaults.
pub struct AppOptions {
    /// The data folder: `<app data>/<bundle id>`, or the absolute `--nexus-data-dir` folder.
    pub data_root: PathBuf,
    /// True when `data_root` came from `--nexus-data-dir` (a portable copy or a test copy). Such a copy keeps the
    /// community hub's publisher keys and its peer swarm in its own data folder; the usual folder leaves them in
    /// `~/.nexus/share-keys` and the usual swarm folder (crate::launch::LaunchPaths::separate_data_dir). False unless
    /// the shell sets it.
    pub separate_data_dir: bool,
    /// The app's version (the shell's package version).
    pub version: String,
    /// The shell's version (Tauri).
    pub shell_version: String,
    /// Component versions for the support bundle, such as `{tauri, webview, rust}`.
    pub versions: Value,
    /// Folders searched before PATH for the service programs (the bundled `bin/` folder in packaged builds).
    pub extra_program_dirs: Vec<PathBuf>,
    /// The release build's own `bin/` folder: the first-run wizard checks the copies there without a dialog,
    /// because they ship inside the app. None in development builds.
    pub bundled_bin: Option<PathBuf>,
    /// The bundled MCP gateway script, when this build has one.
    pub gateway_script: Option<PathBuf>,
    /// The bundled single-executable gateway (release builds only; it needs no installed Node.js).
    pub gateway_program: Option<PathBuf>,
    /// The OS key store that holds the data keys (crate::keystore::OsKeyStore in the app).
    pub key_store: Arc<dyn KeyStore>,
    /// The native confirmation dialog.
    pub dialog: Arc<dyn DialogPort>,
    /// Sends events to the window.
    pub emit: EventFn,
    /// Opens links in the system browser.
    pub open_external: OpenFn,
    /// Opens a connector's OAuth sign-in page (crate::spawn::open_sign_in_page in the app).
    pub open_sign_in: OpenFn,
    /// Told about Quick Ask shortcut changes, so the shell can register the new one.
    pub on_shortcut_change: Option<ShortcutFn>,
    /// The folder that `~/` means in model folders.
    pub home: PathBuf,
    /// Starts the service processes (crate::spawn::OsSpawner in the app).
    pub spawner: Arc<dyn Spawner>,
    /// The catalog client; None builds the real one (reqwest with rustls).
    pub catalog: Option<Arc<dyn Fetcher>>,
    pub timings: Timings,
    /// Where unexpected errors go; None writes them to stderr with [`log_line`].
    pub log_error: Option<ErrorFn>,
    /// The shell's updater (plan section 10.4); None means this build has no update feed.
    pub updates: Option<Arc<dyn crate::updates::UpdatePort>>,
}

impl AppOptions {
    /// Options with the app's defaults for everything the shell does not have to choose.
    /// @param data_root the data folder (created owner-only by [`App::open`] when missing).
    pub fn new(
        data_root: PathBuf,
        key_store: Arc<dyn KeyStore>,
        dialog: Arc<dyn DialogPort>,
        emit: EventFn,
    ) -> Self {
        AppOptions {
            data_root,
            separate_data_dir: false,
            version: format!("{} ({})", env!("CARGO_PKG_VERSION"), crate::BUILD_ID),
            shell_version: String::new(),
            versions: json!({}),
            extra_program_dirs: Vec::new(),
            bundled_bin: None,
            gateway_script: None,
            gateway_program: None,
            key_store,
            dialog,
            emit,
            open_external: Arc::new(crate::spawn::open_in_browser),
            open_sign_in: Arc::new(crate::spawn::open_sign_in_page),
            on_shortcut_change: None,
            home: std::env::home_dir().unwrap_or_default(),
            spawner: Arc::new(OsSpawner),
            catalog: None,
            timings: Timings::default(),
            log_error: None,
            updates: None,
        }
    }
}

/// Node.js's name for this operating system (`process.platform`), which the window and support bundles use.
pub fn node_platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        other => other,
    }
}

/// Node.js's name for this processor architecture (`process.arch`).
pub fn node_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        "x86" => "ia32",
        other => other,
    }
}

/// The `app.info` value. Paths are shown to the person only (Help › About), never used to open files.
pub fn app_info(version: &str, shell_version: &str, l: &DataLayout) -> Value {
    json!({
        "name": PRODUCT_NAME,
        "version": version,
        "shell": "tauri",
        "shellVersion": shell_version,
        "platform": node_platform(),
        "arch": node_arch(),
        "configPath": l.config.to_string_lossy(),
        "dataDir": l.root.to_string_lossy(),
    })
}

/// Writes one line to the app's own log (stderr): the time, the place, then the message.
/// Security: escape sequences and control characters are removed and the text is redacted and cut to 500
/// characters, so a service's error text can neither forge log lines nor leak a token (CWE-117, CWE-532).
/// A failed write is ignored: logging must never stop the app.
pub fn log_line(place: &str, message: &str) {
    let place = utf16_prefix(&clean_log_line(place), 40);
    let text = utf16_prefix(&clean_log_line(message), MAX_ERROR_LINE_CHARS);
    let _ = writeln!(
        io::stderr().lock(),
        "{} [{place}] {text}",
        iso_string(now_ms())
    );
}

/// Sends saved engine tuning to the proxy again (plan idea 45: the proxy keeps tuning in memory only).
/// The values were confirmed when they were saved, so this needs no dialog; each re-send is still recorded.
/// @param port the port the proxy is running on.
/// @returns Err with the reason when the proxy could not be reached or the entry could not be written; the
///          caller logs it.
pub async fn reapply_tuning(
    config: &DesktopConfig,
    port: u16,
    audit: &Arc<AuditLog>,
) -> Result<(), String> {
    if config.tuning.is_empty() {
        return Ok(());
    }
    // SECURITY: loopback only (crate::http), and the body is the validated tuning map from the settings file.
    let req = HttpRequest::new(
        port,
        "POST",
        "/nexus/config",
        Some(Value::Object(config.tuning.clone())),
    );
    let reply = crate::http::request(&req).await.map_err(|e| e.message)?;
    let ok = (200..300).contains(&reply.status);
    let detail = if ok {
        "Re-applied saved engine tuning at proxy start".to_string()
    } else {
        format!(
            "The proxy refused the saved tuning (status {})",
            reply.status
        )
    };
    audit
        .append(entry(
            "proxy.configSet",
            "proxy tuning",
            if ok { "auto" } else { "failed" },
            &detail,
        ))
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/* ------------------------------------------------------------------ log files */

enum LogMsg {
    /// A line, with the number of lines of the same service dropped just before it.
    Line(LogEntry, u64),
    Close,
}

/// Writes service log lines to their files on one background thread.
struct LogWriter {
    tx: SyncSender<LogMsg>,
    /// Lines dropped per service since the last one that got into the queue.
    skipped: Mutex<HashMap<&'static str, u64>>,
    closed: AtomicBool,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl LogWriter {
    /// Starts the writer for the app's log files.
    fn start(files: LogFiles) -> io::Result<LogWriter> {
        LogWriter::with_sink(LOG_QUEUE, move |line| match line {
            Some(entry) => files.write(entry),
            None => files.close(),
        })
    }

    /// Starts a writer thread that hands each line to `sink`, then `None` once when it closes.
    /// @param capacity lines that may wait; more are dropped and counted (never blocks the caller).
    fn with_sink(
        capacity: usize,
        mut sink: impl FnMut(Option<&LogEntry>) + Send + 'static,
    ) -> io::Result<LogWriter> {
        let (tx, rx) = sync_channel::<LogMsg>(capacity);
        let thread = std::thread::Builder::new().name("nexus-log-files".into()).spawn(move || {
            for msg in rx.iter() {
                match msg {
                    LogMsg::Line(entry, missed) => {
                        if missed > 0 {
                            // SECURITY: a gap in the file is marked where it happened, so a reader knows lines are
                            // missing there (NIST AU-9: what is kept is complete or says it is not).
                            let note = format!("{} earlier lines were not written to this file because writing fell behind.", grouped(missed as usize));
                            sink(Some(&LogEntry { ts: entry.ts, service: entry.service, stream: LogStream::System, line: note }));
                        }
                        sink(Some(&entry));
                    }
                    LogMsg::Close => break,
                }
            }
            sink(None);
        })?;
        Ok(LogWriter {
            tx,
            skipped: Mutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
            thread: Mutex::new(Some(thread)),
        })
    }

    /// Queues one line without waiting (called with the supervisor's lock held).
    fn write(&self, entry: &LogEntry) {
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        // The map lock is held only around the non-blocking send, so counts and queue order agree.
        let mut skipped = self.skipped.lock().unwrap_or_else(|p| p.into_inner());
        let missed = skipped.get(entry.service).copied().unwrap_or(0);
        // SECURITY: never block or grow without bound when the disk is slow (CWE-400).
        match self.tx.try_send(LogMsg::Line(entry.clone(), missed)) {
            Ok(()) => {
                skipped.remove(entry.service);
            }
            Err(TrySendError::Full(_)) => *skipped.entry(entry.service).or_insert(0) += 1,
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    /// Writes what is queued, closes the files and ends the thread. Blocks; call it off the async threads.
    /// Later lines are ignored.
    fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.tx.send(LogMsg::Close);
        if let Some(thread) = self.thread.lock().unwrap_or_else(|p| p.into_inner()).take() {
            let _ = thread.join();
        }
    }
}

/* ------------------------------------------------------------------ supervisor host */

/// The supervisor's view of the rest of the app (the real implementations of [`SupervisorHost`]).
struct AppHost {
    config: Arc<ConfigStore>,
    audit: Arc<AuditLog>,
    secrets: Arc<SecretStore>,
    emit: EventFn,
    logs: Arc<LogWriter>,
    extra_dirs: Vec<PathBuf>,
    spawner: Arc<dyn Spawner>,
    pids: PathBuf,
    errors: ErrorFn,
    /// The first-run wizard's helpers; the engine state check before each proxy start uses them too.
    setup: Arc<SetupHost>,
    /// Set right after the supervisor is created; weak, because the supervisor owns this host.
    supervisor: OnceLock<Weak<Supervisor>>,
}

impl SupervisorHost for AppHost {
    fn config(&self) -> DesktopConfig {
        self.config.get()
    }

    fn probe(&self, port: u16, path: &'static str) -> BoxFuture<Probe> {
        Box::pin(async move { probe_health(port, path, PROBE_WAIT).await })
    }

    fn port_in_use(&self, port: u16) -> BoxFuture<bool> {
        Box::pin(port_in_use(port))
    }

    fn of_another_person(&self, port: u16) -> BoxFuture<bool> {
        use crate::peer_account::{listener_owner, Owner};
        Box::pin(async move {
            // Reading the system's table blocks for a moment, so it does not run on the window's own threads.
            tokio::task::spawn_blocking(move || listener_owner(port) == Owner::Other).await.unwrap_or(false)
        })
    }

    fn resolve_program(&self, name: String) -> BoxFuture<Option<String>> {
        let dirs = self.extra_dirs.clone();
        Box::pin(async move {
            // SECURITY: only absolute PATH entries are searched (crate::spawn, CWE-427). A path that is not valid
            // Unicode is treated as missing instead of being converted lossily into a different path.
            let found = tokio::task::spawn_blocking(move || {
                resolve_program(&name, &dirs, std::env::var_os("PATH").as_deref())
            })
            .await
            .ok()
            .flatten()?;
            found.into_os_string().into_string().ok()
        })
    }

    fn program_version(&self, program: String) -> BoxFuture<Option<String>> {
        Box::pin(async move { program_version(Path::new(&program)).await })
    }

    fn check_engine_state(&self, path: String) -> BoxFuture<Option<String>> {
        let setup = Arc::clone(&self.setup);
        // File checks block, so they run off the async threads; a check that cannot finish refuses the file.
        Box::pin(async move {
            tokio::task::spawn_blocking(move || setup.engine_state_problem(&path))
                .await
                .unwrap_or_else(|_| Some("The file could not be checked.".into()))
        })
    }

    fn resolve_secrets(
        &self,
        names: Vec<String>,
    ) -> BoxFuture<Result<BTreeMap<String, Option<String>>, BridgeError>> {
        let secrets = Arc::clone(&self.secrets);
        // The key store may block (D-Bus, Keychain), so it is asked off the async threads.
        Box::pin(async move {
            tokio::task::spawn_blocking(move || secrets.resolve_many(&names))
                .await
                .unwrap_or_else(|_| Err(BridgeError::internal()))
        })
    }

    fn spawn(&self, plan: &LaunchPlan, program: &str) -> io::Result<Spawned> {
        self.spawner.spawn(plan, program)
    }

    fn audit(&self, fields: NewAuditEntry) -> BoxFuture<()> {
        let audit = Arc::clone(&self.audit);
        let errors = Arc::clone(&self.errors);
        Box::pin(async move {
            if let Err(e) = audit.append(fields).await {
                errors("audit", &e.to_string());
            }
        })
    }

    fn emit_status(&self, status: &ServiceStatus) {
        (self.emit)(json!({ "type": "service", "status": status.to_value() }));
    }

    fn emit_log(&self, entry: &LogEntry) {
        (self.emit)(json!({ "type": "log", "entry": entry.to_value() }));
    }

    fn write_log(&self, entry: &LogEntry) {
        self.logs.write(entry);
    }

    fn on_running(&self, kind: ServiceKind) {
        if kind != ServiceKind::Proxy {
            return;
        }
        let Some(supervisor) = self.supervisor.get().and_then(Weak::upgrade) else {
            return;
        };
        let (config, audit, errors) = (
            self.config.get(),
            Arc::clone(&self.audit),
            Arc::clone(&self.errors),
        );
        // Called right after the supervisor released its lock; the request runs in its own task.
        tokio::spawn(async move {
            let port = supervisor.status(ServiceId::Proxy).port;
            drop(supervisor);
            if let Err(e) = reapply_tuning(&config, port, &audit).await {
                errors("tuning", &e);
            }
        });
    }

    fn adopt(&self, _kind: ServiceKind, record: &PidRecord) -> BoxFuture<Option<Spawned>> {
        let record = record.clone();
        Box::pin(async move {
            // SECURITY: adopt only a process whose program and kernel start time match what this app recorded,
            // so a reused PID that now belongs to another program is never managed or stopped (CWE-283).
            let ticks = record.start_ticks.clone()?;
            let pid = record.pid;
            let now = tokio::task::spawn_blocking(move || proc_identity(pid))
                .await
                .ok()
                .flatten()?;
            (now.exe == record.exe && now.start_ticks == ticks)
                .then(|| adopted_child(pid, now, ADOPT_POLL))
        })
    }

    fn identify(&self, pid: u32) -> BoxFuture<Option<ProcIdentity>> {
        Box::pin(async move {
            tokio::task::spawn_blocking(move || proc_identity(pid))
                .await
                .ok()
                .flatten()
        })
    }

    fn load_pids(&self) -> BoxFuture<Option<String>> {
        let path = self.pids.clone();
        // SECURITY: capped read (CWE-400); a damaged or oversized file just means nothing is adopted.
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                read_text_capped(&path, PIDS_MAX_BYTES).ok().flatten()
            })
            .await
            .ok()
            .flatten()
        })
    }

    fn save_pids(&self, text: String) -> BoxFuture<()> {
        let path = self.pids.clone();
        // SECURITY: written atomically with mode 0600 (crate::fsutil, CWE-276); it holds PIDs and paths only.
        Box::pin(async move {
            let _ = tokio::task::spawn_blocking(move || write_file_atomic(&path, text.as_bytes()))
                .await;
        })
    }
}

/* ------------------------------------------------------------------ shell port */

/// What the bridge asks of the shell: links, support bundles and the error log.
struct AppShell {
    open: OpenFn,
    open_sign_in: OpenFn,
    errors: ErrorFn,
    info: Value,
    versions: Value,
    diagnostics_dir: PathBuf,
    config: Arc<ConfigStore>,
    audit: Arc<AuditLog>,
    secrets: Arc<SecretStore>,
    supervisor: Arc<Supervisor>,
}

impl ShellPort for AppShell {
    fn open_external(&self, url: String) -> BoxFuture<Result<(), String>> {
        let open = Arc::clone(&self.open);
        // The bridge has already checked the link and the rate limit; the opener checks the link again.
        Box::pin(async move { open(&url).map_err(|e| e.to_string()) })
    }

    fn open_sign_in(&self, url: String) -> BoxFuture<Result<(), String>> {
        let open = Arc::clone(&self.open_sign_in);
        Box::pin(async move { open(&url).map_err(|e| e.to_string()) })
    }

    fn write_diagnostics(&self) -> BoxFuture<Result<String, String>> {
        let services = self.supervisor.list();
        let logs: Vec<(String, Vec<LogEntry>)> = services
            .iter()
            .map(|s| {
                (
                    s.id.as_str().to_string(),
                    self.supervisor
                        .logs(Some(&json!(s.id.as_str())), DIAGNOSTICS_LOG_LINES)
                        .unwrap_or_default(),
                )
            })
            .collect();
        let (config, note) = (
            self.config.get(),
            self.config
                .read_only_reason
                .clone()
                .or_else(|| self.config.startup_warning.clone()),
        );
        let (info, versions, dir) = (
            self.info.clone(),
            self.versions.clone(),
            self.diagnostics_dir.clone(),
        );
        let (audit, secrets) = (Arc::clone(&self.audit), Arc::clone(&self.secrets));
        Box::pin(async move {
            let audit = audit.verify().await.map_err(|e| e.to_string())?;
            // The key store may block, so its status is read off the async threads.
            let key = tokio::task::spawn_blocking(move || secrets.status())
                .await
                .map_err(|e| e.to_string())?;
            let input = DiagnosticsInput {
                info,
                versions,
                services: services.iter().map(ServiceStatus::to_value).collect(),
                logs,
                config,
                config_note: note,
                audit,
                keychain: match key {
                    Ok(backend) => (true, backend),
                    Err(reason) => (false, reason),
                },
            };
            // SECURITY: crate::diagnostics builds the bundle from allow-listed fields, redacts it and writes it
            // with mode 0600 (CWE-200, CWE-532, CWE-276).
            let path =
                tokio::task::spawn_blocking(move || write_diagnostics(&dir, &input, now_ms()))
                    .await
                    .map_err(|e| e.to_string())?
                    .map_err(|e| e.to_string())?;
            Ok(path.to_string_lossy().into_owned())
        })
    }

    fn log_error(&self, place: &str, message: &str) {
        (self.errors)(place, message);
    }
}

/// Catalog client used when the TLS client cannot start: every search reports that the catalog is unreachable.
struct OfflineFetcher;

impl Fetcher for OfflineFetcher {
    fn get(
        &self,
        _url: String,
        _timeout: Duration,
        _max_bytes: usize,
    ) -> BoxFuture<Result<FetchReply, FetchError>> {
        Box::pin(async { Err(FetchError::Unreachable) })
    }
}

/* ------------------------------------------------------------------ the app */

fn yield_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The running app: stores, services, chat, downloads and the bridge.
pub struct App {
    layout: DataLayout,
    info: Value,
    config: Arc<ConfigStore>,
    supervisor: Arc<Supervisor>,
    chat: Arc<ChatStreams>,
    pulls: Arc<Pulls>,
    bridge: Arc<Bridge>,
    logs: Arc<LogWriter>,
    emit: EventFn,
    errors: ErrorFn,
    /// Folder that `~/` means (model intake of dropped folders).
    home: PathBuf,
    /// The supervisor's host, kept for tests that call it directly.
    #[cfg(test)]
    host: Arc<AppHost>,
    /// HWOPT-02 (CCR-1): tracks window focus and UI input timestamps so background work yields.
    foreground_yield: crate::foreground_yield::ForegroundYieldGate,
    closed: AtomicBool,
}

impl App {
    /// Opens the data folder and every store, and sets up the services (nothing is started yet; see
    /// [`App::start_services`]). Needs no async runtime.
    /// @throws io::Error when the data folder or a store cannot be opened, or its path is not valid Unicode (the
    ///         services receive it as a text argument).
    pub fn open(opts: AppOptions) -> io::Result<Arc<App>> {
        let l = layout(&opts.data_root);
        let Some(data_dir) = l.root.to_str().map(str::to_string) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "The data folder path must be valid Unicode.",
            ));
        };
        // SECURITY: owner-only folders before any file is written (CWE-276, NIST AC-3).
        ensure_layout(&l)?;
        let errors: ErrorFn = opts.log_error.clone().unwrap_or_else(|| Arc::new(log_line));
        let now: NowFn = Arc::new(now_ms);

        // Stores.
        let config =
            ConfigStore::open(l.config.clone(), l.config_history.clone(), Arc::clone(&now))?;
        if let Some(warning) = &config.startup_warning {
            errors("config", warning);
        }
        if let Some(reason) = &config.read_only_reason {
            errors("config", reason);
        }
        let emit = Arc::clone(&opts.emit);
        let mut audit_opts = AuditOptions::new(l.audit.clone());
        let audit_emit = Arc::clone(&emit);
        audit_opts.on_entry = Some(Arc::new(move |e: &AuditEntry| {
            audit_emit(json!({ "type": "audit", "entry": e.to_value() }))
        }));
        let audit = AuditLog::open(audit_opts)?;
        let secrets = Arc::new(SecretStore::new(
            l.secrets.clone(),
            Arc::clone(&opts.key_store),
            Arc::clone(&now),
        ));
        let vault = Arc::new(Vault::new(l.vault_dir.clone(), Arc::clone(&opts.key_store)));
        let approvals = Arc::new(Approvals::new(Arc::clone(&opts.dialog), Arc::clone(&audit)));
        // The approvals inbox in Activity follows every change of the waiting list (PR 4c).
        let approvals_emit = Arc::clone(&emit);
        approvals.set_on_change(Arc::new(move |pending| {
            approvals_emit(json!({ "type": "approvals", "pending": pending }))
        }));
        let files = LogFiles::new(l.logs_dir.clone());
        files.prune(SystemTime::now());
        let logs = Arc::new(LogWriter::start(files)?);

        // First-run wizard helpers (plan section 5.5): every path here is fixed by the app.
        let setup = Arc::new(SetupHost::new(
            this_computer(&opts.home, opts.bundled_bin.clone()),
            Arc::new(OsVersionRunner),
        ));

        // Services.
        let gateway_script = opts
            .gateway_script
            .as_ref()
            .filter(|p| p.is_file())
            .and_then(|p| p.to_str())
            .map(str::to_string);
        // SECURITY: only a regular file is used (a missing or linked one leaves the system Node.js route; CWE-59).
        let gateway_program = opts
            .gateway_program
            .as_ref()
            .filter(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_file()))
            .and_then(|p| p.to_str())
            .map(str::to_string);
        let host = Arc::new(AppHost {
            config: Arc::clone(&config),
            audit: Arc::clone(&audit),
            secrets: Arc::clone(&secrets),
            emit: Arc::clone(&emit),
            logs: Arc::clone(&logs),
            extra_dirs: opts.extra_program_dirs.clone(),
            spawner: Arc::clone(&opts.spawner),
            pids: l.pids.clone(),
            errors: Arc::clone(&errors),
            setup: Arc::clone(&setup),
            supervisor: OnceLock::new(),
        });
        let supervisor = Supervisor::new(
            host.clone(),
            SupervisorOptions {
                data_dir,
                gateway_script,
                gateway_program,
                separate_data_dir: opts.separate_data_dir,
                timings: opts.timings,
            },
        )
        .map_err(io::Error::other)?;
        let _ = host.supervisor.set(Arc::downgrade(&supervisor));

        // Chat streams go to the proxy's current port; downloads to the person's Ollama.
        let chat_sup = Arc::clone(&supervisor);
        let chat_emit = Arc::clone(&emit);
        let chat = ChatStreams::new(
            Arc::new(move || chat_sup.status(ServiceId::Proxy).port),
            Arc::new(move |event| chat_emit(json!({ "type": "chat", "event": event }))),
            ChatLimits::default(),
        );
        let pull_config = Arc::clone(&config);
        let pull_emit = Arc::clone(&emit);
        let root = l.root.clone();
        let pulls = Pulls::new(
            Arc::new(move || pull_config.get().services.ollama_port),
            Arc::new(move |progress| pull_emit(json!({ "type": "pull", "progress": progress }))),
            Arc::new(move || free_bytes(&root)),
        );

        // SECURITY/PRIVACY: catalog search is the only request the app makes to the internet, and only when the
        // person searches (crate::catalog_search: fixed hosts, https, no redirects, certificate checks on).
        let catalog: Arc<dyn Fetcher> = match opts.catalog.clone() {
            Some(f) => f,
            None => match ReqwestFetcher::new() {
                Ok(f) => Arc::new(f),
                Err(e) => {
                    errors("catalog", &e.to_string());
                    Arc::new(OfflineFetcher)
                }
            },
        };

        let info = app_info(&opts.version, &opts.shell_version, &l);
        let shell = Arc::new(AppShell {
            open: Arc::clone(&opts.open_external),
            open_sign_in: Arc::clone(&opts.open_sign_in),
            errors: Arc::clone(&errors),
            info: info.clone(),
            versions: opts.versions.clone(),
            diagnostics_dir: l.diagnostics_dir.clone(),
            config: Arc::clone(&config),
            audit: Arc::clone(&audit),
            secrets: Arc::clone(&secrets),
            supervisor: Arc::clone(&supervisor),
        });
        let services: Arc<dyn ServicesPort> = Arc::new(Arc::clone(&supervisor));
        let chat_port: Arc<dyn ChatPort> = Arc::new(Arc::clone(&chat));
        let pull_port: Arc<dyn PullPort> = Arc::new(Arc::clone(&pulls));
        let bridge = Bridge::new(BridgeDeps {
            info: info.clone(),
            config: Arc::clone(&config),
            services,
            audit: Arc::clone(&audit),
            approvals,
            secrets,
            vault,
            chat: chat_port,
            pulls: pull_port,
            catalog,
            http: Arc::new(LoopbackHttp),
            shell,
            setup,
            home: opts.home.clone(),
            now,
            updates: opts
                .updates
                .clone()
                .unwrap_or_else(|| Arc::new(crate::updates::NoUpdates)),
            develop_dir: l.root.join("develop"),
        });

        // Settings side effects: stopped services move to their new ports, and the shell re-registers Quick Ask.
        let weak = Arc::downgrade(&supervisor);
        let shortcut = opts.on_shortcut_change.clone();
        config.on_change(Box::new(move |next, prev| {
            if let Some(s) = weak.upgrade() {
                s.refresh_ports();
            }
            if next.quick_ask != prev.quick_ask {
                if let Some(f) = &shortcut {
                    f(next.quick_ask.clone());
                }
            }
        }));

        Ok(Arc::new(App {
            layout: l,
            info,
            config,
            supervisor,
            chat,
            pulls,
            bridge,
            logs,
            emit,
            errors,
            home: opts.home.clone(),
            #[cfg(test)]
            host,
            foreground_yield: crate::foreground_yield::ForegroundYieldGate::default(),
            closed: AtomicBool::new(false),
        }))
    }

    /// The data folder's paths (the shell keeps the window's web storage in `webview_dir`).
    pub fn layout(&self) -> &DataLayout {
        &self.layout
    }

    /// The `app.info` value.
    pub fn info(&self) -> &Value {
        &self.info
    }

    /// The current settings (the shell reads the Quick Ask shortcut and the theme from them).
    pub fn config(&self) -> DesktopConfig {
        self.config.get()
    }

    /// First look at the services: adopts or marks external what already runs, then auto-starts the enabled ones.
    pub async fn start_services(&self) {
        self.supervisor.init().await;
    }

    /// One call from the window.
    /// @param sender_ok whether the shell confirmed the call comes from the app's own window
    ///        (crate::bridge::sender_allowed on the webview's label and URL).
    /// @returns the method's value, or the person-facing error message (the window shows it as is).
    pub async fn call(
        &self,
        sender_ok: bool,
        method: &str,
        payload: Value,
    ) -> Result<Value, String> {
        // HWOPT-02 (CCR-1): only count authenticated app-window calls as UI input.
        if sender_ok {
            self.notify_ui_input();
        }
        self.bridge
            .dispatch(sender_ok, method, payload)
            .await
            .map_err(|e| e.message)
    }

    /// Records whether the main window currently has OS focus (HWOPT-02, CCR-1).
    pub fn set_window_focused(&self, focused: bool) {
        self.foreground_yield.set_window_focused(focused);
    }

    /// Records a UI interaction timestamp so background slots yield immediately (HWOPT-02, CCR-1).
    pub fn notify_ui_input(&self) {
        self.foreground_yield.notify_ui_input(yield_now_ms());
    }

    /// Returns the allowed background concurrency slots at the current time (HWOPT-02, CCR-1).
    pub fn background_slot_budget(&self, base_slots: usize) -> usize {
        self.foreground_yield
            .background_slot_budget(yield_now_ms(), base_slots)
    }

    /// Slows health checks while the window is hidden or minimised.
    pub fn set_background(&self, background: bool) {
        self.supervisor.set_background(background);
    }

    /// Asks the window to show one of its views (Quick Ask shows "chat").
    pub fn navigate(&self, view: &'static str) {
        (self.emit)(json!({ "type": "navigate", "view": view }));
    }

    /// Writes an unexpected shell error to the app's log (redacted).
    /// Files or folders were dropped on the window (Model Workshop intake, owner request 2026-11-30): validates
    /// them with crate::model_intake (allow-listed model types, no links followed, bounded walk) and sends the page
    /// a `drop` event with only the accepted models and the reasons for the rest. Blocking: the shell calls it on
    /// a blocking thread.
    /// Security: the page never chooses these paths; they come from the operating system's drop event and pass
    /// the same checks as the native file dialogs (CWE-22, CWE-59, CWE-434, CWE-400).
    pub fn models_dropped(&self, paths: Vec<PathBuf>) {
        let result = crate::model_intake::intake_paths(
            &paths,
            &self.home,
            crate::models::ScanLimits::default(),
        );
        (self.emit)(json!({ "type": "drop", "result": result }));
    }

    /// Tells the page that something is being dragged over the window (`entered` true) or left it, so the drop
    /// zone can highlight. No paths are included.
    pub fn drag_hover(&self, entered: bool) {
        (self.emit)(json!({ "type": "drag", "over": entered }));
    }

    pub fn log_error(&self, place: &str, message: &str) {
        (self.errors)(place, message);
    }

    /// App quit: cancels chats and downloads, stops the services this app started (at most 9 s), then flushes
    /// and closes the log files. Later calls return at once.
    pub async fn shutdown(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.chat.cancel_all();
        self.pulls.cancel_all();
        if tokio::time::timeout(SHUTDOWN_LIMIT, self.supervisor.shutdown())
            .await
            .is_err()
        {
            (self.errors)("quit", "Some services did not stop within 9 seconds.");
        }
        let logs = Arc::clone(&self.logs);
        let _ = tokio::task::spawn_blocking(move || logs.close()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::testdialog::ScriptedDialog;
    use crate::fsutil::test_dir;
    use crate::http::testserver::{reply, serve};
    use crate::keystore::MemoryKeyStore;
    use crate::spawn::testspawn::FakeSpawner;
    use std::sync::mpsc;

    type Seen<T> = Arc<Mutex<Vec<T>>>;

    struct Harness {
        app: Arc<App>,
        top: PathBuf,
        root: PathBuf,
        events: Seen<Value>,
        opened: Seen<String>,
        shortcuts: Seen<Option<String>>,
        errors: Seen<String>,
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.top);
        }
    }

    fn harness(tag: &str) -> Harness {
        let top = test_dir(tag);
        let root = top.join("data");
        let (events, opened, shortcuts, errors): (
            Seen<Value>,
            Seen<String>,
            Seen<Option<String>>,
            Seen<String>,
        ) = Default::default();
        let ev = Arc::clone(&events);
        let mut opts = AppOptions::new(
            root.clone(),
            Arc::new(MemoryKeyStore::default()),
            ScriptedDialog::new(Some(true), Duration::from_millis(1)),
            Arc::new(move |e| ev.lock().unwrap().push(e)),
        );
        opts.version = "1.0.0".into();
        opts.shell_version = "2.12.7".into();
        opts.versions = json!({ "tauri": "2.12.7", "rust": "1.97.0" });
        let op = Arc::clone(&opened);
        opts.open_external = Arc::new(move |url| {
            op.lock().unwrap().push(url.to_string());
            Ok(())
        });
        let sc = Arc::clone(&shortcuts);
        opts.on_shortcut_change = Some(Arc::new(move |s| sc.lock().unwrap().push(s)));
        let er = Arc::clone(&errors);
        opts.log_error = Some(Arc::new(move |place, message| {
            er.lock().unwrap().push(format!("{place}: {message}"))
        }));
        opts.home = top.clone();
        opts.spawner = FakeSpawner::new(true);
        opts.catalog = Some(Arc::new(OfflineFetcher));
        let app = App::open(opts).unwrap();
        Harness {
            app,
            top,
            root,
            events,
            opened,
            shortcuts,
            errors,
        }
    }

    #[tokio::test]
    async fn opens_an_owner_only_data_folder_and_answers_the_window() {
        let h = harness("app-open");
        let l = h.app.layout();
        assert_eq!(l.root, h.root);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in [
                &l.root,
                &l.config_history,
                &l.vault_dir,
                &l.services_dir,
                &l.logs_dir,
                &l.diagnostics_dir,
                &l.webview_dir,
            ] {
                assert_eq!(
                    std::fs::metadata(dir).unwrap().permissions().mode() & 0o777,
                    0o700,
                    "{}",
                    dir.display()
                );
            }
        }
        let info = h.app.call(true, "app.info", Value::Null).await.unwrap();
        assert_eq!(
            (
                info["name"].as_str(),
                info["shell"].as_str(),
                info["shellVersion"].as_str()
            ),
            (Some(PRODUCT_NAME), Some("tauri"), Some("2.12.7"))
        );
        assert_eq!(info["dataDir"], h.root.to_string_lossy().as_ref());
        assert_eq!(
            (info["platform"].as_str(), info["arch"].as_str()),
            (Some(node_platform()), Some(node_arch()))
        );
        if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            assert_eq!(
                (node_platform(), node_arch()),
                ("linux", "x64"),
                "Node.js names"
            );
        }
        assert_eq!(
            h.app
                .call(false, "app.info", Value::Null)
                .await
                .unwrap_err(),
            "Only the NEXUS Desktop window can use the app's features."
        );

        // An activity-log entry reaches the window as an audit event; the key's value never does.
        assert_eq!(
            h.app
                .call(
                    true,
                    "secrets.set",
                    json!({"name": "HF_TOKEN", "value": "hf_abcdefghijklmnop"})
                )
                .await
                .unwrap()["ok"],
            true
        );
        let events = h.events.lock().unwrap().clone();
        assert!(
            events.iter().any(|e| e["type"] == "audit"
                && e["entry"]["action"] == "secrets.set"
                && e["entry"]["target"] == "HF_TOKEN"),
            "{events:?}"
        );
        assert!(!Value::Array(events).to_string().contains("hf_abcdef"));

        // Links reach the opener only when allow-listed.
        assert_eq!(
            h.app
                .call(
                    true,
                    "app.openExternal",
                    json!({"url": "https://huggingface.co/models"})
                )
                .await
                .unwrap()["ok"],
            true
        );
        assert_eq!(
            h.app
                .call(
                    true,
                    "app.openExternal",
                    json!({"url": "https://evil.example/"})
                )
                .await
                .unwrap()["ok"],
            false
        );
        assert_eq!(*h.opened.lock().unwrap(), ["https://huggingface.co/models"]);

        h.app.navigate("chat");
        assert_eq!(
            h.events.lock().unwrap().last(),
            Some(&json!({"type": "navigate", "view": "chat"}))
        );
        h.app.shutdown().await;
        h.app.shutdown().await;
        assert_eq!(
            *h.errors.lock().unwrap(),
            ["ipc: Refused a call from a frame that is not the app window"],
            "the refused call is logged, and nothing else went wrong"
        );
    }

    #[tokio::test]
    async fn settings_saves_move_stopped_services_and_report_shortcut_changes() {
        let h = harness("app-settings");
        let mut next = h.app.config().to_value();
        next["services"]["proxy"]["port"] = json!(12345);
        next["shortcuts"]["quickAsk"] = json!("CommandOrControl+Shift+Space");
        let saved = h
            .app
            .call(true, "config.set", json!({ "config": next }))
            .await
            .unwrap();
        assert_eq!(saved["ok"], true, "{saved}");
        let list = h
            .app
            .call(true, "services.list", Value::Null)
            .await
            .unwrap();
        assert_eq!(
            (list[0]["id"].as_str(), list[0]["port"].as_u64()),
            (Some("proxy"), Some(12345)),
            "a stopped service moves to its new port"
        );
        assert!(h
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e["type"] == "service" && e["status"]["port"] == 12345));
        assert_eq!(
            *h.shortcuts.lock().unwrap(),
            [Some("CommandOrControl+Shift+Space".to_string())]
        );

        // A save that leaves the shortcut alone does not re-register it; turning it off reports None.
        next["appearance"]["theme"] = json!("dark");
        assert_eq!(
            h.app
                .call(true, "config.set", json!({ "config": next }))
                .await
                .unwrap()["ok"],
            true
        );
        assert_eq!(h.shortcuts.lock().unwrap().len(), 1);
        next["shortcuts"]["quickAsk"] = Value::Null;
        assert_eq!(
            h.app
                .call(true, "config.set", json!({ "config": next }))
                .await
                .unwrap()["ok"],
            true
        );
        assert_eq!(h.shortcuts.lock().unwrap().last(), Some(&None));
        assert_eq!(h.app.config().appearance.theme, "dark");
        h.app.shutdown().await;
    }

    #[tokio::test]
    async fn saved_tuning_is_sent_again_and_recorded() {
        let h = harness("app-tuning");
        let audit = Arc::clone(&h.app.host.audit);
        let (port, mut requests) =
            serve(|_| reply("200 OK", "application/json", "{\"ok\":true}")).await;
        let mut config = h.app.config();
        reapply_tuning(&config, port, &audit).await.unwrap();
        assert!(
            requests.try_recv().is_err(),
            "no tuning saved: nothing is sent"
        );
        config.tuning.insert("token_budget".into(), json!(2048));
        reapply_tuning(&config, port, &audit).await.unwrap();
        let sent = requests.recv().await.unwrap();
        assert!(
            sent.starts_with("POST /nexus/config HTTP/1.1\r\n"),
            "{sent}"
        );
        assert!(sent.ends_with("{\"token_budget\":2048}"), "{sent}");
        let last = &audit.list(1).await.unwrap()[0];
        assert_eq!(
            (
                last.action.as_str(),
                last.decision.as_str(),
                last.detail.as_str()
            ),
            (
                "proxy.configSet",
                "auto",
                "Re-applied saved engine tuning at proxy start"
            )
        );

        let (refusing, _r) =
            serve(|_| reply("400 Bad Request", "application/json", "{\"error\":\"no\"}")).await;
        reapply_tuning(&config, refusing, &audit).await.unwrap();
        let last = &audit.list(1).await.unwrap()[0];
        assert_eq!(
            (last.decision.as_str(), last.detail.as_str()),
            ("failed", "The proxy refused the saved tuning (status 400)")
        );

        // Nothing listening: the reason comes back for the log and nothing is recorded.
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let count = audit.list(100).await.unwrap().len();
        assert!(reapply_tuning(&config, closed, &audit).await.is_err());
        assert_eq!(audit.list(100).await.unwrap().len(), count);
        h.app.shutdown().await;
    }

    #[tokio::test]
    async fn the_support_bundle_has_versions_and_states_but_no_keys() {
        let h = harness("app-diagnostics");
        h.app
            .call(
                true,
                "secrets.set",
                json!({"name": "HF_TOKEN", "value": "hf_abcdefghijklmnop"}),
            )
            .await
            .unwrap();
        let r = h
            .app
            .call(true, "app.diagnostics", Value::Null)
            .await
            .unwrap();
        assert_eq!(r["ok"], true, "{r}");
        let path = PathBuf::from(r["path"].as_str().unwrap());
        assert_eq!(
            path.parent(),
            Some(h.app.layout().diagnostics_dir.as_path())
        );
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("hf_abcdef"), "no key values");
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            (v["app"]["shell"].as_str(), v["versions"]["tauri"].as_str()),
            (Some("tauri"), Some("2.12.7"))
        );
        assert_eq!(v["services"].as_array().map(Vec::len), Some(4));
        assert_eq!(
            (
                v["keychain"]["ok"].as_bool(),
                v["auditChain"]["ok"].as_bool()
            ),
            (Some(true), Some(true))
        );
        assert!(
            v["app"].get("dataDir").is_none(),
            "no paths of the person's folders"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        h.app.shutdown().await;
    }

    #[test]
    fn log_lines_reach_their_files_in_order_and_quit_flushes_them() {
        let dir = test_dir("app-logfiles");
        let w = LogWriter::start(LogFiles::new(dir.clone())).unwrap();
        for i in 0..50 {
            w.write(&LogEntry {
                ts: 0.0,
                service: "proxy",
                stream: LogStream::Stdout,
                line: format!("line {i}"),
            });
        }
        w.write(&LogEntry {
            ts: 0.0,
            service: "runtime",
            stream: LogStream::Stderr,
            line: "other file".into(),
        });
        w.close();
        w.write(&LogEntry {
            ts: 0.0,
            service: "proxy",
            stream: LogStream::Stdout,
            line: "after quit".into(),
        });
        let proxy = std::fs::read_to_string(dir.join("proxy.log")).unwrap();
        let lines: Vec<&str> = proxy.lines().collect();
        assert_eq!(lines.len(), 50);
        assert_eq!(
            (lines[0], lines[49]),
            (
                "1970-01-01T00:00:00.000Z stdout line 0",
                "1970-01-01T00:00:00.000Z stdout line 49"
            )
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("runtime.log")).unwrap(),
            "1970-01-01T00:00:00.000Z stderr other file\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_slow_disk_drops_lines_without_blocking_and_marks_the_gap() {
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let (out_tx, out_rx) = mpsc::channel::<String>();
        let mut first = true;
        let w = LogWriter::with_sink(1, move |line| {
            if first {
                first = false;
                entered_tx.send(()).unwrap();
                gate_rx.recv().unwrap();
            }
            out_tx
                .send(
                    line.map(|e| e.line.clone())
                        .unwrap_or_else(|| "(closed)".into()),
                )
                .unwrap();
        })
        .unwrap();
        let line = |i: usize| LogEntry {
            ts: 0.0,
            service: "proxy",
            stream: LogStream::Stdout,
            line: format!("line {i}"),
        };
        let wait = Duration::from_secs(5);
        w.write(&line(0));
        entered_rx.recv_timeout(wait).unwrap();
        // The writer is stuck on line 0: line 1 fills the queue, lines 2 to 4 are dropped without waiting.
        for i in 1..=4 {
            w.write(&line(i));
        }
        gate_tx.send(()).unwrap();
        assert_eq!(out_rx.recv_timeout(wait).unwrap(), "line 0");
        assert_eq!(out_rx.recv_timeout(wait).unwrap(), "line 1");
        w.write(&line(5));
        assert_eq!(
            out_rx.recv_timeout(wait).unwrap(),
            "3 earlier lines were not written to this file because writing fell behind."
        );
        assert_eq!(out_rx.recv_timeout(wait).unwrap(), "line 5");
        w.close();
        assert_eq!(out_rx.recv_timeout(wait).unwrap(), "(closed)");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_leftover_process_is_adopted_only_on_an_exact_match() {
        let h = harness("app-adopt");
        let me = std::process::id();
        let id = proc_identity(me).unwrap();
        let record = |exe: &str, ticks: Option<&str>| PidRecord {
            pid: me,
            started_at: 0.0,
            exe: exe.into(),
            start_ticks: ticks.map(str::to_string),
        };
        let host = &h.app.host;
        assert!(
            host.adopt(ServiceKind::Proxy, &record(&id.exe, None))
                .await
                .is_none(),
            "no start time recorded"
        );
        assert!(
            host.adopt(
                ServiceKind::Proxy,
                &record("/usr/bin/another-program", Some(&id.start_ticks))
            )
            .await
            .is_none(),
            "another program"
        );
        assert!(
            host.adopt(ServiceKind::Proxy, &record(&id.exe, Some("1")))
                .await
                .is_none(),
            "same program, started at another time: a reused PID"
        );
        let adopted = host
            .adopt(ServiceKind::Proxy, &record(&id.exe, Some(&id.start_ticks)))
            .await
            .expect("exact match");
        // Never signalled here: the adopted process is this test itself.
        assert_eq!(adopted.handle.pid(), Some(me));
        assert_eq!(host.identify(me).await, Some(id));
        drop(adopted);
        h.app.shutdown().await;
    }

    #[tokio::test]
    async fn pids_are_kept_in_the_services_folder() {
        let h = harness("app-pids");
        let host = &h.app.host;
        assert_eq!(host.load_pids().await, None, "first launch");
        host.save_pids("{\"v\":1,\"services\":{}}".into()).await;
        assert_eq!(
            host.load_pids().await.as_deref(),
            Some("{\"v\":1,\"services\":{}}")
        );
        assert!(h
            .app
            .layout()
            .pids
            .starts_with(&h.app.layout().services_dir));
        std::fs::write(&h.app.layout().pids, "x".repeat(PIDS_MAX_BYTES + 1)).unwrap();
        assert_eq!(host.load_pids().await, None, "an oversized file is ignored");
        h.app.shutdown().await;
    }
}
