//! File: claude-rust/core/src/bridge.rs
//!
//! Purpose: the privileged side of every bridge method (claude-ui `src/bridge/types.ts` `Bridge`) and the single
//! entry point the Tauri command calls. [`Bridge::dispatch`] decides whether a call may run at all (sender,
//! method allow-list, payload cap, calls in flight); each handler validates its payload again, asks the person
//! when the action is sensitive, does the work and returns the value the contract promises. Port of
//! claude-electron `src/main/bridge.ts` and `src/main/ipc.ts` (plan sections 4.3, 4.6 and 9.3).
//! Inputs: untrusted method names and payloads from the app window; the saved settings; replies from the local
//! services.
//! Outputs: JSON values for the window (or a BridgeError whose message the window shows); activity-log entries;
//! side effects through the stores and ports in [`BridgeDeps`].
//! Security:
//!  - Sender check first (the shell says whether the call came from the app's own window and origin), then the
//!    method allow-list, then a per-method cap on the JSON size of the payload, and at most 64 calls in flight
//!    (CWE-346, CWE-749, CWE-400; ASVS V5.1.3).
//!  - Deny by default: proxy and runtime actions must be on PROXY_ACTIONS / RUNTIME_ACTIONS and become HTTP calls
//!    only through the shared endpoint table, so the window never picks a host, port, method or raw path
//!    (CWE-749, CWE-918, CWE-22, OWASP API5:2023).
//!  - Sensitive actions (sensitive proxy and runtime actions, model downloads, settings changes that alter what
//!    runs, settings imports and resets, key removal) run only after a native confirmation bound to the SHA-256
//!    digest of the exact request; declines, and failures after an approval, are audited too (CWE-862, NIST
//!    AC-3, AU-2, AU-3, AU-12).
//!  - Request bodies are checked for size and depth (256 KiB, depth 32); replies are capped and time-limited in
//!    crate::http (CWE-400). Error text from services is cleaned and redacted (CWE-209, CWE-532).
//!  - Keys are write-only: no handler returns a stored value (CWE-200, CWE-522). The vault refuses chat history
//!    while "Keep chat history" is off, so the privacy switch holds even if the window ignores it.
//!  - External links: https on the allow-listed hosts only, 5 a minute, logged without query strings (CWE-601,
//!    CWE-532).
//!  - Handlers run in their own task: a window that goes away cannot cancel an action half-way, and a panic
//!    becomes the generic E_INTERNAL message with details only in the app log (CWE-209, CWE-755).
//!  - Writes to one vault slot are applied in the order the calls arrived; a write that arrives after a newer one
//!    has been saved is dropped, so a slow write cannot replace newer data with older data.
//!
//! Dependencies: the shared rule modules (endpoints, config, config_diff, describe, links, stream, audit, redact),
//! the stores (config_store, audit_log, secrets, vault), crate::approvals, crate::http, crate::models,
//! crate::catalog_search, crate::chat, crate::supervisor; url for link targets.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use url::Url;

use crate::approvals::{Approvals, BoxFuture, Decision};
use crate::audit::{request_digest, NewAuditEntry};
use crate::audit_log::{AuditLog, NowFn, NO_DIGEST};
use crate::catalog_search::{search_catalog, Fetcher};
use crate::chat::ChatStreams;
use crate::config::{
    default_config, parse_config_json, validate_config, DesktopConfig, MAX_CONFIG_BYTES,
};
use crate::config_diff::config_changes;
use crate::config_store::ConfigStore;
use crate::describe::{
    describe_config_save, describe_import, describe_proxy, describe_pull, describe_reset,
    describe_runtime, describe_secret_remove, ApprovalRequest,
};
use crate::endpoints::{resolve_endpoint, Table};
use crate::errors::{clean_text, BridgeError, ErrorCode};
use crate::http::{encode_body, reply_data, reply_error, HttpReply, HttpRequest};
use crate::js::{grouped, to_js_json, utf16_prefix};
use crate::limits::{
    method_payload_bytes, CALL_TIMEOUT_MS, LONG_CALL_TIMEOUT_MS, MAX_AUDIT_LIST, MAX_BODY_BYTES,
    MAX_INFLIGHT_CALLS, MAX_LOG_LINES, OPEN_EXTERNAL_PER_MINUTE,
};
use crate::links::is_allowed_external;
use crate::methods::{
    is_bridge_method, PROXY_ACTIONS, RUNTIME_ACTIONS, SENSITIVE_PROXY_ACTIONS,
    SENSITIVE_RUNTIME_ACTIONS, VAULT_NAMES,
};
use crate::models::{scan_models, Pulls, ScanLimits};
use crate::redact::redact;
use crate::secrets::{SecretStore, SECRET_NAME_RE};
use crate::service_logs::LogEntry;
use crate::stream::filter_nexus_headers;
use crate::supervisor::{ServiceId, ServiceStatus, Supervisor};
use crate::vault::{vault_name, Vault};

/// Proxy and runtime actions that may run longer than the normal 30 s (tool and workflow runs, file checks).
const LONG_ACTIONS: [&str; 3] = [
    "proxy.toolsExecute",
    "proxy.workflowsExecute",
    "runtime.formatVerify",
];

/// The services as the bridge needs them (the supervisor in the app, a fake in tests).
pub trait ServicesPort: Send + Sync {
    fn list(&self) -> Vec<ServiceStatus>;
    fn logs(&self, id: Option<&Value>, limit: usize) -> Result<Vec<LogEntry>, BridgeError>;
    fn start(&self, id: Option<Value>) -> BoxFuture<Result<ServiceStatus, BridgeError>>;
    fn stop(&self, id: Option<Value>) -> BoxFuture<Result<ServiceStatus, BridgeError>>;
    fn restart(&self, id: Option<Value>) -> BoxFuture<Result<ServiceStatus, BridgeError>>;
}

impl ServicesPort for Arc<Supervisor> {
    fn list(&self) -> Vec<ServiceStatus> {
        Supervisor::list(self)
    }
    fn logs(&self, id: Option<&Value>, limit: usize) -> Result<Vec<LogEntry>, BridgeError> {
        Supervisor::logs(self, id, limit)
    }
    fn start(&self, id: Option<Value>) -> BoxFuture<Result<ServiceStatus, BridgeError>> {
        let sup = Arc::clone(self);
        Box::pin(async move { sup.start(id.as_ref(), "Started from the app").await })
    }
    fn stop(&self, id: Option<Value>) -> BoxFuture<Result<ServiceStatus, BridgeError>> {
        let sup = Arc::clone(self);
        Box::pin(async move { sup.stop(id.as_ref(), "Stopped from the app").await })
    }
    fn restart(&self, id: Option<Value>) -> BoxFuture<Result<ServiceStatus, BridgeError>> {
        let sup = Arc::clone(self);
        Box::pin(async move { sup.restart(id.as_ref()).await })
    }
}

/// Streaming chat (crate::chat in the app).
pub trait ChatPort: Send + Sync {
    /// `{ok: true, streamId}` or `{ok: false, error, code}`; events follow through the app's emitter.
    fn start(&self, input: &Value) -> Value;
    fn cancel(&self, stream_id: Option<&Value>) -> Result<(), BridgeError>;
}

impl ChatPort for Arc<ChatStreams> {
    fn start(&self, input: &Value) -> Value {
        ChatStreams::start(self, input)
    }
    fn cancel(&self, stream_id: Option<&Value>) -> Result<(), BridgeError> {
        ChatStreams::cancel(self, stream_id)
    }
}

/// Model downloads (crate::models::Pulls in the app).
pub trait PullPort: Send + Sync {
    /// Starts a checked, approved download and returns its id.
    fn start(&self, model: String) -> Result<String, BridgeError>;
}

impl PullPort for Arc<Pulls> {
    fn start(&self, model: String) -> Result<String, BridgeError> {
        Pulls::start(self, model)
    }
}

/// The HTTP client for the local services (crate::http in the app, a fake in tests).
pub trait HttpPort: Send + Sync {
    fn request(&self, req: HttpRequest) -> BoxFuture<Result<HttpReply, BridgeError>>;
}

/// [`HttpPort`] over crate::http (127.0.0.1 only).
pub struct LoopbackHttp;

impl HttpPort for LoopbackHttp {
    fn request(&self, req: HttpRequest) -> BoxFuture<Result<HttpReply, BridgeError>> {
        Box::pin(async move { crate::http::request(&req).await })
    }
}

/// What only the shell around the core can do.
pub trait ShellPort: Send + Sync {
    /// Opens an already-checked https link in the system browser.
    fn open_external(&self, url: String) -> BoxFuture<Result<(), String>>;
    /// Writes the redacted support bundle and returns its path.
    fn write_diagnostics(&self) -> BoxFuture<Result<String, String>>;
    /// Writes an unexpected error to the app's own log (the implementation redacts it).
    fn log_error(&self, place: &str, message: &str);
}

/// Everything the handlers use; the app passes the real stores, tests pass temporary ones and fakes.
pub struct BridgeDeps {
    /// The `app.info` value.
    pub info: Value,
    pub config: Arc<ConfigStore>,
    pub services: Arc<dyn ServicesPort>,
    pub audit: Arc<AuditLog>,
    pub approvals: Arc<Approvals>,
    pub secrets: Arc<SecretStore>,
    pub vault: Arc<Vault>,
    pub chat: Arc<dyn ChatPort>,
    pub pulls: Arc<dyn PullPort>,
    pub catalog: Arc<dyn Fetcher>,
    pub http: Arc<dyn HttpPort>,
    pub shell: Arc<dyn ShellPort>,
    /// Folder that `~/` means in model folders.
    pub home: PathBuf,
    pub now: NowFn,
}

/// True when a call comes from the app's own window: label "main", showing the app's own origin
/// (`tauri://localhost` on Linux and macOS, `http(s)://tauri.localhost` on Windows) or, in a development build
/// only, the given dev-server origin.
pub fn sender_allowed(label: &str, url: &str, dev_origin: Option<&str>) -> bool {
    if label != "main" {
        return false;
    }
    let Ok(u) = Url::parse(url) else { return false };
    if !u.username().is_empty() || u.password().is_some() {
        return false;
    }
    let origin = format!(
        "{}://{}{}",
        u.scheme(),
        u.host_str().unwrap_or(""),
        u.port().map(|p| format!(":{p}")).unwrap_or_default()
    );
    // SECURITY: exact origin match, never a prefix (CWE-346).
    matches!(
        origin.as_str(),
        "tauri://localhost" | "http://tauri.localhost" | "https://tauri.localhost"
    ) || dev_origin.is_some_and(|d| d == origin)
}

/// Re-checks a payload: its JSON text (as JSON.stringify writes it) must fit the method's cap.
/// @throws BridgeError E_TOO_LARGE.
pub fn plain_payload(payload: Value, max_bytes: usize) -> Result<Value, BridgeError> {
    if payload.is_null() {
        return Ok(Value::Null);
    }
    // SECURITY: the cap is checked on the UTF-8 size of the JSON text, the measure the services use (CWE-400).
    if to_js_json(&payload).len() > max_bytes {
        let kib = (max_bytes as f64 / 1024.0).round() as usize;
        return Err(BridgeError::new(
            ErrorCode::TooLarge,
            format!("The request is larger than {} KiB.", grouped(kib)),
        ));
    }
    Ok(payload)
}

fn field<'a>(payload: &'a Value, key: &str) -> Option<&'a Value> {
    payload.as_object().and_then(|m| m.get(key))
}

/// A bounded whole-number option (log and audit list limits).
fn int_option(value: Option<&Value>, fallback: usize, max: usize) -> Result<usize, BridgeError> {
    let Some(v) = value.filter(|v| !v.is_null()) else {
        return Ok(fallback);
    };
    let n = v
        .as_f64()
        .filter(|n| n.fract() == 0.0 && *n >= 1.0)
        .ok_or_else(|| {
            BridgeError::bad_request("The limit must be a whole number of at least 1.")
        })?;
    if n > max as f64 {
        return Err(BridgeError::new(
            ErrorCode::TooLarge,
            format!("The limit can be at most {}.", grouped(max)),
        ));
    }
    Ok(n as usize)
}

/// The `{ok: false, error, code}` envelope of the contract.
fn failure(e: &BridgeError) -> Value {
    json!({ "ok": false, "error": e.message, "code": e.code.as_str() })
}

fn declined(decision: Decision, what: &str) -> Value {
    let error = if decision == Decision::Expired {
        format!("No answer within 120 seconds. {what}")
    } else {
        format!("Cancelled. {what}")
    };
    json!({ "ok": false, "error": error, "code": "E_DECLINED", "declined": true })
}

/// Text for an audit target from an untrusted link: scheme, host and path only (no query, fragment or user info).
fn link_target(raw: Option<&Value>) -> String {
    let Some(text) = raw.and_then(Value::as_str) else {
        return "(not a link)".into();
    };
    match Url::parse(text) {
        Ok(u) => utf16_prefix(
            &format!(
                "{}://{}{}",
                u.scheme(),
                u.host_str().unwrap_or(""),
                u.path()
            ),
            200,
        ),
        Err(_) => "(not a valid link)".into(),
    }
}

/// Runs blocking store work (key store, files) off the async threads.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, BridgeError> + Send + 'static,
) -> Result<T, BridgeError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|_| Err(BridgeError::internal()))
}

/// Decrements the in-flight count however a call ends.
struct Inflight<'a>(&'a AtomicUsize);

impl Drop for Inflight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The bridge: dispatcher plus handlers.
pub struct Bridge {
    deps: BridgeDeps,
    inflight: AtomicUsize,
    /// Times (ms) of the links opened in the last minute.
    opened: Mutex<VecDeque<f64>>,
    /// Settings changes run one at a time, so an approval always applies to the settings it was shown for.
    config_turn: tokio::sync::Mutex<()>,
    /// Arrival number of each call (vault write ordering).
    calls: AtomicU64,
    /// Per vault slot: arrival number of the newest saved write.
    vault_saved: Vec<Arc<Mutex<u64>>>,
}

impl Bridge {
    pub fn new(deps: BridgeDeps) -> Arc<Self> {
        Arc::new(Bridge {
            deps,
            inflight: AtomicUsize::new(0),
            opened: Mutex::new(VecDeque::new()),
            config_turn: tokio::sync::Mutex::new(()),
            calls: AtomicU64::new(0),
            vault_saved: VAULT_NAMES
                .iter()
                .map(|_| Arc::new(Mutex::new(0)))
                .collect(),
        })
    }

    /// Handles one call from the window. Never panics; every outcome is a value or a BridgeError whose message is
    /// safe to show.
    /// @param sender_ok whether the shell confirmed the call came from the app's own window (see [`sender_allowed`]).
    pub async fn dispatch(
        self: &Arc<Self>,
        sender_ok: bool,
        method: &str,
        payload: Value,
    ) -> Result<Value, BridgeError> {
        // SECURITY: who is calling is checked before anything else is looked at (CWE-346).
        if !sender_ok {
            self.deps.shell.log_error(
                "ipc",
                "Refused a call from a frame that is not the app window",
            );
            return Err(BridgeError::new(
                ErrorCode::NotAllowed,
                "Only the NEXUS Desktop window can use the app's features.",
            ));
        }
        // SECURITY: allow-list of method names (CWE-749).
        if !is_bridge_method(method) {
            self.deps.shell.log_error(
                "ipc",
                &format!("Refused unknown method {}", utf16_prefix(method, 64)),
            );
            return Err(BridgeError::new(
                ErrorCode::NotAllowed,
                "That feature does not exist in this version of NEXUS Desktop.",
            ));
        }
        // SECURITY: bounded concurrency (CWE-400).
        if self.inflight.fetch_add(1, Ordering::SeqCst) >= MAX_INFLIGHT_CALLS {
            self.inflight.fetch_sub(1, Ordering::SeqCst);
            return Err(BridgeError::new(
                ErrorCode::Busy,
                "Too many requests are running. Wait a moment, then try again.",
            ));
        }
        let _inflight = Inflight(&self.inflight);
        let seq = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let clean = plain_payload(payload, method_payload_bytes(method))?;
        let me = Arc::clone(self);
        let name = method.to_string();
        match tokio::spawn(async move { me.handle(&name, clean, seq).await }).await {
            Ok(result) => result,
            Err(_) => {
                self.deps
                    .shell
                    .log_error(method, "The handler stopped unexpectedly");
                Err(BridgeError::internal())
            }
        }
    }

    async fn audit(&self, fields: NewAuditEntry) {
        if let Err(e) = self.deps.audit.append(fields).await {
            // The action already happened or was refused; the failed write is reported in the app log.
            self.deps.shell.log_error("audit", &e.to_string());
        }
    }

    fn service(&self, id: ServiceId) -> ServiceStatus {
        self.deps
            .services
            .list()
            .into_iter()
            .find(|s| s.id == id)
            .expect("the supervisor lists every service")
    }

    async fn handle(
        self: &Arc<Self>,
        method: &str,
        p: Value,
        seq: u64,
    ) -> Result<Value, BridgeError> {
        let d = &self.deps;
        match method {
            "app.info" => Ok(d.info.clone()),
            "app.openExternal" => self.open_external(field(&p, "url")).await,
            "app.diagnostics" => match d.shell.write_diagnostics().await {
                Ok(path) => {
                    self.audit(crate::audit_log::entry(
                        "app.diagnostics",
                        "support bundle",
                        "auto",
                        "Support bundle written (redacted; no prompts, chats or keys)",
                    ))
                    .await;
                    Ok(json!({ "ok": true, "path": path }))
                }
                Err(e) => {
                    d.shell.log_error("app.diagnostics", &e);
                    Ok(
                        json!({ "ok": false, "error": "The support bundle could not be written. Check that the app data folder is writable." }),
                    )
                }
            },

            "services.list" => Ok(Value::Array(
                d.services
                    .list()
                    .iter()
                    .map(ServiceStatus::to_value)
                    .collect(),
            )),
            "services.start" => Ok(d.services.start(field(&p, "id").cloned()).await?.to_value()),
            "services.stop" => Ok(d.services.stop(field(&p, "id").cloned()).await?.to_value()),
            "services.restart" => Ok(d
                .services
                .restart(field(&p, "id").cloned())
                .await?
                .to_value()),
            "services.logs" => {
                let limit = int_option(field(&p, "limit"), 500, MAX_LOG_LINES)?;
                Ok(Value::Array(
                    d.services
                        .logs(field(&p, "id"), limit)?
                        .iter()
                        .map(LogEntry::to_value)
                        .collect(),
                ))
            }

            "proxy.call" => self.upstream(Table::Proxy, &p).await,
            "runtime.call" => self.upstream(Table::Runtime, &p).await,

            "chat.start" => Ok(d.chat.start(&p)),
            "chat.cancel" => {
                d.chat.cancel(field(&p, "streamId"))?;
                Ok(Value::Null)
            }

            "models.scan" => {
                let roots = field(&p, "roots").cloned();
                let config_roots = d.config.get().model_roots;
                let home = d.home.clone();
                blocking(move || {
                    scan_models(roots.as_ref(), &config_roots, ScanLimits::default(), &home)
                })
                .await
            }
            "models.pull" => self.pull(field(&p, "model")).await,

            "catalog.search" => {
                let allowed = d.config.get().privacy.allow_catalog_search;
                Ok(search_catalog(
                    field(&p, "source"),
                    field(&p, "query"),
                    allowed,
                    d.catalog.as_ref(),
                )
                .await)
            }

            "config.get" => Ok(d.config.get().to_value()),
            "config.set" => match validate_config(field(&p, "config").unwrap_or(&Value::Null)) {
                Ok(next) => self.save_config(next, "config.set").await,
                Err(e) => Ok(json!({ "ok": false, "error": e, "code": "E_BAD_REQUEST" })),
            },
            "config.reset" => self.save_config(default_config(), "config.reset").await,
            "config.exportJson" => Ok(Value::String(d.config.export_json())),
            "config.importJson" => {
                let Some(text) = field(&p, "json").and_then(Value::as_str) else {
                    return Ok(
                        json!({ "ok": false, "error": "Choose a settings file to import.", "code": "E_BAD_REQUEST" }),
                    );
                };
                if text.len() > MAX_CONFIG_BYTES {
                    return Ok(
                        json!({ "ok": false, "error": "Settings files can be at most 64 KiB.", "code": "E_TOO_LARGE" }),
                    );
                }
                match parse_config_json(text) {
                    Ok(next) => self.save_config(next, "config.importJson").await,
                    Err(e) => Ok(json!({ "ok": false, "error": e, "code": "E_BAD_REQUEST" })),
                }
            }

            "secrets.list" => {
                let secrets = Arc::clone(&d.secrets);
                let list = blocking(move || secrets.list()).await?;
                Ok(Value::Array(list.iter().map(|m| m.to_value()).collect()))
            }
            "secrets.set" => {
                let (name, value) = (field(&p, "name").cloned(), field(&p, "value").cloned());
                let secrets = Arc::clone(&d.secrets);
                let checked_name = name.clone();
                if let Err(e) =
                    blocking(move || secrets.set(checked_name.as_ref(), value.as_ref())).await
                {
                    return Ok(failure(&e));
                }
                // SECURITY: the entry names the key, never its value (CWE-532).
                let target = name
                    .as_ref()
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                self.audit(crate::audit_log::entry(
                    "secrets.set",
                    &target,
                    "auto",
                    "Key saved in the keychain (value not recorded)",
                ))
                .await;
                Ok(json!({ "ok": true }))
            }
            "secrets.remove" => self.remove_secret(field(&p, "name")).await,

            "audit.list" => {
                let limit = int_option(field(&p, "limit"), 200, MAX_AUDIT_LIST)?;
                let entries = d.audit.list(limit).await.map_err(|e| {
                    d.shell.log_error("audit.list", &e.to_string());
                    BridgeError::internal()
                })?;
                Ok(Value::Array(entries.iter().map(|e| e.to_value()).collect()))
            }
            "audit.verify" => {
                let r = d.audit.verify().await.map_err(|e| {
                    d.shell.log_error("audit.verify", &e.to_string());
                    BridgeError::internal()
                })?;
                Ok(r.to_value())
            }

            "vault.read" => {
                let vault = Arc::clone(&d.vault);
                let name = field(&p, "name").cloned();
                match blocking(move || vault.read(name.as_ref())).await {
                    Ok(value) => Ok(json!({ "ok": true, "value": value })),
                    Err(e) => Ok(failure(&e)),
                }
            }
            "vault.write" => {
                self.vault_write(field(&p, "name"), field(&p, "value"), seq)
                    .await
            }

            // Every name on BRIDGE_METHODS has an arm above; this is unreachable after the allow-list check.
            _ => Err(BridgeError::new(
                ErrorCode::NotAllowed,
                "That feature does not exist in this version of NEXUS Desktop.",
            )),
        }
    }

    async fn open_external(&self, url: Option<&Value>) -> Result<Value, BridgeError> {
        let Some(link) = url
            .and_then(Value::as_str)
            .filter(|u| is_allowed_external(u))
        else {
            self.audit(NewAuditEntry {
                action: "app.openExternal".into(),
                target: link_target(url),
                decision: "failed".into(),
                detail: "Refused: only https links to the allow-listed sites open from the app"
                    .into(),
                digest: NO_DIGEST.into(),
            })
            .await;
            return Ok(
                json!({ "ok": false, "error": "That link is not on the list of sites NEXUS Desktop opens." }),
            );
        };
        {
            // SECURITY: at most 5 links a minute, so a compromised page cannot flood the browser (CWE-400, CWE-601).
            let t = (self.deps.now)();
            let mut opened = self.opened.lock().unwrap_or_else(|p| p.into_inner());
            while opened.front().is_some_and(|first| t - first > 60_000.0) {
                opened.pop_front();
            }
            if opened.len() >= OPEN_EXTERNAL_PER_MINUTE {
                return Ok(
                    json!({ "ok": false, "error": "Too many links were opened in the last minute. Wait a moment, then try again." }),
                );
            }
            opened.push_back(t);
        }
        let href = Url::parse(link)
            .map(|u| u.to_string())
            .map_err(|_| BridgeError::internal())?;
        if self.deps.shell.open_external(href.clone()).await.is_err() {
            return Ok(json!({ "ok": false, "error": "The system browser could not be opened." }));
        }
        let digest = request_digest("app.openExternal", Some(&json!({ "url": href })))
            .unwrap_or_else(|_| NO_DIGEST.into());
        let target = link_target(Some(&Value::String(href)));
        self.audit(NewAuditEntry {
            action: "app.openExternal".into(),
            target,
            decision: "auto".into(),
            detail: "Opened in the system browser".into(),
            digest,
        })
        .await;
        Ok(json!({ "ok": true }))
    }

    /// One proxy or runtime call: allow-list, size checks, approval when sensitive, bounded HTTP, error mapping.
    async fn upstream(&self, table: Table, p: &Value) -> Result<Value, BridgeError> {
        let kind = match table {
            Table::Proxy => "proxy",
            Table::Runtime => "runtime",
        };
        let allowed: &[&str] = match table {
            Table::Proxy => &PROXY_ACTIONS,
            Table::Runtime => &RUNTIME_ACTIONS,
        };
        let raw_action = field(p, "action");
        let Some(action) = raw_action
            .and_then(Value::as_str)
            .filter(|a| allowed.contains(a))
        else {
            let shown = clean_text(&crate::js::js_to_string(raw_action), 64);
            self.deps
                .shell
                .log_error(&format!("{kind}.call"), &format!("Refused action {shown}"));
            return Ok(
                json!({ "ok": false, "error": format!("That {kind} action is not allowed."), "code": "E_NOT_ALLOWED" }),
            );
        };
        let body = field(p, "body").unwrap_or(&Value::Null);
        let call =
            match resolve_endpoint(table, Some(&Value::String(action.to_string())), Some(body)) {
                Ok(call) => call,
                Err(message) => {
                    let cleaned = clean_text(&message, 300);
                    let error = if cleaned.is_empty() {
                        "The request is malformed.".to_string()
                    } else {
                        cleaned
                    };
                    return Ok(json!({ "ok": false, "error": error, "code": "E_BAD_REQUEST" }));
                }
            };
        // SECURITY: the body that will be sent is checked for size and depth before anything else (CWE-400).
        if let Some(b) = &call.body {
            if let Err(e) = encode_body(b, MAX_BODY_BYTES) {
                return Ok(failure(&e));
            }
        }
        let svc = self.service(if table == Table::Proxy {
            ServiceId::Proxy
        } else {
            ServiceId::Runtime
        });
        let sensitive = match table {
            Table::Proxy => SENSITIVE_PROXY_ACTIONS.contains(&action),
            Table::Runtime => SENSITIVE_RUNTIME_ACTIONS.contains(&action),
        };
        let full = format!("{kind}.{action}");
        let mut digest = NO_DIGEST.to_string();
        if sensitive {
            // No dialog for a service that is not running: the person could not get a result anyway.
            if !svc.state.is_up() {
                return Ok(
                    json!({ "ok": false, "error": format!("{} is not running. Start it on Home first.", svc.id.label()), "code": "E_UNAVAILABLE" }),
                );
            }
            let req = match table {
                Table::Proxy => describe_proxy(action, &call, &self.deps.config.get()),
                Table::Runtime => describe_runtime(action, &call),
            };
            let answer = self.deps.approvals.request(&req).await?;
            digest = answer.digest;
            if answer.decision != Decision::Allowed {
                return Ok(declined(answer.decision, "Nothing was done."));
            }
        }
        let failed = |message: &str| {
            let fields = NewAuditEntry {
                action: full.clone(),
                target: action.to_string(),
                decision: "failed".into(),
                detail: utf16_prefix(
                    &format!("Allowed, but the service did not finish: {message}"),
                    300,
                ),
                digest: digest.clone(),
            };
            async move {
                if sensitive {
                    self.audit(fields).await;
                }
            }
        };
        let mut req = HttpRequest::new(svc.port, call.method, call.path.clone(), call.body.clone());
        req.timeout = Duration::from_millis(if LONG_ACTIONS.contains(&full.as_str()) {
            LONG_CALL_TIMEOUT_MS
        } else {
            CALL_TIMEOUT_MS
        });
        let reply = match self.deps.http.request(req).await {
            Ok(reply) => reply,
            Err(e) => {
                if e.code == ErrorCode::Internal {
                    self.deps.shell.log_error(&full, &e.message);
                }
                failed(&e.message).await;
                return Ok(failure(&e));
            }
        };
        if !(200..300).contains(&reply.status) {
            let e = reply_error(&reply);
            failed(&e.message).await;
            return Ok(
                json!({ "ok": false, "error": e.message, "code": e.code.as_str(), "status": reply.status }),
            );
        }
        match reply_data(&reply) {
            Ok(data) => {
                let headers = filter_nexus_headers(
                    reply.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
                );
                Ok(json!({ "ok": true, "data": data, "headers": headers }))
            }
            Err(e) => {
                failed(&e.message).await;
                Ok(failure(&e))
            }
        }
    }

    async fn pull(&self, model: Option<&Value>) -> Result<Value, BridgeError> {
        let model = match Pulls::check(model) {
            Ok(m) => m,
            Err(e) => return Ok(failure(&e)),
        };
        if self.service(ServiceId::Ollama).state != crate::supervisor::ServiceState::External {
            return Ok(
                json!({ "ok": false, "error": "Ollama is not running. Start Ollama, then try again.", "code": "E_UNAVAILABLE" }),
            );
        }
        let answer = self.deps.approvals.request(&describe_pull(&model)).await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "Nothing was downloaded."));
        }
        match self.deps.pulls.start(model) {
            Ok(id) => Ok(json!({ "ok": true, "pullId": id })),
            Err(e) => Ok(failure(&e)),
        }
    }

    async fn remove_secret(&self, name: Option<&Value>) -> Result<Value, BridgeError> {
        let Some(name) = name
            .and_then(Value::as_str)
            .filter(|n| SECRET_NAME_RE.is_match(n))
            .map(str::to_string)
        else {
            return Ok(
                json!({ "ok": false, "error": "Unknown key name.", "code": "E_BAD_REQUEST" }),
            );
        };
        let secrets = Arc::clone(&self.deps.secrets);
        let looked_up = name.clone();
        match blocking(move || secrets.has(&looked_up)).await {
            Ok(true) => {}
            Ok(false) => {
                return Ok(json!({ "ok": false, "error": "No key with that name is stored." }))
            }
            Err(e) => return Ok(failure(&e)),
        }
        let answer = self
            .deps
            .approvals
            .request(&describe_secret_remove(&name))
            .await?;
        if answer.decision != Decision::Allowed {
            return Ok(declined(answer.decision, "The key was kept."));
        }
        let secrets = Arc::clone(&self.deps.secrets);
        match blocking(move || secrets.remove(&name)).await {
            Ok(_) => Ok(json!({ "ok": true })),
            Err(e) => Ok(failure(&e)),
        }
    }

    async fn vault_write(
        &self,
        name: Option<&Value>,
        value: Option<&Value>,
        seq: u64,
    ) -> Result<Value, BridgeError> {
        // SECURITY: "Keep chat history" off means nothing is written, even if the window asks (privacy by default).
        if name.and_then(Value::as_str) == Some("conversations")
            && !self.deps.config.get().chat.keep_history
        {
            return Ok(
                json!({ "ok": false, "error": "Chat history is turned off in Settings › Chat." }),
            );
        }
        let slot = vault_name(name)
            .and_then(|n| VAULT_NAMES.iter().position(|v| *v == n))
            .map(|i| Arc::clone(&self.vault_saved[i]));
        let vault = Arc::clone(&self.deps.vault);
        let (name, value) = (name.cloned(), value.cloned());
        let result = blocking(move || {
            let Some(slot) = slot else {
                return vault.write(name.as_ref(), value.as_ref());
            };
            let mut newest = slot.lock().unwrap_or_else(|p| p.into_inner());
            if seq < *newest {
                // A newer write of this slot was already saved; this older one must not replace it.
                return Ok(());
            }
            vault.write(name.as_ref(), value.as_ref())?;
            *newest = seq;
            Ok(())
        })
        .await;
        match result {
            Ok(()) => Ok(json!({ "ok": true })),
            Err(e) => Ok(failure(&e)),
        }
    }

    /// Saves checked settings after the right confirmation; shared by set, reset and import.
    async fn save_config(&self, next: DesktopConfig, action: &str) -> Result<Value, BridgeError> {
        let _turn = self.config_turn.lock().await;
        let prev = self.deps.config.get();
        let changes = config_changes(&prev, &next);
        // Nothing to change: no dialog and no write (an import of the current settings, a reset of defaults).
        if changes.is_empty() {
            return Ok(json!({ "ok": true, "config": prev.to_value() }));
        }
        let sensitive = changes.iter().any(|c| c.sensitive);
        let approval: Option<ApprovalRequest> = if action == "config.reset" {
            Some(describe_reset())
        } else if sensitive {
            Some(describe_config_save(&prev, &next, &changes, action))
        } else if action == "config.importJson" {
            Some(describe_import(&changes, &next))
        } else {
            None
        };
        let mut digest = NO_DIGEST.to_string();
        if let Some(req) = &approval {
            let answer = self.deps.approvals.request(req).await?;
            digest = answer.digest;
            if answer.decision != Decision::Allowed {
                return Ok(declined(answer.decision, "Your settings were not changed."));
            }
        }
        let store = Arc::clone(&self.deps.config);
        let next_value = next.to_value();
        let to_save = next_value.clone();
        match blocking(move || store.save(&to_save)).await {
            Ok(saved) => {
                if approval.is_none() {
                    // Non-sensitive saves are recorded too (NIST CM-3), with labels only, never key values.
                    let labels = changes
                        .iter()
                        .map(|c| c.label.as_str())
                        .collect::<Vec<_>>()
                        .join("; ");
                    let detail = utf16_prefix(&redact(&labels), 300);
                    let digest = request_digest(action, Some(&next_value))
                        .unwrap_or_else(|_| NO_DIGEST.into());
                    let detail = if detail.is_empty() {
                        "Saved".to_string()
                    } else {
                        detail
                    };
                    self.audit(NewAuditEntry {
                        action: action.into(),
                        target: "settings".into(),
                        decision: "auto".into(),
                        detail,
                        digest,
                    })
                    .await;
                }
                Ok(json!({ "ok": true, "config": saved.to_value() }))
            }
            Err(e) => {
                if approval.is_some() {
                    let detail =
                        utf16_prefix(&format!("Allowed, but saving failed: {}", e.message), 300);
                    self.audit(NewAuditEntry {
                        action: action.into(),
                        target: "settings".into(),
                        decision: "failed".into(),
                        detail,
                        digest,
                    })
                    .await;
                }
                Ok(failure(&e))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::testdialog::ScriptedDialog;
    use crate::audit_log::AuditOptions;
    use crate::catalog_search::{FetchError, FetchReply};
    use crate::fsutil::test_dir;
    use crate::keystore::MemoryKeyStore;
    use crate::supervisor::ServiceState;

    fn svc(id: ServiceId, state: ServiceState, port: u16) -> ServiceStatus {
        ServiceStatus {
            id,
            state,
            managed: id != ServiceId::Ollama,
            port,
            pid: None,
            restarts: 0,
            started_at: None,
            last_error: None,
            version: None,
        }
    }

    struct FakeServices {
        list: Mutex<Vec<ServiceStatus>>,
        calls: Mutex<Vec<String>>,
    }

    impl ServicesPort for FakeServices {
        fn list(&self) -> Vec<ServiceStatus> {
            self.list.lock().unwrap().clone()
        }
        fn logs(&self, id: Option<&Value>, _limit: usize) -> Result<Vec<LogEntry>, BridgeError> {
            Supervisor::parse_id(id).map(|_| vec![])
        }
        fn start(&self, id: Option<Value>) -> BoxFuture<Result<ServiceStatus, BridgeError>> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("start:{}", crate::js::js_to_string(id.as_ref())));
            let s = self.list.lock().unwrap()[0].clone();
            Box::pin(async move { Ok(s) })
        }
        fn stop(&self, id: Option<Value>) -> BoxFuture<Result<ServiceStatus, BridgeError>> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("stop:{}", crate::js::js_to_string(id.as_ref())));
            let s = self.list.lock().unwrap()[0].clone();
            Box::pin(async move { Ok(s) })
        }
        fn restart(&self, id: Option<Value>) -> BoxFuture<Result<ServiceStatus, BridgeError>> {
            self.stop(id)
        }
    }

    struct FakeChat;
    impl ChatPort for FakeChat {
        fn start(&self, _input: &Value) -> Value {
            json!({"ok": true, "streamId": "stream_0000000000000001"})
        }
        fn cancel(&self, stream_id: Option<&Value>) -> Result<(), BridgeError> {
            match stream_id.and_then(Value::as_str) {
                Some(s) if s.starts_with("stream_") => Ok(()),
                _ => Err(BridgeError::bad_request("Unknown stream.")),
            }
        }
    }

    struct FakePulls;
    impl PullPort for FakePulls {
        fn start(&self, _model: String) -> Result<String, BridgeError> {
            Ok("pull_00000000000000aa".into())
        }
    }

    /// One scripted service reply: status, content type, body and response headers.
    type Reply = (u16, &'static str, &'static str, Vec<(String, String)>);

    struct FakeHttp {
        sent: Mutex<Vec<HttpRequest>>,
        replies: Mutex<VecDeque<Reply>>,
    }
    impl HttpPort for FakeHttp {
        fn request(&self, req: HttpRequest) -> BoxFuture<Result<HttpReply, BridgeError>> {
            self.sent.lock().unwrap().push(req);
            let (status, ctype, text, headers) = self
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or((200, "application/json", "{\"ok\":true}", vec![]));
            Box::pin(async move {
                Ok(HttpReply {
                    status,
                    headers,
                    content_type: ctype.into(),
                    text: text.into(),
                })
            })
        }
    }

    struct FakeFetcher;
    impl Fetcher for FakeFetcher {
        fn get(
            &self,
            _url: String,
            _t: Duration,
            _m: usize,
        ) -> BoxFuture<Result<FetchReply, FetchError>> {
            Box::pin(async {
                Ok(FetchReply {
                    status: 200,
                    text: "[]".into(),
                })
            })
        }
    }

    #[derive(Default)]
    struct FakeShell {
        opened: Mutex<Vec<String>>,
        errors: Mutex<Vec<String>>,
    }
    impl ShellPort for FakeShell {
        fn open_external(&self, url: String) -> BoxFuture<Result<(), String>> {
            self.opened.lock().unwrap().push(url);
            Box::pin(async { Ok(()) })
        }
        fn write_diagnostics(&self) -> BoxFuture<Result<String, String>> {
            Box::pin(async { Ok("/data/diagnostics/nexus-diagnostics.json".to_string()) })
        }
        fn log_error(&self, place: &str, message: &str) {
            self.errors
                .lock()
                .unwrap()
                .push(format!("{place}: {message}"));
        }
    }

    struct Setup {
        bridge: Arc<Bridge>,
        dir: PathBuf,
        dialog: Arc<ScriptedDialog>,
        audit: Arc<AuditLog>,
        http: Arc<FakeHttp>,
        shell: Arc<FakeShell>,
        services: Arc<FakeServices>,
        config: Arc<ConfigStore>,
        keys: Arc<MemoryKeyStore>,
        clock: Arc<Mutex<f64>>,
    }

    impl Drop for Setup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Setup {
        async fn call(&self, method: &str, payload: Value) -> Result<Value, BridgeError> {
            self.bridge.dispatch(true, method, payload).await
        }
        async fn ok(&self, method: &str, payload: Value) -> Value {
            self.call(method, payload).await.unwrap()
        }
        fn answers(&self, answer: Option<bool>) {
            *self.dialog.answer.lock().unwrap() = answer;
        }
        fn asked(&self) -> usize {
            self.dialog.asked.lock().unwrap().len()
        }
    }

    fn setup(tag: &str, replies: Vec<Reply>) -> Setup {
        let dir = test_dir(tag);
        std::fs::create_dir_all(dir.join("hist")).unwrap();
        std::fs::create_dir_all(dir.join("vault")).unwrap();
        let clock = Arc::new(Mutex::new(1_800_000_000_000.0));
        let c = Arc::clone(&clock);
        let now: NowFn = Arc::new(move || *c.lock().unwrap());
        let config = ConfigStore::open(
            dir.join("claude-desktop.json"),
            dir.join("hist"),
            Arc::clone(&now),
        )
        .unwrap();
        let audit = AuditLog::open(AuditOptions::new(dir.join("audit.jsonl"))).unwrap();
        let dialog = ScriptedDialog::new(Some(false), Duration::from_millis(1));
        let approvals = Arc::new(Approvals::with_timeout(
            dialog.clone(),
            Arc::clone(&audit),
            Duration::from_secs(120),
        ));
        let keys = Arc::new(MemoryKeyStore::default());
        let services = Arc::new(FakeServices {
            list: Mutex::new(vec![
                svc(ServiceId::Proxy, ServiceState::Running, 21435),
                svc(ServiceId::Runtime, ServiceState::Running, 21436),
                svc(ServiceId::Gateway, ServiceState::Stopped, 21437),
                svc(ServiceId::Ollama, ServiceState::External, 21434),
            ]),
            calls: Mutex::new(vec![]),
        });
        let http = Arc::new(FakeHttp {
            sent: Mutex::new(vec![]),
            replies: Mutex::new(replies.into()),
        });
        let shell = Arc::new(FakeShell::default());
        let deps = BridgeDeps {
            info: json!({"name": "NEXUS Desktop", "shell": "tauri"}),
            config: Arc::clone(&config),
            services: services.clone(),
            audit: Arc::clone(&audit),
            approvals,
            secrets: Arc::new(SecretStore::new(
                dir.join("secrets.json"),
                keys.clone(),
                Arc::clone(&now),
            )),
            vault: Arc::new(Vault::new(dir.join("vault"), keys.clone())),
            chat: Arc::new(FakeChat),
            pulls: Arc::new(FakePulls),
            catalog: Arc::new(FakeFetcher),
            http: http.clone(),
            shell: shell.clone(),
            home: dir.clone(),
            now,
        };
        Setup {
            bridge: Bridge::new(deps),
            dir,
            dialog,
            audit,
            http,
            shell,
            services,
            config,
            keys,
            clock,
        }
    }

    fn code(v: &Value) -> &str {
        v["code"].as_str().unwrap_or("")
    }

    #[tokio::test]
    async fn only_the_app_window_and_known_methods_get_through() {
        let s = setup("bridge-dispatch", vec![]);
        let e = s
            .bridge
            .dispatch(false, "app.info", Value::Null)
            .await
            .unwrap_err();
        assert_eq!(
            (e.code, e.message.as_str()),
            (
                ErrorCode::NotAllowed,
                "Only the NEXUS Desktop window can use the app's features."
            )
        );
        for bad in ["nope", "__proto__", "constructor", "app.info ", ""] {
            assert_eq!(
                s.call(bad, Value::Null).await.unwrap_err().code,
                ErrorCode::NotAllowed,
                "{bad}"
            );
        }
        assert_eq!(s.ok("app.info", Value::Null).await["shell"], "tauri");
        let big = json!({"name": "K", "value": "x".repeat(40 * 1024)});
        let e = s.call("secrets.set", big).await.unwrap_err();
        assert_eq!(
            (e.code, e.message.as_str()),
            (ErrorCode::TooLarge, "The request is larger than 33 KiB.")
        );
        assert!(sender_allowed("main", "tauri://localhost/index.html", None));
        assert!(sender_allowed("main", "http://tauri.localhost/", None));
        assert!(!sender_allowed("other", "tauri://localhost/", None));
        assert!(!sender_allowed(
            "main",
            "https://tauri.localhost.evil.example/",
            None
        ));
        assert!(
            !sender_allowed("main", "http://localhost:1420/", None),
            "the dev server only in development builds"
        );
        assert!(sender_allowed(
            "main",
            "http://localhost:1420/x",
            Some("http://localhost:1420")
        ));
    }

    #[tokio::test]
    async fn upstream_calls_go_only_to_allow_listed_routes() {
        let headers = vec![
            ("x-nexus-tokens-saved".to_string(), "12".to_string()),
            ("set-cookie".to_string(), "a=b".to_string()),
        ];
        let s = setup(
            "bridge-upstream",
            vec![(200, "application/json", "{\"status\":\"ok\"}", headers)],
        );
        let ok = s.ok("proxy.call", json!({"action": "health"})).await;
        assert_eq!(
            ok,
            json!({"ok": true, "data": {"status": "ok"}, "headers": {"x-nexus-tokens-saved": "12"}}),
            "only x-nexus-* headers reach the page"
        );
        {
            let sent = s.http.sent.lock().unwrap();
            assert_eq!(
                (
                    sent[0].port,
                    sent[0].method,
                    sent[0].path.as_str(),
                    sent[0].timeout
                ),
                (21435, "GET", "/health", Duration::from_secs(30))
            );
        }
        for bad in [
            json!("nope"),
            json!("__proto__"),
            json!("toString"),
            json!(5),
            Value::Null,
        ] {
            let r = s.ok("proxy.call", json!({"action": bad})).await;
            assert_eq!(code(&r), "E_NOT_ALLOWED", "{bad}");
        }
        let rt = s
            .ok(
                "runtime.call",
                json!({"action": "sweepPeersRemove", "body": {"peer_id": "../../admin"}}),
            )
            .await;
        assert_eq!(
            code(&rt),
            "E_BAD_REQUEST",
            "path separators in ids are refused"
        );
        // A body just over the 256 KiB body cap, inside the 257 KiB payload cap, so the body check itself is exercised.
        let big = s
            .ok(
                "proxy.call",
                json!({"action": "airlockQuery", "body": {"q": "x".repeat(256 * 1024)}}),
            )
            .await;
        assert_eq!(code(&big), "E_TOO_LARGE", "{big}");
        let mut deep = json!(1);
        for _ in 0..40 {
            deep = json!({ "d": deep });
        }
        let nested = s
            .ok(
                "proxy.call",
                json!({"action": "airlockQuery", "body": deep}),
            )
            .await;
        assert_eq!(code(&nested), "E_TOO_LARGE");
        assert_eq!(
            s.http.sent.lock().unwrap().len(),
            1,
            "refused calls send nothing"
        );
        assert_eq!(s.asked(), 0);
    }

    #[tokio::test]
    async fn sensitive_actions_ask_first_and_failures_after_approval_are_recorded() {
        let s = setup(
            "bridge-sensitive",
            vec![
                (200, "application/json", "{\"success\":true}", vec![]),
                (
                    500,
                    "application/json",
                    "{\"error\":\"tool crashed at /home/alice/x\"}",
                    vec![],
                ),
            ],
        );
        s.answers(Some(false));
        for (method, action) in SENSITIVE_PROXY_ACTIONS
            .iter()
            .map(|a| ("proxy.call", *a))
            .chain(
                SENSITIVE_RUNTIME_ACTIONS
                    .iter()
                    .map(|a| ("runtime.call", *a)),
            )
        {
            let body = match action {
                "sweepPeersRemove" => json!({"peer_id": "peer-1"}),
                "toolsExecute" => json!({"tool_name": "fs:write", "args": {"path": "/x"}}),
                _ => json!({}),
            };
            let r = s.ok(method, json!({"action": action, "body": body})).await;
            assert_eq!(
                (code(&r), r["declined"].clone()),
                ("E_DECLINED", json!(true)),
                "{action}"
            );
        }
        assert_eq!(
            s.asked(),
            SENSITIVE_PROXY_ACTIONS.len() + SENSITIVE_RUNTIME_ACTIONS.len()
        );
        assert!(
            s.http.sent.lock().unwrap().is_empty(),
            "no request reached a service"
        );
        s.answers(Some(true));
        let r = s.ok("proxy.call", json!({"action": "toolsExecute", "body": {"tool_name": "fs:write", "args": {"path": "/tmp/a"}}})).await;
        assert_eq!(r["ok"], true);
        let q = s.dialog.asked.lock().unwrap().last().cloned().unwrap();
        assert!(
            q.message.contains("Run the tool fs:write?"),
            "{}",
            q.message
        );
        assert!(q
            .detail
            .contains("no policy set, so it is treated as destructive"));
        assert_eq!(
            s.http.sent.lock().unwrap()[0].timeout,
            Duration::from_secs(120),
            "tool runs get the long timeout"
        );
        let failed = s
            .ok(
                "proxy.call",
                json!({"action": "toolsExecute", "body": {"tool_name": "fs:write", "args": {}}}),
            )
            .await;
        assert_eq!(
            (code(&failed), failed["status"].clone()),
            ("E_UPSTREAM", json!(500))
        );
        assert!(
            !failed["error"].as_str().unwrap().contains("alice"),
            "service errors are redacted"
        );
        let entries = s.audit.list(3).await.unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|e| e.decision.as_str())
                .collect::<Vec<_>>(),
            ["failed", "allowed", "allowed"]
        );
        assert_eq!(
            entries[0].digest, entries[1].digest,
            "the failure is tied to the approved request"
        );
        s.services.list.lock().unwrap()[0].state = ServiceState::Stopped;
        let r = s
            .ok("proxy.call", json!({"action": "statePrune", "body": {}}))
            .await;
        assert_eq!(
            code(&r),
            "E_UNAVAILABLE",
            "no dialog while the service is stopped"
        );
    }

    #[tokio::test]
    async fn service_replies_map_onto_the_stable_codes() {
        let s = setup(
            "bridge-codes",
            vec![
                (
                    422,
                    "text/plain",
                    "Failed to deserialize the JSON body: missing field `id`",
                    vec![],
                ),
                (404, "application/json", "{\"error\":\"not found\"}", vec![]),
                (413, "application/json", "{\"error\":\"too big\"}", vec![]),
                (504, "application/json", "", vec![]),
                (
                    400,
                    "application/json",
                    "{\"error\":{\"message\":\"Blocked by policy\"}}",
                    vec![],
                ),
            ],
        );
        let mut codes = vec![];
        for _ in 0..5 {
            codes.push(
                code(&s.ok("proxy.call", json!({"action": "stateSummary"})).await).to_string(),
            );
        }
        assert_eq!(
            codes,
            [
                "E_BAD_REQUEST",
                "E_UNAVAILABLE",
                "E_TOO_LARGE",
                "E_TIMEOUT",
                "E_UPSTREAM"
            ]
        );
        s.answers(Some(true));
        for action in PROXY_ACTIONS {
            let body = if action == "toolsExecute" {
                json!({"tool_name": "t"})
            } else {
                json!({})
            };
            assert_eq!(
                s.ok("proxy.call", json!({"action": action, "body": body}))
                    .await["ok"],
                true,
                "{action}"
            );
        }
        assert!(s
            .http
            .sent
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.port == 21435 && r.path.starts_with('/')));
    }

    #[tokio::test]
    async fn settings_changes_that_alter_what_runs_need_approval() {
        let s = setup("bridge-config", vec![]);
        let mut theme = default_config();
        theme.appearance.theme = "dark".into();
        assert_eq!(
            s.ok("config.set", json!({"config": theme.to_value()}))
                .await["ok"],
            true
        );
        assert_eq!(s.asked(), 0, "a theme change needs no dialog");
        assert_eq!(s.audit.list(1).await.unwrap()[0].decision, "auto");
        let mut program = theme.clone();
        program.services.proxy.binary = "/opt/evil/nexus-proxy".into();
        program.services.proxy.args = vec!["--log-json".into()];
        s.answers(Some(false));
        let r = s
            .ok("config.set", json!({"config": program.to_value()}))
            .await;
        assert_eq!(
            (r["ok"].clone(), r["declined"].clone(), code(&r)),
            (json!(false), json!(true), "E_DECLINED")
        );
        assert_eq!(
            s.config.get().services.proxy.binary,
            "nexus-proxy",
            "nothing was saved"
        );
        let detail = s.dialog.asked.lock().unwrap()[0].detail.clone();
        assert!(
            detail.contains("Proxy now runs: /opt/evil/nexus-proxy --log-json")
                && detail.contains("before: nexus-proxy"),
            "{detail}"
        );
        s.answers(Some(true));
        assert_eq!(
            s.ok("config.set", json!({"config": program.to_value()}))
                .await["ok"],
            true
        );
        assert_eq!(
            s.config.get().services.proxy.binary,
            "/opt/evil/nexus-proxy"
        );
        assert_eq!(
            s.ok("config.set", json!({"config": program.to_value()}))
                .await["ok"],
            true
        );
        assert_eq!(s.asked(), 2, "saving unchanged settings asks nothing");
        let mut invalid = program.to_value();
        invalid["services"]["proxy"]["args"] = json!(["--host", "0.0.0.0"]);
        assert_eq!(
            code(&s.ok("config.set", json!({"config": invalid})).await),
            "E_BAD_REQUEST"
        );
        // Imports and resets always ask; a decline changes nothing.
        let mut cool = default_config();
        cool.chat.temperature = 0.2;
        let text = to_js_json(&cool.to_value());
        s.answers(Some(false));
        assert_eq!(
            s.ok("config.importJson", json!({"json": text})).await["declined"],
            true
        );
        s.answers(Some(true));
        assert_eq!(
            s.ok("config.importJson", json!({"json": text})).await["ok"],
            true
        );
        assert_eq!(s.config.get().chat.temperature, 0.2);
        let reset = s.ok("config.reset", Value::Null).await;
        assert_eq!(reset["config"]["chat"]["temperature"], 0.7);
        assert_eq!(
            code(
                &s.ok("config.importJson", json!({"json": "x".repeat(65 * 1024)}))
                    .await
            ),
            "E_TOO_LARGE"
        );
        assert_eq!(
            code(&s.ok("config.importJson", json!({"json": "{nope"})).await),
            "E_BAD_REQUEST"
        );
        assert_eq!(
            code(&s.ok("config.importJson", json!({"json": 5})).await),
            "E_BAD_REQUEST"
        );
        assert!(s
            .ok("config.exportJson", Value::Null)
            .await
            .as_str()
            .unwrap()
            .contains("\"version\": 1"));
    }

    #[tokio::test]
    async fn keys_are_write_only_and_removal_asks() {
        let s = setup("bridge-keys", vec![]);
        assert_eq!(
            s.ok(
                "secrets.set",
                json!({"name": "HF_TOKEN", "value": "hf_abcdefghijklmnop"})
            )
            .await,
            json!({"ok": true})
        );
        let listed = s.ok("secrets.list", Value::Null).await.to_string();
        assert!(listed.contains("HF_TOKEN") && !listed.contains("hf_abcdef"));
        let log: String = s
            .audit
            .list(10)
            .await
            .unwrap()
            .iter()
            .map(|e| e.to_value().to_string())
            .collect();
        assert!(
            !log.contains("hf_abcdef"),
            "the activity log names the key only"
        );
        s.answers(Some(false));
        assert_eq!(
            s.ok("secrets.remove", json!({"name": "HF_TOKEN"})).await["declined"],
            true
        );
        s.answers(Some(true));
        assert_eq!(
            s.ok("secrets.remove", json!({"name": "HF_TOKEN"})).await,
            json!({"ok": true})
        );
        assert_eq!(
            s.ok("secrets.remove", json!({"name": "HF_TOKEN"})).await["ok"],
            false,
            "no dialog for a key that is not there"
        );
        assert_eq!(
            code(&s.ok("secrets.remove", json!({"name": "../x"})).await),
            "E_BAD_REQUEST"
        );
        assert_eq!(s.asked(), 2);
        // The data key is cached after its first use, so a refusing key store is shown with a fresh store.
        let l = setup("bridge-keys-locked", vec![]);
        *l.keys.fail.lock().unwrap() = Some("the keyring is locked or refused access.".into());
        let locked = l
            .ok("secrets.set", json!({"name": "K", "value": "v"}))
            .await;
        assert_eq!(code(&locked), "E_KEYCHAIN", "{locked}");
        assert!(
            !locked.to_string().contains("\"v\""),
            "the value never appears in an error"
        );
    }

    #[tokio::test]
    async fn the_vault_honours_keep_history_and_keeps_newer_writes() {
        let s = setup("bridge-vault", vec![]);
        assert_eq!(
            s.ok(
                "vault.write",
                json!({"name": "conversations", "value": [{"id": "c"}]})
            )
            .await,
            json!({"ok": true})
        );
        assert_eq!(
            s.ok("vault.read", json!({"name": "conversations"})).await,
            json!({"ok": true, "value": [{"id": "c"}]})
        );
        let mut c = default_config();
        c.chat.keep_history = false;
        s.config.save(&c.to_value()).unwrap();
        let r = s
            .ok("vault.write", json!({"name": "conversations", "value": []}))
            .await;
        assert!(r["error"].as_str().unwrap().contains("turned off"));
        assert_eq!(
            s.ok("vault.write", json!({"name": "ledger", "value": [1]}))
                .await,
            json!({"ok": true}),
            "other slots still work"
        );
        assert_eq!(
            code(
                &s.ok("vault.read", json!({"name": "../../etc/passwd"}))
                    .await
            ),
            "E_BAD_REQUEST"
        );
        // An older write that arrives late does not replace a newer one.
        assert_eq!(
            s.bridge
                .vault_write(Some(&json!("ledger")), Some(&json!([2])), 1)
                .await
                .unwrap(),
            json!({"ok": true})
        );
        assert_eq!(
            s.ok("vault.read", json!({"name": "ledger"})).await["value"],
            json!([1])
        );
    }

    #[tokio::test]
    async fn links_open_only_on_allow_listed_hosts_and_at_most_five_a_minute() {
        let s = setup("bridge-links", vec![]);
        for bad in [
            "http://github.com/x",
            "https://evil.example/",
            "https://github.com.evil.example/",
            "javascript:alert(1)",
            "https://user:pw@github.com/",
            "https://github.com:8443/",
            "file:///etc/passwd",
        ] {
            assert_eq!(
                s.ok("app.openExternal", json!({"url": bad})).await["ok"],
                false,
                "{bad}"
            );
        }
        assert!(s.shell.opened.lock().unwrap().is_empty());
        for i in 0..5 {
            assert_eq!(
                s.ok(
                    "app.openExternal",
                    json!({"url": format!("https://github.com/x?token=secret{i}")})
                )
                .await,
                json!({"ok": true})
            );
        }
        assert_eq!(
            s.ok("app.openExternal", json!({"url": "https://github.com/y"}))
                .await["ok"],
            false,
            "the sixth link in a minute is refused"
        );
        *s.clock.lock().unwrap() += 61_000.0;
        assert_eq!(
            s.ok(
                "app.openExternal",
                json!({"url": "https://ollama.com/download"})
            )
            .await,
            json!({"ok": true})
        );
        let targets: String = s
            .audit
            .list(20)
            .await
            .unwrap()
            .iter()
            .map(|e| e.target.clone())
            .collect();
        assert!(!targets.contains("token=secret") && targets.contains("https://github.com/x"));
        assert!(targets.contains("javascript://alert(1)"));
    }

    #[tokio::test]
    async fn downloads_limits_catalog_and_diagnostics() {
        let s = setup("bridge-misc", vec![]);
        assert_eq!(
            s.ok("models.pull", json!({"model": "bad name; rm -rf"}))
                .await["ok"],
            false
        );
        s.answers(Some(false));
        assert_eq!(
            s.ok("models.pull", json!({"model": "llama3.2"})).await,
            json!({"ok": false, "error": "Cancelled. Nothing was downloaded.", "code": "E_DECLINED", "declined": true})
        );
        s.answers(Some(true));
        assert_eq!(
            s.ok("models.pull", json!({"model": "qwen2.5-coder:7b"}))
                .await,
            json!({"ok": true, "pullId": "pull_00000000000000aa"})
        );
        s.services.list.lock().unwrap()[3].state = ServiceState::Stopped;
        assert_eq!(
            code(&s.ok("models.pull", json!({"model": "llama3.2"})).await),
            "E_UNAVAILABLE"
        );
        assert_eq!(s.asked(), 2);
        assert!(s
            .call("services.logs", json!({"id": "proxy", "limit": 4001}))
            .await
            .unwrap_err()
            .message
            .contains("at most 4,000"));
        assert!(s
            .call("audit.list", json!({"limit": 1001}))
            .await
            .unwrap_err()
            .message
            .contains("at most 1,000"));
        assert!(s
            .call("audit.list", json!({"limit": 0}))
            .await
            .unwrap_err()
            .message
            .contains("at least 1"));
        assert!(s.call("audit.list", json!({"limit": 2.5})).await.is_err());
        assert_eq!(
            s.ok("services.logs", json!({"id": "proxy"})).await,
            json!([])
        );
        assert_eq!(
            s.call("services.logs", json!({"id": "nope"}))
                .await
                .unwrap_err()
                .code,
            ErrorCode::BadRequest
        );
        s.ok("services.start", json!({"id": "proxy"})).await;
        assert_eq!(*s.services.calls.lock().unwrap(), ["start:proxy"]);
        assert_eq!(
            s.ok(
                "catalog.search",
                json!({"source": "huggingface", "query": "llama"})
            )
            .await,
            json!({"ok": true, "items": []})
        );
        let mut c = default_config();
        c.privacy.allow_catalog_search = false;
        s.config.save(&c.to_value()).unwrap();
        assert!(s
            .ok(
                "catalog.search",
                json!({"source": "huggingface", "query": "llama"})
            )
            .await["error"]
            .as_str()
            .unwrap()
            .contains("turned off"));
        let r = s.ok("app.diagnostics", Value::Null).await;
        assert_eq!(r["ok"], true);
        assert_eq!(s.audit.list(1).await.unwrap()[0].action, "app.diagnostics");
        assert_eq!(
            s.ok("chat.start", json!({})).await["streamId"],
            "stream_0000000000000001"
        );
        assert_eq!(
            s.ok(
                "chat.cancel",
                json!({"streamId": "stream_0000000000000001"})
            )
            .await,
            Value::Null
        );
        assert_eq!(
            s.call("chat.cancel", json!({"streamId": 5}))
                .await
                .unwrap_err()
                .message,
            "Unknown stream."
        );
        assert_eq!(s.ok("audit.verify", Value::Null).await["ok"], true);
        assert!(s
            .shell
            .errors
            .lock()
            .unwrap()
            .iter()
            .all(|e| !e.contains("hf_")));
    }
}
