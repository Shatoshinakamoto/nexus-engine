// =============================================================================
// Security references in this file: CWE-78, CWE-88, CWE-20, CWE-522, CWE-59, CWE-367, CWE-668, CWE-918 (cited in the comments below).
//
// File: crates/nexus-runtime/src/p2p_node_setup.rs
// Purpose: P2P porting plan, Phase B item 2 (process supervision): NEXUS Desktop joins a P2P-AI gateway with the
//          bundled Go `p2p-node` (ADR-034) running natively under this runtime's supervisor, with no container.
//          `prepare` turns a checked join file plus the owner's choices into an owner-only node folder (node.json,
//          enroll_token, optional gateway CA); `start` / `stop` run the node through `supervised_service`
//          (argument array, trusted program folder, restart budget); `GET` reports both.
// Routes (owner-local, behind --enable-p2p-control, management-guarded by the `/v1/nexus/p2p/control` prefix):
//   GET  /v1/nexus/p2p/control/node            prepared?, gateway id, models, supervisor entry
//   POST /v1/nexus/p2p/control/node/prepare    {join_text, node_name, models[], role?, serve_public_network?, status_port?,
//                                               backend?, nexus_port?, nexus_token?, native_port?, native_token?, stun?}
//   POST /v1/nexus/p2p/control/node/start      {}
//   POST /v1/nexus/p2p/control/node/stop       {}
// Inputs:  JSON bodies from the owner's app (untrusted shape); the join file text (untrusted, checked by
//          `nexus_p2p_core::JoinFile::parse`: format, expiry, https gateway, key and pin shapes).
// Outputs: files in the node folder; JSON status. The token is never returned or logged.
// Node config written (the same keys `deploy/node-native-entrypoint.sh` writes in P2P-AI, as a JSON value built by
//   serde_json, never by string joining): node_name, gateway_url, gateway_id, gateway_public_key_hex,
//   identity_key_file, enroll_token_file, ollama_url (host Ollama on loopback: host-first reuse, no second model
//   store; it also stays the model-management address), model_engine (`ollama`, or `nexus-proxy` = inference through
//   a NEXUS proxy in its P2P-AI profile with nexus_url + nexus_token_file), optional native NEXUS lane
//   (nexus_runtime_url + nexus_runtime_token_file + nexus_parity_list, NR-8: only parity-passed models), allowed_models, allow_pull=false, auto_load=true, role, serve_public_network, serve_master=false, tls
//   (pin_sha256, ca_file), status_listen=127.0.0.1:<port>, and for a gateway behind NAT the ADR-026 `reach` block
//   (relays and rendezvous from the signed join file, optional STUN servers from the owner, hole punching on).
// Security controls:
//   - CWE-78 / CWE-88: the node runs from an argument array (`--config <path>`) through the supervisor, which
//     resolves the program inside NEXUS_SUPERVISOR_DIR only (no shell, no caller path).
//   - CWE-20: allow-lists on node name, model names (count and characters), role, port; unknown fields refused.
//   - CWE-522 / CWE-59 / CWE-367: folder 0700 and files 0600 on Unix, created new and renamed into place; a
//     symlinked folder or file is refused. On Windows the folder sits under the owner's own profile.
//   - CWE-668 / CWE-918: the node's status server binds 127.0.0.1 only; every backend (Ollama, NEXUS proxy, native
//     runtime) is a loopback address built from a port, never a caller URL.
//   - CWE-798 / CWE-522: backend profile tokens are written to 0600 files and referenced by path, never put in
//     node.json or echoed; a token must be 32-4096 visible ASCII characters (the Go node's own rule).
//   - Deny by default (NIST AC-3, CM-7): needs --enable-p2p-control and the supervisor folder; refused on the
//     volunteer profile (`p2p_control::enabled`); never downloads models (allow_pull=false); does not serve the
//     public network unless the owner sets serve_public_network; never serves the master gateway.
//   - CWE-209 / CWE-532: fixed error codes; the token is written to a file and never echoed.
// Dependencies: nexus-p2p-core (join file), serde_json, axum, crate::supervised_service (all already in use).
// =============================================================================

//! Prepare, start and stop the bundled P2P-AI Go node under the runtime supervisor.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_p2p_core::JoinFile;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::server::RuntimeAppState;
use crate::supervised_service::StartRequest;

/// Supervisor entry name of the node.
pub const NODE_SERVICE: &str = "p2p-node";
/// Most models a node may offer (the Go node itself loads at most 2 at once).
pub const MAX_MODELS: usize = 32;
/// Folder name under the models folder when NEXUS_P2P_NODE_DIR is not set.
const DEFAULT_DIR_NAME: &str = ".nexus-p2p-node";
/// The node's config file name inside the folder.
const CONFIG_NAME: &str = "node.json";
/// Loopback host Ollama (host-first reuse, plan Phase B item 2).
const OLLAMA_URL: &str = "http://127.0.0.1:11434";
/// The ADR-038 E3 parity list, copied from P2P-AI by scripts/sync-p2p-core.py (hash in UPSTREAM.json).
const PARITY_LIST: &str = include_str!("../../../deploy/nexus/parity-pass-list.json");

/// `prepare` body.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrepareBody {
    /// The `p2p-join/1` file text the gateway operator gave.
    pub join_text: String,
    /// The name this node shows the gateway: 1..=64 of `[A-Za-z0-9._-]`.
    pub node_name: String,
    /// Ollama model names the node may serve (1..=32).
    pub models: Vec<String>,
    /// `both` (default), `models` or `tools` (ADR-037 P3).
    #[serde(default)]
    pub role: Option<String>,
    /// Run requests that came from the public network (default false, ADR-037 P4).
    #[serde(default)]
    pub serve_public_network: bool,
    /// Loopback port of the node's status server (default 8081, 1024..=65535).
    #[serde(default)]
    pub status_port: Option<u16>,
    /// `ollama` (default) or `nexus-proxy` (a NEXUS proxy started with `--profile p2p-ai` on this computer).
    #[serde(default)]
    pub backend: Option<String>,
    /// Loopback port of that NEXUS proxy (default 11435).
    #[serde(default)]
    pub nexus_port: Option<u16>,
    /// The proxy profile's bearer token (needed with `nexus-proxy`).
    #[serde(default)]
    pub nexus_token: Option<String>,
    /// Loopback port of a `nexus-runtime serve --profile p2p-ai` for the native lane (optional).
    #[serde(default)]
    pub native_port: Option<u16>,
    /// That runtime profile's bearer token (needed with `native_port`).
    #[serde(default)]
    pub native_token: Option<String>,
    /// STUN servers (`host:port`, 0-4) for a gateway behind NAT; required when its join file names rendezvous
    /// services but no relays (hole punching only).
    #[serde(default)]
    pub stun: Vec<String>,
}

impl PrepareBody {
    /// A body with the required fields and every option at its default.
    pub fn new(join_text: String, node_name: String, models: Vec<String>) -> Self {
        Self {
            join_text,
            node_name,
            models,
            role: None,
            serve_public_network: false,
            status_port: None,
            backend: None,
            nexus_port: None,
            nexus_token: None,
            native_port: None,
            native_token: None,
            stun: Vec::new(),
        }
    }
}

/// The inference backend choice after checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Ollama,
    NexusProxy { port: u16 },
}

/// Why `prepare` refused (fixed codes, CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrepareError {
    BadName,
    BadModels,
    BadRole,
    BadPort,
    /// The gateway is reached by hole punching only (rendezvous, no relays) and no STUN server was given, or a STUN
    /// entry is not `host:port`.
    ReachNeedsStun,
    Join,
    Folder,
    Write,
    BadBackend,
    BadToken,
}

impl PrepareError {
    /// Fixed code and message.
    pub fn code(self) -> (&'static str, &'static str) {
        match self {
            PrepareError::BadName => ("bad_node_name", "node_name must be 1-64 of A-Z a-z 0-9 . _ -"),
            PrepareError::BadModels => ("bad_models", "models must be 1-32 Ollama names of A-Z a-z 0-9 . _ : / - (max 128)"),
            PrepareError::BadRole => ("bad_role", "role must be both, models or tools"),
            PrepareError::BadPort => ("bad_status_port", "status_port must be 1024-65535"),
            PrepareError::ReachNeedsStun => (
                "reach_needs_stun",
                "this gateway is reached by hole punching only: give 1-4 STUN servers as host:port",
            ),
            PrepareError::Join => ("join_refused", "the join file did not pass its checks"),
            PrepareError::Folder => ("node_folder", "the node folder could not be made owner-only"),
            PrepareError::Write => ("node_write", "the node settings could not be written"),
            PrepareError::BadBackend => (
                "bad_backend",
                "backend must be ollama or nexus-proxy; ports 1024-65535; the native lane needs its own port",
            ),
            PrepareError::BadToken => ("bad_token", "each profile token must be 32-4096 visible ASCII characters"),
        }
    }
}

fn valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The Go node's token rule (nexus_backend.go): 32-4096 visible ASCII characters.
fn valid_token(t: &str) -> bool {
    (32..=4096).contains(&t.len()) && t.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Checks the backend fields: the backend and the optional native lane port (with their tokens).
pub fn check_backend(b: &PrepareBody) -> Result<(Backend, Option<u16>), PrepareError> {
    let port_ok = |p: u16| p >= 1024;
    let backend = match b.backend.as_deref().unwrap_or("ollama") {
        "ollama" => {
            if b.nexus_port.is_some() || b.nexus_token.is_some() {
                return Err(PrepareError::BadBackend);
            }
            Backend::Ollama
        }
        "nexus-proxy" => {
            let port = b.nexus_port.unwrap_or(11435);
            if !port_ok(port) {
                return Err(PrepareError::BadBackend);
            }
            if !b.nexus_token.as_deref().is_some_and(valid_token) {
                return Err(PrepareError::BadToken);
            }
            Backend::NexusProxy { port }
        }
        _ => return Err(PrepareError::BadBackend),
    };
    let native = match (b.native_port, b.native_token.as_deref()) {
        (None, None) => None,
        (Some(p), Some(t)) => {
            // SECURITY: the Go node refuses the same address for both lanes; check it here for a clear answer.
            if !port_ok(p)
                || p == 11434
                || matches!(backend, Backend::NexusProxy { port } if port == p)
            {
                return Err(PrepareError::BadBackend);
            }
            if !valid_token(t) {
                return Err(PrepareError::BadToken);
            }
            Some(p)
        }
        _ => return Err(PrepareError::BadBackend),
    };
    Ok((backend, native))
}

/// A public-looking STUN `host:port` (the node itself refuses private addresses unless told otherwise).
fn valid_stun(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    (1..=253).contains(&host.len())
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        && !host.starts_with(['.', '-'])
        && port.parse::<u16>().is_ok_and(|p| p > 0)
        && !port.starts_with('0')
}

fn valid_model(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && !s.starts_with(['.', '/', '-'])
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

/// The node folder: `NEXUS_P2P_NODE_DIR` (absolute) or `<models>/.nexus-p2p-node`.
pub fn node_dir(models_dir: &Path) -> PathBuf {
    match std::env::var_os("NEXUS_P2P_NODE_DIR").map(PathBuf::from) {
        Some(p) if p.is_absolute() => p,
        _ => models_dir.join(DEFAULT_DIR_NAME),
    }
}

/// Creates `dir` (absolute) owner-only, refusing a symlink in its place (CWE-59).
fn ensure_private_dir(dir: &Path) -> Result<PathBuf, PrepareError> {
    let dir = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| PrepareError::Folder)?
            .join(dir)
    };
    if let Ok(m) = std::fs::symlink_metadata(&dir) {
        // SECURITY: never follow a link planted where the folder should be.
        if m.file_type().is_symlink() || !m.is_dir() {
            return Err(PrepareError::Folder);
        }
    } else {
        std::fs::create_dir_all(&dir).map_err(|_| PrepareError::Folder)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // SECURITY: owner-only folder; it holds the enrollment token and the node's identity key (CWE-522).
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| PrepareError::Folder)?;
    }
    Ok(dir)
}

/// Writes `data` to `path` through a new 0600 temporary file and a rename (CWE-59, CWE-367, CWE-522).
fn write_private(path: &Path, data: &[u8]) -> Result<(), PrepareError> {
    use std::io::Write;
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(PrepareError::Write);
    }
    let tmp = path.with_extension("tmp-nexus");
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(&tmp).map_err(|_| PrepareError::Write)?;
    f.write_all(data)
        .and_then(|_| f.sync_all())
        .map_err(|_| PrepareError::Write)?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|_| PrepareError::Write)
}

/// Builds the node config value from a checked join file's choices and the owner's checked choices.
///
/// `choices` is `JoinFile::write_and_choices`' map (gateway-url, gateway-id, pubkey, pin, token, ca-file).
pub fn node_config(
    choices: &serde_json::Map<String, Value>,
    b: &PrepareBody,
    role: &str,
    port: u16,
    backend: Backend,
    native: Option<u16>,
    reach: Option<(&[String], &[String])>,
) -> Value {
    let s = |k: &str| {
        choices
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let mut tls = serde_json::Map::new();
    let pin = s("pin");
    if !pin.is_empty() {
        tls.insert("pin_sha256".into(), Value::String(pin));
    }
    if let Some(ca) = choices.get("ca-file").and_then(Value::as_str) {
        tls.insert("ca_file".into(), Value::String(ca.to_string()));
    }
    let mut v = json!({
        "node_name": b.node_name,
        "gateway_url": s("gateway-url"),
        "gateway_id": s("gateway-id"),
        "gateway_public_key_hex": s("pubkey"),
        // Relative: the node resolves it next to node.json, inside the owner-only folder.
        "identity_key_file": "node-go.key",
        "enroll_token_file": s("token"),
        // SECURITY: loopback host Ollama only (CWE-918); the node refuses remote Ollama without its own opt-in.
        "ollama_url": OLLAMA_URL,
        "allowed_models": b.models,
        // SECURITY: never download models; only serve allowed models already installed.
        "allow_pull": false,
        "auto_load": true,
        "role": role,
        "serve_public_network": b.serve_public_network,
        // SECURITY: never run work from the P2P-AI master gateway from here (ADR-032 opt-in stays with setup.sh).
        "serve_master": false,
        "tls": tls,
        // SECURITY: status server on loopback only (CWE-668).
        "status_listen": format!("127.0.0.1:{port}"),
    });
    let o = v.as_object_mut().expect("object");
    match backend {
        Backend::Ollama => {
            o.insert("model_engine".into(), json!("ollama"));
        }
        Backend::NexusProxy { port } => {
            // SECURITY: loopback only, built from a checked port (CWE-918); token by file path (CWE-798).
            o.insert("model_engine".into(), json!("nexus-proxy"));
            o.insert(
                "nexus_url".into(),
                json!(format!("http://127.0.0.1:{port}")),
            );
            o.insert("nexus_token_file".into(), json!("nexus_token"));
        }
    }
    if let Some((relays, rendezvous)) = reach {
        // ADR-026: relays and rendezvous come from the signed join file only; STUN from the owner's checked list.
        // The node refuses this block unless gateway_url is the gateway's relay name (CWE-441, CWE-636).
        o.insert(
            "reach".into(),
            json!({ "relays": relays, "rendezvous": rendezvous, "stun": b.stun, "punch": true }),
        );
    }
    if let Some(p) = native {
        o.insert(
            "nexus_runtime_url".into(),
            json!(format!("http://127.0.0.1:{p}")),
        );
        o.insert(
            "nexus_runtime_token_file".into(),
            json!("nexus_runtime_token"),
        );
        // NR-8: the lane serves only models on the parity list (an empty list serves none, fail closed).
        o.insert("nexus_parity_list".into(), json!("parity-pass-list.json"));
    }
    v
}

/// Checks the body, writes the node folder and returns the config path.
pub fn prepare(dir: &Path, b: &PrepareBody, now_unix: i64) -> Result<PathBuf, PrepareError> {
    if !valid_name(&b.node_name) {
        return Err(PrepareError::BadName);
    }
    if b.models.is_empty()
        || b.models.len() > MAX_MODELS
        || !b.models.iter().all(|m| valid_model(m))
    {
        return Err(PrepareError::BadModels);
    }
    let role = b.role.as_deref().unwrap_or("both");
    if !matches!(role, "both" | "models" | "tools") {
        return Err(PrepareError::BadRole);
    }
    let port = b.status_port.unwrap_or(8081);
    if port < 1024 {
        return Err(PrepareError::BadPort);
    }
    let (backend, native) = check_backend(b)?;
    let join = JoinFile::parse(&b.join_text, now_unix).map_err(|_| PrepareError::Join)?;
    let behind_nat = !join.reach_relays.is_empty() || !join.reach_rendezvous.is_empty();
    if b.stun.len() > 4 || !b.stun.iter().all(|x| valid_stun(x)) {
        return Err(PrepareError::ReachNeedsStun);
    }
    if behind_nat && join.reach_relays.is_empty() && b.stun.is_empty() {
        return Err(PrepareError::ReachNeedsStun);
    }
    let dir = ensure_private_dir(dir)?;
    // SECURITY: the token goes straight from the checked join file into a 0600 file (CWE-532).
    let choices = join
        .write_and_choices(&dir)
        .map_err(|_| PrepareError::Join)?;
    let choices: serde_json::Map<String, Value> = choices.into_iter().collect();
    // SECURITY: profile tokens go to 0600 files next to node.json (resolved there by the node), never into it.
    let token_file = |name: &str, t: Option<&str>| -> Result<(), PrepareError> {
        let path = dir.join(name);
        match t {
            Some(t) => write_private(&path, t.as_bytes()),
            None => {
                // A token from an earlier setup must not linger when the lane is switched off.
                let _ = std::fs::remove_file(&path);
                Ok(())
            }
        }
    };
    token_file(
        "nexus_token",
        matches!(backend, Backend::NexusProxy { .. })
            .then_some(b.nexus_token.as_deref())
            .flatten(),
    )?;
    token_file("nexus_runtime_token", native.and(b.native_token.as_deref()))?;
    if native.is_some() {
        write_private(&dir.join("parity-pass-list.json"), PARITY_LIST.as_bytes())?;
    }
    let reach = behind_nat.then_some((
        join.reach_relays.as_slice(),
        join.reach_rendezvous.as_slice(),
    ));
    let cfg = node_config(&choices, b, role, port, backend, native, reach);
    let path = dir.join(CONFIG_NAME);
    let bytes = serde_json::to_vec_pretty(&cfg).map_err(|_| PrepareError::Write)?;
    write_private(&path, &bytes)?;
    Ok(path)
}

/// The supervisor start request for the node (argument array only).
pub fn start_request(config: &Path) -> Option<StartRequest> {
    let cfg = config.to_str()?.to_string();
    let program = if cfg!(windows) {
        "p2p-node.exe"
    } else {
        "p2p-node"
    };
    Some(StartRequest {
        name: NODE_SERVICE.into(),
        program: program.into(),
        // SECURITY: fixed flag plus one path the runtime chose; no shell (CWE-78, CWE-88).
        args: vec!["--config".into(), cfg],
        max_restarts: Some(5),
        window_secs: Some(600),
        backoff_initial_ms: None,
        backoff_max_ms: None,
        memory_limit_mb: None,
        health_probe: false,
        health_interval_secs: None,
        health_timeout_ms: None,
        health_failures: None,
        isolation: None,
    })
}

fn refuse(status: StatusCode, code: &str, msg: &str) -> Response {
    (status, Json(json!({ "error": msg, "code": code }))).into_response()
}

fn off() -> Option<Response> {
    if crate::p2p_control::enabled() {
        None
    } else {
        Some(refuse(
            StatusCode::NOT_FOUND,
            "p2p_control_off",
            "P2P control is off; start the runtime with --enable-p2p-control",
        ))
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn supervisor_entry(state: &RuntimeAppState) -> Value {
    let list = state.supervised.list();
    list.get("helpers")
        .and_then(Value::as_array)
        .and_then(|a| {
            a.iter()
                .find(|h| h.get("name").and_then(Value::as_str) == Some(NODE_SERVICE))
                .cloned()
        })
        .unwrap_or(Value::Null)
}

/// Live readings from the running node's own status server (loopback, fixed path, 2 s timeout, 1 MiB cap):
/// CPU, RAM and GPU use and the models it has loaded, for the Share compute card's live bounds (plan Phase D).
///
/// # Security
/// The address is `127.0.0.1:<status_listen port>` from our own node.json (CWE-918); only a fixed set of fields is
/// passed on, as data (CWE-20); nothing is sent to the node.
async fn live_readings(cfg: &Value) -> Value {
    let Some(port) = cfg
        .get("status_listen")
        .and_then(Value::as_str)
        .and_then(|s| s.strip_prefix("127.0.0.1:"))
        .and_then(|p| p.parse::<u16>().ok())
    else {
        return Value::Null;
    };
    // SECURITY: the shared local client: no proxy, no redirect (CWE-200, CWE-601).
    let Ok(req) = nexus_tls::LocalClient::new(|b| b.timeout(std::time::Duration::from_secs(2)))
        .and_then(|c| c.get(format!("http://127.0.0.1:{port}/status")))
    else {
        return Value::Null;
    };
    let Ok(r) = req.send().await else {
        return Value::Null;
    };
    if r.content_length().is_some_and(|n| n > 1 << 20) {
        return Value::Null;
    }
    let Ok(bytes) = r.bytes().await else {
        return Value::Null;
    };
    if bytes.len() > 1 << 20 {
        return Value::Null;
    }
    let Ok(v) = serde_json::from_slice::<Value>(&bytes) else {
        return Value::Null;
    };
    let pick = |k: &str| v.get(k).cloned().unwrap_or(Value::Null);
    json!({
        "registered": pick("registered"),
        "mode": pick("mode"),
        "hardware": pick("hardware"),
        "loaded": pick("loaded"),
        "jobs": pick("jobs"),
        "limits": {
            "max_cpu_util_pct": cfg.get("max_cpu_util_pct").cloned().unwrap_or(json!(95)),
            "max_ram_util_pct": cfg.get("max_ram_util_pct").cloned().unwrap_or(json!(95)),
            "max_gpu_util_pct": cfg.get("max_gpu_util_pct").cloned().unwrap_or(json!(95)),
        },
    })
}

/// `GET /v1/nexus/p2p/control/node`.
pub async fn handle_status(State(state): State<Arc<RuntimeAppState>>) -> Response {
    if let Some(r) = off() {
        return r;
    }
    let path = node_dir(&state.models_dir).join(CONFIG_NAME);
    let cfg: Option<Value> = std::fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let pick = |k: &str| {
        cfg.as_ref()
            .and_then(|c| c.get(k))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let running = supervisor_entry(&state);
    let live = match (&cfg, running.get("state").and_then(Value::as_str)) {
        (Some(c), Some("running")) => live_readings(c).await,
        _ => Value::Null,
    };
    Json(json!({
        "prepared": cfg.is_some(),
        "gateway_id": pick("gateway_id"),
        "gateway_url": pick("gateway_url"),
        "node_name": pick("node_name"),
        "models": pick("allowed_models"),
        "role": pick("role"),
        "serve_public_network": pick("serve_public_network"),
        "model_engine": pick("model_engine"),
        "native_lane": cfg.as_ref().is_some_and(|c| c.get("nexus_runtime_url").is_some()),
        "supervisor_enabled": state.supervised.enabled(),
        "running": running,
        "live": live,
    }))
    .into_response()
}

/// `POST /v1/nexus/p2p/control/node/prepare`.
pub async fn handle_prepare(State(state): State<Arc<RuntimeAppState>>, body: Bytes) -> Response {
    if let Some(r) = off() {
        return r;
    }
    if body.len() > crate::p2p_control::MAX_BODY_BYTES {
        return refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "the request body is over 64 KiB",
        );
    }
    let Ok(b) = serde_json::from_slice::<PrepareBody>(&body) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "bad_json",
            "the body is not the expected JSON",
        );
    };
    let dir = node_dir(&state.models_dir);
    match prepare(&dir, &b, now_unix()) {
        Ok(_) => Json(json!({ "prepared": true, "models": b.models, "node_name": b.node_name }))
            .into_response(),
        Err(e) => {
            let (code, msg) = e.code();
            let status = match e {
                PrepareError::Folder | PrepareError::Write => StatusCode::INTERNAL_SERVER_ERROR,
                _ => StatusCode::BAD_REQUEST,
            };
            refuse(status, code, msg)
        }
    }
}

/// `POST /v1/nexus/p2p/control/node/start`.
pub async fn handle_start(State(state): State<Arc<RuntimeAppState>>) -> Response {
    if let Some(r) = off() {
        return r;
    }
    let path = node_dir(&state.models_dir).join(CONFIG_NAME);
    if !path.is_file() {
        return refuse(
            StatusCode::CONFLICT,
            "not_prepared",
            "prepare the node first",
        );
    }
    let Some(req) = start_request(&path) else {
        return refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "node_path",
            "the node folder path is not usable",
        );
    };
    match state.supervised.start(&req) {
        Ok(v) => (StatusCode::CREATED, Json(v)).into_response(),
        // The supervisor's own messages are fixed texts (no paths of the caller).
        Err((s, m)) => refuse(s, "supervisor", &m),
    }
}

/// `POST /v1/nexus/p2p/control/node/stop`.
pub async fn handle_stop(State(state): State<Arc<RuntimeAppState>>) -> Response {
    if let Some(r) = off() {
        return r;
    }
    match state.supervised.stop(NODE_SERVICE) {
        Ok(v) => Json(v).into_response(),
        Err((s, m)) => refuse(s, "supervisor", &m),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(name: &str, models: &[&str]) -> PrepareBody {
        PrepareBody::new(
            String::new(),
            name.into(),
            models.iter().map(|s| s.to_string()).collect(),
        )
    }

    #[test]
    fn names_models_role_and_port_are_allow_listed_before_the_join_file() {
        let d = std::env::temp_dir();
        assert_eq!(
            prepare(&d, &body("my node", &["qwen2.5:0.5b"]), 0).unwrap_err(),
            PrepareError::BadName
        );
        assert_eq!(
            prepare(&d, &body("n1", &[]), 0).unwrap_err(),
            PrepareError::BadModels
        );
        for bad in ["../x", "a b", "-flag", "x;rm", "/abs", &"m".repeat(129)] {
            assert_eq!(
                prepare(&d, &body("n1", &[bad]), 0).unwrap_err(),
                PrepareError::BadModels,
                "{bad}"
            );
        }
        let mut b = body("n1", &["qwen2.5:0.5b", "library/llama3.2:1b"]);
        b.role = Some("root".into());
        assert_eq!(prepare(&d, &b, 0).unwrap_err(), PrepareError::BadRole);
        b.role = None;
        b.status_port = Some(80);
        assert_eq!(prepare(&d, &b, 0).unwrap_err(), PrepareError::BadPort);
        b.status_port = None;
        // Shapes are fine; the empty join file is refused next.
        assert_eq!(prepare(&d, &b, 0).unwrap_err(), PrepareError::Join);
    }

    #[test]
    fn body_refuses_unknown_fields() {
        let r = serde_json::from_str::<PrepareBody>(
            r#"{"join_text":"","node_name":"n","models":["m"],"ollama_url":"http://10.0.0.1:11434"}"#,
        );
        assert!(r.is_err());
    }

    #[test]
    fn config_is_loopback_only_never_pulls_and_never_serves_master() {
        let mut ch = serde_json::Map::new();
        ch.insert("gateway-url".into(), json!("https://gw.example:8090"));
        ch.insert("gateway-id".into(), json!("gw1"));
        ch.insert("pubkey".into(), json!("ab".repeat(32)));
        ch.insert("pin".into(), json!("cd".repeat(32)));
        ch.insert("token".into(), json!("/x/enroll_token"));
        let c = node_config(
            &ch,
            &body("n1", &["m:1"]),
            "both",
            8081,
            Backend::Ollama,
            None,
            None,
        );
        assert!(c.get("reach").is_none());
        assert_eq!(c["model_engine"], "ollama");
        assert!(c.get("nexus_url").is_none() && c.get("nexus_runtime_url").is_none());
        assert_eq!(c["ollama_url"], OLLAMA_URL);
        assert_eq!(c["status_listen"], "127.0.0.1:8081");
        assert_eq!(c["allow_pull"], false);
        assert_eq!(c["serve_master"], false);
        assert_eq!(c["serve_public_network"], false);
        assert_eq!(c["tls"]["pin_sha256"], "cd".repeat(32));
        assert!(c["tls"].get("ca_file").is_none());
        let r = start_request(Path::new("/x/node.json")).unwrap();
        assert_eq!(
            r.args,
            vec!["--config".to_string(), "/x/node.json".to_string()]
        );
        assert_eq!(r.name, NODE_SERVICE);
    }

    const NOW: i64 = 1_794_758_400; // 2026-11-15T16:00:00Z
                                    // A fixed dummy token, not a real secret.
    const TOKEN: &str = "dummy-enroll-token-not-a-secret-0123456789";

    fn join(extra: Value) -> String {
        let mut v = json!({
            "format": "p2p-join/1",
            "gateway_id": "p2p-gateway",
            "gateway_url": "https://gw.example.org:8090",
            "gateway_pubkey_hex": "a".repeat(64),
            "tls_pins": ["b".repeat(64)],
            "enroll_token": TOKEN,
            "created": "2026-11-15T12:00:00Z",
            "expires": "2026-11-16T12:00:00Z"
        });
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v.to_string()
    }

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus-p2pnode-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn prepare_writes_an_owner_only_folder_without_the_token_in_the_config() {
        let d = temp("ok");
        let mut b = body("nexus-desktop-1", &["qwen2.5:0.5b"]);
        b.join_text = join(json!({}));
        let cfg = prepare(&d, &b, NOW).unwrap();
        let text = std::fs::read_to_string(&cfg).unwrap();
        // SECURITY: the token lives only in enroll_token (CWE-532).
        assert!(!text.contains(TOKEN));
        assert_eq!(
            std::fs::read_to_string(d.join("enroll_token")).unwrap(),
            TOKEN
        );
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["gateway_url"], "https://gw.example.org:8090");
        assert_eq!(
            v["enroll_token_file"],
            d.join("enroll_token").to_str().unwrap()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&d), 0o700);
            assert_eq!(mode(&cfg), 0o600);
            assert_eq!(mode(&d.join("enroll_token")), 0o600);
        }
        // Prepare again replaces the files (a new join file), still owner-only.
        prepare(&d, &b, NOW).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn expired_nat_and_orchestrator_join_files_are_refused_and_write_nothing() {
        let d = temp("refused");
        let mut b = body("n1", &["m:1"]);
        b.join_text = join(json!({}));
        assert_eq!(
            prepare(&d, &b, NOW + 2 * 86_400).unwrap_err(),
            PrepareError::Join
        );
        // Relays for a gateway that is not a relay name: the join check refuses it.
        b.join_text = join(json!({"reach_relays": ["https://relay.example.org:8443"]}));
        assert_eq!(prepare(&d, &b, NOW).unwrap_err(), PrepareError::Join);
        // Hole punching only, without STUN servers: refused with a clear code.
        b.join_text = join(
            json!({"gateway_url": relay_name_url(), "reach_rendezvous": ["https://rv.example.org"]}),
        );
        assert_eq!(
            prepare(&d, &b, NOW).unwrap_err(),
            PrepareError::ReachNeedsStun
        );
        b.stun = vec!["stun.example.org:3478; rm".into()];
        assert_eq!(
            prepare(&d, &b, NOW).unwrap_err(),
            PrepareError::ReachNeedsStun
        );
        assert!(
            !d.exists(),
            "a refused join file must not create the folder"
        );
    }

    fn relay_name_url() -> String {
        format!(
            "https://{}.reach.p2p-ai.invalid:8090",
            "0123456789abcdef0123456789abcdef01234567"
        )
    }

    #[test]
    fn a_gateway_behind_nat_gets_the_reach_block_from_its_join_file() {
        let d = temp("nat");
        let mut b = body("n1", &["m:1"]);
        b.join_text = join(
            json!({"gateway_url": relay_name_url(), "reach_relays": ["https://relay.example.org:8443"]}),
        );
        let v: Value =
            serde_json::from_slice(&std::fs::read(prepare(&d, &b, NOW).unwrap()).unwrap()).unwrap();
        assert_eq!(v["gateway_url"], relay_name_url());
        assert_eq!(
            v["reach"]["relays"],
            json!(["https://relay.example.org:8443"])
        );
        assert_eq!(v["reach"]["punch"], true);
        // Rendezvous-only with the owner's STUN servers.
        b.join_text = join(
            json!({"gateway_url": relay_name_url(), "reach_rendezvous": ["https://rv.example.org"]}),
        );
        b.stun = vec!["stun.example.org:3478".into()];
        let v: Value =
            serde_json::from_slice(&std::fs::read(prepare(&d, &b, NOW).unwrap()).unwrap()).unwrap();
        assert_eq!(v["reach"]["relays"], json!([]));
        assert_eq!(v["reach"]["stun"], json!(["stun.example.org:3478"]));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_node_folder_is_refused() {
        let d = temp("link");
        let target = temp("link-target");
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, &d).unwrap();
        let mut b = body("n1", &["m:1"]);
        b.join_text = join(json!({}));
        assert_eq!(prepare(&d, &b, NOW).unwrap_err(), PrepareError::Folder);
        assert!(!target.join("enroll_token").exists());
        let _ = std::fs::remove_file(&d);
        let _ = std::fs::remove_dir_all(&target);
    }

    const PTOKEN: &str = "dummy-profile-token-not-a-secret-0123456789";

    #[test]
    fn backend_choices_are_checked_and_tokens_only_go_to_files() {
        let mut b = body("n1", &["m:1"]);
        b.backend = Some("vllm".into());
        assert_eq!(check_backend(&b).unwrap_err(), PrepareError::BadBackend);
        b.backend = Some("nexus-proxy".into());
        assert_eq!(check_backend(&b).unwrap_err(), PrepareError::BadToken);
        b.nexus_token = Some("short".into());
        assert_eq!(check_backend(&b).unwrap_err(), PrepareError::BadToken);
        b.nexus_token = Some(format!("{PTOKEN} with space"));
        assert_eq!(check_backend(&b).unwrap_err(), PrepareError::BadToken);
        b.nexus_token = Some(PTOKEN.into());
        assert_eq!(
            check_backend(&b).unwrap(),
            (Backend::NexusProxy { port: 11435 }, None)
        );
        b.native_port = Some(11435);
        b.native_token = Some(PTOKEN.into());
        assert_eq!(
            check_backend(&b).unwrap_err(),
            PrepareError::BadBackend,
            "same port for both lanes"
        );
        b.native_port = Some(11437);
        assert_eq!(
            check_backend(&b).unwrap(),
            (Backend::NexusProxy { port: 11435 }, Some(11437))
        );
        b.native_token = None;
        assert_eq!(
            check_backend(&b).unwrap_err(),
            PrepareError::BadBackend,
            "port without token"
        );
        let mut o = body("n1", &["m:1"]);
        o.nexus_port = Some(11435);
        assert_eq!(
            check_backend(&o).unwrap_err(),
            PrepareError::BadBackend,
            "nexus fields with the ollama backend"
        );

        let d = temp("backend");
        b.native_token = Some(PTOKEN.into());
        b.join_text = join(json!({}));
        let cfg = prepare(&d, &b, NOW).unwrap();
        let text = std::fs::read_to_string(&cfg).unwrap();
        assert!(
            !text.contains(PTOKEN),
            "profile tokens never in node.json (CWE-798)"
        );
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["model_engine"], "nexus-proxy");
        assert_eq!(v["nexus_url"], "http://127.0.0.1:11435");
        assert_eq!(v["nexus_runtime_url"], "http://127.0.0.1:11437");
        assert_eq!(
            std::fs::read_to_string(d.join("nexus_token")).unwrap(),
            PTOKEN
        );
        assert!(d.join("parity-pass-list.json").exists());
        // Switching back to Ollama removes the old tokens.
        let mut back = body("n1", &["m:1"]);
        back.join_text = join(json!({}));
        prepare(&d, &back, NOW).unwrap();
        assert!(!d.join("nexus_token").exists() && !d.join("nexus_runtime_token").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Real check against the P2P-AI Go node: `p2p-node --config <ours> --print-capabilities` loads the config,
    /// the token file and creates the identity key, without network. Run with
    /// `NEXUS_P2P_NODE_GO_BIN=/path/to/p2pnode cargo test -p nexus-runtime --lib p2p_node_setup -- --ignored`.
    #[test]
    #[ignore = "needs a built P2P-AI Go node (NEXUS_P2P_NODE_GO_BIN)"]
    fn the_go_node_accepts_the_written_config() {
        let bin = std::env::var("NEXUS_P2P_NODE_GO_BIN").expect("set NEXUS_P2P_NODE_GO_BIN");
        let d = temp("go");
        let mut b = body("nexus-desktop-1", &["qwen2.5:0.5b"]);
        // The Go node checks the join's expiry only at join time; the config itself has no expiry.
        b.join_text = join(json!({}));
        let cfg = prepare(&d, &b, NOW).unwrap();
        let out = std::process::Command::new(&bin)
            .args(["--config", cfg.to_str().unwrap(), "--print-capabilities"])
            .env_clear()
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "go node refused the config: {stderr}");
        let caps: Value = serde_json::from_slice(&out.stdout).expect("capabilities JSON");
        println!(
            "go node capabilities keys: {:?}",
            caps.as_object().map(|o| o.keys().collect::<Vec<_>>())
        );
        assert!(
            d.join("node-go.key").exists(),
            "identity key created next to the config"
        );
        // The NEXUS backends: proxy inference plus the native lane with the parity list.
        let mut n = body("nexus-desktop-1", &["qwen2.5:0.5b"]);
        n.join_text = join(json!({}));
        n.backend = Some("nexus-proxy".into());
        n.nexus_token = Some(PTOKEN.into());
        n.native_port = Some(11437);
        n.native_token = Some(PTOKEN.into());
        let cfg = prepare(&d, &n, NOW).unwrap();
        let out = std::process::Command::new(&bin)
            .args(["--config", cfg.to_str().unwrap(), "--print-capabilities"])
            .env_clear()
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "go node refused the NEXUS backend config: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let caps: Value = serde_json::from_slice(&out.stdout).unwrap();
        println!(
            "nexus backend model_engine: {} engines: {}",
            caps["model_engine"], caps["engines"]
        );
        // A gateway behind NAT: relays from the join file, and rendezvous-only with STUN.
        for (extra, stun) in [
            (
                json!({"gateway_url": relay_name_url(), "reach_relays": ["https://relay.example.org:8443"]}),
                vec![],
            ),
            (
                json!({"gateway_url": relay_name_url(), "reach_rendezvous": ["https://rv.example.org"]}),
                vec!["stun.example.org:3478".to_string()],
            ),
        ] {
            let mut r = body("nexus-desktop-1", &["qwen2.5:0.5b"]);
            r.join_text = join(extra);
            r.stun = stun;
            let cfg = prepare(&d, &r, NOW).unwrap();
            let out = std::process::Command::new(&bin)
                .args(["--config", cfg.to_str().unwrap(), "--print-capabilities"])
                .env_clear()
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "go node refused the reach config: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
