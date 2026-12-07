// =============================================================================
// File: crates/nexus-runtime/src/p2p_node_setup.rs
// Purpose: P2P porting plan, Phase B item 2 (process supervision): NEXUS Desktop joins a P2P-AI gateway with the
//          bundled Go `p2p-node` (ADR-034) running natively under this runtime's supervisor, with no container.
//          `prepare` turns a checked join file plus the owner's choices into an owner-only node folder (node.json,
//          enroll_token, optional gateway CA); `start` / `stop` run the node through `supervised_service`
//          (argument array, trusted program folder, restart budget); `GET` reports both.
// Routes (owner-local, behind --enable-p2p-control, management-guarded by the `/v1/nexus/p2p/control` prefix):
//   GET  /v1/nexus/p2p/control/node            prepared?, gateway id, models, supervisor entry
//   POST /v1/nexus/p2p/control/node/prepare    {join_text, node_name, models[], role?, serve_public_network?, status_port?}
//   POST /v1/nexus/p2p/control/node/start      {}
//   POST /v1/nexus/p2p/control/node/stop       {}
// Inputs:  JSON bodies from the owner's app (untrusted shape); the join file text (untrusted, checked by
//          `nexus_p2p_core::JoinFile::parse`: format, expiry, https gateway, key and pin shapes).
// Outputs: files in the node folder; JSON status. The token is never returned or logged.
// Node config written (the same keys `deploy/node-native-entrypoint.sh` writes in P2P-AI, as a JSON value built by
//   serde_json, never by string joining): node_name, gateway_url, gateway_id, gateway_public_key_hex,
//   identity_key_file, enroll_token_file, ollama_url (host Ollama on loopback: host-first reuse, no second model
//   store), allowed_models, allow_pull=false, auto_load=true, role, serve_public_network, serve_master=false, tls
//   (pin_sha256, ca_file), status_listen=127.0.0.1:<port>.
// Security controls:
//   - CWE-78 / CWE-88: the node runs from an argument array (`--config <path>`) through the supervisor, which
//     resolves the program inside NEXUS_SUPERVISOR_DIR only (no shell, no caller path).
//   - CWE-20: allow-lists on node name, model names (count and characters), role, port; unknown fields refused.
//   - CWE-522 / CWE-59 / CWE-367: folder 0700 and files 0600 on Unix, created new and renamed into place; a
//     symlinked folder or file is refused. On Windows the folder sits under the owner's own profile.
//   - CWE-668: the node's status server binds 127.0.0.1 only; the backend is loopback Ollama only.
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
}

/// Why `prepare` refused (fixed codes, CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrepareError {
    BadName,
    BadModels,
    BadRole,
    BadPort,
    /// The gateway is behind NAT (relays or rendezvous): reach settings are not written yet.
    ReachUnsupported,
    Join,
    Folder,
    Write,
}

impl PrepareError {
    /// Fixed code and message.
    pub fn code(self) -> (&'static str, &'static str) {
        match self {
            PrepareError::BadName => ("bad_node_name", "node_name must be 1-64 of A-Z a-z 0-9 . _ -"),
            PrepareError::BadModels => ("bad_models", "models must be 1-32 Ollama names of A-Z a-z 0-9 . _ : / - (max 128)"),
            PrepareError::BadRole => ("bad_role", "role must be both, models or tools"),
            PrepareError::BadPort => ("bad_status_port", "status_port must be 1024-65535"),
            PrepareError::ReachUnsupported => (
                "reach_unsupported",
                "this gateway is reached through relays or rendezvous, which this setup does not write yet",
            ),
            PrepareError::Join => ("join_refused", "the join file did not pass its checks"),
            PrepareError::Folder => ("node_folder", "the node folder could not be made owner-only"),
            PrepareError::Write => ("node_write", "the node settings could not be written"),
        }
    }
}

fn valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_model(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && !s.starts_with(['.', '/', '-'])
        && !s.contains("..")
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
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
        std::env::current_dir().map_err(|_| PrepareError::Folder)?.join(dir)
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
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).map_err(|_| PrepareError::Folder)?;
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
    f.write_all(data).and_then(|_| f.sync_all()).map_err(|_| PrepareError::Write)?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|_| PrepareError::Write)
}

/// Builds the node config value from a checked join file's choices and the owner's checked choices.
///
/// `choices` is `JoinFile::write_and_choices`' map (gateway-url, gateway-id, pubkey, pin, token, ca-file).
pub fn node_config(choices: &serde_json::Map<String, Value>, b: &PrepareBody, role: &str, port: u16) -> Value {
    let s = |k: &str| choices.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    let mut tls = serde_json::Map::new();
    let pin = s("pin");
    if !pin.is_empty() {
        tls.insert("pin_sha256".into(), Value::String(pin));
    }
    if let Some(ca) = choices.get("ca-file").and_then(Value::as_str) {
        tls.insert("ca_file".into(), Value::String(ca.to_string()));
    }
    json!({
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
    })
}

/// Checks the body, writes the node folder and returns the config path.
pub fn prepare(dir: &Path, b: &PrepareBody, now_unix: i64) -> Result<PathBuf, PrepareError> {
    if !valid_name(&b.node_name) {
        return Err(PrepareError::BadName);
    }
    if b.models.is_empty() || b.models.len() > MAX_MODELS || !b.models.iter().all(|m| valid_model(m)) {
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
    let join = JoinFile::parse(&b.join_text, now_unix).map_err(|_| PrepareError::Join)?;
    if !join.reach_relays.is_empty() || !join.reach_rendezvous.is_empty() {
        return Err(PrepareError::ReachUnsupported);
    }
    let dir = ensure_private_dir(dir)?;
    // SECURITY: the token goes straight from the checked join file into a 0600 file (CWE-532).
    let choices = join.write_and_choices(&dir).map_err(|_| PrepareError::Join)?;
    let choices: serde_json::Map<String, Value> = choices.into_iter().collect();
    let cfg = node_config(&choices, b, role, port);
    let path = dir.join(CONFIG_NAME);
    let bytes = serde_json::to_vec_pretty(&cfg).map_err(|_| PrepareError::Write)?;
    write_private(&path, &bytes)?;
    Ok(path)
}

/// The supervisor start request for the node (argument array only).
pub fn start_request(config: &Path) -> Option<StartRequest> {
    let cfg = config.to_str()?.to_string();
    let program = if cfg!(windows) { "p2p-node.exe" } else { "p2p-node" };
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
        Some(refuse(StatusCode::NOT_FOUND, "p2p_control_off", "P2P control is off; start the runtime with --enable-p2p-control"))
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
        .and_then(|a| a.iter().find(|h| h.get("name").and_then(Value::as_str) == Some(NODE_SERVICE)).cloned())
        .unwrap_or(Value::Null)
}

/// `GET /v1/nexus/p2p/control/node`.
pub async fn handle_status(State(state): State<Arc<RuntimeAppState>>) -> Response {
    if let Some(r) = off() {
        return r;
    }
    let path = node_dir(&state.models_dir).join(CONFIG_NAME);
    let cfg: Option<Value> = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice(&b).ok());
    let pick = |k: &str| cfg.as_ref().and_then(|c| c.get(k)).cloned().unwrap_or(Value::Null);
    Json(json!({
        "prepared": cfg.is_some(),
        "gateway_id": pick("gateway_id"),
        "gateway_url": pick("gateway_url"),
        "node_name": pick("node_name"),
        "models": pick("allowed_models"),
        "role": pick("role"),
        "serve_public_network": pick("serve_public_network"),
        "supervisor_enabled": state.supervised.enabled(),
        "running": supervisor_entry(&state),
    }))
    .into_response()
}

/// `POST /v1/nexus/p2p/control/node/prepare`.
pub async fn handle_prepare(State(state): State<Arc<RuntimeAppState>>, body: Bytes) -> Response {
    if let Some(r) = off() {
        return r;
    }
    if body.len() > crate::p2p_control::MAX_BODY_BYTES {
        return refuse(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large", "the request body is over 64 KiB");
    }
    let Ok(b) = serde_json::from_slice::<PrepareBody>(&body) else {
        return refuse(StatusCode::BAD_REQUEST, "bad_json", "the body is not the expected JSON");
    };
    let dir = node_dir(&state.models_dir);
    match prepare(&dir, &b, now_unix()) {
        Ok(_) => Json(json!({ "prepared": true, "models": b.models, "node_name": b.node_name })).into_response(),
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
        return refuse(StatusCode::CONFLICT, "not_prepared", "prepare the node first");
    }
    let Some(req) = start_request(&path) else {
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "node_path", "the node folder path is not usable");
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
        PrepareBody {
            join_text: String::new(),
            node_name: name.into(),
            models: models.iter().map(|s| s.to_string()).collect(),
            role: None,
            serve_public_network: false,
            status_port: None,
        }
    }

    #[test]
    fn names_models_role_and_port_are_allow_listed_before_the_join_file() {
        let d = std::env::temp_dir();
        assert_eq!(prepare(&d, &body("my node", &["qwen2.5:0.5b"]), 0).unwrap_err(), PrepareError::BadName);
        assert_eq!(prepare(&d, &body("n1", &[]), 0).unwrap_err(), PrepareError::BadModels);
        for bad in ["../x", "a b", "-flag", "x;rm", "/abs", &"m".repeat(129)] {
            assert_eq!(prepare(&d, &body("n1", &[bad]), 0).unwrap_err(), PrepareError::BadModels, "{bad}");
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
        let c = node_config(&ch, &body("n1", &["m:1"]), "both", 8081);
        assert_eq!(c["ollama_url"], OLLAMA_URL);
        assert_eq!(c["status_listen"], "127.0.0.1:8081");
        assert_eq!(c["allow_pull"], false);
        assert_eq!(c["serve_master"], false);
        assert_eq!(c["serve_public_network"], false);
        assert_eq!(c["tls"]["pin_sha256"], "cd".repeat(32));
        assert!(c["tls"].get("ca_file").is_none());
        let r = start_request(Path::new("/x/node.json")).unwrap();
        assert_eq!(r.args, vec!["--config".to_string(), "/x/node.json".to_string()]);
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
        assert_eq!(std::fs::read_to_string(d.join("enroll_token")).unwrap(), TOKEN);
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["gateway_url"], "https://gw.example.org:8090");
        assert_eq!(v["enroll_token_file"], d.join("enroll_token").to_str().unwrap());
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
        assert_eq!(prepare(&d, &b, NOW + 2 * 86_400).unwrap_err(), PrepareError::Join);
        b.join_text = join(json!({"reach_relays": ["relay.example.org:3478"]}));
        let e = prepare(&d, &b, NOW).unwrap_err();
        assert!(matches!(e, PrepareError::ReachUnsupported | PrepareError::Join), "{e:?}");
        assert!(!d.exists(), "a refused join file must not create the folder");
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
        println!("go node capabilities keys: {:?}", caps.as_object().map(|o| o.keys().collect::<Vec<_>>()));
        assert!(d.join("node-go.key").exists(), "identity key created next to the config");
        let _ = std::fs::remove_dir_all(&d);
    }
}

