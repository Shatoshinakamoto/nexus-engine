// =============================================================================
// Security references in this file: CWE-306, CWE-20, CWE-22, CWE-59, CWE-400, CWE-732 (cited in the comments below).
//
// File: crates/nexus-runtime/src/xiv_routes2.rs
// Purpose: Fourth mode Domain XIV developer API services, part 2 (2026-12-08, lead thread):
//   - CAP-546 `POST /v1/nexus/workspaces/create` (+ `/put`, `/get`): key-isolated neural
//     workspaces. Each (tenant_id, workspace) gets keys derived from the runtime's tenancy root
//     key (HMAC-SHA256, `tenancy.rs`), its own SQLite database in WAL mode, its own O(1)
//     cognitive state slot (`CognitiveGitRepo`), its own `.nxdelta` overlay file, and a sealed
//     vault (AES-256-GCM with the scope as associated data). All workspaces share the one
//     read-only base model map the engine cache holds.
//   - CAP-547 `POST /v1/nexus/daemon/subscribe` (+ `GET /v1/nexus/daemon/events`): reactive
//     sentinel subscriptions: the CAP-412 sentinel watches a folder (file globs, build logs,
//     git refs) and each escalation is mapped to the subscription's declarative rule action
//     (e.g. `on_anomaly: wake_4x1b_quorum`).
//   - CAP-558 `POST /v1/nexus/pipe/execute` (+ `POST /v1/nexus/pipe/slices`): runs a declarative
//     pipeline of registered ternary slices and verifier stages in ONE call, every hop travelling
//     through a binary Latent Thought Bus (CAP-543 `LatentBus`: sender mailbox -> recipient poll).
// Inputs:  JSON bodies / query strings (untrusted).
// Outputs: JSON reports; workspace files under `<models_dir>/.workspaces/`.
// Trust boundary: HTTP client -> runtime. Management routes (token when configured, CWE-306).
// Security controls:
//   - CWE-20: ids `[a-z0-9_-]{1,64}` (checked by `TenantScope::new`); globs `[A-Za-z0-9_./*-]{1,128}`; rule actions allow-listed.
//   - CWE-22 / CWE-59: workspace files only under the models folder's `.workspaces/`; the daemon
//     only watches folders listed in NEXUS_DAEMON_ROOTS (canonical prefixes, none = refused).
//   - CWE-400: <= 256 workspaces, <= 32 subscriptions, <= 64 registered slices of <= 1 Mi weights,
//     pipelines of <= 8 stages.
//   - SC-12 / SC-28: workspace data at rest in the vault is sealed per scope; keys never leave the
//     process (the API returns a key id = SHA-256 of a derived label, never key bytes).
// Dependencies: crate::tenancy, crate::sentinel, crate::slice_pipe, crate::latent_bus,
//          crate::fourth_mode, nexus-store. No new crate.
// =============================================================================

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::latent_bus::{LatentBus, LatentPacket};
use crate::server::RuntimeAppState;
use crate::slice_pipe::{SliceStage, TernaryLinearStage};
use crate::tenancy::{RootKey, ScopeKeys, TenantScope, TenantVault};

fn refuse(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Json(json!({"error": {"message": msg, "type": "invalid_request_error"}})),
    )
        .into_response()
}

// ----------------------------------------------------------------------------- CAP-546

/// One live workspace.
pub struct Workspace {
    pub keys: ScopeKeys,
    pub dir: PathBuf,
    pub store: nexus_store::NexusStore,
    pub state: crate::fourth_mode::CognitiveGitRepo,
    pub vault: TenantVault,
}

fn workspaces() -> &'static Mutex<BTreeMap<(String, String), Workspace>> {
    static W: OnceLock<Mutex<BTreeMap<(String, String), Workspace>>> = OnceLock::new();
    W.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Body of `POST /v1/nexus/workspaces/create`.
#[derive(Debug, Deserialize)]
pub struct WorkspaceCreate {
    pub tenant_id: String,
    pub workspace: String,
    /// Optional base model (in the models folder) to map once and share.
    pub base_model: Option<String>,
}

fn key_id(keys: &ScopeKeys) -> crate::Result<String> {
    // A public identifier: hash of a namespaced label (HMAC under the scope's name key).
    let label = keys.namespaced("workspace-key-id")?;
    Ok(hex::encode(&Sha256::digest(label.as_bytes())[..16]))
}

/// `POST /v1/nexus/workspaces/create`.
pub async fn handle_workspace_create(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<WorkspaceCreate>,
) -> Response {
    let scope = match TenantScope::new(&req.tenant_id, &req.workspace) {
        Ok(s) => s,
        Err(_) => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "tenant_id and workspace must be [a-z0-9_-]{1,64}",
            )
        }
    };
    // Shared read-only base: loaded once through the engine cache, the same Arc for every workspace.
    let base = match &req.base_model {
        None => None,
        Some(m) => {
            if let Err(e) = crate::server::resolve_model_path(&state.models_dir, m) {
                return crate::server::api_error_response(e);
            }
            match state.get_or_load_engine(m).await {
                Ok(e) => Some((m.clone(), Arc::as_ptr(&e) as usize)),
                Err(e) => return crate::server::api_error_response(e),
            }
        }
    };
    let root_dir = state.models_dir.join(".workspaces");
    // SECURITY: owner-only folder for the tenancy key and workspace data, also when an older version made it readable
    // to others; the names of tenants and workspaces are folder names below it (CWE-732).
    let root = match RootKey::load_or_create_in(&root_dir) {
        Ok(k) => k,
        Err(e) => return crate::server::api_error_response(e),
    };
    let keys = ScopeKeys::derive(&root, &scope);
    let kid = match key_id(&keys) {
        Ok(k) => k,
        Err(e) => return crate::server::api_error_response(e),
    };
    let mut ws = workspaces().lock().unwrap_or_else(|p| p.into_inner());
    let k = (req.tenant_id.clone(), req.workspace.clone());
    if !ws.contains_key(&k) {
        if ws.len() >= 256 {
            return refuse(
                StatusCode::TOO_MANY_REQUESTS,
                "too many workspaces (max 256)",
            );
        }
        // SECURITY: ids are allow-listed, so the joined path stays inside `.workspaces` (CWE-22).
        let dir = root_dir.join(&req.tenant_id).join(&req.workspace);
        if std::fs::create_dir_all(&dir).is_err() {
            return refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                "cannot create the workspace folder",
            );
        }
        let store = match nexus_store::NexusStore::open(dir.join("state.db")) {
            Ok(s) => s,
            Err(_) => {
                return refuse(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "cannot open the workspace database",
                )
            }
        };
        let overlay = dir.join("overlay.nxdelta");
        if !overlay.exists() && std::fs::write(&overlay, b"").is_err() {
            return refuse(
                StatusCode::INTERNAL_SERVER_ERROR,
                "cannot create the workspace overlay",
            );
        }
        ws.insert(
            k.clone(),
            Workspace {
                keys,
                dir,
                store,
                state: crate::fourth_mode::CognitiveGitRepo::new(),
                vault: TenantVault::new(),
            },
        );
    }
    let w = &ws[&k];
    let journal = w
        .store
        .database_stats()
        .map(|s| s.journal_mode)
        .unwrap_or_default();
    crate::telemetry_bus::publish(
        "workspaces.create",
        &crate::telemetry_bus::id_of(&req.workspace),
        crate::telemetry_bus::TelemetryKind::Progress,
        ws.len() as f64,
        None,
        true,
    );
    Json(json!({
        "tenant_id": req.tenant_id,
        "workspace": req.workspace,
        "workspace_key_id": kid,
        "sqlite_path": format!(".workspaces/{}/{}/state.db", req.tenant_id, req.workspace),
        "sqlite_journal_mode": journal,
        "ssm_state_head": w.state.head_commit_id,
        "nxdelta_overlay": format!(".workspaces/{}/{}/overlay.nxdelta", req.tenant_id, req.workspace),
        "base_model": base.as_ref().map(|b| json!({"model": b.0, "shared_map_id": format!("{:x}", b.1)})),
    }))
    .into_response()
}

/// Body of `/v1/nexus/workspaces/put` and `/get`.
#[derive(Debug, Deserialize)]
pub struct WorkspaceKv {
    pub tenant_id: String,
    pub workspace: String,
    pub key: String,
    pub value: Option<String>,
    /// For `get`: read another scope's raw entry (always fails to open: isolation check).
    pub from_tenant: Option<String>,
    pub from_workspace: Option<String>,
}

impl Workspace {
    /// The key a namespaced vault key has in the workspace database. Settings keys allow 1..=64 characters of
    /// `[a-z0-9._-]`: `t:<64 hex>` is stored as `t.<first 62 hex>` (62 hex = 248 bits of the keyed hash, still
    /// collision-resistant).
    fn db_key(namespaced: &str) -> String {
        let mut k = namespaced.replace(':', ".");
        k.truncate(nexus_store::NexusStore::MAX_SETTING_KEY);
        k
    }

    /// The sealed bytes of `key` (as this workspace names it): from memory, or from `state.db` when the entry was
    /// written before the runtime was last started.
    ///
    /// Security: only sealed bytes leave this function. The database is a file somebody may have edited, so the
    /// caller opens them with the scope's key, which refuses anything changed or moved (CWE-345, CWE-639).
    fn sealed(&self, key: &str) -> crate::Result<Option<Vec<u8>>> {
        let nk = self.keys.namespaced(key)?;
        if let Some(raw) = self.vault.raw(&nk) {
            return Ok(Some(raw.to_vec()));
        }
        let damaged =
            || crate::RuntimeError::Security("the workspace database holds a damaged entry".into());
        self.store
            .get_setting(&Self::db_key(&nk))
            .map_err(|_| damaged())?
            .map(|h| hex::decode(h).map_err(|_| damaged()))
            .transpose()
    }
}

/// `POST /v1/nexus/workspaces/put`: seals a value into the workspace vault and records it in the
/// workspace database (namespaced key, sealed bytes only).
pub async fn handle_workspace_put(Json(req): Json<WorkspaceKv>) -> Response {
    let Some(value) = req.value.as_ref() else {
        return refuse(StatusCode::BAD_REQUEST, "value is required");
    };
    if req.key.is_empty() || req.key.len() > 256 || value.len() > 16 * 1024 {
        return refuse(
            StatusCode::BAD_REQUEST,
            "key 1..=256 bytes, value <= 16 KiB",
        );
    }
    let mut ws = workspaces().lock().unwrap_or_else(|p| p.into_inner());
    let Some(w) = ws.get_mut(&(req.tenant_id.clone(), req.workspace.clone())) else {
        return refuse(StatusCode::NOT_FOUND, "no such workspace");
    };
    let keys = w.keys.clone();
    if let Err(e) = w.vault.put(&keys, &req.key, value.as_bytes()) {
        return crate::server::api_error_response(e);
    }
    let (Ok(nk), Ok(sealed)) = (keys.namespaced(&req.key), keys.seal(value.as_bytes())) else {
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "seal failed");
    };
    let db_key = Workspace::db_key(&nk);
    if hex::encode(&sealed).len() > nexus_store::NexusStore::MAX_SETTING_VALUE
        || w.store
            .put_setting(&db_key, &hex::encode(&sealed), 0)
            .is_err()
    {
        return refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "workspace database write failed",
        );
    }
    Json(json!({"stored": true, "namespaced_key": nk})).into_response()
}

/// `POST /v1/nexus/workspaces/get`.
pub async fn handle_workspace_get(Json(req): Json<WorkspaceKv>) -> Response {
    let ws = workspaces().lock().unwrap_or_else(|p| p.into_inner());
    let Some(reader) = ws.get(&(req.tenant_id.clone(), req.workspace.clone())) else {
        return refuse(StatusCode::NOT_FOUND, "no such workspace");
    };
    // Isolation probe: read the raw sealed entry of ANOTHER workspace with THIS workspace's keys.
    if let (Some(ft), Some(fw)) = (&req.from_tenant, &req.from_workspace) {
        let Some(owner) = ws.get(&(ft.clone(), fw.clone())) else {
            return refuse(StatusCode::NOT_FOUND, "no such source workspace");
        };
        let raw = match owner.sealed(&req.key) {
            Ok(Some(raw)) => raw,
            Ok(None) => return refuse(StatusCode::NOT_FOUND, "no such key"),
            Err(e) => return crate::server::api_error_response(e),
        };
        return match reader.keys.open(&raw) {
            Ok(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "isolation failure"),
            Err(_) => refuse(StatusCode::FORBIDDEN, "value belongs to another workspace"),
        };
    }
    let value = reader
        .sealed(&req.key)
        .and_then(|raw| raw.map(|b| reader.keys.open(&b)).transpose());
    match value {
        Ok(Some(v)) => Json(json!({"value": String::from_utf8_lossy(&v)})).into_response(),
        Ok(None) => refuse(StatusCode::NOT_FOUND, "no such key"),
        Err(e) => crate::server::api_error_response(e),
    }
}

// ----------------------------------------------------------------------------- CAP-547

/// Allowed rule actions.
pub const ACTIONS: &[&str] = &["wake_4x1b_quorum", "wake_2b", "wake_7b", "notify"];

/// One declarative rule.
#[derive(Debug, Clone, Deserialize)]
pub struct DaemonRule {
    /// `anomaly` (score >= 0.9), `warning` (>= 0.4), `git` (any git ref event).
    pub on: String,
    pub action: String,
}

/// Body of `POST /v1/nexus/daemon/subscribe`.
#[derive(Debug, Deserialize)]
pub struct DaemonSubscribe {
    pub root: String,
    #[serde(default)]
    pub globs: Vec<String>,
    pub rules: Vec<DaemonRule>,
    pub cooldown_ms: Option<u64>,
}

struct Subscription {
    sentinel: crate::sentinel::Sentinel<crate::sentinel::RuleScorer>,
    globs: Vec<String>,
    rules: Vec<DaemonRule>,
}

fn subs() -> &'static Mutex<BTreeMap<String, Subscription>> {
    static S: OnceLock<Mutex<BTreeMap<String, Subscription>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Glob with `*` (no `/`) and `**` (any depth).
pub fn glob_match(pat: &str, path: &str) -> bool {
    fn rec(p: &[u8], s: &[u8]) -> bool {
        if p.is_empty() {
            return s.is_empty();
        }
        if p.starts_with(b"**") {
            let rest = if p.len() > 2 && p[2] == b'/' {
                &p[3..]
            } else {
                &p[2..]
            };
            return (0..=s.len()).any(|i| rec(rest, &s[i..]));
        }
        if p[0] == b'*' {
            return (0..=s.len())
                .take_while(|&i| i == 0 || s[i - 1] != b'/')
                .any(|i| rec(&p[1..], &s[i..]));
        }
        !s.is_empty() && p[0] == s[0] && rec(&p[1..], &s[1..])
    }
    rec(pat.as_bytes(), path.as_bytes())
}

/// `POST /v1/nexus/daemon/subscribe`.
pub async fn handle_daemon_subscribe(Json(req): Json<DaemonSubscribe>) -> Response {
    // SECURITY: the folder must sit under an allow-listed root (NEXUS_DAEMON_ROOTS, ':'-separated).
    let Ok(root) = std::path::Path::new(&req.root).canonicalize() else {
        return refuse(StatusCode::BAD_REQUEST, "root does not exist");
    };
    let allowed: Vec<PathBuf> = std::env::var("NEXUS_DAEMON_ROOTS")
        .unwrap_or_default()
        .split(':')
        .filter(|s| !s.is_empty())
        .filter_map(|s| std::path::Path::new(s).canonicalize().ok())
        .collect();
    if !allowed.iter().any(|a| root.starts_with(a)) {
        return refuse(
            StatusCode::FORBIDDEN,
            "root is not under NEXUS_DAEMON_ROOTS",
        );
    }
    if req.rules.is_empty() || req.rules.len() > 16 || req.globs.len() > 32 {
        return refuse(StatusCode::BAD_REQUEST, "1..=16 rules and at most 32 globs");
    }
    for r in &req.rules {
        if !["anomaly", "warning", "git"].contains(&r.on.as_str())
            || !ACTIONS.contains(&r.action.as_str())
        {
            return refuse(
                StatusCode::BAD_REQUEST,
                "rule `on` must be anomaly|warning|git and `action` one of the allowed actions",
            );
        }
    }
    for g in &req.globs {
        if g.is_empty()
            || g.len() > 128
            || !g
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_./*-".contains(&b))
            || g.contains("..")
        {
            return refuse(
                StatusCode::BAD_REQUEST,
                "glob must be [A-Za-z0-9_./*-]{1,128} without ..",
            );
        }
    }
    let cooldown =
        std::time::Duration::from_millis(req.cooldown_ms.unwrap_or(30_000).min(3_600_000));
    let mut sentinel =
        match crate::sentinel::Sentinel::new(&root, crate::sentinel::RuleScorer, 0.0, cooldown) {
            Ok(s) => s,
            Err(e) => return crate::server::api_error_response(e),
        };
    let _ = sentinel.poll(); // baseline
    let mut s = subs().lock().unwrap_or_else(|p| p.into_inner());
    if s.len() >= 32 {
        return refuse(
            StatusCode::TOO_MANY_REQUESTS,
            "too many subscriptions (max 32)",
        );
    }
    let mut idb = [0u8; 8];
    if getrandom::getrandom(&mut idb).is_err() {
        return refuse(
            StatusCode::INTERNAL_SERVER_ERROR,
            "random source unavailable",
        );
    }
    let id = format!("sub_{}", hex::encode(idb));
    s.insert(
        id.clone(),
        Subscription {
            sentinel,
            globs: req.globs.clone(),
            rules: req.rules.clone(),
        },
    );
    Json(json!({"subscription": id, "watching": root.file_name().map(|n| n.to_string_lossy().to_string()), "rules": req.rules.len(), "sentinel_ram_mb": crate::sentinel::SENTINEL_RAM_MB})).into_response()
}

/// Query of `GET /v1/nexus/daemon/events`.
#[derive(Debug, Deserialize)]
pub struct DaemonEventsQuery {
    pub subscription: String,
}

/// `GET /v1/nexus/daemon/events?subscription=`: polls the sentinel and returns triggered actions.
pub async fn handle_daemon_events(
    q: std::result::Result<Query<DaemonEventsQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let Ok(Query(q)) = q else {
        return refuse(StatusCode::BAD_REQUEST, "invalid query");
    };
    let mut s = subs().lock().unwrap_or_else(|p| p.into_inner());
    let Some(sub) = s.get_mut(&q.subscription) else {
        return refuse(StatusCode::NOT_FOUND, "no such subscription");
    };
    let events: Vec<crate::sentinel::Event> = sub
        .sentinel
        .poll()
        .into_iter()
        .filter(|e| {
            e.kind == crate::sentinel::EventKind::GitRef
                || sub.globs.is_empty()
                || sub.globs.iter().any(|g| glob_match(g, &e.path))
        })
        .collect();
    let mut fired = Vec::new();
    let mut scorer = crate::sentinel::RuleScorer;
    use crate::sentinel::SentinelScorer;
    for e in &events {
        let sc = scorer.score(e);
        for r in &sub.rules {
            let hit = match r.on.as_str() {
                "anomaly" => sc >= 0.9,
                "warning" => (0.4..0.9).contains(&sc),
                _ => e.kind == crate::sentinel::EventKind::GitRef,
            };
            if hit {
                fired.push(json!({"action": r.action, "on": r.on, "path": e.path, "evidence": e.snippet, "score": sc}));
            }
        }
    }
    // The sentinel's own triage applies the cool-down to the strongest event.
    let escalation = sub
        .sentinel
        .triage(events)
        .map(|e| json!({"path": e.event.path, "score": e.score, "wake_slice_b": e.wake_slice_b}));
    Json(json!({"subscription": q.subscription, "fired": fired, "escalation": escalation}))
        .into_response()
}

// ----------------------------------------------------------------------------- CAP-558

fn slices() -> &'static Mutex<BTreeMap<String, TernaryLinearStage>> {
    static S: OnceLock<Mutex<BTreeMap<String, TernaryLinearStage>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Body of `POST /v1/nexus/pipe/slices`.
#[derive(Debug, Deserialize)]
pub struct SliceRegister {
    /// `<size>:<name>`, e.g. `1b:ast-parser`.
    pub slice: String,
    pub rows: usize,
    pub cols: usize,
    /// Ternary weights, row-major, each -1, 0 or 1.
    pub weights: Vec<i8>,
}

/// `POST /v1/nexus/pipe/slices`: registers a ternary slice for pipelines.
pub async fn handle_pipe_slices(Json(req): Json<SliceRegister>) -> Response {
    let Ok(p) = crate::slice_pipe::Pipe::parse(&req.slice) else {
        return refuse(StatusCode::BAD_REQUEST, "slice must be <size>:<name>");
    };
    if req.rows == 0
        || req.cols == 0
        || req.rows > 4096
        || req.cols > 4096
        || req.rows * req.cols > (1 << 20)
        || req.weights.len() != req.rows * req.cols
    {
        return refuse(
            StatusCode::BAD_REQUEST,
            "rows, cols 1..=4096, at most 1 Mi weights, weights.len() == rows*cols",
        );
    }
    if req.weights.iter().any(|w| !(-1..=1).contains(w)) {
        return refuse(StatusCode::BAD_REQUEST, "weights must be -1, 0 or 1");
    }
    let mut s = slices().lock().unwrap_or_else(|p| p.into_inner());
    let id = p.stages[0].slice_id();
    if !s.contains_key(&id) && s.len() >= 64 {
        return refuse(StatusCode::TOO_MANY_REQUESTS, "too many slices (max 64)");
    }
    s.insert(
        id.clone(),
        TernaryLinearStage {
            rows: req.rows,
            cols: req.cols,
            weights: req.weights,
        },
    );
    Json(json!({"registered": id})).into_response()
}

/// Body of `POST /v1/nexus/pipe/execute`.
#[derive(Debug, Deserialize)]
pub struct PipeExecute {
    /// e.g. `["1b:ast-parser", "1b:cwe-hunter", "verifier:finite", "verifier:norm-max:4"]`.
    pub pipeline: Vec<String>,
    pub input_anchors: Option<Vec<f32>>,
    pub input_text: Option<String>,
}

enum Stage {
    Slice(String),
    Finite,
    NormMax(f32),
    Argmax(usize),
}

/// `POST /v1/nexus/pipe/execute`.
pub async fn handle_pipe_execute(Json(req): Json<PipeExecute>) -> Response {
    if req.pipeline.is_empty() || req.pipeline.len() > 8 {
        return refuse(StatusCode::BAD_REQUEST, "pipeline must have 1..=8 stages");
    }
    let mut stages = Vec::new();
    for s in &req.pipeline {
        if let Some(v) = s.strip_prefix("verifier:") {
            let st = if v == "finite" {
                Stage::Finite
            } else if let Some(x) = v
                .strip_prefix("norm-max:")
                .and_then(|x| x.parse::<f32>().ok())
                .filter(|x| x.is_finite() && *x > 0.0)
            {
                Stage::NormMax(x)
            } else if let Some(k) = v
                .strip_prefix("argmax:")
                .and_then(|x| x.parse::<usize>().ok())
            {
                Stage::Argmax(k)
            } else {
                return refuse(
                    StatusCode::BAD_REQUEST,
                    "verifier must be finite, norm-max:<x> or argmax:<k>",
                );
            };
            stages.push(st);
        } else {
            match crate::slice_pipe::Pipe::parse(s) {
                Ok(p) => stages.push(Stage::Slice(p.stages[0].slice_id())),
                Err(_) => {
                    return refuse(
                        StatusCode::BAD_REQUEST,
                        "stage must be <size>:<name> or verifier:<kind>",
                    )
                }
            }
        }
    }
    let mut reg = slices().lock().unwrap_or_else(|p| p.into_inner());
    let first_cols = stages.iter().find_map(|s| {
        if let Stage::Slice(id) = s {
            reg.get(id).map(|t| t.cols)
        } else {
            None
        }
    });
    let input: Vec<f32> = match (&req.input_anchors, &req.input_text) {
        (Some(a), _) if !a.is_empty() && a.len() <= 4096 && a.iter().all(|v| v.is_finite()) => {
            a.clone()
        }
        (None, Some(t)) if !t.is_empty() && t.len() <= 64 * 1024 => {
            nexus_store::compute_deterministic_embedding(t, first_cols.unwrap_or(64))
        }
        _ => {
            return refuse(
                StatusCode::BAD_REQUEST,
                "give input_anchors (1..=4096 finite) or input_text (1..=64 KiB)",
            )
        }
    };
    for s in &stages {
        if let Stage::Slice(id) = s {
            if !reg.contains_key(id) {
                return refuse(
                    StatusCode::NOT_FOUND,
                    &format!("slice {id} is not registered"),
                );
            }
        }
    }
    let t0 = std::time::Instant::now();
    let mut bus = LatentBus::new();
    let mut current = input;
    let mut sender = "pipe.input".to_string();
    let mut hops = Vec::new();
    let mut verdicts = Vec::new();
    let mut verified = true;
    for s in &stages {
        match s {
            Stage::Slice(id) => {
                // Hop over the bus: the sender posts into the recipient's mailbox, the recipient polls it.
                let pkt = LatentPacket::new(&sender, id, &current);
                let bytes = match pkt.encode() {
                    Ok(b) => b,
                    Err(e) => return crate::server::api_error_response(e),
                };
                if let Err(e) = bus.exchange(&bytes) {
                    return crate::server::api_error_response(e);
                }
                let poll = match LatentPacket::poll(id).encode() {
                    Ok(b) => b,
                    Err(e) => return crate::server::api_error_response(e),
                };
                let reply = match bus.exchange(&poll) {
                    Ok(o) => o.reply,
                    Err(e) => return crate::server::api_error_response(e),
                };
                let Some(reply) = reply else {
                    return refuse(StatusCode::INTERNAL_SERVER_ERROR, "packet lost on the bus");
                };
                let received = match LatentPacket::decode(&reply) {
                    Ok(p) => p,
                    Err(e) => return crate::server::api_error_response(e),
                };
                hops.push(json!({"from": received.sender, "to": received.recipient, "wire_bytes": reply.len()}));
                let stage = reg.get_mut(id).expect("checked above");
                current = match stage.run(&received) {
                    Ok(v) => v,
                    Err(e) => return crate::server::api_error_response(e),
                };
                sender = id.clone();
            }
            Stage::Finite => {
                let ok = current.iter().all(|v| v.is_finite());
                verified &= ok;
                verdicts.push(json!({"verifier": "finite", "passed": ok}));
            }
            Stage::NormMax(x) => {
                let n = current.iter().map(|v| v * v).sum::<f32>().sqrt();
                let ok = n <= *x;
                verified &= ok;
                verdicts
                    .push(json!({"verifier": format!("norm-max:{x}"), "passed": ok, "norm": n}));
            }
            Stage::Argmax(k) => {
                let am = current
                    .iter()
                    .enumerate()
                    .max_by(|a, b| a.1.total_cmp(b.1))
                    .map(|(i, _)| i);
                let ok = am == Some(*k);
                verified &= ok;
                verdicts
                    .push(json!({"verifier": format!("argmax:{k}"), "passed": ok, "argmax": am}));
            }
        }
    }
    Json(json!({
        "output_anchors": current,
        "hops": hops,
        "verifiers": verdicts,
        "verified": verified,
        "elapsed_us": t0.elapsed().as_micros() as u64,
        "transport": crate::latent_bus::LATENT_MIME,
    }))
    .into_response()
}

#[cfg(test)]
mod workspace_tests {
    use super::*;

    async fn answer(r: Response) -> (StatusCode, serde_json::Value) {
        let status = r.status();
        let b = axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap();
        (
            status,
            serde_json::from_slice(&b).unwrap_or(serde_json::Value::Null),
        )
    }

    fn kv(value: Option<&str>) -> Json<WorkspaceKv> {
        Json(WorkspaceKv {
            tenant_id: "restart-test".into(),
            workspace: "w1".into(),
            key: "notes".into(),
            value: value.map(str::to_string),
            from_tenant: None,
            from_workspace: None,
        })
    }

    /// A value put before a restart is still there afterwards, and one that was changed in the database is refused.
    #[tokio::test]
    async fn a_workspace_value_survives_a_restart_and_a_changed_one_is_refused() {
        let dir = std::env::temp_dir().join(format!("nexus-ws-restart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = Arc::new(RuntimeAppState::new(&dir, Some(512)));
        let id = ("restart-test".to_string(), "w1".to_string());
        // What a restart does to the in-memory list, for this test's workspace only.
        let forget = || {
            workspaces()
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id)
        };
        let create = || {
            handle_workspace_create(
                State(Arc::clone(&state)),
                Json(WorkspaceCreate {
                    tenant_id: "restart-test".into(),
                    workspace: "w1".into(),
                    base_model: None,
                }),
            )
        };
        assert_eq!(answer(create().await).await.0, StatusCode::OK);
        assert_eq!(
            answer(handle_workspace_put(kv(Some("kept"))).await).await.0,
            StatusCode::OK
        );
        assert!(forget().is_some());
        assert_eq!(answer(create().await).await.0, StatusCode::OK);
        let (s, v) = answer(handle_workspace_get(kv(None)).await).await;
        assert_eq!((s, v["value"].as_str()), (StatusCode::OK, Some("kept")));

        // One changed byte in the stored entry: the seal does not open, and nothing of it is shown.
        {
            let all = workspaces().lock().unwrap_or_else(|p| p.into_inner());
            let w = &all[&id];
            let k = Workspace::db_key(&w.keys.namespaced("notes").unwrap());
            let mut raw = hex::decode(w.store.get_setting(&k).unwrap().unwrap()).unwrap();
            *raw.last_mut().unwrap() ^= 1;
            w.store.put_setting(&k, &hex::encode(raw), 0).unwrap();
        }
        forget();
        create().await;
        let (s, v) = answer(handle_workspace_get(kv(None)).await).await;
        assert!(
            !s.is_success() && !v.to_string().contains("kept"),
            "{s} {v}"
        );
        forget();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
