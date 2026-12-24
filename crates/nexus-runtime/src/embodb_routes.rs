//! File: crates/nexus-runtime/src/embodb_routes.rs
//!
//! Security references in this file: OWASP LLM06, NIST AC-6, CWE-306, NIST AC-3, CWE-22, CWE-400, NIST AU-2, CWE-20 (cited in the comments below).
//!
//! Purpose: EMB-13 (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md): HTTP access from the runtime to the
//! opt-in embodied intelligence databases (crate `nexus-embodb`: screen atlas, task ledger, skills, competence,
//! trails, voice bank), so the desktop app and agents that talk to the runtime use the same tools as
//! `nexus-embodb mcp`. Feature page: docs/features/embodied-databases.md.
//!
//! Routes (all need the management token, GET included):
//! - `GET  /v1/nexus/embodb/config` / `POST /v1/nexus/embodb/config` (merge of `enabled`, `allow_write`,
//!   `share_apps`, `swarm_import`, `trusted_pack_keys`)
//! - `GET  /v1/nexus/embodb/status`: counts per faculty and the task checklist (works while off: nothing is
//!   created; missing files show as absent)
//! - `GET  /v1/nexus/embodb/tools`: the MCP tool list the runtime offers now
//! - `POST /v1/nexus/embodb/tool` `{name, arguments}`: runs one tool (same validation as the MCP server)
//!
//! Backends (NXDB-58.13, `backend` in `embodb.json`): `embodb` (default, the SQLite files of `nexus-embodb`) or
//! `nxdb` (one NXDB body folder served by the jailed `nxdb mcp` helper, embodb_nxdb.rs; same tool names and answers).
//!
//! Inputs: JSON from the owner's desktop app, CLI or agents (management token). Arguments may come from a model
//! (untrusted); `nexus_embodb::mcp::Server::call` validates them against the tool schema and refuses unknown
//! arguments. The code graph is not served here (its root is chosen on the command line, `nexus-embodb mcp
//! --code-root`), so the runtime never edits project files.
//! Outputs: JSON; fixed error codes.
//!
//! Security controls:
//! - Deny by default: tools answer 409 `embodb_disabled` until `embodb.json` says `enabled: true`; write tools
//!   exist only with `allow_write: true` (OWASP LLM06, NIST AC-6).
//! - CWE-306 / NIST AC-3: routes are in both management prefix lists of server.rs.
//! - CWE-22: the files have fixed names inside `<models_dir>/.nexus-embodb/` (0700); no path comes from a request.
//! - CWE-400: bodies capped by the router; one lock serialises access; the crate bounds every input.
//! - NIST AU-2: switching the feature or write access is logged (no request contents).
//!
//! Dependencies: axum, serde, serde_json, tokio, nexus-embodb.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use nexus_embodb::mcp::Server;
use nexus_embodb::EmbError;

use crate::server::RuntimeAppState;

/// Config file name inside the embodb folder.
pub const CONFIG_FILE: &str = "embodb.json";

/// `embodb.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EmbodbConfig {
    /// Master switch (default off).
    #[serde(default)]
    pub enabled: bool,
    /// Offer write tools (record screens, change the plan, compile and run skills, record outcomes, trails).
    #[serde(default)]
    pub allow_write: bool,
    /// EMB-15: apps whose screen atlas and skills this node shares as a signed pack on the swarm `share.skills`
    /// topic (needs the swarm switch `share_skills` too). Empty = share nothing (deny by default: which apps a
    /// person uses is private).
    #[serde(default)]
    pub share_apps: Vec<String>,
    /// EMB-15: import packs received over the swarm (only from `trusted_pack_keys`).
    #[serde(default)]
    pub swarm_import: bool,
    /// EMB-15: publisher keys (Ed25519, 64 hex) whose packs may be imported.
    #[serde(default)]
    pub trusted_pack_keys: Vec<String>,
    /// NXDB-58.13: which store answers the routes: `embodb` (default) or `nxdb` (an NXDB body through the
    /// `nxdb` helper). Swarm sharing (EMB-15) works with both: for `nxdb` the pack comes from the body (NXDB-58.15).
    #[serde(default)]
    pub backend: Backend,
}

/// NXDB-58.13: the store behind the embodied routes.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    /// nexus-embodb SQLite files (the default; unchanged behaviour).
    #[default]
    Embodb,
    /// An NXDB body (nexus-database) served by the jailed `nxdb mcp` helper.
    Nxdb,
}

/// Most apps shared and most trusted publisher keys (CWE-400).
pub const MAX_SHARE_APPS: usize = 32;
/// See [`MAX_SHARE_APPS`].
pub const MAX_TRUSTED_KEYS: usize = 32;

impl EmbodbConfig {
    /// Checks every key: app ids allow-listed, keys 64 hex, list caps (CWE-20).
    ///
    /// Errors: `bad_config`.
    pub fn validate(&self) -> Result<(), EmbError> {
        let app_ok = |a: &String| {
            !a.is_empty()
                && a.len() <= 64
                && a.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-:".contains(c))
        };
        let key_ok = |k: &String| k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit());
        if self.share_apps.len() > MAX_SHARE_APPS
            || self.trusted_pack_keys.len() > MAX_TRUSTED_KEYS
            || !self.share_apps.iter().all(app_ok)
            || !self.trusted_pack_keys.iter().all(key_ok)
        {
            return Err(EmbError("bad_config"));
        }
        Ok(())
    }
}

/// `POST /v1/nexus/embodb/config` body: only the keys sent change (the desktop sends the two switches and must
/// not wipe the sharing keys).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigPatch {
    pub enabled: Option<bool>,
    pub allow_write: Option<bool>,
    pub share_apps: Option<Vec<String>>,
    pub swarm_import: Option<bool>,
    pub trusted_pack_keys: Option<Vec<String>>,
    pub backend: Option<Backend>,
}

/// The open faculties, kept between requests so skill runs and trail sessions survive (keyed by folder and
/// write switch, so a config change reopens them).
struct Cached {
    dir: PathBuf,
    allow_write: bool,
    server: Server,
}

static SERVER: Mutex<Option<Cached>> = Mutex::new(None);

/// The embodb folder of this runtime.
pub fn embodb_dir(models_dir: &Path) -> PathBuf {
    models_dir.join(".nexus-embodb")
}

const FILES: &[(&str, &str)] = &[
    ("atlas", "atlas.db"),
    ("tasks", "tasks.db"),
    ("skills", "skills.db"),
    ("competence", "competence.db"),
    ("trails", "trails.db"),
    ("voices", "voices.db"),
];

fn ensure_dir(dir: &Path) -> Result<(), EmbError> {
    std::fs::create_dir_all(dir).map_err(|_| EmbError("io"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // SECURITY: plans, skills and voice consents are private to the owner (NIST AC-3).
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| EmbError("io"))?;
    }
    // SECURITY: Windows: one owner-only ACE, inherited by every file inside, so another local account cannot edit
    // embodb.json (enabled, allow_write, trusted_pack_keys) or the stores (CWE-732, NIST AC-3). EMB-PC-8 found the
    // folder inheriting the drive ACL (Authenticated Users: Modify). Fail closed if the ACL cannot be set.
    #[cfg(windows)]
    crate::winacl::restrict_dir_to_owner(dir).map_err(|_| EmbError("io"))?;
    Ok(())
}

/// Reads `embodb.json`; a missing file is the default (off).
pub fn load_config(models_dir: &Path) -> Result<EmbodbConfig, EmbError> {
    let p = embodb_dir(models_dir).join(CONFIG_FILE);
    match std::fs::read(&p) {
        Ok(b) if b.len() <= 16 * 1024 => {
            let c: EmbodbConfig = serde_json::from_slice(&b).map_err(|_| EmbError("bad_config"))?;
            c.validate()?;
            Ok(c)
        }
        Ok(_) => Err(EmbError("bad_config")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(EmbodbConfig::default()),
        Err(_) => Err(EmbError("io")),
    }
}

fn save_config(models_dir: &Path, cfg: &EmbodbConfig) -> Result<(), EmbError> {
    let dir = embodb_dir(models_dir);
    ensure_dir(&dir)?;
    let tmp = dir.join(format!(".{CONFIG_FILE}.{}.tmp", std::process::id()));
    let bytes = serde_json::to_vec_pretty(cfg).map_err(|_| EmbError("encode"))?;
    let _ = std::fs::remove_file(&tmp);
    let written = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        // SECURITY: create_new never follows or reuses an existing path (CWE-59, CWE-367).
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // SECURITY: the switches that gate writes and pack trust are owner-only (CWE-732).
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        // SECURITY: Windows: owner-only ACL on the temp file before its bytes land; the rename keeps it (CWE-732).
        #[cfg(windows)]
        crate::winacl::restrict_to_owner(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(EmbError("io"));
    }
    std::fs::rename(&tmp, dir.join(CONFIG_FILE)).map_err(|_| {
        let _ = std::fs::remove_file(&tmp);
        EmbError("io")
    })
}

fn open_server(dir: &Path, allow_write: bool) -> Result<Server, EmbError> {
    ensure_dir(dir)?;
    let f = |n: &str| dir.join(n);
    Ok(Server {
        atlas: Some(nexus_embodb::atlas::Atlas::open(f("atlas.db"))?),
        ledger: Some(nexus_embodb::ledger::Ledger::open(f("tasks.db"))?),
        code: None,
        skills: Some(nexus_embodb::skills::SkillLibrary::open(f("skills.db"))?),
        competence: Some(nexus_embodb::competence::Competence::open(f(
            "competence.db",
        ))?),
        trails: Some(nexus_embodb::trails::Trails::open(f("trails.db"))?),
        voices: Some(nexus_embodb::voice::VoiceBank::open(f("voices.db"))?),
        vault: None,
        doctwin: None,
        saga: Some(nexus_embodb::saga::SagaJournal::open(f("saga.db"))?),
        // EMB-18b file journal needs a root folder chosen by the person: not offered by the runtime route.
        journal: None,
        prospective: Some(nexus_embodb::prospective::ProspectiveMemory::open(f(
            "prospective.db",
        ))?),
        affordance: Some(nexus_embodb::affordance::AffordanceManual::open(f(
            "affordance.db",
        ))?),
        rehearsal: Some(nexus_embodb::rehearsal::RehearsalStore::open(f(
            "rehearsal.db",
        ))?),
        preferences: Some(nexus_embodb::preferences::Preferences::open(f(
            "preferences.db",
        ))?),
        receipts: Some(nexus_embodb::receipts::ReceiptLog::open(f("receipts.db"))?),
        effector: Some(nexus_embodb::effector::EffectorLadder::open(f(
            "effector.db",
        ))?),
        demo_capture: Some(nexus_embodb::demo_capture::DemoCapture::open(f(
            "demo_capture.db",
        ))?),
        world_atlas: Some(nexus_embodb::world_atlas::WorldAtlas::open(f(
            "world_atlas.db",
        ))?),
        vocal_gestures: Some(nexus_embodb::vocal_gestures::VocalGestureBank::open(f(
            "vocal_gestures.db",
        ))?),
        body_schema: Some(nexus_embodb::body_schema::BodySchema::open(f(
            "body_schema.db",
        ))?),
        waits: Some(nexus_embodb::waits::WaitBook::open(f("waits.db"))?),
        curiosity: Some(nexus_embodb::curiosity::CuriosityExplorer::open(f(
            "curiosity.db",
        ))?),
        done_criteria: Some(nexus_embodb::done_criteria::DoneCriteria::open(f(
            "done_criteria.db",
        ))?),
        turn_taking: Some(nexus_embodb::turn_taking::TurnTakingMemory::open(f(
            "turn_taking.db",
        ))?),
        allow_write,
    })
}

/// Runs `f` with the cached server for `models_dir` (opened on first use or after a config change).
fn with_server<T>(
    models_dir: &Path,
    f: impl FnOnce(&mut Server) -> Result<T, EmbError>,
) -> Result<T, EmbError> {
    let cfg = load_config(models_dir)?;
    if !cfg.enabled {
        return Err(EmbError("embodb_disabled"));
    }
    let dir = embodb_dir(models_dir);
    let mut g = SERVER.lock().map_err(|_| EmbError("internal"))?;
    let stale = g
        .as_ref()
        .is_none_or(|c| c.dir != dir || c.allow_write != cfg.allow_write);
    if stale {
        *g = Some(Cached {
            dir: dir.clone(),
            allow_write: cfg.allow_write,
            server: open_server(&dir, cfg.allow_write)?,
        });
    }
    let c = g.as_mut().ok_or(EmbError("internal"))?;
    f(&mut c.server)
}

fn status_of(code: &str) -> StatusCode {
    match code {
        "embodb_disabled" => StatusCode::CONFLICT,
        "unknown_tool" => StatusCode::NOT_FOUND,
        "io" | "store" | "encode" | "internal" | "entropy" => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    }
}

fn err(e: EmbError) -> Response {
    err_code(e.0)
}

/// An error answer with a code (fixed codes, or an NXDB helper code that passed `embodb_nxdb::checked_code`).
fn err_code(code: &str) -> Response {
    let status = match code {
        // NXDB-58.13: the helper is missing or cannot be jailed (503), or misbehaved (502).
        "nxdb_unavailable" | "jail_unavailable" => StatusCode::SERVICE_UNAVAILABLE,
        "nxdb_timeout" | "nxdb_failed" | "bad_answer" => StatusCode::BAD_GATEWAY,
        _ => status_of(code),
    };
    (status, Json(json!({"error": code}))).into_response()
}

/// Errors of the routes: an embodb code or an NXDB helper code.
enum RouteError {
    Emb(EmbError),
    Nxdb(String),
}

impl From<EmbError> for RouteError {
    fn from(e: EmbError) -> Self {
        RouteError::Emb(e)
    }
}

impl From<String> for RouteError {
    fn from(e: String) -> Self {
        RouteError::Nxdb(e)
    }
}

fn route_err(e: RouteError) -> Response {
    match e {
        RouteError::Emb(e) => err(e),
        RouteError::Nxdb(c) => err_code(&c),
    }
}

async fn blocking_route<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, RouteError> + Send + 'static,
) -> Result<T, RouteError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| RouteError::Emb(EmbError("internal")))?
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, EmbError> + Send + 'static,
) -> Result<T, EmbError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| EmbError("internal"))?
}

/// `GET /v1/nexus/embodb/config`.
pub async fn handle_config_get(State(state): State<Arc<RuntimeAppState>>) -> Response {
    match load_config(&state.models_dir) {
        Ok(c) => Json(json!(c)).into_response(),
        Err(e) => err(e),
    }
}

/// `POST /v1/nexus/embodb/config`: merges the keys sent into the saved config, validates, writes atomically.
pub async fn handle_config_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(patch): Json<ConfigPatch>,
) -> Response {
    let md = state.models_dir.clone();
    match blocking(move || {
        let mut cfg = load_config(&md)?;
        if let Some(v) = patch.enabled {
            cfg.enabled = v;
        }
        if let Some(v) = patch.allow_write {
            cfg.allow_write = v;
        }
        if let Some(v) = patch.share_apps {
            cfg.share_apps = v;
        }
        if let Some(v) = patch.swarm_import {
            cfg.swarm_import = v;
        }
        if let Some(v) = patch.trusted_pack_keys {
            cfg.trusted_pack_keys = v.into_iter().map(|k| k.to_ascii_lowercase()).collect();
        }
        if let Some(v) = patch.backend {
            cfg.backend = v;
        }
        // SECURITY: validate before writing (CWE-20).
        cfg.validate()?;
        save_config(&md, &cfg)?;
        Ok(cfg)
    })
    .await
    {
        Ok(cfg) => {
            if !cfg.enabled || cfg.backend != Backend::Nxdb {
                // NXDB-58.13: end the helper (it holds the body's writer lock) when the backend is off.
                crate::embodb_nxdb::stop();
            }
            // NIST AU-2: switching the feature, write access or sharing is a security-relevant change (counts
            // only; app names and keys stay out of the log).
            eprintln!(
                "[nexus-runtime] embodb config changed: enabled={} backend={:?} allow_write={} share_apps={} swarm_import={} trusted_keys={}",
                cfg.enabled,
                cfg.backend,
                cfg.allow_write,
                cfg.share_apps.len(),
                cfg.swarm_import,
                cfg.trusted_pack_keys.len()
            );
            Json(json!(cfg)).into_response()
        }
        Err(e) => err(e),
    }
}

/// `GET /v1/nexus/embodb/status`: which faculty files exist and, when on, their counts and the checklist.
pub async fn handle_status(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let md = state.models_dir.clone();
    let r = blocking_route(move || -> Result<Value, RouteError> {
        let cfg = load_config(&md)?;
        let dir = embodb_dir(&md);
        if cfg.backend == Backend::Nxdb {
            // NXDB-58.13: one body folder; nothing is created while off.
            let body = crate::embodb_nxdb::body_dir(&dir);
            let mut out = json!({"enabled": cfg.enabled, "allow_write": cfg.allow_write, "backend": "nxdb",
                                 "files": {"body": crate::embodb_nxdb::body_exists(&body)}});
            if cfg.enabled {
                let empty = serde_json::Map::new();
                let c = |n: &str| crate::embodb_nxdb::call(&dir, cfg.allow_write, n, &empty);
                out["detail"] = json!({
                    "atlas": c("atlas_stats")?,
                    "tasks": c("task_status")?,
                    "skills": c("skill_list")?["skills"].as_array().map_or(0, |a| a.len()),
                    "competence": c("competence_report")?,
                });
            }
            return Ok(out);
        }
        let files: Value = FILES.iter().map(|(k, f)| (k.to_string(), json!(dir.join(f).is_file()))).collect::<serde_json::Map<_, _>>().into();
        let mut out = json!({"enabled": cfg.enabled, "allow_write": cfg.allow_write, "files": files});
        if cfg.enabled {
            let empty = serde_json::Map::new();
            let detail = with_server(&md, |s| {
                Ok(json!({
                    "atlas": s.call("atlas_stats", &empty)?,
                    "tasks": s.call("task_status", &empty)?,
                    "skills": s.call("skill_list", &empty)?["skills"].as_array().map_or(0, |a| a.len()),
                    "competence": s.call("competence_report", &empty)?,
                }))
            })?;
            out["detail"] = detail;
        }
        Ok(out)
    })
    .await;
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => route_err(e),
    }
}

/// `GET /v1/nexus/embodb/tools`: the tools offered now (empty list while off).
pub async fn handle_tools(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let md = state.models_dir.clone();
    let r = blocking_route(move || -> Result<Value, RouteError> {
        let cfg = load_config(&md)?;
        if cfg.enabled && cfg.backend == Backend::Nxdb {
            return Ok(crate::embodb_nxdb::tools(
                &embodb_dir(&md),
                cfg.allow_write,
            )?);
        }
        match with_server(&md, |s| Ok(s.tools())) {
            Err(EmbError("embodb_disabled")) => Ok(json!([])),
            other => Ok(other?),
        }
    })
    .await;
    match r {
        Ok(v) => Json(json!({"tools": v})).into_response(),
        Err(e) => route_err(e),
    }
}

/// Body of `POST /v1/nexus/embodb/tool`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    pub name: String,
    #[serde(default)]
    pub arguments: serde_json::Map<String, Value>,
}

/// `POST /v1/nexus/embodb/tool`: runs one tool.
pub async fn handle_tool(
    State(state): State<Arc<RuntimeAppState>>,
    Json(call): Json<ToolCall>,
) -> Response {
    if call.name.len() > 64 {
        return err(EmbError("unknown_tool"));
    }
    let md = state.models_dir.clone();
    let r = blocking_route(move || -> Result<Value, RouteError> {
        let cfg = load_config(&md)?;
        if cfg.enabled && cfg.backend == Backend::Nxdb {
            return Ok(crate::embodb_nxdb::call(
                &embodb_dir(&md),
                cfg.allow_write,
                &call.name,
                &call.arguments,
            )?);
        }
        Ok(with_server(&md, |s| s.call(&call.name, &call.arguments))?)
    })
    .await;
    match r {
        Ok(v) => Json(json!({"result": v})).into_response(),
        Err(e) => route_err(e),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// EMB-PC-8 finding (CWE-732): the settings file and its folder are owner-only.
    #[cfg(unix)]
    #[test]
    fn config_and_folder_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let models = std::env::temp_dir().join(format!("embodb-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&models);
        std::fs::create_dir_all(&models).unwrap();
        let cfg = EmbodbConfig::default();
        save_config(&models, &cfg).unwrap();
        save_config(&models, &cfg).unwrap(); // a second save replaces the file and keeps the mode
        let dir = embodb_dir(&models);
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join(CONFIG_FILE)), 0o600);
        assert_eq!(load_config(&models).unwrap().enabled, cfg.enabled);
        // No temp file is left behind.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&models).unwrap();
    }
}
