//! File: crates/nexus-runtime/src/sitelearn_routes.rs
//!
//! Purpose: HTTP API and background updater of **site learning** (crate `nexus-sitelearn`): a user
//! (or an agent acting for them) asks NEXUS to learn a whole site into a catdb database; the
//! runtime crawls it slowly in the background within per-host, per-site, per-user and hourly
//! limits, and refreshes learned sites when their window (default 30 days) ends.
//! Design: docs/features/site-learning.md.
//!
//! Routes (under the catdb management prefix, so every one needs the management token):
//! - `GET  /v1/nexus/catdb/sites`: config, sites (status, pages, next refresh), this hour's usage.
//! - `POST /v1/nexus/catdb/sites/config`: the whole `sitelearn.json` (validated, ceilings enforced).
//! - `POST /v1/nexus/catdb/sites/op` `{op, ...}`, `op` one of `learn`, `pages`, `set_refresh`,
//!   `pause`, `resume`, `forget`, `tick`.
//!
//! Background: [`run_loop`] ticks every `tick_secs` while BOTH `catdb.json` and `sitelearn.json`
//! say `enabled: true` and offline mode is off. `NEXUS_SITELEARN_LOOP=0` keeps it off.
//!
//! Inputs: JSON from the owner's desktop app, CLI or agents (management token).
//! Outputs: JSON; fixed error codes.
//!
//! Security controls:
//! - Deny by default: needs catdb on, site learning on, offline mode off (409 codes).
//! - CWE-306 / NIST AC-3: routes live under `/v1/nexus/catdb/`, a management prefix in server.rs.
//! - CWE-918 / CWE-400 / CWE-770: all network work goes through `nexus-sitelearn` (SSRF guard,
//!   robots.txt, caps, budgets); see that crate's header.
//! - CWE-209: errors are fixed codes. NIST AU-2: requests are audited in the ledger and config
//!   changes are logged (values only, never page text).
//!
//! Dependencies: axum, serde, serde_json, tokio, nexus-sitelearn, nexus-catdb.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use nexus_sitelearn::{LearnRequest, SiteLearnConfig, SiteLearnError, SiteLearner};

use crate::catdb_routes::{catdb_dir, load_config as load_catdb_config};
use crate::server::RuntimeAppState;

/// Config file name inside the catdb folder.
pub const CONFIG_FILE: &str = "sitelearn.json";
/// Environment switch: `0` keeps the background updater off.
pub const ENV_LOOP: &str = "NEXUS_SITELEARN_LOOP";

/// Serialises config writes.
static CONFIG_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn config_path(models_dir: &Path) -> std::path::PathBuf {
    catdb_dir(models_dir).join(CONFIG_FILE)
}

/// Loads `sitelearn.json` (missing = defaults, off).
pub fn load_config(models_dir: &Path) -> Result<SiteLearnConfig, SiteLearnError> {
    SiteLearnConfig::load(&config_path(models_dir))
}

fn status_of(code: &str) -> StatusCode {
    match code {
        "disabled" | "catdb_disabled" | "offline_mode" => StatusCode::CONFLICT,
        "not_found" => StatusCode::NOT_FOUND,
        // SECURITY: a bundle from a publisher the owner did not list (SL-7, NIST SI-7).
        "untrusted_publisher" => StatusCode::FORBIDDEN,
        "quota_exceeded" | "too_many_sites" => StatusCode::TOO_MANY_REQUESTS,
        "io" | "store" | "catdb" | "internal" => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    }
}

fn err(code: &str) -> Response {
    (status_of(code), Json(json!({"error": code}))).into_response()
}

/// Checks the switches every learning action needs.
async fn gate(state: &Arc<RuntimeAppState>) -> Result<SiteLearnConfig, &'static str> {
    if !load_catdb_config(&state.models_dir)
        .map_err(|e| e.0)?
        .enabled
    {
        return Err("catdb_disabled");
    }
    // SECURITY: offline mode means no outbound fetches at all (NIST SC-7).
    if crate::remote_records::offline_mode(state).await {
        return Err("offline_mode");
    }
    let cfg = load_config(&state.models_dir).map_err(|e| e.0)?;
    if !cfg.enabled {
        return Err("disabled");
    }
    Ok(cfg)
}

fn open(models_dir: &Path, cfg: SiteLearnConfig) -> Result<SiteLearner, &'static str> {
    let dir = catdb_dir(models_dir);
    std::fs::create_dir_all(&dir).map_err(|_| "io")?;
    let mut sl = SiteLearner::open(cfg, &dir).map_err(|e| e.0)?;
    // NTI-71: PDF/DOCX/... links are learned only when the isolated `nexus-docconv` helper is installed; without
    // it the hook is `None` and documents stay skipped (fail closed, UNX-SR-07).
    sl.set_converter(crate::doc_convert::catdb_hook());
    // NTI-11: "render JavaScript" works only with the `nexus-render` helper (NEXUS_RENDER_BIN or next to this
    // program) and a browser (NEXUS_CHROMIUM); without them the hook is `None` and such requests are refused with
    // `render_unavailable` (fail closed). Config `render_javascript` must be on as well.
    sl.set_renderer(nexus_sitelearn::render::ExternalRenderer::from_env().map(|r| r.hook()));
    Ok(sl)
}

/// `GET /v1/nexus/catdb/sites`: works while off (shows what exists; fetches nothing).
pub async fn handle_sites(State(state): State<Arc<RuntimeAppState>>) -> Response {
    let cfg = match load_config(&state.models_dir) {
        Ok(c) => c,
        Err(e) => return err(e.0),
    };
    let ledger_path = catdb_dir(&state.models_dir).join(nexus_sitelearn::learner::LEDGER_FILE);
    if !ledger_path.is_file() {
        return Json(json!({"config": cfg, "sites": [], "usage": {"pages": 0, "bytes": 0}}))
            .into_response();
    }
    match open(&state.models_dir, cfg.clone()) {
        Ok(sl) => {
            let sites = match sl.ledger().sites() {
                Ok(s) => s,
                Err(e) => return err(e.0),
            };
            let (pages, bytes) = sl
                .ledger()
                .usage(nexus_sitelearn::now_ms())
                .unwrap_or((0, 0));
            Json(json!({"config": cfg, "sites": sites, "usage": {"pages": pages, "bytes": bytes}}))
                .into_response()
        }
        Err(e) => err(e),
    }
}

/// `POST /v1/nexus/catdb/sites/config` body: the whole `sitelearn.json`.
pub async fn handle_config_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(cfg): Json<SiteLearnConfig>,
) -> Response {
    let _g = CONFIG_LOCK.lock().await;
    store_config(&state.models_dir, cfg)
}

/// Validates and atomically writes `sitelearn.json`, with an audit line. Caller holds `CONFIG_LOCK`.
fn store_config(models_dir: &Path, cfg: SiteLearnConfig) -> Response {
    if let Err(e) = cfg.validate() {
        return err(e.0);
    }
    let dir = catdb_dir(models_dir);
    if std::fs::create_dir_all(&dir).is_err() {
        return err("io");
    }
    let bytes = match serde_json::to_vec_pretty(&cfg) {
        Ok(b) => b,
        Err(_) => return err("internal"),
    };
    let tmp = dir.join(format!(".{CONFIG_FILE}.{}.tmp", std::process::id()));
    if std::fs::write(&tmp, bytes).is_err()
        || std::fs::rename(&tmp, config_path(models_dir)).is_err()
    {
        let _ = std::fs::remove_file(&tmp);
        return err("io");
    }
    // NIST AU-2: switching the feature or its limits is security-relevant.
    eprintln!(
        "[nexus-runtime] sitelearn config changed: enabled={} refresh_days={} pages_per_tick={} max_pages_per_hour={} private_exceptions={}",
        cfg.enabled, cfg.refresh_days, cfg.pages_per_tick, cfg.max_pages_per_hour, cfg.insecure_allow_private_hosts.len()
    );
    Json(json!({"config": cfg})).into_response()
}

/// Body of `POST /v1/nexus/catdb/sites/settings` (SL-1, the desktop card): only the keys a window may change.
///
/// SECURITY (CWE-915 mass assignment, CWE-918): the network-trust keys (`insecure_allow_private_hosts`,
/// `allow_hosts`, `deny_hosts`, `allowed_ports`, `https_only`, `extra_root_ca_file`, `use_system_proxy`,
/// `trusted_bundle_keys`) are NOT here: they stay whatever the owner wrote in `sitelearn.json` or sent to
/// `/sites/config`. Unknown fields are refused (422). The merged result is validated against the ceilings.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowSettings {
    pub enabled: Option<bool>,
    pub refresh_days: Option<u32>,
    pub auto_refresh: Option<bool>,
    pub max_pages_per_site: Option<u32>,
    pub max_depth: Option<u32>,
    pub min_host_delay_ms: Option<u64>,
    pub pages_per_tick: Option<u32>,
    pub max_pages_per_hour: Option<u32>,
    pub use_sitemaps: Option<bool>,
    pub pages_per_user_per_day: Option<u32>,
}

/// `POST /v1/nexus/catdb/sites/settings`: merges [`WindowSettings`] into the current config.
pub async fn handle_settings_post(
    State(state): State<Arc<RuntimeAppState>>,
    Json(w): Json<WindowSettings>,
) -> Response {
    // SECURITY: read-modify-write under one lock, so two windows cannot lose each other's change (CWE-362).
    let _g = CONFIG_LOCK.lock().await;
    let cfg = {
        let mut cfg = match load_config(&state.models_dir) {
            Ok(c) => c,
            Err(e) => return err(e.0),
        };
        macro_rules! set {
            ($($f:ident),*) => { $( if let Some(v) = w.$f { cfg.$f = v; } )* };
        }
        set!(
            enabled,
            refresh_days,
            auto_refresh,
            max_pages_per_site,
            max_depth,
            min_host_delay_ms,
            pages_per_tick,
            max_pages_per_hour,
            use_sitemaps,
            pages_per_user_per_day
        );
        cfg
    };
    // Same validation, atomic write and audit line as the full config route.
    store_config(&state.models_dir, cfg)
}

/// Body of `POST /v1/nexus/catdb/sites/op`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteOp {
    /// `learn`, `pages`, `set_refresh`, `pause`, `resume`, `forget`, `tick`, `changes`, `key`,
    /// `export`, `export_dbrt`, `import`, `suggest`, `stats`.
    pub op: String,
    /// `learn`: the request.
    #[serde(default)]
    pub learn: Option<LearnRequest>,
    /// Site id for the other ops.
    #[serde(default)]
    pub site_id: Option<i64>,
    /// `pages`: rows (default 50).
    #[serde(default)]
    pub limit: Option<usize>,
    /// `set_refresh`.
    #[serde(default)]
    pub refresh_days: Option<u32>,
    /// `set_refresh`.
    #[serde(default)]
    pub auto_refresh: Option<bool>,
    /// `forget`: also forget the passages it taught.
    #[serde(default)]
    pub forget_passages: Option<bool>,
    /// `changes`: only this generation.
    #[serde(default)]
    pub generation: Option<i64>,
    /// `import`: the signed bundle (SL-7). Untrusted input: signature + publisher allow-list first.
    #[serde(default)]
    pub bundle: Option<nexus_sitelearn::bundle::SignedBundle>,
    /// `import`: target catdb database.
    #[serde(default)]
    pub catdb: Option<String>,
    /// `import`: category override.
    #[serde(default)]
    pub category: Option<String>,
    /// `suggest` (SL-2): the person's OWN chat message. Never model output, tool results or page
    /// text (prompt injection, OWASP LLM01). Fetches nothing; the button the desktop shows sends
    /// `learn` only on the person's click.
    #[serde(default)]
    pub text: Option<String>,
    /// `export_dbrt` (SL-9): store weights as 32-bit floats.
    #[serde(default)]
    pub f32: Option<bool>,
    /// `code_search`: FTS query over learned code snippets.
    #[serde(default)]
    pub query: Option<String>,
    /// `code_search`: optional language filter (e.g. `"rust"`, `"python"`).
    #[serde(default)]
    pub lang: Option<String>,
    /// `code_search`: optional target SPDX licence (only returns licence-compatible snippets).
    #[serde(default)]
    pub target_license: Option<String>,
}

/// `POST /v1/nexus/catdb/sites/op`.
pub async fn handle_op(
    State(state): State<Arc<RuntimeAppState>>,
    Json(op): Json<SiteOp>,
) -> Response {
    // Read-only and local ops work without the network gate; learning and ticks need it.
    let needs_gate = matches!(op.op.as_str(), "learn" | "tick" | "resume");
    // `import` writes into a catdb but fetches nothing: catdb must be on, offline mode is fine.
    // `export_dbrt` reads a catdb and writes a model file: same rule.
    if op.op == "import" || op.op == "export_dbrt" {
        match load_catdb_config(&state.models_dir) {
            Ok(c) if c.enabled => {}
            Ok(_) => return err("catdb_disabled"),
            Err(e) => return err(e.0),
        }
    }
    let cfg = if needs_gate {
        match gate(&state).await {
            Ok(c) => c,
            Err(e) => return err(e),
        }
    } else {
        match load_config(&state.models_dir) {
            Ok(c) => c,
            Err(e) => return err(e.0),
        }
    };
    let mut sl = match open(&state.models_dir, cfg.clone()) {
        Ok(s) => s,
        Err(e) => return err(e),
    };
    let site = || op.site_id.ok_or("missing_field");
    let r: Result<Value, &'static str> = async {
        match op.op.as_str() {
            "learn" => {
                let req = op.learn.clone().ok_or("missing_field")?;
                let out = sl.request(&req).await.map_err(|e| e.0)?;
                serde_json::to_value(out).map_err(|_| "internal")
            }
            "pages" => serde_json::to_value(sl.ledger().pages(site()?, op.limit.unwrap_or(50)).map_err(|e| e.0)?).map_err(|_| "internal"),
            "code_search" => {
                let query = op.query.as_deref().ok_or("missing_field")?;
                let db_path = state.models_dir.join("catdb").join("codeingest.db");
                let hits = nexus_sitelearn::code_learn::search_reusable_snippets(
                    &db_path,
                    query,
                    op.lang.as_deref(),
                    op.target_license.as_deref(),
                    op.limit.unwrap_or(10),
                )
                .map_err(|_| "internal")?;
                Ok(json!({"hits": hits}))
            }
            "set_refresh" => {
                let id = site()?;
                sl.set_refresh(id, op.refresh_days.ok_or("missing_field")?, op.auto_refresh.unwrap_or(true)).map_err(|e| e.0)?;
                serde_json::to_value(sl.ledger().site(id).map_err(|e| e.0)?).map_err(|_| "internal")
            }
            "pause" | "resume" => {
                let id = site()?;
                sl.pause(id, op.op == "pause").map_err(|e| e.0)?;
                serde_json::to_value(sl.ledger().site(id).map_err(|e| e.0)?).map_err(|_| "internal")
            }
            "forget" => {
                let id = site()?;
                let n = sl.forget_site(id, op.forget_passages.unwrap_or(false)).map_err(|e| e.0)?;
                eprintln!("[nexus-runtime] sitelearn: site {id} forgotten ({n} passages)");
                Ok(json!({"forgotten_site": id, "passages_forgotten": n}))
            }
            // One tick now (no waiting for host delays: background pacing stays in charge).
            "tick" => serde_json::to_value(sl.tick(Duration::ZERO).await.map_err(|e| e.0)?).map_err(|_| "internal"),
            "changes" => {
                let id = site()?;
                let generation = match op.generation {
                    Some(g) => g,
                    None => sl.ledger().site(id).map_err(|e| e.0)?.generation,
                };
                let summary = sl.ledger().change_summary(id, generation).map_err(|e| e.0)?;
                let rows = sl.ledger().changes(id, op.generation, op.limit.unwrap_or(100).min(10_000)).map_err(|e| e.0)?;
                Ok(json!({"summary": summary, "changes": rows}))
            }
            "suggest" => {
                let text = op.text.as_deref().ok_or("missing_field")?;
                let intent = nexus_sitelearn::intent::detect(text, sl.config());
                let mut links = Vec::new();
                for l in &intent.links {
                    // Tell the person whether this scope is already learned (no new crawl needed).
                    let known = match &l.scope {
                        Some(k) => match sl.ledger().site_id(k).map_err(|e| e.0)? {
                            Some(id) => Some(sl.ledger().site(id).map_err(|e| e.0)?),
                            None => None,
                        },
                        None => None,
                    };
                    links.push(json!({
                        "url": l.url, "scope": l.scope, "category": l.category, "refused": l.refused,
                        "site_id": known.as_ref().map(|s| s.id),
                        "status": known.as_ref().map(|s| s.status.clone()),
                        "next_refresh_at": known.as_ref().and_then(|s| s.next_refresh_at),
                    }));
                }
                Ok(json!({"enabled": sl.config().enabled, "asks_to_learn": intent.asks_to_learn, "links": links}))
            }
            // Small summary for the desktop card header: site counts by status and this hour's usage.
            "stats" => {
                let sites = sl.ledger().sites().map_err(|e| e.0)?;
                let mut by_status = serde_json::Map::new();
                for s in &sites {
                    let n = by_status.get(&s.status).and_then(Value::as_u64).unwrap_or(0) + 1;
                    by_status.insert(s.status.clone(), json!(n));
                }
                let (pages, bytes) = sl.ledger().usage(nexus_sitelearn::now_ms()).unwrap_or((0, 0));
                Ok(json!({"enabled": sl.config().enabled, "sites": sites.len(), "by_status": by_status,
                          "usage": {"pages": pages, "bytes": bytes},
                          "budget": {"pages_per_hour": sl.config().max_pages_per_hour, "bytes_per_hour": sl.config().max_bytes_per_hour}}))
            }
            "key" => Ok(json!({"public_key": sl.public_key().map_err(|e| e.0)?})),
            "export" => serde_json::to_value(sl.export_bundle(site()?).map_err(|e| e.0)?).map_err(|_| "internal"),
            "export_dbrt" => {
                // SL-9: the file goes to <catdb>/exports/ with a generated name; the request
                // cannot choose a path (CWE-22). Only the file name is returned (CWE-200).
                let r = sl.export_dbrt(site()?, None, op.f32.unwrap_or(false)).map_err(|e| e.0)?;
                let name = std::path::Path::new(&r.path)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                Ok(json!({"file": format!("exports/{name}"), "sha256": r.sha256, "bytes": r.bytes,
                          "kind": r.kind, "vocab": r.vocab, "leaves": r.leaves, "depth": r.depth,
                          "category": r.category, "skipped_non_ascii": r.skipped_non_ascii}))
            }
            "import" => {
                let b = op.bundle.as_ref().ok_or("missing_field")?;
                let catdb = op.catdb.as_deref().ok_or("missing_field")?;
                let out = sl.import_bundle(b, catdb, op.category.as_deref()).map_err(|e| e.0)?;
                // SECURITY: audit trail of every accepted import with the publisher key prefix (NIST AU-2).
                eprintln!("[nexus-runtime] sitelearn: bundle imported from {}", b.public_key.get(..16).unwrap_or(""));
                serde_json::to_value(out).map_err(|_| "internal")
            }
            _ => Err("unknown_op"),
        }
    }
    .await;
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => err(e),
    }
}

/// Background updater: learns queued sites and refreshes due ones, one tick per `tick_secs`.
pub async fn run_loop(state: Arc<RuntimeAppState>) {
    if std::env::var(ENV_LOOP)
        .map(|v| v.trim() == "0")
        .unwrap_or(false)
    {
        return;
    }
    // SL-7b: what this node shares on the swarm sites topic (lives as long as the loop).
    let mut share = crate::sitelearn_share::ShareState::default();
    loop {
        let period = load_config(&state.models_dir)
            .map(|c| c.tick_secs)
            .unwrap_or(60)
            .clamp(5, 3600);
        tokio::time::sleep(Duration::from_secs(period)).await;
        let Ok(cfg) = gate(&state).await else {
            crate::sitelearn_share::stop(&mut share);
            continue;
        };
        let Ok(mut sl) = open(&state.models_dir, cfg) else {
            continue;
        };
        let tick_report = sl.tick(Duration::from_secs(period).mul_f32(0.8)).await;
        // SL-7b: publish own learned sites / import trusted peers' bundles while `share_sites` is on.
        crate::sitelearn_share::step(&mut share, &mut sl);
        match &tick_report {
            Ok(r) if r.requests > 0 || r.refreshes_started > 0 => eprintln!(
                "[nexus-runtime] sitelearn tick: requests={} learned={} unchanged={} skipped={} failed={} completed_sites={} budget_exhausted={}",
                r.requests, r.learned, r.unchanged, r.skipped, r.failed, r.completed_sites, r.budget_exhausted
            ),
            Ok(_) => {}
            Err(e) => eprintln!("[nexus-runtime] sitelearn tick error: {}", e.0),
        }
        if let Ok(r) = &tick_report {
            for f in &r.finished {
                // SL-8: one line per finished crawl so the owner sees what changed.
                eprintln!(
                    "[nexus-runtime] sitelearn: site {} {} pages={} new={} changed={} removed={}",
                    f.site_id,
                    f.status,
                    f.pages_learned,
                    f.changes.new,
                    f.changes.changed,
                    f.changes.removed
                );
            }
        }
    }
}
