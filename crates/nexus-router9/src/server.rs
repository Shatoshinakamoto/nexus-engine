//! File: crates/nexus-router9/src/server.rs
//!
//! Purpose: the HTTP side of the NEXUS 9router port.
//!  Client APIs (what Claude Code, Hermes, Codex, OpenCode, Cline, ... call):
//!   - `POST /v1/chat/completions` (OpenAI), `POST /v1/messages` (Anthropic), `POST /v1/messages/count_tokens`,
//!     `GET /v1/models` (combos + provider models with their REAL usable context length), `POST /v1/responses`
//!     (OpenAI Responses, `NTI-28`), `POST /v1beta/models/{model}:{method}` (Gemini API, `NTI-99`, gemini.rs).
//!  Management APIs (desktop 9router tab, loopback only):
//!   - `GET /api/status` (live request phases, counters, loaded models), `GET/PUT /api/config`,
//!     `GET /api/providers` (the ported 9router provider registry), `GET /api/spend` (spend.rs), `GET /health`.
//!  The dispatcher resolves the model (combo, alias, provider/model), orders candidates (strategy.rs), and for each
//!  candidate: checks it can serve the request (installed, tools, context), loads it with progress (Ollama), opens
//!  the upstream stream, waits for the first real content with heartbeats to the client, then commits and streams.
//! Inputs: client requests (untrusted), config (person-owned), provider responses (semi-trusted).
//! Outputs: OpenAI / Anthropic responses and SSE streams; status JSON.
//! Security:
//!  - Binds loopback by default (bin); optional client key `NEXUS_ROUTER9_KEY` checked in constant time (CWE-306,
//!    CWE-208). Management calls refuse a foreign browser Origin (CWE-352) and require `NEXUS_MANAGEMENT_TOKEN` when
//!    it is set (NIST AC-3).
//!  - In front of every route stands the shared check for requests of web pages (`nexus_p2p_profile::local_gate`):
//!    [`build_standalone_router`] for the program, the proxy's own layer for `/r9`.
//!  - Request bodies are capped (24 MiB) and parsed as JSON only (CWE-400, CWE-20).
//!  - Every wait has a timeout; streams end with a proper finish or error frame (fail closed, CWE-703).
//!  - Errors shown to clients are short, without internals (CWE-209); status keeps no prompt text (CWE-532).
//! Dependencies: axum, tokio, futures-util, serde_json, reqwest.

use crate::config::{Combo, Config, Format, Member, Strategy};
use crate::ollama::{self, CtxPlan, InfoCache};
use crate::spend::{self, Client, Ledger};
use crate::status::Status;
use crate::strategy::{self, MemberFacts, Needs, StrategyState};
use crate::translate::{self, ClientApi, Collected, Ev, SseEncoder};
use crate::upstream::{self, Fail, OllamaOpts};
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Largest client request body.
pub const MAX_BODY: usize = 24 * 1024 * 1024;

/// The ported 9router provider registry, compiled in (no network fetch, no runtime file read).
pub const PROVIDER_REGISTRY: &str = include_str!("../../../registry/router9-providers.json");

/// Shared router state.
pub struct AppState {
    pub cfg: RwLock<Config>,
    pub cfg_path: Option<PathBuf>,
    /// Provider requests. SECURITY: a provider on this computer gets the protected local client (no proxy, no redirect);
    /// internet providers keep the person's proxy (docs/features/local-only-http.md).
    pub http: nexus_tls::RoutedClient,
    info: Mutex<InfoCache>,
    pub(crate) strat: Mutex<StrategyState>,
    pub status: Mutex<Status>,
    gates: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// `NTI-21`: members cooled down after HTTP 429/503, with the moment the cooldown ends.
    cooldowns: Mutex<HashMap<String, Instant>>,
    /// Warm-pool keeper status (pool.rs) and a wake-up for the keeper task after a plan is applied.
    pub(crate) keeper: Mutex<crate::pool::KeeperStatus>,
    pub(crate) keeper_wake: tokio::sync::Notify,
    /// Benchmark job (bench.rs): one at a time.
    pub(crate) bench: Mutex<crate::bench::BenchState>,
    pub(crate) bench_stop: std::sync::atomic::AtomicBool,
    /// Prices, spending and live numbers per member (spend.rs).
    pub(crate) ledger: Mutex<Ledger>,
}

impl AppState {
    pub fn new(cfg: Config, cfg_path: Option<PathBuf>) -> Arc<Self> {
        let http = nexus_tls::RoutedClient::new(|b| {
            b.connect_timeout(Duration::from_secs(10))
                .pool_idle_timeout(Duration::from_secs(30))
        })
        // SECURITY: stop instead of falling back to a client without the protections (CWE-636). reqwest::Client::new(),
        // the fallback before, panics in the same case.
        .expect("the HTTP client starts");
        let ledger = Mutex::new(Ledger::open(&cfg, cfg_path.as_deref()));
        Arc::new(AppState {
            ledger,
            cfg: RwLock::new(cfg),
            cfg_path,
            http,
            info: Mutex::new(InfoCache::default()),
            strat: Mutex::new(StrategyState::default()),
            status: Mutex::new(Status::default()),
            gates: Mutex::new(HashMap::new()),
            cooldowns: Mutex::new(HashMap::new()),
            keeper: Mutex::new(Default::default()),
            keeper_wake: tokio::sync::Notify::new(),
            bench: Mutex::new(Default::default()),
            bench_stop: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub(crate) fn cfg(&self) -> Config {
        self.cfg.read().map(|c| c.clone()).unwrap_or_default()
    }

    /// One load at a time per Ollama server: two different models loading at once evict each other on one GPU.
    pub(crate) fn gate(&self, base: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut g = self.gates.lock().unwrap_or_else(|e| e.into_inner());
        g.entry(base.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// `NTI-21`: moves members that are cooling down after a rate limit to the end of `order`, keeping their relative
    /// order, so they are tried only when every other member failed (last resort, never silently dropped).
    /// Returns how many were moved.
    pub(crate) fn demote_cooling(&self, order: &mut Vec<String>) -> usize {
        let now = Instant::now();
        let mut cd = self.cooldowns.lock().unwrap_or_else(|e| e.into_inner());
        cd.retain(|_, until| *until > now);
        let (warm, cold): (Vec<String>, Vec<String>) =
            order.drain(..).partition(|m| !cd.contains_key(m));
        let moved = cold.len();
        order.extend(warm);
        order.extend(cold);
        moved
    }

    /// `NTI-21`: starts (or extends) a member's cooldown after a 429/503. `retry_after_s` 0 = use the default.
    pub(crate) fn cool(&self, member: &str, retry_after_s: u64, s: &crate::config::Settings) {
        if s.cooldown_max_s == 0 {
            return;
        }
        let secs = if retry_after_s == 0 {
            s.cooldown_default_s
        } else {
            retry_after_s
        };
        // SECURITY: capped (CWE-400) so an upstream's huge Retry-After cannot bench a member for long.
        let until = Instant::now() + Duration::from_secs(secs.clamp(1, s.cooldown_max_s));
        let mut cd = self.cooldowns.lock().unwrap_or_else(|e| e.into_inner());
        // Bounded map: one entry per configured member at most in practice; trim if a config churns names.
        if cd.len() >= 4096 {
            let now = Instant::now();
            cd.retain(|_, u| *u > now);
        }
        let e = cd.entry(member.to_string()).or_insert(until);
        if *e < until {
            *e = until;
        }
    }

    /// `NTI-21`: a member answered; any cooldown on it ends.
    pub(crate) fn uncool(&self, member: &str) {
        self.cooldowns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(member);
    }

    pub(crate) fn money<R>(&self, f: impl FnOnce(&mut Ledger) -> R) -> R {
        f(&mut self.ledger.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub(crate) fn st<R>(&self, f: impl FnOnce(&mut Status) -> R) -> R {
        let mut s = self.status.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut s)
    }
}

/// Builds the router. `prefix` is "" for the standalone binary or e.g. "/r9" when nested in nexus-proxy.
pub fn build_router(state: Arc<AppState>) -> Router {
    let r = Router::new()
        .route(
            "/health",
            get(|| async { Json(json!({"ok":true,"service":"nexus-router9"})) }),
        )
        .route("/v1/chat/completions", post(chat_completions))
        .route("/v1/messages", post(messages))
        // NTI-28: OpenAI Responses API (Codex CLI speaks only this).
        .route("/v1/responses", post(responses_api))
        .route("/v1/messages/count_tokens", post(count_tokens))
        // NTI-99: Gemini API (Gemini CLI speaks only this): {model}:streamGenerateContent / :generateContent / :countTokens.
        .route("/v1beta/models/*rest", post(gemini_api))
        .route("/v1/models", get(models))
        .route("/api/status", get(status))
        .route(
            "/api/config",
            get(config_get).put(config_put).post(config_put),
        )
        .route(
            "/api/providers",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "application/json")],
                    PROVIDER_REGISTRY,
                )
            }),
        )
        .route("/api/discover", get(crate::orchestra::discover))
        .route("/api/models", get(crate::orchestra::provider_models))
        .route("/api/pool", get(crate::orchestra::pool_get))
        .route("/api/pool/plan", post(crate::orchestra::pool_plan))
        .route("/api/pool/apply", post(crate::orchestra::pool_apply))
        .route("/api/pool/release", post(crate::orchestra::pool_release))
        .route("/api/spend", get(spend_get))
        .route("/api/bench", get(crate::bench::bench_get))
        .route("/api/bench/start", post(crate::bench::bench_start))
        .route("/api/bench/stop", post(crate::bench::bench_stop))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(state.clone());
    // The keeper keeps the warm pool loaded; it needs a running Tokio runtime (always true inside the servers).
    if let Ok(h) = tokio::runtime::Handle::try_current() {
        h.spawn(crate::orchestra::keeper_loop(Arc::downgrade(&state)));
    }
    r
}

/// Validates nothing (caller did); writes the config atomically (temp file + rename) and swaps it in memory.
pub(crate) fn save_config(s: &AppState, cfg: Config) -> Result<(), String> {
    if let Some(p) = &s.cfg_path {
        let text = serde_json::to_string_pretty(&cfg).unwrap_or_default();
        // Write to a temp file then rename, so a crash never leaves a half-written config (CWE-367-safe swap).
        let tmp = p.with_extension("json.tmp");
        if let Some(dir) = p.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        std::fs::write(&tmp, text)
            .and_then(|_| std::fs::rename(&tmp, p))
            .map_err(|e| format!("could not save config: {}", e.kind()))?;
    }
    s.money(|l| l.load_catalog(&cfg));
    if let Ok(mut c) = s.cfg.write() {
        *c = cfg;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------
// auth helpers
// ---------------------------------------------------------------------------------------------------------------

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn presented_key(h: &HeaderMap) -> Option<String> {
    // `x-goog-api-key` is where the Gemini SDK sends its key (NTI-99). A `?key=` query parameter is NOT accepted:
    // keys in URLs end up in logs and proxies (CWE-598).
    h.get("x-api-key")
        .or_else(|| h.get("x-goog-api-key"))
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| {
            h.get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
                .map(str::to_string)
        })
}

/// SECURITY: who calls (CWE-306). When NEXUS_ROUTER9_KEY is set or apps are listed, a key is required and compared in
/// constant time (CWE-208). `Ok(None)`: the person's own key, or no key is needed.
fn client_auth(h: &HeaderMap, cfg: &Config) -> Result<Option<Client>, Box<Response>> {
    let own = std::env::var("NEXUS_ROUTER9_KEY")
        .ok()
        .filter(|k| !k.is_empty());
    if own.is_none() && cfg.clients.is_empty() {
        return Ok(None);
    }
    let shown = presented_key(h).unwrap_or_default();
    if own.is_some_and(|k| ct_eq(shown.as_bytes(), k.as_bytes())) {
        return Ok(None);
    }
    match spend::client_for(&cfg.clients, &shown) {
        Some(c) => Ok(Some(c.clone())),
        None => Err(Box::new(err(
            StatusCode::UNAUTHORIZED,
            ClientApi::Openai,
            "missing or wrong router key",
        ))),
    }
}

/// ECO-REF-08: the limits of an app: which models it may ask for (CWE-863) and how often (CWE-770).
fn app_limits(
    state: &AppState,
    app: &Option<Client>,
    model: &str,
) -> Result<(), (StatusCode, String)> {
    let Some(c) = app else { return Ok(()) };
    if !c.may_use(model) {
        return Err((
            StatusCode::FORBIDDEN,
            format!("the app '{}' may not use this model", c.name),
        ));
    }
    state.money(|l| l.admit(c)).map_err(|wait| {
        let why = format!(
            "the app '{}' is over its {} requests a minute; try again in {wait} s",
            c.name, c.per_minute
        );
        (StatusCode::TOO_MANY_REQUESTS, why)
    })
}

/// SECURITY: one rule for all local services (`nexus_p2p_profile::local_gate`); a name is compared as a whole.
fn localhost_origin(o: &str) -> bool {
    nexus_p2p_profile::local_gate::is_local_origin(o, &[])
}

/// The router with the check for requests of web pages around it, for the standalone program.
///
/// Inside nexus-proxy (`/r9`) the proxy's own check stands in front of every route, so the proxy nests
/// [`build_router`] without this one.
/// SECURITY: a foreign `Host` (DNS rebinding, CWE-350) or a foreign `Origin` on anything but a plain read (CWE-352)
/// is refused on every route. A caller that sends the management token or the router key is no web page, so it may
/// use any host name; on a network address (`--host`) both are needed anyway.
pub fn build_standalone_router(state: Arc<AppState>) -> Router {
    let gate = nexus_p2p_profile::local_gate::LocalGate::from_env("nexus-router9", knows_secret);
    build_router(state).layer(axum::middleware::from_fn_with_state(
        Arc::new(gate),
        nexus_p2p_profile::local_gate::local_request_gate,
    ))
}

/// True when the request carries the management token or the router key and that secret is set (constant time,
/// CWE-208).
fn knows_secret(h: &HeaderMap) -> bool {
    let is = |name: &str, sent: Option<String>| {
        std::env::var(name)
            .ok()
            .filter(|k| !k.is_empty())
            .zip(sent)
            .is_some_and(|(k, p)| ct_eq(p.as_bytes(), k.as_bytes()))
    };
    let management = h
        .get("x-nexus-management-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    is(
        "NEXUS_MANAGEMENT_TOKEN",
        management.or_else(|| presented_key(h)),
    ) || is("NEXUS_ROUTER9_KEY", presented_key(h))
}

/// SECURITY: management calls: no foreign browser Origin (CWE-352); management token when configured (NIST AC-3).
pub(crate) fn mgmt_auth(h: &HeaderMap) -> Result<(), Box<Response>> {
    if let Some(o) = h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if !localhost_origin(o) {
            return Err(Box::new(err(
                StatusCode::FORBIDDEN,
                ClientApi::Openai,
                "cross-origin management call refused",
            )));
        }
    }
    if let Some(t) = std::env::var("NEXUS_MANAGEMENT_TOKEN")
        .ok()
        .filter(|t| !t.is_empty())
    {
        let p = h
            .get("x-nexus-management-token")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
            .or_else(|| presented_key(h));
        if !p.is_some_and(|p| ct_eq(p.as_bytes(), t.as_bytes())) {
            return Err(Box::new(err(
                StatusCode::UNAUTHORIZED,
                ClientApi::Openai,
                "management token required",
            )));
        }
    }
    Ok(())
}

pub(crate) fn err(code: StatusCode, api: ClientApi, msg: &str) -> Response {
    let body = match api {
        ClientApi::Anthropic => {
            json!({"type":"error","error":{"type": if code == StatusCode::BAD_REQUEST {"invalid_request_error"} else {"api_error"},"message":msg}})
        }
        ClientApi::Openai => {
            json!({"error":{"message":msg,"type":"router_error","code":code.as_u16()}})
        }
    };
    (code, Json(body)).into_response()
}

// ---------------------------------------------------------------------------------------------------------------
// model resolution
// ---------------------------------------------------------------------------------------------------------------

/// Turns the client's model name into a combo (a one-member fallback combo for a single model).
pub fn resolve(cfg: &Config, model: &str) -> Option<Combo> {
    let single = |m: &str| Combo {
        name: m.to_string(),
        strategy: Strategy::Fallback,
        models: vec![Member::Plain(m.to_string())],
        sticky_limit: 1,
        smart: Default::default(),
        judge: None,
        swarm: Default::default(),
    };
    let mut name = model.to_string();
    for _ in 0..3 {
        if let Some(c) = cfg.combo(&name) {
            return Some(c.clone());
        }
        if let Some((p, _)) = name.split_once('/') {
            if cfg.provider(p).is_some() {
                return Some(single(&name));
            }
        }
        if let Some(a) = cfg.alias_for(&name) {
            name = a.to_string();
            continue;
        }
        break;
    }
    if let Some(d) = &cfg.default_model {
        if d != model {
            return resolve(
                &Config {
                    default_model: None,
                    ..cfg.clone()
                },
                d,
            );
        }
    }
    // A bare name goes to the first enabled Ollama provider (local first, like 9router's ollama-local).
    cfg.providers
        .iter()
        .find(|p| p.enabled && p.format == Format::Ollama)
        .filter(|_| !name.contains('/'))
        .map(|p| single(&format!("{}/{}", p.id, name)))
}

pub(crate) fn split_model(m: &str) -> (&str, &str) {
    m.split_once('/').unwrap_or(("", m))
}

/// Collects warm/caps/context facts for Ollama members (one `/api/ps` per server).
pub(crate) async fn gather_facts(
    state: &AppState,
    cfg: &Config,
    combo: &Combo,
) -> HashMap<String, MemberFacts> {
    let mut out = HashMap::new();
    let mut ps_cache: HashMap<String, Vec<ollama::Loaded>> = HashMap::new();
    for m in &combo.models {
        let (pid, model) = split_model(m.model());
        let Some(p) = cfg.provider(pid) else { continue };
        let name = m.model();
        let known = state.money(|l| MemberFacts {
            price: l.price(cfg, name),
            active: l.active(name),
            first_ms: l.first_ms(name),
            ctx_max: l.context(name),
            ..Default::default()
        });
        if p.format != Format::Ollama {
            out.insert(name.to_string(), known);
            continue;
        }
        let base = p.base_url.trim_end_matches('/').to_string();
        if !ps_cache.contains_key(&base) {
            let l = ollama::ps(&state.http, &base).await.unwrap_or_default();
            ps_cache.insert(base.clone(), l);
        }
        let warm = ps_cache[&base]
            .iter()
            .any(|l| ollama::same_model(&l.name, model));
        let info = model_info(state, &base, model).await;
        out.insert(
            m.model().to_string(),
            MemberFacts {
                local: true,
                warm,
                tools: info
                    .as_ref()
                    .filter(|i| !i.caps.is_empty())
                    .map(|i| i.can("tools")),
                vision: info
                    .as_ref()
                    .filter(|i| !i.caps.is_empty())
                    .map(|i| i.can("vision")),
                ctx_max: info.as_ref().and_then(|i| i.ctx_max),
                ..known
            },
        );
    }
    out
}

pub(crate) async fn model_info(
    state: &AppState,
    base: &str,
    model: &str,
) -> Option<ollama::ModelInfo> {
    if let Some(i) = state
        .info
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(base, model)
    {
        return Some(i);
    }
    let i = ollama::show(&state.http, base, model).await.ok()?;
    state
        .info
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .put(base, model, i.clone());
    Some(i)
}

// ---------------------------------------------------------------------------------------------------------------
// dispatcher
// ---------------------------------------------------------------------------------------------------------------

/// What the dispatcher sends to the response writer.
pub(crate) enum Out {
    Ev(Ev),
    /// Final failure before or during streaming.
    Fail(String),
}

pub(crate) struct Job {
    pub(crate) id: String,
    pub(crate) body: Value,
    pub(crate) wants_thinking: bool,
    pub(crate) session: Option<String>,
    /// `BML-11`: the client's thinking budget in tokens, for a NEXUS runtime upstream ([`upstream::think_wish`]).
    /// `None` for the router's own helper calls (router model, swarm lead and helpers, benchmark).
    pub(crate) think_budget: Option<u64>,
    /// Name of the app whose key was sent; its spending is counted apart.
    pub(crate) client: Option<String>,
}

/// Sends on the client channel; `false` = the client went away (stop working for it).
pub(crate) async fn send(tx: &mpsc::Sender<Out>, o: Out) -> bool {
    tx.send(o).await.is_ok()
}

/// Runs a request end to end, writing events to `tx`. Returns tokens (in, out) and ok.
async fn dispatch(state: Arc<AppState>, job: Job, tx: mpsc::Sender<Out>) {
    let cfg = state.cfg();
    let s = cfg.clamped();
    let requested = job
        .body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let Some(combo) = resolve(&cfg, &requested) else {
        state.st(|st| st.finish(&job.id, false, 0, 0, "unknown model"));
        let _ = send(
            &tx,
            Out::Fail(format!(
                "unknown model '{requested}': add it to a provider or combo in the 9router tab"
            )),
        )
        .await;
        return;
    };
    let prompt_tokens = ollama::estimate_tokens(&job.body);
    let n = strategy::needs(&job.body, prompt_tokens, job.wants_thinking);
    let facts = gather_facts(&state, &cfg, &combo).await;
    let (mut order, mut why) = {
        let mut st = state.strat.lock().unwrap_or_else(|e| e.into_inner());
        strategy::order(
            &mut st,
            &combo,
            &n,
            &facts,
            job.session.as_deref(),
            s.local_round_robin_warm_only,
            s.warm_first_everywhere,
        )
    };
    // Smart switch with a router model (9router's System One / jev idea, but any model, local included).
    if combo.strategy == Strategy::Smart && combo.smart.router_model.is_some() && order.len() > 1 {
        let _ = send(
            &tx,
            Out::Ev(Ev::Status("router model is choosing a model".into())),
        )
        .await;
        match crate::orchestra::router_pick(&state, &cfg, &combo, &job, &n, &facts).await {
            Ok((pick, conf)) if conf >= combo.smart.threshold => {
                order.retain(|m| *m != pick);
                order.insert(0, pick.clone());
                why = format!("router model chose {pick} (confidence {conf:.2})");
                if let (Some(sess), false) = (&job.session, combo.smart.policy == "per-turn") {
                    state
                        .strat
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .set_sticky(&combo.name, sess, &pick);
                }
            }
            Ok((pick, conf)) => {
                why = format!("{why}; router model suggested {pick} at {conf:.2} (below threshold)")
            }
            Err(e) => why = format!("{why}; router model unavailable ({e})"),
        }
    }
    // NTI-21: rate-limited members go last until their Retry-After passes (OmniRoute / FreeLLMAPI / LiteLLM do the
    // same; 9router retried them first on every request).
    let cooling = state.demote_cooling(&mut order);
    if cooling > 0 {
        why = format!("{why}; {cooling} rate-limited member(s) moved last");
    }
    state.st(|st| {
        st.route(
            &job.id,
            &format!("{} [{}]: {why}", combo.name, order.join(", ")),
        )
    });

    if combo.strategy == Strategy::Fusion && order.len() > 1 {
        return fusion(state, job, combo, order, tx).await;
    }
    if combo.strategy == Strategy::Swarm && order.len() > 1 {
        return crate::orchestra::swarm(state, job, combo, order, tx).await;
    }

    let mut reasons = Vec::new();
    for (i, cand) in order.iter().enumerate() {
        let last = i + 1 == order.len();
        let t0 = Instant::now();
        match attempt(&state, &cfg, &job, cand, &n, facts.get(cand), &tx, last).await {
            Ok((tin, tout)) => {
                state.uncool(cand);
                state.st(|st| {
                    st.attempt(&job.id, cand, "ok", t0.elapsed().as_millis());
                    st.finish(&job.id, true, tin, tout, "done")
                });
                return;
            }
            Err(AttemptErr::ClientGone) => {
                state.st(|st| st.finish(&job.id, false, 0, 0, "client disconnected"));
                return;
            }
            Err(AttemptErr::Committed(e)) => {
                state.st(|st| {
                    st.attempt(&job.id, cand, &e, t0.elapsed().as_millis());
                    st.finish(&job.id, false, 0, 0, &format!("failed mid-answer: {e}"))
                });
                let _ = send(&tx, Out::Fail(e)).await;
                return;
            }
            Err(AttemptErr::Next(f)) => {
                if let Some(ra) = f.retry_after_s {
                    state.cool(cand, ra, &s);
                }
                state.st(|st| st.attempt(&job.id, cand, &f.reason, t0.elapsed().as_millis()));
                if let (Some(sess), Strategy::Smart) = (&job.session, combo.strategy) {
                    state
                        .strat
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clear_sticky(&combo.name, sess);
                }
                reasons.push(format!("{cand}: {}", f.reason));
                if !last
                    && !send(
                        &tx,
                        Out::Ev(Ev::Status(format!(
                            "{cand} failed ({}); trying the next model",
                            f.reason
                        ))),
                    )
                    .await
                {
                    state.st(|st| st.finish(&job.id, false, 0, 0, "client disconnected"));
                    return;
                }
                if f.fatal {
                    break;
                }
            }
        }
    }
    let msg = format!("no model could answer. {}", reasons.join(" | "));
    state.st(|st| st.finish(&job.id, false, 0, 0, &msg));
    let _ = send(&tx, Out::Fail(msg)).await;
}

pub(crate) enum AttemptErr {
    /// Try the next member.
    Next(Fail),
    /// Output already reached the client; cannot fall back.
    Committed(String),
    ClientGone,
}

/// Waits on `fut` while sending a heartbeat with `label` every `hb` seconds. `None` = timed out.
pub(crate) async fn with_heartbeat<T>(
    tx: &mpsc::Sender<Out>,
    hb: u64,
    limit: Duration,
    label: &str,
    fut: impl std::future::Future<Output = T>,
) -> Result<Option<T>, AttemptErr> {
    tokio::pin!(fut);
    let t0 = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(hb));
    tick.tick().await; // first tick is immediate
    loop {
        tokio::select! {
            v = &mut fut => return Ok(Some(v)),
            _ = tick.tick() => {
                if t0.elapsed() >= limit { return Ok(None); }
                if !send(tx, Out::Ev(Ev::Status(format!("{label} ({}s)", t0.elapsed().as_secs())))).await {
                    return Err(AttemptErr::ClientGone);
                }
            }
            _ = tokio::time::sleep(limit.saturating_sub(t0.elapsed())) => return Ok(None),
        }
    }
}

/// Counts one call of a member: it is running, how soon it answered, and what it cost. The numbers are booked when this
/// goes out of scope, so a stopped or timed-out call is counted too.
struct Meter<'a> {
    state: &'a AppState,
    cfg: &'a Config,
    member: &'a str,
    client: Option<&'a str>,
    /// Prompt size as estimated by the router, used when the provider reports none.
    prompt_estimate: u64,
    /// The prompt was sent, so the call may cost money.
    sent: Option<Instant>,
    /// False when the provider refused the call.
    billable: bool,
    first_ms: Option<f64>,
    col: Collected,
}

impl Drop for Meter<'_> {
    fn drop(&mut self) {
        let c = &self.col;
        // Four characters a token, like the prompt estimate; only for answers that ended without a count.
        let written =
            c.text.len() + c.reasoning.len() + c.tools.iter().map(|t| t.2.len()).sum::<usize>();
        let tin = if c.prompt_tokens > 0 {
            c.prompt_tokens
        } else {
            self.prompt_estimate
        };
        let tout = if c.completion_tokens > 0 {
            c.completion_tokens
        } else {
            written.div_ceil(4) as u64
        };
        self.state.money(|l| {
            l.ended(self.member, self.first_ms);
            if self.sent.is_some() && self.billable {
                l.book(self.cfg, self.client, self.member, tin, tout);
            }
        });
    }
}

/// Runs one member: checks the spending limits, counts the call and lets a member rest after repeated failures.
/// Every model call of the router goes through here, so none escapes a limit.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn attempt(
    state: &Arc<AppState>,
    cfg: &Config,
    job: &Job,
    cand: &str,
    n: &Needs,
    fact: Option<&MemberFacts>,
    tx: &mpsc::Sender<Out>,
    last: bool,
) -> Result<(u64, u64), AttemptErr> {
    let client = job.client.as_deref();
    if let Err(why) = state.money(|l| l.check(cfg, client, cand)) {
        return Err(AttemptErr::Next(Fail::soft(why)));
    }
    state.money(|l| l.started(cand));
    let mut meter = Meter {
        state,
        cfg,
        member: cand,
        client,
        prompt_estimate: n.prompt_tokens,
        sent: None,
        billable: true,
        first_ms: None,
        col: Collected::default(),
    };
    let r = attempt_member(state, cfg, job, cand, n, fact, tx, last, &mut meter).await;
    let failed = matches!(&r, Err(AttemptErr::Next(_) | AttemptErr::Committed(_)));
    // A member that was skipped before the prompt was sent did not fail.
    if meter.sent.is_some() && (failed || r.is_ok()) {
        let s = cfg.clamped();
        if state.money(|l| l.outcome(cand, !failed, s.failure_limit)) {
            state.cool(cand, 0, &s);
        }
    }
    r
}

#[allow(clippy::too_many_arguments)]
async fn attempt_member(
    state: &Arc<AppState>,
    cfg: &Config,
    job: &Job,
    cand: &str,
    n: &Needs,
    fact: Option<&MemberFacts>,
    tx: &mpsc::Sender<Out>,
    last: bool,
    meter: &mut Meter<'_>,
) -> Result<(u64, u64), AttemptErr> {
    let s = cfg.clamped();
    let (pid, model) = split_model(cand);
    let Some(p) = cfg.provider(pid).cloned() else {
        return Err(AttemptErr::Next(Fail::soft(format!(
            "provider '{pid}' is not configured or is disabled"
        ))));
    };
    let mut ol = None;
    if p.format == Format::Ollama {
        let base = p.base_url.trim_end_matches('/').to_string();
        let info = model_info(state, &base, model).await;
        let Some(info) = info else {
            return Err(AttemptErr::Next(Fail::soft(
                "Ollama is not reachable (is it running?)",
            )));
        };
        if info.missing {
            return Err(AttemptErr::Next(Fail::soft(format!(
                "{model} is not installed in Ollama (or is a cloud-only entry)"
            ))));
        }
        if n.tools && !info.caps.is_empty() && !info.can("tools") {
            return Err(AttemptErr::Next(Fail::soft(format!(
                "{model} cannot call tools, and this client needs tools"
            ))));
        }
        let loaded = ollama::ps(&state.http, &base).await.unwrap_or_default();
        let loaded_ctx = loaded
            .iter()
            .find(|l| ollama::same_model(&l.name, model))
            .and_then(|l| l.context_length);
        let max_tokens = upstream::reply_limit(&job.body);
        // Warm pool: members keep the window they were loaded with (a different num_ctx makes Ollama reload);
        // cold models outside the pool are a last resort, because loading them can push pool models out.
        let pool_member = cfg
            .pool
            .enabled
            .then(|| cfg.pool.members.iter().find(|m| m.model == cand))
            .flatten();
        if cfg.pool.enabled
            && cfg.pool.protect
            && pool_member.is_none()
            && loaded_ctx.is_none()
            && !last
        {
            return Err(AttemptErr::Next(Fail::soft(format!("{model} is not in the warm pool and not loaded; skipped so pool models stay loaded"))));
        }
        let (min_ctx, max_ctx) = match pool_member {
            Some(pm) => (s.min_num_ctx.max(pm.num_ctx), s.max_num_ctx.max(pm.num_ctx)),
            None => (s.min_num_ctx, s.max_num_ctx),
        };
        let plan = ollama::plan_ctx(
            n.prompt_tokens,
            max_tokens,
            min_ctx,
            max_ctx,
            info.ctx_max,
            loaded_ctx,
        );
        if let (Some(pm), CtxPlan::Fit { num_ctx, .. }) = (pool_member, &plan) {
            if *num_ctx > pm.num_ctx && loaded_ctx.is_some_and(|c| c < *num_ctx) && !last {
                return Err(AttemptErr::Next(Fail::soft(format!(
                    "prompt needs a {num_ctx} window but warm {model} holds {}; skipped instead of reloading it", pm.num_ctx
                ))));
            }
        }
        let keep_alive = if pool_member.is_some() {
            cfg.pool.keep_alive.clone()
        } else {
            s.keep_alive.clone()
        };
        let (num_ctx, num_predict) = match plan {
            CtxPlan::Fit { num_ctx, num_predict } => (num_ctx, num_predict),
            CtxPlan::TooBig { need, limit } => {
                return Err(AttemptErr::Next(Fail::soft(format!(
                    "prompt needs about {need} tokens but {model} is limited to {limit} here (raise max_num_ctx or use a bigger-context model)"
                ))))
            }
        };
        let think = match s.ollama_think.as_str() {
            _ if !info.can("thinking") => None,
            "on" => Some(true),
            "off" => Some(false),
            _ => Some(job.wants_thinking),
        };
        // Load step with progress: needed when cold, or when the loaded window is too small for this prompt.
        if loaded_ctx != Some(num_ctx) {
            state.st(|st| {
                st.phase(
                    &job.id,
                    cand,
                    &format!("loading {model} (num_ctx {num_ctx})"),
                )
            });
            let gate = state.gate(&base);
            let label = format!("loading {model} into memory");
            let lock = with_heartbeat(
                tx,
                s.heartbeat_s,
                Duration::from_secs(s.load_timeout_s),
                &format!("waiting for another model load before {model}"),
                gate.lock_owned(),
            )
            .await?;
            let Some(_g) = lock else {
                return Err(AttemptErr::Next(Fail::soft(
                    "another model load did not finish in time",
                )));
            };
            let r = with_heartbeat(
                tx,
                s.heartbeat_s,
                Duration::from_secs(s.load_timeout_s),
                &label,
                ollama::preload(
                    &state.http,
                    &base,
                    model,
                    num_ctx,
                    &keep_alive,
                    Duration::from_secs(s.load_timeout_s),
                ),
            )
            .await?;
            match r {
                None => {
                    return Err(AttemptErr::Next(Fail::soft(format!(
                        "loading {model} took longer than {}s (load_timeout_s)",
                        s.load_timeout_s
                    ))))
                }
                Some(Err(e)) => return Err(AttemptErr::Next(Fail::soft(e))),
                Some(Ok(d)) => {
                    state.st(|st| st.loads += 1);
                    let _ = send(
                        tx,
                        Out::Ev(Ev::Status(format!("{model} loaded in {}s", d.as_secs()))),
                    )
                    .await;
                }
            }
        }
        let _ = fact;
        // NTI-28: never ask for more output than the provider accepts (the NEXUS runtime refuses > 4096).
        let num_predict = p
            .max_output_tokens
            .map_or(num_predict, |cap| num_predict.min(cap.max(1)));
        ol = Some((num_ctx, Some(num_predict), think, keep_alive));
    }
    state.st(|st| st.phase(&job.id, cand, "waiting for first token"));
    let opts = ol.as_ref().map(|(c, np, th, ka)| OllamaOpts {
        num_ctx: *c,
        num_predict: *np,
        keep_alive: ka,
        think: *th,
    });
    let first_limit = Duration::from_secs(s.first_token_timeout_s);
    let t0 = Instant::now();
    meter.sent = Some(t0);
    // Real token numbers matter where a call costs money.
    let count = p.format == Format::Openai
        && state
            .money(|l| l.price(cfg, cand))
            .is_some_and(|c| !c.is_free());
    let opened = with_heartbeat(
        tx,
        s.heartbeat_s,
        first_limit,
        &format!("{model} is reading the prompt"),
        async {
            match upstream::open(
                &state.http,
                &p,
                model,
                &job.body,
                opts,
                job.think_budget,
                count,
            )
            .await
            {
                // An older server that does not know the option: ask again without it and use the estimate.
                Err(f) if count && f.reason.contains("stream_options") => {
                    upstream::open(
                        &state.http,
                        &p,
                        model,
                        &job.body,
                        None,
                        job.think_budget,
                        false,
                    )
                    .await
                }
                r => r,
            }
        },
    )
    .await?;
    let mut up = match opened {
        None => {
            return Err(AttemptErr::Next(Fail::soft(format!(
                "no answer from {model} within {}s (first_token_timeout_s)",
                s.first_token_timeout_s
            ))))
        }
        Some(Err(f)) => {
            // The provider refused or was not reached: nothing was generated, nothing to pay.
            meter.billable = false;
            return Err(AttemptErr::Next(f));
        }
        Some(Ok(u)) => u,
    };
    // Buffer until the first real content so an empty or broken answer can still fall back (9router emptyFailover).
    // With tool-call rescue on, an answer that starts like JSON is held to the end so it can become a real call.
    let offered = if s.rescue_text_tool_calls && n.tools {
        translate::offered_tools(&job.body)
    } else {
        Vec::new()
    };
    let mut held: Vec<Ev> = Vec::new();
    let mut committed = false;
    let Meter { col, first_ms, .. } = meter;
    let mut done_seen = false;
    loop {
        let limit = if committed {
            Duration::from_secs(s.stall_timeout_s)
        } else {
            first_limit.saturating_sub(t0.elapsed())
        };
        let label = if committed {
            format!("{model} paused")
        } else {
            format!("{model} is thinking")
        };
        let next = with_heartbeat(tx, s.heartbeat_s, limit, &label, up.next()).await?;
        let batch = match next {
            None => {
                let e = if committed {
                    format!(
                        "{model} stalled for {}s (stall_timeout_s)",
                        s.stall_timeout_s
                    )
                } else {
                    format!("no answer from {model} within {}s", s.first_token_timeout_s)
                };
                return Err(if committed {
                    AttemptErr::Committed(e)
                } else {
                    AttemptErr::Next(Fail::soft(e))
                });
            }
            Some(None) => break,
            Some(Some(Err(e))) => {
                return Err(if committed {
                    AttemptErr::Committed(e)
                } else {
                    AttemptErr::Next(Fail::soft(e))
                })
            }
            Some(Some(Ok(b))) => b,
        };
        for ev in batch {
            col.push(&ev);
            if first_ms.is_none() && (col.has_content() || !col.reasoning.is_empty()) {
                *first_ms = Some(t0.elapsed().as_secs_f64() * 1000.0);
            }
            if matches!(ev, Ev::Done { ref finish, .. } if !finish.is_empty()) {
                done_seen = true;
            }
            if committed {
                if !send(tx, Out::Ev(ev)).await {
                    return Err(AttemptErr::ClientGone);
                }
            } else {
                held.push(ev);
                let looks_json = !offered.is_empty() && col.tools.is_empty() && {
                    let t = col.text.trim_start();
                    t.starts_with('{') || t.starts_with("```")
                };
                if col.has_content() && !looks_json {
                    committed = true;
                    state.st(|st| st.phase(&job.id, cand, "streaming"));
                    for h in held.drain(..) {
                        if !send(tx, Out::Ev(h)).await {
                            return Err(AttemptErr::ClientGone);
                        }
                    }
                }
            }
        }
        if done_seen {
            break;
        }
    }
    // The token numbers follow in a frame of their own. The client has its whole answer; wait for them only briefly.
    if count && col.completion_tokens == 0 {
        if let Ok(Some(Ok(batch))) = tokio::time::timeout(Duration::from_secs(3), up.next()).await {
            batch
                .iter()
                .filter(|e| matches!(e, Ev::Done { .. }))
                .for_each(|e| col.push(e));
        }
    }
    if !committed && col.tools.is_empty() && !offered.is_empty() {
        if let Some((name, args)) = translate::rescue_tool_call(&col.text, &offered) {
            state.st(|st| {
                st.phase(
                    &job.id,
                    cand,
                    &format!("rescued a text tool call to {name}"),
                )
            });
            let evs = [
                Ev::ToolStart {
                    index: 0,
                    id: translate::rand_id("call_"),
                    name,
                },
                Ev::ToolArgs {
                    index: 0,
                    delta: args,
                },
                Ev::Done {
                    finish: "tool_calls".into(),
                    prompt_tokens: Some(col.prompt_tokens),
                    completion_tokens: Some(col.completion_tokens),
                },
            ];
            for e in evs {
                if !send(tx, Out::Ev(e)).await {
                    return Err(AttemptErr::ClientGone);
                }
            }
            return Ok((col.prompt_tokens, col.completion_tokens));
        }
    }
    if !committed && col.has_content() {
        // Held JSON-looking text that was not a tool call: deliver it as it is.
        for h in held.drain(..) {
            if !send(tx, Out::Ev(h)).await {
                return Err(AttemptErr::ClientGone);
            }
        }
        committed = true;
    }
    if !committed {
        // Finished with no text and no tool call: an empty answer. Fall back unless this is the last member.
        if !last {
            return Err(AttemptErr::Next(Fail::soft(format!(
                "{model} returned an empty answer"
            ))));
        }
        for h in held.drain(..) {
            let _ = send(tx, Out::Ev(h)).await;
        }
    }
    if !done_seen {
        let _ = send(
            tx,
            Out::Ev(Ev::Done {
                finish: if col.tools.is_empty() {
                    "stop".into()
                } else {
                    "tool_calls".into()
                },
                prompt_tokens: None,
                completion_tokens: None,
            }),
        )
        .await;
    }
    Ok((col.prompt_tokens, col.completion_tokens))
}

/// Fusion (9router port): panel answers without tools, then a judge writes one answer. Local Ollama panel members
/// run one after another (parallel loads of different models evict each other on one GPU); cloud members run together.
async fn fusion(
    state: Arc<AppState>,
    job: Job,
    combo: Combo,
    order: Vec<String>,
    tx: mpsc::Sender<Out>,
) {
    let cfg = state.cfg();
    let mut panel_body = job.body.clone();
    if let Some(o) = panel_body.as_object_mut() {
        o.remove("tools");
        o.remove("tool_choice");
    }
    let n = strategy::needs(&panel_body, ollama::estimate_tokens(&panel_body), false);
    let mut answers: Vec<(String, String)> = Vec::new();
    let (local, cloud): (Vec<String>, Vec<String>) = order.iter().cloned().partition(|m| {
        cfg.provider(split_model(m).0)
            .is_some_and(|p| p.format == Format::Ollama)
    });
    let run_one = |m: String| {
        let state = state.clone();
        let cfg = cfg.clone();
        let body = panel_body.clone();
        let n = n.clone();
        let tx = tx.clone();
        let id = job.id.clone();
        let client = job.client.clone();
        async move {
            let (ptx, mut prx) = mpsc::channel::<Out>(256);
            let pj = Job {
                id,
                body,
                wants_thinking: false,
                session: None,
                think_budget: job.think_budget,
                client,
            };
            let fwd = tokio::spawn(async move {
                let mut c = Collected::default();
                while let Some(o) = prx.recv().await {
                    match o {
                        Out::Ev(Ev::Status(s)) => {
                            let _ = tx
                                .send(Out::Ev(Ev::Status(format!("fusion panel: {s}"))))
                                .await;
                        }
                        Out::Ev(e) => c.push(&e),
                        Out::Fail(_) => {}
                    }
                }
                c
            });
            let r = attempt(&state, &cfg, &pj, &m, &n, None, &ptx, true).await;
            drop(ptx);
            let c = fwd.await.unwrap_or_default();
            (
                m,
                r.is_ok().then_some(c.text).filter(|t| !t.trim().is_empty()),
            )
        }
    };
    for m in local {
        if let (m, Some(t)) = run_one(m).await {
            answers.push((m, t));
        }
    }
    let cloud_res = futures_util::future::join_all(cloud.into_iter().map(run_one)).await;
    answers.extend(cloud_res.into_iter().filter_map(|(m, t)| t.map(|t| (m, t))));
    state.st(|st| {
        st.route(
            &job.id,
            &format!("fusion: {} of {} panel answers", answers.len(), order.len()),
        )
    });
    if answers.is_empty() {
        state.st(|st| st.finish(&job.id, false, 0, 0, "all fusion panel models failed"));
        let _ = send(&tx, Out::Fail("all fusion panel models failed".into())).await;
        return;
    }
    let judge = combo.judge.clone().unwrap_or_else(|| order[0].clone());
    let mut body = job.body.clone();
    if answers.len() > 1 {
        let panel = answers
            .iter()
            .enumerate()
            .map(|(i, (_, t))| format!("[Source {}]\n{t}", i + 1))
            .collect::<Vec<_>>()
            .join("\n\n");
        let prompt = format!(
            "You are the JUDGE in a model-fusion panel. {} expert models answered the user's latest request; their answers are below, anonymised.\n\
             Do not mention the panel or the sources. First weigh consensus, contradictions, partial coverage, unique insights and blind spots; \
             then write the single best final answer to the user's original request.\n\n=== PANEL ===\n{panel}\n=== END PANEL ===",
            answers.len()
        );
        if let Some(a) = body.get_mut("messages").and_then(Value::as_array_mut) {
            a.push(json!({"role":"user","content":prompt}));
        }
    }
    let job2 = Job {
        id: job.id.clone(),
        body,
        wants_thinking: job.wants_thinking,
        session: None,
        think_budget: job.think_budget,
        client: job.client.clone(),
    };
    let n2 = strategy::needs(
        &job2.body,
        ollama::estimate_tokens(&job2.body),
        job2.wants_thinking,
    );
    match attempt(&state, &cfg, &job2, &judge, &n2, None, &tx, true).await {
        Ok((a, b)) => state.st(|st| st.finish(&job.id, true, a, b, "done (fusion)")),
        Err(AttemptErr::ClientGone) => {
            state.st(|st| st.finish(&job.id, false, 0, 0, "client disconnected"))
        }
        Err(AttemptErr::Committed(e)) | Err(AttemptErr::Next(Fail { reason: e, .. })) => {
            state.st(|st| st.finish(&job.id, false, 0, 0, &format!("judge failed: {e}")));
            let _ = send(&tx, Out::Fail(format!("fusion judge {judge} failed: {e}"))).await;
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// handlers
// ---------------------------------------------------------------------------------------------------------------

fn session_of(h: &HeaderMap, body: &Value) -> Option<String> {
    let v = ["x-session-id", "x-claude-code-session-id", "session_id"]
        .iter()
        .find_map(|k| h.get(*k).and_then(|v| v.to_str().ok()).map(str::to_string))
        .or_else(|| {
            body.pointer("/metadata/user_id")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .or_else(|| body.get("user").and_then(Value::as_str).map(str::to_string))?;
    Some(v.chars().filter(|c| !c.is_control()).take(128).collect())
}

async fn run(state: Arc<AppState>, api: ClientApi, headers: HeaderMap, raw: Value) -> Response {
    let app = match client_auth(&headers, &state.cfg()) {
        Ok(a) => a,
        Err(r) => return *r,
    };
    if !raw.is_object() || raw.get("messages").and_then(Value::as_array).is_none() {
        return err(
            StatusCode::BAD_REQUEST,
            api,
            "request needs a messages array",
        );
    }
    let requested = raw
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if requested.is_empty() || requested.len() > 256 {
        return err(
            StatusCode::BAD_REQUEST,
            api,
            "request needs a model name (a combo, provider/model, or an alias)",
        );
    }
    if let Err((code, why)) = app_limits(&state, &app, &requested) {
        return err(code, api, &why);
    }
    let (body, wants_thinking) = match api {
        ClientApi::Anthropic => translate::anthropic_to_internal(&raw),
        ClientApi::Openai => (raw.clone(), translate::openai_wants_thinking(&raw)),
    };
    // BML-11: the client's thinking budget, for a NEXUS runtime upstream.
    let think_budget = match api {
        ClientApi::Anthropic => translate::anthropic_think_budget(&raw),
        ClientApi::Openai => match translate::openai_think_budget(&raw) {
            Ok(n) => n,
            Err(e) => return err(StatusCode::BAD_REQUEST, api, &e),
        },
    };
    let stream = body.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let id = translate::rand_id("r9_");
    state.st(|st| {
        st.begin(
            &id,
            if api == ClientApi::Anthropic {
                "anthropic"
            } else {
                "openai"
            },
            &requested,
        )
    });
    let job = Job {
        id: id.clone(),
        session: session_of(&headers, &raw),
        body,
        wants_thinking,
        think_budget,
        client: app.map(|a| a.name),
    };
    let (tx, mut rx) = mpsc::channel::<Out>(256);
    tokio::spawn(dispatch(state.clone(), job, tx));

    if stream {
        // Headers and the opening frame go out at once: the client sees a live answer and heartbeats while a model
        // loads, instead of 9router's silent wait that ended in a 60 s abort.
        let (btx, brx) = mpsc::channel::<Bytes>(256);
        let model = requested.clone();
        tokio::spawn(async move {
            let mut enc = SseEncoder::new(api, &model);
            if btx.send(Bytes::from(enc.start())).await.is_err() {
                return;
            }
            while let Some(o) = rx.recv().await {
                let s = match o {
                    Out::Ev(e) => enc.encode(&e),
                    Out::Fail(m) => enc.error(&m),
                };
                if !s.is_empty() && btx.send(Bytes::from(s)).await.is_err() {
                    return; // client gone: dropping rx stops the dispatcher at its next send
                }
            }
            if !enc.finished {
                let _ = btx
                    .send(Bytes::from(enc.error("router stopped without an answer")))
                    .await;
            }
        });
        let body_stream = futures_util::stream::unfold(brx, |mut r| async move {
            r.recv().await.map(|b| (Ok::<Bytes, std::io::Error>(b), r))
        });
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-cache")
            .header("x-accel-buffering", "no")
            .header("x-router9-request-id", id)
            .body(Body::from_stream(body_stream))
            .unwrap_or_else(|_| {
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    api,
                    "response build failed",
                )
            });
    }
    let mut col = Collected::default();
    let mut fail = None;
    while let Some(o) = rx.recv().await {
        match o {
            Out::Ev(e) => col.push(&e),
            Out::Fail(m) => fail = Some(m),
        }
    }
    if let Some(m) = fail {
        if !col.has_content() {
            return err(StatusCode::SERVICE_UNAVAILABLE, api, &m);
        }
    }
    let v = match api {
        ClientApi::Anthropic => col.to_anthropic(&requested),
        ClientApi::Openai => col.to_openai(&requested),
    };
    ([("x-router9-request-id", id)], Json(v)).into_response()
}

/// `NTI-28`: `POST /v1/responses`. Translates the Responses request (responses.rs), runs it through the same
/// dispatcher as the chat routes and answers as Responses SSE events or one Responses object.
/// SECURITY: same client auth and body limit as the other client routes; translation caps items and tools.
async fn responses_api(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(raw): Json<Value>,
) -> Response {
    let api = ClientApi::Openai; // error bodies: the Responses API uses the same {"error":{...}} shape
    let app = match client_auth(&headers, &state.cfg()) {
        Ok(a) => a,
        Err(r) => return *r,
    };
    let requested = raw
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if requested.is_empty() || requested.len() > 256 {
        return err(
            StatusCode::BAD_REQUEST,
            api,
            "request needs a model name (a combo, provider/model, or an alias)",
        );
    }
    if let Err((code, why)) = app_limits(&state, &app, &requested) {
        return err(code, api, &why);
    }
    let (body, dropped) = match crate::responses::responses_to_internal(&raw) {
        Ok(t) => t,
        Err(e) => return err(StatusCode::BAD_REQUEST, api, &e),
    };
    // BML-11: the Responses API names an effort, not a number, so only NEXUS's own field counts here.
    let think_budget = match translate::openai_think_budget(&raw) {
        Ok(n) => n,
        Err(e) => return err(StatusCode::BAD_REQUEST, api, &e),
    };
    let stream = body.get("stream").and_then(Value::as_bool).unwrap_or(false);
    let id = translate::rand_id("r9_");
    state.st(|st| st.begin(&id, "responses", &requested));
    if !dropped.is_empty() {
        let note = format!(
            "tools the router cannot run were left out: {}",
            dropped.join(", ")
        );
        state.st(|st| st.phase(&id, &requested, &note));
    }
    let job = Job {
        id: id.clone(),
        session: session_of(&headers, &raw),
        body,
        wants_thinking: false,
        think_budget,
        client: app.map(|a| a.name),
    };
    let (tx, mut rx) = mpsc::channel::<Out>(256);
    tokio::spawn(dispatch(state.clone(), job, tx));
    if stream {
        let (btx, brx) = mpsc::channel::<Bytes>(256);
        let model = requested.clone();
        tokio::spawn(async move {
            let mut enc = crate::responses::ResponsesEncoder::new(&model);
            if btx.send(Bytes::from(enc.start())).await.is_err() {
                return;
            }
            while let Some(o) = rx.recv().await {
                let s = match o {
                    Out::Ev(e) => enc.encode(&e),
                    Out::Fail(m) => enc.error(&m),
                };
                if !s.is_empty() && btx.send(Bytes::from(s)).await.is_err() {
                    return;
                }
            }
            if !enc.finished {
                let _ = btx
                    .send(Bytes::from(enc.error("router stopped without an answer")))
                    .await;
            }
        });
        let body_stream = futures_util::stream::unfold(brx, |mut r| async move {
            r.recv().await.map(|b| (Ok::<Bytes, std::io::Error>(b), r))
        });
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-cache")
            .header("x-accel-buffering", "no")
            .header("x-router9-request-id", id)
            .body(Body::from_stream(body_stream))
            .unwrap_or_else(|_| {
                err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    api,
                    "response build failed",
                )
            });
    }
    let mut col = Collected::default();
    let mut fail = None;
    while let Some(o) = rx.recv().await {
        match o {
            Out::Ev(e) => col.push(&e),
            Out::Fail(m) => fail = Some(m),
        }
    }
    if let Some(m) = fail {
        if !col.has_content() {
            return err(StatusCode::SERVICE_UNAVAILABLE, api, &m);
        }
    }
    (
        [("x-router9-request-id", id)],
        Json(crate::responses::collected_to_response(&col, &requested)),
    )
        .into_response()
}

/// `NTI-99`: `POST /v1beta/models/{model}:{method}` (Gemini API). Translates the request (gemini.rs), runs it through
/// the same dispatcher as the other client routes and answers as Gemini SSE chunks, one response object, or a token
/// estimate for `:countTokens`.
/// SECURITY: same client auth (key in `x-goog-api-key`, `x-api-key` or `Authorization: Bearer`) and body limit as the
/// other client routes; the path is checked (allow-listed model characters, three known methods) and the body must be
/// a JSON object; translation caps contents, parts, tools and text (CWE-20, CWE-400). Errors use the Gemini error shape
/// with short messages (CWE-209).
async fn gemini_api(
    State(state): State<Arc<AppState>>,
    Path(rest): Path<String>,
    headers: HeaderMap,
    raw: Bytes,
) -> Response {
    use crate::gemini::{self, Method};
    let gerr = |code: StatusCode, msg: &str| {
        (code, Json(gemini::error_body(code.as_u16(), msg))).into_response()
    };
    let Ok(app) = client_auth(&headers, &state.cfg()) else {
        return gerr(StatusCode::UNAUTHORIZED, "missing or wrong router key");
    };
    let (model, method) = match gemini::parse_target(&rest) {
        Ok(t) => t,
        Err(e) => return gerr(StatusCode::NOT_FOUND, &e),
    };
    if let Err((code, why)) = app_limits(&state, &app, &model) {
        return gerr(code, &why);
    }
    let raw: Value = match serde_json::from_slice(&raw) {
        Ok(v @ Value::Object(_)) => v,
        _ => {
            return gerr(
                StatusCode::BAD_REQUEST,
                "request body must be a JSON object",
            )
        }
    };
    let stream = method == Method::Stream;
    let t = match gemini::gemini_to_internal(&model, &raw, stream) {
        Ok(t) => t,
        Err(e) => return gerr(StatusCode::BAD_REQUEST, &e),
    };
    if method == Method::CountTokens {
        // The same estimate the router uses to size the context window.
        return Json(json!({"totalTokens": ollama::estimate_tokens(&t.body)})).into_response();
    }
    let id = translate::rand_id("r9_");
    state.st(|st| st.begin(&id, "gemini", &model));
    if !t.dropped.is_empty() {
        let note = format!(
            "parts and tools the router cannot use were left out: {}",
            t.dropped.join(", ")
        );
        state.st(|st| st.phase(&id, &model, &note));
    }
    let include_thoughts = t.include_thoughts;
    let job = Job {
        id: id.clone(),
        session: session_of(&headers, &raw),
        body: t.body,
        wants_thinking: include_thoughts,
        think_budget: t.think_budget,
        client: app.map(|a| a.name),
    };
    let (tx, mut rx) = mpsc::channel::<Out>(256);
    tokio::spawn(dispatch(state.clone(), job, tx));
    if stream {
        let (btx, brx) = mpsc::channel::<Bytes>(256);
        let m = model.clone();
        tokio::spawn(async move {
            let mut enc = gemini::GeminiEncoder::new(&m, include_thoughts);
            while let Some(o) = rx.recv().await {
                let s = match o {
                    Out::Ev(e) => enc.encode(&e),
                    // A failure after the answer finished changes nothing the client already has.
                    Out::Fail(_) if enc.finished => String::new(),
                    Out::Fail(msg) => enc.error(&msg),
                };
                if !s.is_empty() && btx.send(Bytes::from(s)).await.is_err() {
                    return; // client gone: dropping rx stops the dispatcher at its next send
                }
            }
            if !enc.finished {
                let _ = btx
                    .send(Bytes::from(enc.error("router stopped without an answer")))
                    .await;
            }
        });
        let body_stream = futures_util::stream::unfold(brx, |mut r| async move {
            r.recv().await.map(|b| (Ok::<Bytes, std::io::Error>(b), r))
        });
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream")
            .header(header::CACHE_CONTROL, "no-cache")
            .header("x-accel-buffering", "no")
            .header("x-router9-request-id", id)
            .body(Body::from_stream(body_stream))
            .unwrap_or_else(|_| gerr(StatusCode::INTERNAL_SERVER_ERROR, "response build failed"));
    }
    let mut col = Collected::default();
    let mut fail = None;
    while let Some(o) = rx.recv().await {
        match o {
            Out::Ev(e) => col.push(&e),
            Out::Fail(m) => fail = Some(m),
        }
    }
    if let Some(m) = fail {
        if !col.has_content() {
            return gerr(StatusCode::SERVICE_UNAVAILABLE, &m);
        }
    }
    (
        [("x-router9-request-id", id)],
        Json(gemini::collected_to_response(
            &col,
            &model,
            include_thoughts,
        )),
    )
        .into_response()
}

async fn chat_completions(
    State(s): State<Arc<AppState>>,
    h: HeaderMap,
    Json(b): Json<Value>,
) -> Response {
    run(s, ClientApi::Openai, h, b).await
}

async fn messages(State(s): State<Arc<AppState>>, h: HeaderMap, Json(b): Json<Value>) -> Response {
    run(s, ClientApi::Anthropic, h, b).await
}

async fn count_tokens(
    State(s): State<Arc<AppState>>,
    h: HeaderMap,
    Json(b): Json<Value>,
) -> Response {
    if let Err(r) = client_auth(&h, &s.cfg()) {
        return *r;
    }
    let (body, _) = translate::anthropic_to_internal(&b);
    Json(json!({"input_tokens": ollama::estimate_tokens(&body)})).into_response()
}

/// Lists combos and provider models with the context the router will really give them (not 9router's 262144).
async fn models(State(s): State<Arc<AppState>>, h: HeaderMap) -> Response {
    let cfg = s.cfg();
    let app = match client_auth(&h, &cfg) {
        Ok(a) => a,
        Err(r) => return *r,
    };
    let cap = cfg.settings.max_num_ctx;
    let mut data = Vec::new();
    for c in &cfg.combos {
        // The largest prompt any member can take (a bigger prompt falls back to a bigger member). Ollama members
        // report min(trained length, max_num_ctx); other members are assumed to take the cap. Honest numbers let
        // agents (Hermes, Claude Code) compact in time instead of being cut silently (9router reported 262144).
        let mut best = 0u32;
        for m in &c.models {
            let (pid, model) = split_model(m.model());
            let ctx = match cfg.provider(pid) {
                Some(p) if p.format == Format::Ollama => {
                    model_info(&s, p.base_url.trim_end_matches('/'), model)
                        .await
                        .and_then(|i| i.ctx_max)
                        .map_or(cap, |c| c.min(cap))
                }
                _ => cap,
            };
            best = best.max(ctx);
        }
        data.push(json!({"id":c.name,"object":"model","owned_by":"combo","strategy":c.strategy,"context_length":best,"members":c.models.iter().map(Member::model).collect::<Vec<_>>()}));
    }
    for p in cfg
        .providers
        .iter()
        .filter(|p| p.enabled && p.format == Format::Ollama)
    {
        let base = p.base_url.trim_end_matches('/');
        let tags = async {
            let r = s
                .http
                .get(format!("{base}/api/tags"))
                .timeout(Duration::from_secs(5))
                .send()
                .await
                .ok()?;
            r.json::<Value>().await.ok()
        }
        .await;
        for m in tags
            .and_then(|t| t.get("models").cloned())
            .and_then(|m| m.as_array().cloned())
            .unwrap_or_default()
        {
            let Some(name) = m.get("name").and_then(Value::as_str) else {
                continue;
            };
            if m.get("remote_host").is_some_and(|h| !h.is_null()) {
                continue; // cloud-only entry, no local weights
            }
            let info = model_info(&s, base, name).await.unwrap_or_default();
            let ctx = info.ctx_max.map_or(cap, |c| c.min(cap));
            data.push(json!({"id":format!("{}/{}", p.id, name),"object":"model","owned_by":p.id,"context_length":ctx,"capabilities":info.caps}));
        }
    }
    // An app sees only the models it may use (CWE-200).
    data.retain(|m| {
        app.as_ref()
            .is_none_or(|a| a.may_use(m["id"].as_str().unwrap_or("")))
    });
    Json(json!({"object":"list","data":data})).into_response()
}

async fn status(State(s): State<Arc<AppState>>, h: HeaderMap) -> Response {
    if let Err(r) = mgmt_auth(&h) {
        return *r;
    }
    let mut snap = s.st(|st| st.snapshot());
    let cfg = s.cfg();
    let mut loaded = Vec::new();
    for p in cfg
        .providers
        .iter()
        .filter(|p| p.enabled && p.format == Format::Ollama)
    {
        match ollama::ps(&s.http, p.base_url.trim_end_matches('/')).await {
            Ok(l) => loaded.extend(l.into_iter().map(|m| json!({"provider":p.id,"model":m.name,"context_length":m.context_length,"vram_bytes":m.size_vram}))),
            Err(e) => loaded.push(json!({"provider":p.id,"error":e})),
        }
    }
    snap["loaded"] = Value::Array(loaded);
    snap["settings"] = serde_json::to_value(cfg.clamped()).unwrap_or(Value::Null);
    Json(snap).into_response()
}

/// Spending per day, app and model, the limits and the known prices.
async fn spend_get(State(s): State<Arc<AppState>>, h: HeaderMap) -> Response {
    if let Err(r) = mgmt_auth(&h) {
        return *r;
    }
    let cfg = s.cfg();
    Json(s.money(|l| l.snapshot(&cfg))).into_response()
}

async fn config_get(State(s): State<Arc<AppState>>, h: HeaderMap) -> Response {
    if let Err(r) = mgmt_auth(&h) {
        return *r;
    }
    let cfg = s.cfg();
    // Which key env vars are set (true/false only; values never leave the process).
    let keys: HashMap<String, bool> = cfg
        .providers
        .iter()
        .filter_map(|p| p.key_env.clone())
        .map(|k| {
            let set = std::env::var(&k).map(|v| !v.is_empty()).unwrap_or(false);
            (k, set)
        })
        .collect();
    Json(json!({"config": cfg, "path": s.cfg_path.as_ref().map(|p| p.display().to_string()), "key_env_set": keys})).into_response()
}

async fn config_put(State(s): State<Arc<AppState>>, h: HeaderMap, body: String) -> Response {
    if let Err(r) = mgmt_auth(&h) {
        return *r;
    }
    let cfg = match Config::from_json(&body) {
        Ok(c) => c,
        Err(e) => return err(StatusCode::BAD_REQUEST, ClientApi::Openai, &e.0),
    };
    if let Err(e) = save_config(&s, cfg) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, ClientApi::Openai, &e);
    }
    s.keeper_wake.notify_one();
    Json(json!({"ok":true})).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_paths() {
        let cfg = Config::from_json(r#"{"combos":[{"name":"local","strategy":"fallback","models":["ollama-local/a"]}],"aliases":{"claude-*":"local"}}"#).unwrap();
        assert_eq!(resolve(&cfg, "local").unwrap().name, "local");
        assert_eq!(resolve(&cfg, "claude-sonnet-4-5").unwrap().name, "local");
        assert_eq!(
            resolve(&cfg, "ollama-local/x").unwrap().models[0].model(),
            "ollama-local/x"
        );
        assert_eq!(
            resolve(&cfg, "qwen3:8b").unwrap().models[0].model(),
            "ollama-local/qwen3:8b"
        );
        assert!(resolve(&cfg, "nope/x").is_none());
    }

    #[test]
    fn registry_is_valid_json_without_secrets() {
        let v: Value = serde_json::from_str(PROVIDER_REGISTRY).unwrap();
        let ps = v["providers"].as_array().unwrap();
        assert!(ps.len() > 50);
        for p in ps {
            crate::config::check_base_url(p["base_url"].as_str().unwrap())
                .or_else(|e| {
                    if p["id"] == "cloudflare-ai" {
                        Ok(())
                    } else {
                        Err(e)
                    }
                })
                .unwrap();
            if let Some(k) = p["key_env"].as_str() {
                assert!(k
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'));
            }
        }
    }

    #[test]
    fn origins() {
        assert!(localhost_origin("http://localhost:5173"));
        assert!(localhost_origin("tauri://localhost"));
        assert!(!localhost_origin("http://localhost.evil.com"));
        assert!(!localhost_origin("https://example.com"));
        assert!(!localhost_origin("http://localhost:x@evil.example"));
    }
}
