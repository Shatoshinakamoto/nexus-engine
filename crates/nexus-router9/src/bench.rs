//! File: crates/nexus-router9/src/bench.rs
//!
//! Security references in this file: CWE-400, CWE-367 (cited in the comments below).
//!
//! Purpose: the setup benchmark for local models (NEXUS addition to the 9router port). One run:
//!  1. tests every chosen local model alone on a fixed task suite with checkable answers (instruction following,
//!     arithmetic, code reading, JSON extraction, a real tool call, a needle in ~5k tokens), measuring load time,
//!     answer time and output speed, and says for each task whether the model COULD or COULDN'T complete it;
//!  2. plans a warm pool from this machine's memory and the scores (pool.rs) for the number of models asked for;
//!  3. loads the planned models together and checks they stay loaded while all answer at once (pool fit test);
//!  4. compares orchestrations on multi-part tasks: the lead model alone, the swarm (lead + warm helpers), and the
//!     smallest model alone, again with could / couldn't per task;
//!  5. writes a report (JSON) the 9router tab shows, with a recommended pool and swarm combo the person can apply.
//! Inputs: the person's run request (models, how many to keep loaded, context), local Ollama answers.
//! Outputs: progress, report JSON in memory and in `<config dir>/router9-bench/<time>.json`.
//! Security:
//!  - Loading models uses the GPU through Ollama. Owner rule (GPU work must never disrupt the display): a run needs
//!    `confirm_gpu: true` (the desktop asks the person in the approval dialog and says the screen may slow down),
//!    runs one model load at a time, every call has a timeout, and Stop ends the run between steps.
//!  - The task prompts are fixed in this file; no user text is sent. Answers are untrusted text: they are only
//!    compared against expected values and stored cut to 300 characters (CWE-400); no answer is executed.
//!  - The tool task uses a fake `write_file` tool the router never runs (nothing is written to disk).
//!  - One run at a time; the report file is written atomically next to the config (CWE-367).
//! Dependencies: serde_json, tokio, crate::orchestra / pool / ollama.

use crate::config::{Combo, Config, Format, Member, Strategy};
use crate::ollama;
use crate::orchestra::{self, call_collect, first_json_object, strip_think};
use crate::server::{err, mgmt_auth, split_model, AppState, Out};
use crate::translate::{self, ClientApi, Collected, Ev};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Most models one run tests.
const MAX_BENCH_MODELS: usize = 12;
/// NSR-42: most network models one benchmark asks (each task is a real request to the network gateway).
const MAX_BENCH_NETWORK: usize = 6;

/// Progress and the last report.
#[derive(Default, Clone, serde::Serialize)]
pub struct BenchState {
    pub running: bool,
    pub phase: String,
    pub done: usize,
    pub total: usize,
    pub started_unix: u64,
    pub log: Vec<String>,
    pub report: Option<Value>,
    pub error: Option<String>,
}

impl BenchState {
    /// Pass rate per model from the last report (feeds the planner).
    pub fn scores(&self) -> HashMap<String, f64> {
        let mut out = HashMap::new();
        if let Some(ms) = self
            .report
            .as_ref()
            .and_then(|r| r.get("models"))
            .and_then(Value::as_array)
        {
            for m in ms {
                if let (Some(name), Some(rate)) = (
                    m.get("model").and_then(Value::as_str),
                    m.get("pass_rate").and_then(Value::as_f64),
                ) {
                    out.insert(name.to_string(), rate);
                }
            }
        }
        out
    }

    /// Memory Ollama really used per model in the last report: model -> (num_ctx, bytes).
    pub fn measured(&self) -> HashMap<String, (u32, u64)> {
        let mut out = HashMap::new();
        if let Some(ms) = self
            .report
            .as_ref()
            .and_then(|r| r.get("models"))
            .and_then(Value::as_array)
        {
            for m in ms {
                let name = m.get("model").and_then(Value::as_str);
                let ctx = m
                    .get("num_ctx")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok());
                let bytes = m.get("measured_bytes").and_then(Value::as_u64);
                if let (Some(n), Some(c), Some(b)) = (name, ctx, bytes) {
                    out.insert(n.to_string(), (c, b));
                }
            }
        }
        out
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn log(s: &AppState, line: String) {
    let mut b = s.bench.lock().unwrap_or_else(|e| e.into_inner());
    b.log.push(crate::status::clean(&line));
    if b.log.len() > 300 {
        b.log.remove(0);
    }
}

fn set_phase(s: &AppState, phase: &str, done: usize, total: usize) {
    let mut b = s.bench.lock().unwrap_or_else(|e| e.into_inner());
    b.phase = phase.to_string();
    b.done = done;
    b.total = total;
}

fn stopped(s: &AppState) -> bool {
    s.bench_stop.load(Ordering::SeqCst)
}

// ---------------------------------------------------------------------------------------------------------------
// tasks
// ---------------------------------------------------------------------------------------------------------------

/// What a task checks.
#[derive(Clone)]
enum Check {
    Word(&'static str),
    Number(i64),
    HubbleJson,
    WriteHello,
}

#[derive(Clone)]
struct Task {
    id: &'static str,
    what: &'static str,
    body: Value,
    check: Check,
}

const FILLER: &[&str] = &[
    "The committee reviewed the quarterly logistics notes and agreed to revisit the shipping schedule next week.",
    "Several teams reported that the new scheduling board made planning meetings shorter and easier to follow.",
    "Maintenance crews replaced worn parts on the loading docks and logged the work in the facilities system.",
    "A short survey showed most staff preferred written summaries over long recorded video updates.",
    "The archive project moved older paper records into labelled boxes stored in the north wing basement.",
    "Visitors are asked to sign in at the front desk and wear their badges while inside the building.",
    "The cafeteria will try a new vegetarian menu on Thursdays for the rest of the season.",
    "Budget reviews will happen every second month, with notes shared on the internal wiki.",
];

fn filler(sentences: usize, seed: usize) -> String {
    (0..sentences)
        .map(|i| FILLER[(i * 5 + seed) % FILLER.len()])
        .collect::<Vec<_>>()
        .join(" ")
}

fn user(content: String) -> Value {
    json!({"stream": true, "temperature": 0, "max_tokens": 512, "messages": [{"role":"user","content": content}]})
}

fn single_tasks() -> Vec<Task> {
    let needle_doc = {
        let a = filler(130, 1);
        let b = filler(90, 3);
        format!("{a} The vault code is 7391. {b}")
    };
    let mut tool_body = user("Create a file named hello.txt whose content is exactly the word hi. Use the write_file tool.".into());
    tool_body["tools"] = json!([{"type":"function","function":{"name":"write_file","description":"Write text to a file","parameters":{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"]}}}]);
    vec![
        Task { id: "follow", what: "follow an exact instruction", body: user("Reply with exactly the word READY in capital letters and nothing else.".into()), check: Check::Word("READY") },
        Task { id: "math", what: "multi-step arithmetic", body: user("A shop has 17 boxes with 12 apples in each box. 9 apples are sold. How many apples are left? Answer with the number only.".into()), check: Check::Number(195) },
        Task {
            id: "code",
            what: "read code and give its output",
            body: user("What does this Python program print? Answer with the number only.\n\ndef f(xs):\n    return [x * x for x in xs if x % 2]\n\nprint(sum(f(range(7))))".into()),
            check: Check::Number(35),
        },
        Task {
            id: "json",
            what: "extract facts as JSON",
            body: user("Return only a JSON object with keys \"name\" and \"year\" for this sentence: The Hubble Space Telescope was launched in 1990.".into()),
            check: Check::HubbleJson,
        },
        Task { id: "tool", what: "call a tool correctly (agents need this)", body: tool_body, check: Check::WriteHello },
        Task {
            id: "long",
            what: "find one fact in ~5k tokens of text",
            body: user(format!("Read the notes below and answer the question at the end.\n\n{needle_doc}\n\nQuestion: What is the vault code? Answer with the number only.")),
            check: Check::Number(7391),
        },
    ]
}

fn orchestration_tasks() -> Vec<Task> {
    let report = |region: &str, n: i64, seed: usize| {
        format!(
            "REPORT {region}\n{} Incidents recorded this quarter in the {region} region: {n}. {}",
            filler(50, seed),
            filler(40, seed + 2)
        )
    };
    vec![
        Task {
            id: "reports",
            what: "combine facts from three long reports",
            body: user(format!(
                "Read the three regional reports below and give the total number of incidents recorded this quarter across all regions. Answer with the number only.\n\n{}\n\n{}\n\n{}",
                report("North", 14, 1),
                report("South", 23, 4),
                report("West", 8, 6)
            )),
            check: Check::Number(45),
        },
        Task {
            id: "plan-check",
            what: "solve and double-check a word problem",
            body: user("A train leaves at 09:40 and the trip takes 2 hours 35 minutes. A bus then takes 50 minutes. How many minutes after 09:40 does the person arrive? Check your work, then end with the number only.".into()),
            check: Check::Number(205),
        },
    ]
}

fn ints(t: &str) -> Vec<i64> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in t.chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_digit()
            || (ch == '-' && cur.is_empty())
            || (ch == ',' && cur.chars().any(|c| c.is_ascii_digit()))
        {
            cur.push(ch);
        } else {
            if let Ok(v) = cur.replace(',', "").parse::<i64>() {
                out.push(v);
            }
            cur.clear();
        }
    }
    out
}

/// Checks an answer. Returns (passed, reason).
fn verify(check: &Check, c: &Collected, offered: &[String]) -> (bool, String) {
    let text = strip_think(&c.text);
    match check {
        Check::Word(w) => {
            let t: String = text.chars().filter(|c| c.is_ascii_alphabetic()).collect();
            if t == *w {
                (true, "exact".into())
            } else {
                (false, format!("answered {:?}", cut(&text, 60)))
            }
        }
        Check::Number(n) => match ints(&text).last() {
            Some(v) if v == n => (true, "correct".into()),
            Some(v) => (false, format!("answered {v}, expected {n}")),
            None => (false, format!("no number in answer {:?}", cut(&text, 60))),
        },
        Check::HubbleJson => match first_json_object(&text) {
            Some(v) => {
                let name_ok = v
                    .get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.to_lowercase().contains("hubble"));
                let year_ok = v.get("year").is_some_and(|y| {
                    y.as_i64() == Some(1990) || y.as_str().map(str::trim) == Some("1990")
                });
                if name_ok && year_ok {
                    (true, "valid JSON with both facts".into())
                } else {
                    (
                        false,
                        format!("JSON had wrong values: {}", cut(&v.to_string(), 80)),
                    )
                }
            }
            None => (false, "no JSON object in answer".into()),
        },
        Check::WriteHello => {
            let ok_args = |args: &str| {
                serde_json::from_str::<Value>(args).ok().is_some_and(|a| {
                    a.get("path")
                        .and_then(Value::as_str)
                        .is_some_and(|p| p.trim().ends_with("hello.txt"))
                        && a.get("content").and_then(Value::as_str).map(str::trim) == Some("hi")
                })
            };
            if let Some(t) = c.tools.iter().find(|t| t.1 == "write_file") {
                return if ok_args(&t.2) {
                    (true, "real tool call".into())
                } else {
                    (
                        false,
                        format!("tool called with wrong arguments {}", cut(&t.2, 80)),
                    )
                };
            }
            match translate::rescue_tool_call(&c.text, offered) {
                Some((name, args)) if name == "write_file" && ok_args(&args) => (
                    true,
                    "tool call written as text (the router rescues it)".into(),
                ),
                _ => (false, "no tool call; answered in text".into()),
            }
        }
    }
}

fn cut(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Runs one task on one target (a model or a swarm), with a timeout. Returns a result row.
async fn run_task(
    s: &Arc<AppState>,
    cfg: &Config,
    target: &Target,
    t: &Task,
    timeout: Duration,
) -> Value {
    let t0 = Instant::now();
    let offered = translate::offered_tools(&t.body);
    let r = tokio::time::timeout(timeout, async {
        match target {
            Target::Model(m) => {
                call_collect(
                    s,
                    cfg,
                    &format!("bench_{}", t.id),
                    t.body.clone(),
                    m,
                    None,
                    None,
                )
                .await
            }
            Target::Swarm(combo) => run_swarm(s, combo, t.body.clone()).await,
        }
    })
    .await;
    let ms = t0.elapsed().as_millis() as u64;
    match r {
        Err(_) => {
            json!({"task": t.id, "what": t.what, "could": false, "reason": format!("no answer within {}s", timeout.as_secs()), "ms": ms})
        }
        Ok(Err(e)) => {
            json!({"task": t.id, "what": t.what, "could": false, "reason": cut(&e, 200), "ms": ms})
        }
        Ok(Ok(c)) => {
            let (ok, why) = verify(&t.check, &c, &offered);
            let secs = (ms as f64 / 1000.0).max(0.001);
            json!({"task": t.id, "what": t.what, "could": ok, "reason": why, "ms": ms,
                   "tokens_out": c.completion_tokens, "tokens_per_s": ((c.completion_tokens as f64 / secs) * 10.0).round() / 10.0,
                   "answer": cut(&strip_think(&c.text), 300)})
        }
    }
}

enum Target {
    Model(String),
    Swarm(Combo),
}

/// Runs a swarm combo on a body and collects the final answer (no client).
async fn run_swarm(s: &Arc<AppState>, combo: &Combo, body: Value) -> Result<Collected, String> {
    let (tx, mut rx) = mpsc::channel::<Out>(512);
    let order: Vec<String> = combo.models.iter().map(|m| m.model().to_string()).collect();
    let job = crate::server::Job {
        id: translate::rand_id("bench_swarm_"),
        body,
        wants_thinking: false,
        session: None,
        think_budget: None,
        client: None,
    };
    let h = tokio::spawn(orchestra::swarm(s.clone(), job, combo.clone(), order, tx));
    let mut c = Collected::default();
    let mut fail = None;
    let mut delegations = 0u64;
    while let Some(o) = rx.recv().await {
        match o {
            Out::Ev(Ev::Status(st)) if st.starts_with("swarm: lead asked") => delegations += 1,
            Out::Ev(e) => c.push(&e),
            Out::Fail(m) => fail = Some(m),
        }
    }
    let _ = h.await;
    c.reasoning = format!("{delegations}");
    match fail {
        Some(m) if !c.has_content() => Err(m),
        _ => Ok(c),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// the run
// ---------------------------------------------------------------------------------------------------------------

#[derive(serde::Deserialize, Clone)]
pub(crate) struct BenchReq {
    /// `provider/model` names to test (empty = installed local models, up to 12).
    #[serde(default)]
    pub models: Vec<String>,
    /// How many models to keep loaded together (0 = auto).
    #[serde(default)]
    pub target: usize,
    #[serde(default)]
    pub num_ctx: Option<u32>,
    /// Compare lead alone / swarm / smallest alone on multi-part tasks.
    #[serde(default = "yes")]
    pub orchestration: bool,
    /// Longest wait per task, seconds.
    #[serde(default = "default_task_timeout")]
    pub task_timeout_s: u64,
    /// SECURITY: the person confirmed that models will be loaded on their GPU (owner GPU rule).
    #[serde(default)]
    pub confirm_gpu: bool,
    #[serde(default)]
    pub vram_gb: Option<f64>,
    /// Plan with other programs' reclaimable file cache too (see `PoolCfg::use_cache`).
    #[serde(default)]
    pub use_cache: Option<bool>,
    /// NSR-42: `provider/model[#selector]` names on network providers to score with the same tasks. They are
    /// not loaded, unloaded or planned into the warm pool (they run on peers).
    #[serde(default)]
    pub network_models: Vec<String>,
}

fn yes() -> bool {
    true
}
fn default_task_timeout() -> u64 {
    300
}

pub(crate) async fn bench_get(State(s): State<Arc<AppState>>, h: HeaderMap) -> Response {
    if let Err(r) = mgmt_auth(&h) {
        return *r;
    }
    let b = s.bench.lock().unwrap_or_else(|e| e.into_inner()).clone();
    Json(b).into_response()
}

pub(crate) async fn bench_stop(State(s): State<Arc<AppState>>, h: HeaderMap) -> Response {
    if let Err(r) = mgmt_auth(&h) {
        return *r;
    }
    s.bench_stop.store(true, Ordering::SeqCst);
    Json(json!({"ok": true})).into_response()
}

pub(crate) async fn bench_start(
    State(s): State<Arc<AppState>>,
    h: HeaderMap,
    Json(req): Json<BenchReq>,
) -> Response {
    if let Err(r) = mgmt_auth(&h) {
        return *r;
    }
    if !req.confirm_gpu {
        return err(StatusCode::BAD_REQUEST, ClientApi::Openai, "the benchmark loads models (on the GPU when there is one); send confirm_gpu: true after the person agrees");
    }
    if !(30..=3600).contains(&req.task_timeout_s) || req.models.len() > MAX_BENCH_MODELS * 4 {
        return err(
            StatusCode::BAD_REQUEST,
            ClientApi::Openai,
            "task_timeout_s must be 30-3600",
        );
    }
    // NSR-42: network models must name an enabled network provider; at most MAX_BENCH_NETWORK of them.
    // SECURITY: names are checked against the saved config, so the benchmark cannot be pointed at any other host
    // (CWE-918), and the count is capped (CWE-400).
    if req.network_models.len() > MAX_BENCH_NETWORK {
        return err(
            StatusCode::BAD_REQUEST,
            ClientApi::Openai,
            "at most 6 network models per benchmark",
        );
    }
    {
        let cfg = s.cfg();
        for m in &req.network_models {
            let (pid, name) = split_model(m);
            let ok = !name.is_empty()
                && m.len() <= 300
                && !m.chars().any(char::is_control)
                && cfg.provider(pid).is_some_and(|p| p.enabled && p.network)
                && crate::p2p::resolve(name, None).is_ok();
            if !ok {
                return err(
                    StatusCode::BAD_REQUEST,
                    ClientApi::Openai,
                    "network_models must be provider/model on an enabled network provider",
                );
            }
        }
    }
    {
        let mut b = s.bench.lock().unwrap_or_else(|e| e.into_inner());
        if b.running {
            return err(
                StatusCode::CONFLICT,
                ClientApi::Openai,
                "a benchmark is already running",
            );
        }
        *b = BenchState {
            running: true,
            phase: "starting".into(),
            started_unix: now_unix(),
            report: b.report.take(),
            ..Default::default()
        };
    }
    s.bench_stop.store(false, Ordering::SeqCst);
    let st = s.clone();
    tokio::spawn(async move {
        let r = run_bench(&st, req).await;
        let mut b = st.bench.lock().unwrap_or_else(|e| e.into_inner());
        b.running = false;
        match r {
            Ok(rep) => {
                b.report = Some(rep);
                b.phase = "done".into();
            }
            Err(e) => {
                b.error = Some(crate::status::clean(&e));
                b.phase = "stopped".into();
            }
        }
    });
    Json(json!({"ok": true})).into_response()
}

/// Unloads every model on every enabled Ollama-format provider (clean start for load-time measurements).
async fn unload_all(s: &Arc<AppState>, cfg: &Config) {
    for p in cfg
        .providers
        .iter()
        .filter(|p| p.enabled && p.format == Format::Ollama)
    {
        let base = p.base_url.trim_end_matches('/');
        for m in ollama::ps(&s.http, base).await.unwrap_or_default() {
            let _ = ollama::unload(&s.http, base, &m.name).await;
        }
    }
}

async fn loaded_now(s: &Arc<AppState>, cfg: &Config) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    for p in cfg
        .providers
        .iter()
        .filter(|p| p.enabled && p.format == Format::Ollama)
    {
        for m in ollama::ps(&s.http, p.base_url.trim_end_matches('/'))
            .await
            .unwrap_or_default()
        {
            out.push((format!("{}/{}", p.id, m.name), m.size, m.size_vram));
        }
    }
    out
}

async fn run_bench(s: &Arc<AppState>, req: BenchReq) -> Result<Value, String> {
    let mut cfg = s.cfg();
    // The benchmark measures models as they are; pool protection would skip non-pool models.
    cfg.pool.protect = false;
    let timeout = Duration::from_secs(req.task_timeout_s);
    let num_ctx = req.num_ctx.unwrap_or(8192).clamp(2048, 131_072);
    // Long task needs ~6.5k tokens: make sure the window allows it.
    cfg.settings.min_num_ctx = cfg
        .settings
        .min_num_ctx
        .max(num_ctx)
        .min(cfg.settings.max_num_ctx.max(num_ctx));
    cfg.settings.max_num_ctx = cfg.settings.max_num_ctx.max(num_ctx);
    let started = now_unix();

    // 0. NSR-42: network models answer the same single tasks; nothing is loaded for them on this computer.
    let mut network_rows = Vec::new();
    for (ni, m) in req.network_models.iter().enumerate() {
        let tasks = single_tasks();
        let mut rows = Vec::new();
        for (ti, t) in tasks.iter().enumerate() {
            if stopped(s) {
                return Err("stopped by the person".into());
            }
            set_phase(
                s,
                &format!("network {m}: {}", t.what),
                ni * tasks.len() + ti,
                req.network_models.len() * tasks.len(),
            );
            rows.push(run_task(s, &cfg, &Target::Model(m.clone()), t, timeout).await);
        }
        let passed = rows.iter().filter(|r| r["could"] == true).count();
        let avg_ms =
            rows.iter().filter_map(|r| r["ms"].as_u64()).sum::<u64>() / rows.len().max(1) as u64;
        log(s, format!("network {m}: {passed}/{} tasks", rows.len()));
        network_rows.push(json!({
            "model": m, "network": true, "passed": passed, "of": rows.len(),
            "pass_rate": passed as f64 / rows.len().max(1) as f64, "avg_ms": avg_ms, "tasks": rows,
        }));
    }

    // 1. inventory
    set_phase(s, "finding local models", 0, 1);
    let (mut cards, notes) = orchestra::local_cards(s, &cfg).await;
    if !req.models.is_empty() {
        cards.retain(|c| req.models.contains(&c.model));
    }
    cards.sort_by(|a, b| {
        a.params_b()
            .partial_cmp(&b.params_b())
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    cards.truncate(MAX_BENCH_MODELS);
    if cards.is_empty() && !network_rows.is_empty() {
        // Network-only run: there is no local pool to plan.
        let report = json!({
            "schema": "nexus.router9.bench/v1",
            "started_unix": started, "finished_unix": now_unix(), "num_ctx": num_ctx,
            "models": [], "network_models": network_rows,
            "notes": [format!("no local models were tested {}", notes.join("; "))],
        });
        save_report(s, &report);
        set_phase(s, "done", 1, 1);
        return Ok(report);
    }
    if cards.is_empty() {
        return Err(format!("no local models to test {}", notes.join("; ")));
    }
    let host = crate::pool::probe_host();
    log(
        s,
        format!(
            "testing {} model(s) on {} CPUs, {:.1} GiB RAM free",
            cards.len(),
            host.cpus,
            host.ram_avail as f64 / crate::pool::GIB
        ),
    );

    // 2. each model alone
    let tasks = single_tasks();
    let total = cards.len() * tasks.len();
    let mut model_rows = Vec::new();
    unload_all(s, &cfg).await;
    for (mi, c) in cards.iter().enumerate() {
        if stopped(s) {
            return Err("stopped by the person".into());
        }
        let (pid, name) = split_model(&c.model);
        let base = cfg
            .provider(pid)
            .map(|p| p.base_url.trim_end_matches('/').to_string())
            .unwrap_or_default();
        set_phase(s, &format!("loading {name}"), mi * tasks.len(), total);
        let ctx = c.ctx_max.map(|m| m.min(num_ctx)).unwrap_or(num_ctx);
        let load = ollama::preload(
            &s.http,
            &base,
            name,
            ctx,
            "10m",
            Duration::from_secs(cfg.clamped().load_timeout_s),
        )
        .await;
        let load_ms = load.as_ref().ok().map(|d| d.as_millis() as u64);
        if let Err(e) = &load {
            log(s, format!("{name}: could not load: {e}"));
        }
        let measured = loaded_now(s, &cfg)
            .await
            .into_iter()
            .find(|l| ollama::same_model(split_model(&l.0).1, name));
        let mut rows = Vec::new();
        for (ti, t) in tasks.iter().enumerate() {
            if stopped(s) {
                return Err("stopped by the person".into());
            }
            set_phase(
                s,
                &format!("{name}: {}", t.what),
                mi * tasks.len() + ti,
                total,
            );
            let row = if load.is_err() {
                json!({"task": t.id, "what": t.what, "could": false, "reason": "model did not load"})
            } else {
                run_task(s, &cfg, &Target::Model(c.model.clone()), t, timeout).await
            };
            log(
                s,
                format!(
                    "{name} {}: {} ({})",
                    t.id,
                    if row["could"] == true {
                        "could"
                    } else {
                        "couldn't"
                    },
                    row["reason"].as_str().unwrap_or("")
                ),
            );
            rows.push(row);
        }
        let passed = rows.iter().filter(|r| r["could"] == true).count();
        let avg_ms =
            rows.iter().filter_map(|r| r["ms"].as_u64()).sum::<u64>() / rows.len().max(1) as u64;
        model_rows.push(json!({
            "model": c.model, "params_b": (c.params_b() * 100.0).round() / 100.0, "tags": c.tags, "file_bytes": c.file_bytes,
            "num_ctx": ctx, "load_ms": load_ms, "measured_bytes": measured.as_ref().map(|m| m.1), "gpu_bytes": measured.as_ref().map(|m| m.2),
            "est_bytes": c.est_bytes(ctx), "passed": passed, "of": rows.len(), "pass_rate": passed as f64 / rows.len().max(1) as f64,
            "avg_ms": avg_ms, "agent_ready": rows.iter().any(|r| r["task"] == "tool" && r["could"] == true) && rows.iter().any(|r| r["task"] == "long" && r["could"] == true),
            "tasks": rows,
        }));
        let _ = ollama::unload(&s.http, &base, name).await;
    }
    // Interim report so the planner sees the scores.
    s.bench.lock().unwrap_or_else(|e| e.into_inner()).report = Some(json!({"models": model_rows}));

    // 3. plan
    set_phase(s, "planning the warm pool", total, total);
    let preq = orchestra::PlanReq {
        target: req.target,
        num_ctx: Some(num_ctx),
        models: cards.iter().map(|c| c.model.clone()).collect(),
        vram_gb: req.vram_gb,
        use_cache: req.use_cache,
    };
    let (plan, _, _) = orchestra::make_plan(s, &cfg, &preq).await;
    log(s, format!("plan: {}", plan.why));

    // 4. pool fit test
    let mut pool_test = json!({"ran": false});
    if plan.achieved >= 1 && !stopped(s) {
        set_phase(s, "loading the planned models together", total, total);
        let loads_before = s.st(|st| st.loads);
        let mut load_rows = Vec::new();
        for m in &plan.members {
            let (pid, name) = split_model(&m.model);
            let base = cfg
                .provider(pid)
                .map(|p| p.base_url.trim_end_matches('/').to_string())
                .unwrap_or_default();
            let r = ollama::preload(
                &s.http,
                &base,
                name,
                m.num_ctx,
                "15m",
                Duration::from_secs(cfg.clamped().load_timeout_s),
            )
            .await;
            load_rows.push(json!({"model": m.model, "ok": r.is_ok(), "ms": r.as_ref().ok().map(|d| d.as_millis() as u64), "error": r.err()}));
        }
        let after_load = loaded_now(s, &cfg).await;
        let all_loaded = plan.members.iter().all(|m| {
            after_load.iter().any(|l| {
                l.0 == m.model || ollama::same_model(split_model(&l.0).1, split_model(&m.model).1)
            })
        });
        // Everyone answers at once: models must stay loaded (no reload, no eviction).
        set_phase(s, "all pool models answering at once", total, total);
        let follow = single_tasks().remove(0);
        let mut pcfg = cfg.clone();
        pcfg.pool.enabled = true;
        pcfg.pool.members = plan.to_members();
        let t0 = Instant::now();
        let futs = plan.members.iter().map(|m| {
            let pcfg = pcfg.clone();
            let follow = follow.clone();
            let model = m.model.clone();
            async move { run_task(s, &pcfg, &Target::Model(model), &follow, timeout).await }
        });
        let answers = futures_util::future::join_all(futs).await;
        let wall_ms = t0.elapsed().as_millis() as u64;
        let after = loaded_now(s, &cfg).await;
        let still = plan.members.iter().all(|m| {
            after
                .iter()
                .any(|l| ollama::same_model(split_model(&l.0).1, split_model(&m.model).1))
        });
        let reloads = s.st(|st| st.loads) - loads_before;
        // Every member must also have answered (right or wrong): an error means the setup did not work.
        let answered = answers.iter().all(|a| a.get("answer").is_some());
        let could = all_loaded && still && reloads == 0 && answered;
        pool_test = json!({
            "ran": true, "models": plan.achieved, "all_loaded": all_loaded, "stayed_loaded": still, "reloads": reloads,
            "concurrent_wall_ms": wall_ms, "answers": answers, "loads": load_rows,
            "measured_total_bytes": after.iter().map(|l| l.1).sum::<u64>(),
            "could": could,
            "verdict": if could { format!("could keep {} model(s) loaded and answering at once", plan.achieved) }
                       else if !all_loaded { "couldn't: Ollama did not keep all planned models loaded (raise OLLAMA_MAX_LOADED_MODELS or lower the count/context)".to_string() }
                       else if !answered { "couldn't: not every pool model answered (see answers)".to_string() }
                       else { "couldn't: a model was unloaded or reloaded while all answered".to_string() },
        });
        log(
            s,
            format!("pool test: {}", pool_test["verdict"].as_str().unwrap_or("")),
        );
    }

    // 5. orchestration A/B
    let mut orch = Vec::new();
    if req.orchestration && plan.achieved >= 2 && !stopped(s) {
        let lead = plan.members[0].model.clone();
        let smallest = plan
            .members
            .iter()
            .min_by(|a, b| {
                a.params_b
                    .partial_cmp(&b.params_b)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|m| m.model.clone())
            .unwrap_or_default();
        let combo = Combo {
            name: "bench-swarm".into(),
            strategy: Strategy::Swarm,
            models: plan
                .members
                .iter()
                .map(|m| Member::Tagged {
                    model: m.model.clone(),
                    tags: vec![m.role.clone()],
                })
                .collect(),
            sticky_limit: 1,
            smart: Default::default(),
            judge: None,
            swarm: Default::default(),
        };
        let mut pcfg = cfg.clone();
        pcfg.pool.enabled = true;
        pcfg.pool.members = plan.to_members();
        let setups: Vec<(String, Target)> = vec![
            (
                format!("lead alone ({})", split_model(&lead).1),
                Target::Model(lead.clone()),
            ),
            (
                format!(
                    "swarm ({} + {} helper(s))",
                    split_model(&lead).1,
                    plan.achieved - 1
                ),
                Target::Swarm(combo),
            ),
            (
                format!("smallest alone ({})", split_model(&smallest).1),
                Target::Model(smallest.clone()),
            ),
        ];
        let otasks = orchestration_tasks();
        for (name, target) in &setups {
            let mut rows = Vec::new();
            for t in &otasks {
                if stopped(s) {
                    break;
                }
                set_phase(
                    s,
                    &format!("orchestration: {name}: {}", t.what),
                    total,
                    total,
                );
                let row = run_task(s, &pcfg, target, t, timeout * 2).await;
                log(
                    s,
                    format!(
                        "{name} {}: {}",
                        t.id,
                        if row["could"] == true {
                            "could"
                        } else {
                            "couldn't"
                        }
                    ),
                );
                rows.push(row);
            }
            let passed = rows.iter().filter(|r| r["could"] == true).count();
            let ms: u64 = rows.iter().filter_map(|r| r["ms"].as_u64()).sum();
            orch.push(json!({"setup": name, "passed": passed, "of": rows.len(), "total_ms": ms, "tasks": rows}));
        }
    }

    // 6. recommendation
    let best_agent = model_rows
        .iter()
        .filter(|m| m["agent_ready"] == true)
        .max_by(|a, b| {
            a["pass_rate"]
                .as_f64()
                .partial_cmp(&b["pass_rate"].as_f64())
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .and_then(|m| m["model"].as_str())
        .map(str::to_string);
    let best_setup = orch
        .iter()
        .max_by(|a, b| {
            (
                a["passed"].as_u64(),
                std::cmp::Reverse(a["total_ms"].as_u64()),
            )
                .cmp(&(
                    b["passed"].as_u64(),
                    std::cmp::Reverse(b["total_ms"].as_u64()),
                ))
        })
        .and_then(|o| o["setup"].as_str())
        .map(str::to_string);
    let mut summary = Vec::new();
    for m in &model_rows {
        let could: Vec<&str> = m["tasks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|t| t["could"] == true)
            .filter_map(|t| t["task"].as_str())
            .collect();
        let couldnt: Vec<&str> = m["tasks"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|t| t["could"] != true)
            .filter_map(|t| t["task"].as_str())
            .collect();
        summary.push(format!(
            "{}: could {} | couldn't {}",
            m["model"].as_str().unwrap_or(""),
            if could.is_empty() {
                "none".into()
            } else {
                could.join(", ")
            },
            if couldnt.is_empty() {
                "none".into()
            } else {
                couldnt.join(", ")
            }
        ));
    }
    let report = json!({
        "schema": "nexus.router9.bench/v1",
        "started_unix": started, "finished_unix": now_unix(),
        "host": host, "num_ctx": num_ctx, "target": req.target,
        "models": model_rows, "network_models": network_rows, "plan": plan, "pool_test": pool_test, "orchestration": orch,
        "recommendation": {
            "agent_model": best_agent,
            "best_setup": best_setup,
            "pool": plan.members.iter().map(|m| json!({"model": m.model, "role": m.role, "num_ctx": m.num_ctx})).collect::<Vec<_>>(),
            "ollama_env": plan.ollama_env,
        },
        "summary": summary,
        "notes": notes,
    });
    // Leave the planned models loaded only if the person applies the plan; otherwise free memory.
    unload_all(s, &cfg).await;
    save_report(s, &report);
    set_phase(s, "done", total, total);
    Ok(report)
}

fn save_report(s: &AppState, report: &Value) {
    let Some(dir) = s
        .cfg_path
        .as_ref()
        .and_then(|p| p.parent())
        .map(|d| d.join("router9-bench"))
    else {
        return;
    };
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let file = dir.join(format!("{}.json", now_unix()));
    let tmp = file.with_extension("json.tmp");
    if std::fs::write(&tmp, serde_json::to_vec_pretty(report).unwrap_or_default()).is_ok() {
        let _ = std::fs::rename(&tmp, &file);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn col(text: &str) -> Collected {
        Collected {
            text: text.into(),
            ..Default::default()
        }
    }

    #[test]
    fn verifiers() {
        assert!(
            verify(
                &Check::Word("READY"),
                &col("<think>ok</think>\nREADY."),
                &[]
            )
            .0
        );
        assert!(!verify(&Check::Word("READY"), &col("Sure! READY"), &[]).0);
        assert!(verify(&Check::Number(195), &col("17*12=204, 204-9 = 195"), &[]).0);
        assert!(!verify(&Check::Number(195), &col("204"), &[]).0);
        assert!(
            verify(
                &Check::HubbleJson,
                &col("```json\n{\"name\": \"Hubble Space Telescope\", \"year\": 1990}\n```"),
                &[]
            )
            .0
        );
        let mut c = col("");
        c.tools.push((
            "c1".into(),
            "write_file".into(),
            r#"{"path":"hello.txt","content":"hi"}"#.into(),
        ));
        assert!(verify(&Check::WriteHello, &c, &["write_file".into()]).0);
        let t = col(r#"{"name":"write_file","arguments":{"path":"hello.txt","content":"hi"}}"#);
        assert!(verify(&Check::WriteHello, &t, &["write_file".into()]).0);
        assert!(
            !verify(
                &Check::WriteHello,
                &col("I wrote the file."),
                &["write_file".into()]
            )
            .0
        );
    }

    #[test]
    fn tasks_are_fixed_and_long_task_is_long() {
        let t = single_tasks();
        assert_eq!(t.len(), 6);
        let long = t.iter().find(|t| t.id == "long").unwrap();
        let toks = ollama::estimate_tokens(&long.body);
        assert!((4000..8000).contains(&toks), "{toks}");
        assert_eq!(ints("a 1,234 and -5 then 7"), vec![1234, -5, 7]);
    }
}
