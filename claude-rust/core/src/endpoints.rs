//! File: claude-rust/core/src/endpoints.rs
//!
//! Purpose: maps each allow-listed proxy and runtime action onto an HTTP method and a path on the loopback service.
//! Port of claude-ui `src/shared/endpoints.ts`; `tests/parity.rs` resolves the same actions and bodies with both
//! and compares the calls.
//! Inputs: an action name and an optional JSON body from the window (untrusted).
//! Outputs: `EndpointCall { method, path, body }` for the shell's own HTTP client.
//! Security:
//!  - Only names in the tables resolve; anything else is refused (CWE-749, deny by default).
//!  - Query values and path segments are encoded (encodeURIComponent / URLSearchParams rules) and capped at 512
//!    UTF-16 units, so the window cannot add path segments or query keys (CWE-74, CWE-22).
//!  - A peer id for removal must match the runtime's own pattern; separators are refused, not encoded (CWE-22).
//!  - The governor "what if" call forwards only its sample fields, so it cannot change stored settings without
//!    the confirmation `governorSet` needs (mass assignment, CWE-915, OWASP API3:2023).
//!  - The device-tuning dry run can never apply: `apply` is forced by the shell, not trusted from the window.
//!  - The base URL never comes from the window; the shell adds 127.0.0.1 and the configured port (CWE-918).
//!
//! Dependencies: serde_json, regex, crate::js.

use regex::Regex;
use serde_json::{json, Map, Value};
use std::sync::LazyLock;

use crate::js::{
    encode_uri_component_units, js_to_number, js_to_string, js_trim, units_lossy,
    url_search_params, utf16_prefix, utf16_units,
};

/// Which service an action belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    Proxy,
    Runtime,
}

/// One resolved HTTP call.
#[derive(Clone, Debug, PartialEq)]
pub struct EndpointCall {
    pub method: &'static str,
    pub path: String,
    pub body: Option<Value>,
}

impl EndpointCall {
    fn get(path: impl Into<String>) -> Self {
        EndpointCall {
            method: "GET",
            path: path.into(),
            body: None,
        }
    }

    fn post(path: impl Into<String>, body: Value) -> Self {
        EndpointCall {
            method: "POST",
            path: path.into(),
            body: Some(body),
        }
    }

    /// `{method, path, body?}` — the object the approval digest is taken over.
    pub fn to_value(&self) -> Value {
        let mut m = Map::new();
        m.insert("method".into(), Value::String(self.method.into()));
        m.insert("path".into(), Value::String(self.path.clone()));
        if let Some(b) = &self.body {
            m.insert("body".into(), b.clone());
        }
        Value::Object(m)
    }
}

/// Longest string accepted for a query value or path segment.
const MAX_PARAM: usize = 512;

/// Fields of a governor "what if" sample that cannot change stored settings.
pub const GOVERNOR_SAMPLE_KEYS: [&str; 6] = [
    "observed_cpu_pct",
    "observed_gpu_pct",
    "observed_ram_mb",
    "prompt",
    "turn_nonce",
    "connected_peer_count",
];

/// A runtime job id (`job_` + 24..48 lowercase hex digits: a nanosecond clock and an order counter, see nexus-runtime `jobs.rs`).
static JOB_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^job_[0-9a-f]{24,48}$").expect("static pattern"));

/// Desktop task ids: `task_` + 24 lowercase hex characters (runtime `desktop_tasks::valid_id`).
/// 1..32 telemetry topic names joined by commas (the runtime's own filter rule).
static TELEMETRY_TOPICS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9_.:-]{1,64}(,[a-z0-9_.:-]{1,64}){0,31}$").expect("static pattern"));

/// Path of a telemetry `/recent` page (runtime `telemetryRecent`, proxy `dbTelemetryRecent`); mirrors
/// `telemetryRecentPath` in claude-ui `src/shared/endpoints.ts`.
///
/// SECURITY: `topics` must match the runtime's own rule or be absent / null / "" (CWE-20, CWE-74); `after` is a
/// whole number 0..=2^53-1, anything else reads as 0. `base` is a fixed route path, never window input.
fn telemetry_recent_path(base: &str, o: &Map<String, Value>) -> Result<String, String> {
    let topics = match o.get("topics") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) if s.is_empty() => String::new(),
        Some(Value::String(s)) if TELEMETRY_TOPICS.is_match(s) => format!("topics={s}&"),
        Some(_) => return Err("Invalid topics".to_string()),
    };
    let after = o
        .get("after")
        .and_then(Value::as_f64)
        .filter(|f| f.fract() == 0.0 && (0.0..=9_007_199_254_740_991.0).contains(f))
        .unwrap_or(0.0) as u64;
    Ok(format!("{base}?{topics}after={after}"))
}

static TASK_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^task_[0-9a-f]{24}$").expect("static pattern"));

/// Ids of stored outputs: `out_` + 16 lowercase hex characters (runtime `media_output_registry::is_valid_output_id`).
static OUTPUT_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^out_[0-9a-f]{16}$").expect("static pattern"));

/// The key of a training row's source: a lineage hash or a peer's public key (`SOURCE_KEY` in endpoints.ts).
static SOURCE_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._:+/=-]{1,256}\z").expect("static pattern"));

static PEER_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]{1,64}$").expect("static pattern"));

static WF_JOB_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$").expect("static pattern"));

fn wf_job_id(o: &Map<String, Value>) -> Result<String, String> {
    let id = units_lossy(&param(o.get("job_id"), ""));
    if !WF_JOB_ID.is_match(&id) {
        return Err("Invalid job_id".to_string());
    }
    Ok(id)
}

/// `param()`: a string or number as trimmed text, at most 512 UTF-16 units (kept as code units, because a cut
/// can leave half a surrogate pair, which `encodeURIComponent` refuses), or the fallback.
fn param(value: Option<&Value>, fallback: &str) -> Vec<u16> {
    let text = match value {
        Some(Value::String(s)) => js_trim(s).to_string(),
        Some(Value::Number(_)) => js_trim(&js_to_string(value)).to_string(),
        _ => return utf16_units(fallback),
    };
    if text.is_empty() {
        return utf16_units(fallback);
    }
    let mut units = utf16_units(&text);
    // SECURITY: length cap stops oversized query strings from reaching the service (CWE-400).
    units.truncate(MAX_PARAM);
    units
}

/// `intParam()`: a bounded positive integer for limits and top-k values.
fn int_param(value: Option<&Value>, fallback: i64, max: i64) -> i64 {
    let n = js_to_number(value);
    if !n.is_finite() {
        return fallback;
    }
    (n.trunc().max(1.0).min(max as f64)) as i64
}

/// The body as an object, or an empty object for anything else.
fn obj(body: Option<&Value>) -> Map<String, Value> {
    match body {
        Some(Value::Object(m)) => m.clone(),
        _ => Map::new(),
    }
}

/// Copies only the allow-listed keys of `o` (CWE-20, CWE-915).
fn pick_keys(o: &Map<String, Value>, keys: &[&str]) -> Map<String, Value> {
    let mut picked = Map::new();
    for k in keys {
        if let Some(v) = o.get(*k) {
            picked.insert((*k).to_string(), v.clone());
        }
    }
    picked
}

/// Route of the LoRA jobs for other machines (LTS-8).
const LORA_ORDERS_PATH: &str = "/v1/nexus/training/orders";

/// One change to the LoRA jobs: the fixed `op`, then the allowed keys of the body.
fn lora_order(op: &str, o: &Map<String, Value>, keys: &[&str]) -> EndpointCall {
    let mut body = Map::new();
    body.insert("op".into(), Value::from(op));
    body.extend(pick_keys(o, keys));
    EndpointCall::post(LORA_ORDERS_PATH, Value::Object(body))
}

/// Most stores the runtime keeps (`MAX_STORES` in crates/nexus-runtime/src/nxdb_routes.rs).
const NXDB_MAX_STORES: usize = 64;

/// Body of `nxdbConfigSet`: the runtime's patch keys only; `stores`, when sent, must be a list of at most 64 objects,
/// each cut down to `name`, `path` and `model` (the same rule as nxdbConfigBody in claude-ui endpoints.ts).
///
/// # Errors
/// `"Invalid stores"` for any other `stores`.
///
/// # Security
/// Mass assignment is refused here and by the runtime's `deny_unknown_fields` (CWE-915); names, paths, models and the
/// budget are validated again by the runtime (CWE-20, CWE-22).
fn nxdb_config_body(o: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    let mut body = pick_keys(o, &["enabled", "auto_bound", "budget_tokens", "stores"]);
    if let Some(list) = body.get("stores") {
        let entries = match list {
            Value::Array(a) if a.len() <= NXDB_MAX_STORES && a.iter().all(Value::is_object) => a,
            _ => return Err("Invalid stores".to_string()),
        };
        let cut: Vec<Value> = entries
            .iter()
            .filter_map(Value::as_object)
            .map(|e| Value::Object(pick_keys(e, &["name", "path", "model"])))
            .collect();
        body.insert("stores".into(), Value::Array(cut));
    }
    Ok(body)
}

/// The path that reads a media turn, or one of its jobs (the same rule as mediaTurnPath in claude-ui endpoints.ts).
///
/// # Errors
/// `"Invalid turn"` or `"Invalid number"`.
///
/// # Security
/// The turn has the runtime's own id shape, so nothing here can add another query field (CWE-20, CWE-74).
fn media_turn_path(o: &Map<String, Value>) -> Result<String, String> {
    let turn = o
        .get("turn")
        .and_then(Value::as_str)
        .filter(|t| (1..=64).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
        .ok_or("Invalid turn")?;
    let path = format!("/v1/nexus/jobs/media-turn?turn={turn}");
    let Some(n) = o.get("number") else {
        return Ok(path);
    };
    // JSON 3.0 is the whole number 3 in JavaScript, so it is here too.
    match n.as_f64() {
        Some(n) if n.fract() == 0.0 && (1.0..=64.0).contains(&n) => Ok(format!("{path}&number={n}")),
        _ => Err("Invalid number".to_string()),
    }
}

/// The path of one stored output (LTX-D2; the same rule as outputPath in claude-ui endpoints.ts).
///
/// # Errors
/// `"Invalid output"`.
///
/// # Security
/// Exactly the runtime's id shape, `out_` and 16 lower-case hex digits, so the path cannot leave the route (CWE-22).
fn output_path(o: &Map<String, Value>) -> Result<String, String> {
    o.get("output")
        .and_then(Value::as_str)
        .filter(|id| {
            id.strip_prefix("out_")
                .is_some_and(|h| h.len() == 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        })
        .map(|id| format!("/v1/nexus/production/outputs/{id}"))
        .ok_or_else(|| "Invalid output".to_string())
}

fn enc(units: &[u16]) -> Result<String, String> {
    encode_uri_component_units(units)
}

/// True when `action` is in the table (exact, case-sensitive).
pub fn has_action(table: Table, action: &str) -> bool {
    match table {
        Table::Proxy => crate::methods::PROXY_ACTIONS.contains(&action),
        Table::Runtime => crate::methods::RUNTIME_ACTIONS.contains(&action),
    }
}

fn proxy(action: &str, b: Option<&Value>) -> Result<EndpointCall, String> {
    let o = obj(b);
    Ok(match action {
        "health" => EndpointCall::get("/health"),
        "stateSummary" => EndpointCall::get("/nexus/state/summary"),
        "stateDetails" => EndpointCall::get("/nexus/state/details"),
        "statePrune" => EndpointCall::post("/nexus/state/prune", Value::Object(o)),
        "memoriesList" => {
            let mut pairs: Vec<(String, String)> = Vec::new();
            if o.contains_key("session_id") {
                pairs.push((
                    "session_id".into(),
                    units_lossy(&param(o.get("session_id"), "")),
                ));
            }
            pairs.push((
                "limit".into(),
                int_param(o.get("limit"), 50, 500).to_string(),
            ));
            let refs: Vec<(&str, &str)> = pairs
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            EndpointCall::get(format!("/nexus/memories?{}", url_search_params(&refs)))
        }
        "memoriesUpsert" => EndpointCall::post("/nexus/memories", Value::Object(o)),
        "memoriesDelete" => EndpointCall::post("/nexus/memories/delete", Value::Object(o)),
        "failuresList" => {
            if o.contains_key("session_id") {
                EndpointCall::get(format!(
                    "/nexus/failures?session_id={}",
                    enc(&param(o.get("session_id"), ""))?
                ))
            } else {
                EndpointCall::get("/nexus/failures")
            }
        }
        "failuresClear" => EndpointCall::post("/nexus/failures/clear", Value::Object(o)),
        "toolsList" => EndpointCall::get("/nexus/tools"),
        "toolsRoute" => {
            let q = enc(&param(o.get("q"), ""))?;
            EndpointCall::get(format!(
                "/nexus/tools/route?q={q}&top_k={}",
                int_param(o.get("top_k"), 5, 50)
            ))
        }
        "toolsExecute" => EndpointCall::post("/nexus/tools/execute", Value::Object(o)),
        "workflowsExecute" => EndpointCall::post("/nexus/workflows/execute", Value::Object(o)),
        "artifactsList" => EndpointCall::get(format!(
            "/nexus/artifacts?limit={}",
            int_param(o.get("limit"), 50, 500)
        )),
        "airlockQuery" => EndpointCall::post("/nexus/airlock/query", Value::Object(o)),
        "airlockIngest" => EndpointCall::post("/nexus/airlock/ingest", Value::Object(o)),
        "graphGet" => EndpointCall::get(format!(
            "/nexus/graph?session_id={}",
            enc(&param(o.get("session_id"), "default-session"))?
        )),
        "packerPreview" => EndpointCall::post("/nexus/packer/preview", Value::Object(o)),
        "decepticonStart" => EndpointCall::post("/v1/nexus/decepticon/session/start", Value::Object(o)),
        "decepticonApprove" => EndpointCall::post("/v1/nexus/decepticon/session/approve", Value::Object(o)),
        "decepticonReport" => {
            let raw = units_lossy(&param(o.get("session_id"), "invalid-session"));
            let ok = !raw.is_empty()
                && raw.len() <= 128
                && raw
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            let safe_id = if ok { raw.as_str() } else { "invalid-session" };
            EndpointCall::get(format!("/v1/nexus/decepticon/session/{safe_id}/report"))
        }
        "tags" => EndpointCall::get("/api/tags"),
        "ps" => EndpointCall::get("/api/ps"),
        "show" => EndpointCall::post("/api/show", Value::Object(o)),
        // LC-43: load only. SECURITY: just the model name is forwarded, as a bounded string (CWE-20, CWE-915).
        "modelWarm" => {
            let mut m = Map::new();
            m.insert("model".into(), Value::String(units_lossy(&param(o.get("model"), ""))));
            EndpointCall::post("/api/generate", Value::Object(m))
        }
        "openaiModels" => EndpointCall::get("/v1/models"),
        "embed" => EndpointCall::post("/api/embed", Value::Object(o)),
        "configGet" => EndpointCall::get("/nexus/config"),
        "configSet" => EndpointCall::post("/nexus/config", Value::Object(o)),
        "configReset" => EndpointCall::post("/nexus/config/reset", Value::Object(o)),
        "metricsTokens" => {
            if o.contains_key("session_id") {
                EndpointCall::get(format!(
                    "/nexus/metrics/tokens?session_id={}",
                    enc(&param(o.get("session_id"), ""))?
                ))
            } else {
                EndpointCall::get("/nexus/metrics/tokens")
            }
        }
        "sessionRootGet" => EndpointCall::get(format!(
            "/nexus/sessions/fs-root?session_id={}",
            enc(&param(o.get("session_id"), "default-session"))?
        )),
        // SECURITY: only the two documented keys are forwarded (CWE-915); the proxy checks the folder itself.
        "sessionRootSet" => {
            let mut picked = Map::new();
            for k in ["session_id", "root"] {
                if let Some(v) = o.get(k) {
                    picked.insert(k.to_string(), v.clone());
                }
            }
            EndpointCall::post("/nexus/sessions/fs-root", Value::Object(picked))
        }
        "p2pProfile" => EndpointCall::get("/nexus/p2p/profile"),
        // 9router port: fixed paths under /r9; the router validates the config body itself.
        "r9Status" => EndpointCall::get("/r9/api/status"),
        "r9ConfigGet" => EndpointCall::get("/r9/api/config"),
        "r9ConfigSet" => EndpointCall::post("/r9/api/config", Value::Object(o)),
        "r9Providers" => EndpointCall::get("/r9/api/providers"),
        "r9Models" => EndpointCall::get("/r9/v1/models"),
        "r9Discover" => EndpointCall::get("/r9/api/discover"),
        "r9ProviderModels" => EndpointCall::get(format!("/r9/api/models?provider={}", enc(&param(o.get("provider"), "ollama-local"))?)),
        "r9PoolGet" => EndpointCall::get("/r9/api/pool"),
        // SECURITY: only the documented keys are forwarded (CWE-915); the router validates them again.
        "r9PoolPlan" => EndpointCall::post("/r9/api/pool/plan", Value::Object(pick_keys(&o, &["target", "num_ctx", "models", "vram_gb", "use_cache"]))),
        "r9PoolApply" => EndpointCall::post("/r9/api/pool/apply", Value::Object(pick_keys(&o, &["members", "combo", "vram_gb"]))),
        "r9PoolRelease" => EndpointCall::post("/r9/api/pool/release", Value::Object(Map::new())),
        "r9BenchGet" => EndpointCall::get("/r9/api/bench"),
        "r9BenchStart" => EndpointCall::post(
            "/r9/api/bench/start",
            Value::Object(pick_keys(&o, &["models", "target", "num_ctx", "orchestration", "task_timeout_s", "confirm_gpu", "vram_gb", "use_cache", "network_models"])),
        ),
        "r9BenchStop" => EndpointCall::post("/r9/api/bench/stop", Value::Object(Map::new())),
        // SQLite-NX database telemetry (CAP-1286..1293): same page and checks as the runtime's telemetryRecent.
        "dbTelemetryRecent" => EndpointCall::get(telemetry_recent_path("/v1/nexus/db/telemetry/recent", &o)?),
        // SECURITY: only model, messages and max_tokens are forwarded; streaming forced off (CWE-915).
        "r9Test" => {
            let mut picked = pick_keys(&o, &["model", "messages", "max_tokens"]);
            picked.insert("stream".into(), Value::Bool(false));
            EndpointCall::post("/r9/v1/chat/completions", Value::Object(picked))
        }
        // ARTEX agent-security panel (ARX-10): fixed paths under /v1/nexus/artex (live only when NEXUS_ARTEX=1 on
        // the proxy, else 404 artex_off). SECURITY: only the three documented keys are forwarded on create (CWE-915);
        // the proxy owns the loopback management gate, authorization and never returns the ARTEX token.
        "artexStatus" => EndpointCall::get("/v1/nexus/artex/status"),
        "artexHealth" => EndpointCall::post("/v1/nexus/artex/health", Value::Object(Map::new())),
        "artexCreateEngagement" => EndpointCall::post(
            "/v1/nexus/artex/engagements",
            Value::Object(pick_keys(&o, &["name", "goal", "scope_targets"])),
        ),
        "artexFindings" => EndpointCall::get("/v1/nexus/artex/findings"),
        // ALR-2 external engine registry & WFR-4..9 workflow-v1 job records. The fields of the three changing calls are
        // the ones that the proxy's request types accept (they refuse unknown ones); the shared example
        // registry/examples/workflow-v1/desktop-calls.example.json is tested here and against those types.
        "registeredEnginesList" => EndpointCall::get("/v1/nexus/engines"),
        "workflowV1Submit" => EndpointCall::post("/v1/nexus/workflows", Value::Object(o)),
        "workflowV1Status" => {
            let jid = wf_job_id(&o)?;
            let tid = enc(&param(o.get("tenant_id"), ""))?;
            EndpointCall::get(format!("/v1/nexus/workflows/{jid}?tenant_id={tid}"))
        }
        "workflowV1Events" => {
            let jid = wf_job_id(&o)?;
            let tid = enc(&param(o.get("tenant_id"), ""))?;
            let after = o
                .get("after_sequence")
                .and_then(Value::as_f64)
                .filter(|f| f.fract() == 0.0 && (0.0..=9_007_199_254_740_991.0).contains(f))
                .unwrap_or(0.0) as u64;
            let lim = int_param(o.get("limit"), 50, 500);
            EndpointCall::get(format!(
                "/v1/nexus/workflows/{jid}/events?tenant_id={tid}&after_sequence={after}&limit={lim}"
            ))
        }
        "workflowV1Cancel" => {
            let jid = wf_job_id(&o)?;
            EndpointCall::post(
                format!("/v1/nexus/workflows/{jid}/cancel"),
                Value::Object(pick_keys(&o, &["tenant_id", "event_id"])),
            )
        }
        "workflowV1Approve" => {
            let jid = wf_job_id(&o)?;
            EndpointCall::post(
                format!("/v1/nexus/workflows/{jid}/approvals"),
                Value::Object(pick_keys(
                    &o,
                    &[
                        "tenant_id",
                        "approval_id",
                        "operation",
                        "args_digest_hex",
                        "target",
                        "ttl_ms",
                        "event_id",
                    ],
                )),
            )
        }
        "workflowV1Verify" => {
            let jid = wf_job_id(&o)?;
            EndpointCall::post(
                format!("/v1/nexus/workflows/{jid}/verify"),
                Value::Object(pick_keys(
                    &o,
                    &[
                        "tenant_id",
                        "verification_id",
                        "task_id",
                        "outcome",
                        "summary",
                        "evidence_sha256",
                        "event_id",
                    ],
                )),
            )
        }
        _ => return Err(not_allowed(action)),
    })
}

fn runtime(action: &str, b: Option<&Value>) -> Result<EndpointCall, String> {
    let o = obj(b);
    Ok(match action {
        "health" => EndpointCall::get("/health"),
        "models" => EndpointCall::get("/v1/models"),
        "safeguardsGet" => EndpointCall::get("/v1/nexus/safeguards"),
        "safeguardsToggle" => EndpointCall::post("/v1/nexus/safeguards/toggle", Value::Object(o)),
        "safeguardsProfile" => EndpointCall::post("/v1/nexus/safeguards/profile", Value::Object(o)),
        // Media safety rules (UNX-SEC-07; the child-safety broad screen is switchable since 2026-12-13).
        "mediaSafeguardsGet" => EndpointCall::get("/v1/nexus/media/safeguards"),
        // SECURITY: exactly { rule_id, enabled }: an `ms-` rule id and a real boolean (CWE-20, CWE-915); the
        // runtime still refuses unknown and locked rules.
        "mediaSafeguardsToggle" => {
            let id = match o.get("rule_id") {
                Some(Value::String(s))
                    if s.len() <= 63
                        && s.starts_with("ms-")
                        && s.len() > 3
                        && s[3..]
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') =>
                {
                    s.clone()
                }
                _ => return Err("Invalid rule_id".to_string()),
            };
            let Some(Value::Bool(enabled)) = o.get("enabled") else {
                return Err("Invalid enabled".to_string());
            };
            let mut m = Map::new();
            m.insert("rule_id".into(), Value::String(id));
            m.insert("enabled".into(), Value::Bool(*enabled));
            EndpointCall::post("/v1/nexus/media/safeguards/toggle", Value::Object(m))
        }
        "governorGet" => EndpointCall::get("/v1/nexus/governor/config"),
        "governorSet" => EndpointCall::post("/v1/nexus/governor/config", Value::Object(o)),
        "governorEvaluate" => {
            // SECURITY: only the sample fields pass; `config`, `model_growth_delta_b` and
            // `active_context_tokens` would change stored settings without approval (CWE-915).
            let mut picked = Map::new();
            for k in GOVERNOR_SAMPLE_KEYS {
                if let Some(v) = o.get(k) {
                    picked.insert(k.to_string(), v.clone());
                }
            }
            EndpointCall::post("/v1/nexus/governor/evaluate", Value::Object(picked))
        }
        "quorumsList" => EndpointCall::get("/v1/nexus/quorums"),
        "quorumsEvaluate" => EndpointCall::post("/v1/nexus/quorums/evaluate", Value::Object(o)),
        "sweepPeersList" => EndpointCall::get("/v1/nexus/distributed/sweep/peers"),
        "sweepPeersAdd" => {
            EndpointCall::post("/v1/nexus/distributed/sweep/peers", Value::Object(o))
        }
        "sweepPeersRemove" => {
            let id = units_lossy(&param(o.get("peer_id"), ""));
            // SECURITY: a peer id is one path segment; separators are refused instead of encoded (CWE-22).
            if !PEER_ID.is_match(&id) {
                return Err("Invalid peer_id".to_string());
            }
            EndpointCall {
                method: "DELETE",
                path: format!(
                    "/v1/nexus/distributed/sweep/peers/{}",
                    enc(&utf16_units(&id))?
                ),
                body: None,
            }
        }
        "sweepPlan" => EndpointCall::post("/v1/nexus/distributed/sweep/plan", Value::Object(o)),
        "formatVerify" => EndpointCall::post("/v1/nexus/format/verify", Value::Object(o)),
        // SECURITY: the dry run can never apply; applying is the separate, confirmed action below.
        "tuneForDevice" => {
            let mut m = o;
            m.insert("apply".into(), Value::Bool(false));
            EndpointCall::post("/v1/nexus/tune-for-device", Value::Object(m))
        }
        "tuneForDeviceApply" => {
            let mut m = o;
            m.insert("apply".into(), Value::Bool(true));
            EndpointCall::post("/v1/nexus/tune-for-device", Value::Object(m))
        }
        "stateCommits" => EndpointCall::get("/v1/nexus/state/commits"),
        "runtimeConfigGet" => EndpointCall::get("/v1/nexus/runtime/config"),
        "modelExplain" => EndpointCall::get(format!(
            "/nexus/models/explain?path={}",
            enc(&param(o.get("path"), "model.nxm"))?
        )),
        "modelFit" => EndpointCall::get(format!(
            "/nexus/models/fit?path={}",
            enc(&param(o.get("path"), "model.nxm"))?
        )),
        "modelStores" => EndpointCall::get("/nexus/models/stores"),
        "modelLabelSet" => EndpointCall::post("/nexus/models/label", Value::Object(o)),
        "taxonomyGet" => EndpointCall::get("/v1/nexus/taxonomy"),
        // UNX-API-13 (desktop half): read-only generation-parameter schema for the settings form.
        "generationSchemaGet" => EndpointCall::get("/nexus/generation/schema"),
        "offlineGet" => EndpointCall::get("/v1/nexus/offline"),
        "offlineSet" => {
            let mut picked = Map::new();
            for k in ["offline_mode", "allow_lan_p2p"] {
                if let Some(v) = o.get(k) {
                    picked.insert(k.to_string(), v.clone());
                }
            }
            EndpointCall::post("/v1/nexus/offline", Value::Object(picked))
        }
        "backendsGet" => EndpointCall::get("/v1/nexus/backends"),
        "growthLimitsGet" => EndpointCall::get("/v1/nexus/growth/limits"),
        // SECURITY: only the policy keys are forwarded; the runtime refuses unknown keys too (CWE-20).
        "growthLimitsSet" => {
            let mut picked = Map::new();
            for k in ["max_parameters", "max_storage_bytes", "min_free_disk_bytes", "reset"] {
                if let Some(v) = o.get(k) {
                    picked.insert(k.to_string(), v.clone());
                }
            }
            EndpointCall::post("/v1/nexus/growth/limits", Value::Object(picked))
        }
        // Sweep modes and retrieval settings (owner 2026-11-30).
        // SECURITY: only the documented keys are forwarded (CWE-20, CWE-915); the runtime checks again.
        // SWP-15/16 `source` and the opt-in `extras` block (sweep_plus.rs).
        "sweepRun" => EndpointCall::post("/v1/nexus/sweep/run", Value::Object(pick_keys(&o, &["model", "question", "slices", "text", "source", "slice_chars", "options", "extras", "state"]))),
        "retrievalSettingsGet" => EndpointCall::get("/v1/nexus/retrieval/settings"),
        "retrievalSettingsSet" => EndpointCall::post("/v1/nexus/retrieval/settings", Value::Object(pick_keys(&o, &["profile", "allow_model_defaults"]))),
        "retrievalResolve" => EndpointCall::post("/v1/nexus/retrieval/resolve", Value::Object(pick_keys(&o, &["model", "options"]))),
        // SWP-C6: writes a new model file with retrieval defaults; a sensitive action (confirmation + audit).
        "retrievalModelDefaultsSet" => EndpointCall::post("/v1/nexus/retrieval/model-defaults", Value::Object(pick_keys(&o, &["model", "retrieval", "out"]))),
        // Direct model loading (NFL-1). SECURITY: documented keys only (CWE-20, CWE-915); a sensitive action.
        "directLoadGet" => EndpointCall::get("/v1/nexus/direct-load"),
        "directLoadSet" => EndpointCall::post("/v1/nexus/direct-load", Value::Object(pick_keys(&o, &["enabled", "transcode", "max_transcoded_mb", "ollama", "lmstudio", "verify_ollama_digest", "identity", "extra_dirs"]))),
        "directLoadModels" => EndpointCall::get("/v1/nexus/direct-load/models"),
        "compositeCreate" => EndpointCall::post("/v1/nexus/composites/create", Value::Object(o)),
        "compositeVerify" => EndpointCall::post("/v1/nexus/composites/verify", Value::Object(o)),
        "productionRecordsList" => EndpointCall::get("/v1/nexus/production/records"),
        "productionRecordCreate" => {
            EndpointCall::post("/v1/nexus/production/records", Value::Object(o))
        }
        "p2pFlowValidate" => EndpointCall::post("/v1/nexus/p2p/flows/validate", Value::Object(o)),
        "cogenticAct" => EndpointCall::post("/v1/nexus/cogentic", Value::Object(o)),
        "p2pFlowTraces" => EndpointCall::get("/v1/nexus/p2p/flows/traces"),
        "safeguardsEvaluate" => {
            EndpointCall::post("/v1/nexus/safeguards/evaluate", Value::Object(o))
        }
        // SECURITY: the preview can never apply; applying is the separate, confirmed action below.
        "autoConfigure" => {
            let mut m = o;
            m.insert("apply".into(), Value::Bool(false));
            EndpointCall::post("/v1/nexus/auto-configure", Value::Object(m))
        }
        "autoConfigureApply" => {
            let mut m = o;
            m.insert("apply".into(), Value::Bool(true));
            EndpointCall::post("/v1/nexus/auto-configure", Value::Object(m))
        }
        "autoPlan" => {
            let mut m = o;
            m.insert("apply".into(), Value::Bool(false));
            EndpointCall::post("/v1/nexus/auto-plan", Value::Object(m))
        }
        "autoPlanApply" => {
            let mut m = o;
            m.insert("apply".into(), Value::Bool(true));
            EndpointCall::post("/v1/nexus/auto-plan", Value::Object(m))
        }
        "modelsConvert" => EndpointCall::post("/v1/nexus/jobs/convert", Value::Object(o)),
        // SECURITY: the runtime validates and digests every model path; the shell confirms first (AC-3, AU-2).
        "modelsFuse" => EndpointCall::post("/v1/nexus/jobs/fuse", Value::Object(o)),
        // Desktop parity (owner 2026-11-30). SECURITY: only the documented keys are forwarded (CWE-20, CWE-915);
        // the runtime validates every path, digests inputs, needs `confirmed` and verifies adapters (CWE-345).
        "loraTrain" => EndpointCall::post(
            "/v1/nexus/jobs/lora-train",
            Value::Object(pick_keys(&o, &["model", "data", "eval", "output_name", "rank", "alpha", "lr", "steps", "batch", "roles", "seed", "sweep", "max_resident_mb", "export_dtype", "lifetime_hours", "dp_noise", "dp_clip", "dp_delta", "dp_max_epsilon", "confirmed"])),
        ),
        "adaptersList" => EndpointCall::get("/v1/nexus/adapters"),
        "adapterSet" => EndpointCall::post("/v1/nexus/adapters", Value::Object(pick_keys(&o, &["model", "job_id", "path"]))),
        // UIX-23: add-ons a chat can choose. The runtime verifies each one against the model first (CWE-345).
        "adapterLibrary" => EndpointCall::get("/v1/nexus/adapters/library"),
        "adapterLibraryAdd" => EndpointCall::post("/v1/nexus/adapters/library", Value::Object(pick_keys(&o, &["model", "job_id", "path"]))),
        "adapterLibraryRemove" => EndpointCall::post("/v1/nexus/adapters/library/remove", Value::Object(pick_keys(&o, &["model", "update_id"]))),
        "updateInspect" => EndpointCall::post("/v1/nexus/updates/inspect", Value::Object(pick_keys(&o, &["job_id", "path"]))),
        // Model growth and passive training (owner 2026-11-30). SECURITY: only the documented keys are forwarded
        // (CWE-915); the runtime checks every path, digests inputs, needs `confirmed` and applies growth limits.
        "growScan" => EndpointCall::post("/v1/nexus/grow/scan", Value::Object(pick_keys(&o, &["paths", "target_b", "ollama", "lmstudio"]))),
        "growStart" => EndpointCall::post(
            "/v1/nexus/jobs/grow",
            Value::Object(pick_keys(&o, &["plan", "output_name", "max_output_gib", "publish", "confirmed"])),
        ),
        "passiveGet" => EndpointCall::get("/v1/nexus/training/passive"),
        "passiveSet" => EndpointCall::post("/v1/nexus/training/passive", Value::Object(pick_keys(&o, &["id", "enabled"]))),
        "passiveRuns" => EndpointCall::get("/v1/nexus/training/runs"),
        // `.nxu` tools (owner 2026-11-30). SECURITY: only the documented keys are forwarded (CWE-915); the runtime
        // checks every path, digests inputs and needs `confirmed` for the job.
        "updateVerify" => EndpointCall::post(
            "/v1/nexus/updates/verify",
            Value::Object(pick_keys(&o, &["model", "job_id", "path", "max_rel_norm"])),
        ),
        "aggregateStart" => EndpointCall::post(
            "/v1/nexus/jobs/aggregate",
            Value::Object(pick_keys(
                &o,
                &[
                    "model",
                    "updates",
                    "inbox",
                    "reference",
                    "method",
                    "trim",
                    "krum_f",
                    "rank",
                    "min_updates",
                    "max_rel_norm",
                    "output_name",
                    "confirmed",
                ],
            )),
        ),
        // Neuro-Synaptic settings (NNS-13). SECURITY: documented keys only (CWE-20, CWE-915); `neuroSet` is a
        // sensitive action and the runtime checks every value again.
        "neuroGet" => EndpointCall::get("/v1/nexus/neuro"),
        "neuroSet" => EndpointCall::post("/v1/nexus/neuro/set", Value::Object(pick_keys(&o, &["model", "gate", "expert_mass"]))),
        // DIAG-5: the local diagnostics log. SECURITY: no body is forwarded (CWE-915); the routes are management
        // routes and `diagnosticsDelete` is a sensitive action.
        "diagnosticsGet" => EndpointCall::get("/v1/nexus/diagnostics"),
        "diagnosticsExport" => EndpointCall::post("/v1/nexus/diagnostics/export", Value::Object(Map::new())),
        "diagnosticsDelete" => EndpointCall::post("/v1/nexus/diagnostics/delete", Value::Object(Map::new())),
        // DRV-11: drive-health card (management read, no body).
        "storageReports" => EndpointCall::get("/v1/nexus/storage/reports"),
        // Live telemetry tab (2026-12-08). SECURITY: `topics` must match the runtime's own rule or be absent / null /
        // "" (CWE-20, CWE-74); `after` is a whole number 0..=2^53-1, anything else reads as 0. No body (CWE-915).
        "telemetryRecent" => EndpointCall::get(telemetry_recent_path("/v1/nexus/telemetry/recent", &o)?),
        // Neural firing tab (fourth mode CAP-114). SECURITY: `after` is a whole number 0..=2^53-1, anything else
        // reads as 0; no body (CWE-20, CWE-915).
        "firingRecent" => {
            let after = o
                .get("after")
                .and_then(Value::as_f64)
                .filter(|f| f.fract() == 0.0 && (0.0..=9_007_199_254_740_991.0).contains(f))
                .unwrap_or(0.0) as u64;
            EndpointCall::get(format!("/v1/nexus/telemetry/firing?after={after}"))
        }
        // Capture switch (management POST). SECURITY: only a boolean `enabled` is forwarded (CWE-20, CWE-915).
        "firingCapture" => match o.get("enabled") {
            Some(Value::Bool(e)) => {
                let mut m = Map::new();
                m.insert("enabled".into(), Value::Bool(*e));
                EndpointCall::post("/v1/nexus/telemetry/firing/capture", Value::Object(m))
            }
            _ => return Err("Invalid enabled".to_string()),
        },
        // Desktop parity part 2 (owner 2026-12-01). SECURITY: documented keys only (CWE-20, CWE-915); the runtime
        // refuses unknown keys, checks every path (absolute, no "..", no link, right type), writes only new files in
        // its models folder and needs `confirmed` for fuses and signing. Exposure lists (STUN servers, rendezvous,
        // trusted peers) stay command-line only by design (SWM-5).
        "swarmStatus" => EndpointCall::get("/v1/nexus/swarm/status"),
        "swarmSettingsGet" => EndpointCall::get("/v1/nexus/swarm/settings"),
        "swarmSettingsSet" => EndpointCall::post(
            "/v1/nexus/swarm/settings",
            Value::Object(pick_keys(
                &o,
                &[
                    "enabled",
                    "accept_consent",
                    "lan_listen",
                    "seed",
                    "share_nxn",
                    "share_nxu",
                    "share_diag",
                    "share_community",
                    "share_ipfs",
                    "share_bench",
                    "inference_enabled",
                    "inference_peers",
                    "training_enabled",
                    "training_peers",
                    "grants_accept",
                    "grants_own_peering",
                    "grants_require_pq",
                ],
            )),
        ),
        "swarmKill" => EndpointCall::post("/v1/nexus/swarm/kill", Value::Object(Map::new())),
        "swarmFetch" => EndpointCall::post("/v1/nexus/swarm/fetch", Value::Object(pick_keys(&o, &["swarm", "names"]))),
        // SWM-10: the peer list; a read with no body (the runtime answers without addresses, CWE-200).
        "swarmPeers" => EndpointCall::get("/v1/nexus/swarm/peers"),
        // SWM-11: split generation; only the listed keys pass (CWE-915); the runtime validates every value.
        "swarmGenerate" => EndpointCall::post(
            "/v1/nexus/swarm/generate",
            Value::Object(pick_keys(
                &o,
                &["model", "prompt", "messages", "temperature", "top_p", "top_k", "seed", "max_tokens", "stages", "local_layers"],
            )),
        ),
        // CSH-10/11: community packages; only the listed keys pass (CWE-915); the runtime validates every value.
        "shareStatus" => EndpointCall::get("/v1/nexus/swarm/share/status"),
        "shareSeed" => EndpointCall::post("/v1/nexus/swarm/share/seed", Value::Object(pick_keys(&o, &["package"]))),
        "shareFetch" => EndpointCall::post("/v1/nexus/swarm/share/fetch", Value::Object(pick_keys(&o, &["manifest"]))),
        // CSH-10: local listing index; same keys, caps and encoding as the TypeScript table (CWE-74).
        "shareSearch" => {
            let mut pairs: Vec<(String, String)> = Vec::new();
            for k in ["q", "kind", "category", "tag"] {
                if o.contains_key(k) {
                    pairs.push((k.into(), units_lossy(&param(o.get(k), ""))));
                }
            }
            if o.get("mature") == Some(&Value::Bool(true)) {
                pairs.push(("mature".into(), "true".into()));
            }
            pairs.push(("limit".into(), int_param(o.get("limit"), 50, 100).to_string()));
            // CSH-44/45: the other index filters, same order as the TypeScript table. SECURITY: fixed key list,
            // capped values (CWE-74); the runtime checks every value again.
            for k in ["licence", "publisher", "score_type", "sort", "fits"] {
                if o.contains_key(k) {
                    pairs.push((k.into(), units_lossy(&param(o.get(k), ""))));
                }
            }
            if o.contains_key("max_bytes") {
                pairs.push(("max_bytes".into(), int_param(o.get("max_bytes"), 1, 1_000_000_000_000_000).to_string()));
            }
            for k in ["min_score", "min_type_score"] {
                if o.contains_key(k) {
                    pairs.push((k.into(), int_param(o.get(k), 1, 1000).to_string()));
                }
            }
            for k in ["pq", "bench_verified", "with_proof"] {
                if o.get(k) == Some(&Value::Bool(true)) {
                    pairs.push((k.into(), "true".into()));
                }
            }
            if o.get("latest") == Some(&Value::Bool(false)) {
                pairs.push(("latest".into(), "false".into()));
            }
            if o.get("trusted") == Some(&Value::Bool(true)) {
                pairs.push(("trusted".into(), "true".into()));
            }
            let refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            EndpointCall::get(format!("/v1/nexus/swarm/share/search?{}", url_search_params(&refs)))
        }
        "shareManifest" => EndpointCall::get(format!(
            "/v1/nexus/swarm/share/manifest?cid={}",
            enc(&param(o.get("cid"), ""))?
        )),
        // CSH-44: how a listed adapter fits the models installed here (read-only), and hashing one chosen model.
        "shareFit" => EndpointCall::get(format!(
            "/v1/nexus/swarm/share/fit?cid={}",
            enc(&param(o.get("cid"), ""))?
        )),
        "shareFitHash" => EndpointCall::post("/v1/nexus/swarm/share/fit", Value::Object(pick_keys(&o, &["cid", "model"]))),
        // CSH-28: what the signed test records of a listed or installed item say (read-only).
        "shareProof" => EndpointCall::get(format!(
            "/v1/nexus/swarm/share/proof?cid={}",
            enc(&param(o.get("cid"), ""))?
        )),
        // CSH-47: what a newer version of an installed item changes (read-only).
        "shareChanges" => EndpointCall::get(format!(
            "/v1/nexus/swarm/share/changes?from={}&to={}",
            enc(&param(o.get("from"), ""))?,
            enc(&param(o.get("to"), ""))?
        )),
        // CSH-46/48: what is installed from the community and what uses it; use an item, stop using it, remove its copy.
        // SECURITY: only the listed keys pass (CWE-915); the runtime checks every value again. `model` is the file id
        // of a fit row in shareUse, a served model name in shareStopUse.
        "shareInstalled" => EndpointCall::get("/v1/nexus/swarm/share/installed"),
        "shareUse" => EndpointCall::post("/v1/nexus/swarm/share/use", Value::Object(pick_keys(&o, &["manifest", "model"]))),
        "shareStopUse" => EndpointCall::post("/v1/nexus/swarm/share/stop", Value::Object(pick_keys(&o, &["cid", "model"]))),
        "shareRemove" => EndpointCall::post("/v1/nexus/swarm/share/remove", Value::Object(pick_keys(&o, &["cid"]))),
        // CSH-54/57: trusted publisher keys and the page of one key; CSH-50: votes. SECURITY: only the listed keys pass
        // (CWE-915) and query values are encoded (CWE-74); the runtime checks every value again.
        "sharePublishers" => EndpointCall::get("/v1/nexus/swarm/share/publishers"),
        "sharePublisherSet" => {
            EndpointCall::post("/v1/nexus/swarm/share/publishers", Value::Object(pick_keys(&o, &["key", "action", "name"])))
        }
        "sharePublisher" => EndpointCall::get(format!(
            "/v1/nexus/swarm/share/publisher?key={}{}",
            enc(&param(o.get("key"), ""))?,
            if o.get("mature") == Some(&Value::Bool(true)) { "&mature=true" } else { "" }
        )),
        "shareVotes" => EndpointCall::get(format!("/v1/nexus/swarm/share/votes?cid={}", enc(&param(o.get("cid"), ""))?)),
        "shareVotesAsk" => EndpointCall::post("/v1/nexus/swarm/share/votes", Value::Object(pick_keys(&o, &["cid"]))),
        "shareVote" => {
            EndpointCall::post("/v1/nexus/swarm/share/vote", Value::Object(pick_keys(&o, &["cid", "works", "with", "note"])))
        }
        // CSH-51/52: items kept available and the space for them. SECURITY: only the listed keys pass (CWE-915).
        "shareKeeps" => EndpointCall::get("/v1/nexus/swarm/share/keep"),
        "shareKeep" => EndpointCall::post("/v1/nexus/swarm/share/keep", Value::Object(pick_keys(&o, &["cid", "days", "announce"]))),
        "shareKeepStop" => EndpointCall::post("/v1/nexus/swarm/share/keep/stop", Value::Object(pick_keys(&o, &["cid"]))),
        "shareKeepers" => EndpointCall::post("/v1/nexus/swarm/share/keepers", Value::Object(pick_keys(&o, &["cid"]))),
        "shareNeeded" => EndpointCall::post("/v1/nexus/swarm/share/needed", serde_json::json!({})),
        "shareHelp" => EndpointCall::post("/v1/nexus/swarm/share/keep/help", Value::Object(pick_keys(&o, &["on"]))),
        // CSH-49: what goes with a listed item or an installed model. SECURITY: fixed keys, capped and encoded (CWE-74).
        "shareRelated" => {
            let mut pairs: Vec<(String, String)> = Vec::new();
            for k in ["cid", "model"] {
                if o.contains_key(k) {
                    pairs.push((k.into(), units_lossy(&param(o.get(k), ""))));
                }
            }
            if o.get("mature") == Some(&Value::Bool(true)) {
                pairs.push(("mature".into(), "true".into()));
            }
            let refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            let q = url_search_params(&refs);
            EndpointCall::get(format!("/v1/nexus/swarm/share/related{}{q}", if q.is_empty() { "" } else { "?" }))
        }
        // CSH-53: the items of a collection.
        "shareCollection" => EndpointCall::get(format!("/v1/nexus/swarm/share/collection?cid={}", enc(&param(o.get("cid"), ""))?)),
        // CSH-31: scores by kind of computer.
        "shareHardware" => EndpointCall::get(format!("/v1/nexus/swarm/share/hardware?cid={}", enc(&param(o.get("cid"), ""))?)),
        "shareReport" => EndpointCall::post("/v1/nexus/swarm/share/report", Value::Object(pick_keys(&o, &["cid", "reason", "note"]))),
        "shareSpace" => EndpointCall::post("/v1/nexus/swarm/share/space", Value::Object(pick_keys(&o, &["cap_gb"]))),
        "shareList" => EndpointCall::post("/v1/nexus/swarm/share/list", Value::Object(pick_keys(&o, &["manifest"]))),
        // NBS-47: smallest installed model meeting a minimum score here; same keys, caps and encoding as the
        // TypeScript table (CWE-74). The runtime validates every value.
        "benchPick" => {
            let mut pairs: Vec<(String, String)> = vec![
                ("benchmark".into(), units_lossy(&param(o.get("benchmark"), ""))),
                ("min".into(), units_lossy(&param(o.get("min"), ""))),
            ];
            if o.contains_key("min_items") {
                pairs.push(("min_items".into(), int_param(o.get("min_items"), 100, 10_000_000).to_string()));
            }
            if o.get("confident") == Some(&Value::Bool(true)) {
                pairs.push(("confident".into(), "true".into()));
            }
            let refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            EndpointCall::get(format!("/v1/nexus/bench/pick?{}", url_search_params(&refs)))
        }
        // KNOW-04 (Section A-8): management-gated open-knowledge catalog, search/plan preview, and read-only SQL check.
        "openKnowledgeSources" => EndpointCall::get("/v1/nexus/open-knowledge/sources"),
        "openKnowledgeSearch" => EndpointCall::post(
            "/v1/nexus/open-knowledge/search",
            Value::Object(pick_keys(
                &o,
                &[
                    "query",
                    "category",
                    "destination",
                    "allow_non_commercial",
                    "require_verified_license",
                    "selected_ids",
                ],
            )),
        ),
        "openKnowledgeSqlCheck" => EndpointCall::post(
            "/v1/nexus/open-knowledge/sql-check",
            Value::Object(pick_keys(&o, &["query"])),
        ),
        // CSH-10 publish wizard: review or pack one local folder; the runtime checks every value and the folder.
        "sharePack" => EndpointCall::post(
            "/v1/nexus/swarm/share/pack",
            Value::Object(pick_keys(
                &o,
                &[
                    "source", "items", "kind", "name", "version", "title", "summary", "licence", "categories", "tags", "mature",
                    "pointer_only", "source_urls", "apply_redaction", "hybrid", "dry_run",
                ],
            )),
        ),
        // CSH-20/21: optional public IPFS (off by default, refused in Offline Mode).
        "shareIpfsStatus" => EndpointCall::get("/v1/nexus/swarm/share/ipfs/status"),
        "shareIpfsFetch" => EndpointCall::post("/v1/nexus/swarm/share/ipfs/fetch", Value::Object(pick_keys(&o, &["manifest"]))),
        "shareIpfsPin" => EndpointCall::post("/v1/nexus/swarm/share/ipfs/pin", Value::Object(pick_keys(&o, &["package"]))),
        // CSH-10 / CSH-18: community hub client. Only the listed keys pass (CWE-915).
        "shareHubStatus" => EndpointCall::get("/v1/nexus/swarm/share/hub/status"),
        "shareHubSettings" => EndpointCall::post(
            "/v1/nexus/swarm/share/hub/settings",
            Value::Object(pick_keys(&o, &["url", "access_key", "mature", "revocations_url", "revocations_key"])),
        ),
        "shareHubSync" => EndpointCall::post("/v1/nexus/swarm/share/hub/sync", Value::Object(Map::new())),
        "shareHubFetch" => EndpointCall::post("/v1/nexus/swarm/share/hub/fetch", Value::Object(pick_keys(&o, &["manifest"]))),
        "shareHubPublish" => EndpointCall::post("/v1/nexus/swarm/share/hub/publish", Value::Object(pick_keys(&o, &["package", "files"]))),
        // P2P porting plan (Phase A step 3, Phase D): owner-local P2P-AI control, backed by nexus-p2p-core in the
        // runtime. Only the listed keys pass (CWE-915); the runtime checks every value against the options list.
        "p2pControlStatus" => EndpointCall::get("/v1/nexus/p2p/control"),
        "p2pControlOptions" => EndpointCall::get("/v1/nexus/p2p/control/options"),
        "p2pControlArgs" => EndpointCall::post(
            "/v1/nexus/p2p/control/args",
            Value::Object(pick_keys(&o, &["role", "values", "confirmed", "force"])),
        ),
        // SECURITY: the join text goes only to the local runtime; its answer never carries the token (CWE-532).
        "p2pControlJoin" => EndpointCall::post("/v1/nexus/p2p/control/join", Value::Object(pick_keys(&o, &["text"]))),
        // P2P porting B2: the bundled Go node under the runtime supervisor. SECURITY: only the listed keys pass
        // (CWE-915; no backend address can be chosen here), the join text goes only to the local runtime.
        "p2pNodeStatus" => EndpointCall::get("/v1/nexus/p2p/control/node"),
        "p2pNodePrepare" => EndpointCall::post(
            "/v1/nexus/p2p/control/node/prepare",
            Value::Object(pick_keys(&o, &["join_text", "node_name", "models", "role", "serve_public_network", "status_port", "backend", "nexus_port", "nexus_token", "native_port", "native_token", "stun"])),
        ),
        "p2pNodeStart" => EndpointCall::post("/v1/nexus/p2p/control/node/start", Value::Object(Map::new())),
        "p2pNodeStop" => EndpointCall::post("/v1/nexus/p2p/control/node/stop", Value::Object(Map::new())),
        // P2P porting A3: the owner's gateway. SECURITY: only the listed keys pass (CWE-915); no file path can be
        // sent (the runtime names key and join files itself).
        "p2pGatewayStatus" => EndpointCall::get("/v1/nexus/p2p/control/gateway"),
        "p2pGatewayNodes" => EndpointCall::get("/v1/nexus/p2p/control/gateway/nodes"),
        "p2pGatewayApprove" => EndpointCall::post("/v1/nexus/p2p/control/gateway/nodes/approve", Value::Object(pick_keys(&o, &["peer_id", "trust"]))),
        "p2pGatewayRevoke" => EndpointCall::post("/v1/nexus/p2p/control/gateway/nodes/revoke", Value::Object(pick_keys(&o, &["peer_id"]))),
        "p2pGatewayKeys" => EndpointCall::get("/v1/nexus/p2p/control/gateway/keys"),
        "p2pGatewayKeyCreate" => EndpointCall::post("/v1/nexus/p2p/control/gateway/keys/create", Value::Object(pick_keys(&o, &["name", "monthly_cap", "min_trust"]))),
        "p2pGatewayKeyUpdate" => EndpointCall::post("/v1/nexus/p2p/control/gateway/keys/update", Value::Object(pick_keys(&o, &["id", "monthly_cap", "min_trust"]))),
        "p2pGatewayKeyDelete" => EndpointCall::post("/v1/nexus/p2p/control/gateway/keys/delete", Value::Object(pick_keys(&o, &["id"]))),
        "p2pGatewayJoinFile" => EndpointCall::post("/v1/nexus/p2p/control/gateway/join-file", Value::Object(pick_keys(&o, &["hours"]))),
        "p2pAccountStatus" => EndpointCall::get("/v1/nexus/p2p/control/account"),
        "p2pAccountBegin" => EndpointCall::post("/v1/nexus/p2p/control/account/begin", Value::Object(pick_keys(&o, &["home"]))),
        "p2pAccountCancel" => EndpointCall::post("/v1/nexus/p2p/control/account/cancel", Value::Object(pick_keys(&o, &[]))),
        "p2pAccountSignOut" => EndpointCall::post("/v1/nexus/p2p/control/account/sign-out", Value::Object(pick_keys(&o, &[]))),
        "p2pAccountSessions" => EndpointCall::get("/v1/nexus/p2p/control/account/sessions"),
        "p2pAccountEndSession" => EndpointCall::post("/v1/nexus/p2p/control/account/sessions/end", Value::Object(pick_keys(&o, &["id"]))),
        // P2P Files page: `area` is required and closed; the runtime picks the folder (CWE-20, CWE-22).
        "p2pFilesList" => match o.get("area").and_then(Value::as_str) {
            Some(a @ ("node" | "handout" | "gateway")) => EndpointCall::get(format!("/v1/nexus/p2p/control/files?area={a}")),
            _ => return Err("Invalid area".to_string()),
        },
        "p2pSplitStatus" => EndpointCall::get("/v1/nexus/p2p/control/split"),
        // Phase 10 tool share connector (documented keys only, CWE-915).
        "toolShareStatus" => EndpointCall::get("/v1/nexus/p2p/control/tool-share"),
        "toolShareLocalTools" => EndpointCall::get("/v1/nexus/p2p/control/tool-share/local-tools"),
        "toolShareStart" => EndpointCall::post(
            "/v1/nexus/p2p/control/tool-share/start",
            Value::Object(pick_keys(&o, &["gateway_url", "api_key", "ca_pem", "project_id", "name", "tools", "ttl_s"])),
        ),
        "toolShareStop" => EndpointCall::post("/v1/nexus/p2p/control/tool-share/stop", Value::Object(pick_keys(&o, &["id"]))),
        "toolShareDecide" => EndpointCall::post("/v1/nexus/p2p/control/tool-share/decide", Value::Object(pick_keys(&o, &["call_id", "approve"]))),
        "slicesPlan" => EndpointCall::post("/v1/nexus/slices/plan", Value::Object(pick_keys(&o, &["model", "max_slice_mib"]))),
        "sliceRunStart" => EndpointCall::post(
            "/v1/nexus/tasks/slice-run",
            Value::Object(pick_keys(
                &o,
                &["model", "budget_mib", "auto_fraction", "workers", "sweeps", "min_free_mib", "spot_elements", "limit_slices", "read_rate_mib"],
            )),
        ),
        "sliceFuseStart" => EndpointCall::post(
            "/v1/nexus/tasks/slice-fuse",
            Value::Object(pick_keys(&o, &["a", "b", "output_name", "method", "t", "out_type", "workers", "confirmed"])),
        ),
        "gpuCheckStart" => EndpointCall::post("/v1/nexus/tasks/gpu-check", Value::Object(pick_keys(&o, &["confirmed"]))),
        // Lists adapters only; nothing runs on any GPU (GPU safety).
        "gpuAdapters" => EndpointCall::get("/v1/nexus/gpu/adapters"),
        // MDC-6 / MDC-16: read-only multi-backend device inventory and advisory MDC-9 placement plan (no device created).
        "gpuInventory" => EndpointCall::get("/v1/nexus/gpu/inventory"),
        "gpuPlacement" => EndpointCall::get("/v1/nexus/gpu/placement"),
        "gpuTensors" => EndpointCall::post("/v1/nexus/gpu/tensors", Value::Object(pick_keys(&o, &["model"]))),
        "gpuBenchStart" => EndpointCall::post(
            "/v1/nexus/tasks/gpu-bench",
            Value::Object(pick_keys(&o, &["model", "tensor", "adapter", "buffer_mb", "tokens", "prompt", "confirmed"])),
        ),
        "nxuSignStart" => EndpointCall::post(
            "/v1/nexus/tasks/nxu-sign",
            Value::Object(pick_keys(
                &o,
                &["adapter", "base", "arch", "alpha", "rows", "steps", "lifetime_days", "output_name", "confirmed"],
            )),
        ),
        // CAP-215 publish-preview diff inspector (documented keys only; the runtime verifies and signs).
        "meshSkillPreview" => EndpointCall::post("/v1/nexus/skills/preview", Value::Object(pick_keys(&o, &["capsule_b64"]))),
        "meshSkillApprove" => EndpointCall::post("/v1/nexus/skills/approve", Value::Object(pick_keys(&o, &["capsule_b64", "digest", "confirmed"]))),
        "nxuPack" => EndpointCall::post("/v1/nexus/updates/pack", Value::Object(pick_keys(&o, &["file", "against", "stride", "output_name"]))),
        "nxuUnpack" => EndpointCall::post("/v1/nexus/updates/unpack", Value::Object(pick_keys(&o, &["file", "against", "output_name"]))),
        "musicStart" => EndpointCall::post(
            "/v1/nexus/tasks/music",
            Value::Object(pick_keys(&o, &["prompt", "duration_secs", "seed", "temperature", "top_k", "consent_id"])),
        ),
        "speechStart" => EndpointCall::post(
            "/v1/nexus/tasks/speech",
            // OGEC-14: `engine` (auto | vits | parler) and `speed` (VITS, 0.5..=2) are checked again by the runtime.
            Value::Object(pick_keys(&o, &["input", "description", "seed", "temperature", "max_seconds", "engine", "speed"])),
        ),
        // OGEC-14: one SD-Turbo picture as a task; `decode` (preview | full) is checked again by the runtime.
        "imageStart" => EndpointCall::post(
            "/v1/nexus/tasks/image",
            // UIX-14 added everything after `decode`; the runtime refuses what the chosen kind of picture cannot use.
            // SECURITY: a picture from outside (`init_image_base64`) can show a real person. The runtime refuses it
            // without a valid consent record of the face-identity kind (`consent_id`, CWE-862, UNX-SR-22).
            Value::Object(pick_keys(
                &o,
                &[
                    "prompt", "width", "height", "steps", "seed", "decode", "task", "init_output_id", "init_image_base64",
                    "consent_id", "strength", "negative_prompt", "guidance", "picture_guidance", "sampler", "adapters",
                ],
            )),
        ),
        // UIX-14 / UIX-15: what pictures can be made here, and the gallery. Deleting is a sensitive action.
        "imageOptions" => EndpointCall::get("/v1/nexus/image/options"),
        "galleryList" => EndpointCall::get("/v1/nexus/gallery"),
        // UIX-16: training rows and data files; the same rules as `trainingRows` in endpoints.ts. SECURITY: fixed keys,
        // capped and encoded values (CWE-74, CWE-915); a removal needs one exact, non-empty source key.
        "trainingRows" => {
            let mut pairs: Vec<(String, String)> = Vec::new();
            for k in ["license", "domain"] {
                if o.contains_key(k) {
                    pairs.push((k.into(), units_lossy(&param(o.get(k), ""))));
                }
            }
            pairs.push(("offset".into(), (int_param(o.get("page"), 1, 10_000) * 50 - 50).to_string()));
            pairs.push(("limit".into(), "50".into()));
            let refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            EndpointCall::get(format!("/v1/nexus/datasets/ledger?{}", url_search_params(&refs)))
        }
        "trainingRowsRemove" => match o.get("lineage_or_peer").and_then(Value::as_str) {
            Some(key) if SOURCE_KEY.is_match(key) => {
                EndpointCall::post("/v1/nexus/datasets/unlearn", json!({ "lineage_or_peer": key }))
            }
            _ => return Err("Invalid source key".to_string()),
        },
        "trainingFileCheck" => EndpointCall::post(
            "/v1/nexus/datasets/import",
            Value::Object(pick_keys(&o, &["format", "member"])),
        ),
        // UIX-14: consent records; the same rules as in endpoints.ts. SECURITY: adding and revoking are sensitive actions;
        // only an unrevoked record of the picture kind can be added from the window (CWE-915); the runtime refuses an unwritten one.
        "mediaConsents" => EndpointCall::get("/v1/nexus/media/consent"),
        "mediaConsentAdd" => {
            let mut body = pick_keys(&o, &["id", "subject", "purpose", "granted_date"]);
            body.insert("scope".into(), json!("face-identity"));
            body.insert("written".into(), json!(o.get("written") == Some(&Value::Bool(true))));
            EndpointCall::post("/v1/nexus/media/consent", Value::Object(body))
        }
        "mediaConsentRevoke" => EndpointCall::post("/v1/nexus/media/consent/revoke", Value::Object(pick_keys(&o, &["id", "date"]))),
        // UIX-23: the printed text of one picture.
        "ocrRead" => EndpointCall::post("/v1/nexus/ocr", Value::Object(pick_keys(&o, &["image", "model"]))),
        // UIX-38: the shell sends the file as raw bytes, so only `data` counts (see crate::bridge).
        "verifyFile" => EndpointCall::post("/v1/nexus/production/verify-file", Value::Object(pick_keys(&o, &["data"]))),
        // UIX-23. SECURITY: `bench` is not passed on, so a received skill stays in quarantine (NIST SI-3).
        "meshConfig" => EndpointCall::get("/v1/nexus/mesh/config"),
        "meshSkillExport" => EndpointCall::post(
            "/v1/nexus/skills/export",
            Value::Object(pick_keys(&o, &["namespace", "name", "version", "tags", "include_rows", "include_claims"])),
        ),
        "meshSkillImport" => EndpointCall::post("/v1/nexus/skills/import", Value::Object(pick_keys(&o, &["capsule_b64"]))),
        "runtimeConfigReset" => EndpointCall::post("/v1/nexus/runtime/config/reset", json!({})),
        // UIX-38: change the parts of a combined model. SECURITY: documented keys only (CWE-915).
        "compositeAdd" => EndpointCall::post(
            "/v1/nexus/composites/add-component",
            Value::Object(pick_keys(&o, &["container_name", "add"])),
        ),
        "compositeRemove" => EndpointCall::post(
            "/v1/nexus/composites/remove-component",
            Value::Object(pick_keys(&o, &["container_name", "component_id"])),
        ),
        "compositeRelink" => EndpointCall::post(
            "/v1/nexus/composites/relink",
            Value::Object(pick_keys(&o, &["container_name", "blob_sha256", "new_rel_path"])),
        ),
        "compositeUndo" => EndpointCall::post(
            "/v1/nexus/composites/rollback",
            Value::Object(pick_keys(&o, &["container_name"])),
        ),
        "compositeCompact" => EndpointCall::post(
            "/v1/nexus/composites/compact",
            Value::Object(pick_keys(&o, &["container_name"])),
        ),
        // UIX-17: paired trials of an installed model on the processor.
        "tunerProfile" => EndpointCall::post(
            "/v1/nexus/tuner/profile",
            Value::Object(pick_keys(&o, &["model", "target_tok_per_sec", "max_tokens", "repeats"])),
        ),
        "galleryItem" | "galleryVerify" | "galleryRemove" => {
            let id = units_lossy(&param(o.get("id"), ""));
            // SECURITY: an output id is one path segment of the runtime's own shape; anything else is refused (CWE-22).
            if !OUTPUT_ID.is_match(&id) {
                return Err("Invalid output id".to_string());
            }
            match action {
                "galleryItem" => EndpointCall::get(format!("/v1/nexus/gallery/{id}")),
                "galleryVerify" => EndpointCall::post("/v1/nexus/production/verify-output", json!({ "id": id })),
                _ => EndpointCall::post("/v1/nexus/gallery/remove", json!({ "id": id })),
            }
        }
        // UIX-13: the background jobs the window can list, stop and continue.
        "jobsList" => EndpointCall::get("/v1/nexus/jobs"),
        // Studio recipes and the memory plan (LTX-D1, LTX-E7). SECURITY: same rules as endpoints.ts: documented keys only,
        // also inside `ask` and `job` (CWE-915); `mode` and `confirmed` of a plan are never passed on.
        "mediaRecipes" => EndpointCall::get("/v1/nexus/media/recipes"),
        "mediaTurnQueue" => {
            let mut m = pick_keys(&o, &["turn", "key", "recipe", "ask", "from"]);
            let ask = pick_keys(&obj(m.get("ask")), &["prompt", "avoid", "seed", "strength", "settings"]);
            m.insert("ask".into(), Value::Object(ask));
            EndpointCall::post("/v1/nexus/jobs/media-turn", Value::Object(m))
        }
        "mediaTurnGet" => EndpointCall::get(media_turn_path(&o)?),
        "mediaPlan" => {
            let mut m = pick_keys(&o, &["job", "resident", "allow_preview", "allow_sliced"]);
            let job = pick_keys(
                &obj(m.get("job")),
                &["engine", "width", "height", "steps", "frames", "decode", "attention"],
            );
            m.insert("job".into(), Value::Object(job));
            EndpointCall::post("/v1/nexus/media/plan", Value::Object(m))
        }
        "generatorsGet" => EndpointCall::get("/v1/nexus/generators"),
        "outputsList" => EndpointCall::get("/v1/nexus/production/outputs"),
        "outputGet" => EndpointCall::get(output_path(&o)?),
        "tasksList" => EndpointCall::get("/v1/nexus/tasks"),
        // Network training and adapter generations (NT-09). SECURITY: documented keys only (CWE-20, CWE-915); both
        // changes are sensitive actions (native confirmation + audit). A generation change is limited to enable,
        // disable and delete: "add" takes a path or job id and stays with the `.nxu` tools and the command line, so
        // no path crosses this route (NIST AC-6). The runtime validates the model name and update id again.
        "networkTrainingGet" => EndpointCall::get("/v1/nexus/network/training"),
        "networkTrainingSet" => {
            EndpointCall::post("/v1/nexus/network/training", Value::Object(pick_keys(&o, &["model", "enabled", "publish"])))
        }
        // Lessons between models (DST-7). SECURITY: the window can change the level or ask for one lesson now, nothing
        // else: models, row files, limits and folders stay in the person's file (CWE-22, CWE-915, NIST AC-6).
        "lessonsGet" => EndpointCall::get("/v1/nexus/training/lessons"),
        "lessonsSet" => EndpointCall::post("/v1/nexus/training/lessons", Value::Object(pick_keys(&o, &["level", "run"]))),
        // LoRA jobs for other machines (LTS-8). SECURITY: `op` is fixed per action, so a body can never turn one action
        // into another (CWE-915); what signs, sends, checks or removes is a sensitive action (NIST AC-3, AC-4).
        "loraOrders" => EndpointCall::get(LORA_ORDERS_PATH),
        "loraOrderKey" => lora_order("key", &o, &[]),
        "loraOrderNew" => lora_order(
            "order",
            &o,
            &["name", "model", "data", "heldout", "placement", "providers", "public", "rank", "alpha", "lr", "steps", "batch", "max_hours", "valid_days", "price_cap"],
        ),
        "loraOrderRelease" => lora_order("release", &o, &["job_cid", "claim_cid", "confirmed"]),
        "loraOrderCheck" => lora_order("check", &o, &["job_cid", "answers", "max_resident_mb"]),
        "loraOrderForget" => lora_order("forget", &o, &["job_cid"]),
        "generationsGet" => EndpointCall::get("/v1/nexus/adapters/generations"),
        "generationsSet" => {
            // SECURITY: allow-list of actions (CWE-20); the same list as GENERATION_ACTIONS in endpoints.ts.
            if !matches!(o.get("action").and_then(Value::as_str), Some("enable" | "disable" | "delete")) {
                return Err("Invalid generation action".to_string());
            }
            EndpointCall::post("/v1/nexus/adapters/generations", Value::Object(pick_keys(&o, &["model", "action", "update_id"])))
        }
        // Category database (docs/features/catdb-context.md). SECURITY: documented keys only (CWE-20, CWE-915) and an
        // allow-list of operations (the same list as CATDB_OPS in endpoints.ts); the runtime is off until the person
        // turns it on (catdbConfigSet is sensitive) and validates every name, size and link again (no fetch, CWE-918).
        "catdbConfig" => EndpointCall::get("/v1/nexus/catdb/config"),
        "catdbConfigSet" => {
            EndpointCall::post("/v1/nexus/catdb/config", Value::Object(pick_keys(&o, &["enabled", "auto_bound"])))
        }
        "catdbList" => EndpointCall::get("/v1/nexus/catdb/list"),
        "catdbOp" => {
            if !matches!(
                o.get("op").and_then(Value::as_str),
                Some(
                    "create" | "stats" | "categories" | "add_category" | "teach" | "forget" | "passages" | "classify"
                        | "context" | "research_lookup" | "research_remember" | "bind"
                        // NTI-107: the notebook view (answers from picked sources, citations opened by id).
                        | "notebook_ask" | "notebook_overview" | "notebook_passage"
                )
            ) {
                return Err("Invalid catdb operation".to_string());
            }
            EndpointCall::post(
                "/v1/nexus/catdb/op",
                Value::Object(pick_keys(
                    &o,
                    &[
                        "op", "db", "category", "text", "source", "passage_id", "prompt", "beam", "k", "max_chars", "limit",
                        "offset", "url", "title", "ttl_days", "model", "document", "name", "chunk_chars", "documents",
                        "categories",
                    ],
                )),
            )
        }
        // Site learning (docs/features/site-learning.md). SECURITY: the same allow-lists as SITES_OPS / SITES_KEYS /
        // SITES_SETTINGS_KEYS in endpoints.ts (CWE-20, CWE-915); settings use the runtime's narrow merge route, which
        // cannot touch private-host exceptions, proxies, CAs or trusted bundle keys (CWE-918).
        // Embodied memory (docs/features/embodied-databases.md, EMB-13b). SECURITY: same rules as endpoints.ts: status,
        // tool list and the two switches only (the window never runs a tool); a missing switch is false, a non-boolean
        // is refused (NIST AC-3, CWE-20).
        "embodbStatus" => EndpointCall::get("/v1/nexus/embodb/status"),
        "embodbTools" => EndpointCall::get("/v1/nexus/embodb/tools"),
        "embodbConfigSet" => {
            let mut m = Map::new();
            for k in ["enabled", "allow_write"] {
                let v = match o.get(k) {
                    None => false,
                    Some(Value::Bool(v)) => *v,
                    Some(_) => return Err(format!("Invalid {k}")),
                };
                m.insert(k.into(), Value::Bool(v));
            }
            EndpointCall::post("/v1/nexus/embodb/config", Value::Object(m))
        }
        // Remote hands "I'm here" switch (docs/features/remote-hands-presence.md, ENW-33). SECURITY: same rules as
        // endpoints.ts: the caller's body is ignored and one fixed boolean is sent (CWE-20, CWE-73).
        "handsPresenceGet" => EndpointCall::get("/v1/nexus/hands/presence"),
        "handsPresenceHere" => EndpointCall::post("/v1/nexus/hands/presence", serde_json::json!({"here": true})),
        "handsPresenceAway" => EndpointCall::post("/v1/nexus/hands/presence", serde_json::json!({"here": false})),
        // NXDB stores as chat context (docs/features/nxdb-chat-context.md, NXDB-39b). SECURITY: documented keys only
        // (CWE-915); the config change is a patch and sensitive (native confirmation + audit); the preview names a
        // registered store, never a path (CWE-22); the runtime validates everything again.
        "nxdbConfig" => EndpointCall::get("/v1/nexus/nxdb/config"),
        "nxdbConfigSet" => EndpointCall::post("/v1/nexus/nxdb/config", Value::Object(nxdb_config_body(&o)?)),
        "nxdbList" => EndpointCall::get("/v1/nexus/nxdb/list"),
        "nxdbContext" => {
            EndpointCall::post("/v1/nexus/nxdb/context", Value::Object(pick_keys(&o, &["store", "question"])))
        }
        // NXDB-52: one store operation through the runtime's jailed helper. SECURITY: the same allow-list of
        // operations and keys as NXDB_OPS / NXDB_OP_KEYS in endpoints.ts (CWE-20, CWE-915); a store is named, never a
        // path (CWE-22).
        "nxdbOp" => {
            if !matches!(
                o.get("op").and_then(Value::as_str),
                Some("stats" | "passages" | "research_lookup" | "teach" | "forget" | "research_remember" | "import")
            ) {
                return Err("Invalid nxdb operation".to_string());
            }
            EndpointCall::post(
                "/v1/nexus/nxdb/op",
                Value::Object(pick_keys(
                    &o,
                    &[
                        "store", "op", "topic", "text", "source", "id", "url", "title", "ttl_days", "name", "markdown",
                        "chunk_chars", "limit", "offset",
                    ],
                )),
            )
        }
        "uaclPolicyGet" => EndpointCall::get("/v1/nexus/uacl/policy"),
        "uaclPolicySet" => EndpointCall::post(
            "/v1/nexus/uacl/policy",
            Value::Object(pick_keys(&o, &["opt_in_all", "reset", "grant_scopes", "revoke_scopes", "fine_grained"])),
        ),
        "decentralizedDiagnosticsGet" => EndpointCall::get("/v1/nexus/diagnostics/decentralized"),
        "jarvisTurn" => EndpointCall::post(
            "/v1/nexus/jarvis/turn",
            Value::Object(pick_keys(&o, &["transcript", "screen_hash", "dy", "pinch_distance", "irreversible_action", "user_confirmed"])),
        ),
        "bandwidthFitGet" => EndpointCall::get("/v1/nexus/physics/bandwidth-fit"),
        "privacyBrokerDraft" => EndpointCall::post(
            "/v1/nexus/privacy/broker-draft",
            Value::Object(pick_keys(&o, &["broker_id", "name", "privacy_email", "jurisdiction", "requester_name", "requester_location", "user_confirmed_send"])),
        ),
        "staffBotsList" => EndpointCall::get("/v1/nexus/staff/bots"),
        "staffBotAction" => EndpointCall::post(
            "/v1/nexus/staff/bots",
            Value::Object(pick_keys(&o, &["action", "bot_id", "role", "provider_flavor", "tier", "task"])),
        ),
        "sitesList" => EndpointCall::get("/v1/nexus/catdb/sites"),
        "sitesSettingsSet" => EndpointCall::post(
            "/v1/nexus/catdb/sites/settings",
            Value::Object(pick_keys(
                &o,
                &[
                    "enabled", "refresh_days", "auto_refresh", "max_pages_per_site", "max_depth", "min_host_delay_ms",
                    "pages_per_tick", "max_pages_per_hour", "use_sitemaps", "pages_per_user_per_day",
                ],
            )),
        ),
        "sitesOp" => {
            if !matches!(
                o.get("op").and_then(Value::as_str),
                Some(
                    "learn" | "pages" | "set_refresh" | "pause" | "resume" | "forget" | "changes" | "suggest" | "key"
                        | "stats"
                )
            ) {
                return Err("Invalid site operation".to_string());
            }
            let mut body = pick_keys(
                &o,
                &["op", "learn", "site_id", "limit", "refresh_days", "auto_refresh", "forget_passages", "generation", "text"],
            );
            if let Some(l) = body.get("learn").cloned() {
                // Same rule as obj() in endpoints.ts: anything but a plain object becomes {}.
                let lo = obj(Some(&l));
                body.insert(
                    "learn".into(),
                    Value::Object(pick_keys(
                        &lo,
                        &[
                            "url", "requested_by", "catdb", "category", "whole_host", "max_pages", "max_depth", "refresh_days",
                            // NTI-11 follow-up: the runtime refuses it unless the operator turned `render_javascript` on in
                            // sitelearn.json (not a window setting) and the render helper is installed.
                            "auto_refresh", "render_javascript",
                        ],
                    )),
                );
            }
            EndpointCall::post("/v1/nexus/catdb/sites/op", Value::Object(body))
        }
        "taskGet" | "taskCancel" => {
            let id = units_lossy(&param(o.get("task_id"), ""));
            // SECURITY: a task id is one path segment of the runtime's own shape; anything else is refused (CWE-22).
            if !TASK_ID.is_match(&id) {
                return Err("Invalid task_id".to_string());
            }
            if action == "taskCancel" {
                EndpointCall::post(format!("/v1/nexus/tasks/{id}/cancel"), Value::Object(Map::new()))
            } else {
                // `from`: first streamed chunk wanted, a whole number 0..=1000000 (anything else reads as 0).
                let from = o
                    .get("from")
                    .and_then(Value::as_f64)
                    .filter(|f| f.fract() == 0.0 && (0.0..=1_000_000.0).contains(f))
                    .unwrap_or(0.0) as u64;
                EndpointCall::get(format!("/v1/nexus/tasks/{id}?from={from}"))
            }
        }
        "jobGet" | "jobResult" | "jobCancel" | "jobResume" => {
            let id = units_lossy(&param(o.get("job_id"), ""));
            // SECURITY: a job id is one path segment of the runtime's own shape; anything else is refused (CWE-22).
            if !JOB_ID.is_match(&id) {
                return Err("Invalid job_id".to_string());
            }
            let path = format!("/v1/nexus/jobs/{}", enc(&utf16_units(&id))?);
            match action {
                "jobResult" => EndpointCall::get(format!("{path}/result")),
                "jobCancel" => EndpointCall::post(format!("{path}/cancel"), json!({})),
                "jobResume" => EndpointCall::post(format!("{path}/resume"), json!({})),
                _ => EndpointCall::get(path),
            }
        }
        "sweepsStart" => EndpointCall::post("/v1/nexus/sweeps/start", Value::Object(o)),
        "sweepsStep" => EndpointCall::post("/v1/nexus/sweeps/step", Value::Object(o)),
        "quorumsSave" => EndpointCall::post("/v1/nexus/quorums", Value::Object(o)),
        "quorumsDelete" => {
            let id = units_lossy(&param(o.get("quorum_id"), ""));
            // SECURITY: a quorum id is one path segment; separators are refused instead of encoded (CWE-22).
            if !PEER_ID.is_match(&id) {
                return Err("Invalid quorum_id".to_string());
            }
            EndpointCall {
                method: "DELETE",
                path: format!("/v1/nexus/quorums/{}", enc(&utf16_units(&id))?),
                body: None,
            }
        }
        "stateDiff" => EndpointCall::post("/v1/nexus/state/diff", Value::Object(o)),
        "stateFork" => EndpointCall::post("/v1/nexus/state/fork", Value::Object(o)),
        "apiSurface" => EndpointCall::get("/v1/nexus/api/surface"),
        _ => return Err(not_allowed(action)),
    })
}

fn not_allowed(action: &str) -> String {
    format!("Action is not allowed: {}", utf16_prefix(action, 64))
}

/// Resolves a window-supplied action into an HTTP call.
/// @param action the untrusted action value (None = missing).
/// @param body the untrusted body (None or null = no body).
/// @returns Err with the TypeScript message when the action is not allow-listed or a parameter is invalid.
pub fn resolve_endpoint(
    table: Table,
    action: Option<&Value>,
    body: Option<&Value>,
) -> Result<EndpointCall, String> {
    let name = match action {
        Some(Value::String(s)) if has_action(table, s) => s.as_str(),
        other => {
            return Err(format!(
                "Action is not allowed: {}",
                utf16_prefix(&js_to_string(other), 64)
            ))
        }
    };
    match table {
        Table::Proxy => proxy(name, body),
        Table::Runtime => runtime(name, body),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The three workflow-v1 calls that change a job send exactly the path and fields of the shared example, which
    /// `desktop_calls_fit_the_request_types` in crates/nexus-proxy parses with the proxy's own request types. Until
    /// 2026-12-26 the names differed and the proxy refused every one of these calls after the person had said yes.
    #[test]
    fn workflow_calls_send_the_fields_of_the_shared_example() {
        let example: Value = serde_json::from_str(include_str!(
            "../../../registry/examples/workflow-v1/desktop-calls.example.json"
        ))
        .unwrap();
        for (action, call) in example.as_object().unwrap() {
            let mut body = call["body"].clone();
            body["job_id"] = json!("job_1");
            // An extra field must not reach the proxy, which refuses unknown ones.
            body["approver_id"] = json!("someone-else");
            let got = resolve_endpoint(Table::Proxy, Some(&json!(action)), Some(&body)).unwrap();
            assert_eq!(got.path, call["path"], "{action}");
            assert_eq!(got.body.as_ref(), Some(&call["body"]), "{action}");
        }
    }

    #[test]
    fn resolves_and_encodes() {
        let c = resolve_endpoint(
            Table::Proxy,
            Some(&json!("toolsRoute")),
            Some(&json!({"q": " a/b c ", "top_k": "1e1"})),
        )
        .unwrap();
        assert_eq!(c.path, "/nexus/tools/route?q=a%2Fb%20c&top_k=10");
        let c = resolve_endpoint(
            Table::Proxy,
            Some(&json!("memoriesList")),
            Some(&json!({"session_id": "a b", "limit": 9999})),
        )
        .unwrap();
        assert_eq!(c.path, "/nexus/memories?session_id=a+b&limit=500");
        let e = resolve_endpoint(Table::Proxy, Some(&json!("__proto__")), None).unwrap_err();
        assert_eq!(e, "Action is not allowed: __proto__");
        let e = resolve_endpoint(
            Table::Runtime,
            Some(&json!("sweepPeersRemove")),
            Some(&json!({"peer_id": "../x"})),
        )
        .unwrap_err();
        assert_eq!(e, "Invalid peer_id");
        let c = resolve_endpoint(
            Table::Runtime,
            Some(&json!("governorEvaluate")),
            Some(&json!({"config": {}, "prompt": "p"})),
        )
        .unwrap();
        assert_eq!(c.body, Some(json!({"prompt": "p"})));
        let c = resolve_endpoint(
            Table::Runtime,
            Some(&json!("tuneForDevice")),
            Some(&json!({"apply": true, "x": 1})),
        )
        .unwrap();
        assert_eq!(c.body, Some(json!({"apply": false, "x": 1})));
        assert_eq!(
            resolve_endpoint(Table::Proxy, None, None).unwrap_err(),
            "Action is not allowed: undefined"
        );
    }

    /// CSH-46/48: the four routes of installed community items keep only their own keys (CWE-915).
    #[test]
    fn community_item_bodies_keep_only_the_documented_keys() {
        let all = json!({"cid": "bafkreix", "manifest": "{}", "model": "a.gguf", "path": "/etc/passwd", "force": true});
        let call = |action: &str| resolve_endpoint(Table::Runtime, Some(&json!(action)), Some(&all)).unwrap();
        let c = call("shareInstalled");
        assert_eq!((c.method, c.path.as_str(), c.body), ("GET", "/v1/nexus/swarm/share/installed", None));
        for (action, path, body) in [
            ("shareUse", "/v1/nexus/swarm/share/use", json!({"manifest": "{}", "model": "a.gguf"})),
            ("shareStopUse", "/v1/nexus/swarm/share/stop", json!({"cid": "bafkreix", "model": "a.gguf"})),
            ("shareRemove", "/v1/nexus/swarm/share/remove", json!({"cid": "bafkreix"})),
        ] {
            let c = call(action);
            assert_eq!((c.method, c.path.as_str(), c.body), ("POST", path, Some(body)), "{action}");
        }
        // `model` is for adapters only: a request without one sends none.
        let c = resolve_endpoint(Table::Runtime, Some(&json!("shareUse")), Some(&json!({"manifest": "{}"}))).unwrap();
        assert_eq!(c.body, Some(json!({"manifest": "{}"})));
    }

    /// CSH-28: the address of an item is encoded, and the search filter passes only as a real yes (CWE-74, CWE-20).
    #[test]
    fn proof_records_are_read_by_address_and_filtered_by_a_real_yes() {
        let call = |action: &str, body: Value| resolve_endpoint(Table::Runtime, Some(&json!(action)), Some(&body)).unwrap();
        let c = call("shareProof", json!({"cid": "a&x=../../etc#", "path": "/etc/passwd"}));
        assert_eq!(
            (c.method, c.path.as_str(), c.body),
            ("GET", "/v1/nexus/swarm/share/proof?cid=a%26x%3D..%2F..%2Fetc%23", None)
        );
        let search = |v: Value| call("shareSearch", json!({"q": "x", "with_proof": v})).path;
        assert_eq!(search(json!(true)), "/v1/nexus/swarm/share/search?q=x&limit=50&with_proof=true");
        for no in [json!(false), json!("true"), json!(1), Value::Null] {
            assert_eq!(search(no), "/v1/nexus/swarm/share/search?q=x&limit=50");
        }
    }

    /// CSH-54/57/50: publishers and votes: queries are encoded, bodies keep only their own keys (CWE-74, CWE-915).
    #[test]
    fn publishers_and_votes_pass_only_what_they_name() {
        let call = |action: &str, body: Value| {
            let c = resolve_endpoint(Table::Runtime, Some(&json!(action)), Some(&body)).unwrap();
            (c.method, c.path, c.body)
        };
        let share = |p: &str| format!("/v1/nexus/swarm/share/{p}");
        assert_eq!(call("sharePublishers", json!({"key": "x"})), ("GET", share("publishers"), None));
        assert_eq!(call("sharePublisher", json!({"key": "a&mature=true"})), ("GET", share("publisher?key=a%26mature%3Dtrue"), None));
        assert_eq!(call("sharePublisher", json!({"key": "a", "mature": true})), ("GET", share("publisher?key=a&mature=true"), None));
        assert_eq!(call("sharePublisher", json!({"key": "a", "mature": "true"})).1, share("publisher?key=a"));
        assert_eq!(call("shareVotes", json!({"cid": "../x#"})), ("GET", share("votes?cid=..%2Fx%23"), None));
        let all = json!({"key": "k", "action": "trust", "name": "n", "cid": "c", "works": true, "with": "w", "note": "t", "at": 5, "force": true});
        for (action, path, body) in [
            ("sharePublisherSet", "publishers", json!({"key": "k", "action": "trust", "name": "n"})),
            ("shareVotesAsk", "votes", json!({"cid": "c"})),
            ("shareVote", "vote", json!({"cid": "c", "works": true, "with": "w", "note": "t"})),
        ] {
            assert_eq!(call(action, all.clone()), ("POST", share(path), Some(body)), "{action}");
        }
        assert_eq!(call("shareKeeps", json!({"cid": "x"})), ("GET", share("keep"), None));
        let all = json!({"cid": "c", "days": 14, "announce": true, "cap_gb": 5, "on": true, "root": "r", "until": 9, "reason": "spam", "note": "t"});
        for (action, path, body) in [
            ("shareKeep", "keep", json!({"cid": "c", "days": 14, "announce": true})),
            ("shareKeepStop", "keep/stop", json!({"cid": "c"})),
            ("shareKeepers", "keepers", json!({"cid": "c"})),
            ("shareNeeded", "needed", json!({})),
            ("shareHelp", "keep/help", json!({"on": true})),
            ("shareReport", "report", json!({"cid": "c", "reason": "spam", "note": "t"})),
            ("shareSpace", "space", json!({"cap_gb": 5})),
        ] {
            assert_eq!(call(action, all.clone()), ("POST", share(path), Some(body)), "{action}");
        }
        assert_eq!(call("shareCollection", json!({"cid": "a&b"})), ("GET", share("collection?cid=a%26b"), None));
        // CSH-49: three forms of one question; nothing else passes.
        assert_eq!(call("shareRelated", json!({"x": 1})), ("GET", share("related"), None));
        assert_eq!(call("shareRelated", json!({"cid": "../x#", "mature": "true"})).1, share("related?cid=..%2Fx%23"));
        assert_eq!(call("shareRelated", json!({"model": "a b.gguf", "mature": true})).1, share("related?model=a+b.gguf&mature=true"));
        assert!(call("shareSearch", json!({"trusted": true})).1.ends_with("&trusted=true"));
        assert!(!call("shareSearch", json!({"trusted": "true"})).1.contains("trusted"));
    }

    /// CSH-47: both addresses of a comparison are encoded, and nothing else passes (CWE-74, CWE-915).
    #[test]
    fn a_comparison_of_two_versions_names_both_by_address() {
        let c = resolve_endpoint(
            Table::Runtime,
            Some(&json!("shareChanges")),
            Some(&json!({"from": "a&to=x", "to": "../../etc#", "path": "/etc/passwd"})),
        )
        .unwrap();
        assert_eq!(
            (c.method, c.path.as_str(), c.body),
            ("GET", "/v1/nexus/swarm/share/changes?from=a%26to%3Dx&to=..%2F..%2Fetc%23", None)
        );
    }

    #[test]
    fn nxdb_bodies_keep_only_the_documented_keys() {
        let set = |b: Value| resolve_endpoint(Table::Runtime, Some(&json!("nxdbConfigSet")), Some(&b));
        let c = set(json!({"enabled": true, "x": 1, "stores": [{"name": "wiki", "path": "/s/wiki", "model": "q", "extra": "/etc"}]}))
            .unwrap();
        assert_eq!(c.path, "/v1/nexus/nxdb/config");
        assert_eq!(c.body, Some(json!({"enabled": true, "stores": [{"name": "wiki", "path": "/s/wiki", "model": "q"}]})));
        // A switch alone sends no `stores`, so the runtime keeps the saved list.
        assert_eq!(set(json!({"auto_bound": false})).unwrap().body, Some(json!({"auto_bound": false})));
        let too_many: Vec<Value> = (0..65).map(|_| json!({})).collect();
        for bad in [json!({"stores": "x"}), json!({"stores": [1]}), json!({"stores": [[]]}), json!({"stores": too_many})] {
            assert_eq!(set(bad).unwrap_err(), "Invalid stores");
        }
        let c = resolve_endpoint(
            Table::Runtime,
            Some(&json!("nxdbContext")),
            Some(&json!({"store": "wiki", "question": "q", "path": "/etc"})),
        )
        .unwrap();
        assert_eq!((c.path.as_str(), c.body), ("/v1/nexus/nxdb/context", Some(json!({"store": "wiki", "question": "q"}))));
    }
}
