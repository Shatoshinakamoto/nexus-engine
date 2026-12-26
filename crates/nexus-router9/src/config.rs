//! File: crates/nexus-router9/src/config.rs
//!
//! Purpose: the router's configuration: providers (where models live), combos (named groups of models with a
//! routing strategy), aliases (client model names such as `claude-haiku-*` mapped to a combo) and settings
//! (timeouts, Ollama context and keep-alive policy). Loaded from one JSON file the person edits through the
//! desktop 9router tab or by hand.
//! Inputs: the JSON file (person-controlled, local), environment variables named by `key_env` (API keys).
//! Outputs: a validated `Config`.
//! Security:
//!  - API keys are never stored in the file: a provider names the environment variable that holds its key
//!    (`key_env`), so the file can be shared or archived without secrets (CWE-312, CWE-798; NIST IA-5(7)).
//!  - Base URLs are checked: http/https only, no userinfo, no unresolved `{placeholders}` (CWE-918 hygiene;
//!    the file is local and person-owned, so this guards against mistakes, not a remote attacker).
//!  - Every list and string has a size cap so a damaged file cannot exhaust memory (CWE-400, CWE-770).
//!  - Timeouts are clamped to sane ranges: a zero timeout would hang forever, a huge one would hide failures.
//! Dependencies: serde, serde_json.

use crate::spend::{Budget, Client, Price};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Largest config file accepted, in bytes.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;
/// Most providers / combos / members per combo / aliases accepted.
pub const MAX_PROVIDERS: usize = 128;
pub const MAX_COMBOS: usize = 128;
pub const MAX_MEMBERS: usize = 32;
pub const MAX_ALIASES: usize = 128;
/// Longest id, name, model or URL string accepted.
pub const MAX_STR: usize = 512;
/// Most models the warm pool keeps loaded.
pub const MAX_POOL: usize = 12;

/// Wire format a provider speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// Ollama native `/api/chat` (NDJSON stream). Lets the router set `num_ctx` and `keep_alive`, see load state.
    Ollama,
    /// OpenAI Chat Completions (`/chat/completions`, SSE). LM Studio, llama.cpp, vLLM, NEXUS runtime, most clouds.
    Openai,
    /// Anthropic Messages (`/messages`, SSE).
    Anthropic,
}

/// One place models are served from.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Provider {
    /// Short id used as the model prefix: `<id>/<model>`.
    pub id: String,
    pub format: Format,
    /// Base URL without the endpoint path, e.g. `http://127.0.0.1:11434` or `https://api.groq.com/openai/v1`.
    pub base_url: String,
    /// Name of the environment variable holding the API key; `None` for local servers.
    #[serde(default)]
    pub key_env: Option<String>,
    /// Disabled providers are skipped by routing.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// `NTI-28`: largest output-token count this provider accepts per request. Clients such as Claude Code (32000)
    /// and Qwen Code (32768) ask for more than the NEXUS runtime's hard cap (4096, which refuses rather than trims);
    /// the router trims `max_tokens` / `num_predict` to this value instead of letting every request fail. `None` =
    /// pass the client's value through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
    /// NSR-40: a nexus-p2p-network gateway (OpenAI format). Models may carry `#selector` (see `p2p.rs`), which
    /// becomes `X-P2P-*` headers; the warm pool never holds these models (nothing to load on this computer).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub network: bool,
    /// NSR-41: the selector used when a model names none of its own (e.g. `tier=apex,trust=trusted`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_defaults: Option<String>,
}

fn yes() -> bool {
    true
}

/// A combo member: either a bare `"provider/model"` string or an object with tags for the smart strategy.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Member {
    Plain(String),
    Tagged {
        model: String,
        #[serde(default)]
        tags: Vec<String>,
    },
}

impl Member {
    /// The `provider/model` string.
    pub fn model(&self) -> &str {
        match self {
            Member::Plain(m) => m,
            Member::Tagged { model, .. } => model,
        }
    }
    /// Smart-strategy tags (`code`, `chat`, `vision`, `long`, `fast`, `reasoning`, ...).
    pub fn tags(&self) -> &[String] {
        match self {
            Member::Plain(_) => &[],
            Member::Tagged { tags, .. } => tags,
        }
    }
}

/// How a combo orders its members for each request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Strategy {
    /// Members in listed order; the next one is tried when one fails.
    Fallback,
    /// Rotate the first member every `sticky_limit` requests; the rest stay as fallbacks.
    RoundRobin,
    /// Pick by what the request needs (tools, pictures, code, length) with session stickiness.
    Smart,
    /// Ask every member, then a judge model writes one answer.
    Fusion,
    /// NEXUS addition: prefer members that are already loaded in memory, then listed order.
    WarmFirst,
    /// The cheapest model for this request first (spend.rs prices); models without a known price last.
    LowestCost,
    /// The model that answers the fewest requests right now first.
    LeastBusy,
    /// The model that starts answering soonest first, as measured since the router started.
    LowestLatency,
    /// NEXUS addition: the first member (or the member tagged `lead`) answers and may hand sub-tasks to the other,
    /// already-loaded members through a router-run `nexus_delegate` tool. Built for a warm pool of local models.
    Swarm,
}

/// Smart-switch settings (port of 9router's smartPolicy / confidenceThreshold / sessionSticky).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SmartCfg {
    /// `smart` (switch when confident), `strict` (lock the session's first pick) or `per-turn` (no stickiness).
    #[serde(default = "default_policy")]
    pub policy: String,
    /// Confidence (0..1) needed to switch away from the session's current model.
    #[serde(default = "default_threshold")]
    pub threshold: f64,
    /// Optional router model (`provider/model`) that picks the member, like 9router's System One / jev router but
    /// any model works, local included (a small warm model is best). When unset or when it fails, the built-in
    /// heuristic decides. Only the choice among configured members is taken from its answer.
    #[serde(default)]
    pub router_model: Option<String>,
    /// Longest wait for the router model's choice, seconds (then the heuristic decides).
    #[serde(default = "default_router_timeout")]
    pub router_timeout_s: u64,
}

fn default_router_timeout() -> u64 {
    20
}

/// Swarm settings: how much the lead may delegate per request.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SwarmCfg {
    /// Lead turns that may contain delegations (then the lead must answer).
    #[serde(default = "default_rounds")]
    pub max_rounds: u32,
    /// Delegations run per lead turn (extra ones are refused with a note to the lead).
    #[serde(default = "default_delegations")]
    pub max_delegations: u32,
    /// Longest answer a worker may write, tokens.
    #[serde(default = "default_worker_tokens")]
    pub worker_max_tokens: u32,
}

fn default_rounds() -> u32 {
    4
}
fn default_delegations() -> u32 {
    4
}
fn default_worker_tokens() -> u32 {
    1024
}

impl Default for SwarmCfg {
    fn default() -> Self {
        SwarmCfg {
            max_rounds: default_rounds(),
            max_delegations: default_delegations(),
            worker_max_tokens: default_worker_tokens(),
        }
    }
}

/// One model the warm pool keeps loaded.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct PoolMember {
    /// `provider/model` of an Ollama-format provider.
    pub model: String,
    /// `lead`, `worker`, `fast`, `router`, `code`, `vision` (shown in the tab, used by swarm `auto`).
    #[serde(default)]
    pub role: String,
    /// Window the model is loaded with; requests that fit reuse it (no reload).
    pub num_ctx: u32,
}

/// Warm pool: a planned set of local models kept loaded together instead of loading and unloading per request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PoolCfg {
    pub enabled: bool,
    pub members: Vec<PoolMember>,
    /// Keep-alive sent with pool loads; `-1` keeps them until the pool is released.
    pub keep_alive: String,
    /// Seconds between keeper checks.
    pub check_s: u64,
    /// While the pool is on, a cold local model outside the pool is only used as the last resort (loading it could
    /// push warm pool models out of memory).
    pub protect: bool,
    /// Memory kept free when planning, percent of the budget.
    pub headroom_pct: u32,
    /// Graphics memory to plan with, GiB (Ollama does not report it). 0 = plan with system RAM only.
    pub vram_gb: f64,
    /// Also plan with RAM that other programs hold only as file cache (memory-mapped model files and the like).
    /// Off by default: the OS frees that cache when the pool loads, which slows those programs.
    #[serde(default)]
    pub use_cache: bool,
    /// The `OLLAMA_NUM_PARALLEL` the Ollama server runs with (the router can't read another process's settings).
    /// Each parallel slot keeps its own context window, so memory per model grows with it. 1..16.
    #[serde(default = "one")]
    pub ollama_parallel: u32,
}

impl Default for PoolCfg {
    fn default() -> Self {
        PoolCfg {
            enabled: false,
            members: Vec::new(),
            keep_alive: "-1".into(),
            check_s: 60,
            protect: true,
            headroom_pct: 15,
            vram_gb: 0.0,
            use_cache: false,
            ollama_parallel: 1,
        }
    }
}

fn default_policy() -> String {
    "smart".into()
}
fn default_threshold() -> f64 {
    0.8
}

impl Default for SmartCfg {
    fn default() -> Self {
        SmartCfg {
            policy: default_policy(),
            threshold: default_threshold(),
            router_model: None,
            router_timeout_s: default_router_timeout(),
        }
    }
}

/// A named group of models with a routing strategy. Clients send the combo name as the model.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Combo {
    pub name: String,
    pub strategy: Strategy,
    pub models: Vec<Member>,
    /// Round robin: requests per member before rotating (9router `stickyRoundRobinLimit`).
    #[serde(default = "one")]
    pub sticky_limit: u32,
    #[serde(default)]
    pub smart: SmartCfg,
    /// Fusion: judge model (`provider/model`); defaults to the first member.
    #[serde(default)]
    pub judge: Option<String>,
    #[serde(default)]
    pub swarm: SwarmCfg,
}

fn one() -> u32 {
    1
}

/// Router-wide behaviour. Defaults are tuned for local models on one desktop GPU.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// How long Ollama keeps a model in memory after a request (Ollama duration string). 9router sent none (5 min).
    pub keep_alive: String,
    /// Longest wait for a model to load into memory, seconds. 9router aborted at 60 s, before big models load.
    pub load_timeout_s: u64,
    /// Longest wait for the first token after the request was accepted (prompt prefill), seconds.
    pub first_token_timeout_s: u64,
    /// Longest silence between tokens once output started, seconds.
    pub stall_timeout_s: u64,
    /// Smallest Ollama context the router asks for. Ollama's own default can be 4096, too small for agents.
    pub min_num_ctx: u32,
    /// Largest Ollama context the router asks for (memory guard). Requests that need more go to a larger member.
    pub max_num_ctx: u32,
    /// Seconds between status heartbeats sent to a streaming client while it waits.
    pub heartbeat_s: u64,
    /// Ollama thinking: `request` (only when the client asks), `on`, or `off`.
    pub ollama_think: String,
    /// Round robin over local Ollama members rotates only among loaded models (no reload per request).
    pub local_round_robin_warm_only: bool,
    /// Every strategy except fusion puts loaded local members first when the head member is cold.
    pub warm_first_everywhere: bool,
    /// Turn an answer that is only a JSON tool call written as text into a real tool call (small local models).
    pub rescue_text_tool_calls: bool,
    /// `NTI-21`: a member that answers HTTP 429 or 503 is moved to the end of the order for its `Retry-After`
    /// seconds (or `cooldown_default_s` when it sends none), at most this many seconds. 0 turns cooldowns off.
    pub cooldown_max_s: u64,
    /// `NTI-21`: cooldown when a rate-limited answer has no usable `Retry-After` header, seconds.
    pub cooldown_default_s: u64,
    /// ECO-REF-09: after this many failures in a row a member rests for `cooldown_default_s`. 0 turns this off.
    pub failure_limit: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            keep_alive: "30m".into(),
            load_timeout_s: 900,
            first_token_timeout_s: 900,
            stall_timeout_s: 300,
            min_num_ctx: 8192,
            max_num_ctx: 32768,
            heartbeat_s: 5,
            ollama_think: "request".into(),
            local_round_robin_warm_only: true,
            warm_first_everywhere: false,
            rescue_text_tool_calls: true,
            cooldown_max_s: 300,
            cooldown_default_s: 30,
            failure_limit: 3,
        }
    }
}

/// The whole configuration file.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_providers")]
    pub providers: Vec<Provider>,
    #[serde(default)]
    pub combos: Vec<Combo>,
    /// Client model name pattern (`*` wildcard at the end only) -> combo or `provider/model`.
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    /// Model used when a client sends a name nothing matches (e.g. Claude Code's built-in names).
    #[serde(default)]
    pub default_model: Option<String>,
    #[serde(default)]
    pub settings: Settings,
    /// Warm pool (NEXUS addition).
    #[serde(default)]
    pub pool: PoolCfg,
    /// ECO-REF-06: price per `provider/model` (`*` at the end matches the rest), US dollars per million tokens.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub prices: BTreeMap<String, Price>,
    /// ECO-REF-06: a LiteLLM `model_prices_and_context_window.json` on this computer, for prices not listed above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price_file: Option<String>,
    /// ECO-REF-07: spending limits.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub budgets: Vec<Budget>,
    /// ECO-REF-08: apps with a key of their own. When any is listed, every client must send a key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<Client>,
}

fn default_providers() -> Vec<Provider> {
    vec![Provider {
        id: "ollama-local".into(),
        format: Format::Ollama,
        base_url: "http://127.0.0.1:11434".into(),
        key_env: None,
        enabled: true,
        max_output_tokens: None,
        network: false,
        network_defaults: None,
    }]
}

impl Default for Config {
    fn default() -> Self {
        Config {
            providers: default_providers(),
            combos: Vec::new(),
            aliases: BTreeMap::new(),
            default_model: None,
            settings: Settings::default(),
            pool: PoolCfg::default(),
            prices: BTreeMap::new(),
            price_file: None,
            budgets: Vec::new(),
            clients: Vec::new(),
        }
    }
}

/// Validation failure with a person-readable reason (no internals, CWE-209).
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn check_str(what: &str, s: &str) -> Result<(), ConfigError> {
    if s.is_empty() || s.len() > MAX_STR || s.chars().any(|c| c.is_control()) {
        return Err(ConfigError(format!(
            "{what} must be 1-{MAX_STR} printable characters"
        )));
    }
    Ok(())
}

/// SECURITY: allow-list check of an id: letters, digits, `-`, `_`, `.`, `:` only (no path or URL syntax).
fn check_id(what: &str, s: &str) -> Result<(), ConfigError> {
    check_str(what, s)?;
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return Err(ConfigError(format!(
            "{what} may only use letters, digits, '-', '_', '.' and ':'"
        )));
    }
    Ok(())
}

/// SECURITY: base URL sanity (scheme allow-list, no credentials in the URL, no template placeholders).
pub fn check_base_url(url: &str) -> Result<(), ConfigError> {
    check_str("base_url", url)?;
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .ok_or_else(|| ConfigError("base_url must start with http:// or https://".into()))?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(ConfigError(
            "base_url needs a host and must not carry user:password@".into(),
        ));
    }
    if url.contains('{') || url.contains('}') || url.contains(' ') {
        return Err(ConfigError(
            "base_url still has a {placeholder} or a space; fill it in first".into(),
        ));
    }
    Ok(())
}

impl Config {
    /// Parses and validates a config file body.
    pub fn from_json(text: &str) -> Result<Config, ConfigError> {
        if text.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError(format!(
                "config is larger than {MAX_CONFIG_BYTES} bytes"
            )));
        }
        let cfg: Config = serde_json::from_str(text)
            .map_err(|e| ConfigError(format!("config is not valid: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Checks sizes, ids, URLs and references; clamps nothing silently (the caller sees every problem).
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.providers.len() > MAX_PROVIDERS
            || self.combos.len() > MAX_COMBOS
            || self.aliases.len() > MAX_ALIASES
        {
            return Err(ConfigError("too many providers, combos or aliases".into()));
        }
        let mut seen = std::collections::HashSet::new();
        for p in &self.providers {
            check_id("provider id", &p.id)?;
            if !seen.insert(p.id.clone()) {
                return Err(ConfigError(format!("provider id '{}' is used twice", p.id)));
            }
            check_base_url(&p.base_url)?;
            if let Some(k) = &p.key_env {
                // SECURITY: only an env var *name* is accepted here; anything that looks like a key is refused.
                if k.is_empty()
                    || k.len() > 128
                    || !k
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                {
                    return Err(ConfigError(format!(
                        "provider '{}': key_env must be an environment variable NAME like GROQ_API_KEY, never the key itself",
                        p.id
                    )));
                }
            }
            // NSR-40: a network gateway speaks OpenAI format; its default selector must parse like a request's.
            if p.network && p.format != Format::Openai {
                return Err(ConfigError(format!(
                    "provider '{}': a network gateway uses the openai format",
                    p.id
                )));
            }
            if let Some(d) = &p.network_defaults {
                if !p.network {
                    return Err(ConfigError(format!(
                        "provider '{}': network_defaults needs network: true",
                        p.id
                    )));
                }
                crate::p2p::parse_selector(d)
                    .map_err(|e| ConfigError(format!("provider '{}': {e}", p.id)))?;
            }
        }
        let mut names = std::collections::HashSet::new();
        for c in &self.combos {
            check_id("combo name", &c.name)?;
            if c.name.contains('/') || !names.insert(c.name.clone()) {
                return Err(ConfigError(format!(
                    "combo name '{}' is invalid or used twice",
                    c.name
                )));
            }
            if c.models.is_empty() || c.models.len() > MAX_MEMBERS {
                return Err(ConfigError(format!(
                    "combo '{}' needs 1-{MAX_MEMBERS} models",
                    c.name
                )));
            }
            for m in &c.models {
                check_str("combo model", m.model())?;
                if m.tags().len() > 16 {
                    return Err(ConfigError("at most 16 tags per member".into()));
                }
            }
            if !(0.0..=1.0).contains(&c.smart.threshold) {
                return Err(ConfigError(format!(
                    "combo '{}': smart threshold must be between 0 and 1",
                    c.name
                )));
            }
            if !matches!(c.smart.policy.as_str(), "smart" | "strict" | "per-turn") {
                return Err(ConfigError(format!(
                    "combo '{}': smart policy must be smart, strict or per-turn",
                    c.name
                )));
            }
            if let Some(j) = &c.judge {
                check_str("judge", j)?;
            }
            if let Some(r) = &c.smart.router_model {
                check_str("router_model", r)?;
            }
            if !(1..=120).contains(&c.smart.router_timeout_s) {
                return Err(ConfigError(format!(
                    "combo '{}': router_timeout_s must be 1-120",
                    c.name
                )));
            }
            let w = &c.swarm;
            if !(1..=8).contains(&w.max_rounds)
                || !(1..=8).contains(&w.max_delegations)
                || !(64..=8192).contains(&w.worker_max_tokens)
            {
                return Err(ConfigError(format!("combo '{}': swarm needs max_rounds 1-8, max_delegations 1-8, worker_max_tokens 64-8192", c.name)));
            }
        }
        for (k, v) in &self.aliases {
            check_str("alias pattern", k)?;
            check_str("alias target", v)?;
        }
        if let Some(d) = &self.default_model {
            check_str("default_model", d)?;
        }
        let s = &self.settings;
        if !matches!(s.ollama_think.as_str(), "request" | "on" | "off") {
            return Err(ConfigError(
                "settings.ollama_think must be request, on or off".into(),
            ));
        }
        if s.min_num_ctx < 2048 || s.max_num_ctx < s.min_num_ctx || s.max_num_ctx > 1_048_576 {
            return Err(ConfigError(
                "settings: need 2048 <= min_num_ctx <= max_num_ctx <= 1048576".into(),
            ));
        }
        check_str("keep_alive", &s.keep_alive)?;
        let p = &self.pool;
        if p.members.len() > MAX_POOL {
            return Err(ConfigError(format!(
                "the warm pool holds at most {MAX_POOL} models"
            )));
        }
        for m in &p.members {
            check_str("pool model", &m.model)?;
            if !m.model.contains('/') {
                return Err(ConfigError("pool models are written provider/model".into()));
            }
            // NSR-42: network models run on peers; there is nothing to keep loaded here.
            let pid = m.model.split('/').next().unwrap_or("");
            if self.provider(pid).is_some_and(|pr| pr.network) {
                return Err(ConfigError(format!(
                    "{} is a network model; the warm pool holds local models only",
                    m.model
                )));
            }
            if m.role.len() > 32
                || m.role
                    .chars()
                    .any(|c| !c.is_ascii_alphanumeric() && c != '-')
            {
                return Err(ConfigError("pool role must be a short word".into()));
            }
            if !(2048..=1_048_576).contains(&m.num_ctx) {
                return Err(ConfigError("pool num_ctx must be 2048-1048576".into()));
            }
        }
        check_str("pool keep_alive", &p.keep_alive)?;
        if !(10..=3600).contains(&p.check_s)
            || p.headroom_pct > 90
            || !(0.0..=4096.0).contains(&p.vram_gb)
        {
            return Err(ConfigError(
                "pool needs check_s 10-3600, headroom_pct 0-90, vram_gb 0-4096".into(),
            ));
        }
        if !(1..=16).contains(&p.ollama_parallel) {
            return Err(ConfigError("pool.ollama_parallel must be 1-16".into()));
        }
        self.validate_spending()
    }

    /// Checks prices, spending limits and app keys.
    fn validate_spending(&self) -> Result<(), ConfigError> {
        let bad = |m: String| Err(ConfigError(m));
        if self.prices.len() > 1024 || self.budgets.len() > 64 || self.clients.len() > 128 {
            return bad("too many prices, spending limits or apps".into());
        }
        for (k, p) in &self.prices {
            check_str("price model", k)?;
            // SECURITY: a negative or endless price would undo a spending limit (CWE-20).
            if !k.contains('/') || ![p.input, p.output].iter().all(|v| (0.0..=1e6).contains(v)) {
                return bad(format!("price of '{k}': write provider/model and 0 to 1000000 dollars per million tokens"));
            }
        }
        if let Some(f) = &self.price_file {
            check_str("price_file", f)?;
            if !std::path::Path::new(f).is_absolute() {
                return bad("price_file must be a full path on this computer".into());
            }
        }
        let mut names = std::collections::HashSet::new();
        for c in &self.clients {
            check_id("app name", &c.name)?;
            if !names.insert(c.name.as_str()) {
                return bad(format!("app name '{}' is used twice", c.name));
            }
            if c.key_sha256.len() != 64
                || !c
                    .key_sha256
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            {
                return bad(format!("app '{}': key_sha256 is the SHA-256 of its key (64 hex digits), never the key itself", c.name));
            }
            if c.models.len() > 64 {
                return bad(format!("app '{}': at most 64 models", c.name));
            }
            for m in &c.models {
                check_str("app model", m)?;
            }
        }
        for b in &self.budgets {
            // SECURITY: a limit on something that does not exist would protect nothing; say so.
            let known = match b.scope.split_once(':') {
                None => b.scope == "all",
                Some(("provider", id)) => self.providers.iter().any(|p| p.id == id),
                Some(("client", n)) => names.contains(n),
                _ => false,
            };
            if !known || !(0.0..=1e9).contains(&b.usd) {
                return bad(format!(
                    "spending limit '{}': the scope is all, provider:<id> or client:<app>, and the amount 0 or more",
                    b.scope.chars().filter(|c| !c.is_control()).take(80).collect::<String>()
                ));
            }
        }
        Ok(())
    }

    /// Timeouts with floors and ceilings applied (1 s .. 2 h; heartbeat 1..60 s).
    pub fn clamped(&self) -> Settings {
        let mut s = self.settings.clone();
        let c = |v: u64| v.clamp(1, 7200);
        s.load_timeout_s = c(s.load_timeout_s);
        s.first_token_timeout_s = c(s.first_token_timeout_s);
        s.stall_timeout_s = c(s.stall_timeout_s);
        s.heartbeat_s = s.heartbeat_s.clamp(1, 60);
        // NTI-21: a cooldown never exceeds one hour, whatever the file says (a typo must not bench a provider for days).
        s.cooldown_max_s = s.cooldown_max_s.min(3600);
        s.cooldown_default_s = s.cooldown_default_s.clamp(1, 3600);
        s
    }

    pub fn provider(&self, id: &str) -> Option<&Provider> {
        self.providers.iter().find(|p| p.id == id && p.enabled)
    }

    pub fn combo(&self, name: &str) -> Option<&Combo> {
        self.combos.iter().find(|c| c.name == name)
    }

    /// Resolves an alias pattern for a client model name (exact match first, then the longest `prefix*`).
    pub fn alias_for(&self, model: &str) -> Option<&str> {
        if let Some(v) = self.aliases.get(model) {
            return Some(v);
        }
        self.aliases
            .iter()
            .filter_map(|(k, v)| {
                k.strip_suffix('*')
                    .filter(|p| model.starts_with(p))
                    .map(|p| (p.len(), v))
            })
            .max_by_key(|(n, _)| *n)
            .map(|(_, v)| v.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_is_valid_and_local() {
        let c = Config::default();
        c.validate().unwrap();
        assert_eq!(c.providers[0].format, Format::Ollama);
        assert_eq!(c.settings.keep_alive, "30m");
    }

    #[test]
    fn refuses_key_in_key_env_and_bad_urls() {
        let bad = r#"{"providers":[{"id":"x","format":"openai","base_url":"https://a.b/v1","key_env":"sk-live-123"}]}"#;
        assert!(Config::from_json(bad).unwrap_err().0.contains("NAME"));
        for u in [
            "ftp://a",
            "https://u:p@a.b",
            "https://api.x/{accountId}/v1",
            "http://",
        ] {
            assert!(check_base_url(u).is_err(), "{u}");
        }
        check_base_url("http://127.0.0.1:11434").unwrap();
    }

    #[test]
    fn members_plain_or_tagged_and_aliases() {
        let j = r#"{"combos":[{"name":"c","strategy":"smart","models":["ollama-local/a",{"model":"ollama-local/b","tags":["code"]}]}],
                    "aliases":{"claude-*":"c","claude-haiku-*":"ollama-local/a"}}"#;
        let c = Config::from_json(j).unwrap();
        assert_eq!(c.combos[0].models[1].tags(), ["code".to_string()]);
        assert_eq!(c.alias_for("claude-haiku-4-5"), Some("ollama-local/a"));
        assert_eq!(c.alias_for("claude-sonnet-4"), Some("c"));
        assert_eq!(c.alias_for("gpt-4"), None);
    }

    #[test]
    fn spending_settings_are_checked() {
        let ok = format!(
            r#"{{"prices":{{"ollama-local/*":{{"in":0,"out":0}}}},"clients":[{{"name":"app","key_sha256":"{}"}}],"budgets":[{{"scope":"client:app","usd":5,"period":"month"}}]}}"#,
            "a".repeat(64)
        );
        Config::from_json(&ok).unwrap();
        for bad in [
            r#"{"prices":{"a/b":{"in":-1,"out":0}}}"#,
            r#"{"clients":[{"name":"app","key_sha256":"r9-the-key"}]}"#,
            r#"{"budgets":[{"scope":"client:gone","usd":5,"period":"day"}]}"#,
            r#"{"budgets":[{"scope":"everything","usd":5,"period":"day"}]}"#,
            r#"{"budgets":[{"scope":"all","usd":-5,"period":"day"}]}"#,
            r#"{"price_file":"prices.json"}"#,
        ] {
            assert!(Config::from_json(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn duplicate_and_size_checks() {
        let j = r#"{"combos":[{"name":"c","strategy":"fallback","models":["a/b"]},{"name":"c","strategy":"fallback","models":["a/b"]}]}"#;
        assert!(Config::from_json(j).is_err());
        let j = r#"{"combos":[{"name":"c","strategy":"fallback","models":[]}]}"#;
        assert!(Config::from_json(j).is_err());
    }
}
