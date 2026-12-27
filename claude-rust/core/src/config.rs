//! File: claude-rust/core/src/config.rs
//!
//! Purpose: the default desktop settings and the strict validator for `claude-desktop.json`. Port of claude-ui
//! `src/shared/config.ts`: the same keys, defaults, ranges, error messages and the same order of checks, so a file
//! (or an import, or a request from the window) is accepted or refused with the same message by both shells.
//! `tests/parity.rs` runs the TypeScript validator's fixtures through this one.
//! Inputs: untrusted JSON (the settings file, an imported file, or a `config.set` request).
//! Outputs: a fully populated, normalised DesktopConfig, or an error naming the first bad key ("key: why").
//! Security:
//!  - Allow-list validation of every key: type, range, length and format (CWE-20, ASVS V5.1). Unknown keys are
//!    dropped, so an imported file cannot smuggle settings the app does not understand.
//!  - Programs must be a bare name or an absolute path without shell metacharacters or `..`; they are later run
//!    without a shell (CWE-78, CWE-22). Arguments are a bounded list, never split or joined.
//!  - Flags the app sets itself (bind address, port, database, models folder) cannot be repeated in arguments,
//!    so a setting cannot expose a service on the network (NIST SC-7, CWE-15). Ports are unprivileged.
//!  - MCP environment values whose name says credential must be `${secret:NAME}` keychain references, never
//!    plain text in the file (CWE-798, CWE-312). Secrets are not part of the schema.
//!  - Every allowed tool gets an explicit risk level; a missing one becomes "destructive" (fail closed, CWE-636).
//!  - The engine state file (`engineStatePath`) must be an absolute path to a `.db`, `.sqlite` or `.sqlite3` file,
//!    without `..` and without control, bidirectional or zero-width characters (CWE-22, CWE-73, CWE-451); its
//!    ending is compared after ASCII-only lower-casing, so no other script's letter can stand in for one
//!    (CWE-178). The shells also check the file itself before every proxy start (plan section 5.6).
//!
//! Dependencies: regex, serde_json, url (WHATWG parser for SSE URLs), crate::js, crate::setup (hidden characters).

use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::sync::LazyLock;
use url::Url;

use crate::js::{
    js_entries, js_trim, json_f64, number_to_string, number_value, utf16_len, utf16_prefix,
};
use crate::setup::has_hidden_or_control;

/// The only settings format version.
pub const CONFIG_VERSION: u64 = 1;

/// Largest accepted settings document (bytes of UTF-8 JSON).
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;

/// The three services the app starts and supervises.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceKind {
    Proxy,
    Runtime,
    Gateway,
}

impl ServiceKind {
    pub const ALL: [ServiceKind; 3] = [
        ServiceKind::Proxy,
        ServiceKind::Runtime,
        ServiceKind::Gateway,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ServiceKind::Proxy => "proxy",
            ServiceKind::Runtime => "runtime",
            ServiceKind::Gateway => "gateway",
        }
    }

    pub fn parse(s: &str) -> Option<ServiceKind> {
        ServiceKind::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// Flags the app sets itself when it starts this service; user arguments may not repeat them.
    /// SECURITY: keeps every service on 127.0.0.1 with the app's own port, database and models folder (SC-7).
    pub fn reserved_flags(self) -> &'static [&'static str] {
        match self {
            ServiceKind::Proxy => &[
                "--host",
                "--port",
                "--db-path",
                "--ollama-url",
                "--runtime-url",
                "--mock-ollama",
            ],
            ServiceKind::Runtime => &["--host", "--port", "--models-dir"],
            ServiceKind::Gateway => &[],
        }
    }
}

/// One supervised service's settings.
#[derive(Clone, Debug, PartialEq)]
pub struct ServiceConfig {
    pub enabled: bool,
    pub auto_start: bool,
    pub binary: String,
    pub port: u16,
    pub args: Vec<String>,
}

impl ServiceConfig {
    fn to_value(&self) -> Value {
        json!({ "enabled": self.enabled, "autoStart": self.auto_start, "binary": self.binary, "port": self.port, "args": self.args })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Services {
    pub proxy: ServiceConfig,
    pub runtime: ServiceConfig,
    pub gateway: ServiceConfig,
    /// Port of the person's own Ollama daemon (not started by the app).
    pub ollama_port: u16,
}

impl Services {
    pub fn get(&self, kind: ServiceKind) -> &ServiceConfig {
        match kind {
            ServiceKind::Proxy => &self.proxy,
            ServiceKind::Runtime => &self.runtime,
            ServiceKind::Gateway => &self.gateway,
        }
    }
}

/// How much an allowed MCP tool may change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ToolRisk {
    Readonly = 0,
    Write = 1,
    Destructive = 2,
}

impl ToolRisk {
    pub fn as_str(self) -> &'static str {
        match self {
            ToolRisk::Readonly => "readonly",
            ToolRisk::Write => "write",
            ToolRisk::Destructive => "destructive",
        }
    }

    pub fn parse(s: &str) -> Option<ToolRisk> {
        match s {
            "readonly" => Some(ToolRisk::Readonly),
            "write" => Some(ToolRisk::Write),
            "destructive" => Some(ToolRisk::Destructive),
            _ => None,
        }
    }
}

/// How a local tool server is kept apart from this computer (TRC-4, docs/features/contained-mcp-servers.md). The MCP
/// gateway enforces it. `None`, `false` and an empty list are the strict choices and are left out of the saved form.
#[derive(Clone, Debug, PartialEq)]
pub struct Contain {
    /// `docker`, `podman` or `bubblewrap`.
    pub with: String,
    pub image: Option<String>,
    pub network: bool,
    /// Folders of this computer the server may use; the flag allows changes.
    pub folders: Vec<(String, bool)>,
    pub runtime: Option<String>,
    pub memory_mb: Option<u64>,
    pub cpus: Option<u64>,
}

impl Contain {
    /// The form that is saved and handed to the gateway, with the same key order as the TypeScript side.
    pub fn to_value(&self) -> Value {
        let mut o = Map::new();
        o.insert("with".into(), json!(self.with));
        if let Some(i) = &self.image {
            o.insert("image".into(), json!(i));
        }
        if self.network {
            o.insert("network".into(), json!(true));
        }
        if !self.folders.is_empty() {
            let folders: Vec<Value> = self
                .folders
                .iter()
                .map(|(p, write)| if *write { json!({"path": p, "write": true}) } else { json!({ "path": p }) })
                .collect();
            o.insert("folders".into(), Value::Array(folders));
        }
        if let Some(r) = &self.runtime {
            o.insert("runtime".into(), json!(r));
        }
        if let Some(m) = self.memory_mb {
            o.insert("memory_mb".into(), json!(m));
        }
        if let Some(c) = self.cpus {
            o.insert("cpus".into(), json!(c));
        }
        Value::Object(o)
    }

    /// What walls the server gets, in words a person can judge: every hole in them is named (CWE-451). The same text
    /// as `describeContain` in config-diff.ts.
    pub fn describe(&self) -> String {
        let mut first = format!("contained with {}", self.with);
        if let Some(i) = &self.image {
            first.push_str(&format!(", image {i}"));
        }
        if let Some(r) = &self.runtime {
            first.push_str(&format!(", runtime {r}"));
        }
        let mut parts = vec![first, if self.network { "may use the network" } else { "no network" }.to_string()];
        if self.folders.is_empty() {
            parts.push("no folders of this computer".into());
        }
        for (path, write) in &self.folders {
            parts.push(format!("{} {path}", if *write { "may change" } else { "may read" }));
        }
        parts.join("; ")
    }
}

/// One MCP server the gateway connects to.
#[derive(Clone, Debug, PartialEq)]
pub enum McpServer {
    Stdio {
        name: String,
        command: String,
        args: Vec<String>,
        env: Vec<(String, String)>,
        /// How the server is kept apart from this computer (TRC-4); `None` = it runs directly on it.
        contain: Option<Contain>,
    },
    Sse {
        name: String,
        url: String,
    },
}

impl McpServer {
    pub fn name(&self) -> &str {
        match self {
            McpServer::Stdio { name, .. } | McpServer::Sse { name, .. } => name,
        }
    }

    pub fn to_value(&self) -> Value {
        match self {
            McpServer::Stdio {
                name,
                command,
                args,
                env,
                contain,
            } => {
                let mut env_map = Map::new();
                for (k, v) in env {
                    env_map.insert(k.clone(), Value::String(v.clone()));
                }
                let mut v = json!({ "name": name, "type": "stdio", "command": command, "args": args, "env": env_map });
                if let (Some(c), Some(o)) = (contain, v.as_object_mut()) {
                    o.insert("contain".into(), c.to_value());
                }
                v
            }
            McpServer::Sse { name, url } => json!({ "name": name, "type": "sse", "url": url }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct McpConfig {
    pub servers: Vec<McpServer>,
    pub allowed_tools: Vec<String>,
    /// Risk level of every allowed tool, in `allowed_tools` order.
    pub tool_policies: Vec<(String, ToolRisk)>,
    /// NTI-86: allowed tools whose every call the gateway holds until the person approves it in NEXUS Desktop
    /// (Activity › Held tool calls, then the native dialog). A subset of `allowed_tools`, in `allowed_tools` order.
    pub approval_tools: Vec<String>,
}

impl McpConfig {
    /// The saved risk level of `tool` (exact name), if it has one.
    pub fn policy(&self, tool: &str) -> Option<ToolRisk> {
        self.tool_policies
            .iter()
            .find(|(t, _)| t == tool)
            .map(|(_, r)| *r)
    }

    pub fn policies_value(&self) -> Value {
        let mut m = Map::new();
        for (t, r) in &self.tool_policies {
            m.insert(t.clone(), Value::String(r.as_str().to_string()));
        }
        Value::Object(m)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Appearance {
    pub theme: String,
    pub density: String,
    pub reduce_motion: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChatSettings {
    pub default_model: String,
    pub temperature: f64,
    pub show_receipts: bool,
    pub keep_history: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Privacy {
    pub allow_catalog_search: bool,
    pub allow_update_checks: bool,
    /// Show mature (18+) models in Discover (Civitai). Off by default; a switchable safe default (owner decision
    /// D10, 2026-12-13). The child-safety lock in crate::source_civitai holds either way.
    pub allow_mature_models: bool,
}

/// The whole validated settings document.
#[derive(Clone, Debug, PartialEq)]
pub struct DesktopConfig {
    pub services: Services,
    pub mock_upstream: bool,
    /// The proxy's engine state file (`--db-path`) when the person keeps the one NEXUS Studio used (plan section
    /// 5.6); None for the app's own `<data folder>/services/nexus_state.db`.
    pub engine_state_path: Option<String>,
    /// True once the first-run wizard was finished or skipped (plan section 5.5); false shows it at the next start.
    pub setup_done: bool,
    pub model_roots: Vec<String>,
    pub appearance: Appearance,
    pub chat: ChatSettings,
    pub privacy: Privacy,
    pub quick_ask: Option<String>,
    pub mcp: McpConfig,
    /// Live proxy tuning keys that are set, in TUNING_FIELDS order.
    pub tuning: Map<String, Value>,
    /// PC finding 2026-12-13: the folder Discover, `models.import` and the runtime's library use for model files
    /// (`<dir>/hf`, `<dir>/imported`, ...), so downloads can go to another drive. None = `~/.cache/nexus/models`.
    /// Written only when set (after `tuning`, as config.ts does), so earlier settings keep their exact form.
    pub model_library_dir: Option<String>,
    /// NTI-137: optional Hugging Face mirror base URL (`https://...`), checked with `parse_hf_mirror`.
    pub hf_mirror: Option<String>,
    /// NTI-137: when true, file SHA-256 hashes are also read from the mirror instead of huggingface.co.
    pub hf_mirror_trust_hashes: bool,
}

impl DesktopConfig {
    /// The settings as JSON, keys in the same order as the TypeScript object.
    pub fn to_value(&self) -> Value {
        let mut v = json!({
            "version": CONFIG_VERSION,
            "services": {
                "proxy": self.services.proxy.to_value(),
                "runtime": self.services.runtime.to_value(),
                "gateway": self.services.gateway.to_value(),
                "ollama": { "port": self.services.ollama_port },
            },
            "mockUpstream": self.mock_upstream,
            "engineStatePath": self.engine_state_path,
            "setupDone": self.setup_done,
            "modelRoots": self.model_roots,
            "appearance": { "theme": self.appearance.theme, "density": self.appearance.density, "reduceMotion": self.appearance.reduce_motion },
            "chat": {
                "defaultModel": self.chat.default_model,
                "temperature": number_value(self.chat.temperature),
                "showReceipts": self.chat.show_receipts,
                "keepHistory": self.chat.keep_history,
            },
            "privacy": { "allowCatalogSearch": self.privacy.allow_catalog_search, "allowUpdateChecks": self.privacy.allow_update_checks, "allowMatureModels": self.privacy.allow_mature_models },
            "shortcuts": { "quickAsk": self.quick_ask },
            "mcp": {
                "servers": self.mcp.servers.iter().map(McpServer::to_value).collect::<Vec<_>>(),
                "allowedTools": self.mcp.allowed_tools,
                "toolPolicies": self.mcp.policies_value(),
            },
            "tuning": Value::Object(self.tuning.clone()),
        });
        // NTI-86: the "Ask me first" list is written only when it has a tool, after the other `mcp` keys (as
        // config.ts does), so settings saved before it keep their exact form and digest.
        if !self.mcp.approval_tools.is_empty() {
            if let Some(m) = v.get_mut("mcp").and_then(Value::as_object_mut) {
                m.insert("approvalTools".into(), json!(self.mcp.approval_tools));
            }
        }
        if let (Some(dir), Some(m)) = (&self.model_library_dir, v.as_object_mut()) {
            m.insert("modelLibraryDir".into(), json!(dir));
        }
        if let (Some(mirror), Some(m)) = (&self.hf_mirror, v.as_object_mut()) {
            m.insert("hfMirror".into(), json!(mirror));
        }
        if self.hf_mirror_trust_hashes {
            if let Some(m) = v.as_object_mut() {
                m.insert("hfMirrorTrustHashes".into(), json!(true));
            }
        }
        v
    }

    /// The model library folder: the chosen one, or `<home>/.cache/nexus/models`.
    pub fn model_library(&self, home: &std::path::Path) -> std::path::PathBuf {
        match &self.model_library_dir {
            Some(d) => std::path::PathBuf::from(d),
            None => home.join(".cache").join("nexus").join("models"),
        }
    }
}

/// The defaults a new data folder starts with.
pub fn default_config() -> DesktopConfig {
    let svc = |enabled, auto_start, binary: &str, port| ServiceConfig {
        enabled,
        auto_start,
        binary: binary.to_string(),
        port,
        args: vec![],
    };
    DesktopConfig {
        services: Services {
            proxy: svc(true, true, "nexus-proxy", 11435),
            runtime: svc(true, false, "nexus-runtime", 11436),
            // The gateway is a Node.js program bundled with the app; `binary` is the Node.js 22.13+ that runs it.
            gateway: svc(false, false, "node", 11437),
            ollama_port: 11434,
        },
        // Real replies by default (audit 2026-11-29): demo replies are an explicit opt-in, never the default.
        mock_upstream: false,
        engine_state_path: None,
        setup_done: false,
        model_roots: vec![],
        model_library_dir: None,
        hf_mirror: None,
        hf_mirror_trust_hashes: false,
        appearance: Appearance {
            theme: "system".into(),
            density: "comfortable".into(),
            reduce_motion: false,
        },
        chat: ChatSettings {
            default_model: String::new(),
            temperature: 0.7,
            show_receipts: true,
            keep_history: true,
        },
        // Both internet switches start off: the private choice is the default (plan section 5.5, CISA Secure by
        // Design).
        privacy: Privacy {
            allow_catalog_search: false,
            allow_update_checks: false,
            allow_mature_models: false,
        },
        quick_ask: None,
        mcp: McpConfig::default(),
        tuning: Map::new(),
    }
}

type R<T> = Result<T, String>;

fn fail<T>(key: &str, why: &str) -> R<T> {
    Err(format!("{key}: {why}"))
}

fn as_obj(v: &Value) -> Option<&Map<String, Value>> {
    v.as_object()
}

static CONTROL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x1f\x7f]").expect("static pattern"));

/// A program to launch: a bare name looked up on PATH or an absolute path, without shell metacharacters.
pub static BINARY_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(?:[A-Za-z0-9._-]{1,64}|(?:/|[A-Za-z]:[\\/])[^\x00"'`$;&|<>*?\r\n]{1,1024})$"#)
        .expect("static pattern")
});
static DOT_DOT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(^|[\\/])\.\.([\\/]|$)").expect("static pattern"));
static ROOT_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:/|~/|~$|[A-Za-z]:[\\/])").expect("static pattern"));
static SHORTCUT_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    let m = "(?:CommandOrControl|CmdOrCtrl|Control|Ctrl|Alt|Option|Shift|Super|Meta)";
    Regex::new(&format!(
        r"^(?:{m}\+){{1,3}}[A-Za-z0-9]$|^(?:{m}\+){{1,3}}(?:Space|F[1-9]|F1[0-2])$"
    ))
    .expect("static pattern")
});
/// Environment variable names that hold credentials; their values must be keychain references.
pub static SECRET_ENV_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(token|secret|password|passwd|api[_-]?key|auth|credential|private[_-]?key)")
        .expect("static pattern")
});
/// `${secret:NAME}` reference to a keychain entry.
pub static SECRET_REF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\$\{secret:([A-Za-z0-9_.-]{1,64})\}$").expect("static pattern"));
static SERVER_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9_-]{1,64}$").expect("static pattern"));
static TOOL_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-zA-Z0-9_-]{1,64}:[a-zA-Z0-9_.:-]{1,128}$").expect("static pattern")
});
static ENV_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$").expect("static pattern"));
static DEFAULT_MODEL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._:/@-]+$").expect("static pattern"));
static TUNING_CONTROL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]").expect("static pattern"));

fn bool_(v: Option<&Value>, key: &str, fallback: bool) -> R<bool> {
    match v {
        None => Ok(fallback),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => fail(key, "must be true or false"),
    }
}

fn int_(v: Option<&Value>, key: &str, fallback: i64, min: i64, max: i64) -> R<i64> {
    match v {
        None => Ok(fallback),
        Some(Value::Number(n)) => {
            let f = json_f64(n);
            if f.is_finite() && f.fract() == 0.0 && f >= min as f64 && f <= max as f64 {
                Ok(f as i64)
            } else {
                fail(key, &format!("must be a whole number {min}-{max}"))
            }
        }
        Some(_) => fail(key, &format!("must be a whole number {min}-{max}")),
    }
}

fn num_(v: Option<&Value>, key: &str, fallback: f64, min: f64, max: f64) -> R<f64> {
    let why = || {
        format!(
            "must be a number {}-{}",
            number_to_string(min),
            number_to_string(max)
        )
    };
    match v {
        None => Ok(fallback),
        Some(Value::Number(n)) => {
            let f = json_f64(n);
            if f.is_finite() && f >= min && f <= max {
                Ok(f)
            } else {
                fail(key, &why())
            }
        }
        Some(_) => fail(key, &why()),
    }
}

fn one_of(v: Option<&Value>, key: &str, fallback: &str, allowed: &[&str]) -> R<String> {
    match v {
        None => Ok(fallback.to_string()),
        Some(Value::String(s)) if allowed.contains(&s.as_str()) => Ok(s.clone()),
        Some(_) => fail(key, &format!("must be one of {}", allowed.join(", "))),
    }
}

fn str_(
    v: Option<&Value>,
    key: &str,
    fallback: &str,
    max: usize,
    pattern: Option<&Regex>,
) -> R<String> {
    match v {
        None => Ok(fallback.to_string()),
        Some(Value::String(s)) => {
            if utf16_len(s) > max {
                return fail(key, &format!("must be text up to {max} characters"));
            }
            // SECURITY: control characters are rejected so values cannot forge log lines or terminal output (CWE-117).
            if CONTROL.is_match(s) {
                return fail(key, "must not contain control characters");
            }
            if let Some(p) = pattern {
                if !s.is_empty() && !p.is_match(s) {
                    return fail(key, "has an invalid format");
                }
            }
            Ok(s.clone())
        }
        Some(_) => fail(key, &format!("must be text up to {max} characters")),
    }
}

fn binary_(v: Option<&Value>, key: &str, fallback: &str) -> R<String> {
    let value = str_(v, key, fallback, 1024, None)?;
    // SECURITY: no shell metacharacters, no `..` segments (CWE-78, CWE-22).
    if !BINARY_PATTERN.is_match(&value) || DOT_DOT.is_match(&value) {
        return fail(key, "must be a program name or an absolute path");
    }
    Ok(value)
}

fn args_(v: Option<&Value>, key: &str) -> R<Vec<String>> {
    match v {
        None => Ok(vec![]),
        Some(Value::Array(items)) if items.len() <= 32 => items
            .iter()
            .enumerate()
            .map(|(i, a)| str_(Some(a), &format!("{key}[{i}]"), "", 512, None))
            .collect(),
        Some(_) => fail(key, "must be a list of at most 32 arguments"),
    }
}

fn model_roots_(v: Option<&Value>) -> R<Vec<String>> {
    let items = match v {
        None => return Ok(vec![]),
        Some(Value::Array(items)) if items.len() <= 16 => items,
        Some(_) => return fail("modelRoots", "must be a list of at most 16 folders"),
    };
    let mut seen: Vec<String> = Vec::new();
    for (i, raw) in items.iter().enumerate() {
        let key = format!("modelRoots[{i}]");
        let p = js_trim(&str_(Some(raw), &key, "", 1024, None)?).to_string();
        if p.is_empty() {
            continue;
        }
        // SECURITY: absolute paths only (or ~/ for home), never relative to an unexpected folder (CWE-22).
        if !ROOT_PATTERN.is_match(&p) {
            return fail(&key, "must be an absolute folder path");
        }
        if !seen.contains(&p) {
            seen.push(p);
        }
    }
    Ok(seen)
}

/// File name endings accepted for an engine state file (SQLite databases).
pub const ENGINE_STATE_EXTENSIONS: [&str; 3] = [".db", ".sqlite", ".sqlite3"];

static ABSOLUTE_FILE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:/|[A-Za-z]:[\\/])").expect("static pattern"));

/// Checks the optional engine state file: None (or an empty value) means the app's own file.
/// Mirrors `engineStatePath()` in config.ts, with the same messages in the same order.
/// SECURITY: an absolute path to a SQLite file name, without `..` and without control, bidirectional or
/// zero-width characters (CWE-22, CWE-73 external control of file name, CWE-451); the ending is compared after
/// ASCII-only lower-casing (CWE-178).
fn engine_state_path_(v: Option<&Value>) -> R<Option<String>> {
    let s = match v {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) if s.is_empty() => return Ok(None),
        Some(Value::String(s)) if utf16_len(s) <= 1024 => s,
        Some(_) => return fail("engineStatePath", "must be text up to 1024 characters"),
    };
    if has_hidden_or_control(s) {
        return fail(
            "engineStatePath",
            "must not contain control or invisible characters",
        );
    }
    if !ABSOLUTE_FILE.is_match(s) || DOT_DOT.is_match(s) {
        return fail("engineStatePath", "must be an absolute file path");
    }
    let lower = s.to_ascii_lowercase();
    if !ENGINE_STATE_EXTENSIONS
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        return fail("engineStatePath", "must end in .db, .sqlite or .sqlite3");
    }
    Ok(Some(s.clone()))
}

/// Checks the optional model library folder: None (or an empty value) means `~/.cache/nexus/models`.
/// Mirrors `modelLibraryDir()` in config.ts, with the same messages in the same order.
/// SECURITY: an absolute folder path without `..` segments and without control, bidirectional or zero-width
/// characters (CWE-22, CWE-73 external control of file name, CWE-451). Choosing one is confirmed in the native
/// settings dialog (config_diff marks it sensitive; NIST CM-5).
fn model_library_dir_(v: Option<&Value>) -> R<Option<String>> {
    let s = match v {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) if s.is_empty() => return Ok(None),
        Some(Value::String(s)) if utf16_len(s) <= 1024 => s,
        Some(_) => return fail("modelLibraryDir", "must be text up to 1024 characters"),
    };
    if has_hidden_or_control(s) {
        return fail("modelLibraryDir", "must not contain control or invisible characters");
    }
    if !ABSOLUTE_FILE.is_match(s) || DOT_DOT.is_match(s) {
        return fail("modelLibraryDir", "must be an absolute folder path");
    }
    Ok(Some(s.clone()))
}

/// Checks a model library folder without the rest of the settings: for `nexus get --library` and
/// NEXUS_LIBRARY_DIR. Returns the cleaned value (None for empty) or the reason ("modelLibraryDir: ...").
pub fn check_model_library_dir(v: Option<&Value>) -> Result<Option<String>, String> {
    model_library_dir_(v)
}

/// NTI-137: checks the optional Hugging Face mirror URL with the exact same rules as `HF_ENDPOINT`
/// (`crate::model_sources::parse_hf_mirror`). Empty or null means use `huggingface.co`.
fn hf_mirror_(v: Option<&Value>) -> R<Option<String>> {
    let s = match v {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) if s.trim().is_empty() => return Ok(None),
        Some(Value::String(s)) if utf16_len(s) <= 1024 => s.trim(),
        Some(_) => return fail("hfMirror", "must be text up to 1024 characters"),
    };
    if has_hidden_or_control(s) {
        return fail("hfMirror", "must not contain control or invisible characters");
    }
    match crate::model_sources::parse_hf_mirror(s) {
        Ok(u) => Ok(Some(u.to_string().trim_end_matches('/').to_string())),
        Err(why) => fail("hfMirror", why),
    }
}

/// Checks an engine state path without the rest of the settings: for Studio's `dbPath` and the Settings field.
/// Returns the cleaned value (None for empty) or the reason it is refused ("engineStatePath: ...").
pub fn check_engine_state_path(v: Option<&Value>) -> Result<Option<String>, String> {
    engine_state_path_(v)
}

/// The first argument (or `--flag=value`) that repeats one of `kind`'s reserved flags.
pub fn reserved_flag_in(kind: ServiceKind, args: &[String]) -> Option<String> {
    args.iter()
        .map(|a| a.split('=').next().unwrap_or("").to_string())
        .find(|flag| kind.reserved_flags().contains(&flag.as_str()))
}

fn service_(
    v: Option<&Value>,
    key: &str,
    d: &ServiceConfig,
    kind: ServiceKind,
) -> R<ServiceConfig> {
    let Some(v) = v else {
        return Ok(d.clone());
    };
    let Some(o) = as_obj(v) else {
        return fail(key, "must be an object");
    };
    let list = args_(o.get("args"), &format!("{key}.args"))?;
    if let Some(flag) = reserved_flag_in(kind, &list) {
        return fail(
            &format!("{key}.args"),
            &format!("{flag} is set by NEXUS Desktop itself"),
        );
    }
    Ok(ServiceConfig {
        enabled: bool_(o.get("enabled"), &format!("{key}.enabled"), d.enabled)?,
        auto_start: bool_(
            o.get("autoStart"),
            &format!("{key}.autoStart"),
            d.auto_start,
        )?,
        binary: binary_(o.get("binary"), &format!("{key}.binary"), &d.binary)?,
        // SECURITY: unprivileged ports only, so the app never needs root to start a service (least privilege).
        port: int_(
            o.get("port"),
            &format!("{key}.port"),
            i64::from(d.port),
            1024,
            65535,
        )? as u16,
        args: list,
    })
}

const CONTAIN_KEYS: [&str; 7] = ["with", "image", "network", "folders", "runtime", "memory_mb", "cpus"];
const CONTAIN_RUNTIMES: [&str; 5] = ["runsc", "kata", "kata-runtime", "io.containerd.kata.v2", "krun"];
// SECURITY: an image name can never start with a dash and be read as a flag of the container program (CWE-88).
static CONTAIN_IMAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-z0-9][a-z0-9._:/-]{0,199}(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?(?:@sha256:[0-9a-f]{64})?$")
        .expect("static pattern")
});

/// Checks how a local tool server is contained. Mirrors `mcpContain()` in config.ts, with the same messages in the
/// same order; packages/mcp-gateway enforces it and judges the folders on the disk at every start.
/// SECURITY: an unknown key or value is refused, so a typing mistake never means "less contained" (CWE-636).
fn mcp_contain(v: &Value, key: &str) -> R<Contain> {
    let Some(o) = as_obj(v) else {
        return fail(key, "must be an object");
    };
    if o.keys().any(|k| !CONTAIN_KEYS.contains(&k.as_str())) {
        return fail(key, "has an unknown setting");
    }
    let with = match o.get("with").and_then(Value::as_str) {
        Some(w @ ("docker" | "podman" | "bubblewrap")) => w.to_string(),
        _ => return fail(&format!("{key}.with"), "must be docker, podman or bubblewrap"),
    };
    let mut image = None;
    if with != "bubblewrap" {
        match o.get("image").and_then(Value::as_str) {
            Some(i) if CONTAIN_IMAGE.is_match(i) => image = Some(i.to_string()),
            _ => return fail(&format!("{key}.image"), "must name a container image"),
        }
    } else if ["image", "runtime", "memory_mb", "cpus"].iter().any(|k| o.contains_key(*k)) {
        return fail(key, "image, runtime, memory and processors are only for docker and podman");
    }
    let yes_no = |v: Option<&Value>, k: &str| match v {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => fail(k, "must be true or false"),
    };
    let network = yes_no(o.get("network"), &format!("{key}.network"))?;
    let raw = match o.get("folders") {
        None => &[][..],
        Some(Value::Array(a)) if a.len() <= 8 => &a[..],
        Some(_) => return fail(&format!("{key}.folders"), "must be a list of at most 8 folders"),
    };
    let mut folders = Vec::with_capacity(raw.len());
    for (i, f) in raw.iter().enumerate() {
        let k = format!("{key}.folders[{i}]");
        let Some(f) = as_obj(f).filter(|m| m.keys().all(|n| n == "path" || n == "write")) else {
            return fail(&k, "must be {path, write}");
        };
        let path = str_(f.get("path"), &format!("{k}.path"), "", 1024, None)?;
        if !ABSOLUTE_FILE.is_match(&path) || path.contains([',', '"', '\'']) || has_hidden_or_control(&path) {
            return fail(&format!("{k}.path"), "must be a whole path without quotes or commas");
        }
        folders.push((path, yes_no(f.get("write"), &format!("{k}.write"))?));
    }
    let runtime = match o.get("runtime") {
        None => None,
        Some(Value::String(r)) if CONTAIN_RUNTIMES.contains(&r.as_str()) => Some(r.clone()),
        Some(_) => return fail(&format!("{key}.runtime"), &format!("must be one of {}", CONTAIN_RUNTIMES.join(", "))),
    };
    // JavaScript has one number type, so 512.0 is the whole number 512 on both sides.
    let whole = |name: &str, low: u64, high: u64| match o.get(name) {
        None => Ok(None),
        Some(v) => match v.as_f64() {
            Some(n) if n.fract() == 0.0 && n >= low as f64 && n <= high as f64 => Ok(Some(n as u64)),
            _ => fail(&format!("{key}.{name}"), &format!("must be a whole number from {low} to {high}")),
        },
    };
    Ok(Contain { with, image, network, folders, runtime, memory_mb: whole("memory_mb", 64, 65536)?, cpus: whole("cpus", 1, 64)? })
}

fn mcp_server(v: &Value, key: &str) -> R<McpServer> {
    let Some(o) = as_obj(v) else {
        return fail(key, "must be an object");
    };
    let name = str_(o.get("name"), &format!("{key}.name"), "", 64, None)?;
    if !SERVER_NAME.is_match(&name) {
        return fail(
            &format!("{key}.name"),
            "must use letters, digits, underscore or hyphen",
        );
    }
    match o.get("type").and_then(Value::as_str) {
        Some("stdio") => {
            let command = str_(o.get("command"), &format!("{key}.command"), "", 2048, None)?;
            if js_trim(&command).is_empty() {
                return fail(&format!("{key}.command"), "is required");
            }
            let mut env: Vec<(String, String)> = Vec::new();
            if let Some(raw_env) = o.get("env") {
                let Some(env_obj) = as_obj(raw_env).filter(|m| m.len() <= 64) else {
                    return fail(&format!("{key}.env"), "must map at most 64 names to text");
                };
                for (env_name, env_value) in js_entries(env_obj) {
                    if !ENV_NAME.is_match(env_name) {
                        return fail(
                            &format!("{key}.env"),
                            &format!("invalid variable name {}", utf16_prefix(env_name, 32)),
                        );
                    }
                    let ekey = format!("{key}.env.{env_name}");
                    let value = str_(Some(env_value), &ekey, "", 4096, None)?;
                    // SECURITY: credentials must be keychain references, never plain text in the file (CWE-798).
                    if SECRET_ENV_NAME.is_match(env_name) && !SECRET_REF.is_match(&value) {
                        return fail(&ekey, "looks like a credential; store it in Settings > Keys and use ${secret:NAME}");
                    }
                    env.push((env_name.clone(), value));
                }
            }
            let args = args_(o.get("args"), &format!("{key}.args"))?;
            let contain = o.get("contain").map(|c| mcp_contain(c, &format!("{key}.contain"))).transpose()?;
            Ok(McpServer::Stdio {
                name,
                command,
                args,
                env,
                contain,
            })
        }
        Some("sse") => {
            let url = str_(o.get("url"), &format!("{key}.url"), "", 4096, None)?;
            let Ok(parsed) = Url::parse(&url) else {
                return fail(&format!("{key}.url"), "must be a valid URL");
            };
            // SECURITY: HTTP(S) only, no embedded credentials (CWE-522); the gateway re-checks loopback (CWE-918).
            if !matches!(parsed.scheme(), "http" | "https")
                || !parsed.username().is_empty()
                || parsed.password().is_some_and(|p| !p.is_empty())
            {
                return fail(
                    &format!("{key}.url"),
                    "must be http(s) without user name or password",
                );
            }
            Ok(McpServer::Sse { name, url })
        }
        _ => fail(&format!("{key}.type"), "must be stdio or sse"),
    }
}

fn mcp_(v: Option<&Value>) -> R<McpConfig> {
    let Some(v) = v else {
        return Ok(McpConfig::default());
    };
    let Some(o) = as_obj(v) else {
        return fail("mcp", "must be an object");
    };
    let empty: Vec<Value> = vec![];
    let raw_servers = match o.get("servers") {
        None => &empty,
        Some(Value::Array(a)) if a.len() <= 32 => a,
        Some(_) => return fail("mcp.servers", "must be a list of at most 32 servers"),
    };
    let servers = raw_servers
        .iter()
        .enumerate()
        .map(|(i, s)| mcp_server(s, &format!("mcp.servers[{i}]")))
        .collect::<R<Vec<_>>>()?;
    let names: HashSet<String> = servers.iter().map(|s| s.name().to_lowercase()).collect();
    if names.len() != servers.len() {
        return fail("mcp.servers", "server names must be unique");
    }
    let raw_tools = match o.get("allowedTools") {
        None => &empty,
        Some(Value::Array(a)) if a.len() <= 512 => a,
        Some(_) => return fail("mcp.allowedTools", "must be a list of at most 512 tools"),
    };
    let mut allowed_tools = Vec::with_capacity(raw_tools.len());
    for (i, t) in raw_tools.iter().enumerate() {
        let key = format!("mcp.allowedTools[{i}]");
        let id = str_(Some(t), &key, "", 193, None)?;
        if !TOOL_ID.is_match(&id) {
            return fail(&key, "must be server:tool");
        }
        let server = &id[..id.find(':').unwrap_or(0)];
        if !names.contains(&server.to_lowercase()) {
            return fail(&key, "names a server that is not configured");
        }
        allowed_tools.push(id);
    }
    let unique: HashSet<String> = allowed_tools.iter().map(|t| t.to_lowercase()).collect();
    if unique.len() != allowed_tools.len() {
        return fail("mcp.allowedTools", "must be unique");
    }
    let empty_map = Map::new();
    let raw_policies = match o.get("toolPolicies") {
        None => &empty_map,
        Some(Value::Object(m)) => m,
        Some(_) => return fail("mcp.toolPolicies", "must be an object"),
    };
    let mut tool_policies = Vec::with_capacity(allowed_tools.len());
    for tool in &allowed_tools {
        // SECURITY: every allowed tool needs an explicit risk level; missing ones default to the strictest.
        let r = one_of(
            raw_policies.get(tool),
            &format!("mcp.toolPolicies.{tool}"),
            "destructive",
            &["readonly", "write", "destructive"],
        )?;
        tool_policies.push((
            tool.clone(),
            ToolRisk::parse(&r).unwrap_or(ToolRisk::Destructive),
        ));
    }
    // NTI-86: tools the person wants to approve call by call. Names that are no longer allowed are dropped, not
    // refused, so removing a server or tool never makes the saved settings invalid; a dropped name could not run
    // anyway. Whoever reads a file says which names were dropped ([`unknown_approval_tools`]), since one may be a
    // spelling mistake. The list is kept in `allowed_tools` order, so equal settings always serialise the same way.
    let raw_approval = match o.get("approvalTools") {
        None => &empty,
        Some(Value::Array(a)) if a.len() <= 512 => a,
        Some(_) => return fail("mcp.approvalTools", "must be a list of at most 512 tools"),
    };
    let mut wanted = HashSet::with_capacity(raw_approval.len());
    for (i, t) in raw_approval.iter().enumerate() {
        let id = str_(Some(t), &format!("mcp.approvalTools[{i}]"), "", 193, None)?;
        wanted.insert(id.to_lowercase());
    }
    // SECURITY: upper and lower case do not matter, or `FS:RM` for the allowed `fs:rm` would leave that tool without
    // its hold (CWE-178). Allowed names differ in more than case (checked above), so one entry still means one tool;
    // there are no patterns (CWE-20). The allowed list's own spelling is what goes to the gateway.
    let approval_tools = allowed_tools.iter().filter(|t| wanted.contains(&t.to_lowercase())).cloned().collect();
    Ok(McpConfig {
        servers,
        allowed_tools,
        tool_policies,
        approval_tools,
    })
}

/// The `mcp.approvalTools` entries of a settings file that name no allowed tool, so "Ask me first" holds nothing for
/// them: a tool that was removed, or a spelling mistake that the person must hear about (CWE-636).
/// @param raw the settings as read, already accepted by [`validate_config`]; @param config what that returned.
/// @returns the entries as written, at most 512 of 193 characters (untrusted text: quote it before showing it).
pub fn unknown_approval_tools(raw: &Value, config: &DesktopConfig) -> Vec<String> {
    let entries = raw.pointer("/mcp/approvalTools").and_then(Value::as_array);
    entries
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|t| !config.mcp.allowed_tools.iter().any(|a| a.to_lowercase() == t.to_lowercase()))
        .map(str::to_string)
        .collect()
}

/// How one live proxy tuning key is checked (ranges copied from nexus-proxy `config_post_handler`).
#[derive(Clone, Copy, Debug)]
pub enum TuningKind {
    Int(i64, i64),
    Number(f64, f64),
    Bool,
    Enum(&'static [&'static str]),
    Text(usize),
}

/// The live tuning keys, in the TypeScript TUNING_FIELDS order.
pub const TUNING_FIELDS: [(&str, TuningKind); 15] = [
    ("token_budget", TuningKind::Int(64, 32768)),
    ("airlock_threshold", TuningKind::Int(50, 8192)),
    ("top_k_tools", TuningKind::Int(1, 50)),
    ("working_memory_max_words", TuningKind::Int(100, 4096)),
    ("episodic_recall_budget_tokens", TuningKind::Int(32, 8192)),
    ("semantic_cache_enabled", TuningKind::Bool),
    ("semantic_cache_threshold", TuningKind::Number(0.5, 1.0)),
    ("readonly_cache_ttl_ms", TuningKind::Int(0, 86_400_000)),
    ("failure_loop_guard", TuningKind::Bool),
    ("strict_schema_validation", TuningKind::Bool),
    ("require_fact_provenance", TuningKind::Bool),
    ("vision_dedup_enabled", TuningKind::Bool),
    (
        "active_model_mode",
        TuningKind::Enum(&[
            "standard_proxy",
            "native_nexus",
            "mamba_hybrid",
            "fourth_mode",
        ]),
    ),
    (
        "quality_tier",
        TuningKind::Enum(&["low", "medium", "high", "ultra", "custom"]),
    ),
    ("system_instructions_override", TuningKind::Text(16384)),
];

/// The label each tuning key has in the window (the `label` of TypeScript's TUNING_FIELDS), used by import previews.
pub fn tuning_label(key: &str) -> Option<&'static str> {
    Some(match key {
        "token_budget" => "Prompt token budget",
        "airlock_threshold" => "Airlock threshold (tokens)",
        "top_k_tools" => "Tools offered per prompt",
        "working_memory_max_words" => "Working memory (words)",
        "episodic_recall_budget_tokens" => "Memory recall budget (tokens)",
        "semantic_cache_enabled" => "Reuse read-only answers",
        "semantic_cache_threshold" => "Similarity for reused answers",
        "readonly_cache_ttl_ms" => "Lifetime of reused answers (ms)",
        "failure_loop_guard" => "Failure loop guard",
        "strict_schema_validation" => "Strict schema validation",
        "require_fact_provenance" => "Require fact provenance",
        "vision_dedup_enabled" => "Image de-duplication",
        "active_model_mode" => "Model mode",
        "quality_tier" => "Quality tier",
        "system_instructions_override" => "System instructions override",
        _ => return None,
    })
}

/// Validates the optional `tuning` section. SECURITY: unknown keys are dropped and every value is range-checked,
/// so nothing unexpected is ever sent to `POST /nexus/config` (CWE-20).
fn tuning_(v: Option<&Value>) -> R<Map<String, Value>> {
    let Some(v) = v else {
        return Ok(Map::new());
    };
    let Some(o) = as_obj(v) else {
        return fail("tuning", "must be an object");
    };
    let mut out = Map::new();
    for (name, kind) in TUNING_FIELDS {
        let Some(raw) = o.get(name) else {
            continue;
        };
        let key = format!("tuning.{name}");
        let value = match kind {
            TuningKind::Int(min, max) => Value::from(int_(Some(raw), &key, 0, min, max)?),
            TuningKind::Number(min, max) => number_value(num_(Some(raw), &key, 0.0, min, max)?),
            TuningKind::Bool => Value::Bool(bool_(Some(raw), &key, false)?),
            TuningKind::Enum(options) => {
                Value::String(one_of(Some(raw), &key, options[0], options)?)
            }
            TuningKind::Text(max) => match raw {
                Value::Null => Value::Null,
                Value::String(s) if utf16_len(s) <= max => {
                    // SECURITY: NUL and other C0 controls except tab/newline are refused (CWE-117).
                    if TUNING_CONTROL.is_match(s) {
                        return fail(&key, "must not contain control characters");
                    }
                    if js_trim(s).is_empty() {
                        Value::Null
                    } else {
                        Value::String(s.clone())
                    }
                }
                _ => return fail(&key, &format!("must be text up to {max} characters")),
            },
        };
        out.insert(name.to_string(), value);
    }
    Ok(out)
}

fn sub_obj<'a>(
    o: &'a Map<String, Value>,
    k: &str,
    key: &str,
    empty: &'a Map<String, Value>,
) -> R<&'a Map<String, Value>> {
    match o.get(k) {
        None => Ok(empty),
        Some(Value::Object(m)) => Ok(m),
        Some(_) => fail(key, "must be an object"),
    }
}

/// Validates and normalises an untrusted settings value (the checks run in the TypeScript order, so the first
/// error reported is the same).
pub fn validate_config(input: &Value) -> Result<DesktopConfig, String> {
    let d = default_config();
    let Some(input) = as_obj(input) else {
        return fail("config", "must be a JSON object");
    };
    if let Some(v) = input.get("version") {
        let is_one = matches!(v, Value::Number(n) if json_f64(n) == CONFIG_VERSION as f64);
        if !is_one {
            return fail("version", &format!("must be {CONFIG_VERSION}"));
        }
    }
    let empty = Map::new();
    let s = sub_obj(input, "services", "services", &empty)?;
    let ollama = sub_obj(s, "ollama", "services.ollama", &empty)?;
    let services = Services {
        proxy: service_(
            s.get("proxy"),
            "services.proxy",
            &d.services.proxy,
            ServiceKind::Proxy,
        )?,
        runtime: service_(
            s.get("runtime"),
            "services.runtime",
            &d.services.runtime,
            ServiceKind::Runtime,
        )?,
        gateway: service_(
            s.get("gateway"),
            "services.gateway",
            &d.services.gateway,
            ServiceKind::Gateway,
        )?,
        ollama_port: int_(
            ollama.get("port"),
            "services.ollama.port",
            i64::from(d.services.ollama_port),
            1024,
            65535,
        )? as u16,
    };
    let ports = [
        services.proxy.port,
        services.runtime.port,
        services.gateway.port,
        services.ollama_port,
    ];
    if ports.iter().collect::<HashSet<_>>().len() != ports.len() {
        return fail("services", "each service needs its own port");
    }
    let a = sub_obj(input, "appearance", "appearance", &empty)?;
    let c = sub_obj(input, "chat", "chat", &empty)?;
    let p = sub_obj(input, "privacy", "privacy", &empty)?;
    let k = sub_obj(input, "shortcuts", "shortcuts", &empty)?;
    let quick_ask = match k.get("quickAsk") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let q = str_(Some(v), "shortcuts.quickAsk", "", 64, None)?;
            if !SHORTCUT_PATTERN.is_match(&q) {
                return fail(
                    "shortcuts.quickAsk",
                    "must look like CommandOrControl+Shift+Space",
                );
            }
            Some(q)
        }
    };
    Ok(DesktopConfig {
        services,
        mock_upstream: bool_(input.get("mockUpstream"), "mockUpstream", d.mock_upstream)?,
        engine_state_path: engine_state_path_(input.get("engineStatePath"))?,
        setup_done: bool_(input.get("setupDone"), "setupDone", d.setup_done)?,
        model_roots: model_roots_(input.get("modelRoots"))?,
        model_library_dir: model_library_dir_(input.get("modelLibraryDir"))?,
        hf_mirror: hf_mirror_(input.get("hfMirror"))?,
        hf_mirror_trust_hashes: bool_(
            input.get("hfMirrorTrustHashes"),
            "hfMirrorTrustHashes",
            d.hf_mirror_trust_hashes,
        )?,
        appearance: Appearance {
            theme: one_of(
                a.get("theme"),
                "appearance.theme",
                &d.appearance.theme,
                &["system", "light", "dark"],
            )?,
            density: one_of(
                a.get("density"),
                "appearance.density",
                &d.appearance.density,
                &["comfortable", "compact"],
            )?,
            reduce_motion: bool_(
                a.get("reduceMotion"),
                "appearance.reduceMotion",
                d.appearance.reduce_motion,
            )?,
        },
        chat: ChatSettings {
            default_model: str_(
                c.get("defaultModel"),
                "chat.defaultModel",
                &d.chat.default_model,
                256,
                Some(&DEFAULT_MODEL),
            )?,
            temperature: num_(
                c.get("temperature"),
                "chat.temperature",
                d.chat.temperature,
                0.0,
                2.0,
            )?,
            show_receipts: bool_(
                c.get("showReceipts"),
                "chat.showReceipts",
                d.chat.show_receipts,
            )?,
            keep_history: bool_(
                c.get("keepHistory"),
                "chat.keepHistory",
                d.chat.keep_history,
            )?,
        },
        privacy: Privacy {
            allow_catalog_search: bool_(
                p.get("allowCatalogSearch"),
                "privacy.allowCatalogSearch",
                d.privacy.allow_catalog_search,
            )?,
            allow_update_checks: bool_(
                p.get("allowUpdateChecks"),
                "privacy.allowUpdateChecks",
                d.privacy.allow_update_checks,
            )?,
            allow_mature_models: bool_(
                p.get("allowMatureModels"),
                "privacy.allowMatureModels",
                d.privacy.allow_mature_models,
            )?,
        },
        quick_ask,
        mcp: mcp_(input.get("mcp"))?,
        tuning: tuning_(input.get("tuning"))?,
    })
}

/// Parses and validates a JSON document with a size cap.
/// SECURITY: the byte cap runs before parsing, so a huge import cannot exhaust memory (CWE-400).
pub fn parse_config_json(json: &str) -> Result<DesktopConfig, String> {
    if json.len() > MAX_CONFIG_BYTES {
        return Err("config: file is larger than 64 KiB".to_string());
    }
    let parsed: Value =
        serde_json::from_str(json).map_err(|_| "config: not valid JSON".to_string())?;
    validate_config(&parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_round_trip() {
        let d = default_config();
        assert_eq!(validate_config(&d.to_value()).unwrap(), d);
        assert_eq!(validate_config(&json!({})).unwrap(), d);
    }

    #[test]
    fn reports_the_first_bad_key() {
        let bad = |v: Value| validate_config(&v).unwrap_err();
        assert_eq!(bad(json!([])), "config: must be a JSON object");
        assert_eq!(
            bad(json!({"services": {"proxy": {"port": 80}}})),
            "services.proxy.port: must be a whole number 1024-65535"
        );
        assert_eq!(
            bad(json!({"services": {"proxy": {"args": ["--port=1"]}}})),
            "services.proxy.args: --port is set by NEXUS Desktop itself"
        );
        assert_eq!(
            bad(json!({"services": {"proxy": {"binary": "../x"}}})),
            "services.proxy.binary: must be a program name or an absolute path"
        );
        assert_eq!(
            bad(json!({"services": {"runtime": {"port": 11435}}})),
            "services: each service needs its own port"
        );
        assert_eq!(
            bad(json!({"chat": {"temperature": 3}})),
            "chat.temperature: must be a number 0-2"
        );
        assert_eq!(
            bad(json!({"tuning": {"semantic_cache_threshold": 0.2}})),
            "tuning.semantic_cache_threshold: must be a number 0.5-1"
        );
        assert_eq!(
            bad(json!({"mcp": {"servers": [{"name": "g", "type": "stdio", "command": "x", "env": {"API_KEY": "plain"}}]}})),
            "mcp.servers[0].env.API_KEY: looks like a credential; store it in Settings > Keys and use ${secret:NAME}"
        );
    }

    #[test]
    fn engine_state_path_rules() {
        let check = |v: Value| check_engine_state_path(Some(&v));
        assert_eq!(check(json!("")), Ok(None));
        assert_eq!(check(Value::Null), Ok(None));
        assert_eq!(
            check(json!("/home/me/.nexus/nexus_state.DB")),
            Ok(Some("/home/me/.nexus/nexus_state.DB".to_string()))
        );
        assert_eq!(
            check(json!("C:\\Users\\me\\state.sqlite3")),
            Ok(Some("C:\\Users\\me\\state.sqlite3".to_string()))
        );
        assert_eq!(
            check(json!(5)).unwrap_err(),
            "engineStatePath: must be text up to 1024 characters"
        );
        assert_eq!(
            check(json!("relative/state.db")).unwrap_err(),
            "engineStatePath: must be an absolute file path"
        );
        assert_eq!(
            check(json!("/a/../state.db")).unwrap_err(),
            "engineStatePath: must be an absolute file path"
        );
        assert_eq!(
            check(json!("/a/state.json")).unwrap_err(),
            "engineStatePath: must end in .db, .sqlite or .sqlite3"
        );
        // A right-to-left override (built from its code point, so this file holds none) is refused.
        let rlo = char::from_u32(0x202e).unwrap();
        assert_eq!(
            check(json!(format!("/a/{rlo}bd.txt"))).unwrap_err(),
            "engineStatePath: must not contain control or invisible characters"
        );
        // The ending is compared after ASCII-only lower-casing: a long s (U+017F) is not an "s", so it cannot
        // complete ".sqlite" (Unicode case folding would have matched it).
        let long_s = char::from_u32(0x017f).unwrap();
        assert!(check(json!(format!("/a/state.{long_s}qlite"))).is_err());
        let d = default_config();
        assert!(!d.setup_done && d.engine_state_path.is_none());
        assert!(!d.privacy.allow_catalog_search && !d.privacy.allow_update_checks);
    }

    #[test]
    fn missing_tool_policy_is_destructive() {
        let c = validate_config(&json!({"mcp": {"servers": [{"name": "fs", "type": "sse", "url": "http://127.0.0.1:1/sse"}], "allowedTools": ["fs:read"]}})).unwrap();
        assert_eq!(c.mcp.policy("fs:read"), Some(ToolRisk::Destructive));
    }

    #[test]
    fn ask_me_first_keeps_only_allowed_tools_in_their_order() {
        // NTI-86: exact names only; names not allowed are dropped, not refused; an empty list is not written.
        let mcp = json!({"servers": [{"name": "fs", "type": "sse", "url": "http://127.0.0.1:1/sse"}],
                         "allowedTools": ["fs:read", "fs:rm"]});
        let with = |list: Value| {
            let mut m = mcp.clone();
            m["approvalTools"] = list;
            validate_config(&json!({ "mcp": m }))
        };
        let c = with(json!(["fs:rm", "fs:gone", "FS:READ", "fs:read"])).unwrap();
        assert_eq!(c.mcp.approval_tools, vec!["fs:read".to_string(), "fs:rm".to_string()]);
        assert_eq!(c.to_value()["mcp"]["approvalTools"], json!(["fs:read", "fs:rm"]));
        let none = with(json!([])).unwrap();
        assert!(
            none.to_value()["mcp"].get("approvalTools").is_none(),
            "old settings keep their exact form"
        );
        assert!(with(json!("fs:rm")).is_err());
        assert!(with(json!([5])).is_err());
        assert!(with(json!(vec!["fs:rm"; 513])).is_err());
    }

    #[test]
    fn nti137_hf_mirror_settings_accepted_and_refused() {
        let ok = validate_config(&json!({
            "hfMirror": "https://hf-mirror.com/",
            "hfMirrorTrustHashes": true
        }))
        .unwrap();
        assert_eq!(ok.hf_mirror.as_deref(), Some("https://hf-mirror.com"));
        assert!(ok.hf_mirror_trust_hashes);
        assert_eq!(ok.to_value()["hfMirror"], json!("https://hf-mirror.com"));
        assert_eq!(ok.to_value()["hfMirrorTrustHashes"], json!(true));

        let empty = validate_config(&json!({ "hfMirror": "   " })).unwrap();
        assert!(empty.hf_mirror.is_none());
        assert!(!empty.hf_mirror_trust_hashes);
        assert!(empty.to_value().get("hfMirror").is_none());
        assert!(empty.to_value().get("hfMirrorTrustHashes").is_none());

        for bad in [
            "http://hf-mirror.com",
            "https://127.0.0.1",
            "https://huggingface.co",
            "https://lmstudio.ai",
            "https://hf-mirror.com?q=1",
        ] {
            assert!(
                validate_config(&json!({ "hfMirror": bad })).is_err(),
                "expected refusal for {bad}"
            );
        }
    }
}
