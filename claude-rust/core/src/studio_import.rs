//! File: claude-rust/core/src/studio_import.rs
//!
//! Purpose: turns settings kept elsewhere into this app's settings for the first-run wizard (plan sections 5.5
//! and 5.6): NEXUS Studio's `~/.nexus-studio/studio-settings.json` (read once, never written back) and the other
//! NEXUS Desktop variant's `claude-desktop.json`. Every key of the source becomes one preview line: imported,
//! offered, skipped (with the reason) or not imported (with the reason). Port of claude-ui
//! `src/shared/studio-import.ts`, with the same lines in the same order; `tests/parity.rs` checks that with
//! fixtures written by Node.js. The shell reads the file and checks the paths it names (`setup_host.rs`).
//! Inputs: the source file's text (untrusted), the settings it is applied to, and the shell's checks of the
//! paths named in it.
//! Outputs: the resulting settings (validated again) and the preview lines.
//! Security:
//!  - Allow-list mapping: only the keys in STUDIO_KEYS are read, each with its own type and range check; unknown
//!    keys are counted, never copied (CWE-20, CWE-915).
//!  - Security-relevant Studio switches (`allowWriteTools`, `fsRoot`, `mockTools`) are never imported: the person
//!    turns the equivalent on in this app on purpose (plan section 5.6; CWE-1188 insecure default
//!    initialization).
//!  - Ports are taken only from loopback http:// addresses, compared after ASCII-only lower-casing, so an
//!    imported address cannot point a service at another computer (CWE-918, NIST SC-7, CWE-178).
//!  - Out-of-range values are reported, never clamped or guessed (CWE-20).
//!  - The engine state file is only offered, never set, and only when the shell found it to be a SQLite
//!    database of the person's that others cannot change; the wizard's final save confirms it in a native
//!    dialog (plan 5.6).
//!  - Size cap before parsing (128 KiB, CWE-400); the result passes `validate_config` before it is returned.
//!
//! Dependencies: regex, serde_json, crate::config (validator, tuning ranges and labels), crate::config_diff,
//! crate::setup, crate::js.

use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::sync::LazyLock;

use crate::config::{
    check_engine_state_path, parse_config_json, tuning_label, validate_config, DesktopConfig,
    TuningKind, TUNING_FIELDS,
};
use crate::config_diff::config_changes;
use crate::js::{js_trim, json_f64, number_to_string, number_value, utf16_len};
use crate::setup::{check_folder_value, is_hidden_or_control};

/// Largest Studio settings file read (bytes of UTF-8).
pub const MAX_STUDIO_SETTINGS_BYTES: usize = 128 * 1024;

/// What happens to one key of the source file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportStatus {
    Imported,
    Offer,
    Skipped,
    NotImported,
}

impl ImportStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ImportStatus::Imported => "imported",
            ImportStatus::Offer => "offer",
            ImportStatus::Skipped => "skipped",
            ImportStatus::NotImported => "not-imported",
        }
    }
}

/// One line of an import preview.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportItem {
    /// The key in the source file (Studio's name), or a short id for a group of things left out.
    pub key: String,
    pub status: ImportStatus,
    /// What it becomes in this app, or why it was skipped or left out (plain English).
    pub detail: String,
}

impl ImportItem {
    fn new(key: &str, status: ImportStatus, detail: impl Into<String>) -> ImportItem {
        ImportItem {
            key: key.to_string(),
            status,
            detail: detail.into(),
        }
    }

    pub fn to_value(&self) -> Value {
        json!({ "key": self.key, "status": self.status.as_str(), "detail": self.detail })
    }
}

/// The settings an import would produce, and its preview; nothing is saved until the wizard's last step.
#[derive(Clone, Debug, PartialEq)]
pub struct Imported {
    pub config: DesktopConfig,
    pub items: Vec<ImportItem>,
    /// The engine state file on offer (Studio's `dbPath`), or None.
    pub engine_state: Option<String>,
}

/// What the shell found out about the paths in a Studio file (see [`studio_paths`]).
#[derive(Clone, Debug, PartialEq, Default)]
pub struct StudioFacts {
    /// True when `modelsDir` exists and is a folder.
    pub models_dir_is_folder: bool,
    /// None when `dbPath` can be used as engine state; otherwise the plain-English reason it cannot.
    pub db_path_problem: Option<String>,
}

/// The two paths in a Studio file the shell must check before mapping, each only when it is well formed.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct StudioPaths {
    pub models_dir: Option<String>,
    pub db_path: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PortService {
    Proxy,
    Runtime,
    Ollama,
}

/// How one Studio key is handled.
#[derive(Clone, Copy, Debug)]
enum Rule {
    Port(PortService),
    ModelsDir,
    DbPath,
    Tuning(&'static str),
    MockOllama,
    Theme,
    CompactMode,
    Never(&'static str),
}

const SECURITY: &str =
    "Not imported: security-relevant. Turn the equivalent on in this app on purpose (Tools › Gateway).";
const NO_EQUIVALENT: &str = "Not imported: there is no equivalent in this app.";
const RUNTIME: &str =
    "Not imported: a runtime engine setting (Experimental). Set it in Runtime on purpose.";

/// Every key of Studio's `DesktopSettings` (deprecated/nexus-desktop/src/types.ts), in its order, with its rule.
const STUDIO_KEYS: [(&str, Rule); 56] = [
    ("proxyUrl", Rule::Port(PortService::Proxy)),
    ("runtimeUrl", Rule::Port(PortService::Runtime)),
    ("ollamaUrl", Rule::Port(PortService::Ollama)),
    ("modelsDir", Rule::ModelsDir),
    ("dbPath", Rule::DbPath),
    ("ramBudgetMb", Rule::Never(NO_EQUIVALENT)),
    ("tokenBudget", Rule::Tuning("token_budget")),
    ("airlockThreshold", Rule::Tuning("airlock_threshold")),
    ("topKTools", Rule::Tuning("top_k_tools")),
    ("mockOllama", Rule::MockOllama),
    ("mockTools", Rule::Never(SECURITY)),
    ("fsRoot", Rule::Never(SECURITY)),
    ("allowWriteTools", Rule::Never(SECURITY)),
    ("telemetryPollMs", Rule::Never(NO_EQUIVALENT)),
    ("theme", Rule::Theme),
    ("accentColor", Rule::Never(NO_EQUIVALENT)),
    ("uiScale", Rule::Never(NO_EQUIVALENT)),
    ("compactMode", Rule::CompactMode),
    ("uiMode", Rule::Never(NO_EQUIVALENT)),
    ("layoutConfig", Rule::Never(NO_EQUIVALENT)),
    ("activePreset", Rule::Never(NO_EQUIVALENT)),
    ("activeModelMode", Rule::Never("Not imported: model modes other than the standard proxy are Experimental. Choose one in Settings › Engine tuning on purpose.")),
    ("activeQualityTier", Rule::Never("Not imported: a preset. The budgets and thresholds it stands for are imported one by one instead.")),
    ("workingMemoryMaxWords", Rule::Tuning("working_memory_max_words")),
    ("episodicRecallBudgetTokens", Rule::Tuning("episodic_recall_budget_tokens")),
    ("systemInstructionsOverride", Rule::Tuning("system_instructions_override")),
    ("semanticCacheEnabled", Rule::Tuning("semantic_cache_enabled")),
    ("semanticCacheThreshold", Rule::Tuning("semantic_cache_threshold")),
    ("readonlyCacheTtlMs", Rule::Tuning("readonly_cache_ttl_ms")),
    ("failureLoopGuard", Rule::Tuning("failure_loop_guard")),
    ("strictSchemaValidation", Rule::Tuning("strict_schema_validation")),
    ("requireFactProvenance", Rule::Tuning("require_fact_provenance")),
    ("visionDedupEnabled", Rule::Tuning("vision_dedup_enabled")),
    ("computeBackend", Rule::Never(RUNTIME)),
    ("kvCacheDtype", Rule::Never(RUNTIME)),
    ("numThreads", Rule::Never(RUNTIME)),
    ("contextTokens", Rule::Never(RUNTIME)),
    ("batchSize", Rule::Never(RUNTIME)),
    ("gpuOffloadPct", Rule::Never(RUNTIME)),
    ("lookaheadHorizonK", Rule::Never(RUNTIME)),
    ("defaultTemp", Rule::Never(RUNTIME)),
    ("defaultTopK", Rule::Never(RUNTIME)),
    ("defaultTopP", Rule::Never(RUNTIME)),
    ("defaultMaxTokens", Rule::Never(RUNTIME)),
    ("defaultRepetitionPenalty", Rule::Never(RUNTIME)),
    ("speculativeDecoding", Rule::Never(RUNTIME)),
    ("zeroSkippingEnabled", Rule::Never(RUNTIME)),
    ("modelSizeBHint", Rule::Never(RUNTIME)),
    ("defaultQuantPolicy", Rule::Never(RUNTIME)),
    ("defaultGroupSize", Rule::Never(RUNTIME)),
    ("fourthModeSliceB", Rule::Never(RUNTIME)),
    ("fourthModeConcurrencyM", Rule::Never(RUNTIME)),
    ("fourthModeCoreTrunkB", Rule::Never(RUNTIME)),
    ("fourthModeQuorumMode", Rule::Never(RUNTIME)),
    ("fourthModeSweepPolicy", Rule::Never(RUNTIME)),
    ("updatedAt", Rule::Never(NO_EQUIVALENT)),
];

/// The names of every Studio key this app knows, in Studio's order (for tests and documentation).
pub fn studio_key_names() -> Vec<&'static str> {
    STUDIO_KEYS.iter().map(|(k, _)| *k).collect()
}

/// Studio themes and the nearest theme of this app (plan section 5.6: light stays light, the others are dark).
fn studio_theme(name: &str) -> Option<&'static str> {
    match name {
        "light" => Some("light"),
        "dark" | "midnight" | "emerald" | "nord" | "contrast" => Some("dark"),
        _ => None,
    }
}

/// A loopback http:// origin as Studio stores it (`URL.origin`), compared after ASCII lower-casing. JavaScript's
/// `\d` is ASCII digits, so it is spelled `[0-9]` (Rust's `\d` is Unicode-wide).
static LOOPBACK_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^http://(?:127\.0\.0\.1|localhost|\[::1\])(?::([0-9]{1,5}))?/?$")
        .expect("static pattern")
});

/// Parses a Studio settings file into its JSON object, or a plain-English reason.
/// SECURITY: the byte cap runs before parsing (CWE-400).
pub fn parse_studio_json(text: &str) -> Result<Map<String, Value>, String> {
    if text.len() > MAX_STUDIO_SETTINGS_BYTES {
        return Err("NEXUS Studio's settings file is larger than 128 KiB.".into());
    }
    let value: Value = serde_json::from_str(text)
        .map_err(|_| "NEXUS Studio's settings file is not valid JSON.".to_string())?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err("NEXUS Studio's settings file does not hold a JSON object.".into()),
    }
}

/// The models folder and the engine state file named in a Studio file, each only when it is well formed
/// (absolute, no `..`, no hidden characters), for the shell to check on disk.
pub fn studio_paths(raw: &Map<String, Value>, windows: bool) -> StudioPaths {
    let models_dir = raw
        .get("modelsDir")
        .and_then(|v| check_folder_value(v, windows).ok());
    let db_path = match raw.get("dbPath") {
        Some(v @ Value::String(s)) if !s.is_empty() => {
            check_engine_state_path(Some(v)).ok().flatten()
        }
        _ => None,
    };
    StudioPaths {
        models_dir,
        db_path,
    }
}

/// The port of a loopback http:// address, or why it cannot be used.
fn loopback_port(value: &Value) -> Result<u16, String> {
    let Value::String(s) = value else {
        return Err("Not an address.".into());
    };
    if utf16_len(s) > 2048 {
        return Err("Not an address.".into());
    }
    let lowered = js_trim(s).to_ascii_lowercase();
    let Some(caps) = LOOPBACK_URL.captures(&lowered) else {
        return Err(
            "Not a loopback http:// address (only 127.0.0.1, localhost or [::1] are taken).".into(),
        );
    };
    let Some(digits) = caps.get(1) else {
        return Err("The address has no port.".into());
    };
    // At most five ASCII digits, so this always fits.
    let port: u32 = digits.as_str().parse().unwrap_or(0);
    if !(1024..=65535).contains(&port) {
        return Err(format!("Port {port} is outside 1024-65535."));
    }
    Ok(port as u16)
}

/// One tuning value checked with the proxy's own range (TUNING_FIELDS): the value to store and the preview
/// text, or why it cannot be used.
fn tuning_value(kind: TuningKind, label: &str, value: &Value) -> Result<(Value, String), String> {
    match kind {
        TuningKind::Int(..) | TuningKind::Number(..) => {
            let whole = matches!(kind, TuningKind::Int(..));
            let f = match value {
                Value::Number(n) => json_f64(n),
                _ => f64::NAN,
            };
            if !f.is_finite() || (whole && f.fract() != 0.0) {
                return Err(format!(
                    "{label}: not {}.",
                    if whole { "a whole number" } else { "a number" }
                ));
            }
            let (min, max) = match kind {
                TuningKind::Int(min, max) => (min as f64, max as f64),
                TuningKind::Number(min, max) => (min, max),
                _ => (0.0, 0.0),
            };
            if f < min || f > max {
                return Err(format!(
                    "{label}: {} is outside the proxy's range {}-{}.",
                    number_to_string(f),
                    number_to_string(min),
                    number_to_string(max)
                ));
            }
            let stored = if whole {
                Value::from(f as i64)
            } else {
                number_value(f)
            };
            Ok((stored, format!("{label} {}", number_to_string(f))))
        }
        TuningKind::Bool => match value {
            Value::Bool(b) => Ok((
                Value::Bool(*b),
                format!("{label} {}", if *b { "on" } else { "off" }),
            )),
            _ => Err(format!("{label}: not true or false.")),
        },
        TuningKind::Text(max) => {
            let s = match value {
                Value::Null => return Ok((Value::Null, format!("{label} (none)"))),
                Value::String(s) => s,
                _ => return Err(format!("{label}: not text.")),
            };
            if utf16_len(s) > max {
                return Err(format!("{label}: longer than {max} characters."));
            }
            // SECURITY: tab, line feed and carriage return may stay (instructions span lines); other controls and
            // invisible formatting characters are refused (CWE-117, CWE-451).
            let refused = s.chars().any(|c| {
                let cp = c as u32;
                is_hidden_or_control(cp) && cp != 0x09 && cp != 0x0a && cp != 0x0d
            });
            if refused {
                return Err(format!(
                    "{label}: contains control or invisible characters."
                ));
            }
            if js_trim(s).is_empty() {
                Ok((Value::Null, format!("{label} (none)")))
            } else {
                Ok((
                    Value::String(s.clone()),
                    format!("{label} ({} characters)", utf16_len(s)),
                ))
            }
        }
        TuningKind::Enum(_) => Err(format!("{label}: not imported.")),
    }
}

/// The label services have in import lines.
fn port_label(id: &str) -> &'static str {
    match id {
        "proxy" => "Proxy",
        "runtime" => "Runtime",
        "gateway" => "MCP Gateway",
        _ => "Ollama",
    }
}

/// Maps a Studio settings object onto `base`.
/// `raw`: the parsed Studio object ([`parse_studio_json`]). `base`: the settings the import is applied to (the
/// saved settings when the wizard opens). `facts`: the shell's checks of the paths from [`studio_paths`].
/// Returns the new settings, one preview line per Studio key present, and the engine state file on offer.
pub fn map_studio_settings(
    raw: &Map<String, Value>,
    base: &DesktopConfig,
    facts: &StudioFacts,
    windows: bool,
) -> Result<Imported, String> {
    let mut next = base.clone();
    let mut items: Vec<ImportItem> = Vec::new();
    let paths = studio_paths(raw, windows);
    let mut engine_state: Option<String> = None;
    let mut tuning = next.tuning.clone();

    for (key, rule) in STUDIO_KEYS {
        let Some(value) = raw.get(key) else {
            continue;
        };
        let imported = |detail: String| ImportItem::new(key, ImportStatus::Imported, detail);
        let skipped = |detail: String| ImportItem::new(key, ImportStatus::Skipped, detail);
        match rule {
            Rule::Port(service) => {
                let port = match loopback_port(value) {
                    Ok(port) => port,
                    Err(why) => {
                        items.push(skipped(why));
                        continue;
                    }
                };
                let id = match service {
                    PortService::Proxy => "proxy",
                    PortService::Runtime => "runtime",
                    PortService::Ollama => "ollama",
                };
                let current = match service {
                    PortService::Proxy => next.services.proxy.port,
                    PortService::Runtime => next.services.runtime.port,
                    PortService::Ollama => next.services.ollama_port,
                };
                let others = [
                    ("proxy", next.services.proxy.port),
                    ("runtime", next.services.runtime.port),
                    ("gateway", next.services.gateway.port),
                    ("ollama", next.services.ollama_port),
                ];
                // SECURITY: two services on one port would make one of them answer for the other (CWE-694).
                if let Some((taken, _)) = others.iter().find(|(o, p)| *o != id && *p == port) {
                    items.push(skipped(format!(
                        "Port {port} is already used by the {} in this app.",
                        port_label(taken)
                    )));
                    continue;
                }
                match service {
                    PortService::Proxy => next.services.proxy.port = port,
                    PortService::Runtime => next.services.runtime.port = port,
                    PortService::Ollama => next.services.ollama_port = port,
                }
                let same = if current == port { " (no change)" } else { "" };
                items.push(imported(format!("{} port {port}{same}", port_label(id))));
            }
            Rule::ModelsDir => match &paths.models_dir {
                None => items.push(skipped(
                    "Not an absolute folder path on this computer.".into(),
                )),
                Some(_) if !facts.models_dir_is_folder => items.push(skipped(
                    "That folder does not exist on this computer.".into(),
                )),
                Some(dir) => {
                    let mut roots = vec![dir.clone()];
                    roots.extend(next.model_roots.iter().filter(|r| *r != dir).cloned());
                    roots.truncate(16);
                    next.model_roots = roots;
                    items.push(imported(format!("First model folder: {dir}")));
                }
            },
            Rule::DbPath => match (&paths.db_path, &facts.db_path_problem) {
                (None, _) => items.push(skipped(
                    "Not an absolute path to a .db, .sqlite or .sqlite3 file.".into(),
                )),
                (Some(_), Some(problem)) => items.push(skipped(problem.clone())),
                (Some(path), None) => {
                    // SECURITY: only offered; the wizard's final save asks before it is used (plan 5.6).
                    engine_state = Some(path.clone());
                    items.push(ImportItem::new(
                        key,
                        ImportStatus::Offer,
                        format!("Keep using your existing engine state: {path}"),
                    ));
                }
            },
            Rule::Tuning(name) => {
                let field = TUNING_FIELDS.iter().find(|(k, _)| *k == name);
                let (Some((_, kind)), Some(label)) = (field, tuning_label(name)) else {
                    items.push(skipped("Not imported.".into()));
                    continue;
                };
                match tuning_value(*kind, label, value) {
                    Ok((stored, text)) => {
                        tuning.insert(name.to_string(), stored);
                        items.push(imported(format!("Engine tuning: {text}")));
                    }
                    Err(why) => items.push(skipped(why)),
                }
            }
            Rule::MockOllama => match value {
                Value::Bool(b) => {
                    next.mock_upstream = *b;
                    items.push(imported(format!(
                        "Offline demo replies {}",
                        if *b { "on" } else { "off" }
                    )));
                }
                _ => items.push(skipped("Not true or false.".into())),
            },
            Rule::Theme => match value.as_str().and_then(|n| studio_theme(n).map(|t| (n, t))) {
                Some((name, theme)) => {
                    next.appearance.theme = theme.to_string();
                    let nearest = if name != theme {
                        format!(" (nearest to {name})")
                    } else {
                        String::new()
                    };
                    items.push(imported(format!("Theme: {theme}{nearest}")));
                }
                None => items.push(skipped("Not a NEXUS Studio theme.".into())),
            },
            Rule::CompactMode => match value {
                Value::Bool(b) => {
                    next.appearance.density = if *b { "compact" } else { "comfortable" }.into();
                    items.push(imported(format!("Density: {}", next.appearance.density)));
                }
                _ => items.push(skipped("Not true or false.".into())),
            },
            Rule::Never(reason) => {
                items.push(ImportItem::new(key, ImportStatus::NotImported, reason))
            }
        }
    }
    let known: HashSet<&str> = STUDIO_KEYS.iter().map(|(k, _)| *k).collect();
    let unknown = raw.keys().filter(|k| !known.contains(k.as_str())).count();
    if unknown > 0 {
        let detail = if unknown == 1 {
            "1 key this app does not know was left out.".to_string()
        } else {
            format!("{unknown} keys this app does not know were left out.")
        };
        items.push(ImportItem::new("other", ImportStatus::NotImported, detail));
    }

    next.tuning = tuning;
    // SECURITY: the result goes through the same validator as every save (defence in depth, CWE-20).
    let config = validate_config(&next.to_value())
        .map_err(|e| format!("The imported settings are not valid: {e}"))?;
    Ok(Imported {
        config,
        items,
        engine_state,
    })
}

/// What never comes over from the other NEXUS Desktop variant, and why.
pub fn other_variant_left_out() -> Vec<ImportItem> {
    vec![
        ImportItem::new("keys", ImportStatus::NotImported, "Keys in the keychain: add them again in Settings › Keys. Each app has its own keychain entries."),
        ImportItem::new("history", ImportStatus::NotImported, "Chat history, saved workflows and prompts: they are encrypted with the other app's own key."),
        ImportItem::new("activity", ImportStatus::NotImported, "The activity log: each app keeps its own."),
    ]
}

/// Maps the other variant's `claude-desktop.json` onto `base`.
/// `text`: the file's contents (untrusted; at most 64 KiB, the settings cap). `base`: the settings the import is
/// applied to; its `setup_done` is kept. `engine_path_problem`: the shell's check of the file's
/// `engineStatePath` (None when usable or not set).
/// Returns the other variant's settings with one preview line per change, plus what is left out.
pub fn map_other_variant(
    text: &str,
    base: &DesktopConfig,
    engine_path_problem: Option<&str>,
) -> Result<Imported, String> {
    let mut next = parse_config_json(text)
        .map_err(|e| format!("The other app's settings could not be read: {e}"))?;
    next.setup_done = base.setup_done;
    let mut items: Vec<ImportItem> = Vec::new();
    if let (Some(_), Some(problem)) = (&next.engine_state_path, engine_path_problem) {
        items.push(ImportItem::new(
            "engineStatePath",
            ImportStatus::Skipped,
            problem,
        ));
        next.engine_state_path = None;
    }
    for change in config_changes(base, &next) {
        items.push(ImportItem::new(
            &change.path,
            ImportStatus::Imported,
            change.label,
        ));
    }
    items.extend(other_variant_left_out());
    Ok(Imported {
        config: next,
        items,
        engine_state: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::default_config;

    fn studio(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => panic!("object expected"),
        }
    }

    #[test]
    fn maps_ports_tuning_and_theme() {
        let raw = studio(json!({
            "proxyUrl": "HTTP://LocalHost:11435",
            "runtimeUrl": "http://192.168.1.2:11436",
            "ollamaUrl": "http://127.0.0.1:11435",
            "tokenBudget": 4096,
            "semanticCacheThreshold": 0.4,
            "theme": "nord",
            "compactMode": true,
            "allowWriteTools": true,
            "somethingNew": 1
        }));
        let r =
            map_studio_settings(&raw, &default_config(), &StudioFacts::default(), false).unwrap();
        let lines: Vec<(String, &str, String)> = r
            .items
            .iter()
            .map(|i| (i.key.clone(), i.status.as_str(), i.detail.clone()))
            .collect();
        assert_eq!(
            lines[0],
            (
                "proxyUrl".into(),
                "imported",
                "Proxy port 11435 (no change)".into()
            )
        );
        assert_eq!(
            lines[1].2,
            "Not a loopback http:// address (only 127.0.0.1, localhost or [::1] are taken)."
        );
        assert_eq!(
            lines[2].2,
            "Port 11435 is already used by the Proxy in this app."
        );
        assert_eq!(lines[3].2, "Engine tuning: Prompt token budget 4096");
        // Lines follow Studio's key order, not the file's.
        assert_eq!(
            (lines[4].0.as_str(), lines[4].1),
            ("allowWriteTools", "not-imported")
        );
        assert_eq!(lines[5].2, "Theme: dark (nearest to nord)");
        assert_eq!(lines[6].2, "Density: compact");
        assert_eq!(
            lines[7].2,
            "Similarity for reused answers: 0.4 is outside the proxy's range 0.5-1."
        );
        assert_eq!(lines[8].2, "1 key this app does not know was left out.");
        assert_eq!(r.config.tuning.get("token_budget"), Some(&json!(4096)));
        assert_eq!(r.engine_state, None);
    }

    #[test]
    fn offers_the_engine_state_only_when_the_shell_agrees() {
        let raw = studio(
            json!({"dbPath": "/home/me/.nexus-studio/nexus_state.db", "modelsDir": "/models"}),
        );
        let facts = StudioFacts {
            models_dir_is_folder: true,
            db_path_problem: None,
        };
        let r = map_studio_settings(&raw, &default_config(), &facts, false).unwrap();
        assert_eq!(
            r.engine_state.as_deref(),
            Some("/home/me/.nexus-studio/nexus_state.db")
        );
        assert_eq!(r.config.model_roots, vec!["/models".to_string()]);
        assert_eq!(r.config.engine_state_path, None);
        let refused = StudioFacts {
            models_dir_is_folder: false,
            db_path_problem: Some("Other users can change that file.".into()),
        };
        let r = map_studio_settings(&raw, &default_config(), &refused, false).unwrap();
        assert_eq!(r.engine_state, None);
        assert_eq!(
            r.items[0].detail,
            "That folder does not exist on this computer."
        );
        assert_eq!(r.items[1].detail, "Other users can change that file.");
    }

    #[test]
    fn other_variant_keeps_setup_done_and_drops_a_refused_engine_file() {
        let mut base = default_config();
        base.setup_done = true;
        let text = r#"{"version":1,"engineStatePath":"/x/state.db","appearance":{"theme":"dark"}}"#;
        let r =
            map_other_variant(text, &base, Some("That file is not a SQLite database.")).unwrap();
        assert!(r.config.setup_done);
        assert_eq!(r.config.engine_state_path, None);
        assert_eq!(r.items[0].key, "engineStatePath");
        assert_eq!(r.items[1].detail, "Appearance theme: dark");
        assert_eq!(r.items.len(), 5);
        assert!(map_other_variant("[", &base, None)
            .unwrap_err()
            .starts_with("The other app's settings could not be read: "));
    }

    #[test]
    fn studio_json_limits() {
        assert_eq!(
            parse_studio_json("[]").unwrap_err(),
            "NEXUS Studio's settings file does not hold a JSON object."
        );
        assert_eq!(
            parse_studio_json("{").unwrap_err(),
            "NEXUS Studio's settings file is not valid JSON."
        );
        let big = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_STUDIO_SETTINGS_BYTES));
        assert_eq!(
            parse_studio_json(&big).unwrap_err(),
            "NEXUS Studio's settings file is larger than 128 KiB."
        );
        assert_eq!(studio_key_names().len(), 56);
    }
}
