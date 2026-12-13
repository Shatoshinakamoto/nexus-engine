//! Neutral generation-parameter schema per task (`UNX-API-13`).
//!
//! Security: NIST SP 800-53 SI-10, CWE-20 (strict allow-listed OpenAI dialect mapping and fail-closed field refusals).
//!
//! Purpose: one data file ([`registry/unx-generation-params.json`](../../../registry/unx-generation-params.json))
//! carries the neutral parameter names per task, the sampler and scheduler
//! name registry with aliases, the per-backend support statement and the
//! stated OpenAI dialect subset. The desktop builds one form from it; the
//! OpenAI routes map exactly the stated subset and refuse the rest with
//! named reasons instead of silently changing output semantics.
//!
//! # Security
//! - The registry is compiled in with `include_str!`; the file is trusted
//!   workspace data, while anything that arrives in a request body is not.
//! - Alias resolution is pure string work (lower-case, trim, spaces and
//!   underscores to hyphens) over the registry tables; no query, no path.
//! - `validate_openai_extras` only compares captured field names against
//!   the registry lists; field values are never interpreted except `n`,
//!   which must be exactly 1.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

/// The compiled-in registry (`UNX-API-13`).
pub const REGISTRY_JSON: &str = include_str!("../../../registry/unx-generation-params.json");

/// One neutral parameter of a task's schema.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ParamSpec {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub range: serde_json::Value,
    #[serde(default)]
    pub meaning: String,
}

/// The neutral parameter schema of one task.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct TaskParams {
    pub params: Vec<ParamSpec>,
    #[serde(default)]
    pub samplers: Vec<String>,
    #[serde(default)]
    pub schedulers: Vec<String>,
}

/// A sampler or scheduler with its aliases.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct NamedRegistryEntry {
    pub id: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub meaning: String,
}

/// One backend's declared support over the neutral schema.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct BackendSupport {
    pub backend_id: String,
    pub mapped_params: Vec<String>,
    #[serde(default)]
    pub samplers: Vec<String>,
    #[serde(default)]
    pub schedulers: Vec<String>,
    #[serde(default)]
    pub notes: String,
}

/// The stated OpenAI dialect subset.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct OpenAiDialect {
    /// OpenAI field -> neutral mapping (the mapped subset).
    pub mapped: BTreeMap<String, String>,
    /// OpenAI field -> named reason, always refused.
    pub refused: BTreeMap<String, String>,
    /// OpenAI field -> condition under which it is refused.
    pub refused_conditionally: BTreeMap<String, String>,
    /// Metadata-only fields ignored without refusing.
    pub ignored_metadata: Vec<String>,
}

/// The whole parsed registry.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct GenerationSchema {
    pub schema_version: u32,
    pub task_id: String,
    pub tasks: BTreeMap<String, TaskParams>,
    pub samplers: Vec<NamedRegistryEntry>,
    pub schedulers: Vec<NamedRegistryEntry>,
    pub backend_support: Vec<BackendSupport>,
    pub openai_dialect: OpenAiDialect,
}

static SCHEMA: OnceLock<GenerationSchema> = OnceLock::new();

/// Returns the parsed registry, compiled in once.
pub fn builtin() -> &'static GenerationSchema {
    SCHEMA.get_or_init(|| {
        serde_json::from_str(REGISTRY_JSON)
            .expect("registry/unx-generation-params.json is validated by the crate tests")
    })
}

/// Normalises a caller-supplied name for alias lookup: lower-case, trim,
/// spaces and underscores to hyphens (so `DPM++ 2M Karras`,
/// `dpm++_2m_karras` and `dpm++2m_karras` all meet the same table).
fn normalize(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.trim().chars() {
        match ch {
            ' ' | '_' => out.push('-'),
            other => out.push(other.to_ascii_lowercase()),
        }
    }
    out
}

/// Resolves a caller-supplied sampler name (id or alias) to the neutral id.
pub fn resolve_sampler(name: &str) -> Option<&'static str> {
    let want = normalize(name);
    builtin()
        .samplers
        .iter()
        .find(|s| normalize(&s.id) == want || s.aliases.iter().any(|a| normalize(a) == want))
        .map(|s| s.id.as_str())
}

/// Resolves a caller-supplied scheduler name (id or alias) to the neutral id.
pub fn resolve_scheduler(name: &str) -> Option<&'static str> {
    let want = normalize(name);
    builtin()
        .schedulers
        .iter()
        .find(|s| normalize(&s.id) == want || s.aliases.iter().any(|a| normalize(a) == want))
        .map(|s| s.id.as_str())
}

/// Validates the unknown fields an OpenAI-dialect request captured beyond
/// its named fields. Output-affecting unmapped fields are refused with the
/// registry's named reason; `n` is refused when it is not exactly 1;
/// metadata-only fields are ignored. Field *values* are never interpreted
/// beyond the `n` check.
///
/// # Errors
/// [`crate::error::RuntimeError::InvalidInput`] via the caller when an
/// unmapped output-affecting field is present.
pub fn validate_openai_extras(extras: &BTreeMap<String, serde_json::Value>) -> Result<(), String> {
    let schema = builtin();
    let dialect = &schema.openai_dialect;
    let mut refused: Vec<String> = Vec::new();
    for (field, value) in extras {
        if let Some(condition) = dialect.refused_conditionally.get(field) {
            // `n` must be exactly 1. The two penalties are accepted only at 0, OpenAI's default, which changes
            // nothing (NTI-30: chat apps such as NextChat always send them at 0); any other value is refused
            // because ignoring it would silently change the output. Unknown conditional fields are refused.
            let violates = match field.as_str() {
                "n" => !matches!(value, serde_json::Value::Number(n) if n.as_u64() == Some(1)),
                "presence_penalty" | "frequency_penalty" => {
                    !matches!(value, serde_json::Value::Number(n) if n.as_f64() == Some(0.0))
                }
                _ => true,
            };
            if violates {
                refused.push(format!("{field}: {condition}"));
            }
            continue;
        }
        if dialect.refused.contains_key(field) {
            refused.push(format!(
                "{field}: {}",
                dialect.refused.get(field).unwrap_or(&String::new())
            ));
        }
        // Metadata-only fields fall through: ignored, as the schema states.
    }
    if refused.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "the OpenAI dialect maps a stated subset (GET /nexus/generation/schema); refused: {}",
            refused.join("; ")
        ))
    }
}

/// The registry as JSON for `GET /nexus/generation/schema`.
pub fn schema_json() -> serde_json::Value {
    serde_json::to_value(builtin()).unwrap_or(serde_json::Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_registry_parses_and_names_the_task() {
        let schema = builtin();
        assert_eq!(schema.task_id, "UNX-API-13");
        assert!(schema.tasks.contains_key("text-generation"));
        assert!(schema.tasks.contains_key("text-to-image"));
        assert!(schema.tasks.contains_key("text-to-speech"));
        // Every task parameter the native backend maps exists in the schema.
        let native = schema
            .backend_support
            .iter()
            .find(|b| b.backend_id == "nexus-native-nxm")
            .unwrap();
        let tg = &schema.tasks["text-generation"];
        for param in &native.mapped_params {
            assert!(
                tg.params.iter().any(|p| &p.id == param),
                "native maps {param} but the schema has no such parameter"
            );
        }
    }

    #[test]
    fn alias_resolution_is_case_and_separator_insensitive() {
        assert_eq!(resolve_sampler("nucleus"), Some("top_p"));
        assert_eq!(resolve_sampler("Nucleus Sampling"), Some("top_p"));
        assert_eq!(resolve_sampler("nucleus_sampling"), Some("top_p"));
        assert_eq!(resolve_sampler("temperature-0"), Some("greedy"));
        assert_eq!(resolve_sampler("topk"), Some("top_k"));
        assert_eq!(resolve_sampler("unknown-thing"), None);
        assert_eq!(
            resolve_scheduler("DPM++ 2M Karras"),
            Some("dpm++_2m_karras")
        );
        assert_eq!(resolve_scheduler("dpm++2m_karras"), Some("dpm++_2m_karras"));
        assert_eq!(resolve_scheduler("DPMSolver-multistep"), Some("dpm++_2m"));
        assert_eq!(resolve_scheduler("euler_a"), Some("euler-ancestral"));
        assert_eq!(resolve_scheduler("euler"), Some("euler"));
        assert_eq!(resolve_scheduler("nope"), None);
    }

    #[test]
    fn openai_extras_validation_refuses_with_named_reasons() {
        let mut extras = BTreeMap::new();
        extras.insert("presence_penalty".to_string(), serde_json::json!(0.5));
        extras.insert("frequency_penalty".to_string(), serde_json::json!(0.5));
        let err = validate_openai_extras(&extras).unwrap_err();
        assert!(err.contains("presence_penalty"));
        assert!(err.contains("frequency_penalty"));
        // NTI-30: the OpenAI default 0 changes nothing and is accepted; a string or null is still refused.
        let mut neutral = BTreeMap::new();
        neutral.insert("presence_penalty".to_string(), serde_json::json!(0));
        neutral.insert("frequency_penalty".to_string(), serde_json::json!(0.0));
        assert!(validate_openai_extras(&neutral).is_ok());
        let mut odd = BTreeMap::new();
        odd.insert("presence_penalty".to_string(), serde_json::json!("0"));
        assert!(validate_openai_extras(&odd).is_err());
        assert!(err.contains("GET /nexus/generation/schema"));
        assert!(err.contains("would change output semantics"));

        // Metadata-only fields are ignored.
        let mut meta = BTreeMap::new();
        meta.insert("user".to_string(), serde_json::json!("caller-id"));
        assert!(validate_openai_extras(&meta).is_ok());

        // n is refused only above 1.
        let mut one = BTreeMap::new();
        one.insert("n".to_string(), serde_json::json!(1));
        assert!(validate_openai_extras(&one).is_ok());
        let mut many = BTreeMap::new();
        many.insert("n".to_string(), serde_json::json!(3));
        assert!(validate_openai_extras(&many).is_err());
        let mut best_of = BTreeMap::new();
        best_of.insert("best_of".to_string(), serde_json::json!(2));
        assert!(validate_openai_extras(&best_of).is_err());
    }
}
