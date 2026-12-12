//! File: claude-rust/core/src/model_prefs.rs
//!
//! Purpose: per-model default load settings for Models › My Models (plan NTI-34, LM Studio's per-model gear): the
//! idle time before the runtime unloads the model (TTL, sent as Ollama `keep_alive` on load and enforced by
//! nexus-runtime `model_ttl`), the context length used for the memory estimate before loading, and the chat
//! defaults Chat applies when this model is picked (temperature, top-p, system prompt). Saved per model in
//! `<data dir>/models/load-settings.json`, so they are used wherever the desktop loads or chats with the model.
//! Inputs: model names and settings from the window (untrusted); the saved file (owner-only app data).
//! Outputs: the checked settings map; the file.
//! Security:
//!  - Model names match the shell's model-name pattern (no paths; CWE-20, CWE-22); every number is range-checked;
//!    unknown keys are dropped (CWE-915 mass assignment); the system prompt is capped at 4,000 characters with no
//!    control or direction-changing characters other than newlines (CWE-400, CWE-451).
//!  - At most 500 models; the file is read with a 1 MiB cap and parsed as plain JSON, every entry re-checked
//!    (CWE-400, CWE-502). Writes are atomic in the owner-only data folder.
//!
//! Dependencies: regex, serde_json, crate::fsutil.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{json, Map, Value};

/// Most models with saved settings.
pub const MAX_MODELS: usize = 500;
/// Longest system prompt.
pub const MAX_SYSTEM_CHARS: usize = 4_000;
/// TTL range in seconds (0 = keep loaded until ejected).
pub const MAX_TTL_SECS: u64 = 7 * 24 * 3600;

static MODEL_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._:/@-]{1,256}$").expect("static pattern"));

/// True for a model name the shell accepts.
pub fn is_model_name(n: &str) -> bool {
    MODEL_NAME.is_match(n) && !n.contains("..") && !n.starts_with('/')
}

/// Checks one settings object; returns only the known keys.
pub fn check_settings(v: &Value) -> Result<Value, String> {
    let o = v.as_object().ok_or("Settings must be an object.")?;
    let mut out = Map::new();
    let int = |k: &str, lo: u64, hi: u64| -> Result<Option<u64>, String> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(x) => x
                .as_u64()
                .filter(|n| (lo..=hi).contains(n))
                .map(Some)
                .ok_or(format!("{k} must be a whole number from {lo} to {hi}.")),
        }
    };
    let num = |k: &str, lo: f64, hi: f64| -> Result<Option<f64>, String> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(x) => x
                .as_f64()
                .filter(|n| n.is_finite() && (lo..=hi).contains(n))
                .map(Some)
                .ok_or(format!("{k} must be a number from {lo} to {hi}.")),
        }
    };
    if let Some(n) = int("contextLength", 256, 1 << 20)? {
        out.insert("contextLength".into(), json!(n));
    }
    if let Some(n) = int("ttlSeconds", 0, MAX_TTL_SECS)? {
        // 1..59 s would unload between two messages; LM Studio's shortest idle TTL is a minute too.
        if n != 0 && n < 60 {
            return Err("ttlSeconds must be 0 (never) or at least 60.".into());
        }
        out.insert("ttlSeconds".into(), json!(n));
    }
    if let Some(n) = num("temperature", 0.0, 2.0)? {
        out.insert("temperature".into(), json!(n));
    }
    if let Some(n) = num("topP", 0.0, 1.0)? {
        out.insert("topP".into(), json!(n));
    }
    match o.get("systemPrompt") {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) => {
            // SECURITY: bounded, no control characters except newline/tab (CWE-400, CWE-451).
            if s.chars().count() > MAX_SYSTEM_CHARS
                || s.chars().any(|c| {
                    (c.is_control() && c != '\n' && c != '\t')
                        || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
                })
            {
                return Err(format!(
                    "The system prompt can be at most {MAX_SYSTEM_CHARS} characters of text."
                ));
            }
            if !s.trim().is_empty() {
                out.insert("systemPrompt".into(), json!(s));
            }
        }
        _ => return Err("The system prompt must be text.".into()),
    }
    Ok(Value::Object(out))
}

/// The saved map (model name → settings).
pub fn load(path: &Path) -> BTreeMap<String, Value> {
    let Ok(Some(text)) = crate::fsutil::read_text_capped(path, 1 << 20) else {
        return BTreeMap::new();
    };
    let Ok(Value::Object(m)) = serde_json::from_str::<Value>(&text) else {
        return BTreeMap::new();
    };
    m.get("models")
        .and_then(Value::as_object)
        .map(|models| {
            models
                .iter()
                .filter(|(k, _)| is_model_name(k))
                .filter_map(|(k, v)| check_settings(v).ok().map(|s| (k.clone(), s)))
                .take(MAX_MODELS)
                .collect()
        })
        .unwrap_or_default()
}

/// Saves the map atomically.
pub fn save(path: &Path, map: &BTreeMap<String, Value>) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        crate::fsutil::ensure_private_dir(dir)?;
    }
    let text = serde_json::to_vec_pretty(&json!({ "version": 1, "models": map })).unwrap_or_default();
    crate::fsutil::write_file_atomic(path, &text)
}

/// Sets (or, with empty settings, removes) one model's settings.
/// @returns Err with a message for the person.
pub fn set(path: &Path, model: &str, settings: &Value) -> Result<Value, String> {
    if !is_model_name(model) {
        return Err("Unknown model name.".into());
    }
    let s = check_settings(settings)?;
    let mut map = load(path);
    if s.as_object().is_some_and(Map::is_empty) {
        map.remove(model);
    } else {
        if !map.contains_key(model) && map.len() >= MAX_MODELS {
            return Err(format!(
                "Settings are kept for at most {MAX_MODELS} models. Clear some first."
            ));
        }
        map.insert(model.to_string(), s.clone());
    }
    save(path, &map).map_err(|_| "The settings could not be saved.".to_string())?;
    Ok(s)
}

/// The Ollama `keep_alive` value for a load: `-1` (keep) when no TTL is set or it is 0, else the seconds.
pub fn keep_alive(settings: Option<&Value>) -> Value {
    match settings.and_then(|s| s.get("ttlSeconds")).and_then(Value::as_u64) {
        Some(n) if n > 0 => json!(n),
        _ => json!(-1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_persist_per_model() {
        let dir = std::env::temp_dir().join(format!("nexus-prefs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let f = dir.join("load-settings.json");
        set(
            &f,
            "qwen2.5:0.5b",
            &json!({"contextLength": 8192, "ttlSeconds": 600, "temperature": 0.2, "evil": 1}),
        )
        .unwrap();
        set(
            &f,
            "hf.co/Org/Model-GGUF:Q4_K_M",
            &json!({"systemPrompt": "Be brief.\nAlways."}),
        )
        .unwrap();
        let m = load(&f);
        assert_eq!(
            m["qwen2.5:0.5b"],
            json!({"contextLength": 8192, "ttlSeconds": 600, "temperature": 0.2})
        );
        assert_eq!(m.len(), 2);
        assert_eq!(keep_alive(m.get("qwen2.5:0.5b")), json!(600));
        assert_eq!(keep_alive(m.get("hf.co/Org/Model-GGUF:Q4_K_M")), json!(-1));
        set(&f, "qwen2.5:0.5b", &json!({})).unwrap();
        assert_eq!(load(&f).len(), 1, "empty settings remove the model");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_values_are_refused() {
        for bad in [
            json!({"contextLength": 10}),
            json!({"contextLength": 1.5}),
            json!({"ttlSeconds": 30}),
            json!({"ttlSeconds": MAX_TTL_SECS + 1}),
            json!({"temperature": 9}),
            json!({"topP": -1}),
            json!({"systemPrompt": "a\u{202e}b"}),
            json!({"systemPrompt": "x".repeat(MAX_SYSTEM_CHARS + 1)}),
            json!([1]),
        ] {
            assert!(check_settings(&bad).is_err(), "{bad}");
        }
        for name in ["../etc/passwd", "/abs", "a b", "", "a\\b"] {
            assert!(!is_model_name(name), "{name}");
        }
    }
}
