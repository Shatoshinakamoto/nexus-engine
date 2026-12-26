//! File: claude-rust/core/src/loaded_models.rs
//! Purpose: one list of everything that is in memory now, for Models > Loaded, My Models, the status bar and Chat.
//!          Until 2026-12-26 the pages read two different lists: some asked only the native runtime, some asked only
//!          Ollama (through the proxy), so none of them showed every loaded model. This file merges the runtime's and
//!          Ollama's `/api/ps` answers and marks each entry with where it lives, so an eject goes to the right place.
//! Inputs:  two JSON answers from loopback services, or why there is no answer.
//! Outputs: `{models: [...], nexus_memory, nexus_sources}`; every model carries `nexus_source` (`runtime` | `ollama`).
//! Trust boundary: the answers come from local services and are untrusted text; the window renders names as text.
//! Security controls:
//!  - CWE-20: entries without a usable name are dropped; names are length-capped; `nexus_source` is always set here,
//!    never taken from an answer, so a reply cannot redirect an eject to the other service.
//!  - CWE-400 / CWE-770: at most `MAX_LOADED` entries per service are kept.
//!  - CWE-209: a service that failed is named with a short reason only.
//! Dependencies: serde_json (already used by the shell).

use serde_json::{json, Value};

/// Most loaded models kept per service (a computer holds a handful; this only bounds a broken answer).
pub const MAX_LOADED: usize = 128;
/// Longest model name kept, in characters.
const MAX_NAME_CHARS: usize = 200;

/// What one service answered.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    /// Its `/api/ps` body.
    Ok(Value),
    /// It is not running.
    Off,
    /// It runs but gave no usable answer; the text is shown to the person.
    Failed(String),
}

impl Answer {
    /// `{state, error?}` for `nexus_sources`.
    fn status(&self) -> Value {
        match self {
            Answer::Ok(_) => json!({ "state": "ok" }),
            Answer::Off => json!({ "state": "off" }),
            Answer::Failed(e) => json!({ "state": "error", "error": e }),
        }
    }

    /// The named models of the answer, each marked with `source`.
    fn models(&self, source: &str) -> Vec<Value> {
        let Answer::Ok(body) = self else {
            return Vec::new();
        };
        let list = |key: &str| body.get(key).and_then(Value::as_array).cloned().unwrap_or_default();
        // The runtime lists its image, music and speech engines apart from the text models, so that Ollama clients
        // keep seeing text models only; here they belong in the same list.
        list("models")
            .into_iter()
            .chain(list("nexus_components"))
            .filter_map(|mut m| {
                // SECURITY: a nameless or oversized entry cannot be shown or ejected (CWE-20).
                let usable = m
                    .get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| !n.is_empty() && n.chars().count() <= MAX_NAME_CHARS);
                // SECURITY: set here, whatever the answer said, so an eject goes to the service that was asked.
                m.as_object_mut()?.insert("nexus_source".into(), json!(source));
                usable.then_some(m)
            })
            .take(MAX_LOADED)
            .collect()
    }
}

/// Merges both answers. `None` when neither service answered (the caller then reports why).
pub fn merge(runtime: &Answer, ollama: &Answer) -> Option<Value> {
    if !matches!(runtime, Answer::Ok(_)) && !matches!(ollama, Answer::Ok(_)) {
        return None;
    }
    let mut models = runtime.models("runtime");
    models.extend(ollama.models("ollama"));
    let memory = match runtime {
        Answer::Ok(b) => b.get("nexus_memory").cloned().unwrap_or(Value::Null),
        _ => Value::Null,
    };
    Some(json!({
        "models": models,
        "nexus_memory": memory,
        "nexus_sources": { "runtime": runtime.status(), "ollama": ollama.status() },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_services_and_the_media_engines_are_in_one_list() {
        let rt = Answer::Ok(json!({
            "models": [{ "name": "qwen", "size": 5 }],
            "nexus_components": [{ "name": "music-musicgen", "nexus_kind": "music" }],
            "nexus_memory": { "budget_bytes": 9 },
        }));
        let ol = Answer::Ok(json!({ "models": [{ "name": "llama3.2:latest" }] }));
        let v = merge(&rt, &ol).unwrap();
        let seen: Vec<(&str, &str)> = v["models"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| (m["name"].as_str().unwrap(), m["nexus_source"].as_str().unwrap()))
            .collect();
        assert_eq!(
            seen,
            [("qwen", "runtime"), ("music-musicgen", "runtime"), ("llama3.2:latest", "ollama")]
        );
        assert_eq!(v["nexus_memory"]["budget_bytes"], 9);
        assert_eq!(v["nexus_sources"]["ollama"]["state"], "ok");
    }

    #[test]
    fn one_service_down_keeps_the_other_and_says_so() {
        let ol = Answer::Ok(json!({ "models": [{ "name": "a" }] }));
        let v = merge(&Answer::Off, &ol).unwrap();
        assert_eq!(v["models"].as_array().unwrap().len(), 1);
        assert_eq!(v["nexus_sources"]["runtime"]["state"], "off");
        let v = merge(&Answer::Failed("timeout".into()), &ol).unwrap();
        assert_eq!(v["nexus_sources"]["runtime"]["error"], "timeout");
        assert!(merge(&Answer::Off, &Answer::Failed("x".into())).is_none());
    }

    #[test]
    fn hostile_entries_are_dropped_and_the_source_cannot_be_forged() {
        let mut many: Vec<Value> = (0..1000).map(|i| json!({ "name": format!("m{i}") })).collect();
        many.insert(0, json!({ "name": "x", "nexus_source": "ollama" }));
        many.insert(1, json!("text"));
        many.insert(2, json!({ "size": 1 }));
        many.insert(3, json!({ "name": "y".repeat(5000) }));
        let v = merge(&Answer::Ok(json!({ "models": many })), &Answer::Off).unwrap();
        let list = v["models"].as_array().unwrap();
        assert_eq!(list.len(), MAX_LOADED);
        assert!(list.iter().all(|m| m["nexus_source"] == "runtime"));
        assert_eq!(list[1]["name"], "m0");
        // A body of the wrong shape is an empty list, not a crash.
        assert_eq!(merge(&Answer::Ok(json!([1])), &Answer::Off).unwrap()["models"], json!([]));
    }
}
